"""Read-only collection of guard evidence. Never loads rules, saves state or ends a process."""
import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import stat
import time

from . import config, events, pfrules, policy, quick, recheck

PEER_AFTER = 3     # claude.ai normally answers a full check in about two seconds
PEER_SECONDS = 4


def enrolled_exit(cfg, state):
    """None for legacy policies, '' for a broken pin, otherwise an exact IP.

    The sampler reads the private enrollment. Unprivileged consumers of a
    committed grant must not need read access to the registration file.
    """
    from . import strict
    if (policy.check_ordinary(cfg) or cfg.get("proxy_down") != "block"
            or state.get("direct") or "strict" in state or strict.required()):
        return None
    try:
        meta = os.lstat(strict.path("target"))
    except FileNotFoundError:
        # A missing file on an already-bound installation must not silently
        # restore multi-exit authorization, including after a daemon restart.
        return "" if state.get("claude_pin_required") else None
    except OSError:
        return ""
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
            or meta.st_mode & 0o022 or meta.st_nlink != 1 or meta.st_size not in (64, 65)):
        return ""
    return strict.target(cfg) or ""


class Inspector:
    def __init__(self, cfg, probes, pf, clock):
        self.cfg, self.probes, self.pf, self.clock = cfg, probes, pf, clock

    def identity(self, cores=None, profile=None):
        """Detect a replaced process or changed proxy profile even on the same utun."""
        if cores is None:
            cores = self.probes.find_core()
            profile = self.probes.proxy_config(cores)
        keys = ("pid", "start", "uid", "gid", "path", "comm", "privileged", "proxy_client")
        rows = [[core.get(k) for k in keys] for core in cores]
        binding = ("client", "mode", "path", "source", "mtime", "profile_stamp", "ports", "mixed_port",
                   "ambiguous", "unstable")
        context = [rows, {k: profile.get(k) for k in binding}]
        return hashlib.sha256(json.dumps(context, sort_keys=True).encode()).hexdigest()

    @staticmethod
    def started(core):
        start = core.get("start")
        return (isinstance(start, (tuple, list)) and len(start) == 2
                and all(type(n) is int for n in start) and start[0] > 0 and 0 <= start[1] < 1_000_000)

    @staticmethod
    def _invalidate(obs, reason):
        # Never reuse the old exit as evidence for the replacement path. A
        # definitive non-whitelisted exit is retained separately in findings.
        obs.update(path_changed=True, egress=None, egress_ok=False, egress_why=reason,
                   claude_egress=None, claude_egress_ok=False, claude_egress_why=reason)

    def confirm_path(self, obs, *, identity=None):
        """Recheck a sample after I/O and again just before publishing a grant."""
        changes = []
        if identity is None:
            identity = self.identity()
        if identity != obs.get("identity") or obs.get("policy_key") != policy.config_key(self.cfg):
            changes.append(events.finding("core", "核验期间代理内核或配置发生变化"))
        tun = self.probes.tun_interface()
        if (not tun or tun != obs.get("tun") or tun != obs.get("route") or self.probes.route_interface() != tun
                or not obs.get("tun_binding") or self.probes.tun_binding(tun) != obs["tun_binding"]):
            changes.append(events.finding("tun", "核验期间 TUN 或路由发生变化"))
        if changes:
            self._invalidate(obs, changes[0]["text"])
        return changes

    @staticmethod
    def because(why):
        return "（%s）" % why if why else ""

    def _can_overlap(self, state, integ, cores, profile):
        """Called only for a routine, non-isolated tick with a synchronous veto."""
        cfg = self.cfg
        return (state["killswitch"] and not state["direct"] and "session_hold" not in state
                and "timeout_review_until" not in state and integ.get("complete") is True
                and integ.get("token_live") is True and cfg["proxy_down"] == "block"
                and cfg["exit_check"] == "claude" and cfg["require_global_mode"]
                and not cfg["require_claudeguard"] and profile.get("mode") == "global"
                and not profile.get("ambiguous") and not profile.get("unstable")
                and len(cores) == 1 and cores[0].get("privileged") is True
                and cores[0].get("uid") == 0 and cores[0].get("gid") == state["core_gid"]
                and self.started(cores[0]))

    def _record_claude(self, state, obs, findings, ip, why, require, veto):
        wl = self.cfg["whitelist"]
        obs.update(claude_egress=ip, claude_egress_ok=config.ip_in_whitelist(ip, wl), claude_egress_why=why)
        if require and not ip:
            findings.append(events.finding("unverified", "claude.ai 出口未取得%s，保持锁定" % self.because(why)))
        pinned = enrolled_exit(self.cfg, state)
        if pinned is not None:
            obs["claude_pinned"] = True
        if ip and wl and not obs["claude_egress_ok"]:
            reason = events.finding("egress_claude", "claude.ai 出口 %s 不在白名单" % ip)
        elif pinned == "":
            reason = events.finding("exit_changed", "Claude 固定出口登记无效，无法确认原地址")
        elif pinned and ip and ip != pinned:
            reason = events.finding("exit_changed", "Claude 出口与原登记地址不一致")
        else:
            return
        obs.update(claude_egress_ok=False, claude_egress_why=reason["text"])
        findings.append(reason)
        if veto is not None:
            veto(reason, obs)

    def _second_point(self, tun, limit):
        """Ask the second check point only if claude.ai is slow or fails.

        Same rule as in a review: a conflicting address is a veto, agreement is
        information. It never fills in for claude.ai or extends its last proof.
        """
        import queue
        import threading
        peer = copy.copy(self.probes)
        peer.why = {}
        settled, stop, box = threading.Event(), quick.Round(), queue.Queue()
        end = time.monotonic() + limit

        def ask():
            settled.wait(PEER_AFTER)
            sample = None
            deadline = min(end, time.monotonic() + PEER_SECONDS)
            if not stop.is_set() and deadline - time.monotonic() > .5:
                try:
                    sample = peer.peer_trace(recheck.PEER_URL, tun, deadline, stop)
                except Exception:
                    sample = None
            box.put(sample.ip if sample else "")

        threading.Thread(target=ask, name="netguard-peer", daemon=True).start()

        def answer(answered):
            if answered:
                stop.set()
            settled.set()
            if answered:
                return None
            try:
                return box.get(timeout=max(.05, min(PEER_SECONDS, end - time.monotonic()) + .6))
            except queue.Empty:
                return ""
        return answer

    def _record_second(self, state, obs, findings, address, veto):
        pinned = enrolled_exit(self.cfg, state)
        obs["claude_peer"] = ("silent" if not address else
                              "matched" if address == pinned else "differs")
        if not address or address == pinned:
            return
        if not config.ip_in_whitelist(address, self.cfg["whitelist"]):
            reason = events.finding("egress_claude", "第二检测点发现出口不在白名单")
        else:
            reason = events.finding("exit_changed", "第二检测点发现出口与登记地址不一致")
        findings.append(reason)
        if veto is not None:
            veto(reason, obs)

    def _overlap(self, state, obs, findings, veto, limit=None):
        """Only informational requests run off the sampler thread. Join before deciding.

        limit: seconds left on the last proof. A full check that outlives it would
        leave the network open after the watchdog has already ended the clients.
        """
        tun, binding = obs["tun"], obs["tun_binding"]
        url = self.cfg["check_url"]
        # The sampler owns Claude diagnostics, including evidence of an empty timeout.
        # Probes reads the configuration and invokes a stateless runner.
        peer = copy.copy(self.probes)
        peer.why = {}
        peer.empty_trace_timeout = False

        def same_tunnel(p):
            return p.tun_interface() == tun == p.route_interface() and p.tun_binding(tun) == binding

        def ordinary():
            ip = peer.egress(url, max_time=2)
            return ip, peer.why.get("egress") if not ip else None, same_tunnel(peer)

        obs.update(egress=None, egress_ok=False, egress_checked=False, egress_why=None)
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="netguard-ordinary") as pool:
            job = pool.submit(ordinary)
            current = same_tunnel(self.probes)
            if current:
                second = self._second_point(tun, limit or 8) if enrolled_exit(self.cfg, state) else None
                bound = {} if limit is None else {"max_time": limit}
                try:
                    ip = self.probes.claude_egress(self.cfg["claude_check_url"], isolated=False, **bound)
                except BaseException:
                    if second:
                        second(True)
                    raise
                why = self.probes.why.get("claude") if not ip else None
                # Persist a wrong Claude address before any other I/O, even if
                # the informational request is slow or raises an exception.
                self._record_claude(state, obs, findings, ip, why, False, veto)
                address = second(bool(ip)) if second else None
                if address is not None:
                    self._record_second(state, obs, findings, address, veto)
                current = same_tunnel(self.probes)
            ordinary_ip, reason, ordinary_current = job.result()
        if not current or not ordinary_current:
            reason = "核验期间 TUN 或路由发生变化"
            self._invalidate(obs, reason)
            findings.append(events.finding("tun", reason))
            return
        obs.update(egress=ordinary_ip, egress_why=reason,
                   egress_ok=config.ip_in_whitelist(ordinary_ip, self.cfg["whitelist"]))

    def observe(self, state, integ=None, require=False, *, review=None, continuity=False, strict_pair=None,
                on_mismatch=None, limit=None):
        f = []
        obs = {"checked_at": int(self.clock())}
        cfg = self.cfg
        wl = cfg["whitelist"]
        if on_mismatch is not None and (require or review is not None or strict_pair is not None
                                        or state["claude_block"] or state.get("pending") or "strict" in state
                                        or (state["killswitch"] and not isinstance(integ, dict))):
            raise ValueError("early mismatch reporting requires a routine, non-isolated inspection")
        if continuity and (require or review or state["claude_block"] or policy.check_ordinary(cfg)
                           or cfg["require_claudeguard"] or not cfg["require_global_mode"]):
            raise ValueError("continuity is limited to routine desktop checks")
        if review is not None and (state["claude_block"] or policy.check_ordinary(cfg) or cfg["require_claudeguard"]):
            raise ValueError("review requires a non-isolated Claude-only policy")
        if require and not wl:
            f.append(events.finding("egress", "白名单为空，无法验证安全解除"))
        elif state.get("killswitch") and not wl:
            # Without a whitelist no exit can be judged, so the exit guard would silently stop.
            f.append(events.finding("egress", "白名单为空，无法核对出口是否安全"))
        tun = self.probes.tun_interface()
        route = self.probes.route_interface()
        proxy_up = bool(tun) and route == tun
        obs.update(tun=tun, route=route, proxy_up=proxy_up, policy_key=policy.config_key(cfg))
        if proxy_up:
            initial_cores = self.probes.find_core()
            initial_profile = self.probes.proxy_config(initial_cores)
            obs.update(identity=self.identity(initial_cores, initial_profile), tun_binding=self.probes.tun_binding(tun))
        direct_down = policy.direct_on(state) and not proxy_up
        obs["proxy_down_direct"] = direct_down
        if direct_down:
            # Direct mode with the proxy off: the exit IS the real IP by the user's choice, so it
            # is not probed (nothing to learn, and no request needs to go out with it). Claude is
            # isolated until the proxy carries traffic again and every check below passes.
            obs.update(egress=None, egress_ok=False, claude_egress=None, claude_egress_ok=False)
            f.append(events.finding("proxy_down", "代理已断开（直连模式）：其他程序可用真实 IP 上网，Claude 保持隔离"))
        elif (on_mismatch is not None and not continuity and not f and proxy_up and obs["tun_binding"]
              and self._can_overlap(state, integ, initial_cores, initial_profile)):
            self._overlap(state, obs, f, on_mismatch, limit)
        else:
            if strict_pair is not None:
                if review or continuity or state["claude_block"] or not require or not proxy_up:
                    raise ValueError("invalid strict snapshot")
                ip = strict_pair  # exact HTTPS pair already measured on this path
            elif continuity or (not require and review is None and not state.get("claude_block")
                                and state.get("killswitch") and not state.get("pending") and "strict" not in state
                                and not policy.check_ordinary(cfg) and not cfg["require_claudeguard"]
                                and cfg["proxy_down"] == "block" and not state.get("direct")):
                # Ordinary egress is informational in this policy. Bound it
                # so a broken third-party site cannot stall the watchdog.
                ip = self.probes.egress(cfg["check_url"], max_time=2)
            elif (require and state.get("session_hold") and state.get("claude_block")
                  and not policy.check_ordinary(cfg) and proxy_up and obs.get("tun_binding")):
                ip = self.probes.release_reference(cfg["check_url"], tun, obs["tun_binding"])
            elif review is None:
                ip = self.probes.egress(cfg["check_url"])
            else:
                # A new, bounded TUN sample. Both requests start AFTER
                # this inspection, never substitute an old IP or SOCKS.
                ip = review.measure(obs)
                if (review.interrupted or review.sample.changed
                        or (review.sample.ip and review.sample.ip != review.candidate.exit_ip)):
                    return f, obs
            ordinary = policy.check_ordinary(cfg)
            obs["egress"] = ip
            obs["egress_ok"] = config.ip_in_whitelist(ip, wl)
            obs["egress_checked"] = ordinary
            why = ("复核期间未取得" if review else self.probes.why.get("egress")) if not ip else None
            obs["egress_why"] = why
            # exit_check "claude": the ordinary exit is informational (other traffic may use
            # nodes whose address changes); only claude.ai's exit decides.
            if require and not ip and review is None:
                f.append(events.finding("unverified", "普通出口未取得%s，保持锁定" % self.because(why)))
            if ordinary and ip and wl and not obs["egress_ok"]:
                f.append(events.finding("egress", "普通出口 %s 不在白名单" % ip))
                if on_mismatch is not None:
                    # The service can isolate synchronously. Re-read the isolation bit
                    # before any further network probe, then finish the local checks.
                    on_mismatch(f[-1], obs)
            isolated = bool(state.get("claude_block"))
            if isolated and not state.get("killswitch"):
                cip, cwhy = None, "锁定期间断网保护未开启，暂停 Claude 出口核验"
            elif not proxy_up:
                cip, cwhy = None, "未确认公网路由经过 TUN，暂停 Claude 出口核验"
            elif (not obs["tun_binding"] or self.probes.tun_interface() != tun
                  or self.probes.route_interface() != tun):
                # Even a brief route change invalidates the sample if the
                # original route comes back before the final check.
                cip, cwhy = None, "核验期间 TUN 或路由发生变化"
                self._invalidate(obs, cwhy)
                f.append(events.finding("tun", cwhy))
            elif strict_pair is not None:
                cip, cwhy = strict_pair, None
            elif review is not None:
                cip = review.sample.ip or None
                cwhy = review.sample.reason if not cip else None
            elif continuity:
                # A single certificate-checked, interface-bound request. No
                # overlapping retries, saved answers or local proxy fallback.
                sample = self.probes.quick_trace(cfg["claude_check_url"], tun,
                                                 time.monotonic() + 5.5, quick.Round(),
                                                 continuity=True)
                cip, cwhy = sample.ip or None, sample.reason or None
                if not cip and sample.inconclusive and not sample.changed:
                    obs["probe_inconclusive"] = True
                elif sample.changed or not cip:
                    f.append(events.finding("unverified", "出口核验异常%s" % self.because(cwhy)))
            else:
                cip = self.probes.claude_egress(cfg["claude_check_url"], isolated=isolated)
                cwhy = self.probes.why.get("claude") if not cip else None
            self._record_claude(state, obs, f, cip, cwhy, require, None if isolated else on_mismatch)
        cores = self.probes.find_core()
        fl = self.probes.proxy_config(cores)
        identity = self.identity(cores, fl)
        if not proxy_up:
            obs["identity"] = identity
        client = fl.get("client") or "代理"
        privileged = [core for core in cores if core["privileged"]]
        core = next(iter(privileged or cores), {})
        obs["core"] = {"running": bool(cores), "privileged": bool(privileged) and not fl.get("ambiguous", False),
                       "uid": core.get("uid"), "gid": core.get("gid"), "client": fl.get("client"),
                       "pid": core.get("pid"), "start": core.get("start")}
        version = self.probes.flclash_version() if client == "FlClash" else None
        obs["flclash_version"] = version
        obs["core"]["renamed"] = any(c.get("renamed") for c in cores)
        # A FlClash update replaces the setuid core, so its TUN authorization is lost.
        reauth = bool(version and state.get("flclash_authorized_version")
                      and version != state.get("flclash_authorized_version"))
        obs["flclash_reauth"] = reauth and not obs["core"]["privileged"]
        if fl.get("ambiguous"):
            f.append(events.finding("core", "同时检测到 FlClash 和 Clash Verge，无法确认当前代理"))
        elif not cores:
            f.append(events.finding("core", "未检测到受支持的代理内核（FlClash 或 Clash Verge）"))
        elif not obs["core"]["privileged"]:
            f.append(events.finding("core", "%s 内核未获授权（TUN 未开启），断网保护会拦住它的流量" % client + (
                "。FlClash 刚从 %s 更新到 %s，请在 FlClash 里重新开启 TUN 并按提示输入密码授权内核"
                % (state.get("flclash_authorized_version"), version) if reauth else "")))
        elif not self.started(core) or fl.get("unstable"):
            reason = "无法核实代理内核启动时间" if not self.started(core) else "读取期间代理配置发生变化或无法核实"
            f.append(events.finding("core", reason))
            self._invalidate(obs, reason)
        elif state.get("killswitch") and {c["gid"] for c in privileged} != {state.get("core_gid")}:
            f.append(events.finding("core", "代理内核身份与当前断网规则不一致，保持锁定"))
        if direct_down:
            pass  # reported once as proxy_down above
        elif not tun:
            others = self.probes.other_tunnels()
            obs["other_tunnels"] = ["%s %s" % t for t in others]
            f.append(events.finding("tun", "TUN 虚拟网卡未连接" + (
                "（发现 %s 不在配置的 %s 内：FlClash 可能改了 TUN 地址，请核对 FlClash 的 TUN 设置或 config.json 的 tun_v4）"
                % ("、".join("%s %s" % t for t in others[:3]), cfg["tun_v4"]) if others else "")))
        elif route != tun:
            f.append(events.finding("tun", "TUN 已连接，但公网流量没有经过它（路由指向 %s）" % route))
        obs["flclash_ui"] = self.probes.flclash_ui() if client == "FlClash" else bool(cores) and not fl.get("ambiguous")
        obs["flclash"] = fl
        obs["mode_unknown"] = bool(cfg["require_global_mode"] and fl.get("mode") != "global")
        if cfg["require_global_mode"] and fl.get("mode") in ("rule", "direct") and not direct_down:
            f.append(events.finding("mode", "%s 是%s模式，不是全局模式" % (
                client, {"rule": "规则", "direct": "直连"}[fl["mode"]])))
        elif (cfg["require_global_mode"] and fl.get("mode") != "global" and not direct_down
              and (require or client == "Clash Verge")):
            f.append(events.finding("mode", "无法从 %s 正在运行的内核确认全局模式" % client))
        moved = (state.get("direct_check") or {}).get("moved") if policy.direct_on(state) else None
        if moved:
            f.append(events.finding("anthropic_moved", "Claude 主站解析到 Anthropic 网段以外的地址：%s"
                                    % "、".join(moved)[:160]))
        if state.get("killswitch") and integ is not None:
            obs["integrity"] = integ
            if not integ.get("complete"):
                f.append(events.finding("killswitch", "断网保护规则不完整" + (
                    "（pf 主规则集缺少 com.apple/* 锚点，可能开启了“互联网共享”）"
                    if integ.get("pf_enabled") and not integ.get("main_anchor_ref") else "")))
            if integ.get("token_live") is not True:
                f.append(events.finding("killswitch", "无法确认断网保护的 pf 启用引用有效"))
            if integ.get("complete"):
                permits = self.foreign_permits(direct=bool(state.get("direct")), tunnel=tun)
                obs["foreign_permits"] = ["%s：%s" % p for p in permits]
                if permits:
                    f.append(events.finding("pf_bypass", "其他防火墙规则可能绕过断网保护（共 %d 条，第一条在 %s：%s）"
                                            % (len(permits), permits[0][0], permits[0][1][:120])))
        if cfg["require_claudeguard"]:
            cg = self.probes.claudeguard(obs.get("egress"))
            obs["claudeguard"] = cg
            if not cg["installed"] or not cg["fresh"]:
                f.append(events.finding("guard_daemon", "ClaudeGuard 未运行或状态过期"))
            else:
                if cg.get("mode") not in (None, "vpn"):
                    f.append(events.finding("guard_mode", "ClaudeGuard 处于%s模式，请切回 VPN 模式" % (
                        "代理" if cg.get("mode") == "proxy" else str(cg.get("mode"))[:20])))
                if cg.get("protection_enabled") is False:
                    f.append(events.finding("guard_off", "ClaudeGuard 的保护被关闭"))
                elif cg.get("protection_enabled") is not True:
                    f.append(events.finding("guard_off", "无法确认 ClaudeGuard 的保护已开启"))
                if cg.get("error"):
                    f.append(events.finding("guard_helper", "ClaudeGuard 执行出错：%s" % str(cg["error"])[:120]))
                if require and cg.get("observed_exit_allowed") is False:
                    f.append(events.finding("guard_egress", "ClaudeGuard 测到的出口 %s 不在其白名单，保持锁定" % cg["ip"]))
                elif require and cg.get("ordinary_exit_allowed") is False:
                    f.append(events.finding("guard_egress", "普通出口 %s 尚未加入 ClaudeGuard 白名单，保持锁定" % obs["egress"]))
                elif require and (cg.get("network_blocked") is True or cg.get("network_ok") is False):
                    f.append(events.finding("guard_egress", "ClaudeGuard 的网络助手仍在拦截或未确认放行，保持锁定"))
                elif require and cg.get("state") != "allowed":
                    f.append(events.finding("guard_egress", "ClaudeGuard 尚未放行 Claude（出口状态：%s），保持锁定"
                                            % {"offline": "未验证", "blocked": "已拦截"}.get(cg.get("state"), "未知")))
            if cg["installed"]:
                if cg.get("helper_loaded") is not True:
                    f.append(events.finding("guard_helper", "无法确认 ClaudeGuard 的 root 网络助手（com.claudeguard.helper）在运行"))
                broken = []
                if cg.get("cli_hooked") is False:
                    loose = [l["path"] for l in cg.get("cli_links") or [] if not l["guarded"]]
                    broken.append("claude 命令没有经过 ClaudeGuard" + ("（%s）" % "、".join(loose) if loose else "（缺少钩子）"))
                if cg.get("cli_path_ok") is False:
                    hint = ("" if cg.get("cg_patch") == "patched" else
                            "（ClaudeGuard 61b61e1 不识别新版原生安装，运行 /Library/NetGuard/bin/claudeguard-patch 修复）")
                    broken.append("Claude Code 已安装（%s），但 ClaudeGuard 记录的路径已失效%s"
                                  % ("、".join(cg.get("cli_installed") or [])[:160], hint))
                if cg.get("app_path_ok") is False:
                    broken.append("Claude 桌面版已安装（%s），但 ClaudeGuard 记录的是 %s"
                                  % ("、".join(cg.get("app_installed") or []), cg.get("app_path")))
                if broken:
                    f.append(events.finding("claude_path", "；".join(broken)))
        if proxy_up and not obs.get("path_changed"):
            f.extend(self.confirm_path(obs, identity=identity))
        if continuity and obs.get("probe_inconclusive") and not f:
            if not self.probes.isolated_proxy():
                f.append(events.finding("proxy_down", "无法确认已授权代理内核的本机监听端口"))
        if len(cores) > 1 and not fl.get("ambiguous"):
            f.append(events.finding("core", "未确认唯一运行的代理内核"))
        return f, obs

    def foreign_permits(self, direct=False, tunnel=None):
        try:
            return self.pf.foreign_permits(direct=direct, tunnel=tunnel)
        except pfrules.PFError:
            return [("pf", "无法读取其他防火墙规则，需重新核验")]
