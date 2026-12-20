"""Collect guard evidence. Only the service may withdraw a grant or enforce a decision."""
import hashlib
import json
import time

from . import config, continuity as sessions, events, pfrules, policy, quick, veto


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

    def confirm_claude(self, obs, findings, isolated, routine):
        """Two independent HTTPS connections on one path. A veto always wins."""
        url = self.cfg["claude_check_url"]
        deadline = time.monotonic() + (7 if routine else 14)
        first = None
        for _ in range(2):
            if veto.exists() or not self.probes.isolated_proxy():
                findings.append(events.finding("proxy_down", "复核期间代理已断开"))
                break
            changes = self.confirm_path(obs)
            if changes:
                findings.extend(changes)
                break
            left = deadline - time.monotonic()
            if left < .5:
                return None, "Claude 出口复核超时"
            if isolated:
                # The isolated TUN is blocked. Use only the authorized local listener.
                ip = self.probes.claude_egress(url, isolated=True, max_time=min(5, left))
                sample = quick.Sample(ip=ip or "", inconclusive=not ip, reason=self.probes.why.get("claude"))
            else:
                sample = self.probes.quick_trace(url, obs["tun"], min(deadline, time.monotonic() + 5.5),
                                                 quick.Round(), continuity=True)
            if sample.ip and not config.ip_in_whitelist(sample.ip, self.cfg["whitelist"]):
                return sample.ip, None  # Do not retry or obscure a definitive wrong exit.
            if sample.route_changed:
                self._invalidate(obs, sample.reason)
                findings.append(events.finding("tun", "复核期间 TUN 或路由发生变化"))
                break
            if sample.changed or (not sample.ip and not sample.inconclusive):
                findings.append(events.finding("unverified", "Claude 出口复核时路径或响应异常"))
                break
            if (sample.inconclusive or not sample.ip or time.monotonic() >= deadline
                    or not policy.fresh(obs["checked_at"], self.clock())):
                return None, sample.reason or "Claude 出口复核未完成"
            if first is not None:
                if first != sample.ip:
                    return None, "两次 Claude 出口均在白名单内但不一致，等待重新核验"
                obs["claude_confirmation"] = sample.ip
                return first, None
            first = sample.ip
        return None, "代理或隧道变化，已中止复核"

    def observe(self, state, integ=None, require=False, *, review=None, continuity=False,
                previous=None, pause=None, vendor_locked=False):
        f = []
        obs = {"checked_at": int(self.clock())}
        cfg = self.cfg
        wl = cfg["whitelist"]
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
        dual = sessions.dual(state, cfg)
        if dual:
            obs.update(global_exit_gate=True, egress_checked=True, ordinary_policy="confirm_claude")
        if proxy_up:
            initial = self.probes.find_core()
            profile = self.probes.proxy_config(initial)
            obs.update(identity=self.identity(initial, profile), tun_binding=self.probes.tun_binding(tun))
            if policy.direct_on(state) and (profile.get("mode") == "direct" or
                    (dual and (not any(c.get("privileged") for c in initial) or veto.exists()
                               or (profile.get("mode") == "global" and not self.probes.isolated_proxy())))):
                proxy_up = False
                obs["proxy_up"] = False
        direct_down = policy.direct_on(state) and not proxy_up
        obs["proxy_down_direct"] = direct_down
        if direct_down:
            # Direct mode with the proxy off: the exit IS the real IP by the user's choice, so it
            # is not probed (nothing to learn, and no request needs to go out with it). Claude is
            # isolated until the proxy carries traffic again and every check below passes.
            obs.update(egress=None, egress_ok=False, claude_egress=None, claude_egress_ok=False)
            f.append(events.finding("proxy_down", "代理已断开（直连模式）：其他程序可用真实 IP 上网，Claude 保持隔离"))
        else:
            if dual:
                # The ordinary site may use a different pool of addresses.
                # A change requires fresh Claude evidence, never a cached answer.
                ip = self.probes.bound_exit(cfg["check_url"], tun, max_time=2 if continuity else 5)
                if self.probes.why.get("egress_path"):
                    # A vanished TUN can interrupt the ordinary lookup. Only
                    # attribute that interruption to an independently observed
                    # local outage. An ambiguous DNS answer alone stays fatal.
                    if continuity and (not self.probes.tun_interface() or self.probes.route_interface() != tun):
                        self._invalidate(obs, self.probes.why["egress_path"])
                        f.append(events.finding("tun", "普通出口核验期间隧道断开"))
                    else:
                        f.append(events.finding("unverified", self.probes.why["egress_path"]))
            elif review is None:
                ip = self.probes.egress(cfg["check_url"])
            else:
                # A new, bounded TUN sample. Both requests start AFTER
                # this inspection, never substitute an old IP or SOCKS.
                ip = review.measure(obs)
                if (review.interrupted or review.sample.changed
                        or (review.sample.ip and review.sample.ip != review.candidate.exit_ip)):
                    return f, obs
            ordinary = dual or policy.check_ordinary(cfg)
            obs["egress"] = ip
            obs["egress_ok"] = config.ip_in_whitelist(ip, wl)
            obs["egress_checked"] = ordinary
            why = ("复核期间未取得" if review else self.probes.why.get("egress")) if not ip else None
            obs["egress_why"] = why
            # Split routing without the global session option remains Claude-only.
            if require and not ip and review is None:
                f.append(events.finding("unverified", "普通出口未取得%s，保持锁定" % self.because(why)))
            if policy.check_ordinary(cfg) and ip and wl and not obs["egress_ok"]:
                f.append(events.finding("egress", "普通出口 %s 不在白名单" % ip))
            isolated = bool(state.get("claude_block"))
            veto_only = dual and continuity and not ip and not f and not isolated
            pair = dual and ip and (not obs["egress_ok"] or require or
                                    (previous is not None and (previous.get("egress") != ip
                                     or (previous.get("continuity_pending") and previous.get("ordinary_review"))
                                     or previous.get("ordinary_review") in ("pending", "failed"))))
            if pair or veto_only:
                obs["ordinary_review"] = "pending"
                if veto_only:
                    obs["probe_inconclusive"] = True
                if pause:
                    core = next((c for c in initial if c.get("privileged")), {})
                    obs["core"] = {k: core.get(k) for k in ("uid", "gid", "pid", "start", "privileged")}
                    obs["core"].update(running=bool(core), client=profile.get("client"))
                    obs["flclash"] = profile
                    pause(obs)
            if dual and ((not ip and not veto_only) or not wl or veto.exists() or f):
                cip, cwhy = None, "无法确认普通出口或本机路径，暂停 Claude 检测"
                if not ip and continuity:
                    obs["probe_inconclusive"] = True
            elif dual and isolated and vendor_locked and not obs["egress_ok"] and not require:
                cip, cwhy = None, "Claude 出口已被拒绝，保持隔离"
                obs["ordinary_review"] = "failed"
            elif dual and (profile.get("mode") != "global" or self.identity() != obs["identity"]):
                cip, cwhy = None, "代理模式或身份已变化，暂停 Claude 检测"
                self._invalidate(obs, cwhy)
                f.append(events.finding("unverified", cwhy))
            elif isolated and not state.get("killswitch"):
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
            elif review is not None:
                cip = review.sample.ip or None
                cwhy = review.sample.reason if not cip else None
            elif pair:
                cip, cwhy = self.confirm_claude(obs, f, isolated, continuity)
                if self.probes.why.get("ordinary_incomplete"):
                    obs["ordinary_incomplete"] = True
                    if not cip or config.ip_in_whitelist(cip, wl):
                        cip, cwhy = None, "普通出口响应不完整，等待重新核验"
                if f or (cip and not config.ip_in_whitelist(cip, wl)):
                    obs["ordinary_review"] = "failed"
                elif cip and obs.get("claude_confirmation") == cip:
                    obs["ordinary_review"] = "verified"
                else:
                    obs["probe_inconclusive"] = True
            elif continuity:
                # A single certificate-checked, interface-bound request. No
                # overlapping retries, saved answers or local proxy fallback.
                sample = self.probes.quick_trace(cfg["claude_check_url"], tun,
                                                 time.monotonic() + 5.5, quick.Round(),
                                                 continuity=True)
                cip, cwhy = sample.ip or None, sample.reason or None
                if sample.route_changed:
                    self._invalidate(obs, sample.reason)
                    f.append(events.finding("tun", "出口核验期间 TUN 或路由发生变化"))
                elif not cip and sample.inconclusive and not sample.changed:
                    obs["probe_inconclusive"] = True
                elif sample.changed or not cip:
                    f.append(events.finding("unverified", "出口核验异常%s" % self.because(cwhy)))
                if veto_only and cip and config.ip_in_whitelist(cip, wl):
                    # Still catch a real Claude veto during a prolonged outage of the ordinary site.
                    # One good answer alone can never authorize, even during recovery.
                    cip, cwhy = None, "普通出口未取得，等待完整复核"
            else:
                cip = self.probes.claude_egress(cfg["claude_check_url"], isolated=isolated)
                cwhy = self.probes.why.get("claude") if not cip else None
            obs["claude_egress"] = cip
            obs["claude_egress_ok"] = config.ip_in_whitelist(cip, wl)
            obs["claude_egress_why"] = cwhy
            if require and not cip:
                f.append(events.finding("unverified", "claude.ai 出口未取得%s，保持锁定" % self.because(cwhy)))
            if cip and wl and not obs["claude_egress_ok"]:
                f.append(events.finding("egress_claude", "claude.ai 出口 %s 不在白名单" % cip))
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
        if (policy.direct_on(state) and fl.get("mode") == "direct" and not direct_down):
            f.append(events.finding("proxy_down", "代理已切换到直连模式，隔离 Claude"))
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
        if dual and proxy_up and (veto.exists() or not privileged or not self.probes.isolated_proxy()):
            if not any(item["key"] == "proxy_down" for item in f):
                f.append(events.finding("proxy_down", "核验期间代理内核或本机监听端口已断开"))
        if (dual and proxy_up and obs.get("path_changed")
                and not any(item["key"] in policy.IMMEDIATE for item in f)
                and not any(item["key"] == "tun" for item in f)):
            f.append(events.finding("unverified", "复核期间隧道或代理身份已变化"))
        if len(cores) > 1 and not fl.get("ambiguous"):
            f.append(events.finding("core", "未确认唯一运行的代理内核"))
        return f, obs

    def foreign_permits(self, direct=False, tunnel=None):
        try:
            return self.pf.foreign_permits(direct=direct, tunnel=tunnel)
        except pfrules.PFError:
            return [("pf", "无法读取其他防火墙规则，需重新核验")]
