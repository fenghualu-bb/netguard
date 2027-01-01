"""NetGuard state machine: kill switch, automatic protection (watch), lockdown and release.

The service coordinates side effects. Inspection collects evidence, policy
decides how to treat it, and state commits the guard and firewall intent together.
All release paths, including recovery after a proxy outage, use one gate.

macOS-specific safety (the reason a previous attempt left the Mac offline):
- `enable` refuses unless the FlClash core runs privileged (TUN authorized), the TUN is up
  and the exit is whitelisted, i.e. unless the permit for the proxy core can actually work;
- after loading the rules it re-checks DNS, the proxied exit and that a direct connection
  fails. Any failure rolls back immediately. If `enable` itself dies, the daemon rolls it
  back at the pending deadline;
- `recover` (and the shell-only recover script) removes NetGuard's rules without network.
"""
import copy
import ipaddress
import os
import time

from . import VERSION, claude, config, events, notify, paths, pfrules, probes as probes_mod, util

from . import egress_review, strict, continuity, direct as domains, policy, quick, recheck, reporting, state as snapshots
from . import freeze, held_sockets, recovery, session_hold
from .inspection import Inspector, enrolled_exit
from .policy import AUTO_RELEASE_CODES, CONFIRM
from .state import STATE_DEFAULTS, GUARD_DEFAULTS

INTERVAL = 10
DIRECT_REFRESH = domains.REFRESH
DIRECT_KEEP = domains.KEEP
EGRESS_FAST = 3  # between full checks, the ordinary exit is re-read this often
ENFORCE_EVERY = 2
ENFORCE_ISOLATED = 0.25  # dedicated thread: a relaunched Claude is ended within about a quarter second
CLEANUP_EVERY = 0.5  # otherwise the same thread looks for leftovers of a quit Claude this often
GRACE_SECONDS = 180
PENDING_SECONDS = 120
RELEASE_AGE = 15  # seconds of a proof's life that collecting it may use before it is measured again
RELEASE_LEFT = 8  # never unlock on less than this: the next full check must fit in
SHUTDOWN_WINDOW = 600  # a medium-only lockdown this close before boot came from the shutdown
CLAUDE_PATH_SETTLE = 90  # ClaudeGuard re-attaches its hooks every 60 s after a Claude update
EXEMPT_CHECK_EVERY = 60
CLAUDE_TABLE_EVERY = 60  # re-resolve Claude's fake-ip addresses while isolated
DNS_PROBLEM = "DNS 解析失败"

class UserError(RuntimeError):
    """A refusal that is explained to the user; nothing unsafe happened."""


class Service:
    def __init__(self, cfg=None, probes=None, pf=None, clock=time.time, notifier=None, killer=None,
                 sleeper=time.sleep, engine=None):
        self.cfg = cfg if cfg is not None else config.load()
        self.probes = probes or probes_mod.Probes(self.cfg)
        self.pf = pf or pfrules.PF()
        self.engine = engine or claude.Engine(self.cfg, snapshot=self.probes.processes, roots=self._claude_roots,
                                             store=paths.CLAUDE_TRACKED)
        self.clock = clock
        self.sleep = sleeper
        self._notifier = notifier
        self._killer = killer
        self.sessions = session_hold.Sessions(self)
        self._last_origin = None
        self.resume_at = 0
        self._first_seen = {}
        self._last_exempt_check = 0
        self._exempt_seen = set()
        self._claude_table = {"at": 0, "count": None}
        self._last_fast = 0
        self._fast_finding = None
        self._timeout_recovery = None
        self._quiet = None        # recheck.QuietRecovery of the current lock, if it qualifies
        self._quiet_last = None   # util.elapsed() of the last automatic unlock of that kind
        self._silent_origin = None
        self._route_events = None
        self._quick_history = []  # daemon-local display data only, never an authorization source
        self._path_changed = False
        self._resample = False
        self._watch_error = None
        self._config_error = None
        self._process_error = None
        self._isolation_failures = 0
        self._cfg_stamp = self._config_stamp()
        self._direct = domains.Refresh()
        self._spawn = self._spawn_thread

    @staticmethod
    def _spawn_thread(fn):
        import threading
        threading.Thread(target=fn, name="netguard-direct-resolve", daemon=True).start()

    # ------------------------------------------------------------------ direct mode: Claude's hosts
    def resolve_direct_hosts(self, via):
        cfg = self.cfg
        answers = self.probes.resolve_public(claude.MAIN_HOSTS + claude.AUX_HOSTS, via=via)
        return domains.assess(answers, cfg, int(self.clock()), via)

    def merge_direct(self, state, result):
        if not result:
            return False
        changed, new = domains.merge(state, result, int(self.clock()))
        if new:
            events.add("anthropic_moved", "发现主站网段异常，已请求拦截 %d 个新地址" % len(new),
                       [events.finding("anthropic_moved", "主站地址不在官方网段")])
        return changed

    def _consume_direct(self, state, guard):
        """Persist evidence before any slow action. A failed pf write cannot revive a grant."""
        def same_path(origin):
            return (not self._config_error and self._cfg_stamp == self._config_stamp()
                    and not self.inspector().confirm_path(origin))

        result = self._direct.take(state.get("direct_check") or {}, same_path)
        if result is None or not self.direct_on(state):
            return False
        changed = self.merge_direct(state, result)
        if changed:
            state["rules_fp"] = None
        if state["direct_check"]["moved"]:
            guard["last_verified"] = 0
            if guard["lockdown"]:
                guard["manual_required"] = True
        snapshots.commit(state, guard, resampling=not self._fast_finding and domains.confirmed(state["direct_check"]))
        return True

    def direct_housekeeping(self, state, obs):
        if self.direct_on(state):
            self._direct.schedule(state.get("direct_check") or {}, obs, self.clock(),
                                  self._spawn, self.resolve_direct_hosts)

    def _isolation_dns_current(self, state, obs):
        """Bind recovery to the observed path, independently of why isolation began."""
        check = state.get("direct_check")
        if (not obs.get("proxy_up") or obs.get("path_changed") or
                (domains.confirmed(check) and not domains.recovered(check, obs))):
            domains.invalidate(state)
            self._direct.paused = True
            return False
        return not self._direct.pending and domains.recovered(check, obs)

    def _check_direct(self, state, guard, findings):
        if not self.direct_on(state):
            return
        check = state.get("direct_check") or {}
        if check.get("moved") and not any(f["key"] == "anthropic_moved" for f in findings):
            findings.append(events.finding("anthropic_moved", "Claude 主站解析到官方网段以外的地址"))
        if check.get("moved") and guard["lockdown"]:
            guard["manual_required"] = True

    # ------------------------------------------------------------------ config
    @staticmethod
    def _config_stamp():
        try:
            info = os.stat(paths.CONFIG)
        except OSError:
            return None
        return (info.st_mtime_ns, info.st_size, info.st_ino)

    def reload_config(self):
        """Pick up `whitelist add/remove` made by another process (the long-running daemon).

        An unreadable or invalid file keeps the configuration already in use.
        """
        stamp = self._config_stamp()
        if stamp is None and self._cfg_stamp is not None:
            self._config_error = "设置文件不可读，等待重新核验"
            self._cfg_stamp = None
            return False
        if stamp == self._cfg_stamp:
            return False
        try:
            cfg = config.load()
        except config.ConfigError as exc:
            self._config_error = "设置无效，保留原配置并暂停解锁"
            util.log("config.json 无效，继续使用原配置：%s" % exc, "watch")
            self._cfg_stamp = stamp
            return False
        self._cfg_stamp = stamp
        self.cfg = cfg
        self._quick_history.clear()
        self._config_error = None
        self.probes.cfg = cfg
        self.engine.cfg = cfg
        util.log("已重新读取配置（白名单 %d 项）" % len(cfg["whitelist"]), "watch")
        return True

    # ------------------------------------------------------------------ io
    def read_state(self):
        return snapshots.read()[0]

    def write_state(self, state):
        snapshots.commit(state, self.read_guard())

    def read_guard(self):
        return snapshots.read()[1]

    def write_guard(self, guard):
        state = self.read_state()
        if guard["lockdown"] and not state["claude_block"]:
            state.update(claude_block=True, rules_fp=None)
        snapshots.commit(state, guard)

    def read_token(self):
        try:
            with open(paths.TOKEN, "r", encoding="ascii") as stream:
                text = stream.read().strip()
        except OSError:
            return None
        return text if text.isdigit() else None

    def write_token(self, token):
        if token:
            util.write_text(paths.TOKEN, token + "\n", mode=0o600)

    def clear_token(self):
        for path in (paths.TOKEN, paths.ANCHOR_FILE):
            try:
                os.unlink(path)
            except OSError:
                pass

    def notify(self, title, message, key=None, every=300):
        if self._notifier:
            return self._notifier(title, message, key)
        try:
            return notify.send(self.probes, title, message, key=key, every=every)
        except Exception:
            return False

    def _claude_roots(self):
        roots = [a.rstrip("/") for a in self.cfg["claude_app_paths"]]
        home = getattr(self.probes, "user_home", lambda: None)()
        if home:
            roots += probes_mod.find_claude_apps(home)
        return roots

    def kill_claude(self):
        try:
            if self._killer:
                killed = self._killer()
            elif self.sessions.pending():
                killed = self.sessions.terminate()
            else:
                killed = self.engine.isolate_now()
        except Exception as exc:
            self._isolation_failures += 1
            if not self._process_error:
                util.log("进程隔离执行失败：%s" % exc, "enforcer")
            self._process_error = "进程隔离执行失败，等待重试"
            return 0
        failed = 0 if self._killer else self.engine.isolation_failures
        if failed:
            self._isolation_failures += 1
        self._process_error = "有 %d 个进程未能结束，等待重试" % failed if failed else None
        return killed

    def cleanup_claude(self):
        """Leftovers of a quit Claude Desktop (merged from ClaudeExitGuard). Never raises."""
        user = self.probes.console_user()
        result = self.engine.cleanup_step(user[1] if user else None)
        if not result:
            return None
        cleaned = [p["name"] for p in result["cleaned"]]
        failed = [p["name"] for p in result["failed"]]
        summary = "Claude 已退出，结束了 %d 个残留进程" % len(cleaned)
        if cleaned:
            summary += "：" + claude.summarize(cleaned)
        if failed:
            summary += "；%d 个未能结束：%s" % (len(failed), claude.summarize(failed))
        events.add("cleanup", summary, None, result)
        util.log(summary, "cleanup")
        self.notify("NetGuard：已清理 Claude 残留进程" if not failed else "NetGuard：有 Claude 残留进程未能结束",
                    summary[:180], key="cleanup", every=5)
        return result

    def enforcer_loop(self, stop, wait=None):
        """Dedicated thread: the only place that scans for Claude processes.

        Recheck stopped trees or enforce hard isolation independently of a
        tick (whose exit probes can take seconds), so relaunches are checked within
        about a quarter of a second. Otherwise it cleans up after a quit Claude Desktop.
        """
        wait = wait or stop.wait
        blocked = False
        reported_stall = False
        while not stop.is_set():
            try:
                try:
                    state, guard = snapshots.read()
                    stalled = policy.stalled(state, guard, self.clock())
                    blocked = state["claude_block"] or stalled or state.get("session_hold") or self.sessions.pending()
                    if stalled and not reported_stall:
                        message = "有效核验已过期或复核超过时限，暂时限制 Claude 进程，等待重新核验"
                        events.add("guard_stalled", message, [events.finding("unverified", message)])
                    reported_stall = stalled
                except snapshots.SnapshotError:
                    # Keep enforcing a previously confirmed isolation. An
                    # unreadable file on its own never authorizes ending apps.
                    if self.sessions.pending():
                        blocked = True
                    if not blocked:
                        wait(CLEANUP_EVERY)
                        continue
                if blocked:
                    if self._killer is None:
                        self.sessions.enforce()
                    else:
                        self._enforce_block()
                else:
                    self.cleanup_claude()
            except Exception as exc:
                util.log("Claude 进程检查出错：%s" % exc, "enforcer")
            wait(ENFORCE_ISOLATED if blocked else CLEANUP_EVERY)

    def start_enforcer(self):
        import threading
        stop = threading.Event()
        thread = threading.Thread(target=self.enforcer_loop, args=(stop,), name="netguard-enforcer", daemon=True)
        thread.start()
        return stop, thread

    # ------------------------------------------------------------------ pf
    @staticmethod
    def direct_on(state):
        return policy.direct_on(state)

    @staticmethod
    def direct_block(state):
        return sorted((state.get("direct_block") or {}).keys())

    def integrity(self, state, fp=None):
        direct = bool(state.get("direct"))
        extra = {"strict": strict.rules(state, self.clock()) or "off"} if "strict" in state or strict.required() else {}
        result = self.pf.integrity(state.get("rules_fp") if fp is None else fp, direct=direct,
                                   direct_block=self.direct_block(state) if direct else None,
                                   isolate=bool(state["claude_block"]), addresses=state.get("iso_addresses"), **extra)
        if state["claude_block"] and state.get("iso_unverified"):
            result.update(complete=False, resolution_failed=True)
        return result

    def apply_rules(self, core_gid, state=None):
        state = state if state is not None else self.read_state()
        fence = strict.rules(state, self.clock())
        text = pfrules.render(self.cfg, 0, core_gid, dns_block=bool(state.get("dns_block")),
                              isolate=bool(state.get("claude_block")), direct=bool(state.get("direct")),
                              direct_block=self.direct_block(state), strict=fence)
        text = pfrules.with_retired(text, state.get("retired_tcp", []))
        with strict.pf_lock():
            if fence != strict.rules(state, self.clock()):
                raise strict.Refused("高级防护在规则切换前发生变化")
            self.pf.load(text)
            if fence:
                self.pf.revoke_strict_states()
        if state.get("direct"):
            self.pf.set_direct_table(self.direct_block(state))  # a reload does not reset the table
        # Never persist a replayable permit or the first-hop addresses here.
        saved = (pfrules.render(self.cfg, 0, core_gid, strict={"mode": "blocked"})
                 if fence else text)
        util.write_text(paths.ANCHOR_FILE, saved, mode=0o644)
        token = self.pf.acquire_token(self.read_token())
        self.write_token(token)
        if state.get("claude_block"):
            if fence and fence["mode"] == "blocked":
                if state.get("iso_addresses"):
                    self.pf.set_claude_table(state["iso_addresses"])
            else:
                self.fill_claude_table(state, reloaded=True)
        else:
            state.pop("iso_addresses", None)
            state.pop("iso_unverified", None)
            state.pop("iso_tun", None)
            state.pop("iso_identity", None)
            state.pop("iso_binding", None)
            self.pf.drop_claude_table()
            self._claude_table = {"at": 0, "count": None}
        actual = self.pf.anchor_rules()
        pfrules.verify_retired(actual, state.get("retired_tcp", []))
        fp = pfrules.fingerprint(actual)
        # An acknowledgement from pfctl is insufficient. Read back the actual
        # mode and both tables. A missing isolated table is retried separately.
        check = self.integrity(state, fp)
        if fence and (not check["main_anchor_ref"] or self.pf.foreign_permits(strict=True)):
            raise pfrules.PFError("高级防护主规则引用缺失或存在额外许可")
        if not check["rules_match"] or check.get("read_error") or not check["pf_enabled"] or not self.token_live():
            raise pfrules.PFError("规则加载后未能确认防火墙模式、地址表或启用引用")
        return fp

    def fill_claude_table(self, state, reloaded=False):
        """Partial answers may extend the deny set, never shrink or verify it."""
        from .isolation_dns import inventory
        self._claude_table = {"at": self.clock(), "count": None, "verified": False}
        previous = set(state.get("iso_addresses") or [])
        state["iso_unverified"] = True
        try:
            # Re-establish the last known restrictions before waiting for DNS.
            if reloaded and previous:
                self.pf.set_claude_table(sorted(previous))
            tun = self.probes.tun_interface()
            if not tun or self.probes.route_interface() != tun:
                return
            identity = self.inspector().identity()
            binding = self.probes.tun_binding(tun)
            if not binding:
                return

            def unchanged():
                return (self.probes.tun_interface() == tun and self.probes.route_interface() == tun
                        and self.probes.tun_binding(tun) == binding and self.inspector().identity() == identity)

            records = self.probes.isolation_records(claude.DOMAINS, tun)
            if not unchanged():
                return
            answers, missing = inventory(claude.DOMAINS, records)
            desired = previous | answers if missing else answers
            self._claude_table["missing"] = missing
            try:
                if desired != previous:
                    state["iso_addresses"] = sorted(desired)
                    self.pf.set_claude_table(state["iso_addresses"])
                actual = set(self.pf.table_addresses())
                self._claude_table["count"] = len(actual)
                if desired and not missing and actual == desired and unchanged():
                    state.update(iso_tun=tun, iso_identity=identity, iso_binding=binding, iso_unverified=False)
                    self._claude_table["verified"] = True
            finally:
                # Do not retire a deny if the path changed during pf I/O, or if
                # readback failed. Keep the union on disk even if pf remains down.
                if state["iso_unverified"] and previous - desired:
                    state["iso_addresses"] = sorted(previous | desired)
                    self.pf.set_claude_table(state["iso_addresses"])
        except Exception as exc:
            util.log("隔离地址表更新失败（%s）" % type(exc).__name__, "watch")

    def claude_table_note(self):
        count = self._claude_table["count"]
        missing = self._claude_table.get("missing")
        if missing:
            return "，%d 项域名记录未核实，保留已知拦截地址" % len(missing)
        if count is None:
            return ""
        if self._claude_table.get("verified"):
            return "；TUN 内同时拒绝 Claude 域名的 %d 个代理地址" % count
        return "，隔离地址表未核实"

    def _require_admin_mode(self, state=None, *, release=False):
        """Re-evaluate *under StateLock* after queuing and before any relaxation.

        Even a live pause keeps the base policy immutable. Its only exception
        is the existing checked, explicit release of Claude isolation.
        """
        if state is None:
            state = self.read_state()
        mode = strict.mode(state)
        if mode == "off":
            return
        if release and mode == "paused":
            now = self.clock()
            if strict.current(state["strict"], now) and strict.alive(now):
                return
        raise UserError("高级防护未关闭，无法更改基础保护。仅在有效暂停期间可核验解除 Claude 锁定。")

    def remove_rules(self, *, recovery=False):
        try:
            self._require_admin_mode()
        except snapshots.SnapshotError:
            # Preserve legacy offline recovery for corrupt snapshots only
            # where neither disk nor the kernel indicates strict operation.
            raw = util.read_json(paths.STATE)
            if (not recovery or any(os.path.lexists(strict.path(name)) for name in ("target", "required", "fault"))
                    or (isinstance(raw, dict) and "strict" in raw)):
                raise UserError("保护记录损坏，无法排除高级防护，保留规则。") from None
            try:
                if "ng_strict_" in self.pf.anchor_rules():
                    raise UserError("检测到高级防护规则，保留阻断。")
            except pfrules.PFError:
                raise UserError("无法确认现有规则，保留阻断。") from None
        self.pf.flush()
        self.pf.drop_claude_table()
        self.pf.drop_direct_table()
        self._claude_table = {"at": 0, "count": None}
        self.pf.release_token(self.read_token())
        self.clear_token()

    def token_live(self):
        token = self.read_token()
        try:
            return pfrules.token_in_references(token, self.pf.references())
        except pfrules.PFError:
            return False

    def ensure_rules(self, state):
        """Reconcile the desired policy with pf. Never rewrite the main ruleset."""
        integ = self.integrity(state)
        integ["token_live"] = self.token_live()
        if integ.get("read_error"):
            return integ
        try:
            if integ["rules_match"] and integ["pf_enabled"] and integ["token_live"]:
                if state["claude_block"] and (not integ.get("table_match") or state.get("iso_unverified") or
                        state.get("iso_tun") != self.probes.tun_interface() or
                        state.get("iso_identity") != self.inspector().identity() or
                        state.get("iso_binding") != self.probes.tun_binding(state.get("iso_tun")) or
                        not 0 <= self.clock() - self._claude_table["at"] < CLAUDE_TABLE_EVERY):
                    previous = dict(state)
                    self.fill_claude_table(state, reloaded=not integ.get("table_match"))
                    # Do not invalidate a live auto-review with our own
                    # identical DNS refresh. A real change still cancels it.
                    if state != previous or not integ["complete"] or not state.get("session_hold"):
                        self.write_state(state)
                    integ = self.integrity(state)
                    integ["token_live"] = self.token_live()
                return integ
            if not state.get("core_gid"):
                integ["error"] = "缺少已授权代理身份，无法修复规则"
                return integ
            self.refresh_rules(state)
            integ = self.integrity(state)
            integ["token_live"] = self.token_live()
            if integ["complete"] and integ["token_live"]:
                events.add("rules_restored", "已恢复并核对断网保护规则")
        except (pfrules.PFError, OSError) as exc:
            integ.update(complete=False, error=str(exc))
        return integ

    def refresh_rules(self, state):
        """Reload after claude_block/dns_block changed (Anthropic isolation, DNS mode)."""
        if state.get("killswitch") and state.get("core_gid"):
            state["rules_fp"] = self.apply_rules(state["core_gid"], state)
        self.write_state(state)

    def rollback(self, state, prev, reason):
        state["dns_block"] = bool(prev.get("dns_block"))
        state["direct"] = bool(prev.get("direct"))
        for name in ("direct_block", "direct_check"):
            if name in prev:
                state[name] = prev[name]
        if prev.get("killswitch") and prev.get("core_gid"):
            state["rules_fp"] = self.apply_rules(prev["core_gid"], state)
        else:
            self.remove_rules()
            state["rules_fp"] = None
        state["killswitch"] = bool(prev.get("killswitch"))
        state["core_gid"] = prev.get("core_gid")
        state["pending"] = None
        self.write_state(state)
        events.add("rollback", reason, [events.finding("killswitch", reason)])
        util.log("rollback: " + reason)

    def handle_pending(self, state):
        # Called with the state lock held. `enable` keeps the lock for its whole run, so a
        # pending change seen here belongs to an `enable` that died: roll it back now.
        pending = state.get("pending")
        if not pending:
            return False
        self.rollback(state, pending.get("prev") or {}, "开启断网保护的操作未在时限内完成自检，已自动恢复到操作前的状态")
        return True

    # ------------------------------------------------------------------ observation
    def checks_ordinary_exit(self):
        return policy.check_ordinary(self.cfg)

    def inspector(self):
        return Inspector(self.cfg, self.probes, self.pf, self.clock)

    def observe(self, state, integ=None, require=False, on_mismatch=None, **bound):
        return self.inspector().observe(state, integ, require, on_mismatch=on_mismatch, **bound)

    def _confirm_outage(self, state, obs, findings, just_restricted=False):
        """A tunnel can disappear during HTTPS, after the initial route read."""
        if (not self.direct_on(state) or (state["claude_block"] and not just_restricted)
                or not obs.get("path_changed") or not obs.get("proxy_up")
                or not any(f["key"] == "tun" for f in findings)):
            return False
        tun = self.probes.tun_interface()
        route = self.probes.route_interface()
        if tun and route == tun:
            return False  # A new or restored path needs its own proof.
        # Keep every veto, including a wrong exit seen before the loss.
        obs.update(tun=tun, route=route, proxy_up=False, proxy_down_direct=True, tun_binding=None)
        findings.append(events.finding("proxy_down", "核验期间代理隧道路由断开，Claude 保持隔离"))
        return True

    def foreign_permits(self, direct=False, tunnel=None):
        return self.inspector().foreign_permits(direct, tunnel)

    def settle(self, findings):
        """claude_path counts only after it persists past ClaudeGuard's own 60 s self-repair."""
        now = self.clock()
        keys = set(x["key"] for x in findings)
        for key in list(self._first_seen):
            if key not in keys:
                del self._first_seen[key]
        for key in keys:
            if self._first_seen.setdefault(key, now) > now:
                # A persistent path fault must not gain a new repair window
                # on rollback, even if the clock is corrected on the next tick.
                self._first_seen[key] = now - CLAUDE_PATH_SETTLE
        return [x for x in findings
                if x["key"] != "claude_path" or now - self._first_seen[x["key"]] >= CLAUDE_PATH_SETTLE]

    def grace_info(self):
        now = self.clock()
        user = self.probes.console_user()
        if not user:
            return {"active": True, "until": now + GRACE_SECONDS, "anchor": int(now), "reason": "尚无用户登录"}
        anchors = [float(self.resume_at), float(self.probes.boot_time() or 0), float(self.probes.wake_time() or 0)]
        login = self.probes.login_time(user[1])
        if login:
            anchors.append(float(login))
        # A timestamp from before a clock rollback may now be in the future.
        # Ignore it without masking a legitimate recent login or wake.
        anchor = max((at for at in anchors if 0 < at <= now), default=0)
        return {"active": anchor > 0 and now - anchor < GRACE_SECONDS,
                "until": anchor + GRACE_SECONDS if anchor else 0,
                "anchor": int(anchor), "reason": "开机 / 登录 / 唤醒"}

    # ------------------------------------------------------------------ watch
    def dns_safety_valve(self, state, obs):
        """With block_lan_dns "auto", never leave the Mac without DNS (the previous failure mode).

        If the router DNS is blocked, the proxy is healthy and DNS no longer resolves (for example
        after joining another Wi-Fi), LAN DNS is reopened, which leaks only queried names to the
        router, never the real IP to Anthropic. Recorded and notified; `enable` tries strict again.
        """
        if strict.required():
            return False
        if not (state.get("killswitch") and state.get("dns_block") and self.cfg["block_lan_dns"] == "auto"):
            return False
        core = obs.get("core") or {}
        if not (core.get("privileged") and obs.get("tun")):
            return False
        if self.probes.dns_reachable() or self.probes.dns_reachable():
            return False
        state["dns_block"] = False
        self.refresh_rules(state)
        events.add("dns_relaxed", "系统 DNS 指向局域网路由器，拦截它会导致无法解析：已改为放行局域网 DNS"
                                  "（只向路由器暴露查询的域名，不泄露真实 IP）")
        self.notify("NetGuard：已放行局域网 DNS", "当前网络的 DNS 是路由器，为保证能上网已放行；重新开启断网保护时会再尝试拦截。",
                    key="dns-relaxed", every=3600)
        return True

    def track_flclash(self, state, obs):
        """Remember the FlClash version whose core was authorized; say so when an update undid it."""
        version = obs.get("flclash_version")
        if (obs.get("core") or {}).get("privileged") and version and \
                state.get("flclash_authorized_version") != version:
            state["flclash_authorized_version"] = version
            self.write_state(state)
        if obs.get("flclash_reauth"):
            self.notify("NetGuard：FlClash 更新后需要重新授权",
                        "FlClash 已更新到 %s，内核的 TUN 授权随更新失效。请打开 FlClash，重新开启 TUN 并输入密码。" % version,
                        key="flclash-reauth", every=3600)

    def check_exemption(self, state, obs):
        # In direct mode there is no default block, hence no proxy-core exemption to share.
        if not state.get("killswitch") or not state.get("core_gid") or state.get("direct"):
            return
        now = self.clock()
        if 0 <= now - self._last_exempt_check < EXEMPT_CHECK_EVERY:
            obs["exempt_others"] = sorted(self._exempt_seen)
            return
        self._last_exempt_check = now
        try:
            names = set(self.probes.exemption_users(state["core_gid"], self.cfg["core_names"]))
        except Exception:
            names = set()
        new = names - self._exempt_seen
        self._exempt_seen = names
        obs["exempt_others"] = sorted(names)
        if new:
            events.add("exempt", "注意：%s 以 root 身份联网，与 FlClash 内核共用放行身份，可绕过断网保护直连"
                       % "、".join(sorted(new)), [events.finding("killswitch", "放行身份被其他程序使用")])
            self.notify("NetGuard：发现其他程序直连", "、".join(sorted(new)) + " 以 root 身份联网，可能使用真实 IP。",
                        key="exempt-" + ",".join(sorted(new)), every=3600)

    def tick(self):
        if (strict.required() or "strict" in self.read_state()) and strict.sample(self):
            self._fast_finding = self._timeout_recovery = None
            self._path_changed = False
            return self.read_guard()
        started = self.clock()
        with util.StateLock():
            self.reload_config()
            state, guard, issued = snapshots.read_with_grant()
            if strict.mode(state) not in ("off", "paused"):
                return guard  # a concurrent admin armed the gate
            was_waiting = bool(guard["observations"].get("continuity_pending"))
            if state.pop("timeout_review_until", None) is not None:
                # The lock owner never leaves a review outstanding between
                # ticks. A crash cannot reconstruct or extend this decision.
                if state["killswitch"] and guard["enabled"] and not state["claude_block"]:
                    self._fast_finding = events.finding("unverified", "上次出口复核中断，保持隔离")
                else:
                    snapshots.commit(state, guard)
            if guard.get("session_request") and (self._path_changed or self._fast_finding or issued
                                                 or not state.get("session_hold")):
                recovery.cancel(guard, "网络路径或保护条件已变化，请重新核验")
                self._timeout_recovery = None
                snapshots.commit(state, guard)
            retry = self._timeout_recovery
            if retry and (not self._recheck_current(retry) or not retry.isolated(state, guard)
                          or (retry.transfer and not retry.transfer.consistent(retry.exit_ip))
                          or issued or not self.integrity(state)["complete"] or not self.token_live()):
                self._timeout_recovery = None
                if state.get("session_hold") and not guard.get("session_request"):
                    guard["session_note"] = "自动复核已过期或原路径发生变化，请重新核验"
                    recovery.note(guard, "recheck_cancelled", guard["session_note"])
            quiet = self._quiet
            if quiet and (quiet.version != recheck.revision() or self._config_error or self._watch_error
                          or self._process_error or issued or self._cfg_stamp != self._config_stamp()
                          or not quiet.eligible(state, guard, self._cfg_stamp)):
                # Someone else wrote the state, or the lock is no longer pure silence.
                self._quiet = quiet = None
            candidate = (self._fast_finding or {}).get("timeout")
            # A continued review has already withheld its grant. Its own limits apply:
            # same path, same files, and never past the original proof.
            again = bool(candidate and self._fast_finding.get("again"))
            if candidate and (not self._recheck_current(candidate) or self._direct.pending
                              or (not again and (
                                  not candidate.within(self.clock(), 4) or not issued or issued != policy.flow_grant(
                                      state, guard, self.cfg, self._cfg_stamp, self.clock())))):
                candidate = None
            self.handle_pending(state)
            if self._path_changed:
                self._last_origin = self._silent_origin = None
                policy.invalidate_path(guard)
                if quiet:
                    quiet.unsettle()
                if self._direct.pending:
                    self._direct.paused = True
                snapshots.commit(state, guard, resampling=not self._fast_finding and not self._config_error)
                self._path_changed = False
            self._consume_direct(state, guard)
            urgent = [self._fast_finding] if self._fast_finding else []
            self._check_direct(state, guard, urgent)
            if urgent and guard["enabled"] and not state["claude_block"]:
                if len(urgent) != 1 or urgent[0]["key"] != "unverified":
                    candidate = None
                silent = False
                # A late quick check used to skip the review. With the exit policy
                # there is nothing to resume, so it gets the same bounded review.
                late = bool(candidate and candidate.held and candidate.deadline_evidence
                            and candidate.transfer is None and session_hold.exit_mode(self, state))
                if (candidate and (not candidate.held or late) and (candidate.transfer is None or (
                        "strict" not in state and not state.get("direct") and self.cfg["proxy_down"] == "block"
                        and candidate.transfer.consistent(candidate.exit_ip, session=True)))
                        and self.cfg["require_global_mode"] and not self.cfg["require_claudeguard"]):
                    action = self._review_timeout(state, guard, candidate, urgent, again=again)
                    if action == "verified":
                        self._fast_finding = None
                        return guard
                    if action in ("peer", "notice"):
                        # Release the lock between rounds: the user's commands and
                        # the watchdog must never wait for a whole series.
                        snapshots.commit(state, guard)
                        candidate = copy.copy(candidate)
                        candidate.version = recheck.revision()
                        if action == "peer":
                            candidate.started, candidate.timer = self.clock(), util.elapsed()
                        self._fast_finding = dict(self._fast_finding, timeout=candidate, again=True)
                        return guard
                    silent = action in ("timeout", "silent")
                    if action != "timeout":
                        candidate = None
                if candidate and self.direct_on(state):
                    domains.invalidate(state)
                    self._direct.paused = True
                guard.update(last_check=int(self.clock()), last_findings=[x["text"] for x in urgent],
                             observations={}, last_verified=0)
                complete = self._lock(state, guard, urgent, check_base=bool(candidate), silent=silent)
                self._fast_finding = None
                if (complete and candidate and candidate.isolated(state, guard)
                        and (not candidate.held or state.get("session_hold")
                             or (session_hold.exit_mode(self, state) and self.sessions.exited()))
                        and (not candidate.transfer or candidate.transfer.consistent(candidate.exit_ip))):
                    candidate.version = recheck.revision()
                    bound = dict(identity=state.get("iso_identity"), tun=state.get("iso_tun"),
                                 route=state.get("iso_tun"), tun_binding=state.get("iso_binding"),
                                 policy_key=policy.config_key(self.cfg))
                    if self._recheck_current(candidate) and candidate.same_path(bound):
                        self._timeout_recovery = candidate
                return guard
            self._fast_finding = None
            integ = self.ensure_rules(state) if state["killswitch"] else None
            self.sessions.validate(state, guard, integ)
            if state.get("session_hold"):
                with self.sessions.lock:
                    req = guard.get("session_request")
                    if self.sessions.repaired_at:
                        # A watchdog may have already repaired and confirmed
                        # every stop *before* the user started a new review.
                        # No older or automatic consent survives repair.
                        self._timeout_recovery = None
                        if not (recovery.current(self, state, guard, req) and not req["auto"]):
                            guard["manual_required"] = True
                            recovery.cancel(guard, "暂停名单已复原，请重新核验")
                            req = None
                            snapshots.commit(state, guard)
                        self.sessions.repaired_at = 0.0
                if req and recovery.progress(self, state, guard, req):
                    return guard
                self.sessions.refresh_wait(state, guard)
            prefer_session = (continuity.eligible(state, guard, self.cfg)
                              and not self._config_error and not self._timeout_recovery)

            # A later probe or helper inventory can block or throw. A definite
            # veto must already be durable, even during an otherwise fresh grant.
            # Only this routine check holds StateLock and can supply the hook.
            def veto(finding, sample):
                guard.update(last_check=int(self.clock()), last_findings=[finding["text"]],
                             observations=dict(sample), duration=round(self.clock() - started, 1))
                self._lock(state, guard, [finding])

            report = (veto if guard["enabled"] and not guard["lockdown"] and not state["claude_block"]
                      and not state["pending"] and "strict" not in state and not self._timeout_recovery else None)
            if self._timeout_recovery:
                findings, obs = self.observe(state, integ, require=True)
            elif prefer_session:
                findings, obs = self.inspector().observe(state, integ, continuity=True, on_mismatch=report)
            else:
                # Claude's processes end when the last proof does. Return by then, so
                # that the network is cut in the same moment and not seconds later.
                left = guard["last_verified"] + policy.EXIT_TTL - self.clock()
                bound = {"limit": max(2, left)} if report and guard["last_verified"] and left < 8 else {}
                findings, obs = self.observe(state, integ, False, report, **bound)
            restricted = report is not None and state["claude_block"]
            # Preserve evidence of a simultaneous tunnel outage even if the
            # first finding already isolated the client during this sample.
            self._confirm_outage(state, obs, findings, restricted)
            self._watch_error = None
            guard["check_error"] = self._config_error
            # Do not wait for background DNS or extra I/O to act on a bad exit.
            if not any(f["key"] in policy.IMMEDIATE for f in findings):
                if self.dns_safety_valve(state, obs):
                    integ = self.ensure_rules(state)
                    obs["integrity"] = integ
                self.track_flclash(state, obs)
                self.check_exemption(state, obs)
            if self.direct_on(state) and state["claude_block"]:
                self._isolation_dns_current(state, obs)
            if prefer_session and not findings and obs.get("claude_egress_ok"):
                # A successful HTTPS response on a replacement tunnel cannot
                # promote the previous tunnel's DNS evidence into a new grant.
                check = state.get("direct_check") or {}
                if not check.get("path_key") or check["path_key"] != domains.path_key(obs):
                    domains.invalidate(state)
                    self._direct.paused = True
            self.direct_housekeeping(state, obs)
            obs["dns_block"] = bool(state.get("dns_block"))
            if self._consume_direct(state, guard):
                self._check_direct(state, guard, findings)
                if not any(f["key"] in policy.IMMEDIATE for f in findings):
                    integ = self.ensure_rules(state)
                    obs["integrity"] = integ
                    if not integ["complete"] or not integ.get("token_live"):
                        findings.append(events.finding("killswitch", "后台地址表未能完成核验"))
            if (prefer_session and self._direct.pending
                    and (was_waiting or guard.get("watchdog_verified"))):
                obs["dns_pending"] = True
            if restricted:
                # Keep all additional findings. Do not issue a second trigger,
                # reuse the pre-isolation integrity result or reach a grant path.
                if state["killswitch"]:
                    obs["integrity"] = dict(self.integrity(state), token_live=self.token_live())
                obs.pop("watch_stamp", None)
                self._lock_reasons(guard, findings)
                guard.update(observations=obs, last_findings=guard["reasons"])
                snapshots.commit(state, guard)
                return guard
            if prefer_session and continuity.missing(state, obs) and not findings:
                # Re-read local enforcement after blocking I/O. A missed exit
                # never excuses a missing tunnel, changed identity or broken pf.
                integ = self.integrity(state)
                integ["token_live"] = self.token_live()
                obs["integrity"] = integ
                findings.extend(self.inspector().confirm_path(obs))
                self._confirm_outage(state, obs, findings)
                if (self._cfg_stamp and self._config_stamp() == self._cfg_stamp
                        and not self._watch_error
                        and continuity.eligible(state, guard, self.cfg)
                        and continuity.defer(state, guard, obs, findings, started, self.clock())):
                    snapshots.commit(state, guard)
                    if not was_waiting:
                        events.add("suspect", "Claude 出口或主站解析暂未确认，保留桌面会话，暂停通过 NetGuard 启动")
                    return guard
                if not findings:
                    findings.append(events.finding("unverified", "出口未确认，当前路径或保护状态不满足保留条件"))
            if (guard["enabled"] and not state["claude_block"]
                    and any(f["key"] in policy.IMMEDIATE for f in findings)):
                guard.update(last_check=int(self.clock()), last_findings=[x["text"] for x in findings],
                             observations=obs, duration=round(self.clock() - started, 1))
                self._lock(state, guard, findings)
                return guard
            policy.record_sample(state, guard, self.cfg, obs, findings, started, self.clock())
            # A routine full inspection can miss its response while the old
            # deadline is still live. Do not send a veto-only probe against
            # a missing baseline. Spend the next slot on a full inspection.
            if (issued and not findings and not obs.get("claude_egress")
                    and state["killswitch"] and guard["enabled"] and not state["claude_block"]
                    and "strict" not in state and not self.direct_on(state)
                    and self.cfg["proxy_down"] == "block" and not self.checks_ordinary_exit()
                    and not self.cfg["require_claudeguard"] and self.cfg["require_global_mode"]
                    and policy.fresh(guard["last_verified"], self.clock())):
                self._resample = True
            # Never let settling, grace or a later good probe hide a new risk.
            retry = self._timeout_recovery
            if retry:
                if (any(f["key"] != "unverified" for f in findings)
                        or not retry.same_path(obs) or not retry.isolated(state, guard)):
                    self._timeout_recovery = None
                elif findings:
                    retry.first = None
            if guard["lockdown"] and (state.get("session_hold") or session_hold.exit_mode(self, state)):
                recovery.risk(self, guard, findings)
            findings = self.settle(findings)
            grace = self.grace_info()
            guard["grace_until"] = int(grace["until"]) if grace["active"] else 0
            if state["killswitch"] and not state.get("direct") and not grace["active"] and \
                    any(x["key"] in ("core", "tun") for x in findings):
                self.notify("NetGuard：代理未就绪，已阻断直连",
                            "现在只能访问局域网。请打开 FlClash 并开启 TUN；急救见“NetGuard 紧急恢复”。",
                            key="proxy-down", every=600)
            if not guard["enabled"]:
                policy.advance(guard, [])
                snapshots.commit(state, guard)
                return guard
            if guard["lockdown"]:
                if any(item["key"] in policy.MANUAL for item in findings):
                    guard["manual_required"] = True
                if self._quiet and self._quiet.moved(obs):
                    self._quiet = None
                if not guard["manual_required"] and not findings:
                    if self._timeout_recovery:
                        if self._try_timeout_release(state, guard, obs):
                            return guard
                    elif self._quiet and self._try_quiet_release(state, guard, obs):
                        return guard
                    elif self.shutdown_artifact(guard):
                        if self.try_boot_release(state, guard):
                            return guard
                    elif (self.proxy_down_artifact(state, guard) and obs.get("proxy_up")
                          and domains.recovered(state.get("direct_check"), obs) and not self._direct.pending):
                        if self.try_boot_release(state, guard, "代理已恢复，完整核验通过，自动解除隔离"):
                            self.notify("NetGuard：代理已恢复", "全部检查通过，Claude 可以使用了。",
                                        key="proxy-back", every=5)
                            return guard
                elif self._quiet:
                    self._quiet.first = None
                snapshots.commit(state, guard)
                if self._timeout_recovery:
                    self._timeout_recovery.version = recheck.revision()
                if self._quiet:
                    self._quiet.version = recheck.revision()
                return guard
            if grace["active"]:
                deferred = [x for x in findings if events.RISK.get(x["key"], ("高",))[0] != "高"]
                if deferred and float(guard["grace_noted"]) != float(grace["anchor"]):
                    left = int(grace["until"] - self.clock())
                    events.add("grace", "宽限期内（%s，还剩约 %d 秒）：中危异常暂不锁定，高危异常照常锁定"
                               % (grace["reason"], left), deferred)
                    guard["grace_noted"] = grace["anchor"]
                findings = [x for x in findings if x not in deferred]
            if not findings and guard["bad_streak"]:
                events.add("recovered", "异常在确认前已恢复，未触发保护")
            if policy.advance(guard, findings) and not state["claude_block"]:
                expired = session_hold.expired_candidate(self, state, guard, obs, findings)
                silent = session_hold.expired_silence(self, state, guard, obs, findings)
                if (self._lock(state, guard, findings, check_base=bool(expired), silent=silent)
                        and expired and expired.isolated(state, guard)
                        and (state.get("session_hold") or
                             (session_hold.exit_mode(self, state) and self.sessions.exited()))):
                    expired.version = recheck.revision()
                    if self._recheck_current(expired):
                        self._timeout_recovery = expired
            else:
                if guard["bad_streak"] == 1 and not state["claude_block"]:
                    events.add("suspect", "发现异常，等待同类异常再次确认", findings)
                if self._publish_decision(state, guard) and was_waiting:
                    events.add("recovered", "Claude 出口和防护已重新核验，可通过 NetGuard 启动")
            return guard

    def _publish_decision(self, state, guard, *, review=None, previous_strict=None, retirement=None):
        """Recheck the live path after bookkeeping, at the single grant writer."""
        now = self.clock()
        obs = guard["observations"]
        grant = policy.flow_grant(state, guard, self.cfg, self._cfg_stamp, now)
        if previous_strict is not None and not grant:
            # A rejected renewal must not supersede the generation being revoked.
            return False
        if grant:
            changed = self.inspector().confirm_path(obs)
            pinned = enrolled_exit(self.cfg, state)
            if ((pinned is not None or obs.get("claude_pinned"))
                    and (not pinned or obs.get("claude_egress") != pinned)):
                changed.append(events.finding("exit_changed", "发布前未能确认 Claude 原登记出口"))
            elif pinned:
                state["claude_pin_required"] = True
            if self._config_stamp() != self._cfg_stamp or not policy.fresh(obs["checked_at"], self.clock()):
                changed.append(events.finding("unverified", "设置变化或出口核验过期"))
            if review and (changed or not review.valid() or review.remaining() <= 0):
                return False
            if changed:
                if "strict" in state and state["strict"].get("mode") == "active":
                    return False
                if not self._confirm_outage(state, obs, changed):
                    changed.append(events.finding("unverified", "发布前核验失效"))
                guard.update(last_verified=0, last_findings=[x["text"] for x in changed])
                self._lock(state, guard, changed)
                return
        if self._consume_direct(state, guard):
            # DNS completed during final validation. Never publish an older decision.
            findings = []
            self._check_direct(state, guard, findings)
            if findings:
                guard["last_findings"] = [x["text"] for x in findings]
                self._lock(state, guard, findings)
            else:
                self._resample = True
            return
        if grant and "strict" in state:
            rec = state["strict"]
            if (strict.mode(state) not in ("active", "paused") or not strict.alive(self.clock())
                    or not strict.current(rec, self.clock())
                    or (previous_strict is not None and not strict.current(previous_strict, self.clock()))
                    or grant != policy.flow_grant(state, guard, self.cfg, self._cfg_stamp, self.clock())):
                return False
        published = self.sessions.publish(state, guard, grant, retirement=retirement)
        if published and session_hold.supported(self, state) and obs.get("claude_egress") == strict.target(self.cfg):
            self._last_origin = (domains.path_key(obs), guard["last_verified"], self._cfg_stamp, guard["triggers"])
            self._silent_origin = self._last_origin
        elif (published or guard["last_findings"] or guard["check_error"]
              or not getattr(self.probes, "empty_trace_timeout", False)):
            self._last_origin = None
        return published

    def _review_timeout(self, state, guard, candidate, urgent, *, again=False):
        """Only a previously authorized, unchanged path may avoid a destructive lock.

        StateLock remains held. Revoke the grant before more I/O, and leave
        the original firewall up. This does not firewall an existing Desktop
        connection. An interrupted review must never be replayed on restart.
        """
        previous = guard["observations"]
        tun = previous.get("tun")
        last_integrity = 0

        def reject(message, code="unverified"):
            urgent[:] = [events.finding(code, message)]
            return "invalid"

        def valid():
            nonlocal last_integrity
            if retry_empty and strict.target(self.cfg) != candidate.exit_ip:
                reject("复核期间登记出口发生变化", "exit_changed")
                return False
            if (self._direct.pending or not self._recheck_current(candidate)
                    or not policy.fresh(guard["last_verified"], self.clock())):
                reject("出口复核期间配置、解析或授权变化")
                return False
            if self._route_events and self._route_events.wait(.001):
                # The system reports many changes that do not touch this path.
                # Prove it locally. Either way this round's answers are void.
                if self.inspector().confirm_path(dict(previous)):
                    self._path_changed = True
                    reject("出口复核期间线路确有变化，保持隔离")
                    return False
                review.noticed = True
                return False
            if time.monotonic() - last_integrity >= 1:
                if not self.integrity(state)["complete"] or not self.token_live():
                    reject("出口复核期间断网保护失效", "killswitch")
                    return False
                last_integrity = time.monotonic()
            if self.inspector().confirm_path(dict(previous)):
                reject("出口复核期间代理身份或隧道发生变化")
                return False
            return True

        def stopped():
            # An unchanged path gets a new round inside the SAME time limit.
            if not review.noticed:
                return "invalid"
            if review.remaining() >= 1.5:
                return "notice"
            reject("出口复核期间反复收到网络变动通知，未能完成核验")
            return "silent"

        retry_empty = session_hold.supported(self, state) and strict.target(self.cfg) == candidate.exit_ip
        review = recheck.SessionReview(candidate, guard["last_verified"], self.clock,
                                      self.probes, self.cfg, valid, retry_empty=retry_empty)
        if again and review.remaining() < 1:
            reject("claude.ai 持续没有回应，上次核验即将过期")
            return "silent"
        if (review.remaining() < 1 or not tun or (previous.get("flclash") or {}).get("mode") != "global"
                or not candidate.same_path(previous)):
            return "invalid"
        row = self._quick_history[-1]
        row["outcome"] = "reviewing"
        state["timeout_review_until"] = review.until
        reject("出口复核未按时完成，保持隔离")
        outcome = "unverified"
        try:
            snapshots.commit(state, guard)
            candidate.version = recheck.revision()
            status = self._publish()
            if (status.get("phase") != "unverified" or not status["active_killswitch"]
                    or status.get("flow_authorized")):
                return reject("出口复核前未确认防护状态")
            if not valid() and not review.noticed:
                return "invalid"
            review.noticed = False  # before the first request: nothing to discard yet
            if self.foreign_permits(direct=bool(state["direct"]), tunnel=tun):
                return reject("复核时发现可能绕过隔离的规则", "pf_bypass")
            findings, obs = self.inspector().observe(state, status["integrity"], require=True, review=review)
            sample = review.sample
            row["peer"] = ("silent" if not review.peer else
                           "matched" if review.peer == candidate.exit_ip else "differs")
            if row["peer"] == "differs":
                if config.ip_in_whitelist(review.peer, self.cfg["whitelist"]):
                    return reject("第二检测点发现出口与登记地址不一致", "exit_changed")
                return reject("第二检测点发现出口不在白名单", "egress_claude")
            if sample and sample.ip and sample.ip != candidate.exit_ip:
                if config.ip_in_whitelist(sample.ip, self.cfg["whitelist"]):
                    return reject("出口已切换到另一白名单地址，请核验新路径", "exit_changed")
                return reject("出口复核发现 Claude 出口不在白名单", "egress_claude")
            if self.direct_on(state) and (self.probes.tun_interface() != tun or self.probes.route_interface() != tun):
                urgent[:] = [events.finding("proxy_down", "出口复核期间代理隧道路由断开")]
                return "invalid"
            risks = [item for item in findings if item["key"] != "unverified"]
            if risks:
                urgent.extend(risks)
                return "invalid"
            if review.noticed:
                return stopped()
            if (not review.interrupted and sample and not sample.ip and not sample.changed
                    and (sample.timed_out or sample.reviewable) and row["peer"] == "matched"
                    and candidate.same_path(obs)
                    and self.clock() - guard["last_verified"] < policy.EXIT_TTL - 1.5):
                # Only claude.ai is silent. Keep asking, never beyond the proof
                # that was already running. The watchdog enforces that limit too.
                if not valid():
                    return stopped()
                if self.integrity(state)["complete"] and self.token_live():
                    return "peer"
                return reject("出口复核期间断网保护失效", "killswitch")
            if review.interrupted or not sample or sample.changed:
                if sample and sample.reason and sample.reason != "复核条件已变化":
                    # Probe reasons are fixed categories. Do not surface raw responses.
                    return reject("复核探测失败（%s），保持隔离" % sample.reason)
                return "invalid"
            if not candidate.same_path(obs):
                return reject("出口复核无法确认原路径，保持隔离")
            if not valid() or review.remaining() <= 0:
                return stopped()
            integ = self.integrity(state)
            integ["token_live"] = self.token_live()
            if not integ["complete"] or not integ["token_live"]:
                return reject("出口复核期间断网保护失效", "killswitch")
            if not valid() or review.remaining() <= 0:
                return stopped()
            if not sample.ip and sample.timed_out:
                message = ("快检中断，复核超时，未能确认 Claude 出口" if candidate.transfer else
                           "快检和复核均超时，未能确认 Claude 出口")
                urgent[:] = [events.finding("unverified", message)]
                return "timeout"
            if not sample.ip and sample.reviewable:
                reject("复核时检测连接仍中断，未能确认 Claude 出口")
                return "silent"
            if (findings or not policy.verified(obs, self.clock()) or obs.get("claude_egress") != candidate.exit_ip
                    or obs["checked_at"] < int(candidate.started) or self._direct.pending
                    or (self.direct_on(state) and not domains.recovered(state["direct_check"], obs))):
                return reject("出口复核未通过完整检查，保持隔离")
            obs.update(integrity=integ, dns_block=bool(state.get("dns_block")))
            # Use the full sample and the regular grant writer, never
            # restore the previous grant or treat the fast trace as one.
            state.pop("timeout_review_until")
            proposed = dict(guard)
            policy.record_sample(state, proposed, self.cfg, obs, findings, candidate.started, self.clock())
            if findings or not policy.flow_grant(state, proposed, self.cfg, self._cfg_stamp, self.clock()):
                return reject("出口复核未取得新授权，保持隔离")
            if not valid() or review.remaining() <= 0:
                return stopped()
            if not self._publish_decision(state, proposed, review=review):
                return stopped()
            guard.update(proposed)
            outcome = "reverified"
            self._last_fast = self.clock()
            cause = "检测连接中断" if candidate.transfer else "出口快检超时"
            events.add("recovered", cause + "，原出口和防护复核通过，未触发隔离")
            return "verified"
        except Exception as exc:
            util.log("出口复核失败（%s）" % type(exc).__name__, "watch")
            return reject("出口复核运行出错，保持隔离")
        finally:
            state.pop("timeout_review_until", None)
            row["outcome"] = outcome
            if row.get("peer"):
                # One line per review, without an address. This is how often the
                # second point can tell a silent claude.ai from a lost network.
                util.log("出口复核：第二检测点%s，%s" % (
                    {"matched": "确认登记出口", "silent": "没有回应", "differs": "地址不一致"}[row["peer"]],
                    "claude.ai 已恢复" if outcome == "reverified" else "claude.ai 未确认"), "review")
            row["review_ms"] = max(0, round((util.elapsed() - candidate.timer) * 1000))

    def _restrict(self, state, guard, *, check_base=False):
        # Commit the restrictive intent FIRST. Process enforcement must not wait
        # for DNS. A failed/crashed load leaves a repairable, invalid fingerprint.
        before = dict(state) if check_base else None
        state.update(claude_block=True, rules_fp=None)
        # A second fsync for the legacy guard copy must not delay signals.
        with snapshots.committed_restriction(state, guard):
            if state.get("session_hold") and self.sessions.stop():
                killed = 0
            else:
                killed = self.kill_claude()
        if before:
            # Never let the isolation reload hide a broken baseline. A failed
            # read cancels recovery only, it must not interrupt enforcement.
            try:
                if not self.integrity(before)["complete"] or not self.token_live():
                    self._isolation_failures += 1
            except Exception:
                self._isolation_failures += 1
        try:
            self.refresh_rules(state)
            complete = (state["killswitch"] and self.integrity(state)["complete"] and self.token_live())
        except (pfrules.PFError, OSError) as exc:
            util.log("隔离规则加载失败：%s" % exc, "watch")
            complete = False
        if state.get("session_hold"):
            safe = complete and self.sessions.cut(state)
            if not safe or self.sessions.broken:
                with self.sessions.lock:
                    self.sessions.fail(self.sessions.cut_stage or "未能确认防火墙与旧连接")
                    killed += self.kill_claude()
                    state.pop("session_hold", None)
                    guard["manual_required"] = True
                    snapshots.commit(state, guard)
                complete = False
        elif session_hold.exit_mode(self, state) and session_hold.supported(self, state):
            # An exited desktop does not revoke a browser's existing PF states.
            # Retain the same state-table barrier even without a pause journal.
            complete = complete and self.sessions.cut(state)
            if not complete:
                guard["manual_required"] = True
                snapshots.commit(state, guard)
        return killed, bool(complete)

    @staticmethod
    def _lock_reasons(guard, findings):
        if any(f["key"] in policy.MANUAL for f in findings):
            guard["manual_required"] = True
        guard.update(reasons=[f["text"] for f in findings], reason_codes=sorted({f["key"] for f in findings}))

    def _lock(self, state, guard, findings, *, check_base=False, silent=False):
        self._timeout_recovery = self._quiet = None
        if self.direct_on(state) and any(f["key"] == "proxy_down" for f in findings):
            # The fast veto can arrive before the resolver has seen the outage.
            self._direct.paused = True
            domains.invalidate(state)
        recovery.clear(guard)
        self._lock_reasons(guard, findings)
        guard.update(lockdown=True, since=int(self.clock()), triggers=guard["triggers"] + 1, last_verified=0)
        self._last_origin = self._silent_origin = None
        if ((not session_hold.exit_mode(self, state) or self.sessions.pending())
                and session_hold.supported(self, state) and not self.sessions.broken
                and guard["enabled"] and not guard["check_error"]
                and all(x["key"] in ("unverified", "egress_claude", "egress", "exit_changed") for x in findings)):
            state["session_hold"] = True
        else:
            state.pop("session_hold", None)
        if state.get("session_hold") and guard["manual_required"]:
            guard["session_risk"] = guard["reason_codes"]
        killed, complete = self._restrict(state, guard, check_base=check_base)
        if (silent and complete and not self._process_error and session_hold.exit_mode(self, state)
                and session_hold.supported(self, state)):
            now = util.elapsed()
            self._quiet = recheck.QuietRecovery(
                guard["triggers"], strict.target(self.cfg),
                (state.get("iso_identity"), state.get("iso_tun"), state.get("iso_binding")),
                self._cfg_stamp, recheck.revision(), self.clock(), now,
                slow=self._quiet_last is not None and 0 <= now - self._quiet_last <= recheck.QUIET_REPEAT)
        result = "隔离规则已核对" if complete else "网络隔离未完整核验，保留进程限制"
        if self._process_error:
            result += "，" + self._process_error
        detail = {"killed": killed, "isolated": complete, "incident": guard["triggers"]}
        if state.get("session_hold"):
            detail["paused"] = self.sessions.count
            result += "，已暂停 %d 个 Claude 相关进程，恢复授权前不会唤醒" % detail["paused"]
        else:
            result += "，已向 %d 个 Claude 进程发送终止信号" % killed
        summary = "已触发保护：" + result + self.claude_table_note()
        events.add("trigger", summary, findings, detail)
        util.log(summary, "watch")
        self.notify("NetGuard 已锁定 Claude", "；".join(guard["reasons"])[:180] + "。" + result,
                    key="trigger", every=60)
        return complete and not self._process_error

    def _record_failure(self, exc):
        # Never publish a fresh success after an exception in a probe or tick.
        self._timeout_recovery = None
        self._watch_error = "后台检查失败（%s），等待重新核验" % type(exc).__name__
        util.log(self._watch_error, "watch")
        item = events.finding("unverified", self._watch_error)
        events.add("guard_error", self._watch_error, [item])
        with util.StateLock():
            state, guard = snapshots.read()
            guard.update(check_error=self._watch_error, observations={}, last_findings=[item["text"]])
            if guard.get("session_request"):
                recovery.cancel(guard, "后台检查中断，保持隔离，请重新核验")
                guard["manual_required"] = True
                guard["last_verified"] = 0
            interrupted = state.pop("timeout_review_until", None) is not None
            if (state["killswitch"] and guard["enabled"] and not state["claude_block"]
                    and (interrupted or not policy.fresh(guard["last_verified"], self.clock()))):
                self._lock(state, guard, [item])
            else:
                snapshots.commit(state, guard)

    def shutdown_artifact(self, guard):
        """A lockdown caused only by medium findings in the minutes before this boot.

        At shutdown/restart macOS quits FlClash and ClaudeGuard before stopping the root
        daemon, so the watch sees "core/TUN/ClaudeGuard not running" twice and locks. The
        kill switch was intact (otherwise a high `killswitch` finding would be in the codes),
        so nothing leaked. Such a lockdown may be lifted after boot, but only through the
        same full checks as a manual `release`.
        """
        codes = guard.get("reason_codes") or []
        if not codes or any(events.RISK.get(c, ("高",))[0] == "高" for c in codes):
            return False
        boot = float(self.probes.boot_time() or 0)
        since = float(guard.get("since") or 0)
        return boot > 0 and since > 0 and 0 <= boot - since <= SHUTDOWN_WINDOW

    def proxy_down_artifact(self, state, guard):
        """Direct mode: a lockdown caused only by the proxy being off (nothing high besides it)."""
        codes = set(guard.get("reason_codes") or [])
        return self.direct_on(state) and "proxy_down" in codes and codes <= AUTO_RELEASE_CODES

    def try_boot_release(self, state, guard, message=None):
        try:
            self._release_checked(state, guard, "auto", message or "开机后自动解除：完整核验通过")
            return True
        except UserError:
            return False

    def _recheck_current(self, retry):
        return (not self._path_changed and not self._config_error and not self._watch_error
                and retry.failures == self._isolation_failures
                and (not retry.held or (not self.sessions.broken and strict.target(self.cfg) == retry.exit_ip))
                and (retry.transfer is None or strict.target(self.cfg) == retry.exit_ip)
                and not self._process_error and self._cfg_stamp == self._config_stamp()
                and retry.current(self._cfg_stamp, self.clock()))

    def _try_timeout_release(self, state, guard, obs):
        retry = self._timeout_recovery
        # StateLock covers all writes since the revision check at tick entry,
        # including the daemon's own fresh DNS proof and any table refresh.
        retry.version = recheck.revision()
        if not self._recheck_current(retry):
            self._timeout_recovery = None
            return False
        if retry.deadline_evidence and not retry.deadline_evidence.timeouts_only():
            self._timeout_recovery = None
            return False
        if not retry.ready(state, obs, self.clock(), self._direct.pending):
            return False
        if not state.get("session_hold"):
            self._timeout_recovery = None  # non-session recovery remains one-shot
        try:
            self._release_checked(state, guard, "auto", "原出口连续两次匹配，完整核验通过，自动解除临时隔离",
                                  retry=retry)
        except UserError:
            if state.get("session_hold") and guard.get("session_request"):
                retry.version = recheck.revision()
                return True
            self._timeout_recovery = None
            recovery.note(guard, "release_refused", "最终核验未通过，保持隔离，请手动复核")
            return False
        if not state.get("session_hold"):
            self.notify("NetGuard：已解除临时隔离", "原出口已恢复并通过完整核验。Claude 不会自动启动。")
        return True

    def _try_quiet_release(self, state, guard, obs):
        """The network is back after pure silence. Same gate as a manual unlock."""
        quiet = self._quiet
        if (self._direct.pending or strict.target(self.cfg) != quiet.exit_ip
                or not quiet.eligible(state, guard, self._cfg_stamp) or not quiet.ready(obs, self.clock())):
            return False
        try:
            self._release_checked(state, guard, "auto", "没有回应的情况已恢复，登记出口持续匹配，完整核验通过，自动解锁",
                                  enrolled=quiet.exit_ip)
        except UserError:
            quiet.unsettle()
            return False
        self._quiet, self._quiet_last = None, util.elapsed()
        self.notify("NetGuard：网络恢复，已自动解锁", "登记出口持续匹配并通过完整核验。Claude 不会自动启动。")
        return True

    def _release_checked(self, state, guard, kind, message, *, retry=None, enrolled=None, request=None):
        """Single gate for manual unlock, real-IP exit and automatic recovery.
        The on-disk state keeps enforcing isolation until verified commit.
        """
        self._require_admin_mode(state, release=kind == "release")
        if self.sessions.pending() and not state.get("session_hold"):
            raise UserError("暂停记录仍待核实，不能解除隔离。请先检查暂停记录。")
        if state.get("session_hold"):
            guard["session_attempts"] = int(guard.get("session_attempts", 0)) + 1
            guard["session_stage"] = "reference"
            recovery.note(guard, "release_check", "开始核验普通出口、登记出口和隔离状态",
                          mode="background" if request else kind)
        pinned = enrolled_exit(self.cfg, state)
        if pinned is not None:
            if not pinned or (enrolled is not None and enrolled != pinned):
                raise UserError("登记出口缺失或已变更，保持锁定")
            enrolled = pinned
        if state.get("session_hold"):
            enrolled = strict.target(self.cfg)
            if not enrolled or not session_hold.supported(self, state):
                raise UserError("未确认原登记出口，暂停的会话仍被隔离")
        if not state["killswitch"] or state["pending"]:
            raise UserError("断网保护未开启或正在切换，拒绝解除隔离")
        if self._config_error:
            raise UserError(self._config_error)
        integ = self.ensure_rules(state)
        if not self.sessions.validate(state, guard, integ):
            raise UserError("暂停期间网络隔离未持续核实，保持锁定")
        if not state["claude_block"] or not state["core_gid"]:
            raise UserError("未能核对当前隔离策略，拒绝解锁")
        exiting = session_hold.exit_mode(self, state)
        if exiting:
            if (state.get("claude_pin_required") and
                    (not enrolled or not session_hold.supported(self, state))):
                raise UserError("登记出口或独立隧道核验条件不完整，保持隔离")
            if not self.sessions.exited():
                raise UserError("仍有受保护进程或退出状态无法确认，保持隔离")
        findings, obs = self.observe(state, integ, require=True)
        if (exiting and not findings and self.clock() - obs["checked_at"] > RELEASE_AGE
                and self.integrity(state)["complete"] and self.token_live()):
            # A slow network can use up most of the proof while it is collected.
            # Unlocking on the rest would end a just-opened Claude seconds later.
            findings, obs = self.observe(state, integ, require=True)
        if self.direct_on(state) and not self._isolation_dns_current(state, obs):
            findings.append(events.finding("unverified", "主站解析仍未确认，保持隔离"))
        if not findings and not policy.verified(obs, self.clock()):
            findings.append(events.finding("unverified", "出口核验已过期，保持隔离"))
        if enrolled is not None and (obs.get("claude_egress") != enrolled or strict.target(self.cfg) != enrolled):
            findings.append(events.finding("exit_changed" if obs.get("claude_egress") else "unverified",
                                           "未确认 Claude 出口与原登记地址完全相同，保持锁定"))
        if retry and (not self._recheck_current(retry) or not retry.isolated(state, guard)
                      or self._direct.pending or not retry.clean(state, obs, self.clock())):
            findings.append(events.finding("unverified", "复核已失效或出口发生变化，保持隔离"))
        if not findings and (self._config_stamp() != self._cfg_stamp or self.inspector().identity() != obs["identity"]):
            findings.append(events.finding("core", "代理或设置发生变化，保持锁定"))
        if not findings and (state.get("iso_tun") != obs.get("tun") or
                             state.get("iso_identity") != obs.get("identity") or
                             state.get("iso_binding") != obs.get("tun_binding") or
                             not self.integrity(state)["complete"] or not self.token_live()):
            findings.append(events.finding("killswitch", "核验期间隔离规则变化，保持锁定"))
        if findings:
            if state.get("session_hold"):
                recovery.risk(self, guard, findings)
                if not obs.get("egress"):
                    guard["session_note"] = "普通出口尚无结果，正式解锁仍需取得此项结果"
                elif not obs.get("claude_egress"):
                    guard["session_note"] = "尚未取得完整的 Claude 出口结果，继续保持隔离"
                if (recovery.reference_only(self, state, guard, obs, findings)
                        and (not request or recovery.current(self, state, guard, request, obs))
                        and (not retry or self._recheck_current(retry))):
                    recovery.request(self, state, guard, obs, retry)
                    guard.update(session_stage="reference_wait", session_note="普通出口超时，保持隔离并重新核验")
                    recovery.note(guard, "reference_waiting", guard["session_note"])
                elif guard.get("session_request") and not request:
                    recovery.cancel(guard, "本次手动核验未通过，保持隔离")
            if any(f["key"] in policy.MANUAL for f in findings):
                guard["manual_required"] = True
            guard.update(last_findings=[f["text"] for f in findings], observations=obs, last_verified=0)
            snapshots.commit(state, guard)
            if kind == "unisolate" or (request and not guard.get("session_request")):
                recovery.note(guard, "release_refused", "解除被拒绝，保持隔离",
                              codes=sorted({f["key"] for f in findings}))
            raise UserError("仍有异常，保持隔离：" + "；".join(guard["last_findings"]))

        if state.get("session_hold"):
            # The isolated sample is not a grant. Keep the guard, PF and
            # all targets blocked until a separate TUN check succeeds.
            guard.update(last_check=int(self.clock()), observations=obs, last_verified=0, last_findings=[])
            guard.pop("session_risk", None)
            guard.pop("session_note", None)
            if request and not recovery.current(self, state, guard, request, obs):
                raise UserError("本轮核验请求已失效，保持隔离")
        if state.get("session_hold") and self.sessions.pending():
            # Do not open the browser path while another suspended client
            # still holds an old connection. This never extends a grant.
            try:
                held_sockets.before_release(self.sessions.manager(), retirement=held_sockets.Retirement(state))
            except (held_sockets.Waiting, freeze.Busy) as exc:
                if isinstance(exc, freeze.Busy):
                    exc = held_sockets.Waiting("busy")
                if (policy.verified(obs, self.clock()) and not self.inspector().confirm_path(obs)
                        and recovery.route_stable(self) and self.integrity(state)["complete"]
                        and self.token_live() and self._cfg_stamp == self._config_stamp()
                        and strict.target(self.cfg) == enrolled and (not retry or self._recheck_current(retry))
                        and (not request or recovery.current(self, state, guard, request, obs))):
                    recovery.request(self, state, guard, obs, retry)
                else:
                    recovery.cancel(guard, "等待期间核验条件发生变化，请重新核验")
                self.sessions.waiting(state, guard, exc)
                detail = "后台将重新核验" if guard.get("session_request") else "请重新核验"
                raise UserError(str(exc) + "，保留隔离与会话，" + detail + "。") from None
            except (held_sockets.Error, freeze.Error, OSError):
                raise UserError("暂停状态无法确认，保留原隔离，请检查守护进程。") from None
            if (not policy.verified(obs, self.clock()) or self._cfg_stamp != self._config_stamp()
                    or strict.target(self.cfg) != enrolled or not self.integrity(state)["complete"]
                    or not self.token_live() or self.inspector().confirm_path(obs)
                    or not self.sessions.validate(state, guard, integ)
                    or (retry and not self._recheck_current(retry))):
                raise UserError("等待旧连接时核验条件发生变化，保留隔离")
        retired = None
        retirement = None
        if state.get("session_hold"):
            if not request:
                if not guard["lockdown"] or not recovery.route_stable(self):
                    raise UserError("本轮核验的保护条件发生变化")
                recovery.clear_wait(guard)
                recovery.request(self, state, guard, obs, retry)
                guard["session_stage"] = "tunnel"
                snapshots.commit(state, guard)
                if retry:
                    retry.version = recheck.revision()
                self._resample = True
                recovery.note(guard, "release_pending", "登记出口匹配，三端继续隔离，等待独立隧道核验")
                return
            retirement = held_sockets.Retirement(state)
            retired = recovery.prepare(self, state, guard, obs, request, enrolled, retirement=retirement)
        elif enrolled and session_hold.supported(self, state):
            # A hard lock may have no journal. The browser still needs the
            # same independent TUN proof before removal of its PF barrier.
            retired = recovery.verify_empty(self, state, guard, obs, enrolled)
        if exiting and not self.sessions.exited():
            raise UserError("核验时又出现受保护进程或退出状态无法确认，继续隔离")
        self._require_admin_mode(state, release=kind == "release")
        target = dict(state, claude_block=False)
        if retired is not None:
            if retired:
                target["retired_tcp"] = retired
            else:
                target.pop("retired_tcp", None)
        released = dict(guard)
        recovery.clear(released)
        policy.clear(released)
        released["last_verified"] = obs["checked_at"]
        try:
            target["rules_fp"] = self.apply_rules(target["core_gid"], target)
            if not self.integrity(target)["complete"] or not self.token_live():
                raise pfrules.PFError("解除后的防火墙规则未通过核验")
            if retired:
                recovery.note(guard, "tcp_retired", "已保留 %d 条旧 TCP 连接的精确拒绝规则" % len(retired),
                              count=len(retired))
            if (self.foreign_permits(direct=bool(target["direct"]), tunnel=obs["tun"])
                    or (self.probes.tun_interface(), self.probes.route_interface()) != (obs["tun"], obs["route"])
                    or self.inspector().confirm_path(obs)
                    or (enrolled is not None and strict.target(self.cfg) != enrolled)
                    or (retry and not self._recheck_current(retry))
                    or not policy.verified(obs, self.clock()) or self._config_stamp() != self._cfg_stamp):
                raise UserError("核验期间网络或设置发生变化，保持隔离")
            self._require_admin_mode(state, release=kind == "release")
            if request:
                if (not recovery.current(self, state, guard, request, obs) or not recovery.route_stable(self)
                        or not obs.get("tunnel_verified")):
                    raise UserError("最终提交时原核验条件已失效")
                obs["integrity"] = dict(self.integrity(target), token_live=self.token_live())
                released.update(observations=obs, last_check=int(self.clock()),
                                session_attempts=guard.get("session_attempts", 0))
                if not policy.flow_grant(target, released, self.cfg, self._cfg_stamp, self.clock()):
                    raise UserError("未能生成新的隧道授权")
                published = self._publish_decision(target, released, retirement=retirement)
                if not published and not target.get("claude_block"):
                    raise UserError("未完成会话恢复检查")
                self._timeout_recovery = None
                state.clear()
                state.update(target)
                guard.clear()
                guard.update(released)
                return
            if exiting and self.clock() - obs["checked_at"] > policy.EXIT_TTL - RELEASE_LEFT:
                raise UserError("核验用时过长，结果即将过期，网络可能还不稳定，请稍后再试")
            if exiting and (not self.sessions.exited() or not recovery.route_stable(self)
                            or not policy.verified(obs, self.clock())
                            or (retry and not self._recheck_current(retry))):
                raise UserError("最终提交前进程、网络或授权发生变化")
            snapshots.commit(target, released)
        except Exception as exc:
            # Compensate even when the final disk write failed. A process death
            # here also leaves the old committed state for startup reconciliation.
            try:
                try:
                    self._require_admin_mode(state, release=kind == "release")
                except UserError:
                    # A pause ended during verification. Never replay the
                    # earlier, more permissive base rules as compensation.
                    strict.emergency(self.pf)
                else:
                    self.refresh_rules(state)
            except Exception as restore:
                util.log("隔离恢复待重试：%s" % type(restore).__name__, "watch")
            raise UserError("解除未完成，保留隔离并重新核验：%s" % exc) from exc
        guard.update(released)
        state.clear()
        state.update(target)
        # A checked release used the isolated proxy. There is deliberately
        # no TUN baseline and no grant yet. Give the first full TUN sample
        # priority over quick checks for every in-daemon recovery path.
        self._resample = True
        if state.get("session_hold"):
            message = "登记出口核验通过，正在检查旧连接，暂停的会话尚未恢复。"
            kind = "release_pending"
        events.add("release" if kind == "auto" else kind, message)
        util.log(message, kind)

    def enforce_isolation(self):
        state = self.read_state()
        if not state["claude_block"]:
            return 0
        return self.sessions.enforce() if state.get("session_hold") else self._enforce_block()

    def _enforce_block(self):
        killed = self.kill_claude()
        if not killed:
            return killed
        try:
            incident = snapshots.read()[1]["triggers"]
        except snapshots.SnapshotError:
            incident = None
        events.add("kill", "隔离期间已向 %d 个 Claude 相关进程发送终止信号" % killed,
                   detail={"incident": incident, "sent": killed})
        return killed

    def write_status(self):
        with util.StateLock():
            self.reload_config()
            return self._publish()

    def _publish(self):
        try:
            state, guard, issued = snapshots.read_with_grant()
        except snapshots.SnapshotError as exc:
            status = {"status_version": 2, "version": VERSION, "updated_at": int(self.clock()),
                      "phase": "degraded", "guard": {"check_error": str(exc)}, "observations": {}}
            util.write_json(paths.STATUS, status)
            return status
        error = self._watch_error or self._config_error or (self._process_error if state["claude_block"] else None)
        if error:
            guard.update(check_error=error, observations={})
        elif guard["observations"].get("policy_key") != policy.config_key(self.cfg):
            guard.update(observations={}, last_verified=0)
        elif not policy.fresh(guard["observations"].get("checked_at"), self.clock()):
            guard.update(observations={})
        try:
            integ = self.integrity(state)
            integ["token_live"] = self.token_live()
        except Exception as exc:  # status must always be written
            integ = {"complete": False, "error": str(exc)}
        last = events.read(1)
        details = dict(last_event=last[-1] if last else None, source=util.read_json(paths.SOURCE, None),
                       claude=self.claude_status(), update=self.update_summary(),
                       quick_checks=list(self._quick_history), interval=INTERVAL)
        if state.get("session_hold") and not (error or issued or self.sessions.broken):
            details.update(self.sessions.details(state, guard, integ))
        if "timeout_review_until" in state and not (error or issued or state["claude_block"]):
            details["timeout_review_until"] = state["timeout_review_until"]
        retry = self._timeout_recovery
        if retry and not (error or issued) and retry.isolated(state, guard) and self._recheck_current(retry):
            if not (integ.get("complete") and integ.get("token_live")):
                self._timeout_recovery = None
            elif retry.transfer is None or retry.transfer.consistent(retry.exit_ip):
                details["timeout_recovery"] = int(retry.first is not None)
        quiet = self._quiet
        if (quiet and not (error or issued) and quiet.version == recheck.revision()
                and self._config_stamp() == self._cfg_stamp and quiet.eligible(state, guard, self._cfg_stamp)
                and integ.get("complete") and integ.get("token_live")):
            details["auto_unlock"] = quiet.progress(self.clock())  # display only, grants nothing
        stamp = self._cfg_stamp if self._config_stamp() == self._cfg_stamp else None
        status = reporting.project(state, guard, issued, self.cfg, stamp, integ, self.clock(), details)
        status["strict"] = strict.status(self, state, guard, self.clock())
        if status["strict"]["mode"] == "active":
            status["exit_check"] = "both"
            status["interval"] = 3
            status["verification_ttl"] = strict.TTL
        if status["strict"]["mode"] == "blocked":
            try:
                installed = strict._closed(self, state, state.get("strict"))
            except Exception:
                installed = False
            if not installed:
                status.update(killswitch_complete=False, active_killswitch=False, phase="degraded")
            status["flow_authorized"] = False
            if status["phase"] == "protected":
                status["phase"] = "unverified"
        # Read-only assessment. Never use an observation to issue a grant.
        status["egress_review"] = egress_review.assess_snapshot(
            state, guard, self.cfg, target=strict.target(self.cfg), now=self.clock(), status=status)
        status["claude_risk_action"] = self.cfg["claude_risk_action"]
        status["desktop_continuity"] = bool(self.direct_on(state) and continuity.enabled(self.cfg))
        status["continuity_pending"] = bool(
            status["desktop_continuity"] and status["phase"] == "unverified"
            and not issued and guard["observations"].get("continuity_pending")
            and not state["claude_block"] and not guard["lockdown"])
        util.write_json(paths.STATUS, status, mode=0o644)
        return status

    @staticmethod
    def update_summary():
        try:
            from . import updater
            return updater.summary()
        except Exception:
            return None

    def claude_status(self):
        """The daemon's process view. A CLI command that rewrites status.json has not scanned
        anything itself, so it keeps the daemon's last view instead of showing zero."""
        current = self.engine.status()
        if current["checked_at"]:
            return current
        previous = (util.read_json(paths.STATUS, {}) or {}).get("claude")
        if isinstance(previous, dict):
            previous = dict(previous, policy=current["policy"])
            return previous
        return current

    def _quick_claude(self, state, guard, tun, stats):
        """A quick check can veto an existing grant. It can never renew it."""
        obs = guard["observations"]
        whitelist = self.cfg["whitelist"]
        url = self.cfg["claude_check_url"]
        p = self.probes

        def attempt(deadline, stop):
            return p.quick_trace(url, tun, deadline, stop)

        def same_path():
            return (self._cfg_stamp == self._config_stamp() and not self._config_error
                    and p.tun_interface() == tun == p.route_interface())

        def still_valid():
            return same_path() and policy.fresh(guard["last_verified"], self.clock())

        try:
            # Enable/release deliberately clears the previous observations and
            # withholds the grant until a full tick. Check the live identity
            # twice in this narrow interval instead of comparing it with None.
            initializing = (not obs and guard["last_check"] == 0 and not guard["check_error"]
                            and policy.fresh(guard["last_verified"], self.clock()))
            identity = self.inspector().identity() if initializing else obs.get("identity")
            binding = p.tun_binding(tun) if initializing else obs.get("tun_binding")
            # A different allowed node also invalidates the current decision.
            # Don't wait for a slow peer before returning that veto.
            previous = obs.get("claude_egress")
            pinned = enrolled_exit(self.cfg, state)
            if ((pinned is not None or obs.get("claude_pinned"))
                    and (not pinned or (previous and previous != pinned))):
                return events.finding("exit_changed", "快速核验未能确认 Claude 原登记出口")
            expected = pinned or previous
            allowed = [expected] if config.ip_in_whitelist(expected, whitelist) else whitelist
            # Keep the short legacy schedule for direct/continuity policies.
            shared = (not self.direct_on(state) and self.cfg["proxy_down"] == "block")
            result = quick.check(attempt, allowed, still_valid=still_valid, stats=stats, rescue=True,
                                 shared_window=shared, enrolled=(pinned if shared and not initializing
                                                                and pinned and pinned == previous else ""))
            if not result.interrupted or result.ip or initializing:
                stats.pop("transfer", None)
            transfer = stats.get("transfer")
            if transfer and transfer.has_partial() and (
                    not pinned or pinned != previous or not binding or binding != p.tun_binding(tun)
                    or obs.get("policy_key") != policy.config_key(self.cfg)
                    or identity != self.inspector().identity() or not still_valid()):
                stats.pop("transfer", None)
            # A wrong IP is decisive even when the next observation is fine.
            if result.ip and not config.ip_in_whitelist(result.ip, whitelist):
                return events.finding("egress_claude", "快速核验发现 Claude 出口不在白名单")
            if ((pinned and result.ip and result.ip != pinned)
                    or enrolled_exit(self.cfg, state) != pinned):
                return events.finding("exit_changed", "快速核验发现 Claude 出口与原登记地址不一致")
            if not result.ip:
                reason = result.reason
            elif ((not initializing and obs.get("policy_key") != policy.config_key(self.cfg))
                  or identity != self.inspector().identity()
                  or not binding or binding != p.tun_binding(tun)
                  or not same_path()):
                reason = "代理、路由或配置变化"
            elif not policy.fresh(guard["last_verified"], self.clock()):
                reason = "上次完整核验已过期"
            elif obs.get("claude_egress") and result.ip != obs["claude_egress"]:
                reason = "出口与上次完整核验不一致"
            else:
                return None
            if self.direct_on(state) and (p.tun_interface() != tun or p.route_interface() != tun):
                return events.finding("proxy_down", "快速核验未确认代理隧道路由")
            if result.pure_timeout and not result.changed and not result.ip and not initializing:
                stats["pure_timeout"] = True
                reason = "请求全部超时"
        except Exception:
            stats.pop("transfer", None)
            reason = "核验出错"
        return events.finding("unverified", "快速核验未能确认 Claude 出口（%s），保持隔离" % reason)

    def _clock_rolled_back(self, now, previous=None):
        # A future fast-check stamp would suppress probes until the old date.
        # Route the rollback through normal invalidation and a full check.
        if now < self._last_fast or (previous is not None and now < previous):
            self._last_fast = now
            self._path_changed = True
            return True
        return False

    def fast_egress_due(self):
        """Cheap exit re-check between full checks. True = run a full check now.

        Only while protection could still act: guard on, not locked, Claude not isolated.
        """
        now = self.clock()
        if self._clock_rolled_back(now):
            return True
        if now - self._last_fast < EGRESS_FAST:
            return False
        self._last_fast = now
        self.reload_config()
        version = recheck.revision()
        state, guard, issued = snapshots.read_with_grant()
        wl = self.cfg["whitelist"]
        if state.get("session_hold") and guard.get("session_request") and not issued:
            return True
        if not guard["enabled"] or guard["lockdown"] or not wl or state["claude_block"]:
            return False
        # A control request runs in another process. Its _resample flag is
        # not visible here. The committed hold is the cross-process handoff:
        # no launch grant, no cached TUN baseline, no veto-only quick probe.
        if state.get("session_hold") and not issued:
            return True
        tun = self.probes.tun_interface()
        if not tun or self.probes.route_interface() != tun:
            if self.direct_on(state):
                self._fast_finding = events.finding("proxy_down", "快速核验未确认代理隧道路由")
            return True
        if guard["observations"].get("tun") not in (None, tun):
            return True
        if not self._config_error and continuity.eligible(state, guard, self.cfg):
            # Keep local tripwires between full observations. Remote HTTPS
            # can be slow and cannot prove that the local path is intact.
            obs = guard["observations"]
            return (not obs or bool(self.inspector().confirm_path(dict(obs)))
                    or not self.integrity(state)["complete"] or not self.token_live())
        if self.checks_ordinary_exit():
            ip, label = self.probes.egress(self.cfg["check_url"], max_time=2), "出口"
        elif state["killswitch"]:
            if (not issued and guard["last_check"] and not guard["observations"].get("claude_egress")
                    and not self.direct_on(state) and self.cfg["proxy_down"] == "block"
                    and "strict" not in state and not self.cfg["require_claudeguard"]
                    and self.cfg["require_global_mode"] and policy.fresh(guard["last_verified"], self.clock())):
                return True
            stats = {}
            start = time.monotonic()
            self._fast_finding = self._quick_claude(state, guard, tun, stats)
            if self._fast_finding:
                outcome = self._fast_finding["key"]
                transfer = stats.get("transfer")
                late = stats.get("deadline_evidence")
                if ((stats.get("pure_timeout") or transfer or late) and outcome == "unverified"
                        and not self._direct.pending):
                    candidate = recheck.TimeoutRecovery.capture(
                        state, guard, self.cfg, self._cfg_stamp, version, issued, self.clock(),
                        self._isolation_failures)
                    if late and candidate:
                        if (not session_hold.supported(self, state) or candidate.exit_ip != strict.target(self.cfg)):
                            candidate = None
                        else:
                            candidate.held = True
                            candidate.deadline_evidence = late
                    if transfer and candidate:
                        # Only a previously authorized, explicitly enrolled
                        # IP may qualify. A matching field from an interrupted
                        # body can only request new checks *under isolation*.
                        if (not self.cfg["require_global_mode"] or self.cfg["require_claudeguard"]
                                or candidate.exit_ip != strict.target(self.cfg)
                                or (guard["observations"].get("flclash") or {}).get("mode") != "global"):
                            candidate = None
                        elif transfer.has_partial() and (
                                not session_hold.supported(self, state)
                                or not transfer.consistent(candidate.exit_ip)):
                            candidate = None
                        else:
                            candidate.transfer = transfer
                            if transfer.has_partial():
                                candidate.held = True
                    if candidate:
                        self._fast_finding["timeout"] = candidate
            elif not guard["observations"].get("claude_egress"):
                outcome = "full_check"
            elif stats.get("missing"):
                outcome = "confirmed"
            else:
                outcome = "matched"
            self._quick_history.append({
                "at": int(self.clock()), "ms": round((time.monotonic() - start) * 1000),
                "attempts": stats.get("attempts", 0), "timeouts": stats.get("timeouts", 0),
                "outcome": outcome,
                **({"incomplete": stats["incomplete"]} if stats.get("incomplete") in
                   ("partial_field", "partial_other", "headers_only") else {}),
                **({"stages": stats["stages"]} if stats.get("stages") else {}),
            })
            self._quick_history = self._quick_history[-12:]
            # A missing observation has already withheld the grant. Confirm a
            # recovered path with a full check, never grant on a quick trace.
            return self._fast_finding is not None or not guard["observations"].get("claude_egress")
        else:
            ip, label = self.probes.claude_egress(self.cfg["claude_check_url"], max_time=2), "claude.ai 出口"
        if ip and not config.ip_in_whitelist(ip, wl):
            key = "egress" if self.checks_ordinary_exit() else "egress_claude"
            self._fast_finding = events.finding(key, "快速核验发现%s %s 不在白名单" % (label, ip))
            return True
        return False

    def watch(self, forever=True, route_events=None):
        self._route_events = route_events
        prev = None
        prev_elapsed = None
        if forever:
            try:
                advanced = strict.required() or "strict" in self.read_state()
            except snapshots.SnapshotError:
                if self.sessions.pending():
                    self.kill_claude()
                raise
            if advanced:
                strict.trip(self, "后台重启，原核验已失效")
            self.start_enforcer()
            if not advanced:
                recovery.restart(self)
        while True:
            start = self.clock()
            # On macOS CLOCK_MONOTONIC includes sleep and ignores date changes.
            # Never turn an NTP step into a new post-wake grace period.
            elapsed_at_start = util.elapsed()
            self._clock_rolled_back(start, prev)
            if prev is not None:
                wall_gap = start - prev
                elapsed_gap = elapsed_at_start - prev_elapsed
                if wall_gap > 60 or elapsed_gap > 60:
                    self._path_changed = True
                    if elapsed_gap > 60 and abs(wall_gap - elapsed_gap) <= 2:
                        self.resume_at = start
            prev, prev_elapsed = start, elapsed_at_start
            try:
                self.tick()
            except Exception as exc:
                try:
                    if strict.required() and strict.mode(self.read_state()) != "paused":
                        strict.trip(self, "高级防护检查异常")
                    else:
                        self._record_failure(exc)
                except Exception as failure:
                    util.log("无法持久化检查故障：%s" % failure, "watch")
            try:
                status = self.write_status()
                if (isinstance(status, dict) and status.get("phase") == "protected"
                        and status.get("flow_authorized") and not self.checks_ordinary_exit()):
                    # Avoid a redundant burst right after a fresh full probe.
                    self._last_fast = max(start, self._last_fast)
            except Exception as exc:
                util.log("写状态出错：%s" % exc, "watch")
            while True:
                blocked = False
                if (self._fast_finding or {}).get("again"):
                    # Give a waiting command two chances at the lock, then go on.
                    self.sleep(util.LOCK_POLL * 2)
                    break
                try:
                    snapshot = self.read_state()
                    blocked = snapshot["claude_block"]
                    advanced = strict.mode(snapshot)
                    if advanced in ("active", "blocked"):
                        if advanced == "active" and self.clock() - start >= 3:
                            break
                        if self.clock() - start >= 4 or self.clock() < start:
                            break
                        if route_events is not None and route_events.wait(.25):
                            self._path_changed = True
                            break
                        if route_events is None:
                            self.sleep(.25)
                        continue
                    # With forever=True the enforcer thread is the only process scanner; this
                    # loop used to end Claude as well, doubling the cost while isolated.
                    if blocked and not forever:
                        self.enforce_isolation()
                except Exception as exc:
                    util.log("隔离执行出错：%s" % exc, "watch")
                try:
                    # Sleep can finish long after the expected wake-up. Never
                    # run a veto-only quick probe against an expired baseline.
                    elapsed = self.clock() - start
                    if blocked and forever and elapsed >= INTERVAL:
                        # A slow isolated check can consume the whole period. Give
                        # waiting commands two lock polling intervals before retrying.
                        # The independent enforcer continues to enforce isolation.
                        self.sleep(util.LOCK_POLL * 2)
                    if elapsed < 0 or elapsed >= policy.EXIT_TTL:
                        self._path_changed = True
                        break
                    if self._direct.ready() or self._resample:
                        self._resample = False
                        break
                    reviewing = blocked and snapshot.get("session_hold") and self.read_guard().get("session_request")
                    if elapsed >= (EGRESS_FAST if self._timeout_recovery or reviewing else INTERVAL):
                        break
                    if not blocked:
                        probe_start = self.clock()
                        if self.fast_egress_due():
                            util.log("快速核验发现变化，立即处理", "watch")
                            break
                        # A slow successful quick round consumed the next
                        # probe slot. Spend it on a full sample instead of
                        # another burst that cannot refresh the grant.
                        if (not self.checks_ordinary_exit() and self._last_fast >= probe_start
                                and self.clock() - probe_start >= EGRESS_FAST):
                            break
                except Exception as exc:
                    util.log("快速出口检查出错：%s" % exc, "watch")
                left = INTERVAL - (self.clock() - start)
                if left <= 0:
                    break
                delay = min(ENFORCE_ISOLATED if blocked and not forever else ENFORCE_EVERY, left)
                until_fast = self._last_fast + EGRESS_FAST - self.clock()
                if not blocked and 0 < until_fast < delay:
                    delay = until_fast
                if route_events is None:
                    self.sleep(delay)
                elif route_events.wait(delay):
                    self._path_changed = True
                    break
            if not forever:
                return

    # ------------------------------------------------------------------ commands
    def _require_whitelist(self):
        if not self.cfg["whitelist"]:
            raise UserError("白名单为空。先运行：sudo /Library/NetGuard/bin/netguard whitelist import-claudeguard"
                            " 或 whitelist add <IP>")

    def preflight(self):
        """Everything that must be true for the kill switch to leave a working network."""
        self._require_whitelist()
        cores = self.probes.find_core()
        if not cores:
            raise UserError("受支持的代理内核没有运行。请开启 FlClash 或 Clash Verge 的 TUN，确认能上网再继续。")
        current = self.probes.proxy_config(cores)
        if current.get("ambiguous"):
            raise UserError("同时检测到 FlClash 和 Clash Verge，拒绝开启断网保护。")
        if self.cfg["require_global_mode"] and current.get("mode") != "global":
            raise UserError("无法确认 %s 的全局模式，拒绝开启断网保护。" % current.get("client", "代理"))
        privileged = [c for c in cores if c["privileged"]]
        if not privileged:
            raise UserError("FlClash 内核没有以 root 运行（TUN 未授权）。请在 FlClash 里开启 TUN 并按提示输入密码授权内核；"
                            "否则断网保护会把代理自己也拦住，整机断网。已拒绝开启。")
        gids = sorted(set(c["gid"] for c in privileged))
        if len(gids) != 1:
            raise UserError("发现多个用户组不同的 FlClash 内核进程 %s，无法确定放行对象。" % gids)
        tun = self.probes.tun_interface()
        if not tun:
            raise UserError("没有找到 FlClash 的 TUN 网卡（%s）。请在 FlClash 开启 TUN。" % self.cfg["tun_v4"])
        binding = self.probes.tun_binding(tun)
        if (not binding or self.probes.route_interface() != tun or len(cores) != 1
                or not Inspector.started(cores[0]) or current.get("unstable")):
            raise UserError("未确认唯一代理身份及其 TUN 公网路由，拒绝开启断网保护。")
        ip = self.probes.egress(self.cfg["check_url"])
        if not ip:
            raise UserError("当前无法通过代理联网，拒绝开启，以免整机断网。")
        if self.checks_ordinary_exit() and not config.ip_in_whitelist(ip, self.cfg["whitelist"]):
            raise UserError("当前出口 %s 不在白名单，请先让代理回到正常线路再开启。" % ip)
        isolated = self.read_state()["claude_block"]
        problem = self.claude_exit_problem(isolated)
        if problem:
            raise UserError("当前%s，拒绝开启。请确认代理里 Claude 的线路可用。" % problem)
        return gids[0], tun, binding, self.inspector().identity(cores, current), isolated

    def claude_exit_problem(self, isolated):
        tun = self.probes.tun_interface()
        if not tun or self.probes.route_interface() != tun:
            return "无法确认 TUN 公网路由"
        ip = self.probes.claude_egress(self.cfg["claude_check_url"], isolated=isolated)
        if not ip:
            return "取不到claude.ai 出口"
        if not config.ip_in_whitelist(ip, self.cfg["whitelist"]):
            return "claude.ai 出口 %s 不在白名单" % ip
        # During a policy transition the old state can still carry direct=True.
        # Check against the proposed configuration before applying its rules.
        pinned = enrolled_exit(self.cfg, dict(self.read_state(), direct=False))
        if pinned is not None and ip != pinned:
            return "Claude 出口与原登记地址不一致或登记无效"
        return None

    def direct_canary(self, probe=None):
        """Direct mode self-test: a non-TUN connection to an address in ng_direct must fail.

        A public canary (bypass_probe_targets[1]) is added to the table for the test only and
        removed afterwards; the Anthropic-range rules have the same shape. Nothing is sent to
        Anthropic. Returns (interfaces tested, interfaces that leaked).
        """
        canary = self.cfg["bypass_probe_targets"][-1]
        physical = self.probes.physical_interfaces()
        leaked = []
        if not physical:
            return physical, leaked
        probe = probe or self.probes.direct_bypass
        existing = canary in self.pf.direct_table()
        try:
            if not existing:
                self.pf.direct_table_add(canary)
                if canary not in self.pf.direct_table():
                    raise pfrules.PFError("未核实临时拦截地址，跳过探测")
            for iface in physical:
                if probe(iface, canary):
                    leaked.append(iface)
        finally:
            if not existing:
                self.pf.direct_table_delete(canary)
        return physical, leaked

    def post_check(self, direct=False, *, isolated=False):
        problems = []
        if not (self.probes.dns_reachable() and self.probes.dns_ok()):
            problems.append(DNS_PROBLEM)
        ip = self.probes.egress(self.cfg["check_url"])
        if not ip:
            problems.append("开启后无法通过代理联网")
        else:
            if self.checks_ordinary_exit() and not config.ip_in_whitelist(ip, self.cfg["whitelist"]):
                problems.append("开启后出口 %s 不在白名单" % ip)
            problem = self.claude_exit_problem(isolated)
            if problem:
                problems.append("开启后" + problem)
        if direct:
            physical, leaked = self.direct_canary()
            for iface in leaked:
                problems.append("绑定物理网卡 %s 仍能直连拦截表中的地址：直连模式的拦截没有生效" % iface)
            return problems, ip, physical
        physical = self.probes.physical_interfaces()
        for iface in physical:
            target = self.cfg["bypass_probe_targets"][0]
            if self.probes.direct_bypass(iface, target):
                problems.append("绑定物理网卡 %s 直连仍能联网：断网保护没有生效" % iface)
        return problems, ip, physical

    def enable(self, out=print):
        self._require_admin_mode()
        self.reload_config()
        if self._config_error:
            raise UserError(self._config_error)
        self._require_no_hold(self.read_state())
        gid, original_tun, binding, identity, isolated = self.preflight()
        def unchanged():
            return (self._cfg_stamp == self._config_stamp()
                    and original_tun == self.probes.tun_interface() == self.probes.route_interface()
                    and binding == self.probes.tun_binding(original_tun)
                    and identity == self.inspector().identity())
        direct = self.cfg["proxy_down"] == "direct"
        mode = self.cfg["block_lan_dns"]
        # Direct mode never blocks LAN DNS: with the proxy off the router is the only resolver.
        attempts = [False] if direct else ([True, False] if mode == "auto" else [bool(mode)])
        resolved = None
        if direct:
            out("直连模式：正在经代理解析 Claude 各网址的真实地址（约 10 秒）……")
            try:
                resolved = self.resolve_direct_hosts("doh")
                resolved["path_key"] = domains.path_key(dict(
                    tun=original_tun, route=original_tun, tun_binding=binding,
                    identity=identity, policy_key=policy.config_key(self.cfg)))
            except Exception as exc:
                util.log("开启时解析 Claude 地址失败：%s" % exc, "enable")
        with util.StateLock():
            state = self.read_state()
            self._require_admin_mode(state)
            self._require_no_hold(state)
            if state["claude_block"] != isolated or state["pending"] or not unchanged():
                raise UserError("预检期间代理、设置或隔离状态变化，未操作防火墙")
            prev = {k: state.get(k) for k in ("killswitch", "core_gid", "dns_block", "direct",
                                             "direct_block", "direct_check")}
            state["pending"] = {"deadline": self.clock() + PENDING_SECONDS, "prev": prev}
            state["killswitch"] = True
            state["core_uid"] = 0
            state["core_gid"] = gid
            state["direct"] = direct
            if direct:
                self.merge_direct(state, resolved)
                if not resolved or not domains.confirmed(state.get("direct_check")):
                    raise UserError("尚未验证 Claude 主站地址或发现异常网段，未切换防火墙")
            problems, after, physical = [], None, []
            for dns_block in attempts:
                state["dns_block"] = dns_block
                self.write_state(state)
                try:
                    state["rules_fp"] = self.apply_rules(gid, state)
                    self.write_state(state)
                    if direct:
                        out("规则已加载（直连模式，拦截表 %d 个地址），正在自检（DNS、代理出口、拦截表是否生效）……"
                            % len(state["direct_block"]))
                    else:
                        out("规则已加载（局域网 DNS：%s），正在自检（DNS、代理出口、直连是否被拦）……"
                            % ("拦截" if dns_block else "放行"))
                    self.sleep(2)
                    checked_at = int(self.clock())
                    problems, after, physical = self.post_check(direct=direct, isolated=state["claude_block"])
                    if not self.integrity(state)["complete"] or not self.token_live():
                        problems.append("应用后防火墙规则或地址表未通过核验")
                    if not unchanged() or not policy.fresh(checked_at, self.clock()):
                        problems.append("应用后代理或设置已变化，或验证结果已过期")
                except Exception as exc:
                    problems, after, physical = ["加载或自检出错：%s" % exc], None, []
                if not problems or not (dns_block and mode == "auto" and DNS_PROBLEM in problems):
                    break
                out("拦截局域网 DNS 后无法解析（系统 DNS 是路由器），改为放行局域网 DNS 再试……")
            if problems:
                self.rollback(state, prev, "开启断网保护后自检未通过，已恢复操作前状态：" + "；".join(problems))
                raise UserError("开启后自检未通过，已自动恢复，网络不受影响：\n- " + "\n- ".join(problems))
            state["pending"] = None
            guard = self.read_guard()
            guard.update(last_verified=0 if isolated else checked_at, observations={}, last_check=0)
            snapshots.commit(state, guard)
        if direct:
            events.add("config", "断网保护已开启（直连模式：代理断开时其他程序可用真实 IP，Claude 立即隔离；出口 %s；"
                       "拦截表 %d 个地址）" % (after, len(state["direct_block"])),
                       [events.finding("user", "用户开启断网保护（直连模式）")])
            util.log("已开启（直连模式），出口 %s" % after, "enable")
            if not physical:
                out("提示：没找到活动的物理网卡，未做拦截表测试。")
            out("断网保护已开启（直连模式），出口 %s。代理断开时浏览器等程序可以直连，Claude 会被立即隔离；"
                "Anthropic 网段和 Claude 的 %d 个其他地址只能经代理访问。" % (after, len(state["direct_block"])))
            return
        if mode == "auto" and not state["dns_block"]:
            events.add("dns_relaxed", "开启时发现系统 DNS 是局域网路由器：局域网 DNS 保持放行（只暴露查询的域名，不泄露真实 IP）")
        events.add("config", "断网保护已开启（出口 %s；局域网 DNS %s）" % (after, "拦截" if state["dns_block"] else "放行"),
                   [events.finding("user", "用户开启断网保护")])
        util.log("已开启，出口 %s" % after, "enable")
        if not physical:
            out("提示：没找到活动的物理网卡，未做直连拦截测试。")
        out("断网保护已开启，出口 %s。直连已被拦截，代理流量正常。" % after)

    def _require_no_hold(self, state):
        if state.get("session_hold") or self.sessions.pending():
            raise UserError("有会话暂停中，请先核验并解锁再切换策略")

    def set_proxy_down(self, policy, out=print):
        """Switch between "block" (kill switch) and "direct", then re-run enable with its self-test.

        Only while the proxy works (enable's preflight); a failed self-test rolls everything back,
        including the setting.
        """
        if policy not in ("block", "direct"):
            raise UserError('只能是 block 或 direct')
        with util.StateLock():
            self._require_admin_mode()
            self._require_no_hold(self.read_state())
            cfg = config.load()
            old = cfg["proxy_down"]
            cfg["proxy_down"] = policy
            self.cfg = config.save(cfg)
            self.probes.cfg = self.engine.cfg = self.cfg
            self._cfg_stamp = self._config_stamp()
        events.add("config", "代理断开时：%s" % ("允许直连（Claude 立即隔离）" if policy == "direct" else "整机断网"),
                   [events.finding("user", "用户切换代理断开时的处理方式")])
        if not self.read_state()["killswitch"]:
            out("已设置。断网保护尚未开启，开启时按此方式生效。")
            return
        try:
            self.enable(out=out)
        except Exception:
            with util.StateLock():
                self._require_admin_mode()
                cfg = config.load()
                cfg["proxy_down"] = old
                self.cfg = config.save(cfg)
                self.probes.cfg = self.engine.cfg = self.cfg
                self._cfg_stamp = self._config_stamp()
            events.add("config", "切换未完成，已恢复原设置（%s）" % old)
            raise

    def set_cleanup(self, policy, out=print):
        """Cleanup after quit: full / desktop / off. No pf change; the daemon reloads it within 10 s."""
        if policy not in claude.CLEANUP_POLICIES:
            raise UserError("只能是 full、desktop 或 off")
        with util.StateLock():
            self._require_admin_mode()
            cfg = config.load()
            cfg["claude_cleanup"] = policy
            self.cfg = config.save(cfg)
            self.probes.cfg = self.engine.cfg = self.cfg
            self._cfg_stamp = self._config_stamp()
        text = {"full": "Claude 退出后清理残留进程和单独运行的 Claude Code",
                "desktop": "Claude 退出后只清理桌面版的残留进程", "off": "Claude 退出后不清理残留进程"}[policy]
        events.add("config", text, [events.finding("user", "用户修改退出后清理设置")])
        out(text + "（10 秒内生效）。")

    def _drain_held(self):
        if self.sessions.pending():
            self.kill_claude()
            if self.sessions.pending() or self._process_error:
                raise UserError("仍有未处理的暂停进程，保留隔离")

    def disable(self, out=print):
        with util.StateLock():
            state = self.read_state()
            self._require_admin_mode(state)
            self._drain_held()
            state.pop("session_hold", None)
            self.remove_rules()
            state.update({"killswitch": False, "claude_block": False, "rules_fp": None, "pending": None})
            guard = self.read_guard()
            was_locked = guard["lockdown"]
            policy.clear(guard)
            snapshots.commit(state, guard)
            if was_locked:
                events.add("release", "关闭断网保护时一并解除了自动防护锁定（用户操作，未做检查）")
        events.add("config", "断网保护已关闭（代理断开时可能经真实 IP 联网）", [events.finding("user", "用户关闭断网保护")])
        util.log("已关闭", "disable")
        out("断网保护已关闭，Claude 隔离已解除。")

    def release(self, out=print, *, require_enrolled=False):
        with util.StateLock():
            self.reload_config()
            state, guard = snapshots.read()
            self._require_admin_mode(state, release=True)
            if not guard["lockdown"]:
                if require_enrolled:
                    raise UserError("锁定状态已变化，未执行本次解锁")
                out("当前没有自动防护锁定。")
                return
            previous = guard.get("session_attempts", 0)
            try:
                if require_enrolled:
                    # Bind the target inside the state lock. Never learn it from live traffic.
                    enrolled = strict.target(self.cfg)
                    if not enrolled:
                        raise UserError("无法读取已登记的固定出口，保持锁定")
                    self._release_checked(state, guard, "release", "完整核验通过且 Claude 出口与登记 IP 一致，已解除锁定",
                                          enrolled=enrolled)
                else:
                    self._release_checked(state, guard, "release", "检查全部通过，已解除自动防护锁定")
            except Exception as exc:
                # Waiting already has a precise outcome. A refusal before
                # probing or during a PF transaction needs a record too.
                if not (guard.get("session_attempts", 0) > previous
                        and guard.get("session_stage") in ("wait", "reference_wait")):
                    recovery.note(guard, "release_refused", "本次核验未能解除隔离",
                                  stage=guard.get("session_stage") or "preflight",
                                  error=type(exc).__name__, codes=guard.get("session_risk") or [])
                raise
        out("登记出口核验通过，仍在隔离中核验隧道，暂停的会话尚未恢复。" if state.get("session_hold") else "已解除锁定，Claude 可以重新打开。")

    def set_guard(self, enabled, out=print):
        with util.StateLock():
            self._require_admin_mode()
            guard = self.read_guard()
            self._require_no_hold(self.read_state())
            guard["enabled"] = bool(enabled)
            policy.advance(guard, [])
            guard.update(last_verified=0, observations={})
            self.write_guard(guard)
        events.add("config", "自动防护已开启" if enabled else "自动防护已关闭（不影响断网保护规则和现有锁定）")
        out("自动防护已%s。" % ("开启" if enabled else "关闭"))

    def isolate(self, out=print):
        with util.StateLock():
            state, guard = snapshots.read()
            self._require_admin_mode(state)
            state.pop("session_hold", None)
            killed, complete = self._restrict(state, guard)
        message = "已向 %d 个进程发送终止信号" % killed
        if self._process_error:
            message += "，" + self._process_error
        if complete:
            message += "，网络隔离已核验"
        else:
            message += "，网络隔离未完整核验"
        if self._process_error or not complete:
            message += "，请勿切换网络"
        events.add("isolate", message + self.claude_table_note(), [events.finding("user", "用户进入真实 IP 模式")])
        out(message)
        if state["killswitch"] and (self._process_error or not complete):
            raise UserError(message)

    def unisolate(self, out=print):
        with util.StateLock():
            self.reload_config()
            state, guard = snapshots.read()
            self._require_admin_mode(state)
            if guard["lockdown"]:
                raise UserError("当前处于自动防护锁定，请用“解除锁定”（会先完整检查）。")
            if not state["claude_block"]:
                out("当前未隔离。")
                return
            self._release_checked(state, guard, "unisolate", "完整核验通过，已退出真实 IP 模式")
        out("已解除 Claude 隔离。")

    def recover(self, out=print):
        """Offline recovery must never race a queued or active strict transaction."""
        with util.StateLock(timeout=10):
            try:
                state, guard = snapshots.read()
            except snapshots.SnapshotError:
                guard = dict(GUARD_DEFAULTS)
            else:
                self._require_admin_mode(state)
            self._drain_held()
            try:
                self.remove_rules(recovery=True)
            except pfrules.PFError as exc:
                out("移除规则时出错（继续）：%s" % exc)
            policy.clear(guard)
            snapshots.commit(dict(STATE_DEFAULTS), guard)
        events.add("recover", "执行了紧急恢复：已移除 NetGuard 的 pf 规则并关闭断网保护",
                   [events.finding("user", "用户执行紧急恢复")])
        util.log("紧急恢复", "recover")
        out("已移除 NetGuard 的全部 pf 规则，断网保护已关闭。若仍不能上网，问题不在 NetGuard（见 README 排查）。")

    def whitelist(self, op, value=None, out=print):
        if op == "list":
            for entry in self.cfg["whitelist"] or ["（白名单为空）"]:
                out(entry)
            return
        if op == "sync-claudeguard":
            self._require_admin_mode()
            return self.sync_claudeguard_whitelist(value, out)
        with util.StateLock():
            self._require_admin_mode()
            cfg = config.load()
            wl = list(cfg["whitelist"])
            if op == "add":
                entry = config.normalize_whitelist_entry(value)
                if entry not in wl:
                    wl.append(entry)
            elif op == "remove":
                entry = config.normalize_whitelist_entry(value)
                if entry not in wl:
                    raise UserError("白名单里没有 %s" % entry)
                if len(wl) == 1 and self.read_state()["killswitch"]:
                    raise UserError("断网保护开启时不能删除最后一个白名单 IP（删空后无法核对出口）。"
                                    "请先添加新的 IP，再删除 %s。" % entry)
                wl.remove(entry)
            elif op == "import-claudeguard":
                user = self.probes.console_user()
                imported = config.claudeguard_whitelist(user[0]) if user else []
                if not imported:
                    raise UserError("没有从 ClaudeGuard 读到白名单（~/.config/claudeguard/config.json 的 allowed_ips）。")
                wl = sorted(set(wl) | set(imported))
            else:
                raise UserError("未知操作：%s" % op)
            cfg["whitelist"] = wl
            self.cfg = config.save(cfg)
            self.probes.cfg = self.cfg
            self._cfg_stamp = self._config_stamp()
        events.add("config", "白名单已更新（%s），共 %d 项" % (op, len(self.cfg["whitelist"])),
                   [events.finding("user", "用户修改白名单")])
        for entry in self.cfg["whitelist"] or ["（白名单为空）"]:
            out(entry)

    def whitelist_probe_path(self):
        """The authorized tunnel and its verified SOCKS listener, with a stable core identity."""
        tun = self.probes.tun_interface()
        if not tun or not tun.startswith("utun") or self.probes.route_interface() != tun:
            raise UserError("未确认公网经过有效的 TUN，未同步。")
        cores = self.probes.find_core()
        if len(cores) != 1 or not cores[0]["privileged"] or self.probes.proxy_config(cores).get("mode") != "global":
            raise UserError("未确认唯一且已授权的全局代理，未同步。")
        proxy = self.probes.isolated_proxy()
        if not proxy:
            raise UserError("找不到由当前代理内核监听的本机代理端口，未同步。")
        core = cores[0]
        return tun, proxy, core["pid"], core.get("start")

    def sync_claudeguard_whitelist(self, value, out):
        """Copy one consciously chosen exact address only after both proxy paths agree twice."""
        try:
            ip = str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise UserError("只接受单个 IP 地址。") from exc
        if "%" in ip or ip not in self.cfg["whitelist"]:
            raise UserError("此 IP 必须已作为单独地址保存在 NetGuard 白名单。")
        user = self.probes.console_user()
        home = self.probes.user_home(user) if user else None
        cg = self.probes.claudeguard()
        if not user or not home or self.probes.console_user() != user or \
                not (cg["installed"] and cg["fresh"] and cg.get("protection_enabled") is True):
            raise UserError("无法核实 ClaudeGuard 正在保护这个桌面用户，未同步。")
        path = os.path.join(home, ".config", "claudeguard", "config.json")
        initial_config = util.read_json(path, None)
        entries = config.claudeguard_entries(initial_config)
        if entries is None:
            raise UserError("无法读取 ClaudeGuard 白名单，未同步。")
        if config.ip_in_whitelist(ip, entries):
            out("%s 已在 ClaudeGuard 白名单。" % ip)
            return
        if cg.get("mode") not in (None, "vpn") or initial_config.get("connection_mode", "vpn") != "vpn":
            raise UserError("ClaudeGuard 当前未使用 VPN 模式，未同步。")

        identity = self.whitelist_probe_path()
        tun, proxy = identity[:2]
        url = config.DEFAULTS["check_url"]
        for _ in range(2):
            tun_ip = self.probes.egress(url, interface=tun)
            trace = self.probes.socks_trace(proxy, url, 8)
            proxy_ip = probes_mod.parse_trace(trace.stdout) if trace.returncode == 0 else None
            if tun_ip != ip or proxy_ip != ip:
                raise UserError("出口核验未一致返回 %s（TUN：%s，本机代理：%s），未同步。"
                                % (ip, tun_ip or "未取得", proxy_ip or "未取得"))
            if self.whitelist_probe_path() != identity:
                raise UserError("核验期间代理或 TUN 发生变化，未同步。")

        with util.StateLock():
            self._require_admin_mode()
            if self.whitelist_probe_path() != identity:
                raise UserError("同步前代理或 TUN 发生变化，未同步。")
            if self.probes.console_user() != user or ip not in config.load()["whitelist"]:
                raise UserError("核验期间桌面用户或 NetGuard 白名单发生变化，未同步。")
            if util.read_json(path, None) != initial_config:
                raise UserError("核验期间 ClaudeGuard 配置发生变化，未同步。")
            upstream = "/Library/Application Support/ClaudeGuard/Runtime/bin/claudeguard"
            command = upstream if os.path.isfile(upstream) else os.path.join(home, ".local", "bin", "claudeguard")
            result = util.run(["/usr/bin/sudo", "-n", "-H", "-u", user[0], "--", command, "add-ip", ip], timeout=15)
            if result.returncode != 0 or ip not in config.claudeguard_whitelist(user[0]):
                raise UserError("ClaudeGuard 白名单未能确认已加入 %s，请查看 ClaudeGuard 状态。" % ip)
        events.add("config", "已核验并同步单个 IP 到 ClaudeGuard", [events.finding("user", "用户确认同步出口")])
        out("已把 %s 同步到 ClaudeGuard。正常解锁仍需完整检查。" % ip)

    def _verify_physical(self, state, row):
        """Full diagnostics need positive enforcement evidence for each interface.

        On Darwin, a denied SYN can time out. Require the exact table entry
        AND rule counters to corroborate a denial. A bind failure never passes.
        """
        direct = state["direct"]
        label = "ng_direct_block" if direct else "ng_block_all"

        def probe(iface, target):
            before = self.pf.packet_count(label)
            address_before = self.pf.direct_denied(target) if direct else None
            result = self.probes.direct_probe(iface, target)
            code = (result.stdout or "").strip()
            if result.returncode == 0 and code and code != "000":
                row(False, "绑定 %s 仍能直连" % iface, "拦截未生效")
                return True
            if code != "000" or result.returncode not in ((7, 28) if direct else (7,)):
                row(False, "绑定 %s 直连拦截无法判定" % iface, "探测返回码 %s" % result.returncode)
                return False
            delta = self.pf.packet_count(label) - before
            if delta <= 0:
                row(False, "绑定 %s 直连拦截无法判定" % iface, "%s 未观察到包计数增加" % label)
            elif direct and self.pf.direct_denied(target) <= address_before:
                row(False, "绑定 %s 直连拦截无法判定" % iface, "自检地址未观察到出站拦截")
            else:
                message = "访问拦截表中的地址被拒绝" if direct else "直连被拦截"
                row(True, "绑定 %s %s" % (iface, message), "%s 包计数增加 %d" % (label, delta))
            return False

        try:
            with util.StateLock():
                # Recheck under the writer lock before adding a canary or
                # sending a probe. Initial inspection may have taken seconds.
                current = self.read_state()
                if (strict.mode(current) != "off" or current["pending"] or not current["killswitch"]
                        or state["rules_fp"] != current["rules_fp"]
                        or current["claude_block"] != state["claude_block"] or self._config_error
                        or current["direct"] != direct or self._config_stamp() != self._cfg_stamp
                        or not self.integrity(current)["complete"] or not self.token_live()):
                    row(False, "直连拦截无法判定", "规则、配置或保护状态未核实，未发送探测")
                    return
                if direct:
                    physical, _ = self.direct_canary(probe)
                else:
                    physical = self.probes.physical_interfaces()
                    for iface in physical:
                        probe(iface, self.cfg["bypass_probe_targets"][0])
                if not physical:
                    row(False, "直连拦截无法判定", "未找到活动的物理网卡")
                elif set(self.probes.physical_interfaces()) != set(physical):
                    row(False, "直连拦截无法判定", "物理网卡在自检过程中发生变化")
        except (pfrules.PFError, util.CommandError, OSError, snapshots.SnapshotError):
            row(False, "直连拦截无法判定", "无法读取规则计数、核对保护状态或完成探测")

    def verify(self, out=print):
        state = self.read_state()
        self._require_admin_mode(state)
        integ = self.integrity(state) if state["killswitch"] else None
        if integ is not None:
            integ["token_live"] = self.token_live()
        findings, obs = self.observe(state, integ, require=True)
        rows = []

        def row(ok, label, detail=""):
            rows.append(ok)
            out("%s %s%s" % ("✅" if ok else "❌", label, ("：" + detail) if detail else ""))

        row(bool(self.cfg["whitelist"]), "白名单", "%d 项" % len(self.cfg["whitelist"]))
        if self.checks_ordinary_exit():
            row(obs["egress_ok"], "普通出口在白名单", str(obs["egress"]))
        else:
            row(bool(obs["egress"]), "普通流量能经代理联网（出口只显示，不核对）", str(obs["egress"]))
        row(obs["claude_egress_ok"], "claude.ai 出口在白名单", str(obs["claude_egress"]))
        profile = obs.get("flclash") or {}
        client = profile.get("client") or "代理"
        row(obs["core"]["running"] and obs["core"]["privileged"], "%s 内核以 root 运行（TUN 已授权）" % client)
        row(bool(obs["tun"]), "TUN 网卡", str(obs["tun"]))
        row(bool(obs["tun"]) and obs.get("route") == obs["tun"], "公网流量经过 TUN", "路由接口 %s" % obs.get("route"))
        if state["killswitch"]:
            mismatches = [item["text"] for item in findings if item["key"] in ("core", "tun")]
            row(not mismatches, "当前代理与断网规则匹配", "；".join(mismatches))
        mode = profile.get("mode")
        if self.cfg["require_global_mode"]:
            if mode in ("global", "rule", "direct"):
                row(mode == "global", "%s 全局模式" % client, {"global": "全局", "rule": "规则", "direct": "直连"}[mode])
            elif client == "Clash Verge":
                row(False, "Clash Verge 全局模式", "无法从正在运行的内核读取")
            else:
                row(False, "FlClash 全局模式", "读不到配置，无法核对")
        row(state["killswitch"], "断网保护已开启")
        if integ is not None:
            row(integ["complete"], "pf 规则完整", "pf=%s 锚点引用=%s 规则=%s 条" % (
                integ["pf_enabled"], integ["main_anchor_ref"], integ["rule_count"]))
            row(integ.get("token_live", False), "pf 启用引用（token）有效")
            permits = obs.get("foreign_permits")
            row(permits == [], "检查其他防火墙规则是否允许绕过断网保护",
                "；".join(permits)[:300] if permits is not None else "规则不完整，无法核验")
            row(self.probes.dns_ok() and self.probes.dns_reachable(), "DNS 解析正常（含不经缓存的直接查询）")
            if state.get("direct"):
                out("ℹ️ 代理断开时：允许直连（Claude 立即隔离，代理恢复且检查通过后自动解除）")
                row(bool(state.get("direct_block")), "Claude 其他地址拦截表", "%d 个地址" % len(state.get("direct_block") or {}))
                check = state.get("direct_check") or {}
                row(domains.confirmed(check), "Claude 主站解析在 Anthropic 网段内",
                    ("主站解析未完成" if not check.get("primary") and not check.get("moved") else "、".join(check.get("moved") or []) or
                     "%s 核对（%s）" % (time.strftime("%m-%d %H:%M", time.localtime(check.get("at", 0))),
                                     "经代理 DoH" if check.get("via") == "doh" else "系统 DNS")))
            else:
                out("ℹ️ 局域网 DNS：%s（设置 %s）" % ("拦截" if state.get("dns_block") else "放行", self.cfg["block_lan_dns"]))
                others = self.probes.exemption_users(state.get("core_gid"), self.cfg["core_names"]) \
                    if state.get("core_gid") else []
                row(not others, "没有其他程序使用代理内核的放行身份联网", "、".join(others))
            self._verify_physical(state, row)
        if self.cfg["require_claudeguard"]:
            cg = obs.get("claudeguard") or {}
            row(cg.get("installed") and cg.get("fresh"), "ClaudeGuard 正在运行",
                "状态 %s，%s 秒前更新" % (cg.get("state"), cg.get("age")))
            row(cg.get("protection_enabled") is True, "ClaudeGuard 保护开启")
            row(cg.get("helper_loaded") is True, "ClaudeGuard root 网络助手在运行")
            if cg.get("ordinary_exit_allowed") is not None:
                row(cg["ordinary_exit_allowed"], "普通出口也在 ClaudeGuard 白名单", obs.get("egress") or "")
            row(cg.get("state") == "allowed" and cg.get("network_blocked") is not True and cg.get("network_ok") is not False,
                "ClaudeGuard 已验证出口并放行 Claude",
                "网络助手未放行" if cg.get("network_blocked") is True or cg.get("network_ok") is False else
                {"allowed": "已放行", "offline": "出口未验证", "blocked": "已拦截"}.get(cg.get("state"), "状态未知"))
            out("ℹ️ ClaudeGuard 兼容补丁：%s" % {"patched": "已应用", "original": "未应用（原版 61b61e1）",
                                               "unknown": "未知版本（ClaudeGuard 可能已升级）"}.get(cg.get("cg_patch"), "—"))
            row(cg.get("cli_hooked") is not False, "claude 命令经过 ClaudeGuard",
                "、".join(l["path"] for l in cg.get("cli_links") or []) or "未安装 Claude Code（不适用）")
            def installed(key, ok_key):
                if cg.get(ok_key) is None:
                    return "未安装（不适用）"
                return "、".join(cg.get(key) or [])
            row(cg.get("app_path_ok") is not False and cg.get("cli_path_ok") is not False,
                "ClaudeGuard 跟上了已安装的 Claude", "桌面版：%s；Claude Code：%s" % (
                    installed("app_installed", "app_path_ok"), installed("cli_installed", "cli_path_ok")))
        current, guard = snapshots.read()
        if state["killswitch"]:
            row(not current["pending"] and state["claude_block"] == current["claude_block"]
                and state["rules_fp"] == current["rules_fp"] and self.integrity(current)["complete"]
                and self.token_live() and self._config_stamp() == self._cfg_stamp and not self._config_error
                and not self.inspector().confirm_path(obs)
                and policy.verified(obs, self.clock()), "自检结束时代理、路由、设置和规则一致，核验未过期")
        row(not guard["lockdown"], "没有自动防护锁定",
            "；".join(guard.get("reasons") or []) if guard["lockdown"] else "")
        out("界面绿色只表示当前检查通过；真实停代理、睡眠唤醒、切换网络需另行验收（见 macos/ACCEPTANCE.md）。")
        return all(rows) and not findings
