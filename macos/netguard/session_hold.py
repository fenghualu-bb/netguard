"""Preserve a stopped process tree. This module can never authorize traffic.

The state lock owns transitions, not the independent process watchdog. The
watchdog may stop a stale client while a full inspection is blocked in I/O.
Only the sampler can continue it, after a NEW committed, exact-exit TUN grant.
"""
import threading

from . import direct, events, flow_cut, freeze, held_sockets, policy, recovery, session_actions
from . import recheck, state as snapshots, strict, util


def exit_mode(svc, state):
    # An existing pause has explicit ownership. A configuration change alone
    # must never convert it to a mass termination or authorize continuation.
    return svc.cfg.get("claude_risk_action") == "exit" and not state.get("session_hold")


def supported(svc, state):
    """Independent pinned-exit and tunnel proofs apply to BOTH policies."""
    cfg = svc.cfg
    return (svc._killer is None and state["killswitch"] and not state.get("direct")
            and not state.get("pending") and "strict" not in state and not strict.required()
            and not policy.check_ordinary(cfg) and cfg["proxy_down"] == "block"
            and cfg["require_global_mode"] and not cfg["require_claudeguard"]
            and not svc._config_error and bool(strict.target(cfg)))


def expired_candidate(svc, state, guard, obs, findings):
    """A prior grant identifies a path, never a lease. Only an empty,
    observed curl timeout since that grant qualifies for post-lock checks.
    No candidate crosses a daemon restart, a route event or an admin edit.
    """
    origin = svc._last_origin
    now = svc.clock()
    if (not origin or not supported(svc, state) or not guard["enabled"] or state["claude_block"]
            or guard["lockdown"] or guard["check_error"] or guard["manual_required"]
            or obs.get("claude_egress") or not obs.get("proxy_up") or obs.get("mode_unknown")
            or obs.get("path_changed") or obs.get("foreign_permits") or svc._path_changed
            or not getattr(svc.probes, "empty_trace_timeout", False)
            or not policy.EXIT_TTL <= now - guard["last_verified"] < 2 * policy.EXIT_TTL
            or [f["key"] for f in findings] != ["unverified"]
            or origin != (direct.path_key(obs), guard["last_verified"], svc._cfg_stamp, guard["triggers"])
            or not origin[0] or svc._config_stamp() != svc._cfg_stamp):
        return None
    return recheck.TimeoutRecovery(origin[0], strict.target(svc.cfg), svc._cfg_stamp, recheck.revision(),
                                   guard["triggers"] + 1, now, util.elapsed(),
                                   svc._isolation_failures, held=True)


def expired_silence(svc, state, guard, obs, findings):
    """The proof ran out while claude.ai gave no answer on an unchanged path."""
    origin = svc._silent_origin
    return bool(origin and exit_mode(svc, state) and supported(svc, state)
                and not obs.get("claude_egress") and obs.get("proxy_up") and not obs.get("mode_unknown")
                and not obs.get("path_changed") and not obs.get("foreign_permits") and not svc._path_changed
                and obs.get("claude_peer") != "differs"
                and [f["key"] for f in findings] == ["unverified"] and not guard["check_error"]
                and policy.EXIT_TTL <= svc.clock() - guard["last_verified"] < 2 * policy.EXIT_TTL
                and origin == (direct.path_key(obs), guard["last_verified"], svc._cfg_stamp, guard["triggers"])
                and svc._config_stamp() == svc._cfg_stamp)


class Sessions:
    def __init__(self, svc):
        self.svc = svc
        self.lock = threading.RLock()
        self._manager = None
        self.broken = False
        self.count = 0
        self.cut_stage = None
        self.repaired_at = 0.0

    def manager(self):
        if self._manager is None:
            self._manager = freeze.Hold(self.svc.engine)
        return self._manager

    def pending(self):
        try:
            return self.svc._killer is None and self.manager().pending()
        except freeze.Error:
            self.fail("暂停记录不可读")
            return True

    def stop(self):
        with self.lock:
            if not self.broken:
                try:
                    m = self.manager()
                    try:
                        observed = m.hold()
                        if getattr(m, "repaired", False) is True:
                            self.repaired_at = util.elapsed()
                            self.svc._timeout_recovery = None
                            self.svc._isolation_failures += 1
                            recovery.note(self.svc.read_guard(), "journal_restored",
                                          "已从当前启动会话的完整备份恢复暂停记录，仍需重新核验")
                        count = getattr(m, "owned_count", None)
                        self.count = count if type(count) is int else observed
                    except freeze.Busy:
                        self.count = m.confirm_contention()
                    return True
                except Exception as exc:
                    self.fail(str(exc) if isinstance(exc, freeze.Error) else type(exc).__name__)
            return False

    def fail(self, reason):
        if not self.broken:
            self.broken = True
            self.svc._isolation_failures += 1
            self.svc._timeout_recovery = None
            try:
                incident = snapshots.read()[1]["triggers"]
            except snapshots.SnapshotError:
                incident = None
            events.add("hold_failed", "未能持续确认会话隔离，改用强制终止（%s）" % reason,
                       detail={"incident": incident, "stage": reason})

    def terminate(self):
        with self.lock:
            self.count = 0
            try:
                return self.manager().terminate()
            except Exception as exc:
                util.log("暂停记录清理失败（%s）" % type(exc).__name__, "watch")
                return self.svc.engine.isolate_now()

    def enforce(self):
        """Re-read after taking the mutex. Never act on a pre-resume snapshot."""
        with self.lock:
            try:
                state, guard = snapshots.read()
                stale = policy.stalled(state, guard, self.svc.clock())
            except snapshots.SnapshotError:
                return self.svc._enforce_block()
            if exit_mode(self.svc, state) and not self.pending():
                if state["claude_block"] or stale:
                    return self.svc._enforce_block()
                return 0
            if not (state["claude_block"] or stale or state.get("session_hold")):
                if not self.pending():
                    return 0
                # The watchdog got here before the sampler. Only a fresh
                # grant from the latter can wake the processes it stopped.
                if not guard["enabled"] or not supported(self.svc, state):
                    return self.svc._enforce_block()
            if ((state.get("session_hold") or stale or not state["claude_block"])
                    and guard["enabled"] and supported(self.svc, state) and self.stop()):
                return 0
            return self.svc._enforce_block()

    def exited(self):
        """Only a current inventory may confirm exit. Never signal on release."""
        try:
            with self.lock, self.svc.engine.lock:
                if self.pending() or self.broken or self.svc._process_error:
                    return False
                # An empty machine inventory cannot establish process death.
                rows = self.svc.engine.snapshot()
                return bool(rows) and not self.svc.engine.classify(rows)["entries"]
        except Exception:
            return False

    def cut(self, state):
        """Caller has loaded and read back the restrictive anchor and token."""
        s = self.svc
        self.cut_stage = "隔离路径"
        try:
            if (not supported(s, state) or not state.get("iso_tun")
                    or state["iso_tun"] != s.probes.tun_interface()
                    or state["iso_tun"] != s.probes.route_interface()
                    or state.get("iso_binding") != s.probes.tun_binding(state["iso_tun"])
                    or state.get("iso_identity") != s.inspector().identity()
                    or s.foreign_permits(tunnel=state["iso_tun"])):
                return False
            try:
                flow_cut.revoke(s.pf, s.cfg, state)
            except flow_cut.Failure as exc:
                self.cut_stage = exc.stage
                if (exc.stage not in ("连接表读取", "连接表复读")
                        or not (self.exited() if exit_mode(s, state) else self.stop())
                        or not s.integrity(state)["complete"] or not s.token_live()
                        or s.inspector().identity() != state["iso_identity"]
                        or s.probes.tun_binding(state["iso_tun"]) != state["iso_binding"]
                        or s.foreign_permits(tunnel=state["iso_tun"])):
                    raise
                # One bounded *read only* check. Two fully readable empty
                # state scans are required. Never replay a removal.
                flow_cut.revoke(s.pf, s.cfg, state, read_only=True)
                recovery.note(s.read_guard(), "flow_rechecked", "已在隔离中重新读全连接表，未发现旧连接")
            self.cut_stage = "隔离后路径"
            return (s.token_live() and s.inspector().identity() == state["iso_identity"]
                    and s.probes.tun_interface() == state["iso_tun"]
                    and s.probes.route_interface() == state["iso_tun"]
                    and s.probes.tun_binding(state["iso_tun"]) == state["iso_binding"])
        except Exception as exc:
            self.cut_stage = getattr(exc, "stage", self.cut_stage)
            util.log("旧连接隔离检查未通过（%s）" % self.cut_stage, "watch")
            return False

    def validate(self, state, guard, integ):
        """Re-prove a held isolation on every tick, including refresh,
        replacement and daemon restart. Never leave a soft hold on uncertainty.
        """
        if (state["claude_block"] and exit_mode(self.svc, state)
                and state.get("claude_pin_required") and "strict" not in state and not state.get("direct")):
            if integ and integ.get("complete") and integ.get("token_live") and self.cut(state):
                return True
            self.svc._timeout_recovery = None
            if (self.svc._quiet and integ and integ.get("complete") and integ.get("token_live")
                    and self.cut_stage in ("连接表读取", "连接表复读")):
                # The table could not be read this once. The rules are intact and
                # nothing is unlocked on it: start counting again, do not give up.
                self.svc._quiet.first = None
                return False
            if not guard["manual_required"]:
                guard.update(manual_required=True, last_verified=0)
                recovery.note(guard, "release_refused", "旧连接或隔离状态无法核对，继续阻断并要求重新核验")
                snapshots.commit(state, guard)
            return False
        if not state.get("session_hold") or not state["claude_block"]:
            return True
        if (not self.broken and integ and integ.get("complete") and integ.get("token_live")
                and self.cut(state) and not self.broken):
            return True
        with self.lock:
            self.fail((self.cut_stage if integ and integ.get("complete") and integ.get("token_live")
                       else "隔离规则与令牌") or "隔离期间防护未持续核实")
            recovery.clear_wait(guard)
            recovery.cancel(guard, "隔离完整性未确认，请重新核验")
            self.svc.kill_claude()
            state.pop("session_hold", None)
            guard["manual_required"] = True
            snapshots.commit(state, guard)
        return False

    def waiting(self, state, guard, exc, *, restore=False):
        """Never count a failed continuation as a second path incident.

        Before release the original restriction is still committed. A late
        socket after switching to the normal TUN rules requires reinstating
        the restrictive anchor. _restrict independently verifies the freeze,
        firewall, token, path and flow revocation or applies hard containment.
        """
        s = self.svc
        message = held_sockets.WAIT[exc.code]
        s._last_origin = None
        guard.update(session_wait=exc.code, session_detail=exc.summary,
                     session_half_closed=exc.half_closed,
                     session_blockers=exc.members, last_verified=0, session_stage="wait")
        if restore:
            s._timeout_recovery = None
            guard.pop("session_request", None)
            state["session_hold"] = True
            guard.update(lockdown=True, manual_required=True, reason_codes=["unverified"],
                         reasons=[message], last_findings=[message])
            _, ok = s._restrict(state, guard, check_base=True)
            if not ok or self.broken or not state.get("session_hold"):
                return False
        else:
            snapshots.commit(state, guard)
        recovery.note(guard, "session_waiting", message + "，继续隔离并保留暂停的进程",
                      reason=exc.code, summary=exc.summary, count=len(exc.members))
        return False

    def refresh_wait(self, state, guard):
        if not (state.get("session_hold") and guard.get("session_wait") and not guard.get("session_request")):
            return
        try:
            held_sockets.before_release(self.manager(), seconds=0)
        except held_sockets.Waiting as exc:
            guard.update(session_wait=exc.code, session_detail=exc.summary, session_blockers=exc.members,
                         session_half_closed=exc.half_closed)
        except (freeze.Error, held_sockets.Error, OSError):
            recovery.clear_wait(guard)
            guard["session_note"] = "暂停记录尚未确认，请重新核验"
        else:
            recovery.clear_wait(guard)
            guard["session_stage"] = "verify"
            recovery.note(guard, "session_drained", "旧连接等待已结束，仍需通过完整核验")

    def details(self, state, guard, integ):
        result = dict(session_hold=True, session_count=self.count,
                      session_attempts=guard.get("session_attempts", 0))
        req = guard.get("session_request")
        if req and recovery.current(self.svc, state, guard, req):
            result["session_until"] = int(req["start"] + recheck.WINDOW)
        if guard.get("session_risk"):
            codes = guard["session_risk"]
            if {"egress", "egress_claude", "exit_changed"}.intersection(codes):
                result["session_risk"] = "曾检测到出口与登记地址或白名单不符，请重新核验"
            else:
                result["session_risk"] = "隔离期间保护条件有变化，请重新核验"
        if guard.get("session_note"):
            result["session_note"] = guard["session_note"]
        if guard.get("session_stage"):
            result["session_stage"] = guard["session_stage"]
        try:
            count, choices, complete = session_actions.describe(self.manager(), self.svc.probes, guard)
            result["session_count"] = count
        except (freeze.Error, OSError):
            result["session_note"] = "无法核实暂停名单，继续保持隔离"
            result.pop("session_count", None)
            return result
        if (state["claude_block"] and guard["lockdown"] and integ.get("complete")
                and integ.get("token_live")):
            result["session_choices"] = choices
            wait = guard.get("session_wait")
            if wait and not complete and not result.get("session_risk"):
                # Display only. A disappearing owner never authorizes release.
                pending = bool(result.get("session_until"))
                result["session_stage"] = "recheck" if pending else "verify"
                result.setdefault("session_note", "暂停名单已变化，保持隔离。" +
                                  ("后台将重新核验剩余连接。" if pending else "请重新核验。"))
            elif count and isinstance(wait, str) and wait in held_sockets.WAIT and not result.get("session_risk"):
                reason = guard.get("session_detail") or held_sockets.WAIT[wait]
                result.update(session_waiting=True, session_wait_reason=reason)
                if guard.get("session_half_closed") is True:
                    result["session_half_closed"] = True
        return result

    def publish(self, state, guard, grant, *, retirement=None):
        """Called under StateLock only after the regular final path check."""
        s = self.svc
        with self.lock:
            if not state.get("session_hold") and not self.pending():
                snapshots.commit(state, guard, flow_grant=grant)
                if self._manager is not None:
                    self._manager.late = False
                self.broken = False
                return bool(grant)
            if not grant:
                snapshots.commit(state, guard)
                return False

            obs = guard["observations"]
            address = obs.get("claude_egress")
            if (not supported(s, state) or not address or address != strict.target(s.cfg)
                    or not s.integrity(state)["complete"] or not s.token_live()
                    or s.foreign_permits(tunnel=obs["tun"]) or s.inspector().confirm_path(obs)
                    or s._cfg_stamp != s._config_stamp()
                    or policy.flow_grant(state, guard, s.cfg, s._cfg_stamp, s.clock()) != grant):
                s._lock(state, guard, [events.finding("exit_changed", "恢复会话前未确认原登记出口和保护路径")])
                return False
            if self.pending():
                try:
                    if retirement is not None and not retirement.installed(s, state):
                        return self.waiting(state, guard, held_sockets.Waiting("unreadable"), restore=True)
                    retired = held_sockets.prepare(self.manager(), retirement=retirement)
                    if retired:
                        recovery.note(guard, "session_network", "已关闭 %d 个仍持有旧连接的网络辅助进程" % retired,
                                      retired=retired)
                except held_sockets.Waiting as exc:
                    return self.waiting(state, guard, exc, restore=True)
                except Exception:
                    self.fail("暂停记录、进程身份或网络辅助进程回收未确认")
                    s._lock(state, guard, [events.finding("unverified", "旧连接未可靠撤销，拒绝恢复会话")])
                    return False
                if (not s.integrity(state)["complete"] or not s.token_live()
                        or s.inspector().confirm_path(obs) or strict.target(s.cfg) != address
                        or s._config_stamp() != s._cfg_stamp
                        or policy.flow_grant(state, guard, s.cfg, s._cfg_stamp, s.clock()) != grant):
                    s._lock(state, guard, [events.finding("unverified", "核对旧连接期间原授权已失效")])
                    return False
            if retirement is not None and retirement.covered:
                if not retirement.installed(s, state) or not recovery.route_stable(s):
                    return self.waiting(state, guard, held_sockets.Waiting("unreadable"), restore=True)
                recovery.note(guard, "half_retired", "已核实半关闭旧连接的精确拒绝规则，保留原会话",
                              count=len(retirement.covered))
            releasing = state.pop("session_hold", None)
            attempts = guard.pop("session_attempts", 0)
            snapshots.commit(state, guard, flow_grant=grant)

            def authorized():
                current, saved, issued = snapshots.read_with_grant()
                return (issued == grant and s._config_stamp() == s._cfg_stamp
                        and not current.get("session_hold") and strict.target(s.cfg) == address
                        and (not retirement or not retirement.covered or
                             (retirement.installed(s, current) and s.token_live() and recovery.route_stable(s)))
                        and policy.flow_grant(current, saved, s.cfg, s._cfg_stamp, s.clock()) == grant)

            try:
                n = self.manager().resume(authorized)
                if not authorized():
                    raise freeze.Error("authorization no longer current")
            except freeze.Delayed:
                guard["session_attempts"] = attempts
                return self.waiting(state, guard, held_sockets.Waiting("resume"), restore=True)
            except Exception as exc:
                self.fail(str(exc) if isinstance(exc, freeze.Error) else "恢复时身份或授权变化")
                s._lock(state, guard, [events.finding("unverified", "恢复会话时身份或授权变化，保持隔离")])
                return False
            self.broken = False
            self.count = 0
            self.manager().late = False
            self.repaired_at = 0.0
            if n:
                recovery.note(guard, "session_resumed", "登记出口与新隧道授权已核验，已恢复 %d 个原进程" % n,
                              resumed=n, attempt=attempts)
            if releasing:
                recovery.note(guard, "release", "登记出口与新隧道核验通过，会话恢复检查完成", resumed=n,
                              attempt=attempts)
            return True
