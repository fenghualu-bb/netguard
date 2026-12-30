"""Restricted, bounded requests for a fresh inspection. Never a flow grant.

A controller and the sampler live in separate processes. The controller
may request another complete check, but only the sampler can complete the
handoff while the *same* isolation, policy, target and clocks are current.
Automatic requests additionally require the original live TimeoutRecovery.
"""
import hashlib
import json

from . import direct, events, policy, recheck, state as snapshots, strict, util


def clear_wait(guard):
    for key in ("session_wait", "session_detail", "session_blockers", "session_half_closed"):
        guard.pop(key, None)


def clear(guard):
    clear_wait(guard)
    for key in ("session_request", "session_note", "session_attempts", "session_risk", "session_stage"):
        guard.pop(key, None)


def note(guard, kind, text, **fields):
    fields.setdefault("attempt", guard.get("session_attempts", 0))
    events.add(kind, text, detail=dict(incident=guard["triggers"], **fields))


def cancel(guard, reason):
    if guard.pop("session_request", None) is not None:
        note(guard, "recheck_cancelled", reason)
    guard["session_note"] = reason


def _basis(svc, state, guard):
    values = [guard["triggers"], guard["since"], guard["reason_codes"], guard["manual_required"],
              svc._cfg_stamp, policy.config_key(svc.cfg), strict.target(svc.cfg), state["rules_fp"],
              state.get("iso_identity"), state.get("iso_tun"), state.get("iso_binding"),
              sorted(state.get("iso_addresses", [])), state.get("core_gid")]
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def request(svc, state, guard, obs, retry):
    # A repeated click never renews an outstanding manual request.
    # The daemon cannot convert expired automatic evidence into a manual request.
    previous = guard.get("session_request")
    if previous and current(svc, state, guard, previous):
        return previous
    if retry:
        start, timer = retry.started, retry.timer
    else:
        start, timer = svc.clock(), util.elapsed()
    guard["session_request"] = dict(start=start, timer=timer, clock_source=util.CLOCK_SOURCE,
                                    path=direct.path_key(obs),
                                    auto=bool(retry), basis=_basis(svc, state, guard))
    guard.pop("session_note", None)
    return guard["session_request"]


def rejection(svc, state, guard, req, obs=None):
    """A stable, non-sensitive reason for rejecting a pending request, or None."""
    from .session_hold import supported
    # Never reinterpret an untagged, interpreter-relative timestamp on upgrade.
    if not isinstance(req, dict) or req.get("clock_source") != util.CLOCK_SOURCE:
        return "clock_source"
    if (set(req) != {"start", "timer", "clock_source", "path", "auto", "basis"}
            or type(req["auto"]) is not bool or not isinstance(req["path"], str) or not req["path"]
            or any(type(req[k]) not in (float, int) or not 0 <= req[k] <= 2**53
                   for k in ("start", "timer"))):
        return "invalid_request"
    try:
        wall, elapsed = svc.clock() - req["start"], util.elapsed() - req["timer"]
    except (OSError, ValueError, OverflowError, TypeError, AttributeError):
        return "clock_invalid"
    if not (wall >= 0 and elapsed >= 0):
        return "clock_invalid"
    if not (wall < recheck.WINDOW and elapsed < recheck.WINDOW):
        return "expired"
    if not svc._cfg_stamp or svc._cfg_stamp != svc._config_stamp() or svc._config_error:
        return "configuration"
    if svc._path_changed or (obs is not None and (direct.path_key(obs) != req["path"] or obs.get("path_changed"))):
        return "path_changed"
    if svc.sessions.repaired_at and req["timer"] <= svc.sessions.repaired_at:
        return "journal_changed"
    if (svc._watch_error or svc._process_error or svc.sessions.broken
            or not guard["lockdown"] or not guard["enabled"] or guard.get("check_error")
            or not state.get("session_hold") or not state.get("claude_block") or state.get("iso_unverified")
            or not supported(svc, state) or req["basis"] != _basis(svc, state, guard)):
        return "isolation_changed"
    if req["auto"]:
        retry = svc._timeout_recovery
        if (not retry or not svc._recheck_current(retry) or not retry.isolated(state, guard)
                or retry.path != req["path"] or retry.started != req["start"] or retry.timer != req["timer"]
                or (retry.transfer and not retry.transfer.consistent(retry.exit_ip))
                or (retry.deadline_evidence and not retry.deadline_evidence.timeouts_only())):
            return "automatic_evidence"
    return None


def current(svc, state, guard, req, obs=None):
    return rejection(svc, state, guard, req, obs) is None


def route_stable(svc):
    if svc._route_events and svc._route_events.wait(.001):
        svc._path_changed = True
    return not svc._path_changed


def risk(svc, guard, findings):
    """Latch new risk while isolated, including against a previously clean attempt."""
    relevant = [f for f in findings if f["key"] != "unverified"]
    if not relevant:
        return
    codes = sorted({f["key"] for f in relevant})
    prior = guard.get("session_risk")
    # A transport failure must never hide a previously observed IP conflict.
    strong = {"egress", "egress_claude", "exit_changed", "pf_bypass", "killswitch"}
    if prior and strong.intersection(prior) and not strong.intersection(codes):
        codes = sorted(set(codes).union(prior))
    if codes != prior:
        note(guard, "isolation_risk", "隔离期间发现新的风险，需重新人工核验", codes=codes)
    guard["session_risk"] = codes
    guard["manual_required"] = True
    clear_wait(guard)
    cancel(guard, "隔离期间发现新的风险，请重新核验")
    svc._timeout_recovery = None


def restart(svc):
    # A request never survives a daemon restart or a crash between phases.
    with util.StateLock():
        state, guard = snapshots.read()
        if guard.get("session_request"):
            cancel(guard, "守护进程已重启，请重新核验")
            snapshots.commit(state, guard)


_REASONS = {
    "expired": "本次恢复申请已超过 %d 秒有效期" % recheck.WINDOW,
    "clock_source": "恢复申请的计时来源已更换或无法确认",
    "invalid_request": "恢复申请记录不完整",
    "clock_invalid": "系统计时回退或无法读取",
    "configuration": "保护配置已变化或无法核对",
    "path_changed": "核验期间网络路径发生变化",
    "journal_changed": "暂停名单已复原，原申请失效",
    "isolation_changed": "隔离状态或保护条件发生变化",
    "automatic_evidence": "自动复核所需的原始记录已失效",
    "tunnel_invalid": "隧道核验出现异常",
}


def fail_closed(svc, state, guard, stage):
    # The normal watchdog remains active. Durably refuse release and undo
    # any attempted switch. Never reuse an earlier "clean" state.
    guard["session_stage"] = stage
    guard["manual_required"] = True
    guard["last_verified"] = 0
    cancel(guard, _REASONS.get(stage, "恢复条件变化") + "，保持隔离，请重新核验")
    note(guard, "release_refused", guard["session_note"], stage=stage)
    snapshots.commit(state, guard)
    svc._timeout_recovery = None


def reference_only(svc, state, guard, obs, findings):
    """A missing ordinary reference cannot authorize release. The only
    retryable kind is a confirmed empty timeout under continuous isolation."""
    return (getattr(svc.probes, "reference_retryable", False) is True
            and not obs.get("egress") and all(f["key"] == "unverified" for f in findings)
            and not guard["manual_required"] and not guard.get("session_risk")
            and guard["reason_codes"] == ["unverified"] and policy.verified(obs, svc.clock())
            and obs["claude_egress"] == strict.target(svc.cfg) and not svc.inspector().confirm_path(obs)
            and not svc._direct.pending and svc._cfg_stamp == svc._config_stamp()
            and route_stable(svc) and svc.integrity(state)["complete"] and svc.token_live()
            and state.get("iso_tun") == obs["tun"] and state.get("iso_identity") == obs["identity"]
            and state.get("iso_binding") == obs["tun_binding"])


def progress(svc, state, guard, req):
    from .service import UserError
    reason = rejection(svc, state, guard, req)
    if reason or not route_stable(svc):
        fail_closed(svc, state, guard, reason or "path_changed")
        return False
    retry = svc._timeout_recovery if req["auto"] else None
    try:
        svc._release_checked(state, guard, "auto" if retry else "release", "",
                             retry=retry, enrolled=strict.target(svc.cfg), request=req)
    except UserError:
        # Waiting and rejection are different outcomes. A fresh verification
        # after an old socket disappears is still required in either case.
        if guard.get("session_request") and guard.get("session_stage") in ("wait", "tun_wait", "reference_wait", "transport_wait"):
            if retry:
                retry.version = recheck.revision()
        elif guard.get("session_request"):
            fail_closed(svc, state, guard, rejection(svc, state, guard, req) or "rejected")
        else:
            svc._timeout_recovery = None
    return True


def prepare(svc, state, guard, obs, req, enrolled, *, retirement=None):
    """The original PF isolation must still be installed throughout this step."""
    from . import held_sockets
    from .service import UserError
    clear_wait(guard)
    guard["session_stage"] = "tunnel"
    guard.pop("session_note", None)

    def valid():
        return (current(svc, state, guard, req, obs) and route_stable(svc)
                and strict.target(svc.cfg) == enrolled and policy.verified(obs, svc.clock())
                and not svc.inspector().confirm_path(obs) and svc.token_live()
                and svc.integrity(state)["complete"] and not svc.foreign_permits(tunnel=obs["tun"]))

    if not valid():
        raise UserError("核验请求或路径已变化")
    rejected = False
    try:
        result = svc.probes.held_tun(svc, state, dict(obs))
    except Exception as exc:
        # No exception text, addresses, or raw response in events.
        result = None
        rejected = True
        note(guard, "tun_probe_failed", "隔离中未完成隧道核验", error=type(exc).__name__)
    if not valid():
        # Restore an interrupted PF transaction immediately, even if the
        # next ordinary tick is delayed. No release after a repaired change.
        if not svc.integrity(state)["complete"] or not svc.token_live():
            svc.sessions.validate(state, guard, svc.ensure_rules(state))
        raise UserError("核验期间隔离或路径发生变化")
    if rejected:
        fail_closed(svc, state, guard, "tunnel_invalid")
        raise UserError("隧道结果或隔离条件异常，需重新核验")
    if not result:
        guard.update(session_stage="tun_wait", session_note="隧道核验未取得完整结果，保持隔离并重试")
        note(guard, "tunnel_waiting", guard["session_note"])
        snapshots.commit(state, guard)
        raise UserError("隧道核验未确认")
    if result != enrolled:
        risk(svc, guard, [events.finding("exit_changed", "隧道出口不匹配")])
        guard.update(reason_codes=["exit_changed"], reasons=["隧道出口与登记地址不符"],
                     last_findings=["隧道出口与登记地址不符"], last_verified=0, observations={})
        snapshots.commit(state, guard)
        raise UserError("隧道出口与登记地址不符，保持隔离")
    # A second process may have appeared during the network measurements.
    # Keep isolation until every held descriptor and kernel state is checked.
    if not svc.sessions.stop():
        svc.sessions.validate(state, guard, dict(svc.integrity(state), token_live=svc.token_live()))
        raise UserError("会话暂停中断")
    try:
        if svc.sessions.pending():
            retired = held_sockets.prepare(svc.sessions.manager(), retirement=retirement)
            if retired:
                note(guard, "session_network", "已确认退出 %d 个旧网络助手" % retired, retired=retired)
    except held_sockets.Waiting as exc:
        svc.sessions.waiting(state, guard, exc)
        raise UserError(str(exc)) from None
    except Exception as exc:
        svc.sessions.fail("暂停身份或旧连接未确认（%s）" % type(exc).__name__)
        svc.sessions.validate(state, guard, dict(svc.integrity(state), token_live=svc.token_live()))
        raise UserError("暂停记录或连接检查失败") from None
    if not valid() or not svc.sessions.validate(state, guard, dict(svc.integrity(state), token_live=svc.token_live())):
        raise UserError("旧连接检查期间恢复条件变化")
    queues = svc.probes.handoff_tcp(state)
    if not isinstance(queues, list):
        text = "尚未确认受保护目标的连接队列"
        guard.update(session_stage="transport_wait", session_note=text + "，保持隔离并重新检查")
        note(guard, "transport_waiting", guard["session_note"])
        snapshots.commit(state, guard)
        raise UserError(text)
    if retirement is not None:
        try:
            retirement.confirm(svc, state, queues)
        except held_sockets.Waiting as exc:
            svc.sessions.waiting(state, guard, exc)
            raise UserError(str(exc)) from None
        if retirement.covered and not svc.sessions.validate(
                state, guard, dict(svc.integrity(state), token_live=svc.token_live())):
            raise UserError("未能重新确认半关闭连接已隔离")
    if not valid():
        raise UserError("检查连接队列时保护条件变化")
    # Keep the OLDER measurement timestamp. No new TTL for this handoff.
    obs.update(claude_egress=result, claude_egress_ok=True, claude_egress_why=None,
               tunnel_verified=True)
    guard["session_stage"] = "resume"
    return queues


def verify_empty(svc, state, guard, obs, enrolled):
    from .service import UserError
    result = None
    ok = False
    try:
        if svc.sessions.cut(state) and not svc.sessions.pending() and route_stable(svc):
            result = svc.probes.held_tun(svc, state, dict(obs))
            queues = svc.probes.handoff_tcp(state)
            ok = bool(result == enrolled == strict.target(svc.cfg) and isinstance(queues, list)
                      and policy.verified(obs, svc.clock())
                      and svc._cfg_stamp == svc._config_stamp() and svc.token_live()
                      and svc.integrity(state)["complete"] and svc.sessions.cut(state)
                      and not svc.sessions.pending() and not svc.inspector().confirm_path(obs)
                      and route_stable(svc))
    except Exception:
        ok = False
    if not ok:
        if result and result != enrolled:
            guard.update(manual_required=True, reasons=["隔离中隧道出口与登记地址不符"],
                         reason_codes=["exit_changed"], last_verified=0)
            snapshots.commit(state, guard)
        svc.ensure_rules(state)
        raise UserError("未确认隔离中的独立隧道出口或旧连接，保持隔离")
    return queues
