"""Operator-initiated close *inside* isolation. Never resume or grant here.

Only the administrative CLI can execute this command. Its only parameter
is a ticket derived from the current incident and a verified cohort. The
workbench cannot supply a signal, path, PID, target user or role.
"""
from collections import defaultdict
import errno
import hashlib
import json
import re
import signal
import time

from . import events, freeze, held_sockets, procs, state as snapshots, util


def _console(probe):
    owner = probe.console_user()
    return owner[1] if owner and type(owner[1]) is int and owner[1] > 0 else None


def _groups(held, guard, uid):
    families = defaultdict(list)
    for row in held.values():
        if uid and row["uid"] == uid == row["ruid"]:
            families[row["family"]].append(row)
    blocked = guard.get("session_blockers", [])
    if not isinstance(blocked, list) or any(
            not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key) for key in blocked):
        raise freeze.Error("无法核实旧连接名单")
    # Authentication may outlast a recheck. Bind the confirmation to the
    # observed blockers, including changes within a still-blocked group,
    # without invalidating it for a routine resample or a different FD order.
    evidence = [sorted(blocked), guard.get("session_half_closed") is True,
                guard.get("session_wait"), guard.get("session_detail"), guard.get("session_risk")]
    for group in sorted(families.values(), key=lambda seq: min(r["start"] for r in seq)):
        rows = sorted(group, key=lambda r: r["pid"])
        units = defaultdict(list)
        for row in rows:
            if "unit" in row or row["role"] == "embedded":
                units[row.get("unit", row["pid"])].append(row)
        options = [("embedded", subset) for subset in units.values()]
        if not any(subset == rows for _, subset in options):
            kind = ("cli" if rows[0]["origin"] == "cli" else
                    "desktop" if any(r["role"] == "main" for r in rows) else "detached")
            options.append((kind, rows))
        for scope, subset in options:
            # A confirmation is invalid after any change to the family,
            # incident or console user, even if the displayed count is equal.
            value = [guard["triggers"], guard["since"], uid, scope, rows, [r["pid"] for r in subset], evidence]
            ticket = hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
            yield dict(ticket=ticket, kind=scope, count=len(subset), late=rows[0]["late"],
                       started=min(r["start"][0] for r in subset),
                       blocked=any(block_key(r) in blocked for r in subset)), subset


def block_key(row):
    # Correlate only within a single hold. No PID is exported as status.
    return hashlib.sha256(repr((row["family"], row["pid"], row["start"])).encode()).hexdigest()


def describe(manager, probe, guard):
    rows = manager.snapshot()
    choices = [item for item, _ in _groups(rows, guard, _console(probe))]
    choices.sort(key=lambda item: (not item["blocked"], item["count"], item["started"], item["ticket"]))
    # A CLI can publish the new count before the next sampler tick.
    # Never associate the previous aggregate reason with a different
    # cohort, even when one of several original blockers is still alive.
    present = {block_key(row) for row in rows.values() if row.get("family")}
    complete = all(key in present for key in guard.get("session_blockers", []))
    return len(rows), choices, complete


def _close(manager, probe, guard, ticket):
    with freeze._locked(manager.engine):
        rows, changing = freeze._read()
        if changing or freeze._maintenance():
            raise freeze.Error("进程保护正在变更")
        uid = _console(probe)
        match = [(item, group) for item, group in _groups(rows, guard, uid) if item["ticket"] == ticket]
        if len(match) != 1:
            raise freeze.Error("暂停对象已变化，请刷新后重新选择")
        item, group = match[0]
        if any(procs.stopped_if_same(row) is not True for row in group):
            raise freeze.Error("会话状态已变化，本次未执行")
        # All signal recipients are already recorded as stopped. Never
        # remove an entry on successful delivery alone. The ordinary hold
        # can reconcile exits if this operation is interrupted at any point.
        sent = 0
        for row in group:
            if _console(probe) != uid or procs.stopped_if_same(row) is not True:
                break
            result = manager.engine.sender(row, signal.SIGKILL)
            if result not in (0, errno.ESRCH):
                break
            sent += int(result == 0)
        until = time.monotonic() + .08
        pending = list(group)
        while pending:
            pending = [r for r in pending if not held_sockets.departed(r)]
            if not pending or time.monotonic() >= until:
                break
            time.sleep(.005)
        for row in group:
            if row not in pending:
                del rows[row["pid"]]
        freeze._save(rows)
        return dict(incident=guard["triggers"], kind=item["kind"], sent=sent,
                    exited=len(group) - len(pending), pending=len(pending))


def close(svc, ticket, out=print):
    from .service import UserError
    from .session_hold import supported
    if not isinstance(ticket, str) or not re.fullmatch("[a-f0-9]{64}", ticket):
        raise UserError("暂停对象无效")
    with util.StateLock():
        svc.reload_config()
        state, guard, grant = snapshots.read_with_grant()
        svc._require_admin_mode(state)
        if (not guard["lockdown"] or not state.get("session_hold") or not state["claude_block"]
                or grant or not supported(svc, state) or not svc.integrity(state)["complete"]
                or not svc.token_live()):
            raise UserError("没有可操作的已核实隔离会话")
        with svc.sessions.lock:
            try:
                result = _close(svc.sessions.manager(), svc.probes, guard, ticket)
            except (freeze.Error, OSError) as exc:
                events.add("session_close_refused", "指定暂停对象未确认，隔离保持",
                           detail={"incident": guard["triggers"]})
                raise UserError("无法确认所选会话的身份或状态，请刷新后复查。") from exc
        message = "已确认退出 %d 个进程，仍待确认 %d 个。隔离保持，恢复需重新核验。" % (
            result["exited"], result["pending"])
        events.add("session_close", message, detail=result)
        if result["pending"]:
            raise UserError(message)
        out(message)
