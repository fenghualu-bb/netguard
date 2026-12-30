"""One atomic snapshot for isolation intent and guard decisions.

Writers hold StateLock. Older releases and the shell recovery tool have two
files. Read the old guard only for a legacy snapshot; from then on guard.json
is a compatibility export and never a second vote on whether to allow traffic.
"""
import contextlib
import copy
import ipaddress
import json
import math
from . import paths, util


STATE_DEFAULTS = {"killswitch": False, "claude_block": False, "core_uid": 0, "core_gid": None,
                  "rules_fp": None, "pending": None, "dns_block": False, "direct": False,
                  "direct_block": {}, "direct_check": None, "flclash_authorized_version": None}
GUARD_DEFAULTS = {"enabled": True, "lockdown": False, "since": 0, "reasons": [], "reason_codes": [],
                  "bad_streak": 0, "strikes": {}, "last_check": 0, "last_findings": [], "triggers": 0,
                  "grace_until": 0, "grace_noted": 0, "observations": {}, "last_verified": 0,
                  "check_error": None, "manual_required": False}


class SnapshotError(RuntimeError):
    pass


def _validate_addresses(values):
    # A table built from host lookups must never turn into a subnet block.
    for value in values:
        try:
            if not isinstance(value, str) or "%" in value:
                raise ValueError
            addr = ipaddress.ip_address(value)
            if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
                raise ValueError
        except ValueError as exc:
            raise SnapshotError("拦截表含无效主机地址，拒绝加载") from exc


def _read(path):
    try:
        with open(path, encoding="utf-8") as stream:
            data = json.load(stream)
        if not isinstance(data, dict):
            raise ValueError("expected object")
        return data
    except FileNotFoundError:
        return None
    except (ValueError, OSError) as exc:
        raise SnapshotError("保护状态无法读取，保留当前规则") from exc


def read():
    data = _read(paths.STATE)
    return decode(data)


def read_with_grant():
    """For reporting only. Compare permission against the very same snapshot."""
    data = _read(paths.STATE)
    issued = (data or {}).get("flow_grant")
    state, guard = decode(data)
    return state, guard, issued


def decode(data):
    """Validate a single snapshot. As with read(), consume its one-use permission field."""
    if data is not None and not {"killswitch", "claude_block", "direct"} <= data.keys():
        raise SnapshotError("保护状态缺少关键字段")
    data = data or {}
    # Never carry permission across a lock, rollback, migration or other writer.
    data.pop("flow_grant", None)
    data.pop("resampling", None)
    if "guard" in data:
        guard = data.pop("guard")
        if not isinstance(guard, dict) or not {"lockdown", "enabled"} <= guard.keys():
            raise SnapshotError("自动防护记录不完整")
    else:
        guard = _read(paths.GUARD)
        if guard is None:
            guard = {}
        elif "lockdown" not in guard:
            raise SnapshotError("旧版锁定记录不完整")
    if not data and guard:
        raise SnapshotError("已有防护记录，但保护状态文件丢失")
    if not isinstance(guard.get("observations", {}), dict) or not isinstance(guard.get("strikes", {}), dict):
        raise SnapshotError("自动防护记录损坏")
    state = copy.deepcopy(STATE_DEFAULTS)
    state.update(data)
    view = copy.deepcopy(GUARD_DEFAULTS)
    view.update(guard)
    if not all(isinstance(value, bool) for value in
               (state["killswitch"], state["direct"], state["claude_block"], state["dns_block"],
                view["lockdown"], view["enabled"], view["manual_required"])):
        raise SnapshotError("保护状态字段无效")
    for field in ("reason_codes", "reasons", "last_findings"):
        if not isinstance(view[field], list) or not all(isinstance(s, str) for s in view[field]):
            raise SnapshotError("防护记录字段无效")
    for value in [view[k] for k in ("since", "last_verified", "last_check", "triggers", "bad_streak",
                                    "grace_until", "grace_noted")] + [view.get("watchdog_verified", 0)] + list(view["strikes"].values()):
        if type(value) not in (int, float) or not 0 <= value <= 2**53 or not math.isfinite(value):
            raise SnapshotError("防护记录时间或计数无效")
    if (not isinstance(state["direct_block"], dict) or not isinstance(state.get("iso_addresses", []), list)
            or (state["direct_check"] is not None and not isinstance(state["direct_check"], dict))
            or (state["direct"] and state["dns_block"])
            or not all(isinstance(s, str) for s in state.get("iso_addresses", []))
            or (state["core_gid"] is not None and (type(state["core_gid"]) is not int or state["core_gid"] <= 0))):
        raise SnapshotError("防火墙状态无效")
    if "retired_tcp" in state:
        from . import pfrules
        try:
            pfrules.retired_rows(state["retired_tcp"])
        except pfrules.PFError as exc:
            raise SnapshotError("旧连接记录无效") from exc
    if "session_hold" in state and (state["session_hold"] is not True
                                    or not state["killswitch"] or state["direct"] or "strict" in state):
        raise SnapshotError("暂停会话状态无效，保留隔离")
    if "timeout_review_until" in state:
        deadline = state["timeout_review_until"]
        if type(deadline) not in (int, float) or not 0 < deadline <= 2**53:
            raise SnapshotError("出口复核截止时间无效")
    pending = state["pending"]
    if pending is not None:
        prev = pending.get("prev") if isinstance(pending, dict) else None
        if (not isinstance(prev, dict) or not isinstance(prev.get("killswitch"), bool)
                or (prev["killswitch"] and not isinstance(prev.get("direct"), bool))
                or ("direct_block" in prev and not isinstance(prev["direct_block"], dict))
                or (prev["killswitch"] and (type(prev.get("core_gid")) is not int or prev["core_gid"] <= 0))):
            raise SnapshotError("无法确定切换前的保护策略，保留当前规则")
        _validate_addresses(prev.get("direct_block", {}))
    _validate_addresses(state["direct_block"])
    _validate_addresses(state.get("iso_addresses", []))
    if view["lockdown"] and not state["claude_block"]:
        # Interrupted legacy unlock. The next reconciliation must reinstall
        # isolation even if the old base fingerprint matches perfectly.
        state.update(claude_block=True, rules_fp=None)
        view["manual_required"] = True
    return state, view


def _publish(state, guard, flow_grant, resampling):
    if flow_grant is not None and (guard.get("observations") or {}).get("continuity_pending"):
        raise SnapshotError("出口未确认期间不能授权新连接")
    if "session_hold" in state and flow_grant is not None:
        raise SnapshotError("暂停会话时不能发放授权")
    if "timeout_review_until" in state and flow_grant is not None:
        raise SnapshotError("复核期间不能授权新连接")
    if guard["lockdown"] and not state["claude_block"]:
        raise SnapshotError("锁定期间不能单独取消隔离")
    snapshot = dict(state, guard=guard, flow_grant=flow_grant)
    if resampling and flow_grant is None:
        snapshot["resampling"] = True
    util.write_json(paths.STATE, snapshot)


def _export(guard):
    try:
        util.write_json(paths.GUARD, guard)
    except OSError as exc:
        util.log("兼容状态副本更新失败：%s" % exc, "state")


def commit(state, guard, *, flow_grant=None, resampling=False):
    _publish(state, guard, flow_grant, resampling)
    _export(guard)


@contextlib.contextmanager
def committed_restriction(state, guard):
    """Allow only immediate enforcement between a restrictive commit and its copy.

    The caller retains StateLock throughout. A crash inside this block
    leaves the authoritative snapshot blocked with no grant and a pending
    rule repair. Never use this path for release or ordinary publication.
    """
    if state.get("claude_block") is not True or state.get("rules_fp") is not None:
        raise SnapshotError("进程隔离前必须先提交限制并标记规则待核对")
    _publish(state, guard, None, False)
    try:
        yield
    finally:
        _export(guard)
