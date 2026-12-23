"""Guard decisions without filesystem, pf, subprocess or user interface calls."""
import hashlib
import json
import math

from . import config, direct as domains, events

CONFIRM = 2
EXIT_TTL = 30
STRICT_TTL = 7
IMMEDIATE = frozenset(("egress", "egress_claude", "proxy_down", "anthropic_moved", "unverified"))
MANUAL = frozenset(("egress", "egress_claude", "exit_changed", "anthropic_moved", "pf_bypass", "claude_path"))
AUTO_RELEASE_CODES = frozenset(("proxy_down", "core", "tun"))


def config_key(cfg):
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def direct_on(state):
    return bool(state.get("killswitch") and state.get("direct"))


def check_ordinary(cfg):
    return cfg.get("exit_check", "both") != "claude"


def fresh(at, now):
    return type(at) in (int, float) and 0 < at <= 2**53 and math.isfinite(at) and 0 <= now - at < EXIT_TTL


def expired_review():
    return dict(code="unavailable", headline="暂无有效出口证据",
                detail="请等待后台重新核验，不能沿用历史结果。",
                next_step="如已处于隔离状态，请保持锁定并检查本地服务。",
                matched=False, can_activate=False, valid_until=0)


def status_view(status, now):
    return restrict_enrolled(_review_view(status, now))


def restrict_enrolled(status):
    """The ordinary whitelist verdict cannot override the enrolled client hold.

    Apply only after assessing the narrower review, both before publication
    and after read-time expiry. Never change an isolation or issue a grant.
    """
    if not status or status.get("target_process_policy") is not True:
        return status
    info = status.get("egress_review")
    if (status.get("phase") == "protected" and status.get("flow_authorized") is True
            and isinstance(info, dict) and info.get("code") == "observed" and info.get("matched") is True):
        return status
    phase = status.get("phase")
    return dict(status, flow_authorized=False, phase="unverified" if phase == "protected" else phase)


def _review_view(status, now):
    view = _status_view(status, now)
    if view is None or "egress_review" not in view:
        return view
    info = view["egress_review"]
    until = info.get("valid_until") if isinstance(info, dict) else None
    if (type(until) not in (int, float) or not now < until <= now + EXIT_TTL
            or not fresh(view.get("updated_at"), now) or info.get("can_activate") is not False
            or view.get("phase") != status.get("phase")):
        return dict(view, egress_review=expired_review())
    code = info.get("code")
    if (code not in ("no_target", "unavailable", "observed", "mismatch", "isolated", "unconfirmed")
            or info.get("matched") is not (code == "observed")
            or not all(type(info.get(k)) is str and info[k].strip() for k in ("headline", "detail", "next_step"))):
        return dict(view, egress_review=expired_review())
    if code == "observed":
        obs = view.get("observations")
        if (view.get("phase") != "protected" or view.get("flow_authorized") is not True
                or not isinstance(obs, dict) or not obs.get("egress")
                or obs.get("egress") != obs.get("claude_egress") or obs.get("egress_checked") is not True
                or not fresh(obs.get("checked_at"), now)
                or now - obs["checked_at"] >= (STRICT_TTL if (view.get("strict") or {}).get("mode") == "active" else EXIT_TTL)):
            return dict(view, egress_review=expired_review())
    # JSON consumers must never inherit arbitrary fields from a stale publication.
    fields = ("code", "matched", "headline", "detail", "next_step", "can_activate", "valid_until")
    return dict(view, egress_review={k: info[k] for k in fields})


def _status_view(status, now):
    """Re-evaluate a saved result at read time, including for CLI JSON clients."""
    if not isinstance(status, dict):
        return None
    guard = status.get("guard") or {}
    if not isinstance(guard, dict):
        return None
    phase = status.get("phase")
    strict = status.get("strict") or {}
    if not isinstance(strict, dict):
        return None
    if strict.get("mode") == "active" and not (
            fresh(strict.get("verified_at"), now) and now - strict["verified_at"] < STRICT_TTL):
        return dict(status, phase="unverified", observations={}, flow_authorized=False,
                    strict=dict(strict, available=False, reason="高级防护授权已过期"))
    if guard.get("check_error"):
        phase = "degraded"
    elif phase in ("protected", "isolated") and not fresh(status.get("updated_at"), now):
        phase = "unverified"
    elif phase == "protected" and not (
            status.get("flow_authorized") is True and fresh(guard.get("last_verified"), now)
            and fresh(guard.get("last_check"), now)
            and guard.get("enabled") is True and not guard.get("lockdown") and not guard.get("last_findings")
            and status.get("wanted_killswitch") is True and status.get("killswitch_complete") is True
            and not status.get("claude_block")):
        phase = "unverified"
    if phase != status.get("phase"):
        return dict(status, phase=phase, observations={}, flow_authorized=False)
    return status


def path_replaced(previous, obs):
    """An unreadable mode withholds authorization but cannot extend the old deadline."""
    if obs.get("path_changed"):
        return True
    if not previous:
        return False
    if any(previous.get(k) != obs.get(k) for k in ("policy_key", "tun", "tun_binding")):
        return True
    if obs.get("identity") == previous.get("identity"):
        return False
    core, prior = obs.get("core") or {}, previous.get("core") or {}
    if (obs.get("mode_unknown") and list(core.get("start") or ()) == list(prior.get("start") or ())
            and all(core.get(k) == prior.get(k) for k in ("pid", "uid", "gid"))):
        return False
    return True


def verified(obs, now):
    return bool(not obs.get("continuity_pending") and not obs.get("probe_inconclusive")
                and not obs.get("direct_unverified") and not obs.get("mode_unknown") and not obs.get("path_changed")
                and obs.get("identity") and obs.get("tun_binding")
                and obs.get("proxy_up") is True and obs.get("tun") and obs.get("tun") == obs.get("route")
                and obs.get("claude_egress_ok") is True
                and (obs.get("egress_checked") is False or obs.get("egress_ok") is True)
                and fresh(obs.get("checked_at"), now))


def invalidate_path(guard):
    """Withdraw authorization immediately, preserving only the stall watchdog."""
    if guard["last_verified"]:
        guard["watchdog_verified"] = guard["last_verified"]
    guard.update(last_verified=0, observations={})


def record_sample(state, guard, cfg, obs, findings, started, now):
    """Compute the decision baseline once. Callers serialize I/O and escalation."""
    guard.pop("watchdog_verified", None)
    if direct_on(state) and not domains.confirmed(state.get("direct_check")):
        obs["direct_unverified"] = True
    previous = guard["observations"]
    if path_replaced(previous, obs):
        guard["last_verified"] = 0
    if verified(obs, now) and not findings and not guard["check_error"]:
        guard["last_verified"] = obs["checked_at"]
    elif (state["killswitch"] and not state["claude_block"] and obs["proxy_up"]
          and not fresh(guard["last_verified"], now)
          and (not findings or obs.get("path_changed") or not obs.get("claude_egress")
               or (check_ordinary(cfg) and not obs.get("egress")))
          and not any(f["key"] in IMMEDIATE for f in findings)):
        findings.append(events.finding("unverified", "出口没有有效核验结果，暂停 Claude"))
    guard.update(last_check=int(now), last_findings=[x["text"] for x in findings],
                 observations=obs, duration=round(now - started, 1))


def stalled(state, guard, now):
    """Process-only fallback when a previously verified sampler stops returning.

    A saved lock is enforced separately. Never manufacture a new process-kill
    decision from an uninitialized, disabled, or unreadable configuration.
    """
    if "timeout_review_until" in state and state["killswitch"] and guard["enabled"]:
        return (not fresh(guard["last_verified"], now)
                or now >= state["timeout_review_until"])
    baseline = guard["last_verified"] or guard.get("watchdog_verified")
    return bool(state["killswitch"] and guard["enabled"] and not state["pending"]
                and not state["claude_block"] and baseline
                and not fresh(baseline, now) and not fresh(guard["last_check"], now))


def advance(guard, findings):
    """Two consecutive observations of the SAME fault, or one urgent fault."""
    previous = guard.get("strikes", {})
    keys = {item["key"] for item in findings}
    strikes = {key: CONFIRM if key in IMMEDIATE else min(CONFIRM, previous.get(key, 0) + 1)
               for key in keys}
    guard["strikes"] = strikes
    guard["bad_streak"] = max(strikes.values(), default=0)
    return guard["bad_streak"] >= CONFIRM


def clear(guard):
    guard.pop("watchdog_verified", None)
    guard.update(lockdown=False, bad_streak=0, strikes={}, reasons=[], reason_codes=[],
                 check_error=None, last_findings=[], manual_required=False, last_verified=0,
                 observations={}, last_check=0)


def phase(state, guard, integrity, now):
    """For consumers: a fresh heartbeat cannot substitute for a fresh decision."""
    if state["killswitch"] and (not integrity.get("complete") or not integrity.get("token_live")):
        return "degraded"
    if guard.get("check_error") or state.get("pending"):
        return "degraded"
    if state["claude_block"] or guard["lockdown"]:
        return "isolated" if state["killswitch"] else "degraded"
    if not state["killswitch"] or not guard["enabled"]:
        return "off"
    if "timeout_review_until" in state or guard["observations"].get("continuity_pending"):
        return "unverified"
    if not guard["last_check"]:
        return "initializing"
    if (direct_on(state) and not domains.confirmed(state.get("direct_check"))):
        return "unverified"
    if (guard["last_findings"] or not fresh(guard.get("last_verified"), now)
            or not fresh(guard["last_check"], now) or not verified(guard["observations"], now)):
        return "unverified"
    return "protected"


def flow_grant(state, guard, cfg, stamp, now):
    """Only a clean sampler tick may grant new flows. Heartbeats cannot renew it."""
    obs = guard["observations"]
    strict = state.get("strict") or {}
    if "strict" in state:
        if not isinstance(strict, dict) or strict.get("mode") not in ("paused", "active"):
            return None
        since = strict.get("since")
        if type(since) not in (int, float) or not 0 <= now - since < (
                STRICT_TTL if strict["mode"] == "active" else 900):
            return None
        if strict["mode"] == "active" and not (
                strict.get("target") == obs.get("egress") == obs.get("claude_egress")
                and obs.get("egress_checked") is True and obs.get("egress_ok") is True
                and state.get("dns_block") and not state.get("direct")
                and obs.get("checked_at") == int(since)):
            return None
    if (stamp is None or state.get("pending") is not None or guard["manual_required"]
            or guard["bad_streak"] or guard["strikes"] or guard["check_error"] is not None
            or obs.get("policy_key") != config_key(cfg)
            or not config.ip_in_whitelist(obs.get("claude_egress"), cfg["whitelist"])
            or obs.get("egress_checked") is not (strict.get("mode") == "active" or check_ordinary(cfg))
            or (check_ordinary(cfg) and not config.ip_in_whitelist(obs.get("egress"), cfg["whitelist"]))
            or obs.get("checked_at") != guard["last_verified"]
            or phase(state, guard, obs.get("integrity") or {}, now) != "protected"):
        return None
    return {"version": 1, "verified": guard["last_verified"], "ttl": STRICT_TTL if strict.get("mode") == "active" else EXIT_TTL,
            "config": ":".join(str(field) for field in stamp)}
