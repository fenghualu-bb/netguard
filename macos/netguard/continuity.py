"""Opt-in desktop availability policy. No changes to pf or launch permissions."""
import os
import stat

from . import direct, paths, policy


def enabled(cfg):
    # Keep the choice separate from config.json so older versions can be
    # restored without altering firewall, proxy, whitelist or release policy.
    if (policy.check_ordinary(cfg) or not cfg["require_global_mode"]
            or cfg["require_claudeguard"]):
        return False
    return trusted_marker(paths.CONTINUITY)


def trusted_marker(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            return (stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                    and os.read(fd, 4) == b"v1\n")
        finally:
            os.close(fd)
    except OSError:
        return False


def dual(state, cfg):
    return policy.direct_on(state) and enabled(cfg)


def eligible(state, guard, cfg):
    return (policy.direct_on(state) and guard["enabled"] and not state["claude_block"]
            and not guard["lockdown"] and not guard["manual_required"]
            and not state["pending"] and bool(cfg["whitelist"]) and enabled(cfg))


def missing(state, obs):
    """An unanswered DoH refresh must not turn a transient stall into a kill."""
    check = state.get("direct_check") or {}
    return bool(obs.get("probe_inconclusive")
                or (obs.get("claude_egress_ok") and (check.get("primary") is False or obs.get("dns_pending"))
                    and not check.get("moved") and check.get("path_key")
                    and check["path_key"] == direct.path_key(obs)))


def defer(state, guard, obs, findings, started, now):
    """Only the missing external measurement may be tolerated.

    The watchdog retains the time of the last proof but never uses that
    address for display, launching, or making a new authorization.
    """
    previous = guard["observations"]
    baseline = guard["last_verified"] or guard.get("watchdog_verified")
    integrity = obs.get("integrity") or {}
    check = state.get("direct_check") or {}
    if (not missing(state, obs) or findings or check.get("moved")
            or (obs.get("egress") and not obs.get("egress_ok")
                and not (obs.get("ordinary_policy") == "confirm_claude"
                         and obs.get("ordinary_review") in ("pending", "verified")))
            or (obs.get("claude_egress") and not obs.get("claude_egress_ok"))
            or not baseline or baseline > now or guard["check_error"]
            or not policy.fresh(obs.get("checked_at"), now)
            or not obs.get("proxy_up") or obs.get("mode_unknown") or obs.get("path_changed")
            or (obs.get("flclash") or {}).get("mode") != "global"
            or not (obs.get("core") or {}).get("privileged")
            or not integrity.get("complete") or not integrity.get("token_live")
            or obs.get("foreign_permits") != [] or not check.get("path_key")
            or check["path_key"] != direct.path_key(obs)
            or (previous and policy.path_replaced(previous, obs))):
        return False
    obs["continuity_pending"] = True
    if not direct.confirmed(check):
        obs["direct_unverified"] = True
    guard.update(last_verified=0, watchdog_verified=baseline, last_check=int(now),
                 observations=obs, last_findings=[], duration=round(now - started, 1))
    return True
