"""Pure status projection. Never issue a grant or refresh its lifetime here."""
from . import VERSION, config, policy


def project(state, guard, issued, cfg, stamp, integ, now, details):
    phase = policy.phase(state, guard, integ, now)
    expected = policy.flow_grant(state, guard, cfg, stamp, now)
    authorized = bool(phase == "protected" and expected and issued == expected)
    if phase == "protected" and not authorized:
        phase = "unverified"
    observations = dict(guard.get("observations") or {})
    if observations:
        for field, name in (("egress", "ordinary"), ("claude_egress", "claude")):
            observations[name + "_whitelist_entry"] = config.matching_entry(observations.get(field), cfg["whitelist"])
    wanted = bool(state["killswitch"])
    return {
        **details,
        "status_version": 2, "platform": "macos", "version": VERSION, "updated_at": int(now),
        "phase": phase, "flow_authorized": authorized,
        "verification_ttl": policy.EXIT_TTL,
        "wanted_killswitch": wanted,
        "killswitch_complete": bool(wanted and integ.get("complete") and integ.get("token_live")),
        "active_killswitch": bool(wanted and integ.get("complete") and integ.get("token_live")),
        "integrity": integ, "pending": state.get("pending"),
        "claude_block": bool(state["claude_block"]),
        "claude_table": len(state.get("iso_addresses", [])) if integ.get("table_match") else None,
        "realip": bool(state["claude_block"] and not guard.get("lockdown")),
        "dns_block": bool(state.get("dns_block")),
        "guard": {k: guard.get(k) for k in ("enabled", "lockdown", "since", "reasons", "reason_codes", "bad_streak",
                                            "last_check", "last_findings", "triggers", "grace_until",
                                            "duration", "check_error", "last_verified", "manual_required",
                                            "ordinary_review_id")},
        "confirm": policy.CONFIRM,
        "observations": observations,
        "whitelist": cfg["whitelist"], "block_lan_dns": cfg["block_lan_dns"],
        "require_claudeguard": cfg["require_claudeguard"],
        "require_global_mode": cfg["require_global_mode"],
        "exit_check": cfg["exit_check"],
        "proxy_down": cfg["proxy_down"],
        "direct": bool(state.get("direct")),
        "direct_block": len(state.get("direct_block") or {}),
        "direct_check": state.get("direct_check"),
    }
