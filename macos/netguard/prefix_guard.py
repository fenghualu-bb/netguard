"""Daemon-only evidence for a complete, identical IPv6 prefix DELETE / ADD.

This module has no authority to issue or extend a grant. Re-read the real
route, address owner, expiration, protected path and committed permission.
No interface identifiers, destinations or socket tables are stored or logged.
"""
import copy
import ipaddress
import re
import socket
import time

from . import config, paths, policy, prefix_proof, state as snapshots, strict, util

BUDGET = .65


def _bounded(runner, deadline):
    def run(args, input=None, timeout=1):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        result = runner(args, input=input, timeout=min(left, timeout))
        if result.returncode or time.monotonic() >= deadline:
            raise ValueError("local evidence unavailable")
        return result
    return run


def _restored(key, routes, local):
    """Only the original, unscoped direct route and our own loopback host."""
    network = ipaddress.IPv6Network(key.prefix)
    restored = hosts = 0
    for line in routes.splitlines():
        fields = line.split()
        if not fields or fields[0] in ("Routing", "Internet6:", "Destination"):
            continue
        if len(fields) not in (4, 5):
            return False
        dest, gateway, flags, interface = fields[:4]
        if ":" in gateway and not re.fullmatch(r"(?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}", gateway):
            if ipaddress.IPv6Address(gateway.split("%")[0]) in network:
                return False
        if dest == "default":
            continue
        addr, slash, _ = dest.partition("/")
        address = ipaddress.IPv6Address(addr.split("%")[0])
        if address not in network:
            continue
        if (dest == key.prefix and gateway == "link#%d" % key.index
                and flags == "UC" and interface == key.name):
            restored += 1
        elif (not slash and dest == str(local) and flags == "UHL" and interface == "lo0"
              and gateway in (":".join("%02x" % b for b in key.mac), ":".join("%x" % b for b in key.mac))):
            hosts += 1
        else:
            return False
    return restored == hosts == 1


def _unused(key, sockets, resolvers):
    """Disqualify a subnet used by a resolver or visible IPv6 transport."""
    network = ipaddress.IPv6Network(key.prefix)
    if "Local Address" not in sockets or "Foreign Address" not in sockets:
        return False
    for line in sockets.splitlines():
        row = line.split()
        if not row or row[0] in ("Active", "Proto", "Proto/ID"):
            continue
        if len(row) < 5 or row[0] not in ("tcp6", "tcp46", "udp6", "udp46", "icm6"):
            return False
        for endpoint in row[3:5]:
            host, dot, _ = endpoint.rpartition(".")
            if not dot or not host:
                return False
            if host != "*" and ipaddress.ip_address(host.split("%")[0]) in network:
                return False
    servers = re.findall(r"(?m)^\s*nameserver\[\d+\]\s*:\s*(\S+)", resolvers)
    return bool(servers) and not any(ipaddress.ip_address(ip.split("%")[0]) in network for ip in servers)


def local_proof(key, deadline):
    if socket.if_nametoindex(key.name) != key.index:
        return False
    run = _bounded(util.run, deadline)

    def read(*cmd):
        r = run(cmd)
        if r.stderr or not r.stdout or len(r.stdout) > 2_000_000:
            raise ValueError("incomplete system view")
        return r.stdout

    local = prefix_proof.address(key, read(paths.IFCONFIG, "-L", "-a"), read("/usr/sbin/ndp", "-np"))
    return (local is not None and _restored(key, read("/usr/sbin/netstat", "-rnW", "-f", "inet6"), local)
            and _unused(key, read("/usr/sbin/netstat", "-anWl", "-f", "inet6"),
                        read("/usr/sbin/scutil", "--dns"))
            and socket.if_nametoindex(key.name) == key.index)


def _eligible(svc, key, state, guard, grant):
    cfg = svc.cfg
    obs = guard["observations"]
    network = ipaddress.IPv6Network(key.prefix)
    if (not grant or "strict" in state or strict.required() or state.get("direct")
            or state.get("session_hold") or state.get("timeout_review_until") or state["claude_block"]
            or not state["killswitch"] or not guard["enabled"] or guard["lockdown"]
            or svc._config_error or svc._watch_error or svc._process_error or svc._path_changed
            or svc._fast_finding or svc._timeout_recovery or svc._direct.pending
            or svc._config_stamp() != svc._cfg_stamp or svc.sessions.pending()
            or not cfg["require_global_mode"] or cfg["exit_check"] != "claude"
            or cfg["proxy_down"] != "block" or cfg["require_claudeguard"]
            or cfg["claude_check_url"] != config.DEFAULTS["claude_check_url"]
            or cfg["check_url"] != config.DEFAULTS["check_url"]
            or not obs.get("proxy_up") or obs.get("path_changed") or obs.get("mode_unknown")
            or obs.get("continuity_pending") or obs.get("foreign_permits")
            or not obs.get("claude_egress_ok") or not obs.get("claude_egress")
            or obs["claude_egress"] != strict.target(cfg) or not obs.get("identity")
            or not obs.get("tun_binding") or not re.fullmatch("utun[0-9]+", obs["tun"])
            or obs["tun"] != obs["route"] or obs["flclash"].get("mode") != "global"
            or not obs["core"].get("privileged") or not obs["integrity"].get("token_live")
            or grant != policy.flow_grant(state, guard, cfg, svc._cfg_stamp, svc.clock())):
        return False
    protected = [cfg["tun_v6"], config.DEFAULTS["tun_v6"]] + cfg["anthropic_v6"] + config.ANTHROPIC_V6
    protected += [entry for entry in cfg["whitelist"] if ":" in entry]
    return (any(network.subnet_of(ipaddress.IPv6Network(n)) for n in cfg["lan_v6"])
            and not any(network.overlaps(ipaddress.IPv6Network(n)) for n in protected))


def unchanged(svc, key):
    """Return true only for a fully verified local refresh. Never edit state."""
    deadline = time.monotonic() + BUDGET
    try:
        before = snapshots.read_with_grant()
        if not _eligible(svc, key, *before) or not local_proof(key, deadline):
            return False
        state, guard, _ = before
        obs = guard["observations"]
        # Apply one cumulative timeout without modifying the shared runners.
        view = copy.copy(svc)
        for attr in ("probes", "pf"):
            component = copy.copy(getattr(svc, attr))
            if hasattr(component, "runner"):
                component.runner = _bounded(component.runner, deadline)
            setattr(view, attr, component)
        if (not view.integrity(state)["complete"] or not view.token_live()
                or view.foreign_permits(tunnel=obs["tun"])
                or view.inspector().confirm_path(dict(obs))):
            return False
        after = snapshots.read_with_grant()
        return (before == after and _eligible(svc, key, *after) and time.monotonic() < deadline)
    except Exception:
        # As for an unknown packet, request full revalidation. No new grant.
        return False
