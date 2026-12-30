"""Revoke established states only for an already installed Claude isolation.

Darwin's state table is global. A pair applies to *all* ports between those
hosts. Never target a gateway, a proxy's physical egress, a loopback relay,
a generic CDN range or a whole network. A browser using a separate proxy
cannot be isolated by guessing its ultimate destination from a PF state.
"""
import ipaddress
import re
import time

from . import config, paths, pfrules, probes


class Failure(pfrules.PFError):
    def __init__(self, stage):
        self.stage = stage
        super().__init__("隔离旧连接核对失败（%s）" % stage)


def _require(condition):
    if not condition:
        raise ValueError


def _scope(cfg, state):
    _require(state["killswitch"] is True and state["claude_block"] is True
             and state["direct"] is False and cfg["proxy_down"] == "block"
             and "strict" not in state and state["iso_unverified"] is False
             and state["iso_identity"] and state["iso_binding"]
             and re.fullmatch(r"utun[0-9]{1,6}", state["iso_tun"]))
    nets = {v: ipaddress.ip_network(cfg["tun_v%d" % v]) for v in (4, 6)}
    # No arbitrary private network or public address can become a target
    # through an expanded config or a compromised DNS answer.
    _require(nets[4].subnet_of(ipaddress.ip_network("198.18.0.0/15"))
             and nets[6].subnet_of(ipaddress.ip_network(config.DEFAULTS["tun_v6"])))
    targets = set()
    for value in state["iso_addresses"]:
        addr = ipaddress.ip_address(value)
        net = nets[addr.version]
        _require(value == str(addr) and "%" not in value and addr in net
                 and addr not in (net.network_address, net.broadcast_address))
        targets.add(addr)
    _require(targets)
    official = [ipaddress.ip_network(n) for n in config.ANTHROPIC_V4 + config.ANTHROPIC_V6]
    configured = [ipaddress.ip_network(n) for n in cfg["anthropic_v4"] + cfg["anthropic_v6"]]
    _require(all(any(net.version == approved.version and net.subnet_of(approved)
                     for approved in official) for net in configured))
    return targets, configured


def queued_tcp(text, cfg, state):
    """A denied TCP open can still be awaiting retransmission even with
    an empty PF state table. Read only numeric kernel queues. Never retain
    addresses, ports, process names or contents in status or event records.
    """
    targets, networks = _scope(cfg, state)
    header = "Proto Recv-Q Send-Q Local Address Foreign Address (state)"
    found = False
    queued = set()
    previous = set(pfrules.retired_rows(state.get("retired_tcp", [])))
    _require(isinstance(text, str) and len(text) <= 8 * 1024 * 1024)
    for line in text.splitlines():
        fields = line.split()
        if not fields or line.startswith("Active Internet connections"):
            continue
        if " ".join(fields) == header:
            _require(not found)
            found = True
            continue
        _require(found and len(fields) == 6 and fields[0] in ("tcp4", "tcp6", "tcp46")
                 and fields[1].isdigit() and fields[2].isdigit())
        phase = fields[5].rstrip("*")
        _require(phase in {"CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "SYN_RCVD", "ESTABLISHED",
                           "CLOSE_WAIT", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSING", "LAST_ACK", "TIME_WAIT"})
        if phase in ("CLOSED", "LISTEN", "TIME_WAIT") and not int(fields[2]):
            continue
        def endpoint(field):
            host, _, port = field.rpartition(".")
            _require(port.isdigit() and 0 < int(port) < 65536 and host)
            ip = ipaddress.ip_address(host.partition("%")[0])
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            return ip, int(port)
        peer, dport = endpoint(fields[4])
        if peer not in targets and not any(peer in net for net in networks) and not previous:
            continue
        src, sport = endpoint(fields[3])
        key = (str(src), sport, str(peer), dport)
        if key in previous or peer in targets:
            # Include idle, half-closed and queued sockets. A browser that
            # aborted a fetch may still have a pending TCP retransmission.
            queued.add(key)
        elif any(peer in net for net in networks):
            # A public endpoint is never copied to the synthetic tuple set.
            _require(phase in ("FIN_WAIT_2", "LAST_ACK") and not int(fields[2]))
    _require(found)
    return pfrules.retired_rows(sorted(queued))


def handoff_tcp(runner, cfg, state):
    """An additional veto only. Never infer an exit or permission from it."""
    try:
        union = set()
        for attempt in range(3):
            if attempt:
                time.sleep(.15)
            row = runner(["/usr/sbin/netstat", "-anWl", "-p", "tcp"], timeout=1)
            _require(row.returncode == 0 and not row.stderr)
            union.update(queued_tcp(row.stdout, cfg, state))
        return [list(entry) for entry in pfrules.retired_rows(sorted(union))]
    except (OSError, ValueError, KeyError, TypeError, OverflowError, pfrules.PFError):
        return None


def _read_pairs(pf, targets, networks):
    text = pf._pf("-s", "states").stdout
    # NAT can display an extra, parenthesized address. We cannot infer
    # which hosts a global pair operation would affect in that case.
    _require(isinstance(text, str) and "(" not in text and ")" not in text)
    pairs, uncertain = pfrules._state_pairs(text)
    _require(not uncertain)

    def guarded(address):
        host = ipaddress.ip_address(address)
        return host in targets or any(host in network for network in networks)

    # Retain the kernel's origin -> destination direction for -k. A state
    # initiated remotely could also let local *replies* through a new deny.
    selected = {}
    for src, dst in pairs:
        if guarded(dst):
            _require(not guarded(src))
            selected[src, dst] = (src, dst)
        elif guarded(src):
            selected[src, dst] = (dst, src)
    return selected


def _check_sources(runner, cfg, state, pairs):
    tun = state["iso_tun"]
    probe = probes.Probes(cfg, runner=runner)
    _require(probe.tun_binding(tun) == state["iso_binding"])
    interfaces = probe.interfaces()
    _require("UP" in interfaces[tun]["flags"])
    owners = {}
    for name, info in interfaces.items():
        for raw in info["inet"] + info["inet6"]:
            owners.setdefault(str(ipaddress.ip_address(raw)), set()).add(name)
    for src, dst in pairs.values():
        addr = ipaddress.ip_address(src)
        _require(owners.get(src) == {tun} and dst not in owners
                 and addr in ipaddress.ip_network(cfg["tun_v%d" % addr.version]))
    _require(probe.tun_binding(tun) == state["iso_binding"])


def revoke(pf, cfg, state, *, read_only=False):
    """Called under StateLock after checking the token and isolation DNS.

    Returns the number of distinct targeted host pairs. Keep isolation on
    every failure. Do not log untrusted subprocess output or endpoint data.
    """
    end = time.monotonic() + (1.0 if read_only else 3.0)

    def run(args, input=None, timeout=1):
        remaining = end - time.monotonic()
        _require(remaining > 0)
        result = pf.runner(args, input=input, timeout=min(remaining, timeout, 1.0))
        _require(result.returncode == 0 and time.monotonic() < end)
        return result

    limited = pfrules.PF(runner=run)

    def verified():
        return limited.integrity(state["rules_fp"], isolate=True,
                                 addresses=state["iso_addresses"], strict="off")["complete"]

    stage = "隔离范围"
    try:
        targets, networks = _scope(cfg, state)
        stage = "规则与地址表"
        _require(verified())
        stage = "连接表读取"
        pairs = _read_pairs(limited, targets, networks)
        stage = "旧连接数量"
        _require(len(pairs) <= 64 and not (read_only and pairs))
        if pairs:
            stage = "连接归属"
            _check_sources(run, cfg, state, pairs)
            stage = "精确撤销"
            for src, dst in sorted(pairs):
                run([paths.PFCTL, "-k", src, "-k", dst])
        stage = "连接表复读"
        remaining = _read_pairs(limited, targets, networks)
        stage = "仍有旧连接"
        _require(not remaining)
        stage = "规则复查"
        _require(verified())
        return len(pairs)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, pfrules.PFError):
        raise Failure(stage) from None
