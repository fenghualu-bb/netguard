"""Read-only path attestation for the installed FlClash chained TCP profile.

A live peer is the physical *first hop*, not the public exit. Never promote
the latter into a firewall exception. Both HTTPS traces are required.
"""
import hashlib
import ipaddress
import json
import os
import queue
import re
import stat
import threading
import time

from . import config, paths, policy, probes, procs, quick, util
from .inspection import Inspector

BUDGET = 4.0
CORE = "/Applications/FlClash.app/Contents/MacOS/FlClashCore"
NETSTAT = "/usr/sbin/netstat"


def _require(value):
    if not value:
        raise ValueError()


def _public(value):
    address = ipaddress.IPv4Address(value)
    return (str(address) == value and address.is_global and not address.is_multicast
            and not address.is_reserved and not address.is_unspecified)


def _source(value):
    address = ipaddress.IPv4Address(value)
    return (str(address) == value and not address.is_multicast and not address.is_reserved
            and not address.is_loopback and not address.is_link_local and address.packed[0] != 0
            and address not in ipaddress.IPv4Network("198.18.0.0/15"))


def _profile(probe):
    # Only the generated block format is supported. This is a cross-check
    # of port membership, not a YAML interpreter or a source of peer IPs.
    # Use a bounded, nonblocking read, even if a GUI-side file was replaced
    # with a FIFO. Two candidate profiles are ambiguous and must not be guessed.
    home = probe.user_home()
    _require(home)
    candidates = []
    for base in (home, os.path.join(home, "Library", "Containers", "com.follow.clash", "Data")):
        path = os.path.join(base, "Library", "Application Support", "com.follow.clash", "config.yaml")
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        _require(stat.S_ISREG(info.st_mode))
        candidates.append((path, probe._profile_stamp(info)))
    (path, stamp), = candidates
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 400_000
                 and probe._profile_stamp(info) == stamp)
        raw = stream.read(info.st_size)
        _require(len(raw) == info.st_size and probe._profile_stamp(os.fstat(stream.fileno())) == stamp
                 and probe._profile_stamp(os.lstat(path)) == stamp)
    text = raw.decode("utf-8-sig")

    def section(key):
        parts = re.split(r"(?m)^" + key + r":[ \t]*$", text)
        _require(len(parts) == 2)
        return re.split(r"(?m)^\S", parts[1], 1)[0]

    def scalar(block, key):
        values = re.findall(r"(?m)^" + key + r":[ \t]*(.*)$", block)
        _require(len(values) == 1)
        item = values[0].strip()
        if item.startswith(('"', "'")):
            _require(len(item) >= 2 and item[0] == item[-1])
            item = item[1:-1]
        return item

    _require(scalar(text, "mode") == "global" and scalar(text, "allow-lan") == "false")
    tun, dns = section("tun"), section("dns")
    _require(all(scalar(tun, "  " + k) == "true" for k in ("enable", "auto-route", "strict-route")))
    _require(scalar(dns, "  enable") == "true" and scalar(dns, "  enhanced-mode") == "fake-ip")
    ports = set()
    for entry in re.split(r"(?m)^  - name:", section("proxies"))[1:]:
        if scalar(entry, "    type") == "vless" and not re.search(r"(?m)^    dialer-proxy:", entry):
            raw_port = scalar(entry, "    port")
            _require(re.fullmatch(r"[1-9][0-9]{0,4}", raw_port))
            ports.add(int(raw_port))
    _require(ports)
    return (stamp, hashlib.sha256(raw).hexdigest()), ports


def _peers(table, pid, physical, ports):
    """Only confirmed bidirectional sockets may bootstrap firewall permissions."""
    owner = None
    seen, live, sources = set(), set(), set()
    for line in table.splitlines():
        row = line.split()
        if not row:
            continue
        if row[0] == "Proto":
            # 'Local Address' and 'Foreign Address' each occupy a single field.
            owner = next(row.index(k) - 2 for k in ("process:pid", "pid") if k in row)
            rx, tx = row.index("rxbytes") - 2, row.index("txbytes") - 2
            continue
        if not row[0].startswith("tcp") or row[5:6] != ["ESTABLISHED"]:
            continue
        _require(owner is not None and owner >= 6 and len(row) > owner)
        if row[owner].rsplit(":", 1)[-1] != str(pid):
            continue
        src = row[3].rsplit(".", 1)[0]
        dest, raw_port = row[4].rsplit(".", 1)
        port = int(raw_port)
        if ipaddress.ip_address(src).is_loopback:
            continue
        if port == 443:
            # Old DoH sockets may remain ESTABLISHED after PF revocation.
            # Never include any such endpoint in the candidate permissions.
            continue
        _require(row[0] == "tcp4" and physical.get(src) and _source(src) and _public(dest)
                 and 1024 < port <= 65535 and port not in (5353, 5355) and port in ports)
        pair = dest, port
        seen.add(pair)
        if int(row[rx]) > 0 and int(row[tx]) > 0:
            live.add(pair)
        sources.add((physical[src], src))
    _require(0 < len(seen) <= 8 and len(sources) == 1 and len({port for _, port in seen}) == 1)
    _require(live == seen)
    return sorted(addr for addr, _ in seen), next(iter(seen))[1], sources.pop()


def _runner(deadline, cancel=None):
    invoke = util.run

    def run(argv, timeout=1.0):
        remaining = deadline - time.monotonic()
        _require(remaining > 0 and not (cancel and cancel.is_set()))
        result = invoke(argv, timeout=min(timeout, remaining))
        _require(time.monotonic() < deadline)
        if argv[0] not in (paths.DIG, paths.CURL):
            _require(result.returncode == 0 and not result.stderr)
        return result
    return run


def local(cfg, expected=None, *, _deadline=None):
    """Check the current process, physical socket pins and TUN without sending probes."""
    try:
        deadline = time.monotonic() + 1.0
        if _deadline is not None:
            deadline = min(deadline, _deadline)
        p = probes.Probes(cfg, runner=_runner(deadline))
        _require(cfg["require_global_mode"] is True and cfg["proxy_down"] == "block"
                 and cfg["tun_v4"] == config.DEFAULTS["tun_v4"] and cfg["tun_v6"] == config.DEFAULTS["tun_v6"])
        core, = p.find_core()
        _require(core.get("path") == CORE and core.get("privileged") is True and core["uid"] == 0
                 and core["gid"] > 0 and core["pid"] > 1 and Inspector.started(core))
        stamp, ports = _profile(p)
        tun = p.tun_interface()
        _require(tun and re.fullmatch(r"utun[0-9]+", tun) and p.route_interface() == tun)
        binding = p.tun_binding(tun)
        _require(binding)
        physical = {}
        for name, info in p.interfaces().items():
            if (re.fullmatch(r"(?:en|bridge)[0-9]+", name) and "UP" in info["flags"]
                    and info["status"] in (None, "active")):
                for ip in info["inet"]:
                    # The socket table alone cannot disambiguate shared addresses.
                    physical[ip] = name if ip not in physical else None
        table = p.runner([NETSTAT, "-anvlW", "-p", "tcp"]).stdout
        ips, port, source = _peers(table, core["pid"], physical, ports)
        if expected is not None:
            pinned = expected["peer_ips"]
            _require(isinstance(pinned, list) and 1 <= len(pinned) <= 8 and set(ips) <= set(pinned)
                     and len(set(pinned)) == len(pinned) and all(_public(ip) for ip in pinned))
            ips = list(pinned)
        current = procs.current(core["pid"])
        _require(current and all(current[k] == core[k] for k in ("path", "uid", "gid", "start")))
        context = [core["pid"], core["start"], core["gid"], stamp, policy.config_key(cfg),
                   tun, binding, source, ips, port]
        result = {"tun": tun, "peer_ips": ips, "peer_port": port,
                  "interface": source[0], "source_ip": source[1],
                  "identity": hashlib.sha256(json.dumps(context).encode()).hexdigest()}
        _require((expected is None or result == expected) and time.monotonic() < deadline)
        return result
    except Exception:
        raise RuntimeError("未确认代理内核、配置、隧道或固定入口") from None


def measure(cfg, target, expected=None):
    """One shared deadline, no retries and no fallback to the ordinary resolver."""
    stop = quick.Round()
    answers = queue.Queue()
    deadline = time.monotonic() + BUDGET

    def worker(url):
        try:
            probe = probes.Probes(cfg, runner=_runner(deadline, stop))
            sample = probe.quick_trace(url, pin["tun"], deadline, stop, continuity=True)
            ok = (sample.ip == target and not sample.reason and not sample.changed
                  and not sample.inconclusive and not sample.timed_out)
        except Exception:
            ok = False
        answers.put(ok)

    try:
        _require(_public(target) and target in cfg["whitelist"])
        keys = ("check_url", "claude_check_url")
        _require(all(cfg[k] == config.DEFAULTS[k] for k in keys))
        pin = local(cfg, expected, _deadline=deadline)
        for key in keys:
            threading.Thread(target=worker, args=(cfg[key],), daemon=True).start()
        for _ in keys:
            _require(answers.get(timeout=max(0, deadline - time.monotonic())))
        _require(local(cfg, pin, _deadline=deadline) == pin and time.monotonic() < deadline)
        return pin
    except Exception:
        raise RuntimeError("双出口未在时限内同时确认固定地址与路径") from None
    finally:
        stop.set()
