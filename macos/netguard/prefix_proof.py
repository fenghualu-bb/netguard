"""Corroborate a candidate expired Darwin on-link prefix using two snapshots.

This is a negative filter, not permission to use the network. Only parse data
provided by the caller. No system queries or logging of interface identities.
"""
import ipaddress
import re


_IFNAME = r"[a-zA-Z0-9._-]{1,15}"
_HEAD = re.compile(r"(" + _IFNAME + r"): flags=([0-9a-f]{1,8})<([A-Z0-9_,]*)>(?: mtu [1-9][0-9]*)?")
_MAC = re.compile(r"ether ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})")
_NDP = re.compile(r"(\S+)/([0-9]{1,3}) if=(" + _IFNAME + r")")
_FLAGS = re.compile(r"flags=([ADILSO]+) vltime=(infinity|[0-9]+), pltime=(infinity|[0-9]+), "
                    r"(expired|expire=Never|expire=(?:[0-9]+[dhms])+), ref=([0-9]+)")
_EXPIRED = "flags=ALO vltime=0, pltime=0, expired, ref=1"
_ROUTER = re.compile(r"(\S+) \((reachable|unreachable)\)")


def _require(ok):
    if not ok:
        raise ValueError


def _lines(text):
    _require(type(text) is str and 0 < len(text) <= 1024 * 1024)
    _require(not re.search(r"[^\t\n -~]", text))
    lines = [line.rstrip() for line in text.split("\n") if line.strip()]
    _require(lines and all(len(row) <= 4096 for row in lines))
    return lines


def _address(token, name):
    address, sep, zone = token.partition("%")
    addr = ipaddress.IPv6Address(address)
    if addr.is_link_local:
        _require(zone == name)
    else:
        _require(not sep)
    return addr


def _interfaces(key, network, text):
    names, name = set(), None
    mac = active = local = candidate = False
    for line in _lines(text):
        if not line[0].isspace():
            head = _HEAD.fullmatch(line)
            _require(head)
            name, bits, flags = head.groups()
            _require(name not in names)
            names.add(name)
            if name == key.name:
                tokens = flags.split(",")
                _require(len(set(tokens)) == len(tokens) and "" not in tokens)
                _require({"UP", "RUNNING"} <= set(tokens) and int(bits, 16) & 0x41 == 0x41)
            continue
        _require(name is not None)
        row = line.strip()
        target = name == key.name
        if row.startswith("ether"):
            match = _MAC.fullmatch(row)
            _require(match)
            same = bytes.fromhex(match[1].replace(":", "")) == key.mac
            _require(target == same)
            if target:
                _require(not mac)
                mac = True
        elif row.startswith("status") and target:
            _require(not active and row == "status: active")
            active = True
        elif row.startswith("inet6"):
            fields = row.split()
            _require(fields[0] == "inet6")
            addr = _address(fields[1], name)
            if fields[2] == "-->":
                _require(not target and _address(fields[3], name) not in network)
                del fields[2:4]
            _require(fields[2] == "prefixlen" and re.fullmatch(r"[0-9]{1,3}", fields[3]))
            net = ipaddress.IPv6Network((addr, int(fields[3])), strict=False)
            if addr.is_link_local:
                _require(not net.overlaps(network))
                _require(fields[-2] == "scopeid" and re.fullmatch(r"0x[0-9a-f]+", fields[-1]))
                _require((int(fields[-1], 16) == key.index) == target)
                if target:
                    _require(not local and str(addr) == key.link_local and fields[3] == "64")
                    _require(fields[4:-2] in ([], ["secured"]))
                    local = True
            elif net.overlaps(network):
                _require(target and not candidate and net == network and fields[3] == "64")
                _require(addr != network.network_address)
                _require(fields[4:-4] in (["deprecated", "autoconf"], ["deprecated", "autoconf", "secured"]))
                _require(fields[-4:-1] == ["pltime", "0", "vltime"])
                _require(re.fullmatch(r"[1-9][0-9]{0,9}", fields[-1]) and int(fields[-1]) < 0xffffffff)
                candidate = addr
            _require(fields.count("inet6") == fields.count("prefixlen") == 1)
        elif row.startswith("member:"):
            member = re.fullmatch(r"member: (" + _IFNAME + r") flags=3<LEARNING,DISCOVER>", row)
            _require(member and member[1] != key.name and re.fullmatch(r"bridge[0-9]+", name))
        else:
            # Media, IPv4 and other unrelated interface metadata are out of scope.
            _require(not re.search(r"\b(?:inet6|prefixlen|scopeid|pltime|vltime|ether|flags=)\b", row))
    return candidate if mac and local and active and candidate else None


def _prefixes(key, network, text):
    lines = _lines(text)
    offset = 0
    found = False
    while offset < len(lines):
        match = _NDP.fullmatch(lines[offset])
        _require(match)
        address, length, name = match.groups()
        net = ipaddress.IPv6Network((_address(address, name), int(length)))
        flags = lines[offset + 1].strip()
        info = _FLAGS.fullmatch(flags)
        _require(info and len(set(info[1])) == len(info[1]))
        overlap = network.overlaps(net)
        if overlap:
            _require(not found and net == network and length == "64" and name == key.name)
            _require(flags == _EXPIRED)
            found = True
        source = lines[offset + 2].strip()
        offset += 3
        if source == "No advertising router":
            _require(not overlap)
            continue
        _require(source == "advertised by")
        count = 0
        while offset < len(lines) and lines[offset][0].isspace():
            router = _ROUTER.fullmatch(lines[offset].strip())
            _require(router)
            addr = _address(router[1], name)
            _require(addr.is_link_local)
            if overlap:
                _require(router[2] == "reachable" and str(addr).startswith("fe80::")
                         and str(addr) not in ("fe80::", key.link_local))
            count += 1
            offset += 1
        _require(count and (not overlap or count == 1))
    return found


def address(key, ifconfig_text, ndp_text):
    """Fail closed on unknown records, ambiguity, and incomplete evidence."""
    try:
        _require(re.fullmatch(r"en[0-9]", key.name) and type(key.index) is int and 1 <= key.index <= 65535)
        _require(type(key.mac) is bytes and len(key.mac) == 6 and key.mac != bytes(6) and not key.mac[0] & 1)
        network = ipaddress.IPv6Network(key.prefix)
        _require(network.prefixlen == 64 and str(network) == key.prefix and key.prefix.startswith("fd"))
        _require(key.link_local.startswith("fe80::") and key.link_local != "fe80::")
        addr = _interfaces(key, network, ifconfig_text)
        return addr if addr and _prefixes(key, network, ndp_text) else None
    except (AttributeError, IndexError, TypeError, ValueError):
        return None


def matches(key, ifconfig_text, ndp_text) -> bool:
    return address(key, ifconfig_text, ndp_text) is not None
