"""DNS wire format for the loopback vendor resolver. No sockets or upstream fallback."""
import ipaddress
import re
import struct


NAMES = ("claude.ai", "claude.com", "anthropic.com", "claude.usercontent.com")
_HEADER = struct.Struct("!6H")
_OPT = struct.Struct("!BHHIH")
_FAKE = ipaddress.IPv4Network("198.18.0.0/16")
_HOST = re.compile(rb"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _opt(packet, pos):
    """Accept a single EDNS(0) record. Never reflect options or client data."""
    root, kind, _, flags, size = _OPT.unpack_from(packet, pos)
    pos += _OPT.size
    if root or kind != 41 or flags & ~0x8000 or pos + size != len(packet):
        raise ValueError
    while pos < len(packet):
        _, length = struct.unpack_from("!HH", packet, pos)
        pos += 4 + length
        if pos > len(packet):
            raise ValueError
    return _OPT.pack(0, 41, 1232, flags & 0x8000, 0)


def _query(packet):
    ident, flags, qd, an, ns, ar = _HEADER.unpack_from(packet)
    # Standard queries only. RD, AD and CD may occur in a request.
    if flags & ~0x0130 or qd != 1 or an or ns or ar > 1:
        raise ValueError
    pos, labels = _HEADER.size, []
    while packet[pos]:
        length = packet[pos]
        pos += 1
        label = packet[pos:pos + length]
        if length > 63 or not _HOST.fullmatch(label):
            raise ValueError
        labels.append(label)
        pos += length
        if pos - _HEADER.size >= 255:
            raise ValueError
    if not labels:
        raise ValueError
    kind, cls = struct.unpack_from("!HH", packet, pos + 1)
    end = pos + 5
    if cls != 1 or not kind or (not ar and end != len(packet)):
        raise ValueError
    opt = _opt(packet, end) if ar else b""
    return ident, flags, b".".join(labels).decode("ascii").lower(), kind, packet[_HEADER.size:end], opt


def _address(resolve, name):
    try:
        raw = resolve(name)
        if isinstance(raw, str):
            ip = ipaddress.IPv4Address(raw)
            if _FAKE.network_address + 1 < ip < _FAKE.broadcast_address and str(ip) == raw:
                return ip.packed
    except Exception:
        # A failed lookup must never trigger a general resolver retry here.
        pass
    return None


def answer(request: bytes, resolve) -> bytes:
    """Answer one DNS payload without TCP framing. None disables every vendor type."""
    if not isinstance(request, bytes) or len(request) > 65535:
        return b""
    try:
        ident, flags, name, kind, question, opt = _query(request)
    except (IndexError, ValueError, struct.error):
        return b""
    # Echo RD and CD, never claim recursion, truncation or authenticated data.
    flags = 0x8000 | (flags & 0x0110)
    record = b""
    if not any(name == zone or name.endswith("." + zone) for zone in NAMES):
        flags |= 5  # REFUSED, outside our zones.
    else:
        flags |= 0x0400  # Authoritative for these local zones.
        if resolve is None:
            flags |= 3
        elif kind == 1:
            address = _address(resolve, name)
            if address is None:
                flags |= 3  # NXDOMAIN
            else:
                record = struct.pack("!HHHIH", 0xc00c, 1, 1, 0, 4) + address
        # AAAA, HTTPS, SVCB and all other types terminate here with NODATA.
    return _HEADER.pack(ident, flags, 1, int(bool(record)), 0, int(bool(opt))) + question + record + opt
