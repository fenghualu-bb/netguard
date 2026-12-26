"""Recognize one narrow Darwin IPv6 on-link route notification format.

A match is a candidate for further path checks, never proof of continuity.
All other layouts return None so the caller retains its route-change veto.
No system queries, logging or durable copies of interface identifiers.
"""
import ipaddress
import re
import struct
from typing import NamedTuple, Optional


class Key(NamedTuple):
    name: str
    index: int
    prefix: str
    link_local: str
    mac: bytes

    def __repr__(self):
        return "Key(<redacted>)"


class Event(NamedTuple):
    remove: bool
    key: Key


# Darwin rt_msghdr (92 bytes), RTM_VERSION 5, DST/GATEWAY/NETMASK/IFP/IFA.
# The index and padding occupy one zero word. All fields from rtm_pid
# through the last rt_metrics byte must also be zero.
_HEADERS = {
    struct.pack("<HBBIII", 216, 5, 1, 0, 0x00000141, 0x37) + bytes(76): False,
    struct.pack("<HBBIII", 216, 5, 2, 0, 0x02000140, 0x37) + bytes(76): True,
}
_INET6 = b"\x1c\x1e" + bytes(6)  # sockaddr_in6, port and flowinfo zero
# XNU route.c rtm_scrub: bytes before sin6_addr in a netmask may be
# filled with ones, including the family. Accept only this exact /64 form.
_MASK = b"\x1c" + b"\xff" * 15 + bytes(12)


def parse(packet: bytes) -> Optional[Event]:
    if type(packet) is not bytes or len(packet) != 216:
        return None
    remove = _HEADERS.get(packet[:92])
    if remove is None:
        return None
    dst, gw = packet[92:120], packet[120:140]
    mask, ifp, ifa = packet[140:168], packet[168:188], packet[188:]
    if mask != _MASK or dst[:9] != _INET6 + b"\xfd" or dst[16:] != bytes(12):
        return None

    # Both link-layer addresses identify the same Ethernet interface.
    # The gateway carries just its type and index, with no link address.
    index = int.from_bytes(gw[2:4], "little")
    if (not index or gw[:2] != b"\x14\x12" or gw[4:] != b"\x06" + bytes(15)
            or ifp[:8] != gw[:4] + b"\x06\x03\x06\x00" or ifp[17:] != bytes(3)):
        return None
    name, mac = ifp[8:11], ifp[11:17]
    if not re.fullmatch(b"en[0-9]", name) or mac[0] & 1 or mac == bytes(6):
        return None

    # KAME embeds the link-local zone as a *network*-order interface
    # index inside the IPv6 address. The separate scope field must be zero.
    if (ifa[:10] != _INET6 + b"\xfe\x80" or int.from_bytes(ifa[10:12], "big") != index
            or ifa[12:16] != bytes(4) or ifa[16:24] == bytes(8) or ifa[24:] != bytes(4)):
        return None
    prefix = str(ipaddress.IPv6Address(dst[8:24])) + "/64"
    link_local = str(ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + ifa[16:24]))
    return Event(remove, Key(name.decode("ascii"), index, prefix, link_local, mac))
