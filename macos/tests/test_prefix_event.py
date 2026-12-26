"""Synthetic routing socket records only. No system interface or live routes."""
import ipaddress
import struct
import unittest

from netguard.prefix_event import Event, Key, parse


def packet(remove, name="en7", index=7, prefix="fd12:3456:789a:7::/64",
           link_local="fe80::7", mac=bytes.fromhex("020000000007")):
    """Build a synthetic Darwin IPv6 on-link prefix record from typed fields."""
    def inet6(address):
        return struct.pack("!BBHI16sI", 28, 30, 0, 0, address, 0)

    def link(label=b"", address=b""):
        return struct.pack("<BBHBBBB12s", 20, 18, index, 6, len(label), len(address),
                           0, label + address)

    flags = 0x40 | 0x100 | (0x2000000 if remove else 1)
    header = struct.pack("<HBBH2xII76x", 216, 5, 2 if remove else 1, 0, flags, 0x37)
    network = ipaddress.IPv6Network(prefix)
    dst = inet6(network.network_address.packed)
    mask = bytes.fromhex("1cffffffffffffff") + network.netmask.packed + bytes(4)
    address = ipaddress.IPv6Address(link_local).packed
    ifa = inet6(address[:2] + index.to_bytes(2, "big") + address[4:])
    return header + dst + link() + mask + link(name.encode("ascii"), mac) + ifa


class PrefixEventTests(unittest.TestCase):
    def test_both_operations_have_identical_normalized_keys(self):
        expected = Key("en7", 7, "fd12:3456:789a:7::/64", "fe80::7", bytes.fromhex("020000000007"))
        for remove in (True, False):
            raw = packet(remove)
            self.assertEqual(len(raw), 216)
            event = parse(raw)
            self.assertEqual(event, Event(remove, expected))
            self.assertIs(event.remove, remove)
            self.assertNotIn("fd12", repr(event))
            self.assertNotIn("fe80", repr(event))
            self.assertNotIn(repr(expected.mac), repr(event))

    def test_interface_name_and_index_are_distinct_and_kame_is_big_endian(self):
        raw = packet(False, name="en0", index=0x1234, prefix="fd00:0000:0:ab::/64",
                     link_local="fe80:0:0:0:da:0:0:1", mac=b"\x00\x12\x34\x56\x78\x90")
        self.assertEqual(raw[122:124], b"\x34\x12")
        self.assertEqual(raw[198:200], b"\x12\x34")
        key = parse(raw).key
        self.assertEqual((key.name, key.index), ("en0", 0x1234))
        self.assertEqual(key.prefix, "fd00:0:0:ab::/64")
        self.assertEqual(key.link_local, "fe80::da:0:0:1")
        self.assertIsNone(parse(raw[:198] + raw[122:124] + raw[200:]))

    def test_every_key_component_participates_in_pairing(self):
        old = parse(packet(True)).key
        for kw in (dict(index=8), dict(name="en9"), dict(prefix="fd00::/64"),
                   dict(link_local="fe80::9"), dict(mac=bytes.fromhex("020000000008"))):
            self.assertNotEqual(old, parse(packet(False, **kw)).key)

    def test_rejects_all_truncations_extensions_and_non_bytes(self):
        raw = packet(True)
        for n in range(len(raw)):
            self.assertIsNone(parse(raw[:n]))
        for invalid in (raw + b"\0", raw + packet(False), None, bytearray(raw), memoryview(raw),
                        "", bytes(216), bytes(65535)):
            self.assertIsNone(parse(invalid))

    def test_every_fixed_header_and_sockaddr_bit_is_checked(self):
        # The only mutable regions are the ULA suffix, the final name digit,
        # the MAC and the link-local IID. Shared indices must match exactly.
        variable = set(range(101, 108)) | set(range(178, 185)) | set(range(204, 212))
        for remove in (False, True):
            raw = packet(remove)
            for offset in range(len(raw)):
                if offset in variable:
                    continue
                for bit in range(8):
                    altered = bytearray(raw)
                    altered[offset] ^= 1 << bit
                    self.assertIsNone(parse(bytes(altered)), (remove, offset, bit))

    def test_no_non_prefix_routes_or_other_ipv6_families(self):
        for prefix in ("::/0", "fc00::/64", "2001:db8::/64", "fdff::/128",
                       "fe80::/64", "ff02::/64", "fd12::/63", "fd12::/65"):
            self.assertIsNone(parse(packet(True, prefix=prefix)))
        for link_local in ("fe80::", "fe81::7", "fe80:0:1::7", "ff02::1", "2001:db8::1"):
            self.assertIsNone(parse(packet(False, link_local=link_local)))

    def test_non_ethernet_or_ambiguous_binding_is_not_eligible(self):
        for name in ("utun3", "en10", "en", "lo0", "enA", "en\0", "aw0", "en/"):
            self.assertIsNone(parse(packet(False, name=name)))
        for mac in (bytes(6), b"\xff" * 6, b"\x01" + bytes(5), b"\x02" * 5, b"\x02" * 7):
            self.assertIsNone(parse(packet(True, mac=mac)))
        self.assertIsNone(parse(packet(False, index=0)))

    def test_swapped_operations_and_stitched_records(self):
        add, delete = packet(False), packet(True)
        self.assertIsNone(parse(delete[:4] + add[4:]))
        self.assertIsNone(parse(add[:8] + delete[8:]))
        for split in (140, 188):
            self.assertIsNone(parse(add[:split] + packet(False, index=8)[split:]))
