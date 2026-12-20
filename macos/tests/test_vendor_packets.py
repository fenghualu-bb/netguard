"""Synthetic DNS packets only. No sockets, host lookups or system configuration."""
import struct
import unittest
from unittest import mock

from netguard import vendor_packets as dns


def query(name="claude.ai", kind=1, *, flags=0x0100, cls=1, additional=b""):
    labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split("."))
    head = struct.pack("!6H", 1234, flags, 1, 0, 0, int(bool(additional)))
    return head + labels + struct.pack("!BHH", 0, kind, cls) + additional


def header(payload):
    return struct.unpack_from("!6H", payload)


class VendorPackets(unittest.TestCase):
    def setUp(self):
        self.lookup = mock.Mock(return_value="198.18.1.23")

    def test_a_only_for_zone_and_full_subdomain_labels(self):
        for zone in ("claude.ai", "claude.com", "anthropic.com", "claude.usercontent.com"):
            for name in (zone, "A-1.B." + zone.upper()):
                request = query(name, flags=0x0130)
                response = dns.answer(request, self.lookup)
                self.lookup.assert_called_once_with(name.lower())
                self.lookup.reset_mock()
                self.assertEqual(header(response), (1234, 0x8510, 1, 1, 0, 0))
                self.assertEqual(response[12:-16], request[12:])
                self.assertEqual(response[-16:], bytes.fromhex("c00c 0001 0001 00000000 0004 c6120117"))

    def test_out_of_scope_is_refused_without_resolving(self):
        for name in ("example.com", "notclaude.ai", "anthropic.com.test", "usercontent.com", "anthropic.ai"):
            self.assertEqual(header(dns.answer(query(name), self.lookup)), (1234, 0x8105, 1, 0, 0, 0))
        self.lookup.assert_not_called()

    def test_no_alternate_addresses_or_hints(self):
        for kind in (28, 64, 65, 2, 5, 16, 255):
            request = query(kind=kind, flags=0)
            response = dns.answer(request, self.lookup)
            self.assertEqual(header(response), (1234, 0x8400, 1, 0, 0, 0))
            self.assertEqual(response[12:], request[12:])
        self.lookup.assert_not_called()

    def test_disabled_zone_is_negative_for_every_type(self):
        for kind in (1, 28, 64, 65, 255):
            self.assertEqual(header(dns.answer(query(kind=kind), None)), (1234, 0x8503, 1, 0, 0, 0))

    def test_address_is_exact_and_local_or_negative(self):
        for value in (None, "", 123, "198.18.0.0", "198.18.0.1", "198.18.255.255",
                      "198.19.0.2", "192.0.2.3", "::ffff:198.18.1.23", "198.18.0.3\n", OSError()):
            lookup = mock.Mock(side_effect=[value])
            self.assertEqual(header(dns.answer(query(), lookup)), (1234, 0x8503, 1, 0, 0, 0))
            lookup.assert_called_once_with("claude.ai")

    def test_edns_is_fresh_and_drops_options(self):
        data = struct.pack("!HH", 12, 5) + b"abcde"
        opt = struct.pack("!BHHIH", 0, 41, 4096, 0x8000, len(data)) + data
        response = dns.answer(query(additional=opt), self.lookup)
        self.assertEqual(header(response), (1234, 0x8500, 1, 1, 0, 1))
        self.assertEqual(response[-11:], struct.pack("!BHHIH", 0, 41, 1232, 0x8000, 0))
        self.assertNotIn(b"abcde", response)

    def test_malformed_packets_and_smuggling_never_resolve(self):
        packet = query()
        opt = struct.pack("!BHHIH", 0, 41, 1232, 0, 0)
        bad = [None, "", packet + b"x", query(cls=3), query(kind=0), query(flags=0x8000),
               query(flags=0x0200), query(flags=0x2800), query("a" * 64 + ".claude.ai"),
               query(("a" * 63 + ".") * 4 + "claude.ai"), query("-b.claude.ai"),
               packet[:12] + b"\xc0\x0c" + packet[-4:], packet[:12] + b"\x09claude.ai" + packet[-5:],
               query(additional=opt + opt), query(additional=opt[:-1] + b"\x04\0\x0c\0\x09"),
               query(additional=struct.pack("!BHHIH", 0, 1, 1, 0, 0))]
        for index in (4, 6, 8, 10):
            bad.append(packet[:index] + b"\0\2" + packet[index + 2:])
        for request in (packet, query(additional=opt)):
            bad.extend(request[:i] for i in range(len(request)))
        for request in bad:
            self.assertEqual(dns.answer(request, self.lookup), b"", repr(request))
        self.lookup.assert_not_called()
