"""Synthetic texts only. Never invoke ifconfig or ndp."""
import unittest

from netguard.prefix_event import Key
from netguard.prefix_proof import matches


KEY = Key("en7", 7, "fd12:3456:789a:7::/64", "fe80::7", bytes.fromhex("020000000007"))
STALE = ("inet6 fd12:3456:789a:7::42 prefixlen 64 deprecated autoconf secured "
         "pltime 0 vltime 3253")
LINK = "inet6 fe80::7%en7 prefixlen 64 secured scopeid 0x7"
IFACE = f"""en7: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
    ether 02:00:00:00:00:07
    {LINK}
    {STALE}
    status: active
"""
FLAGS = "flags=ALO vltime=0, pltime=0, expired, ref=1"
NDP = f"""{KEY.prefix} if=en7
{FLAGS}
  advertised by
    fe80::abcd%en7 (reachable)
"""
OTHER = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
    inet 127.0.0.1 netmask 0xff000000
    inet6 ::1 prefixlen 128
    inet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
    ether 02:00:00:00:00:03
    member: en3 flags=3<LEARNING,DISCOVER>
    status: inactive
llw0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
    inet6 fe80::2%llw0 prefixlen 64 scopeid 0x8
"""
OTHER_NDP = """fe80::%llw0/64 if=llw0
flags=AILSO vltime=infinity, pltime=infinity, expire=Never, ref=0
  No advertising router
2001:db8:3:1::/64 if=en7
flags=ALO vltime=255394, pltime=168994, expire=2d22h53m53s, ref=3
  advertised by
    fe80::3%en7 (reachable)
2001:db8:3:2::/64 if=en7
flags=ADL vltime=0, pltime=0, expired, ref=3
  No advertising router
"""


class PrefixProof(unittest.TestCase):
    def test_full_inventory_with_independent_interfaces_and_prefixes(self):
        self.assertTrue(matches(KEY, IFACE, NDP))
        extras = """    options=400<CHANNEL_IO>
    inet6 2001:db8:3:1::4 prefixlen 64 autoconf temporary pltime 100 vltime 200
    inet6 2001:db8:3:2::8 prefixlen 64 deprecated autoconf dynamic pltime 0 vltime 18
    nd6 options=201<PERFORMNUD,DAD>
    media: autoselect
"""
        self.assertTrue(matches(KEY, OTHER + IFACE.replace("    status:", extras + "    status:"),
                                OTHER_NDP + NDP))
        self.assertTrue(matches(KEY, IFACE + OTHER, NDP + OTHER_NDP))
        self.assertTrue(matches(KEY, IFACE.replace("    ", "\t").replace("3253", "1"), NDP.rstrip()))

    def test_only_explicit_other_bridge_members_are_out_of_scope(self):
        self.assertTrue(matches(KEY, IFACE + OTHER, NDP))
        for old, new in (("en3", "en7"), ("flags=3", "flags=4"), ("bridge0", "en4"),
                         ("member:", "unknown:"), ("DISCOVER>", "DISCOVER> extra")):
            self.assertFalse(matches(KEY, IFACE + OTHER.replace(old, new), NDP))

    def test_identity_must_match_unambiguously(self):
        for old, new in (("en7:", "en6:"), ("<UP,", "<"), (",RUNNING", ""), ("8863", "8822"),
                         (":07", ":08"), ("%en7", "%en8"), ("fe80::7", "fe80::6"),
                         ("scopeid 0x7", "scopeid 0x8"), ("scopeid 0x7", ""),
                         ("status: active", "status: inactive"), ("status: active", ""),
                         ("status: active", "status: active\n    status: active"),
                         ("ether ", "ether 02:00:00:00:00:07\n    ether "),
                         (LINK, ""), (LINK, LINK + "\n    " + LINK)):
            with self.subTest(field=old):
                self.assertFalse(matches(KEY, IFACE.replace(old, new), NDP))
        self.assertFalse(matches(KEY, IFACE + IFACE, NDP))
        self.assertFalse(matches(KEY, IFACE + OTHER.replace("0x8", "0x7"), NDP))
        self.assertFalse(matches(KEY, IFACE + OTHER.replace(":03", ":07"), NDP))

    def test_new_address_mismatched_prefix_or_renewal_veto(self):
        for value in ("", "0", "-1", "001", "infinity", "4294967295", "1sec", "3 vltime 1"):
            with self.subTest(lifetime=value):
                self.assertFalse(matches(KEY, IFACE.replace("3253", value), NDP))
        for old, new in (("deprecated ", ""), ("autoconf ", ""), ("secured", "temporary"),
                         ("pltime 0", "pltime 1"), ("64", "63"), (":7::42", ":8::42"),
                         ("::42", "::"), ("::42", "::42 --> 2001:db8::a"),
                         ("vltime", "pltime"), ("pltime", "unknown pltime")):
            with self.subTest(field=old):
                self.assertFalse(matches(KEY, IFACE.replace(STALE, STALE.replace(old, new)), NDP))
        self.assertFalse(matches(KEY, IFACE.replace(STALE, ""), NDP))
        for address in (STALE, "inet6 fd12:3456:789a:7::43 prefixlen 64 autoconf",
                        "inet6 fd12:3456:789a:7::43 prefixlen 128",
                        "inet6 fd12:3456:789a:6::43 prefixlen 63", "inet6 ??? prefixlen 64"):
            for head in (IFACE, IFACE + OTHER):
                self.assertFalse(matches(KEY, head + "    " + address + "\n", NDP))

    def test_ndp_requires_exact_binding_lifetimes_state_and_reference_count(self):
        for old, new in (("if=en7", "if=en6"), ("ALO", "ADL"), ("ALO", "AL"),
                         ("vltime=0", "vltime=90"), ("pltime=0", "pltime=10"),
                         ("expired", "expire=Never"), ("ref=1", "ref=0"), ("ref=1", "ref=2"),
                         ("ref=1", "ref=1, extra"), ("advertised by", "No advertising router"),
                         ("%en7", "%en6"), ("(reachable)", "(unreachable)"), ("fe80", "fd00"),
                         ("::abcd", "::7"), ("::abcd", "::")):
            with self.subTest(field=old):
                self.assertFalse(matches(KEY, IFACE, NDP.replace(old, new)))
        self.assertFalse(matches(KEY, IFACE, OTHER_NDP))
        self.assertFalse(matches(KEY, IFACE, NDP + "    fe80::b%en7 (reachable)\n"))

    def test_overlapping_ndp_networks_and_unknown_lines_veto(self):
        for network in (KEY.prefix, "fd12:3456:789a:0007::/64", "fd12:3456:789a::/48",
                        "fd12:3456:789a:7:1::/80", "fd12:3456:789a:7::1/64", "::/0"):
            with self.subTest(network=network):
                other = NDP.replace(KEY.prefix, network).replace("en7", "en8")
                self.assertFalse(matches(KEY, IFACE, NDP + other))
        for extra in ("extra\n", NDP, NDP.split("  advertised")[0], OTHER_NDP.replace("ADL", "XDL")):
            self.assertFalse(matches(KEY, IFACE, NDP + extra))

    def test_incomplete_input_never_returns_a_match(self):
        for key in (None, (), KEY._replace(name="en"), KEY._replace(mac=bytes(6)),
                    KEY._replace(index=True), KEY._replace(link_local="fe80::7%en7"),
                    KEY._replace(prefix="fd12:3456:789a:7::42/64"), KEY._replace(prefix="bad")):
            self.assertFalse(matches(key, IFACE, NDP))
        for malformed in ("", " ", b"bad", None, "\0", "\ufffd", " " * 1048577):
            self.assertFalse(matches(KEY, malformed, NDP))
            self.assertFalse(matches(KEY, IFACE, malformed))
        for text in (IFACE + "\0", IFACE + "other: bad", IFACE + "    # inet6 invalid"):
            self.assertFalse(matches(KEY, text, NDP))
        for size in range(1, 4):
            self.assertFalse(matches(KEY, IFACE, "\n".join(NDP.splitlines()[:size])))
