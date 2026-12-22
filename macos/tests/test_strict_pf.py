"""Offline strict PF tests. All command execution uses a recording double."""
import subprocess
import unittest

from fakes import FakePfctl
from netguard import config, paths, pfrules


CFG = config.validate({})
ACTIVE = {"mode": "active", "tun": "utun42", "peer_port": 24443,
          "interface": "en7", "source_ip": "192.0.2.14", "peer_ips": CFG["bypass_probe_targets"]}
BLOCKED = {"mode": "blocked"}


def rules(strict, **kw):
    return pfrules.render(CFG, 0, 20, strict=strict, **kw)


class StrictRendering(unittest.TestCase):
    def test_only_loopback_tun_and_pinned_tcp_peer(self):
        text = rules(ACTIVE, dns_block=False)
        self.assertNotIn("keep state", text)
        for normal in ("ng_lan", "ng_core", "ng_tun", "ng_direct"):
            self.assertNotIn(normal, text)
        passes = [s for s in text.splitlines() if s.startswith("pass ")]
        self.assertEqual(len(passes), 3)
        self.assertEqual(passes[0], 'pass out quick on lo0 all no state label "ng_loopback"')
        self.assertIn("out on utun42 inet from %s no state" % CFG["tun_v4"], passes[1])
        self.assertIn("pass out on en7 inet proto tcp from 192.0.2.14 to { ", passes[2])
        self.assertIn('port = 24443 user 0 group 20 flags any no state label "ng_strict_peer"', passes[2])
        for host in ACTIVE["peer_ips"]:
            self.assertIn(host, passes[2])
        self.assertLess(text.index("ng_block_all"), text.index("ng_strict_tun"))
        self.assertEqual(text, rules(dict(ACTIVE, peer_ips=list(reversed(ACTIVE["peer_ips"])))))

    def test_strict_blocks_ipv6_even_on_trusted_tunnel_without_changing_base(self):
        self.assertIn("pass out inet6 from %s " % CFG["tun_v6"], rules(None))
        for spec in (ACTIVE, BLOCKED):
            text = rules(spec)
            self.assertNotIn(CFG["tun_v6"], text)
            self.assertRegex(text, r'block return out (quick )?all label "ng_block_all"')
            for line in text.splitlines():
                if line.startswith("pass ") and "on lo0 " not in line:
                    self.assertIn(" inet ", line)

    def test_private_source_allowed_and_pin_is_mandatory(self):
        for source in ("10.0.1.2", "100.64.0.3"):
            self.assertIn("out on bridge12 inet proto tcp from " + source,
                          rules(dict(ACTIVE, interface="bridge12", source_ip=source)))
        for key in ("source_ip", "interface"):
            with self.assertRaises(pfrules.PFError):
                rules({k: v for k, v in ACTIVE.items() if k != key})

    def test_closed_blocks_in_and_out_has_no_peer_or_dns_permit(self):
        text = rules(BLOCKED)
        self.assertIn('block drop in quick on ! lo0 all label "ng_strict_closed"', text)
        self.assertIn('block return out quick all label "ng_block_all"', text)
        self.assertEqual([s for s in text.splitlines() if s.startswith("pass ")],
                         ['pass out quick on lo0 all no state label "ng_loopback"'])
        self.assertNotIn("keep state", text)

    def test_keeps_isolation_markers_and_hard_blocks(self):
        for strict in [BLOCKED, ACTIVE]:
            text = rules(strict, isolate=True)
            self.assertLess(text.index("table <ng_claude> persist"), text.index("ng_loopback"))
            self.assertIn('block return out quick to <ng_claude> label "ng_claude"', text)
            self.assertLess(text.index("ng_anthropic"), text.index("ng_block_all"))
            self.assertNotIn("from !", text)
            with self.assertRaises(pfrules.PFError):
                rules(strict, direct=True)

    def test_malformed_policy_cannot_render_or_inject_permit(self):
        cases = [{}, [], "blocked", False, dict(ACTIVE, mode="off"), dict(ACTIVE, tun=123)]
        cases += [dict(ACTIVE, tun=name) for name in ("utun", "en0", "utun0\npass out all", "lo0", "utunノ")]
        cases += [dict(ACTIVE, interface=name) for name in (
            None, 1, "", "lo0", "en", "utun42", "bridge", "awdl0", "en0\npass out all")]
        cases += [dict(ACTIVE, source_ip=src) for src in (
            None, 3, "192.0.2.1/24", "192.0.2.1\npass out all", "::1", "0.0.0.0", "0.1.1.1",
            "127.0.0.1", "169.254.0.2", "198.18.0.1", "198.19.0.1", "224.0.0.1", "255.255.255.255", ACTIVE["peer_ips"][0])]
        cases += [dict(ACTIVE, peer_ips=ips) for ips in (
            [], None, [1], ["1.2.3.4/0"], ["203.0.113.2\npass out all"], ["::1"], ["127.0.0.1"],
            ["10.0.0.1"], ["169.254.0.1"], ["224.0.0.1"], ["255.255.255.255"], ["0.0.0.0"],
            [CFG["anthropic_v4"][0].split("/")[0]], ACTIVE["peer_ips"] * 2, ACTIVE["peer_ips"] * 5)]
        cases += [dict(ACTIVE, peer_port=p) for p in (-1, 0, True, None, 53, 853, 5353, 5355, 65536, "443")]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(pfrules.PFError):
                rules(case)

    def test_readback_requires_matching_mode_and_table(self):
        fake = FakePfctl()
        pf = pfrules.PF(fake)
        pf.acquire_token(None)
        for spec in (None, ACTIVE, BLOCKED):
            pf.load(rules(spec, isolate=True))
            fp = pfrules.fingerprint(pf.anchor_rules())
            expected = (spec or {}).get("mode", "off")
            for mode in ("off", "active", "blocked", {}, ["active"]):
                self.assertEqual(pf.integrity(fp, strict=mode)["complete"], mode == expected)
            kw = dict(strict=spec, isolate=True, addresses=["198.18.0.5"])
            self.assertFalse(pf.integrity(fp, **kw)["complete"])
            pf.set_claude_table(["198.18.0.5"])
            self.assertTrue(pf.integrity(fp, **kw)["complete"])

    def test_foreign_quick_on_tun_or_airdrop_cannot_be_ignored(self):
        fake = FakePfctl()
        pf = pfrules.PF(fake)
        pf.load(rules(BLOCKED))
        fake.foreign["com.apple/000.fixture"] = "\n".join(
            "pass out quick on %s all" % iface for iface in ("lo0", "utun42", "awdl0", "llw0"))
        self.assertEqual(pf.foreign_permits(tunnel="utun42"), [])
        self.assertEqual(len(pf.foreign_permits(tunnel="utun42", strict=True)), 3)


    def test_inbound_stateful_permits_could_create_floating_reply_states(self):
        for rule in ("pass in all", "pass in quick on awdl0 inet keep state", "pass all",
                     'pass in proto tcp label "x no state x"', "pass in on ! lo0 all"):
            for after in (False, True):
                with self.subTest(rule=rule, after=after):
                    self.assertTrue(pfrules.foreign_permit(rule, after, strict=True))
        for rule in ("pass in on lo0 all", "pass in quick all no state", "pass out all",
                     "pass on lo0 all", 'anchor "com.apple/*"', "block in all"):
            self.assertFalse(pfrules.foreign_permit(rule, False, strict=True))
        self.assertFalse(pfrules.foreign_permit("pass in quick all", True))


class StrictStateTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakePfctl()
        self.pf = pfrules.PF(self.run_pf)
        self.pf.load(rules(BLOCKED))
        self.before = ""
        self.after = ""
        self.failed = False
        self.kills = []
        self.reads = 0

    def run_pf(self, args, **kwargs):
        self.assertEqual(args[0], paths.PFCTL)
        if args[1:] == ["-s", "states"]:
            self.reads += 1
            return subprocess.CompletedProcess(args, 0, self.before if self.reads == 1 else self.after, "")
        if args[1:2] == ["-k"]:
            self.assertEqual(len(args), 5)
            self.assertEqual(args[3], "-k")
            self.kills.append((args[2], args[4]))
            return subprocess.CompletedProcess(args, int(self.failed), "", "private state")
        return self.fake(args, **kwargs)

    def test_both_directions_both_families_dedup_and_keep_loopback(self):
        self.before = """ALL tcp 192.0.2.1:124 -> 203.0.113.8:443 ESTABLISHED:ESTABLISHED
ALL udp 192.0.2.1:343 -> 203.0.113.8:53 MULTIPLE:SINGLE
en0 udp fe80::1%en0[54321] -> ff02::fb[5353] MULTIPLE:SINGLE
ALL tcp [2001:db8::1]:123 <- [2001:db8::2]:22 ESTABLISHED:ESTABLISHED
ALL icmp 192.0.2.4 <- 192.0.2.9"""
        self.after = "ALL tcp 127.0.0.1:555 -> 127.0.0.1:7890 ESTABLISHED:ESTABLISHED\nALL udp ::1[8] -> ::1[9]"
        self.before += "\n" + self.after
        self.assertEqual(self.pf.revoke_strict_states(), 4)
        self.assertEqual(self.reads, 2)
        self.assertCountEqual(self.kills, [("192.0.2.1", "203.0.113.8"), ("fe80::1", "ff02::fb"),
                                          ("2001:db8::2", "2001:db8::1"), ("192.0.2.9", "192.0.2.4")])

    def test_cannot_remove_outside_strict_rules(self):
        self.pf.load(rules(None))
        with self.assertRaises(pfrules.PFError):
            self.pf.revoke_strict_states()
        self.assertEqual((self.kills, self.reads), ([], 0))

    def test_unfamiliar_source_or_nat_fails_closed_and_known_pair_still_removed(self):
        self.before = """ALL tcp 0.0.0.0/0 -> 192.0.2.1
ALL tcp 192.0.2.2 <- 192.0.2.3 <- 192.0.2.4
ALL tcp name.local:555 -> 203.0.113.9:55
ALL tcp 198.18.0.1:800 -> 198.51.100.1:443
ALL tcp :: -> 2001:db8::1
not a valid state"""
        with self.assertRaises(pfrules.PFError):
            self.pf.revoke_strict_states()
        self.assertEqual(self.kills, [("198.18.0.1", "198.51.100.1")])

    def test_command_failure_must_not_leak_endpoints(self):
        self.before = "ALL tcp 198.18.0.1:800 -> 198.51.100.1:443"
        self.failed = True
        with self.assertRaises(pfrules.PFError) as caught:
            self.pf.revoke_strict_states()
        self.assertNotIn("private state", str(caught.exception))
        self.assertNotIn("198.", str(caught.exception))

    def test_leftover_or_reappearing_state_refuses_success(self):
        self.pf.load(rules(ACTIVE))
        self.after = "ALL tcp 198.18.0.1:800 -> 198.51.100.1:443"
        with self.assertRaises(pfrules.PFError):
            self.pf.revoke_strict_states()
        self.assertEqual(self.reads, 2)


if __name__ == "__main__":
    unittest.main()
