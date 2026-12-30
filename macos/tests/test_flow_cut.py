"""PF state scope tests. All calls are intercepted, including interface reads."""
import subprocess
import unittest
from unittest.mock import patch

from fakes import FakePfctl
from netguard import config, flow_cut, paths, pfrules, probes


INTERFACES = """utun5: flags=80d1<UP,POINTOPOINT,RUNNING>
    inet 198.18.0.1 --> 198.18.0.1
    inet6 fdfe:dcba:9876::1 prefixlen 126
en0: flags=8863<UP,BROADCAST>
    inet 192.0.2.15
lo0: flags=8049<UP,LOOPBACK>
    inet 127.0.0.1
    inet6 ::1 prefixlen 128
"""
OTHER = """ALL tcp 192.0.2.15:6002 -> 203.0.113.20:443 ESTABLISHED:ESTABLISHED
ALL udp 198.18.0.1:54321 -> 198.18.0.59:443 MULTIPLE:SINGLE
ALL tcp 127.0.0.1:3000 -> 127.0.0.1:7890 ESTABLISHED:ESTABLISHED
ALL udp ::1[65534] -> ::1[5555]
ALL tcp 198.18.0.1:2345 -> 203.0.113.2:123 SYN_SENT:CLOSED
"""
HELD = "ALL tcp 198.18.0.1:55300 -> 198.18.0.58:443 ESTABLISHED:ESTABLISHED\n"


class FlowCut(unittest.TestCase):
    def setUp(self):
        # Avoid real provider addresses even in the mocked kernel table.
        for name, value in (("ANTHROPIC_V4", ["203.0.113.128/25"]),
                            ("ANTHROPIC_V6", ["2001:db8::/64"])):
            replacement = patch.object(config, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        index = patch.object(probes.socket, "if_nametoindex", return_value=6)
        index.start()
        self.addCleanup(index.stop)
        self.cfg = config.validate({"anthropic_v4": config.ANTHROPIC_V4,
                                    "anthropic_v6": config.ANTHROPIC_V6})
        self.kernel = FakePfctl()
        self.pf = pfrules.PF(runner=self.runner)
        self.kernel.other_enabled = True
        self.interfaces = INTERFACES
        self.before = HELD + OTHER
        self.after = OTHER
        self.kills = []
        self.fail = False
        self.reads = 0
        self.change_table = False
        self.install(["198.18.0.58", "fdfe:dcba:9876::58"])

    def install(self, targets):
        self.pf.load(pfrules.render(self.cfg, 0, 20, isolate=True))
        self.pf.set_claude_table(targets)
        self.state = dict(killswitch=True, claude_block=True, direct=False,
                          iso_unverified=False, iso_identity="session", iso_tun="utun5",
                          iso_binding=probes.Probes(self.cfg, runner=self.runner).tun_binding("utun5"),
                          iso_addresses=targets, rules_fp=pfrules.fingerprint(self.pf.anchor_rules()))

    def runner(self, args, **kwargs):
        if args == [paths.IFCONFIG, "-a"]:
            return subprocess.CompletedProcess(args, 0, self.interfaces, "")
        if args == [paths.PFCTL, "-s", "states"]:
            self.reads += 1
            if self.change_table and self.reads == 2:
                self.kernel.table = []
            return subprocess.CompletedProcess(args, 0, self.before if self.reads == 1 else self.after, "")
        if args[:2] == [paths.PFCTL, "-k"]:
            self.assertEqual(len(args), 5)
            self.assertEqual(args[3], "-k")
            self.assertLessEqual(kwargs["timeout"], 1)
            self.kills.append((args[2], args[4]))
            return subprocess.CompletedProcess(args, int(self.fail), "", "sensitive endpoint")
        return self.kernel(args, **kwargs)

    def cut(self, **override):
        return flow_cut.revoke(self.pf, self.cfg, dict(self.state, **override))

    def test_queued_browser_connects_and_unsent_data_veto_handoff(self):
        header = "Active Internet connections (including servers)\nProto Recv-Q Send-Q Local Address Foreign Address (state)\n"
        quiet = header + "tcp46 0 0 *.5000 *.* LISTEN\n" + "tcp4 0 0 198.18.0.1.4000 198.18.0.58.443 TIME_WAIT\n"
        self.assertFalse(flow_cut.queued_tcp(quiet + "tcp4 0 3 192.0.2.1.54 192.0.2.15.80 SYN_SENT", self.cfg, self.state))
        for row in ("tcp4 0 0 198.18.0.1.5001 198.18.0.58.443 SYN_SENT",
                    "tcp6 0 0 fdfe:dcba:9876::1.5001 fdfe:dcba:9876::58.443 SYN_RECEIVED",
                    "tcp6 0 0 ::ffff:198.18.0.1.5001 ::ffff:198.18.0.58.443 SYN_SENT",
                    "tcp4 0 1 198.18.0.1.5001 198.18.0.58.443 ESTABLISHED"):
            with self.subTest(phase=row.split()[-1]), patch.object(flow_cut.time, "sleep"):
                self.assertTrue(flow_cut.queued_tcp(quiet + row, self.cfg, self.state))
                def get(text):
                    return subprocess.CompletedProcess([], 0, text, "")
                with patch.object(self, "runner", side_effect=[get(quiet), get(quiet + row), get(quiet)]) as runner:
                    self.assertEqual(len(flow_cut.handoff_tcp(runner, self.cfg, self.state)), 1)
                    self.assertEqual(runner.call_count, 3)
        for malformed in ("", "unrecognized", quiet + "tcp4 0", quiet + "tcp6 0 0 ::1.5001 ??? SYN_SENT"):
            self.assertIsNone(flow_cut.handoff_tcp(lambda *a, **kw: get(malformed), self.cfg, self.state))
        with patch.object(self, "runner", return_value=get(quiet)) as runner, patch.object(flow_cut.time, "sleep"):
            self.assertEqual(flow_cut.handoff_tcp(runner, self.cfg, self.state), [])
            self.assertEqual(runner.call_count, 3)

    def test_retired_denies_are_exact_and_reject_untrusted_inputs(self):
        original = pfrules.render(self.cfg, 0, 20)
        one = ["198.18.0.1", 55210, "198.18.0.58", 443]
        two = ["fdfe:dcba:9876::1", 50300, "fdfe:dcba:9876::58", 80]
        lines = pfrules.with_retired(original, [one, two])
        self.assertEqual(pfrules.with_retired(original, []), original)
        self.assertEqual(lines.count("ng_retired_"), 2)
        self.assertLess(lines.index("ng_retired_1"), lines.index("ng_loopback"))
        pfrules.verify_retired(lines.replace("443 label", "https label"), [one, two])
        for wrong in (lines.replace("55210", "55211"), lines.replace(" = 443", " > 443"),
                      lines.replace("block return out quick inet proto tcp", "pass out quick inet proto tcp"),
                      original):
            with self.assertRaises(pfrules.PFError):
                pfrules.verify_retired(wrong, [one, two])
        for malformed in ([one, one], [one[:3]], [one[:3] + [True]], None, [["127.0.0.1"] + one[1:]],
                          [one[:2] + ["192.0.2.34", 443]], [one[:3] + ["443\npass out all"]],
                          [["198.18.0.1", 0, "198.18.0.58", 80]], [one] * 97):
            with self.assertRaises(pfrules.PFError):
                pfrules.with_retired(original, malformed)

    def test_both_families_and_protocols_exact_pairs_unrelated_and_proxy_preserved(self):
        self.before += """ALL udp 198.18.0.1:333 -> 198.18.0.58:443 MULTIPLE:SINGLE
ALL tcp 198.18.0.1:400 -> 203.0.113.254:443
ALL udp fdfe:dcba:9876::1[444] -> fdfe:dcba:9876::58[443]
ALL tcp [2001:db8::1234]:443 <- [fdfe:dcba:9876::1]:50102
"""
        self.assertEqual(self.cut(), 4)
        self.assertCountEqual(self.kills, [("198.18.0.1", "198.18.0.58"),
                                          ("198.18.0.1", "203.0.113.254"),
                                          ("fdfe:dcba:9876::1", "fdfe:dcba:9876::58"),
                                          ("fdfe:dcba:9876::1", "2001:db8::1234")])
        self.assertEqual(self.reads, 2)

    def test_inbound_state_authorizing_replies_preserves_kernel_order(self):
        self.before = "ALL udp 198.18.0.1:4200 <- 198.18.0.58:443 MULTIPLE:SINGLE"
        self.assertEqual(self.cut(), 1)
        self.assertEqual(self.kills, [("198.18.0.58", "198.18.0.1")])

    def test_no_target_does_not_touch_any_state(self):
        self.before = self.after = OTHER
        self.assertEqual(self.cut(), 0)
        self.assertEqual(self.kills, [])
        self.assertEqual(self.reads, 2)

    def test_missing_isolation_or_wrong_mode_refuses_before_removal(self):
        for override in [dict(killswitch=False), dict(direct=True), dict(claude_block=False),
                         dict(strict={}), dict(iso_unverified=True), dict(iso_identity=None),
                         dict(iso_tun="en0"), dict(iso_binding="different"), dict(iso_addresses=[]),
                         dict(rules_fp="not the same")]:
            with self.subTest(override=override), self.assertRaises(pfrules.PFError):
                self.cut(**override)
        self.assertFalse(self.kills)

    def test_missing_anchor_or_table_and_disabled_pf(self):
        self.kernel.other_enabled = False
        with self.assertRaises(pfrules.PFError):
            self.cut()
        self.kernel.other_enabled = True
        self.kernel.main_ref = False
        with self.assertRaises(pfrules.PFError):
            self.cut()
        self.kernel.main_ref = True
        self.kernel.table = ["198.18.0.58"]
        with self.assertRaises(pfrules.PFError):
            self.cut()
        self.assertFalse(self.kills)

    def test_target_injection_and_wide_networks(self):
        for addr in ["198.18.0.0/16", "0.0.0.0", "192.0.2.1", "127.0.0.1", "203.0.113.99",
                     "fdfe:dcba:9876::9%en0", "fe80::1", "::1", "198.18.255.255", "host.invalid"]:
            self.install([addr])
            with self.subTest(target=addr), self.assertRaises(pfrules.PFError):
                self.cut()
        self.install(["198.18.0.58"])
        self.cfg["anthropic_v4"] = ["0.0.0.0/0"]
        with self.assertRaises(pfrules.PFError):
            self.cut()
        self.cfg["anthropic_v4"] = config.ANTHROPIC_V4
        self.cfg["tun_v4"] = "0.0.0.0/0"
        with self.assertRaises(pfrules.PFError):
            self.cut()
        self.assertFalse(self.kills)

    def test_no_unbound_source_physical_proxy_or_local_address_actions(self):
        for src in ("192.0.2.15", "127.0.0.1", "198.18.0.2", "0.0.0.0"):
            self.reads = 0
            self.before = HELD.replace("198.18.0.1", src)
            with self.subTest(src=src), self.assertRaises(pfrules.PFError):
                self.cut()
        self.before = HELD
        for addition in ("198.18.0.58", "198.18.0.1"):
            self.interfaces = INTERFACES + "    inet " + addition + "\n"
            self.reads = 0
            with self.assertRaises(pfrules.PFError):
                self.cut()
        self.assertFalse(self.kills)

    def test_nat_or_unreadable_results_never_assumed_safe(self):
        for line in ("unreadable", "ALL tcp 198.18.0.1:443 -> host.invalid:22",
                     "ALL tcp 198.18.0.1:23 -> 198.18.0.58:443 (192.0.2.5:443)",
                     "ALL tcp 198.18.0.1:23 -> 198.18.0.58:443 -> 192.0.2.5:443"):
            self.before = line
            self.reads = 0
            with self.subTest(line=line), self.assertRaises(pfrules.PFError):
                self.cut()
        self.assertFalse(self.kills)

    def test_no_leak_of_kernel_output_and_deny_on_command_failure(self):
        self.fail = True
        with self.assertRaises(pfrules.PFError) as caught:
            self.cut()
        self.assertNotIn("198.", str(caught.exception))
        self.assertNotIn("sensitive", str(caught.exception))

    def test_reappearing_state_or_failed_readback_denies(self):
        self.after += HELD
        with self.assertRaises(pfrules.PFError):
            self.cut()
        self.after = OTHER
        self.change_table = True
        self.reads = 0
        with self.assertRaises(pfrules.PFError):
            self.cut()

    def test_bounded_deadline_failure_denies(self):
        with patch.object(flow_cut.time, "monotonic", side_effect=[0, 4]):
            with self.assertRaises(pfrules.PFError):
                self.cut()
        self.assertFalse(self.kills)
