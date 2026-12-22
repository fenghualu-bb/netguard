"""Full diagnostics on fixture-only networks. No real curl, pfctl or route calls."""
import subprocess
import unittest
from unittest import mock

from fakes import make_service
from netguard import paths, pfrules, probes


def result(rc, output):
    return subprocess.CompletedProcess([], rc, output, "")


class PacketCountTests(unittest.TestCase):
    def setUp(self):
        self.runner = mock.Mock()
        self.pf = pfrules.PF(runner=self.runner)

    def test_target_specific_outbound_drops_only(self):
        block = ("   192.0.2.1\n    Cleared: Thu Jan 1\n    In/Block: [ Packets: 7 Bytes: 420 ]\n"
                 "    Out/Block:   [ Packets: 3     Bytes: 180 ]\n    Out/Pass: [ Packets: 42 Bytes: 9000 ]\n")
        other = block.replace(".1\n", ".10\n").replace("3 ", "8 ")
        self.runner.return_value = result(0, other + block + other)
        self.assertEqual(self.pf.direct_denied("192.0.2.1"), 3)
        for bad in [other, block + block, block.replace("3 ", "-1 "), block.replace("Out/Block", "In/Block")]:
            self.runner.return_value = result(0, bad)
            with self.assertRaises(pfrules.PFError):
                self.pf.direct_denied("192.0.2.1")

    def test_sum_packet_column_for_exact_label(self):
        self.runner.return_value = result(0, "ng_direct_block 1000 5 60 0 0 5 60 0\n"
                                             "ng_direct_block 400 2 24 0 0 2 24 0\n"
                                             "ng_direct_block_other 12 9 10\n")
        self.assertEqual(self.pf.packet_count("ng_direct_block"), 7)
        self.assertEqual(self.runner.call_args.args[0],
                         [paths.PFCTL, "-a", paths.ANCHOR, "-s", "labels"])

    def test_missing_malformed_or_failed_counter_cannot_confirm(self):
        for rc, text in [(1, "ng_block_all 90 10"), (0, ""), (0, "ng_direct_block 9 2"),
                         (0, "ng_block_all 7"), (0, "ng_block_all 1 2\nng_block_all 2 ?")]:
            with self.subTest(rc=rc, output=text), self.assertRaises(pfrules.PFError):
                self.runner.return_value = result(rc, text)
                self.pf.packet_count("ng_block_all")

    def test_one_complete_observation_for_multiple_labels(self):
        self.runner.return_value = result(0, "gate 10 1\ngate 9 3\nother 9 8\ngate_old 1 5\n")
        self.assertEqual(self.pf.packet_counts(("other", "gate")), [8, 4])
        self.runner.assert_called_once()
        for bad in ("", "other 9 -1", "other 7 1\nother 9 ?"):
            self.runner.return_value = result(0, "gate 12 4\n" + bad)
            with self.assertRaises(pfrules.PFError):
                self.pf.packet_counts(("gate", "other"))

    def test_existing_probe_remains_pinned_and_discards_response(self):
        probe = probes.Probes({}, runner=self.runner)
        self.runner.return_value = result(7, "000")
        self.assertFalse(probe.direct_bypass("en2", "192.0.2.2"))
        argv = self.runner.call_args.args[0]
        self.assertEqual(argv[:2], [paths.CURL, "-q"])
        self.assertEqual(argv[argv.index("--interface") + 1], "en2")
        self.assertEqual(argv[argv.index("-o") + 1], "/dev/null")
        self.assertEqual(argv[argv.index("--noproxy") + 1], "*")
        self.runner.return_value = result(0, "403")
        self.assertTrue(probe.direct_bypass("en2", "192.0.2.2"))


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.pr, *_ = make_service(self, proxy_down="direct")
        self.s.enable(out=lambda *_: None)
        self.before = list(self.pf.direct)

    def check(self, expected, message):
        rows = []
        self.assertEqual(self.s.verify(out=rows.append), expected, "\n".join(rows))
        self.assertIn(message, "\n".join(rows))
        self.assertEqual(self.pf.direct, self.before)

    def test_no_interface_skips_canary_and_cannot_pass(self):
        self.pr.physical = []
        self.pf.direct_ops.clear()
        self.check(False, "未找到活动的物理网卡")
        self.assertFalse(any(op[0] in ("add", "delete") for op in self.pf.direct_ops))

    def test_every_interface_needs_independent_evidence(self):
        self.pr.physical = ["en0", "en2"]
        self.check(True, "绑定 en2 访问拦截表中的地址被拒绝")
        self.assertEqual(self.pf.packets["ng_direct_block"], 2)
        original = self.pr.direct_probe
        self.pr.direct_probe = lambda i, t: original(i, t) if i == "en0" else result(7, "000")
        self.check(False, "绑定 en2 直连拦截无法判定")

    def test_timeout_or_binding_failure_cannot_pass_on_background_traffic(self):
        for rc, output in [(28, "000"), (45, "000"), (35, "000"), (124, ""), (7, ""), (0, "000")]:
            with self.subTest(rc=rc):
                def failed(*_):
                    self.pf.packets["ng_direct_block"] += 1
                    return result(rc, output)
                self.pr.direct_probe = failed
                self.check(False, "直连拦截无法判定")

    def test_timeout_requires_both_target_and_rule_proof(self):
        probe = self.pr.direct_probe
        def timed_out(i, t):
            probe(i, t)
            return result(28, "000")
        self.pr.direct_probe = timed_out
        self.check(True, "访问拦截表中的地址被拒绝")
        with mock.patch.object(self.s.pf, "direct_denied", return_value=17):
            self.check(False, "自检地址未观察到出站拦截")
        with mock.patch.object(self.s.pf, "packet_count", return_value=28):
            self.check(False, "未观察到包计数增加")

    def test_counter_reset_or_other_label_increase_is_inconclusive(self):
        self.pf.packets["ng_direct_block"] = 40
        def reset(*_):
            self.pf.packets["ng_direct_block"] = 0
            self.pf.packets["ng_block_all"] += 80
            return result(7, "000")
        self.pr.direct_probe = reset
        self.check(False, "未观察到包计数增加")
        self.check(False, "未观察到包计数增加")

    def test_counter_error_after_probe_cleans_temporary_entry(self):
        with mock.patch.object(self.s.pf, "packet_count", side_effect=[1, pfrules.PFError("gone")]):
            self.check(False, "无法判定")

    def test_probe_waits_for_temporary_entry_readback(self):
        self.pr.direct_probe = mock.Mock(side_effect=AssertionError("unprotected test"))
        with mock.patch.object(self.s.pf, "direct_table_add"):
            self.check(False, "无法判定")
        self.pr.direct_probe.assert_not_called()

    def test_missing_rules_do_not_provoke_network_probe(self):
        self.pf.anchor_text = ""
        self.pr.direct_probe = mock.Mock(side_effect=AssertionError("unprotected test"))
        self.check(False, "未发送探测")
        self.pr.direct_probe.assert_not_called()

    def test_direct_access_wins_over_counter(self):
        self.pr.bypass = True
        self.check(False, "仍能直连")

    def test_tun_reuse_during_probe_invalidates_final_verification(self):
        original = self.pr.direct_probe
        def changed(*args):
            self.pr.tun_id = "another instance"
            return original(*args)
        self.pr.direct_probe = changed
        self.check(False, "❌ 自检结束时代理")

    def test_block_mode_uses_default_deny_and_requires_sample(self):
        service, pf, pr, *_ = make_service(self)
        service.enable(out=lambda *_: None)
        lines = []
        self.assertTrue(service.verify(out=lines.append), "\n".join(lines))
        self.assertEqual(pf.packets["ng_block_all"], 1)
        self.assertIsNone(pf.direct)
        pr.physical = []
        self.assertFalse(service.verify(out=lines.append))
        self.assertIn("无法判定", "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
