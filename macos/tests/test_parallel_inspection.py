"""Scripted probes and a fake firewall only. No network or system commands."""
import subprocess
import threading
import unittest
from unittest.mock import Mock, patch

from fakes import Clock, FakeProbes, make_service, use_temp_root
from netguard import config, policy, probes, quick, state
from netguard.inspection import Inspector


GOOD = "203.0.113.10"
OTHER = "192.0.2.57"


class ParallelInspection(unittest.TestCase):
    def setUp(self):
        use_temp_root(self)
        self.cfg = config.validate(dict(whitelist=[GOOD], exit_check="claude", require_claudeguard=False))
        self.p = FakeProbes(self.cfg)
        self.clock = Clock()
        self.check = Inspector(self.cfg, self.p, Mock(foreign_permits=Mock(return_value=[])), self.clock)
        self.current = dict(state.STATE_DEFAULTS, killswitch=True, core_gid=20)
        self.integ = dict(complete=True, token_live=True)
        self.veto = Mock()

    def observe(self):
        return self.check.observe(self.current, self.integ, on_mismatch=self.veto)

    def test_real_trace_parsing_overlap_timeouts_and_independent_diagnostics(self):
        # Execute the production HTTP parsers on scripted curl results. Both
        # calls must be in flight together and keep the original deadlines.
        barrier = threading.Barrier(2, timeout=3)
        owner = threading.current_thread()
        started = int(self.clock())

        def runner(args, timeout):
            ordinary = args[-1] == self.cfg["check_url"]
            self.assertEqual(threading.current_thread() is owner, not ordinary)
            self.assertEqual(args[args.index("--max-time") + 1], "2" if ordinary else "8")
            self.assertEqual(timeout, 6 if ordinary else 12)
            self.assertEqual("--resolve" in args, not ordinary)
            barrier.wait()
            if ordinary:
                return subprocess.CompletedProcess(args, 7, "", "")
            self.clock.advance(3)
            return subprocess.CompletedProcess(args, 28, "\n000", "")

        class Scripted(FakeProbes):
            egress = probes.Probes.egress
            claude_egress = probes.Probes.claude_egress
            _note = probes.Probes._note

            def claude_target(self, url):
                return self.tun, "claude.ai", "198.18.0.8"

        p = self.check.probes = Scripted(self.cfg)
        p.runner = runner
        findings, obs = self.observe()
        self.assertFalse(findings)
        self.assertEqual(obs["checked_at"], started)
        self.assertTrue(p.empty_trace_timeout)
        self.assertEqual(p.why, {"claude": "超时"})
        self.assertEqual(obs["egress_why"], "连接被拒绝")
        self.assertEqual(obs["claude_egress_why"], "超时")
        self.assertFalse(policy.verified(obs, self.clock()))
        self.veto.assert_not_called()

    def test_ordinary_is_informational_and_does_not_extend_ttl(self):
        for ip in (None, OTHER, GOOD):
            with self.subTest(ip=ip):
                self.p.egress_ip = ip
                findings, obs = self.observe()
                self.assertFalse(findings)
                self.assertEqual(obs["egress"], ip)
                self.assertEqual(obs["egress_ok"], ip == GOOD)
                self.assertFalse(obs["egress_checked"])
                self.assertTrue(policy.verified(obs, self.clock()))
                self.assertFalse(policy.verified(obs, self.clock() + policy.EXIT_TTL))
                self.veto.assert_not_called()

    def test_wrong_address_committed_before_worker_finishes_or_raises(self):
        svc, _, p, _, kills, _ = make_service(self, exit_check="claude", require_claudeguard=False)
        config.save(svc.cfg)
        svc.enable(out=lambda *_: None)
        svc.tick()
        self.assertTrue(state.read_with_grant()[2])
        started, vetoed = threading.Event(), threading.Event()
        original = svc._lock

        def ordinary(url, max_time):
            started.set()
            self.assertTrue(vetoed.wait(3))
            raise OSError("scripted ordinary failure")

        def bad_claude(url, isolated):
            self.assertFalse(isolated)
            self.assertTrue(started.wait(3))
            return OTHER

        def lock(*args, **kwargs):
            result = original(*args, **kwargs)
            vetoed.set()
            return result

        with patch.object(p, "egress", ordinary), patch.object(p, "claude_egress", bad_claude), \
                patch.object(svc, "_lock", lock), self.assertRaisesRegex(OSError, "scripted ordinary"):
            svc.tick()
        current, guard, grant = state.read_with_grant()
        self.assertTrue(current["claude_block"] and guard["lockdown"] and guard["manual_required"])
        self.assertIn("egress_claude", guard["reason_codes"])
        self.assertIsNone(grant)
        self.assertEqual(len(kills), 1)

    def test_worker_failure_never_produces_a_successful_sample(self):
        self.p.claude_egress = Mock(return_value=GOOD)
        self.p.egress = Mock(side_effect=RuntimeError("scripted"))
        with self.assertRaisesRegex(RuntimeError, "scripted"):
            self.observe()
        self.p.claude_egress.assert_called_once()

    def test_transient_route_change_after_ordinary_result_invalidates_both_traces(self):
        owner = threading.current_thread()
        self.p.route_interface = lambda: self.p.tun if threading.current_thread() is owner else "en0"
        findings, obs = self.observe()
        self.assertIn("tun", [f["key"] for f in findings])
        self.assertTrue(obs["path_changed"])
        self.assertIsNone(obs["egress"])
        self.assertIsNone(obs["claude_egress"])
        self.assertFalse(policy.verified(obs, self.clock()))

    def test_tunnel_change_before_claude_cancels_request(self):
        owner = threading.current_thread()
        samples = iter([self.p.tun, "en0", self.p.tun])
        self.p.route_interface = lambda: next(samples) if threading.current_thread() is owner else self.p.tun
        self.p.claude_egress = Mock(side_effect=AssertionError("unexpected request"))
        findings, obs = self.observe()
        self.assertTrue(obs["path_changed"])
        self.assertIn("tun", [f["key"] for f in findings])

    def test_inflight_replacement_cannot_hide_a_wrong_exit(self):
        def changed(*args, **kwargs):
            self.p.tun_id = "replacement"
            return OTHER

        self.p.claude_egress = changed
        findings, obs = self.observe()
        self.assertEqual([f["key"] for f in findings], ["egress_claude", "tun"])
        self.veto.assert_called_once()
        self.assertTrue(obs["path_changed"])
        self.assertFalse(policy.verified(obs, self.clock()))

    def test_final_identity_check_still_runs_after_both_results(self):
        def changed(*args, **kwargs):
            self.p.cores[0]["pid"] += 1
            return GOOD

        self.p.claude_egress = changed
        findings, obs = self.observe()
        self.assertIn("core", [f["key"] for f in findings])
        self.assertTrue(obs["path_changed"])
        self.assertFalse(policy.verified(obs, self.clock()))

    def test_no_overlap_for_other_policies_manual_checks_or_unhealthy_evidence(self):
        with patch.object(self.check, "_overlap", side_effect=AssertionError("unexpected overlap")):
            self.check.observe(self.current, self.integ)
            self.check.observe(self.current, self.integ, require=True)
            self.check.observe(dict(self.current, claude_block=True), self.integ, require=True)
            with patch.object(self.p, "quick_trace", return_value=quick.Sample(ip=GOOD)):
                self.check.observe(dict(self.current, direct=True), self.integ, continuity=True,
                                   on_mismatch=self.veto)
            for container, changes in (
                (self.cfg, dict(exit_check="both")), (self.cfg, dict(whitelist=[])),
                (self.cfg, dict(require_claudeguard=True)), (self.cfg, dict(require_global_mode=False)),
                (self.cfg, dict(proxy_down="direct")), (self.current, dict(direct=True)),
                (self.current, dict(killswitch=False)), (self.current, dict(session_hold=True)),
                (self.current, dict(timeout_review_until=self.clock() + 2)), (self.current, dict(core_gid=22)),
                (self.integ, dict(complete=False)), (self.integ, dict(token_live=False)),
                (self.p.cores[0], dict(privileged=False)), (self.p.cores[0], dict(start=None)),
            ):
                with self.subTest(changes=changes), patch.dict(container, changes):
                    self.observe()
            for key, value in (("mode", "rule"), ("route", "en0"), ("tun_id", None), ("cores", [])):
                with self.subTest(key=key), patch.object(self.p, key, value):
                    self.observe()
