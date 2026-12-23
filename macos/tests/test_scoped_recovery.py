"""Pure fixtures. No account, live sockets, system firewall or administrator."""
from pathlib import Path
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import config, paths, policy, quick, service, state, strict
from test_quick_budget import Schedule


A, B, OUT = "203.0.113.10", "203.0.113.11", "192.0.2.31"
MATCH = quick.Sample(ip=A)
CUT = quick.Sample(changed=True, interrupted=True, reason="检测页响应不完整")
RESET = quick.Sample(interrupted=True, reason="连接中断")


class SharedWindow(unittest.TestCase):
    def run_round(self, case, valid=True):
        return case.run(whitelist=[A], shared_window=True, rescue=True, valid=valid)

    def test_response_body_is_not_cut_off_at_first_midpoint(self):
        class SlowBody(Schedule):
            def attempt(self, deadline, stop):
                # Split the body if the transfer timer intersects its last
                # 150ms. Reserve the same local overhead as quick_trace.
                elapsed = deadline - self.now
                left = elapsed - (.335 if elapsed > 2 else .2)
                self.requests.append((self.now, deadline))
                self.due = self.now + min(1.92, left)
                return MATCH if left >= 1.92 else CUT
        old = SlowBody()
        self.assertTrue(old.run().changed)
        self.assertAlmostEqual(old.now, 1.8)
        new = SlowBody()
        self.assertEqual(self.run_round(new), MATCH)
        self.assertEqual(new.requests, [(0, 3.5), (.15, 4)])
        self.assertLess(new.now, 4)

    def test_early_reset_does_not_trim_the_other_connection(self):
        case = Schedule((.4, RESET), (2.16, MATCH))
        self.assertEqual(self.run_round(case), MATCH)
        self.assertEqual(case.requests, [(0, 3.5), (.15, 4)])
        self.assertNotIn("transfer", case.stats)
        case = Schedule((3.4, quick.Sample(timed_out=True)), (3.45, MATCH))
        self.assertEqual(self.run_round(case), MATCH)
        self.assertLess(case.now, 4)

    def test_stall_never_borrows_time_from_next_round(self):
        case = Schedule((8, MATCH), (9, MATCH))
        self.assertFalse(self.run_round(case).ip)
        self.assertEqual(case.now, 4)
        self.assertEqual(case.validated, [2])
        case = Schedule((3.1, MATCH), (2.7, MATCH))
        self.assertTrue(self.run_round(case, valid=False).changed)
        self.assertEqual(case.now, 2)

    def test_fast_paths_and_negative_evidence(self):
        one = Schedule((.12, MATCH))
        self.assertEqual(self.run_round(one), MATCH)
        self.assertEqual(len(one.requests), 1)
        for risk in (CUT, quick.Sample(ip=OUT), quick.Sample(ip=B), quick.Sample(changed=True)):
            for script in [((2.45, risk), (.7, MATCH)), ((1.8, MATCH), (2.1, risk))]:
                case = Schedule(*script)
                result = self.run_round(case)
                self.assertNotEqual(result.ip, A)
                self.assertFalse(result.pure_timeout)

    def test_reset_cannot_mask_route_or_certificate_failure(self):
        for case, valid in [(Schedule((.2, RESET), (1, MATCH)), False),
                            (Schedule((1.2, RESET), (1.9, quick.Sample(changed=True))), True)]:
            self.assertTrue(self.run_round(case, valid=valid).changed)
            self.assertNotIn("transfer", case.stats)

    def test_no_post_lock_review_with_unknown_or_contradictory_peer(self):
        for peer, timely in [(None, True), (MATCH, False), (quick.Sample(ip=B), True),
                             (quick.Sample(ip=OUT), True), (quick.Sample(changed=True), True),
                             (quick.Sample(reason="检测页响应不完整"), True)]:
            evidence = quick.Transfer()
            evidence.start(1)
            evidence.start(2)
            evidence.finish(1, CUT, True)
            if peer is not None:
                evidence.finish(2, peer, timely)
            self.assertFalse(evidence.consistent(A))


class ScopedRecovery(unittest.TestCase):
    def setUp(self):
        for resource in ("socket.socket", "subprocess.Popen", "os.kill"):
            p = patch(resource, side_effect=AssertionError("real resource"))
            p.start()
            self.addCleanup(p.stop)
        self.s, self.pf, self.probe, self.clock, self.kills, _ = make_service(
            self, whitelist=[A, B], proxy_down="block", exit_check="claude",
            require_global_mode=True, require_claudeguard=False)
        override = patch.object(paths, "ROOT", str(Path(paths.STATE).parent))
        update = patch.object(service.Service, "update_summary", return_value=None)
        target = patch.object(strict, "target", return_value=A)
        self.target = target.start()
        override.start()
        update.start()
        for handle in (target, override, update):
            self.addCleanup(handle.stop)
        self.probe.egress_ip = self.probe.claude_ip = A
        config.save(self.s.cfg)
        self.original = Path(paths.CONFIG).read_bytes()
        self.s.enable(out=lambda *_: None)
        self.s.tick()
        self.assertTrue(state.read_with_grant()[2])

    def tearDown(self):
        self.assertEqual(self.original, Path(paths.CONFIG).read_bytes())

    def tick(self):
        self.clock.advance(5)
        self.s.tick()
        return self.s.write_status()

    def isolate(self, failure=CUT):
        self.clock.advance(4)
        with patch.object(self.probe, "quick_trace", return_value=failure), \
                patch.object(self.s, "_review_timeout", side_effect=AssertionError("in-session renewal")):
            self.assertTrue(self.s.fast_egress_due())
            self.s.tick()
        self.locked()
        return self.s.write_status()

    def locked(self):
        current, guard, grant = state.read_with_grant()
        self.assertTrue(current["claude_block"] and current["killswitch"] and guard["lockdown"])
        self.assertIsNone(grant)
        self.assertTrue(self.pf.table)

    def test_matching_claude_report_expires_and_cannot_authorize(self):
        before = Path(paths.STATE).read_bytes()
        s = self.s.write_status()
        self.assertTrue(s["flow_authorized"])
        review = s["egress_review"]
        self.assertTrue(review["claude_target_match"])
        self.assertEqual(review["code"], "unavailable")
        self.assertFalse(review["matched"] or review["can_activate"])
        self.assertNotIn(A, str(review))
        stale = policy.status_view(s, review["valid_until"])
        self.assertNotIn("claude_target_match", stale["egress_review"])
        self.assertEqual(before, Path(paths.STATE).read_bytes())
        self.probe.egress_ip = OUT
        review = self.tick()["egress_review"]
        self.assertTrue(review["claude_target_match"])
        self.assertEqual(review["code"], "mismatch")
        self.probe.claude_ip = B
        self.assertFalse(self.tick()["egress_review"]["claude_target_match"])

    def test_headers_only_isolate_then_two_clean_rounds_and_checked_release(self):
        s = self.isolate()
        self.assertNotIn("claude_target_match", s["egress_review"])
        self.assertEqual(s.get("timeout_recovery"), 0)
        with patch.object(self.s, "_release_checked", wraps=self.s._release_checked) as release:
            self.assertEqual(self.tick()["timeout_recovery"], 1)
            self.locked()
            release.assert_not_called()
            after = self.tick()
            release.assert_called_once()
        self.assertFalse(after["guard"]["lockdown"] or after["flow_authorized"])
        self.assertTrue(self.tick()["flow_authorized"])

    def test_empty_reset_sufficient_only_for_isolated_recheck(self):
        self.assertEqual(self.isolate(RESET)["timeout_recovery"], 0)
        self.assertEqual(self.tick()["timeout_recovery"], 1)
        self.locked()
        self.assertFalse(self.tick()["guard"]["lockdown"])

    def test_partial_body_or_reason_alone_cannot_auto_release(self):
        self.assertNotIn("timeout_recovery", self.isolate(CUT._replace(interrupted=False)))
        for _ in range(3):
            self.tick()
            self.locked()

    def test_cannot_recover_without_original_registration(self):
        self.target.return_value = B
        self.assertNotIn("timeout_recovery", self.isolate())
        self.target.return_value = A
        for _ in range(3):
            self.tick()
            self.locked()

    def test_registration_loss_cancels_even_after_first_good_sample(self):
        self.isolate()
        self.tick()
        self.target.return_value = None
        self.assertNotIn("timeout_recovery", self.tick())
        self.target.return_value = A
        self.tick()
        self.locked()

    def test_other_allowed_ip_cancels_and_original_return_does_not_rearm(self):
        self.isolate()
        self.tick()
        self.probe.claude_ip = B
        self.assertNotIn("timeout_recovery", self.tick())
        self.probe.claude_ip = A
        for _ in range(3):
            self.tick()
            self.locked()

    def test_final_checked_release_rejects_changed_egress(self):
        self.isolate()
        self.tick()
        with patch.object(self.probe, "claude_egress", side_effect=[A, OUT]):
            self.tick()
        self.locked()
        self.assertTrue(self.s.read_guard()["manual_required"])

    def test_manual_state_write_or_daemon_restart_never_replays(self):
        self.isolate()
        self.tick()
        state.commit(*state.read())
        self.assertNotIn("timeout_recovery", self.tick())
        self.locked()
        another = service.Service(cfg=self.s.cfg, probes=self.probe, pf=self.s.pf, clock=self.clock,
                                  notifier=lambda *a, **kw: None, killer=lambda: 0, sleeper=self.clock.advance)
        for _ in range(3):
            self.clock.advance(10)
            another.tick()
            self.locked()
