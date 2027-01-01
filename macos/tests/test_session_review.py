"""Pure transport timeouts get one bounded TUN review. All state and PF are fixtures."""
import json
import threading
from pathlib import Path
import time
import unittest
from unittest import mock

from test_direct_mode import enabled, types
from netguard import config, paths, policy, quick, service, state as snapshots


GOOD = "203.0.113.10"
ALTERNATE = "203.0.113.11"
OUTSIDE = "198.51.100.8"
TIMEOUT = quick.Sample(reason="超时", timed_out=True)
MATCH = quick.Sample(ip=GOOD)
UNTIL = "timeout_review_until"


class SessionReview(unittest.TestCase):
    def setUp(self):
        updates = mock.patch.object(service.Service, "update_summary", return_value=None)
        updates.start()
        self.addCleanup(updates.stop)
        self.s, self.pf, self.p, self.clock, self.kills, _ = enabled(
            self, whitelist=(GOOD, ALTERNATE), exit_check="claude",
            require_claudeguard=False, require_global_mode=True)
        self.s.tick()
        self.before = snapshots.read_with_grant()[2]
        self.assertTrue(self.before)
        self.clock.advance(5)

    def fast_timeout(self):
        with mock.patch.object(self.p, "quick_trace", return_value=TIMEOUT) as trace:
            self.assertTrue(self.s.fast_egress_due())
            self.assertGreaterEqual(trace.call_count, 2)

    def review(self, result=MATCH, change=None):
        self.fast_timeout()
        seen = []

        def trace(url, tun, deadline, stop):
            # Record the actual files while the new request is in flight.
            # Assertions stay on the test thread so a worker cannot swallow them.
            seen.append((json.loads(Path(paths.STATE).read_bytes()),
                         json.loads(Path(paths.STATUS).read_bytes()),
                         url, tun, deadline - time.monotonic(), self.clock()))
            if change:
                change()
            if isinstance(result, Exception):
                raise result
            return result

        with mock.patch.object(self.p, "quick_trace", side_effect=trace) as retry:
            self.s.tick()
            retry.assert_called_once()
        self.assertEqual(len(seen), 1)
        return seen[0]

    def assert_locked(self):
        state, guard, grant = snapshots.read_with_grant()
        self.assertTrue(state["claude_block"] and guard["lockdown"])
        self.assertNotIn(UNTIL, state)
        self.assertIsNone(grant)
        self.assertTrue(self.kills)
        self.assertNotIn("release", types())
        self.assertIn('label "ng_claude"', self.pf.anchor_text)
        status = self.s.write_status()
        self.assertFalse(status["flow_authorized"])
        self.assertNotIn(UNTIL, status)

    def test_review_denies_launch_then_issues_only_a_fresh_grant_without_killing(self):
        anchor, deny = self.pf.anchor_text, list(self.pf.direct)
        state, status, url, tun, remaining, started = self.review()
        self.assertEqual((url, tun), (self.s.cfg["claude_check_url"], self.p.tun))
        self.assertGreater(remaining, 0)
        self.assertLessEqual(remaining, 8)
        self.assertGreater(state[UNTIL], started)
        self.assertLessEqual(state[UNTIL], min(started + 8, self.before["verified"] + policy.EXIT_TTL))
        self.assertEqual(status[UNTIL], state[UNTIL])
        self.assertEqual(state["guard"]["last_verified"], self.before["verified"])
        self.assertFalse(state["claude_block"] or state["guard"]["lockdown"])
        self.assertIsNone(state["flow_grant"])
        self.assertFalse(status["flow_authorized"])
        self.assertEqual(status["phase"], "unverified")
        self.assertEqual(status["quick_checks"][-1]["outcome"], "reviewing")
        current, guard, grant = snapshots.read_with_grant()
        self.assertNotIn(UNTIL, current)
        self.assertFalse(current["claude_block"] or guard["lockdown"])
        self.assertGreater(grant["verified"], self.before["verified"])
        self.assertEqual(grant, policy.flow_grant(current, guard, self.s.cfg, self.s._cfg_stamp, self.clock()))
        after = self.s.write_status()
        self.assertNotIn(UNTIL, after)
        self.assertEqual(after["phase"], "protected")
        self.assertTrue(after["flow_authorized"])
        self.assertEqual(after["quick_checks"][-1]["outcome"], "reverified")
        self.assertEqual(guard["triggers"], 0)
        self.assertFalse(self.kills)
        self.assertNotIn("trigger", types())
        self.assertEqual((self.pf.anchor_text, self.pf.direct), (anchor, deny))

    def test_ordinary_exit_is_informational_in_claude_only_mode(self):
        self.p.egress_ip = OUTSIDE
        self.review()
        self.assertTrue(snapshots.read_with_grant()[2])
        self.assertFalse(self.kills)

    def test_missing_ordinary_trace_alone_does_not_interrupt_the_session(self):
        self.p.egress_ip = None
        self.review()
        self.assertTrue(snapshots.read_with_grant()[2])
        self.assertFalse(self.kills)

    def test_ordinary_trace_cannot_substitute_for_claude(self):
        self.review(TIMEOUT)
        self.assert_locked()
        self.assertEqual(self.s.write_status()["quick_checks"][-1]["outcome"], "unverified")

    def test_off_list_exit_requires_manual_intervention(self):
        self.review(quick.Sample(ip=OUTSIDE))
        self.assert_locked()
        self.assertTrue(self.s.read_guard()["manual_required"])

    def test_another_allowed_exit_is_not_the_original(self):
        self.review(quick.Sample(ip=ALTERNATE))
        self.assert_locked()
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.assertEqual(self.s.read_guard()["reason_codes"], ["exit_changed"])

    def delayed_review(self, first, second):
        self.fast_timeout()
        other = threading.Event()
        def trace(url, tun, deadline, stop):
            if stop.http1:
                return first if other.wait(3) else quick.Sample(changed=True)
            other.set()
            return second
        with mock.patch.object(service.recheck, "SECOND_TRACE_AFTER", 0), \
                mock.patch.object(self.p, "quick_trace", side_effect=trace) as retry:
            self.s.tick()
            self.assertEqual(retry.call_count, 2)

    def test_delayed_connection_and_fresh_matching_peer_preserve_desktop(self):
        self.delayed_review(TIMEOUT, MATCH)
        self.assertTrue(snapshots.read_with_grant()[2])
        self.assertFalse(self.kills)

    def test_delayed_wrong_exit_overrides_a_matching_peer(self):
        self.delayed_review(quick.Sample(ip=OUTSIDE), MATCH)
        self.assert_locked()
        self.assertTrue(self.s.read_guard()["manual_required"])

    def test_delayed_partial_response_overrides_a_matching_peer(self):
        self.delayed_review(quick.Sample(changed=True), MATCH)
        self.assert_locked()

    def test_both_review_requests_stall(self):
        self.delayed_review(TIMEOUT, TIMEOUT)
        self.assert_locked()
        self.assertEqual(self.s.write_status()["timeout_recovery"], 0)

    def test_error_in_probe_cannot_leave_the_session_in_review(self):
        self.review(RuntimeError("secret fixture text"))
        self.assert_locked()
        self.assertNotIn("secret fixture text", Path(paths.STATUS).read_text())

    def test_changed_path_flag_overrides_matching_ip(self):
        self.review(quick.Sample(ip=GOOD, changed=True))
        self.assert_locked()

    def test_tun_lost_during_request(self):
        self.review(change=lambda: setattr(self.p, "tun", None))
        self.assert_locked()

    def test_tun_name_reused_during_request(self):
        self.review(change=lambda: setattr(self.p, "tun_id", "different-interface"))
        self.assert_locked()

    def test_original_core_replaced_during_request(self):
        self.review(change=lambda: self.p.cores[0].update(pid=51))
        self.assert_locked()

    def test_config_replaced_during_request(self):
        self.review(change=lambda: config.save(self.s.cfg))
        self.assert_locked()

    def test_route_notification_cannot_be_hidden_by_a_matching_result(self):
        listener = mock.Mock()
        listener.wait.return_value = False
        self.s._route_events = listener
        self.review(change=lambda: setattr(listener.wait, "return_value", True))
        # The path is proved unchanged, but the answer given meanwhile is void.
        state, guard, grant = snapshots.read_with_grant()
        self.assertFalse(grant or state["claude_block"])
        self.assertEqual(guard["last_verified"], self.before["verified"])
        # Further notices never buy more than the one review's time.
        for _ in range(8):
            self.clock.advance(1)
            self.s.tick()
            if snapshots.read_with_grant()[0]["claude_block"]:
                break
        self.assert_locked()

    def test_changed_path_behind_a_route_notification_locks_at_once(self):
        listener = mock.Mock()
        listener.wait.return_value = False
        self.s._route_events = listener

        def change():
            self.p.tun_id = "replaced"
            listener.wait.return_value = True
        self.review(change=change)
        self.assert_locked()

    def test_firewall_damage_during_request(self):
        self.review(change=lambda: self.pf.direct.clear())
        self.assert_locked()

    def test_token_lost_during_request(self):
        self.review(change=lambda: self.pf.tokens.clear())
        self.assert_locked()

    def test_new_override_during_request(self):
        self.review(change=lambda: self.pf.foreign.update({"com.apple/300.Test": "pass out quick all\n"}))
        self.assert_locked()

    def test_review_cannot_run_past_original_expiry(self):
        self.clock.advance(policy.EXIT_TTL - 5 - 4)
        state, _, _, _, remaining, _ = self.review(change=lambda: self.clock.advance(4))
        self.assertLessEqual(state[UNTIL], self.before["verified"] + policy.EXIT_TTL)
        self.assertLessEqual(remaining, 4)
        self.assert_locked()

    def test_review_cannot_use_remaining_ttl_to_wait_indefinitely(self):
        self.review(change=lambda: self.clock.advance(9))
        self.assert_locked()

    def test_backward_clock_jump_rejects_a_matching_response(self):
        self.review(change=lambda: self.clock.advance(-1))
        self.assert_locked()

    def test_grant_removed_between_quick_timeout_and_tick(self):
        self.fast_timeout()
        snapshots.commit(*snapshots.read())
        with mock.patch.object(self.p, "quick_trace") as trace:
            self.s.tick()
            trace.assert_not_called()
        self.assert_locked()

    def test_damaged_firewall_cannot_even_start_a_review(self):
        self.fast_timeout()
        self.pf.direct = []
        with mock.patch.object(self.p, "quick_trace") as trace:
            self.s.tick()
            trace.assert_not_called()
        self.assert_locked()

    def test_failed_grant_write_falls_back_to_isolation(self):
        commit = snapshots.commit
        attempts = []

        def fail_grant(state, guard, **kwargs):
            if kwargs.get("flow_grant"):
                attempts.append(True)
                raise OSError("simulated disk error")
            commit(state, guard, **kwargs)

        with mock.patch.object(snapshots, "commit", side_effect=fail_grant):
            self.review()
        self.assertEqual(attempts, [True])
        self.assert_locked()

    def test_well_formed_marker_denies_grants_even_when_last_sample_was_clean(self):
        current, guard = snapshots.read()
        current[UNTIL] = self.clock() + 5
        self.assertIsNone(policy.flow_grant(current, guard, self.s.cfg, self.s._cfg_stamp, self.clock()))
        with self.assertRaises(snapshots.SnapshotError):
            snapshots.commit(current, guard, flow_grant=self.before)
        self.assertFalse(policy.stalled(current, guard, self.clock()))
        self.assertTrue(policy.stalled(current, guard, current[UNTIL]))

    def test_invalid_review_deadlines_are_rejected(self):
        for value in (False, True, 0, -1, float("inf"), float("nan"), "soon"):
            with self.subTest(value=value), self.assertRaises(snapshots.SnapshotError):
                snapshots.decode(dict(json.loads(Path(paths.STATE).read_bytes()), timeout_review_until=value))

    def test_sampler_exception_with_outstanding_marker_forces_isolation(self):
        current, guard = snapshots.read()
        current[UNTIL] = self.clock() + 5
        snapshots.commit(current, guard)
        self.s._record_failure(RuntimeError("fixture error"))
        self.assert_locked()

    def test_daemon_restart_cannot_resume_an_interrupted_review(self):
        current, guard = snapshots.read()
        current[UNTIL] = self.clock() + 5
        snapshots.commit(current, guard)
        self.s = service.Service(cfg=self.s.cfg, probes=self.p, pf=self.s.pf, clock=self.clock,
                                 notifier=self.s._notifier, killer=self.s._killer, sleeper=self.s.sleep)
        self.s._spawn = lambda job: job()
        with mock.patch.object(self.p, "quick_trace") as trace:
            self.s.tick()
            trace.assert_not_called()
        self.assert_locked()
