"""Pure fixtures. No account, live sockets, system firewall or administrator."""
from pathlib import Path
import threading
import unittest
from unittest.mock import Mock, patch

from fakes import make_service
from netguard import cli, config, paths, policy, quick, recheck, service, state, strict
from test_quick_budget import Schedule


A, B, OUT = "203.0.113.10", "203.0.113.11", "192.0.2.31"
MATCH = quick.Sample(ip=A)
CUT = quick.Sample(changed=True, interrupted=True, reason="检测页响应不完整")
RESET = quick.Sample(interrupted=True, reason="连接中断")
TLS = quick.Sample(reviewable=True, reason="TLS 握手失败")
HEADERS = CUT._replace(reviewable=True, headers_only=True)
EMPTY = RESET._replace(reviewable=True)
TIMEOUT = quick.Sample(timed_out=True, reason="超时")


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

    def test_first_reset_before_stagger_keeps_the_original_midpoint_and_deadline(self):
        for first in (TLS, EMPTY):
            case = Schedule((.05, first), (2.3, MATCH))
            self.assertEqual(self.run_round(case), MATCH)
            self.assertEqual(case.requests, [(0, 3.5), (.05, 4)])
            self.assertEqual(case.validated, [.05, 2])
            stalled = Schedule((.05, first), (8, MATCH))
            self.assertFalse(self.run_round(stalled).ip)
            self.assertEqual(stalled.now, 4)

    def test_all_started_transfers_must_be_timely_and_consistent_for_review(self):
        for peer in (None, CUT, CUT._replace(reviewable=True), RESET, quick.Sample(reason="TLS 握手失败"), quick.Sample(ip=B),
                     quick.Sample(ip=OUT), quick.Sample(changed=True), quick.Sample(inconclusive=True)):
            evidence = quick.Transfer()
            evidence.start(1)
            evidence.start(2)
            evidence.finish(1, HEADERS, True)
            if peer:
                evidence.finish(2, peer, True)
            self.assertFalse(evidence.consistent(A, session=True))
        evidence.finish(2, MATCH, False)
        self.assertFalse(evidence.consistent(A, session=True))
        evidence.finish(2, MATCH, True)
        self.assertTrue(evidence.consistent(A, session=True))
        evidence.finish(2, TLS, True)
        self.assertTrue(evidence.consistent(A, session=True))
        self.assertFalse(evidence.consistent(A))

    def test_headers_only_wait_for_launched_peer_and_still_require_fresh_review(self):
        for peer in (MATCH, TIMEOUT, TLS):
            case = Schedule((.2, HEADERS), (.5, peer))
            result = self.run_round(case)
            self.assertFalse(result.ip or result.pure_timeout)
            self.assertTrue(result.interrupted)
            self.assertTrue(case.stats["transfer"].consistent(A, session=True))
            self.assertAlmostEqual(case.now, .65)
        for peer in (quick.Sample(ip=OUT), quick.Sample(ip=B), quick.Sample(changed=True)):
            case = Schedule((.2, HEADERS), (.4, peer))
            result = self.run_round(case)
            self.assertTrue(result.changed or result.ip in (OUT, B))
            self.assertNotIn("transfer", case.stats)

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
        pause = patch.object(recheck, "EMPTY_PAUSE", 0)  # real seconds, covered on its own
        pause.start()
        self.addCleanup(pause.stop)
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

    def run_review(self, failure, response=MATCH, change=None):
        before = state.read_with_grant()[2]
        self.clock.advance(4)
        with patch.object(self.probe, "quick_trace", return_value=failure):
            self.assertTrue(self.s.fast_egress_due())
        started = self.clock()
        seen = []
        def inspect(*args):
            seen.append(state.read_with_grant())
            if change:
                change()
            return response
        with patch.object(self.probe, "quick_trace", side_effect=inspect):
            self.s.tick()
        self.assertTrue(seen)
        for snap, guard, grant in seen:
            self.assertFalse(snap["claude_block"] or guard["lockdown"] or grant)
            self.assertTrue(snap["killswitch"])
            self.assertLessEqual(snap["timeout_review_until"], before["verified"] + policy.EXIT_TTL)
            self.assertLessEqual(snap["timeout_review_until"], started + 8)
        return self.s.write_status()

    def test_empty_tls_reset_and_headers_reverify_without_terminating(self):
        for failure in (TLS, EMPTY, HEADERS):
            before = state.read_with_grant()[2]
            status = self.run_review(failure)
            self.assertTrue(status["flow_authorized"])
            self.assertGreater(state.read_with_grant()[2]["verified"], before["verified"])
            self.assertEqual(status["quick_checks"][-1]["outcome"], "reverified")
            self.assertEqual(status["guard"]["triggers"], 0)
            self.assertFalse(self.kills)

    def test_second_independent_review_when_first_negotiation_has_no_response(self):
        self.clock.advance(4)
        with patch.object(self.probe, "quick_trace", return_value=TLS):
            self.assertTrue(self.s.fast_egress_due())
        with patch.object(self.probe, "quick_trace", side_effect=[TLS, MATCH]) as trace:
            self.s.tick()
        self.assertEqual([a.args[-1].http1 for a in trace.call_args_list], [True, False])
        self.assertTrue(state.read_with_grant()[2])
        self.assertFalse(self.kills)

    def jitter(self, initial, replies, change=None):
        self.s._killer = None
        tree = self.s.sessions._manager = Mock()
        tree.pending.return_value = False
        tree.hold.return_value = 2
        tree.terminate.return_value = 2
        self.s.engine.isolate_now = Mock(return_value=0)
        self.clock.advance(4)
        with patch.object(self.probe, "quick_trace", return_value=initial):
            self.assertTrue(self.s.fast_egress_due())
        trace = []
        checks = []
        def answer(url, tun, deadline, stop):
            trace.append((deadline, stop.http1))
            checks.append(state.read_with_grant())
            if change:
                change(len(trace))
            return replies[len(trace) - 1]
        with patch.object(self.probe, "quick_trace", side_effect=answer):
            self.s.tick()
        self.assertTrue(trace)
        self.assertEqual(len(set(deadline for deadline, _ in trace)), 1)
        for snap, guard, grant in checks:
            self.assertTrue(snap["killswitch"])
            self.assertFalse(grant or snap["claude_block"] or guard["lockdown"])
            self.assertLessEqual(snap["timeout_review_until"], guard["last_verified"] + policy.EXIT_TTL)
        return [http1 for _, http1 in trace]

    def test_independent_complete_response_after_repeated_empty_cuts(self):
        for fast, first, second in ((TLS, TLS, EMPTY), (HEADERS, HEADERS, TLS),
                                    (EMPTY, TLS, HEADERS), (TIMEOUT, HEADERS, EMPTY)):
            before = state.read_with_grant()[2]
            self.assertEqual(self.jitter(fast, [first, second, MATCH]), [True, False, True])
            self.assertGreater(state.read_with_grant()[2]["verified"], before["verified"])
            self.assertEqual(self.s.read_guard()["triggers"], 0)
            self.s.sessions._manager.hold.assert_not_called()
            self.s.sessions._manager.terminate.assert_not_called()
            self.s.engine.isolate_now.assert_not_called()

    def test_headers_only_on_second_check_needs_complete_independent_answer(self):
        self.assertEqual(self.jitter(EMPTY, [HEADERS, MATCH]), [True, False])
        self.assertTrue(state.read_with_grant()[2])

    def test_repeated_empty_stops_after_three_and_never_auto_unlocks(self):
        self.assertEqual(self.jitter(TLS, [TLS, HEADERS, TLS, MATCH]), [True, False, True])
        self.locked()
        self.assertIsNone(self.s._timeout_recovery)

    def test_another_allowed_address_cannot_win_retry(self):
        self.assertEqual(self.jitter(EMPTY, [HEADERS, TLS, quick.Sample(ip=B)]), [True, False, True])
        self.locked()
        self.assertIn("exit_changed", self.s.read_guard()["reason_codes"])

    def test_timing_out_after_cut_cannot_become_a_pure_timeout(self):
        self.assertEqual(self.jitter(TIMEOUT, [HEADERS, TIMEOUT, TIMEOUT]), [True, False, True])
        self.locked()
        self.assertIsNone(self.s._timeout_recovery)

    def test_header_classification_requires_structured_error_not_message_text(self):
        self.assertEqual(self.jitter(TLS, [CUT._replace(reviewable=True), MATCH]), [True])
        self.locked()

    def test_final_response_after_ttl_is_rejected(self):
        self.clock.advance(policy.EXIT_TTL - 7)
        self.assertEqual(self.jitter(TLS, [HEADERS, EMPTY, MATCH],
                                     lambda n: self.clock.advance(3) if n == 3 else None),
                         [True, False, True])
        self.locked()

    def test_no_third_request_when_remaining_time_is_reserved_for_local_checks(self):
        self.clock.advance(policy.EXIT_TTL - 7)
        self.assertEqual(self.jitter(TLS, [HEADERS, EMPTY, MATCH],
                                     lambda n: self.clock.advance(2) if n == 2 else None), [True, False])
        self.locked()

    def test_config_change_while_waiting_for_final_response_vetoes_it(self):
        self.assertEqual(self.jitter(TLS, [HEADERS, TLS, MATCH],
                                     lambda n: config.save(self.s.cfg) if n == 3 else None),
                         [True, False, True])
        self.locked()

    def test_ineligible_policy_cannot_retry_a_header_cut_in_review(self):
        self.assertNotIn("timeout_recovery", self.run_review(TLS, HEADERS))
        self.locked()

    def test_lost_target_stops_transport_retry(self):
        self.assertEqual(self.jitter(TIMEOUT, [HEADERS, MATCH],
                                     lambda _: setattr(self.target, "return_value", B)), [True])
        self.locked()

    def test_unknown_late_peer_overrules_complete_matching_reply(self):
        self.s._killer = None
        self.s.sessions._manager = Mock()
        self.s.sessions._manager.pending.return_value = False
        self.s.sessions._manager.hold.return_value = 2
        self.clock.advance(4)
        with patch.object(self.probe, "quick_trace", return_value=HEADERS):
            self.assertTrue(self.s.fast_egress_due())
        complete = threading.Event()
        def answer(url, tun, deadline, stop):
            if stop.http1:
                complete.wait(2)
                return quick.Sample(changed=True, reason="检测页响应不完整")
            complete.set()
            return MATCH
        with patch.object(service.recheck, "SECOND_TRACE_AFTER", 0), \
                patch.object(self.probe, "quick_trace", side_effect=answer) as check:
            self.s.tick()
            self.assertEqual(check.call_count, 2)
        self.locked()

    def test_unresolved_handshake_cannot_auto_unlock(self):
        status = self.run_review(TLS, TLS)
        self.locked()
        self.assertNotIn("timeout_recovery", status)
        for _ in range(3):
            self.tick()
            self.locked()

    def test_no_timeout_auto_unlock_after_tls(self):
        self.assertNotIn("timeout_recovery", self.run_review(TLS, TIMEOUT))
        self.locked()

    def test_partial_body_during_review_remains_a_veto(self):
        self.assertNotIn("timeout_recovery", self.run_review(HEADERS, quick.Sample(changed=True)))
        self.locked()

    def test_changed_allowed_exit_during_recheck_still_requires_manual_action(self):
        status = self.run_review(TLS, quick.Sample(ip=B))
        self.locked()
        self.assertTrue(status["guard"]["manual_required"])
        self.assertIn("exit_changed", status["guard"]["reason_codes"])

    def test_new_target_during_review_cannot_pass(self):
        self.run_review(HEADERS, change=lambda: setattr(self.target, "return_value", B))
        self.locked()

    def test_damaged_firewall_during_review_cannot_pass(self):
        self.run_review(TLS, change=lambda: self.pf.tokens.clear())
        self.locked()

    def test_active_review_cannot_extend_existing_expiry(self):
        self.clock.advance(23)
        self.run_review(TLS, change=lambda: self.clock.advance(3))
        self.locked()

    def test_no_enrollment_no_in_session_retry(self):
        self.target.return_value = None
        self.assertNotIn("timeout_recovery", self.isolate(TLS))

    def test_missing_full_probe_gets_full_resample_without_a_new_grant(self):
        self.probe.claude_ip = None
        self.assertFalse(self.tick()["flow_authorized"])
        self.assertTrue(self.s._resample)
        self.s._resample = False
        self.assertFalse(self.tick()["flow_authorized"])
        self.assertFalse(self.s._resample)
        with patch.object(self.probe, "quick_trace", side_effect=AssertionError("not a full measurement")):
            self.assertTrue(self.s.fast_egress_due())
            self.assertIsNone(self.s._fast_finding)
        self.probe.claude_ip = A
        self.assertTrue(self.tick()["flow_authorized"])
        self.assertFalse(self.kills)

    def test_enrolled_release_rejects_another_whitelisted_ip_inside_final_inspection(self):
        self.isolate()
        self.probe.claude_ip = B
        with self.assertRaises(service.UserError):
            self.s.release(require_enrolled=True)
        self.locked()
        self.assertTrue(self.s.read_guard()["manual_required"])

    def test_enrolled_release_missing_registration_never_changes_the_anchor(self):
        self.isolate()
        self.target.return_value = None
        anchor = self.pf.anchor_text
        with self.assertRaises(service.UserError):
            self.s.release(require_enrolled=True)
        self.locked()
        self.assertEqual(self.pf.anchor_text, anchor)

    def test_enrolled_release_rolls_back_on_target_change_at_commit(self):
        self.isolate()
        self.target.side_effect = [A, A, B]
        with self.assertRaises(service.UserError):
            self.s.release(require_enrolled=True)
        self.locked()

    def test_enrolled_release_requires_every_regular_check(self):
        self.isolate()
        self.probe.egress_ip = None
        with self.assertRaises(service.UserError):
            self.s.release(require_enrolled=True)
        self.locked()

    def test_enrolled_release_cli_only_authorizes_on_followup_tun_sample(self):
        self.isolate()
        with patch.object(cli, "Service", return_value=self.s), patch.object(cli, "_is_root", return_value=True), \
                patch("builtins.print"), patch.object(self.s, "release", wraps=self.s.release) as call:
            self.assertEqual(cli.main(["release", "--require-enrolled"]), 0)
            call.assert_called_once_with(require_enrolled=True)
        self.assertIsNone(state.read_with_grant()[2])
        self.assertTrue(self.tick()["flow_authorized"])

    def test_missing_full_proof_at_original_deadline_still_isolates(self):
        self.probe.claude_ip = None
        self.clock.advance(policy.EXIT_TTL - 5)
        s = self.tick()
        self.locked()
        self.assertIn("过期", s["guard"]["reasons"][0])

    def test_stuck_full_resample_cannot_extend_original_watchdog(self):
        self.clock.advance(20)
        self.probe.claude_ip = None
        self.tick()
        snap, guard, grant = state.read_with_grant()
        self.assertIsNone(grant)
        self.assertFalse(policy.stalled(snap, guard, self.clock() + 4))
        self.assertTrue(policy.stalled(snap, guard, self.clock() + 5))

    def test_intervening_manual_lock_cancels_review(self):
        self.clock.advance(4)
        with patch.object(self.probe, "quick_trace", return_value=TLS):
            self.assertTrue(self.s.fast_egress_due())
        self.s.isolate(out=lambda *_: None)
        with patch.object(self.s, "_review_timeout", side_effect=AssertionError("ignored manual block")):
            self.s.tick()
        snap, guard, grant = state.read_with_grant()
        self.assertTrue(snap["claude_block"])
        self.assertFalse(grant or self.s._timeout_recovery)

    def test_ordinary_probe_only_shortened_in_routine_claude_mode(self):
        current, _ = state.read()
        with patch.object(self.probe, "egress", wraps=self.probe.egress) as measure:
            self.tick()
            self.assertEqual(measure.call_args_list[0].kwargs, {"max_time": 2})
            measure.reset_mock()
            self.s.observe(current, require=True)
            self.assertNotIn("max_time", measure.call_args_list[0].kwargs)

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
