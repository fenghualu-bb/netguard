"""Exercise the real quick-check loop with a deterministic clock and scheduled replies."""
import heapq
import queue
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from netguard import quick


GOOD = quick.Sample(ip="203.0.113.10")
OTHER = quick.Sample(ip="192.0.2.3")
TIMEOUT = quick.Sample(reason="超时")
CURL_TIMEOUT = quick.Sample(reason="超时", timed_out=True)


class Schedule:
    """No real threads or sleeps. Advance only to the next reply or timer."""

    def __init__(self, *script):
        self.script = script
        self.now = 0.0
        self.requests = []
        self.pending = []
        self.stats = {}
        self.validated = []

    def attempt(self, deadline, stop):
        latency, sample = self.script[len(self.requests)]
        self.requests.append((self.now, deadline))
        self.stop = stop
        self.due = min(deadline, self.now + latency)
        return TIMEOUT if self.now + latency > deadline else sample

    def put(self, item):
        heapq.heappush(self.pending, (self.due, item))

    def get(self, timeout):
        until = self.now + timeout
        if not self.pending or self.pending[0][0] > until:
            self.now = until
            raise queue.Empty
        due, item = heapq.heappop(self.pending)
        self.now = max(due, self.now)
        return item

    def run(self, whitelist=(GOOD.ip,), valid=True, **settings):
        def validate():
            self.validated.append(self.now)
            return valid

        threads = SimpleNamespace(Event=threading.Event, Thread=lambda target, **_: SimpleNamespace(start=target))
        replies = SimpleNamespace(Queue=lambda: self, Empty=queue.Empty)
        with mock.patch.object(quick, "threading", threads), mock.patch.object(quick, "queue", replies):
            return quick.check(self.attempt, whitelist, clock=lambda: self.now,
                               stats=self.stats, still_valid=validate, **settings)


class QuickBudget(unittest.TestCase):
    def test_two_slow_connections_fit_only_with_the_new_stagger(self):
        script = ((3.6, GOOD), (3.6, GOOD))
        old = Schedule(*script)
        self.assertFalse(old.run(stagger=.5).ip)
        self.assertEqual(old.requests, [(0, 2), (.5, 4)])
        self.assertEqual(old.now, 4)
        current = Schedule(*script)
        self.assertEqual(current.run(), GOOD)
        self.assertEqual(current.requests, [(0, 2), (.15, 4)])
        self.assertEqual(current.now, 3.75)
        self.assertEqual(current.stats, {"attempts": 2, "missing": True, "timeouts": 1})
        self.assertEqual(current.validated, [2])
        self.assertTrue(current.stop.is_set())

    def test_single_fast_response_never_launches_retry(self):
        trace = Schedule((.14, GOOD))
        self.assertEqual(trace.run(), GOOD)
        self.assertEqual(trace.requests, [(0, 2)])
        self.assertEqual(trace.stats, {"attempts": 1})

    def test_both_time_out_without_any_budget_extension(self):
        for delay in (.5, .15):
            trace = Schedule((6, GOOD), (4, GOOD))
            self.assertIn("超时", trace.run(stagger=delay).reason)
            self.assertEqual(trace.now, 4)
            self.assertEqual(trace.requests, [(0, 2), (delay, 4)])
            self.assertEqual(trace.validated, [2])
            self.assertTrue(trace.stop.is_set())

    def test_wrong_exit_on_either_request_vetoes_an_earlier_success(self):
        for script in [((1, GOOD), (1.2, OTHER)), ((1.7, OTHER), (.5, GOOD))]:
            for delay in (.5, .15):
                trace = Schedule(*script)
                self.assertEqual(trace.run(stagger=delay), OTHER)
                self.assertEqual(len(trace.requests), 2)
                conflict = Schedule(*script).run(whitelist=[GOOD.ip, OTHER.ip], stagger=delay)
                self.assertTrue(conflict.changed)
                self.assertFalse(conflict.ip)

    def test_early_retry_still_waits_for_a_contradiction(self):
        trace = Schedule((.23, GOOD), (1, OTHER))
        self.assertEqual(trace.run(), OTHER)
        self.assertEqual(trace.now, 1.15)

    def test_expired_authorization_ends_both_requests_at_original_midpoint(self):
        trace = Schedule((3.6, GOOD), (3.6, GOOD))
        self.assertTrue(trace.run(valid=False).changed)
        self.assertEqual(trace.validated, [2])
        self.assertEqual(trace.now, 2)
        self.assertTrue(trace.stop.is_set())

    def test_scheduler_stall_past_both_deadlines_never_accepts_queued_success(self):
        class Stalled(Schedule):
            def get(self, timeout):
                if len(self.requests) == 2:
                    self.now = 4.01
                    raise queue.Empty
                return super().get(timeout)

        trace = Stalled((1, GOOD), (1, GOOD))
        result = trace.run(valid=False)
        self.assertIn("超时", result.reason)
        self.assertFalse(result.ip)
        self.assertEqual(trace.requests, [(0, 2), (.15, 4)])
        self.assertEqual(trace.validated, [])
        self.assertTrue(trace.stop.is_set())

    def test_early_failure_retains_shorter_retry_deadline(self):
        trace = Schedule((.05, TIMEOUT), (2.1, GOOD))
        self.assertFalse(trace.run().ip)
        self.assertEqual(trace.requests, [(0, 2), (.05, 2.05)])
        self.assertEqual(trace.now, 2.05)

    def test_first_reset_cannot_cut_off_an_already_running_slow_reply(self):
        reset = quick.Sample(reason="TLS 握手失败")
        for last in (GOOD, OTHER, CURL_TIMEOUT, quick.Sample(changed=True, reason="证书错误")):
            trace = Schedule((.30, reset), (2.39, last))
            result = trace.run(rescue=True)
            self.assertEqual(trace.requests, [(0, 2), (.15, 4)])
            self.assertAlmostEqual(trace.now, 2.54)
            self.assertEqual(result.ip, last.ip)
            self.assertEqual(result.changed, last.changed)
            self.assertFalse(result.pure_timeout)
        stalled = Schedule((.30, reset), (4, GOOD))
        result = stalled.run(rescue=True)
        self.assertFalse(result.ip or result.pure_timeout)
        self.assertEqual(stalled.now, 4)


class RescueBudget(unittest.TestCase):
    def test_only_a_pending_retry_and_a_real_transport_timeout_can_launch_a_third(self):
        for script in (((.10, GOOD),), ((.10, CURL_TIMEOUT), (1, GOOD)),
                       ((1.98, GOOD), (2.2, GOOD)), ((1.98, TIMEOUT), (2.2, GOOD)),
                       ((1.98, CURL_TIMEOUT), (1.7, GOOD)),
                       ((2, CURL_TIMEOUT), (1.85, GOOD))):
            with self.subTest(script=script):
                trace = Schedule(*script)
                self.assertEqual(trace.run(rescue=True), GOOD)
                self.assertEqual(len(trace.requests), len(script))
        plain = Schedule((1.98, CURL_TIMEOUT), (2.2, GOOD))
        self.assertEqual(plain.run(), GOOD)
        self.assertEqual(len(plain.requests), 2)

    def test_midpoint_veto_precedes_third_connection(self):
        trace = Schedule((1.98, CURL_TIMEOUT), (3, GOOD))
        answer = trace.run(rescue=True, valid=False)
        self.assertTrue(answer.changed)
        self.assertFalse(answer.pure_timeout)
        self.assertEqual(len(trace.requests), 2)
        self.assertEqual(trace.validated, [1.98])
        self.assertTrue(trace.stop.is_set())

    def test_third_can_rescue_two_confirmed_transport_timeouts(self):
        trace = Schedule((1.98, CURL_TIMEOUT), (3.79, CURL_TIMEOUT), (.6, GOOD))
        self.assertEqual(trace.run(rescue=True), GOOD)
        self.assertEqual(trace.stats, {"attempts": 3, "missing": True, "timeouts": 2})
        self.assertEqual(trace.validated, [1.98])
        self.assertEqual(trace.requests[:2], [(0, 2), (.15, 4)])
        self.assertEqual(trace.requests[2][0], 1.98)
        self.assertLess(trace.requests[2][1], 3.94)
        self.assertAlmostEqual(trace.now, 3.94)
        self.assertTrue(trace.stop.is_set())

    def test_slow_second_stays_eligible_even_after_a_third_timeout(self):
        for latency in (2.05, 3.79):
            trace = Schedule((1.98, CURL_TIMEOUT), (latency, GOOD), (1.5, CURL_TIMEOUT))
            self.assertEqual(trace.run(rescue=True), GOOD)
            self.assertEqual(trace.stats["timeouts"], 2)
            self.assertAlmostEqual(trace.now, max(1.98 + 1.5, .15 + latency))

    def test_risk_veto_in_either_order_even_after_a_good_reply(self):
        for risk in (OTHER, quick.Sample(reason="目标路由变化", changed=True)):
            for second, third in (((3, risk), (.5, GOOD)), ((2, GOOD), (1, risk)),
                                  ((2, risk), (1, GOOD)), ((3, GOOD), (.5, risk))):
                trace = Schedule((1.98, CURL_TIMEOUT), second, third)
                self.assertEqual(trace.run(rescue=True), risk)
                self.assertAlmostEqual(trace.now, .15 + second[0] if second[1] == risk else 1.98 + third[0])
                self.assertTrue(trace.stop.is_set())
        conflict = Schedule((1.98, CURL_TIMEOUT), (3, OTHER), (.5, GOOD))
        self.assertTrue(conflict.run(whitelist=[GOOD.ip, OTHER.ip], rescue=True).changed)

    def test_neither_diagnostic_text_nor_unrelated_failures_can_enable_rescue(self):
        for missing in (TIMEOUT, quick.Sample(reason="TLS 握手失败"),
                        quick.Sample(reason="连接被拒绝")):
            trace = Schedule((1.98, CURL_TIMEOUT), (3.5, missing), (.6, GOOD))
            result = trace.run(rescue=True)
            self.assertFalse(result.ip or result.pure_timeout)

    def test_never_wait_for_a_third_when_the_first_two_have_failed(self):
        trace = Schedule((1.98, CURL_TIMEOUT), (2.05, CURL_TIMEOUT), (.6, GOOD))
        answer = trace.run(rescue=True)
        self.assertFalse(answer.ip or answer.pure_timeout)
        self.assertEqual(trace.stats["attempts"], 3)
        self.assertAlmostEqual(trace.now, 2.2)
        self.assertEqual(len(trace.pending), 1)
        self.assertTrue(trace.stop.is_set())

    def test_pure_timeout_requires_every_issued_request_and_transport_evidence(self):
        for first, second in ((CURL_TIMEOUT, TIMEOUT), (TIMEOUT, CURL_TIMEOUT), (TIMEOUT, TIMEOUT)):
            self.assertFalse(Schedule((1, first), (2, second)).run().pure_timeout)
        self.assertTrue(Schedule((1, CURL_TIMEOUT), (2, CURL_TIMEOUT)).run().pure_timeout)
        for third in (CURL_TIMEOUT, TIMEOUT, quick.Sample(changed=True, timed_out=True)):
            trace = Schedule((1.98, CURL_TIMEOUT), (3.79, CURL_TIMEOUT), (.45, third))
            answer = trace.run(rescue=True)
            self.assertFalse(answer.ip)
            self.assertEqual(answer.pure_timeout, third == CURL_TIMEOUT)
            self.assertEqual(trace.stats["attempts"], 3)

    def test_at_the_deadline_only_complete_failure_evidence_survives(self):
        for last in (GOOD, CURL_TIMEOUT, TIMEOUT):
            trace = Schedule((2, CURL_TIMEOUT), (3.85, last), (1, CURL_TIMEOUT))
            answer = trace.run(rescue=True)
            self.assertFalse(answer.ip)
            self.assertEqual(answer.pure_timeout, last == CURL_TIMEOUT)
            self.assertEqual(trace.now, 4)
            self.assertEqual(trace.stats["attempts"], 3)
        # A good third cannot replace a second request whose result never arrived.
        stalled = Schedule((1.98, CURL_TIMEOUT), (4, GOOD), (.6, GOOD))
        answer = stalled.run(rescue=True)
        self.assertFalse(answer.ip or answer.pure_timeout)
        self.assertAlmostEqual(stalled.now, 4.0)

    def test_first_local_cleanup_does_not_shorten_an_already_running_retry(self):
        trace = Schedule((1.8, CURL_TIMEOUT), (3.74, CURL_TIMEOUT), (1.5, CURL_TIMEOUT))
        result = trace.run(rescue=True)
        self.assertTrue(result.pure_timeout)
        self.assertFalse(result.ip)
        self.assertAlmostEqual(trace.now, 3.89)

    def test_cleanup_lag_can_only_supply_negative_evidence_before_the_round_deadline(self):
        class Busy(Schedule):
            def get(self, timeout):
                number, sample = super().get(timeout)
                if number == 3:
                    self.now += .08
                return number, sample

        for last in (GOOD, CURL_TIMEOUT, TIMEOUT, OTHER):
            trace = Busy((1.9, CURL_TIMEOUT), (3.78, CURL_TIMEOUT), (1.7, last))
            outcome = trace.run(rescue=True)
            self.assertEqual(outcome.pure_timeout, last == CURL_TIMEOUT)
            self.assertEqual(bool(outcome.ip), last == OTHER)
            self.assertLessEqual(trace.now, 4)

    def test_originals_finish_while_last_curl_is_rechecking_its_route(self):
        class Cleanup(Schedule):
            def put(self, item):
                if item[0] == 3:
                    self.due += .24
                super().put(item)
        for last in (GOOD, OTHER, TIMEOUT, CURL_TIMEOUT):
            trace = Cleanup((1.90, CURL_TIMEOUT), (3.55, CURL_TIMEOUT), (1.70, last))
            result = trace.run(rescue=True)
            self.assertEqual(result.pure_timeout, last == CURL_TIMEOUT)
            self.assertEqual(bool(result.ip), last == OTHER)
            self.assertLess(trace.now, 4)

    def test_late_processing_cannot_grant_or_classify_a_stalled_probe_as_eligible(self):
        class Delay(Schedule):
            def get(self, timeout):
                number, sample = super().get(timeout)
                if number == delayed:
                    self.now += extra
                return number, sample

        for delayed, extra, eligible in ((1, .1, False), (2, .04, True), (2, .1, False)):
            for last in (CURL_TIMEOUT, GOOD):
                trace = Delay((2, CURL_TIMEOUT), (3.85, last))
                result = trace.run()
                self.assertFalse(result.ip)
                self.assertEqual(result.pure_timeout, eligible and last == CURL_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
