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
        self.now, item = heapq.heappop(self.pending)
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


if __name__ == "__main__":
    unittest.main()
