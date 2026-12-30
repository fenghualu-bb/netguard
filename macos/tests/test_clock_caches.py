"""Offline regression checks for daemon timers after a backward wall-clock step."""
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import events, notify
from netguard.service import CLAUDE_PATH_SETTLE, CLAUDE_TABLE_EVERY, EXEMPT_CHECK_EVERY


class ClockCacheTests(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.p, self.clock, self.kills, _ = make_service(self)

    def rewind(self):
        self.clock.t = 197_164_800

    def test_isolation_dns_is_refreshed_even_if_old_table_still_matches(self):
        self.s.enable(out=lambda *_: None)
        self.s.isolate(out=lambda *_: None)
        state = self.s.read_state()
        before = self.p.resolve_calls
        self.p.fake_ips = ["198.18.0.123"]
        self.s.ensure_rules(state)
        self.assertEqual(self.p.resolve_calls, before)
        self.rewind()
        self.s.ensure_rules(state)
        self.assertEqual(self.p.resolve_calls, before + 1)
        self.assertEqual(set(self.pf.table), set(self.p.fake_ips))
        self.assertTrue(self.s.read_state()["claude_block"])
        self.clock.advance(CLAUDE_TABLE_EVERY - 1)
        self.s.ensure_rules(state)
        self.assertEqual(self.p.resolve_calls, before + 1)
        self.clock.advance(1)
        self.s.ensure_rules(state)
        self.assertEqual(self.p.resolve_calls, before + 2)

    def test_refresh_after_rewind_keeps_denies_on_dns_failure(self):
        self.s.enable(out=lambda *_: None)
        self.s.isolate(out=lambda *_: None)
        state = self.s.read_state()
        old = set(self.pf.table)
        self.assertTrue(old)
        self.p.fake_ips = []
        self.rewind()
        self.s.ensure_rules(state)
        self.assertTrue(self.s.read_state()["iso_unverified"])
        self.assertEqual(set(self.pf.table), old)

    def test_exemption_cache_reprobes_once_then_observes_interval(self):
        state = dict(killswitch=True, core_gid=20, direct=False)
        obs = {}
        self.s.check_exemption(state, obs)
        self.p.exempt = ["fixture"]
        self.rewind()
        self.s.check_exemption(state, obs)
        self.assertEqual(obs["exempt_others"], ["fixture"])
        self.p.exempt = []
        self.clock.advance(EXEMPT_CHECK_EVERY - 1)
        self.s.check_exemption(state, obs)
        self.assertEqual(obs["exempt_others"], ["fixture"])
        self.clock.advance(1)
        self.s.check_exemption(state, obs)
        self.assertEqual(obs["exempt_others"], [])

    def test_pending_path_fault_cannot_gain_new_settle_time_on_rewind(self):
        finding = [{"key": "claude_path"}]
        original = self.clock()
        self.assertEqual(self.s.settle(finding), [])
        self.rewind()
        self.assertEqual(self.s.settle(finding), finding)
        self.clock.t = original + 1
        self.assertEqual(self.s.settle(finding), finding)
        self.s.settle([])
        self.assertEqual(self.s.settle(finding), [])
        self.clock.advance(CLAUDE_PATH_SETTLE)
        self.assertEqual(self.s.settle(finding), finding)

    def test_every_signal_batch_is_recorded_even_across_clock_changes(self):
        with patch.object(events, "add") as log:
            self.s._enforce_block()
            self.rewind()
            self.s._enforce_block()
            self.s._enforce_block()
            self.assertEqual(log.call_count, 3)
            self.clock.advance(60)
            self.s._enforce_block()
            self.assertEqual(log.call_count, 4)
            self.clock.advance(1)
            self.s._enforce_block()
            self.assertEqual(log.call_count, 5)
            self.assertTrue(all("终止信号" in call.args[1] for call in log.call_args_list))
            self.assertEqual(len(self.kills), 5)

    def test_notifications_resume_on_rewind_and_stay_rate_limited(self):
        def send():
            return notify.send(self.p, "test", "fixture", every=10)

        with patch.dict(notify._last, clear=True), patch.object(notify.time, "time", self.clock), \
                patch.object(notify.util, "run") as runner:
            runner.return_value.returncode = 0
            self.assertTrue(send())
            self.rewind()
            self.assertTrue(send())
            self.assertFalse(send())
            self.clock.advance(10)
            self.assertTrue(send())
            self.assertEqual(runner.call_count, 3)
