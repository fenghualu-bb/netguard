"""Wall-clock rollback tests with synthetic time, fake pf and local snapshots."""
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import cli, config, policy, state
from netguard.service import GRACE_SECONDS


class ClockRollback(unittest.TestCase):
    def setUp(self):
        self.s, _, self.p, self.clock, self.kills, _ = make_service(
            self, exit_check="claude", require_claudeguard=False)
        self.s.update_summary = lambda: None

    def rewind(self):
        self.clock.t = 197_164_800  # 1976-04-01 00:00 UTC

    def test_future_boot_wake_login_or_resume_cannot_extend_grace(self):
        future = self.clock()
        self.rewind()
        for owner, field in ((self.p, "boot"), (self.p, "wake"),
                             (self.p, "login"), (self.s, "resume_at")):
            with self.subTest(field=field):
                setattr(owner, field, future)
                grace = self.s.grace_info()
                setattr(owner, field, 0)
                self.assertFalse(grace["active"])
                self.assertLessEqual(grace["until"], self.clock())

    def test_latest_valid_anchor_keeps_only_its_original_grace(self):
        self.s.resume_at = self.clock()
        self.rewind()
        self.p.boot = self.clock() - GRACE_SECONDS
        self.p.login = self.clock() - 30
        self.p.wake = self.clock() + 1_000
        grace = self.s.grace_info()
        self.assertTrue(grace["active"])
        self.assertEqual(grace["anchor"], self.p.login)
        self.assertEqual(grace["until"], self.p.login + GRACE_SECONDS)
        self.clock.advance(GRACE_SECONDS - 30)
        self.assertFalse(self.s.grace_info()["active"])

    def test_rewind_during_fast_schedule_requests_full_validation(self):
        self.s._last_fast = self.clock()
        self.rewind()
        self.assertTrue(self.s.fast_egress_due())
        self.assertTrue(self.s._path_changed)
        self.assertFalse(self.s._quick_history)

    def test_rewind_does_not_clear_a_manual_lock(self):
        config.save(self.s.cfg)
        self.s.enable(out=lambda *_: None)
        good = self.p.claude_ip
        self.p.claude_ip = "192.0.2.97"
        self.s.tick()
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.s._last_fast = self.clock()
        self.rewind()
        self.p.claude_ip = good
        self.s.watch(forever=False)
        st, guard, grant = state.read_with_grant()
        self.assertTrue(st["killswitch"] and st["claude_block"])
        self.assertTrue(guard["lockdown"] and guard["manual_required"])
        self.assertIsNone(grant)

    def test_full_recheck_after_rewind_restores_quick_schedule(self):
        config.save(self.s.cfg)
        self.s.enable(out=lambda *_: None)
        self.s.tick()
        self.assertTrue(state.read_with_grant()[2])
        self.s._last_fast = self.clock()
        self.rewind()
        start = self.clock()
        self.s.watch(forever=False)
        self.assertEqual([r["at"] - start for r in self.s._quick_history], [3, 6, 9])
        self.assertEqual(state.read_with_grant()[2]["verified"], start)
        self.assertFalse(self.kills)

    def test_return_to_normal_date_invalidates_old_grant_until_full_check(self):
        normal = self.clock()
        self.rewind()
        config.save(self.s.cfg)
        self.s.enable(out=lambda *_: None)
        self.s.tick()
        st, guard, issued = state.read_with_grant()
        self.assertTrue(issued)
        self.clock.t = normal
        self.assertFalse(policy.flow_grant(st, guard, self.s.cfg, self.s._cfg_stamp, normal))
        self.s.watch(forever=False)
        self.assertEqual(state.read_with_grant()[2]["verified"], normal)

    def _two_watch_passes(self, wall_delta, elapsed):
        # No enforcer, pf operations, system clock changes or network probes.
        class EndWatch(BaseException):
            pass

        ticks = []
        def tick():
            ticks.append((self.s._path_changed, self.s.resume_at))
            if len(ticks) == 2:
                raise EndWatch()

        def sleep(_seconds):
            self.clock.advance(wall_delta)

        self.s.sleep = sleep
        with patch.object(self.s, "start_enforcer"), patch.object(self.s, "tick", tick), \
                patch.object(self.s, "write_status", return_value=None), \
                patch("netguard.service.time.clock_gettime", side_effect=[100, 100 + elapsed]), \
                self.assertRaises(EndWatch):
            self.s.watch(forever=True)
        return ticks[-1]

    def test_correcting_a_reset_clock_cannot_create_wake_grace(self):
        normal = self.clock()
        self.rewind()
        changed, resume = self._two_watch_passes(normal - self.clock(), 2)
        self.assertTrue(changed)
        self.assertEqual(resume, 0)
        self.assertFalse(self.s.grace_info()["active"])

    def test_real_elapsed_gap_keeps_wake_grace(self):
        changed, resume = self._two_watch_passes(120, 120)
        self.assertTrue(changed)
        self.assertEqual(resume, self.clock())
        self.assertTrue(self.s.grace_info()["active"])


class ClockDiagnostics(unittest.TestCase):
    def render(self, now, status):
        lines = []
        with patch.object(cli.time, "time", return_value=now):
            rc = cli.print_status(status, out=lines.append)
        return rc, "\n".join(lines)

    def test_warns_even_before_first_snapshot(self):
        rc, text = self.render(197_164_800, None)
        self.assertEqual(rc, 1)
        self.assertIn("日期与时间", text)
        self.assertIn("自动校时", text)

    def test_future_snapshot_cannot_show_protected_or_grace(self):
        rc, text = self.render(197_164_800, dict(
            updated_at=1_800_000_000, phase="protected",
            guard=dict(grace_until=1_800_000_060, lockdown=True)))
        self.assertEqual(rc, 0)
        self.assertIn("状态时间晚于系统时间", text)
        self.assertIn("出口待核验", text)
        self.assertIn("锁定：是", text)
        self.assertNotIn("宽限期至", text)

    def test_normal_date_and_real_grace_still_display(self):
        now = 1_577_836_800
        rc, text = self.render(now, dict(updated_at=now-4, guard=dict(grace_until=now+30)))
        self.assertEqual(rc, 0)
        self.assertNotIn("系统日期异常", text)
        self.assertIn("4 秒前更新", text)
        self.assertIn("宽限期至", text)
