"""Sampler scheduling, grant reporting and wake safety using temporary snapshots only."""
import json
from pathlib import Path
import unittest
from unittest import mock

from netguard import config, paths, policy, state, util
from test_direct_mode import enabled


class Sampler(unittest.TestCase):
    def setUp(self):
        self.s, _, self.p, self.clock, self.kills, _ = enabled(
            self, require_claudeguard=False, exit_check="claude")
        self.s.tick()
        self.assertTrue(self.grant())

    def grant(self):
        return json.loads(Path(paths.STATE).read_bytes())["flow_grant"]

    def sleep_through_deadline(self, delta=65):
        self.s._last_fast = self.clock()
        self.s.sleep = lambda _: self.clock.advance(delta)
        with mock.patch.object(self.s, "fast_egress_due", wraps=self.s.fast_egress_due) as quick:
            self.s.watch(forever=False)
            self.assertEqual(quick.call_count, 1)
        self.assertFalse(self.s._fast_finding)
        self.assertTrue(self.s._path_changed)

    def test_wake_goes_to_full_validation_without_spurious_lock(self):
        self.sleep_through_deadline()
        before = self.grant()["verified"]
        original = self.s.observe

        def observe(*args):
            current, guard = state.read()
            self.assertIsNone(self.grant())
            self.assertFalse(guard["last_verified"])
            self.assertTrue(policy.stalled(current, guard, self.clock()))
            self.assertFalse(policy.flow_grant(current, guard, self.s.cfg, self.s._cfg_stamp, self.clock()))
            return original(*args)

        self.s.observe = observe
        self.s.tick()
        self.assertGreater(self.grant()["verified"], before)
        self.assertFalse(self.kills)
        self.assertNotIn("watchdog_verified", self.s.read_guard())

    def test_wake_with_wrong_exit_still_locks(self):
        self.sleep_through_deadline()
        self.p.claude_ip = "192.0.2.250"
        self.s.tick()
        self.assertIsNone(self.grant())
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.assertIn("egress_claude", self.s.read_guard()["reason_codes"])

    def test_backward_clock_cannot_reuse_prior_grant(self):
        self.sleep_through_deadline(-3)
        self.p.claude_ip = None
        self.s.tick()
        self.assertIsNone(self.grant())
        self.assertIn("unverified", self.s.read_guard()["reason_codes"])

    def test_fresh_full_check_counts_as_the_first_check_of_the_period(self):
        started = self.clock()
        self.s._last_fast = 0
        self.s.sleep = self.clock.advance
        self.s.watch(forever=False)
        self.assertEqual([row["at"] - started for row in self.s._quick_history], [3, 6, 9])
        self.assertFalse(self.kills)

    def test_slow_success_goes_straight_to_full_sample_instead_of_another_burst(self):
        start = self.clock()
        self.s.sleep = self.clock.advance
        original = self.p.quick_trace

        def slow(*args):
            self.clock.advance(3.55)
            return original(*args)

        with mock.patch.object(self.p, "quick_trace", side_effect=slow) as traces:
            self.s.watch(forever=False)
            self.assertEqual(traces.call_count, 1)
        self.assertAlmostEqual(self.clock() - start, 6.55, places=5)
        self.assertEqual(self.grant()["verified"], int(start))
        self.p.claude_ip = "192.0.2.250"
        self.s.tick()
        self.assertIsNone(self.grant())
        self.assertIn("egress_claude", self.s.read_guard()["reason_codes"])

    def test_overdue_full_check_takes_priority(self):
        self.s._last_fast = self.clock()
        self.s.sleep = lambda _: self.clock.advance(10)
        with mock.patch.object(self.p, "quick_trace") as traced:
            self.s.watch(forever=False)
            traced.assert_not_called()
        self.assertFalse(self.s._path_changed)

    def test_slow_isolated_sampler_yields_to_waiting_commands_outside_the_lock(self):
        self.p.tun = None
        self.s.tick()
        self.p.tun = "utun5"
        self.p.claude_ip = None
        tick = self.s.tick
        waits = []

        def slow():
            tick()
            self.clock.advance(17)

        def pause(delay):
            waits.append(delay)
            with util.StateLock(timeout=0):
                self.assertTrue(self.s.read_state()["claude_block"])
                self.assertIsNone(self.grant())
            raise SystemExit

        with mock.patch.object(self.s, "start_enforcer"), mock.patch.object(self.s, "tick", slow), \
                mock.patch.object(self.s, "sleep", pause), self.assertRaises(SystemExit):
            self.s.watch()
        self.assertEqual(waits, [2 * util.LOCK_POLL])

    def test_public_status_needs_live_identical_grant(self):
        original = self.grant()
        view = self.s.write_status()
        self.assertEqual(view["phase"], "protected")
        self.assertTrue(view["flow_authorized"])
        self.assertEqual(view["observations"]["claude_whitelist_entry"], self.s.cfg["whitelist"][0])
        self.assertFalse(policy.status_view(view, self.clock()+policy.EXIT_TTL)["flow_authorized"])
        for missing in (None, dict(original, config="other"), dict(original, verified=0)):
            state.commit(*state.read(), flow_grant=missing)
            view = self.s.write_status()
            self.assertEqual(view["phase"], "unverified")
            self.assertFalse(view["flow_authorized"])
            self.assertEqual(self.grant(), missing)

    def test_entries_are_matched_by_policy_not_text(self):
        entries = ["203.0.113.0/24", "2001:db8::1"]
        self.assertEqual(config.matching_entry("203.0.113.234", entries), entries[0])
        self.assertEqual(config.matching_entry("2001:0db8::1", entries), entries[1])
        for value in ("192.0.2.1", "", None, "invalid"):
            self.assertIsNone(config.matching_entry(value, entries))
            self.assertFalse(config.ip_in_whitelist(value, entries))

    def test_preflight_requires_same_live_tunnel_instance(self):
        from netguard.service import UserError
        old = self.p.claude_egress
        def replace(*args, **kwargs):
            self.p.tun_id = "replacement"
            return old(*args, **kwargs)
        self.p.claude_egress = replace
        before = self.grant()
        with self.assertRaises(UserError):
            self.s.enable(out=lambda *_: None)
        self.assertEqual(before, self.grant())

    def test_no_process_birth_time_refuses_enable(self):
        from netguard.service import UserError
        self.p.cores[0]["start"] = None
        with self.assertRaises(UserError):
            self.s.enable(out=lambda *_: None)

    def test_cli_does_not_report_partial_domain_check_as_complete(self):
        from netguard import cli
        status = self.s.write_status()
        for fields, text in [({"primary": False}, "待核验"),
                             ({"primary": True, "main_complete": 1, "main_total": 3}, "1/3")]:
            lines = []
            cli.print_status(dict(status, direct_check=fields), out=lines.append)
            line, = [s for s in lines if "主站网段核对" in s]
            self.assertIn(text, line)
            self.assertNotIn("✓", line)
