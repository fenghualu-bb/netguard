"""No real processes, signals, proxy or firewall. Only the file-lock owner is real."""
from pathlib import Path
import threading
import unittest
from unittest.mock import Mock, patch

from flow_fixture import fixed_service
from netguard import cli, config, paths, policy, state, strict, util, watch_lease
from netguard.service import ENFORCE_ISOLATED


A, B = "203.0.113.10", "203.0.113.11"


class EnrolledClients(unittest.TestCase):
    def start(self):
        self.s, self.fw, self.p, self.clock, *_ = fixed_service(
            self, second_entry=True, supervised=True)
        self.anchor = self.fw.anchor_text
        self.s.cleanup_claude = Mock()
        self.s._killer = Mock(return_value=0)
        self.s.tick()
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.sweep(block=True)
        self.healthy()

    def sweep(self, block):
        stop = threading.Event()
        delay = []

        def wait(seconds):
            delay.append(seconds)
            stop.set()

        self.s._killer.reset_mock()
        self.s.cleanup_claude.reset_mock()
        self.s.enforcer_loop(stop, wait=wait)
        self.assertEqual(self.s._killer.call_count, int(block))
        self.assertEqual(self.s.cleanup_claude.call_count, int(not block))
        self.assertEqual(delay == [ENFORCE_ISOLATED], block)

    def healthy(self):
        self.p.egress_ip = self.p.claude_ip = A
        self.s.tick()
        self.assertTrue(self.s.write_status()["egress_review"]["matched"])
        self.sweep(block=False)

    def unchanged(self):
        current, guard = state.read()
        self.assertTrue(current["killswitch"])
        self.assertFalse(current["claude_block"] or guard["lockdown"])
        self.assertEqual(self.anchor, self.fw.anchor_text)
        self.assertEqual(self.s.cfg["whitelist"], [A, B])

    def test_allowed_b_is_not_a_positive_cli_or_published_flow_verdict(self):
        self.start()
        self.p.egress_ip = self.p.claude_ip = B
        self.clock.advance(2)
        self.s.tick()
        result = self.s.write_status()
        self.assertEqual(result["egress_review"]["code"], "mismatch")
        self.assertFalse(result["flow_authorized"])
        self.assertEqual(result["phase"], "unverified")
        self.assertTrue(result["target_process_policy"])
        with patch.object(cli.time, "time", self.clock):
            saved = cli._saved_status()
            lines = []
            cli.print_status(saved, out=lines.append)
        self.assertEqual(saved, result)
        self.assertNotIn("核验通过", lines[0])
        self.assertNotIn("当前异常：无", "".join(lines))
        self.assertIn("尝试结束", "".join(lines))
        self.sweep(block=True)
        self.unchanged()
        self.healthy()
        fresh = self.s.write_status()
        self.assertTrue(fresh["flow_authorized"] and fresh["target_process_policy"])
        self.assertEqual(fresh["phase"], "protected")

    def test_denied_enrolled_status_cannot_reuse_baseline_authorization(self):
        self.start()
        good = self.s.write_status()
        for report in (None, {}, policy.expired_review(),
                       dict(good["egress_review"], valid_until=self.clock()),
                       dict(good["egress_review"], code="mismatch", matched=False)):
            saved = dict(good, egress_review=report)
            for entry in (saved, {k: v for k, v in saved.items() if k != "egress_review"}):
                view = policy.status_view(entry, self.clock())
                self.assertFalse(view["flow_authorized"])
                self.assertEqual(view["phase"], "unverified")
        self.assertTrue(good["flow_authorized"])
        with patch.object(cli.time, "time", self.clock), patch.object(watch_lease, "active", return_value=False):
            view = cli._saved_status()
            self.assertFalse(view["flow_authorized"])
            self.assertEqual(view["phase"], "unverified")

    def test_enrolled_signal_error_is_visible_without_global_lock(self):
        self.start()
        self.s._retire_approval()
        self.s._killer.side_effect = OSError()
        self.sweep(block=True)
        report = self.s.write_status()
        self.assertEqual(report["phase"], "degraded")
        self.assertIn("进程隔离", report["guard"]["check_error"])
        self.assertFalse(report["flow_authorized"])
        self.s._killer.side_effect = None
        self.sweep(block=True)
        self.healthy()
        self.unchanged()

    def test_losing_writer_at_the_end_of_publication_corrects_an_earlier_match(self):
        self.start()
        original = self.s._approval.published

        def lost(status, now):
            self.assertTrue(status["egress_review"]["matched"])
            original(status, now)
            self.s._approval.retire(force=True)

        with patch.object(self.s._approval, "published", side_effect=lost):
            result = self.s.write_status()
        self.assertFalse(result["flow_authorized"] or result["egress_review"]["matched"])
        self.assertEqual(result["phase"], "unverified")
        self.assertEqual(result, util.read_json(paths.STATUS, None))
        self.sweep(block=True)
        self.healthy()

    def test_quick_missing_and_allowed_wrong_exit_remove_running_permission(self):
        self.start()
        for value in (None, B):
            self.clock.advance(4)
            previous = self.s._watch_stamp
            old = Path(paths.STATUS).read_bytes()
            self.p.egress_ip = value
            self.assertTrue(self.s.fast_egress_due())
            self.assertEqual(old, Path(paths.STATUS).read_bytes())
            self.assertIsNone(self.s._fast_finding)
            self.sweep(block=True)
            self.unchanged()
            self.healthy()
            self.assertNotEqual(self.s._watch_stamp, previous)

    def test_slow_second_probe_does_not_delay_enforcement(self):
        self.start()
        self.p.egress_ip = B
        original = self.p.claude_egress
        called = []

        def second(*args, **kwargs):
            self.sweep(block=True)
            called.append(True)
            return original(*args, **kwargs)

        with patch.object(self.p, "claude_egress", side_effect=second):
            self.s.tick()
        self.assertTrue(called)
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.sweep(block=True)
        self.unchanged()

    def test_a_new_sample_cannot_skip_the_stop_or_replace_a_failed_stop(self):
        self.start()
        self.p.egress_ip = B
        self.s.fast_egress_due()
        self.p.egress_ip = A
        for outcome in (1, OSError(), 0):
            self.s.tick()
            self.assertFalse(self.s.write_status()["egress_review"]["matched"])
            self.s._killer.side_effect = [outcome]
            self.sweep(block=True)
        self.s._killer.side_effect = None
        self.healthy()
        self.unchanged()

    def test_stale_registration_or_files_cannot_keep_a_process_live(self):
        self.start()
        for name in ("bound", "target"):
            f = Path(strict.path(name))
            util.write_text(str(f), f.read_text(), mode=0o600)
            self.sweep(block=True)
            self.healthy()
        for name in ("bound", "target"):
            Path(strict.path(name)).unlink()
        self.s.tick()
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.sweep(block=True)
        self.unchanged()

    def test_expiry_during_stalled_check_without_disk_updates(self):
        self.start()
        self.clock.advance(31)
        self.sweep(block=True)
        self.unchanged()
        self.healthy()

    def test_positive_renewals_do_not_interrupt_running_clients(self):
        self.start()
        stamp = self.s._watch_stamp
        for _ in range(5):
            self.clock.advance(8)
            self.healthy()
            self.assertEqual(stamp, self.s._watch_stamp)
        self.unchanged()

    def test_separate_scanner_acts_without_waiting_for_the_sample_lock(self):
        self.start()
        self.p.egress_ip = B
        requested, done = threading.Event(), threading.Event()
        stop = threading.Event()
        self.s._killer.side_effect = lambda: requested.set() or 1

        def run_check():
            self.s.enforcer_loop(stop, wait=lambda _: stop.set())
            done.set()

        def second(*args, **kwargs):
            scanner = threading.Thread(target=run_check, daemon=True)
            scanner.start()
            try:
                self.assertTrue(requested.wait(3))
                self.assertTrue(done.wait(3))
            finally:
                stop.set()
                scanner.join(3)
            raise OSError("next check interrupted")

        with patch.object(self.p, "claude_egress", side_effect=second), self.assertRaises(OSError):
            self.s.tick()
        self.assertTrue(done.is_set())
        self.unchanged()

    def test_stale_paint_after_clock_recovery_cannot_revive_client_receipt(self):
        self.start()
        original = self.s._watch_stamp
        with patch.object(self.s._approval, "_mono", return_value=self.clock() + 5):
            self.sweep(block=True)
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.sweep(block=True)
        self.healthy()
        self.assertNotEqual(self.s._watch_stamp, original)

    def test_held_on_missing_claude_leg_until_full_pair_and_clean_scan(self):
        self.start()
        self.p.claude_ip = None
        self.s.tick()
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.sweep(block=True)
        self.unchanged()
        self.healthy()

    def test_administrative_switches_and_legacy_modes_do_not_arm_a_new_hold(self):
        self.start()
        st, guard = state.read()
        self.assertTrue(self.s._enrolled_clients(st, guard))
        for changes in (dict(killswitch=False), dict(target_enrolled=False),
                        dict(target_enrolled=1), dict(pending={"old": True}),
                        dict(direct=True), dict(strict={"mode": "paused"})):
            self.assertFalse(self.s._enrolled_clients(dict(st, **changes), guard))
        self.assertFalse(self.s._enrolled_clients(st, dict(guard, enabled=False)))
        for changes in (dict(proxy_down="direct"), dict(exit_check="claude")):
            with patch.dict(self.s.cfg, changes):
                self.assertFalse(self.s._enrolled_clients(st, guard))

    def test_loss_of_guard_permission_does_not_change_network_or_release(self):
        self.start()
        self.s._retire_approval()
        self.sweep(block=True)
        self.sweep(block=True)
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.unchanged()

    def test_detector_is_not_enabled_by_an_ordinary_legacy_grant(self):
        self.s, *_ = fixed_service(self, second_entry=True)
        self.s._approval.monitor_clients()
        self.s._killer = Mock(return_value=1)
        self.s.cleanup_claude = Mock()
        self.s.tick()
        self.s.write_status()
        self.s._retire_approval()
        self.sweep(block=False)

    def test_existing_manual_lock_survives_healthy_readings_and_clean_sweep(self):
        self.start()
        self.p.claude_ip = "192.0.2.98"
        self.s.tick()
        self.assertTrue(state.read()[1]["manual_required"])
        self.p.claude_ip = A
        self.sweep(block=True)
        self.s.tick()
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.assertTrue(state.read()[1]["manual_required"])

    def test_retirement_during_sweep_is_not_acknowledged_by_an_old_scan(self):
        self.start()
        self.s._retire_approval()

        def again():
            self.s._approval.retire(force=True)
            return 0

        self.s._killer.side_effect = again
        self.sweep(block=True)
        self.s._killer.side_effect = None
        self.s.tick()
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.sweep(block=True)
        self.healthy()

    def test_config_replacement_without_tick_refuses_old_session(self):
        self.start()
        config.save(self.s.cfg)
        self.sweep(block=True)
        self.unchanged()
        self.healthy()

    def test_route_event_even_if_a_resample_finishes_before_enforcement(self):
        self.start()
        old = self.s._watch_stamp
        self.s._route_events = Mock()
        self.s._route_events.interrupted.return_value = True
        self.assertTrue(self.s._check_route_queue())
        self.s._route_events.interrupted.return_value = False
        self.s.tick()
        self.assertFalse(self.s.write_status()["egress_review"]["matched"])
        self.sweep(block=True)
        self.healthy()
        self.assertNotEqual(old, self.s._watch_stamp)

    def test_expiry_and_clock_disagreement_never_renew_a_ticket(self):
        for now, mono in ((129, 103), (130, 130), (99, 99), (110, 109)):
            hold = watch_lease.ClientHold()
            self.assertTrue(hold.configure(True))
            ticket = hold.inspect("pair", "owner", 100, 100)
            self.assertIsNotNone(ticket)
            self.assertFalse(hold.publish("pair", "owner", 100, 100, 130))
            hold.cleared(ticket)
            self.assertTrue(hold.publish("pair", "owner", 100, 100, 130))
            self.assertIsNone(hold.inspect("pair", "owner", 102, 102))
            self.assertIsNotNone(hold.inspect("pair", "owner", now, mono))
            hold.cleared(ticket)
            self.assertFalse(hold.ready())
