"""Lifecycle tests. No real PF calls, network access or live configuration."""
import hashlib
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from legacy_activation import activate_fixture
from fakes import make_service
from netguard import config, paths, policy, state, strict, util

EXIT = "203.0.113.10"
OTHER = "203.0.113.12"
PIN = dict(tun="utun5", peer_ips=[config.DEFAULTS["bypass_probe_targets"][0]],
           interface="en7", source_ip="192.0.2.14", identity="x", peer_port=24443)


class StrictTests(unittest.TestCase):
    def setUp(self):
        svc, self.pf, self.pr, self.clock, self.kills, _ = make_service(
            self, whitelist=(EXIT, OTHER), proxy_down="block", exit_check="claude",
            require_claudeguard=False, require_global_mode=True)
        self.svc = svc
        config.save(svc.cfg)
        svc.reload_config()
        svc.enable(out=lambda *_: None)
        svc.tick()
        self.assertTrue(state.read_with_grant()[2])
        self.target = self.mock("strict.target", return_value=EXIT)
        self.alive = self.mock("strict.alive", return_value=True)
        self.measure = self.mock("strict_probe.measure", return_value=PIN)
        self.local = self.mock("strict_probe.local", return_value=PIN)
        self.mock("strict._lease_clock", side_effect=self.clock)

    def mock(self, fn, **kwargs):
        p = patch("netguard." + fn, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def start(self):
        activate_fixture(self.svc)
        st, _, grant = state.read_with_grant()
        self.assertEqual(strict.mode(st), "active")
        self.assertEqual(grant["ttl"], strict.TTL)
        return st["strict"]

    def closed(self):
        st, guard, grant = state.read_with_grant()
        self.assertIsNone(grant)
        self.assertTrue(guard["lockdown"] and guard["manual_required"] and st["claude_block"])
        self.assertEqual(strict.mode(st), "blocked")
        self.assertIn("ng_strict_closed", self.pf.anchor_text)
        self.assertNotIn("ng_strict_peer", self.pf.anchor_text)

    def test_activate_and_renew(self):
        first = self.start()
        self.assertNotIn("ng_strict_peer", Path(paths.ANCHOR_FILE).read_text())
        self.assertNotIn(PIN["source_ip"], Path(paths.STATE).read_text())
        self.assertEqual(os.stat(strict.path("peers")).st_mode & 0o777, 0o600)
        self.clock.advance(3)
        self.svc.tick()
        strict.inspect_deadline(self.svc)
        st, guard, grant = state.read_with_grant()
        self.assertNotEqual(first["generation"], st["strict"]["generation"])
        self.assertEqual(grant["verified"], self.clock())
        self.assertEqual(self.measure.call_count, 3)
        status = self.svc.write_status()
        self.assertEqual(status["verification_ttl"], strict.TTL)
        self.assertTrue(status["flow_authorized"])
        guard["observations"]["egress"] = OTHER
        self.assertIsNone(policy.flow_grant(st, guard, self.svc.cfg, self.svc._cfg_stamp, self.clock()))
        self.clock.advance(strict.TTL)
        self.assertFalse(policy.status_view(status, self.clock())["flow_authorized"])

    def test_denied_on_preexisting_isolation(self):
        self.svc.isolate(out=lambda *_: None)
        with self.assertRaises(strict.Refused):
            strict.change(self.svc, "on")
        self.assertFalse(strict.required())
        self.assertTrue(state.read()[0]["claude_block"])
        self.measure.assert_not_called()

    def test_close_on_one_failed_measurement(self):
        self.start()
        self.measure.side_effect = RuntimeError()
        self.svc.tick()
        self.closed()
        self.assertTrue(self.kills)
        self.assertTrue(self.pf.table)
        self.assertTrue(self.svc.integrity(state.read()[0])["complete"])
        self.svc.tick()
        self.closed()
        strict.change(self.svc, "off")
        st, guard = state.read()
        self.assertEqual(strict.mode(st), "off")
        self.assertTrue(guard["lockdown"] and st["claude_block"] and st["killswitch"])
        self.assertIn("ng_block_all", self.pf.anchor_text)
        self.assertNotIn("ng_strict_", self.pf.anchor_text)

    def test_watchdog_emergency_links_and_hold(self):
        self.start()
        strict.emergency(self.svc.pf)
        self.assertIn("ng_strict_closed", self.pf.anchor_text)
        self.svc.tick()
        self.closed()

    def test_changed_pin_at_grant_boundary(self):
        self.local.return_value = dict(PIN, tun="utun9")
        with self.assertRaises(strict.Refused):
            self.start()
        self.closed()

    def test_no_implicit_repinning(self):
        self.start()
        self.target.return_value = OTHER
        self.svc.tick()
        self.closed()
        self.assertEqual(self.measure.call_count, 2)

    def test_timeout_while_measuring(self):
        self.start()
        self.measure.side_effect = lambda *_: self.clock.advance(strict.TTL) or PIN
        self.svc.tick()
        self.closed()

    def test_stale_probe_cannot_reopen(self):
        self.start()
        self.measure.side_effect = lambda *_: strict.trip(self.svc, "test") or PIN
        self.svc.tick()
        self.closed()

    def test_pause_keeps_base_then_times_out(self):
        self.start()
        strict.change(self.svc, "pause")
        self.assertFalse(state.read_with_grant()[2])
        self.assertNotIn("ng_strict", self.pf.anchor_text)
        self.svc.tick()
        self.assertTrue(state.read_with_grant()[2])
        self.clock.advance(900)
        self.svc.tick()
        self.closed()

    def test_watchdog_expires_pause_even_without_daemon(self):
        self.start()
        strict.change(self.svc, "pause")
        self.clock.advance(900)
        strict.inspect_deadline(self.svc)
        self.closed()

    def test_expiry_preserves_exact_isolation_even_when_tun_lost(self):
        active = self.start()
        strict.change(self.svc, "pause")
        self.svc.tick()
        self.pr.tun = None
        self.clock.advance(900)
        strict.inspect_deadline(self.svc)
        self.closed()
        st = state.read()[0]
        self.assertEqual(sorted(self.pf.table), active["deny"])
        self.assertTrue(self.svc.integrity(st)["complete"])

    def test_watchdog_repairs_lost_table_under_closed_fence(self):
        active = self.start()
        strict.trip(self.svc, "test")
        self.pf.table = []
        self.assertFalse(self.svc.integrity(state.read()[0])["complete"])
        strict.inspect_deadline(self.svc)
        self.closed()
        self.assertEqual(sorted(self.pf.table), active["deny"])

    def test_arm_again_requires_new_sample(self):
        self.start()
        strict.change(self.svc, "pause")
        with self.assertRaises(strict.Refused):
            self.start()
        self.svc.tick()
        self.start()

    def test_broken_heartbeat_blocks_even_in_pause(self):
        self.start()
        strict.change(self.svc, "pause")
        self.alive.return_value = False
        self.svc.tick()
        self.closed()

    def test_stale_tunnel_rejected_by_watchdog(self):
        self.start()
        self.local.side_effect = RuntimeError()
        strict.inspect_deadline(self.svc)
        self.closed()

    def test_missing_marker_requires_reconciliation(self):
        self.start()
        os.unlink(strict.path("required"))
        self.svc.tick()
        self.closed()

    def test_corrupt_pins_block(self):
        self.start()
        util.write_json(strict.path("peers"), dict(PIN, source_ip="192.0.2.3"))
        self.svc.tick()
        self.closed()

    def test_transition_is_bounded(self):
        st, guard = state.read()
        util.write_text(strict.path("required"), "1")
        st["strict"] = strict._record("blocked", self.clock(), arming=True)
        state.commit(st, guard)
        self.svc.tick()
        strict.inspect_deadline(self.svc)
        self.assertFalse(state.read()[1]["lockdown"])
        self.clock.advance(strict.TTL)
        self.svc.tick()
        self.closed()

    def test_detached_anchor_cannot_claim_success(self):
        self.start()
        strict.trip(self.svc, "test")
        self.pf.main_ref = False
        with patch.object(strict, "trip") as close:
            strict.inspect_deadline(self.svc)
            self.assertTrue(close.called)
        self.assertFalse(self.svc.write_status()["killswitch_complete"])

    def test_two_checks_required_even_at_start(self):
        self.measure.side_effect = [PIN, RuntimeError()]
        with self.assertRaises(strict.Refused):
            self.start()
        self.closed()

    def test_missing_tun_preserves_locked_deny_set_without_green(self):
        self.start()
        self.pr.tun = None
        strict.trip(self.svc, "lost")
        self.closed()
        strict.change(self.svc, "pause")
        st, guard, grant = state.read_with_grant()
        self.assertTrue(st["killswitch"] and guard["lockdown"] and st["iso_unverified"])
        self.assertFalse(grant)
        self.assertEqual(set(self.pf.table), set(st["iso_addresses"]))
        self.assertEqual(self.svc.write_status()["phase"], "degraded")

    def test_slow_recheck_cannot_bridge_an_expired_lease(self):
        self.start()
        self.clock.advance(strict.TTL - 1)
        self.local.side_effect = lambda *_: self.clock.advance(1.2) or PIN
        self.svc.tick()
        self.closed()

    def test_no_maintenance_overlap(self):
        Path(strict.path("maintenance")).mkdir()
        with self.assertRaises(strict.Refused):
            self.start()
        self.assertFalse(strict.required())


class TargetTests(unittest.TestCase):
    def test_enrollment_is_exact_and_immutable(self):
        a, b = config.DEFAULTS["bypass_probe_targets"][:2]
        svc = make_service(self, whitelist=[a, b])[0]
        config.save(svc.cfg)
        digest = lambda s: hashlib.sha256(s.encode("ascii")).hexdigest()
        strict.enroll(svc, digest(a))
        self.assertEqual(strict.target(svc.cfg), a)
        self.assertEqual(os.stat(strict.path("target")).st_mode & 0o777, 0o600)
        with self.assertRaises(strict.Refused):
            strict.enroll(svc, digest(b))
        self.assertIsNone(strict.target({"whitelist": [a + "/32"]}))
        self.assertIsNone(strict.target({"whitelist": [EXIT]}, digest(EXIT)))
