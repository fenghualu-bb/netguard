"""Lifecycle tests. No real PF calls, network access or live configuration."""
import hashlib
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from legacy_activation import activate_fixture
from fakes import make_service
from netguard import cli, config, paths, policy, state, strict, util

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

    def test_enrollment_invalidates_even_the_legacy_fixture_until_a_new_tick(self):
        previous = state.read_with_grant()[2]
        strict.enroll(self.svc, hashlib.sha256(EXIT.encode("ascii")).hexdigest())
        saved = state.read_with_grant(), self.pf.anchor_text
        self.assertIsNone(saved[0][2])
        self.assertFalse(self.svc.write_status()["egress_review"]["can_activate"])
        with self.assertRaisesRegex(strict.Refused, "完整的基础核验"):
            activate_fixture(self.svc)
        self.measure.assert_not_called()
        self.assertEqual(saved, (state.read_with_grant(), self.pf.anchor_text))
        self.assertFalse(strict.required())
        self.clock.advance(1)
        self.svc.tick()
        _, guard, renewed = state.read_with_grant()
        self.assertGreater(renewed["verified"], previous["verified"])
        self.assertEqual(guard["observations"]["enrollment_stamp"], strict.current_stamp())
        ready = state.read_with_grant(), self.pf.anchor_text
        with self.assertRaises(strict.Refused):
            strict.change(self.svc, "on")
        self.assertEqual(ready, (state.read_with_grant(), self.pf.anchor_text))
        self.assertFalse(strict.required())
        self.start()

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

    def test_torn_ordinary_snapshot_does_not_create_a_new_machine_lock(self):
        for name in ("target", "bound"):
            util.write_text(strict.path(name), "a" * 64 + "\n", mode=0o600)
        before = self.pf.anchor_text
        Path(paths.STATE).write_text("{")
        strict.emergency(self.svc.pf)
        self.assertFalse(strict.required())
        self.assertFalse(os.path.lexists(strict.path("fault")))
        self.assertEqual(self.pf.anchor_text, before)
        self.assertNotIn("ng_strict_", before)
        with self.assertRaises(state.SnapshotError):
            state.read()
        self.assertEqual(self.svc.write_status()["phase"], "degraded")
        # Evidence of a previous real whole-machine restriction always wins.
        Path(paths.STATE).write_text('{"strict":{')
        strict.emergency(self.svc.pf)
        self.assertTrue(strict.required())
        self.assertIn("ng_strict_closed", self.pf.anchor_text)

    def test_lost_legacy_marker_never_downgrades_from_saved_or_live_rules(self):
        for name in ("target", "bound"):
            util.write_text(strict.path(name), "a" * 64 + "\n", mode=0o600)
        Path(paths.STATE).write_text("{")
        self.assertTrue(strict._base_only(self.svc.pf))
        saved = Path(paths.ANCHOR_FILE)
        original = saved.read_text()
        saved.write_text(original + '\nblock drop in all label "ng_strict_closed"\n')
        self.assertFalse(strict._base_only(self.svc.pf))
        saved.write_text(original)
        Path(strict.path("peers")).touch()
        self.assertFalse(strict._base_only(self.svc.pf))
        Path(strict.path("peers")).unlink()
        with patch.object(self.svc.pf, "anchor_rules", side_effect=OSError):
            self.assertFalse(strict._base_only(self.svc.pf))
        self.pf.anchor_text += '\npass out all label "ng_strict_peer"\n'
        strict.emergency(self.svc.pf)
        self.assertTrue(strict.required())
        self.assertIn("ng_strict_closed", self.pf.anchor_text)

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
    def enrolled(self):
        a, b = config.DEFAULTS["bypass_probe_targets"][:2]
        svc = make_service(self, whitelist=[a, b])[0]
        config.save(svc.cfg)
        values = [hashlib.sha256(value.encode("ascii")).hexdigest() for value in (a, b)]
        return svc, a, values[0], values[1], Path(strict.path("target")), Path(strict.path("bound"))

    def test_interrupted_enrollment_cannot_change_target_or_grant(self):
        svc, a, one, two, primary, witness = self.enrolled()
        write = util.write_text

        def interrupted(filename, data, mode):
            if filename == str(primary):
                raise OSError()
            return write(filename, data, mode)

        with patch.object(util, "write_text", side_effect=interrupted), self.assertRaises(OSError):
            strict.enroll(svc, one)
        self.assertFalse(primary.exists())
        self.assertEqual(witness.read_text().strip(), one)
        self.assertEqual(strict.registration(svc.cfg), ("", None))
        self.assertFalse(strict.required())
        self.assertNotIn("target_enrolled", svc.read_state())
        with self.assertRaises(strict.Refused):
            strict.enroll(svc, two)
        strict.enroll(svc, one)
        self.assertTrue(svc.read_state()["target_enrolled"])
        self.assertEqual(strict.target(svc.cfg), a)
        self.assertNotEqual(primary.stat().st_ino, witness.stat().st_ino)
        self.assertEqual(witness.stat().st_mode & 0o777, 0o600)

    def test_legacy_migration_only_copies_valid_previous_digest_under_install_lock(self):
        svc, a, one, two, primary, witness = self.enrolled()
        util.write_text(str(primary), one + "\n", mode=0o600)
        self.assertEqual(strict.registration(svc.cfg), ("", None))
        self.assertFalse(witness.exists())
        with util.StateLock():
            self.assertEqual(cli._init_config(), 0)
        stamp, target = strict.registration(svc.cfg)
        self.assertEqual(target, a)
        self.assertNotIn(one, stamp)
        self.assertEqual(witness.read_text().strip(), one)
        util.write_text(str(primary), two + "\n", mode=0o600)
        self.assertIsNone(strict.target(svc.cfg))
        with util.StateLock():
            self.assertEqual(cli._init_config(), 0)
        self.assertIsNone(strict.target(svc.cfg))
        self.assertEqual(witness.read_text().strip(), one)
        for digest in (one, two):
            with self.assertRaises(strict.Refused):
                strict.enroll(svc, digest)

    def test_binding_rejects_damaged_and_aliased_witness(self):
        svc, _, one, two, primary, witness = self.enrolled()
        strict.enroll(svc, one)
        for invalid in (two, "x" * 64, one + "\r", one + "\n\n"):
            util.write_text(str(witness), invalid, mode=0o600)
            self.assertIsNone(strict.target(svc.cfg))
            with self.assertRaises(strict.Refused):
                strict.enroll(svc, one)
        for make_link in (os.symlink, os.link):
            witness.unlink()
            make_link(primary, witness)
            self.assertEqual(strict.registration(svc.cfg), ("", None))
            with self.assertRaises(strict.Refused):
                strict.enroll(svc, one)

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
