"""A legacy allow-list can only lose launch privileges. No live services."""
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from fakes import make_service
from flow_fixture import fixture_writer
from netguard import config, paths, strict, util
from netguard.launch_gate import Gate, Refused

A = "203.0.113.10"
B = "203.0.113.11"


class EnrolledLaunch(unittest.TestCase):
    def setUp(self):
        self.s, _, self.p, self.now, *_ = make_service(
            self, whitelist=[A, B], require_claudeguard=False, exit_check="both", proxy_down="block")
        self.root = Path(paths.STATE).parent
        self.marker = self.root / "strict.target"
        self.witness = self.root / "strict.bound"
        self.p.boot = int(self.now()) - 200_000_000
        self.p.flclash_ports = lambda *args: [7890]
        config.save(self.s.cfg)
        self.s.reload_config()
        self.s.enable(out=lambda *_: None)
        self.writer = fixture_writer(self, self.s)
        self.s.tick()
        self.s.write_status()
        self.before = Path(paths.STATUS).read_bytes()
        util.write_text(str(self.witness), "a" * 64 + "\n", mode=0o600)
        util.write_text(str(self.marker), "a" * 64 + "\n", mode=0o600)
        self.assertEqual(self.publish()["egress_review"]["code"], "unavailable")
        self.s.tick()
        self.publish()
        self.gate = self.make(True)

    def make(self, code):
        return Gate(code, root=self.root, owner=os.getuid(), clock=self.now, factory=lambda _: self.p)

    def publish(self, expected=A):
        # Documentation IPs are deliberately not enrollable on a real system.
        with patch.object(strict, "target", return_value=expected):
            return self.s.write_status()

    def denied(self):
        for code in (False, True):
            with self.assertRaises(Refused):
                self.make(code)
        with self.assertRaises(Refused):
            self.gate.verify()

    def test_new_marker_precedes_publication_and_replacement_voids_old_result(self):
        Path(paths.STATUS).write_bytes(self.before)
        self.denied()
        status = self.publish()
        self.assertTrue(status["strict"]["enrolled"])
        self.assertEqual(status["egress_review"]["code"], "observed")
        self.make(False)
        self.make(True)
        util.write_text(str(self.marker), "b" * 64 + "\n", mode=0o600)
        self.denied()

    def test_review_must_last_through_the_final_read(self):
        status = self.publish()
        gate = self.make(False)
        status["egress_review"]["valid_until"] = self.now() + 1
        util.write_json(paths.STATUS, status)
        original = gate._still_current

        def late(*args):
            original(*args)
            self.now.advance(1)

        with patch.object(gate, "_still_current", side_effect=late), \
                patch("netguard.launch_gate.time.monotonic", side_effect=[100, 101]):
            with self.assertRaisesRegex(Refused, "读取期间"):
                gate.verify()

    def test_replacement_during_the_second_probe_requires_a_new_pair(self):
        original = self.p.claude_egress

        def change(*args, **kwargs):
            util.write_text(str(self.witness), "a" * 64 + "\n", mode=0o600)
            return original(*args, **kwargs)

        with patch.object(self.p, "claude_egress", side_effect=change) as probe:
            self.s.tick()
            probe.assert_called_once()
        stale = self.publish()
        self.assertTrue(stale["flow_authorized"])
        self.assertEqual(stale["egress_review"]["code"], "unavailable")
        self.assertNotIn("enrollment_stamp", stale["observations"])
        self.denied()
        self.s.tick()
        self.assertEqual(self.publish()["egress_review"]["code"], "observed")
        self.make(True)
        self.make(False)

    def test_republished_ordinary_grant_closes_streams_on_renew_without_revival(self):
        from netguard import tunnel

        with patch.object(tunnel.socket, "socket") as sock:
            sock.return_value.getsockname.return_value = ("127.0.0.1", 49152)
            relay = tunnel.Relay(self.gate)
            self.addCleanup(relay.close)
            relay.renew()
            self.assertTrue(relay.live())
            active = Mock()
            with relay.track(active):
                self.marker.unlink()
                self.witness.unlink()
                ordinary = self.s.write_status()
                self.assertTrue(ordinary["flow_authorized"])
                self.assertEqual(ordinary["egress_review"]["code"], "no_target")
                with self.assertRaises(Refused):
                    relay.renew()
                active.shutdown.assert_called_once_with(tunnel.socket.SHUT_RDWR)
                self.assertFalse(relay.live())
                for file in (self.marker, self.witness):
                    util.write_text(str(file), "a" * 64 + "\n", mode=0o600)
                self.assertEqual(self.publish()["egress_review"]["code"], "unavailable")
                self.s.tick()
                self.publish()
                self.make(True)
                relay.renew()
                self.assertFalse(relay.live())

    def test_both_files_missing_denies_replayed_and_republished_ordinary_grants(self):
        green = self.publish()
        desktop = self.make(False)
        self.marker.unlink()
        self.witness.unlink()
        self.denied()
        Path(paths.STATUS).write_bytes(self.before)
        ordinary = util.read_json(paths.STATUS)
        self.denied()
        for changes in (dict(strict=None), dict(egress_review=None), dict(egress_review=green["egress_review"])):
            util.write_json(paths.STATUS, dict(ordinary, **changes))
            self.denied()
        self.now.advance(32)
        self.s.tick()
        fresh = self.s.write_status()
        self.assertTrue(fresh["flow_authorized"])
        self.assertEqual(fresh["egress_review"]["code"], "no_target")
        self.denied()
        with self.assertRaises(Refused):
            desktop.verify()
        for file in (self.marker, self.witness):
            util.write_text(str(file), "a" * 64 + "\n", mode=0o600)
            self.denied()
        self.assertEqual(self.publish()["egress_review"]["code"], "unavailable")
        self.denied()
        self.s.tick()
        self.publish()
        self.make(True)
        self.make(False)
        with self.assertRaises(Refused):
            self.gate.verify()

    def test_existing_session_cannot_fall_back_after_marker_removal_or_republication(self):
        self.publish()
        code, desktop = self.make(True), self.make(False)
        self.marker.unlink()
        self.assertTrue(self.s.write_status()["flow_authorized"])
        self.denied()
        for gate in (code, desktop):
            with self.assertRaises(Refused):
                gate.verify()
        util.write_text(str(self.marker), "a" * 64 + "\n", mode=0o600)
        self.assertEqual(self.publish()["egress_review"]["code"], "unavailable")
        self.s.tick()
        self.publish()
        for gate in (code, desktop):
            with self.assertRaises(Refused):
                gate.verify()
        self.make(True)
        self.make(False)

    def test_fresh_launcher_cannot_downgrade_after_either_file_disappears(self):
        for missing in (self.marker, self.witness):
            with self.subTest(missing=missing.name):
                self.s.tick()
                self.publish()
                self.make(True)
                missing.unlink()
                # Replaying a healthy pre-enrollment status must fail too.
                Path(paths.STATUS).write_bytes(self.before)
                self.denied()
                status = self.s.write_status()
                self.assertTrue(status["strict"]["enrolled"])
                self.assertEqual(status["strict"]["enrollment_stamp"], "")
                self.assertEqual(status["egress_review"]["code"], "unavailable")
                self.denied()
                util.write_text(str(missing), "a" * 64 + "\n", mode=0o600)
                self.denied()
        self.s.tick()
        self.publish()
        self.make(False)

    def test_publication_cannot_mix_target_and_file_identities(self):
        def replace(_cfg):
            util.write_text(str(self.witness), "b" * 64 + "\n", mode=0o600)
            return A

        with patch.object(strict, "target", side_effect=replace) as read:
            status = self.s.write_status()
        read.assert_called_once()
        self.assertEqual(status["strict"]["enrollment_stamp"], "")
        self.assertEqual(status["egress_review"]["code"], "unavailable")
        self.denied()

    def test_guard_transition_even_with_a_still_green_display(self):
        self.publish()
        for flag in ("required", "fault", "maintenance"):
            file = self.root / ("strict." + flag)
            util.write_text(str(file), "1\n", mode=0o600)
            self.denied()
            file.unlink()
        self.make(True)

    def test_replacement_while_checking_invalidates_the_whole_read(self):
        for name in ("state.json", "status.json", "strict.target", "strict.bound"):
            self.s.tick()
            self.publish()
            gate = self.make(True)
            original = gate._check_enrollment
            def replace(status, obs):
                result = original(status, obs)
                file = self.root / name
                util.write_text(str(file), file.read_text(), mode=0o600)
                return result
            with patch.object(gate, "_check_enrollment", side_effect=replace), self.assertRaises(Refused):
                gate.verify()
        self.s.tick()
        self.publish()
        self.make(False)

    def test_wrong_target_also_denied_with_legacy_grant_and_both_exits_whitelisted(self):
        status = self.publish(B)
        self.assertTrue(status["flow_authorized"])
        self.assertEqual(status["egress_review"]["code"], "mismatch")
        self.denied()

    def test_display_only_ordinary_exit_cannot_authorize_even_when_equal(self):
        config.save(dict(self.s.cfg, exit_check="claude"))
        self.s.reload_config()
        self.now.advance(10)
        self.s.tick()
        status = self.publish()
        self.assertTrue(status["flow_authorized"])
        self.assertEqual(status["observations"]["egress"], A)
        self.assertEqual(status["egress_review"]["code"], "unavailable")
        self.denied()

    def test_damaged_enrollment_never_becomes_absent(self):
        self.marker.write_text("corrupt")
        status = self.s.write_status()
        self.assertTrue(status["strict"]["enrolled"])
        self.assertEqual(status["strict"]["target"], "")
        self.denied()
        self.marker.unlink()
        self.marker.symlink_to(self.root / "state.json")
        self.assertIsNone(strict.target(self.s.cfg))
        self.denied()

    def test_damaged_review_or_mixed_generations_cannot_launch(self):
        status = self.publish()
        for patch_data in (dict(egress_review=None),
                           dict(egress_review=dict(status["egress_review"], valid_until=self.now())),
                           dict(strict=dict(status["strict"], enrolled=False)),
                           dict(observations=dict(status["observations"], enrollment_stamp="previous")),
                           dict(observations=dict(status["observations"], identity="different")),
                           dict(exit_check="claude")):
            util.write_json(paths.STATUS, dict(status, **patch_data))
            self.denied()
        util.write_json(paths.STATUS, status)
        self.now.advance(10)
        self.s.tick()
        self.denied()
        self.publish()
        with self.assertRaises(Refused):
            self.gate.verify()  # A rewritten status interrupted this session.
        self.make(True).verify()
