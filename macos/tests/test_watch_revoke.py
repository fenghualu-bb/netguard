"""A missed negative sample cannot be hidden by a same-second recovery.

The only OS capability is a throwaway file lock held by an unprivileged
test child. No client is launched and all egress results are synthetic.
"""
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from flow_fixture import fixed_service
from netguard import paths, state, util, watch_lease
from netguard.launch_gate import Gate, Refused


A, B = "203.0.113.10", "203.0.113.11"


class Revocation(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.p, self.now, self.kills, _ = fixed_service(self, second_entry=True)
        self.root = Path(paths.STATE).parent
        self.p.cores[0]["start"] = (int(self.now()) - 150, 123456)
        self.p.boot = int(self.now()) - 300
        self.p.flclash_ports = lambda *_: [7890]
        self.accept()
        self.writer = self.s.fixture_writer
        self.original = self.s._watch_stamp
        self.saved = self.files()
        self.anchor = self.pf.anchor_text
        self.sessions = [self.gate(code) for code in (False, True)]

    def gate(self, code):
        return Gate(code, root=self.root, owner=os.getuid(), clock=self.now, factory=lambda _: self.p)

    def files(self):
        return tuple(Path(name).read_bytes() for name in (paths.STATE, paths.STATUS))

    def accept(self):
        self.s.tick()
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "observed")

    def unavailable(self):
        for code in (False, True):
            with self.assertRaises(Refused):
                self.gate(code)

    def recovered(self):
        # Neither original reader has been invoked during the interruption.
        self.p.egress_ip = self.p.claude_ip = A
        self.accept()
        self.assertIsNone(self.writer.poll())
        self.assertEqual(self.s.fixture_writer.pid, self.writer.pid)
        self.assertNotEqual(self.original, self.s._watch_stamp)
        self.assertEqual(self.pf.anchor_text, self.anchor)
        self.assertFalse(self.s.read_guard()["lockdown"])
        self.assertFalse(self.kills)
        for prior in self.sessions:
            self.gate(prior.code).verify()
            with self.assertRaises(Refused):
                prior.verify()

    def test_quick_non_target_in_same_allowlist_immediately_vetoes_old_pair(self):
        self.p.egress_ip = B
        self.assertTrue(self.s.fast_egress_due())
        self.assertIsNone(self.s._fast_finding)
        self.assertTrue(self.saved == self.files())
        self.assertIsNone(watch_lease.holder(self.root, os.getuid()))
        self.unavailable()
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
        self.recovered()

    def test_quick_missing_exit_is_not_silently_ignored(self):
        self.p.egress_ip = None
        self.assertTrue(self.s.fast_egress_due())
        self.assertTrue(self.saved == self.files())
        self.unavailable()
        self.recovered()

    def test_quick_tunnel_reused_before_next_full_check(self):
        original = self.p.tun_id
        self.p.tun_id = "new-interface"
        self.assertTrue(self.s.fast_egress_due())
        self.unavailable()
        self.p.tun_id = original
        self.recovered()

    def test_quick_probe_error_does_not_keep_permission(self):
        with patch.object(self.p, "egress", side_effect=OSError):
            with self.assertRaises(OSError):
                self.s.fast_egress_due()
        self.unavailable()
        self.recovered()

    def test_unlisted_result_still_uses_original_lockdown(self):
        self.p.egress_ip = "192.0.2.81"
        self.assertTrue(self.s.fast_egress_due())
        self.assertEqual(self.s._fast_finding["key"], "egress")
        self.unavailable()
        self.s.tick()
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.assertTrue(self.s.read_state()["claude_block"])
        self.p.egress_ip = A
        self.s.tick()
        self.assertTrue(self.s.read_guard()["lockdown"])
        self.unavailable()

    def test_ordinary_response_revokes_before_second_probe(self):
        def second(*args, **kwargs):
            self.assertTrue(self.saved == self.files())
            self.unavailable()
            return A

        self.p.egress_ip = B
        with patch.object(self.p, "claude_egress", side_effect=second) as call:
            self.s.tick()
            call.assert_called_once()
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "mismatch")
        self.recovered()

    def test_missing_second_response_revokes_before_housekeeping(self):
        check_outage = self.s._confirm_outage

        def inspect(*args):
            self.assertTrue(self.saved == self.files())
            self.unavailable()
            return check_outage(*args)

        self.p.claude_ip = None
        with patch.object(self.s, "_confirm_outage", side_effect=inspect) as check:
            self.s.tick()
            check.assert_called_once()
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
        self.recovered()

    def test_replay_cannot_hide_observed_wrong_address(self):
        self.p.egress_ip = self.p.claude_ip = B
        self.s.tick()
        wrong = self.s.write_status()
        self.assertEqual(wrong["egress_review"]["code"], "mismatch")
        self.assertTrue(wrong["flow_authorized"])
        self.recovered()
        for name, data in zip((paths.STATE, paths.STATUS), self.saved):
            Path(name).write_bytes(data)
        self.unavailable()
        for prior in self.sessions:
            with self.assertRaises(Refused):
                prior.verify()

    def test_no_reader_saw_short_revocation(self):
        state.commit(*state.read())
        self.assertIsNone(state.read_with_grant()[2])
        self.recovered()

    def test_missing_publication_during_resample(self):
        Path(paths.STATUS).unlink()
        self.recovered()

    def test_timeout_between_samples_retires_the_old_reader(self):
        self.now.advance(30)
        self.recovered()

    def test_sleep_between_reads_retires_the_old_reader(self):
        start = self.now()
        self.now.advance(1)
        with patch.object(self.s._approval, "_mono", return_value=start):
            self.recovered()

    def test_route_event_even_if_every_address_is_unchanged(self):
        self.s._path_changed = True
        self.recovered()

    def test_status_io_failure_cannot_repaint_prior_authority(self):
        with patch.object(util, "write_json", side_effect=OSError):
            with self.assertRaises(OSError):
                self.s.write_status()
        self.assertTrue(self.saved == self.files())
        self.unavailable()
        self.recovered()

    def test_missing_replacement_is_never_a_permission(self):
        self.p.egress_ip = None
        self.assertTrue(self.s.fast_egress_due())
        self.p.egress_ip = A
        with patch.object(self.s._approval, "_replace", return_value=None):
            self.s.tick()
            status = self.s.write_status()
            self.assertTrue(status["flow_authorized"])
            self.assertEqual(status["egress_review"]["code"], "unavailable")
            self.unavailable()
        self.recovered()

    def test_uninterrupted_rollover_retains_the_same_session(self):
        for _ in range(12):
            self.now.advance(5)
            self.assertFalse(self.s.fast_egress_due())
            self.accept()
            self.s.write_status()
            self.assertEqual(self.s._watch_stamp, self.original)
            for gate in self.sessions:
                gate.verify()
