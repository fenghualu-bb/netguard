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

    def route_queue(self):
        import struct
        from unittest.mock import Mock
        from netguard.route_events import RouteEvents

        queue = []
        stream = Mock()

        def recv(size):
            if queue:
                return queue.pop(0)
            raise BlockingIOError

        stream.recv.side_effect = recv
        listener = RouteEvents(stream, self.now)
        listener.next_allowed = self.now() + 3
        self.s._route_events = listener

        def packet(kind, flags=0):
            return struct.pack("=HBB4xI", 12, 5, kind, flags)

        return queue, packet, listener, stream

    def test_route_notifications_during_first_probe_veto_before_second(self):
        queue, packet, listener, stream = self.route_queue()

        def first(*args, **kwargs):
            queue.extend([packet(13), packet(12)])
            return A

        def second(*args, **kwargs):
            self.assertTrue(self.saved == self.files())
            self.unavailable()
            return A

        with patch.object(self.p, "egress", side_effect=first), \
                patch.object(self.p, "claude_egress", side_effect=second) as checked:
            self.s.tick()
            checked.assert_called_once()
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
        self.assertFalse(queue)
        with patch("netguard.route_events.time.sleep"):
            self.assertFalse(listener.wait(.1))
        self.now.advance(3)
        self.assertTrue(listener.wait(.1))
        self.assertFalse(stream.send.called)
        self.recovered()

    def test_route_queued_after_full_probe_invalidates_publication(self):
        queue, packet, *_ = self.route_queue()
        self.s.tick()
        queue.append(packet(3))
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
        self.unavailable()
        self.recovered()

    def test_route_during_rename_retires_lock_before_correcting_display(self):
        queue, packet, *_ = self.route_queue()
        write = util.write_json
        attempts = []

        def rename(path, data, **kwargs):
            if path == paths.STATUS:
                attempts.append(data["egress_review"]["code"])
                if len(attempts) == 1:
                    queue.append(packet(6))
                else:
                    self.unavailable()
            write(path, data, **kwargs)

        self.s.tick()
        with patch.object(util, "write_json", side_effect=rename):
            self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
        self.assertEqual(attempts, ["observed", "unavailable"])
        self.unavailable()
        self.recovered()

    def test_first_publication_failure_after_rename_leaves_no_authority(self):
        self.s._approval.retire(force=True)
        self.s.tick()
        write = util.write_json

        def rename(path, data, **kwargs):
            write(path, data, **kwargs)
            if path == paths.STATUS:
                raise OSError("post-rename fixture")

        with patch.object(util, "write_json", side_effect=rename), self.assertRaises(OSError):
            self.s.write_status()
        self.assertIsNone(self.s._watch_stamp)
        self.unavailable()
        self.recovered()

    def test_idle_wait_checks_again_during_event_cooldown(self):
        queue, packet, *_ = self.route_queue()
        queue.append(packet(10))
        with patch("netguard.route_events.time.sleep") as sleep:
            self.assertFalse(self.s._wait_for_route(2))
            sleep.assert_called_once_with(.25)
        self.unavailable()
        self.now.advance(3)
        self.assertTrue(self.s._wait_for_route(2))
        self.s._path_changed = True
        self.recovered()

    def test_route_event_retires_before_starting_resample(self):
        queue, packet, listener, stream = self.route_queue()
        listener.next_allowed = 0
        queue.append(packet(9))
        with patch("netguard.route_events.select") as wait:
            wait.select.return_value = ([stream], [], [])
            self.assertTrue(self.s._wait_for_route(2))
        self.assertTrue(self.saved == self.files())
        self.unavailable()
        self.recovered()

    def test_initial_observer_failure_cannot_create_an_approval(self):
        from netguard.route_events import RouteEvents

        with patch("netguard.route_events.sys.platform", "darwin"), \
                patch("netguard.route_events.socket.AF_ROUTE", 0, create=True), \
                patch.object(RouteEvents, "_socket", side_effect=OSError("fixture")), \
                patch.object(util, "log"):
            self.s._route_events = RouteEvents.open()
        self.assertIsNone(self.s._route_events.stream)
        self.s._approval.retire(force=True)
        self.s.tick()
        status = self.s.write_status()
        self.assertTrue(status["flow_authorized"])
        self.assertEqual(status["egress_review"]["code"], "unavailable")
        self.unavailable()
        self.assertEqual(self.pf.anchor_text, self.anchor)
        self.assertFalse(self.kills)

    def test_lost_channel_requires_reopen_then_fresh_pair(self):
        from netguard.route_events import RouteEvents, REOPEN_AFTER
        from unittest.mock import Mock
        failed, replacement = Mock(), Mock()
        failed.recv.side_effect = OSError("lost")
        replacement.recv.side_effect = BlockingIOError()
        factory = Mock(side_effect=[OSError("not yet"), replacement])
        listener = RouteEvents(failed, self.now, connect=factory)
        self.s._route_events = listener
        with patch.object(util, "log"), patch("netguard.route_events.time.sleep"):
            self.s.tick()
            self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
            self.assertTrue(listener.wait(.1))
            for _ in range(5):
                self.assertFalse(listener.wait(.1))
            factory.assert_not_called()
            self.now.advance(REOPEN_AFTER)
            self.assertFalse(listener.wait(.1))
            self.assertEqual(factory.call_count, 1)
            self.now.advance(REOPEN_AFTER)
            self.assertTrue(listener.wait(.1))
            self.assertEqual(factory.call_count, 2)
            self.assertIs(listener.stream, replacement)
            self.unavailable()
            self.recovered()
            listener.close()
            self.now.advance(REOPEN_AFTER)
            self.assertFalse(listener.wait(.1))
            self.assertEqual(factory.call_count, 2)
        failed.close.assert_called_once()
        replacement.close.assert_called_once()

    def test_wait_select_error_retires_approval_and_releases_socket(self):
        _, _, listener, stream = self.route_queue()
        listener.next_allowed = 0
        with patch("netguard.route_events.select") as wait, patch.object(util, "log"):
            wait.select.side_effect = ValueError
            self.assertTrue(self.s._wait_for_route(2))
        self.unavailable()
        stream.close.assert_called_once()

    def test_no_enrollment_keeps_ordinary_schedule_and_existing_controls(self):
        queue, packet, listener, stream = self.route_queue()
        for name in ("strict.target", "strict.bound"):
            (self.root / name).unlink()
        self.s.tick()
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "no_target")
        stream.reset_mock()
        queue.append(packet(6))
        with patch("netguard.route_events.time.sleep") as sleep:
            self.assertFalse(self.s._wait_for_route(2))
            sleep.assert_called_once_with(2)
        self.s.tick()
        status = self.s.write_status()
        self.assertTrue(status["flow_authorized"])
        self.assertEqual(status["egress_review"]["code"], "no_target")
        stream.recv.assert_not_called()
        self.assertEqual(self.pf.anchor_text, self.anchor)
        self.assertFalse(self.kills)
        self.unavailable()

    def test_route_queued_before_fast_check_vetoes_immediately(self):
        queue, packet, *_ = self.route_queue()
        queue.append(packet(14))

        def observe(*args, **kwargs):
            self.unavailable()
            return A

        with patch.object(self.p, "egress", side_effect=observe) as checked:
            self.assertTrue(self.s.fast_egress_due())
            checked.assert_called_once()
        self.recovered()

    def test_route_cache_noise_keeps_current_approval(self):
        queue, packet, *_ = self.route_queue()
        queue.extend([packet(4), packet(1, 0x20000)])
        self.accept()
        self.assertFalse(queue)
        self.assertEqual(self.original, self.s._watch_stamp)
        self.sessions[0].verify()

    def test_route_ambiguous_or_overloaded_does_not_renew(self):
        queue, packet, listener, _ = self.route_queue()
        for records in ([b"short"], [packet(4) + b"extra"], [packet(4)] * 64):
            queue.extend(records)
            self.s.tick()
            self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
            self.unavailable()
            self.accept()
        self.assertFalse(listener.interrupted())

    def test_route_read_failure_disallows_further_controlled_grants(self):
        _, _, listener, stream = self.route_queue()
        stream.recv.side_effect = OSError("fixture")
        with patch.object(util, "log"):
            self.s.tick()
        self.assertIsNone(listener.stream)
        stream.close.assert_called_once()
        for _ in range(2):
            self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
            self.unavailable()
            self.s.tick()
        self.assertEqual(self.pf.anchor_text, self.anchor)
        self.assertFalse(self.kills)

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
