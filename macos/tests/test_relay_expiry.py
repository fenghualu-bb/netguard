"""Deterministic relay expiry checks. No real clients, sockets or route probes."""
import os
import signal
import socket
import subprocess
from pathlib import Path
import threading
import unittest
from unittest import mock

from flow_fixture import fixed_service
from netguard import launcher, paths, tunnel
from netguard.launch_gate import Gate, Refused


class RelayExpiry(unittest.TestCase):
    def setUp(self):
        clock = mock.patch.object(tunnel, "time")
        sock = mock.patch.object(tunnel.socket, "socket")
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.socket = sock.start()
        self.hold = mock.Mock()
        self.socket.side_effect = lambda family, kind: (
            self.hold if family == socket.AF_INET6 else self.socket.return_value)
        self.socket.return_value.getsockname.return_value = ("127.0.0.1", 49152)
        self.addCleanup(sock.stop)
        self.at(100)
        self.gate = mock.Mock(spec=Gate, port=7890, pid=50)

    def at(self, mono, wall=None):
        self.clock.monotonic.return_value = mono
        self.clock.time.return_value = 1000 + mono if wall is None else wall

    def relay(self):
        relay = tunnel.Relay(self.gate)
        self.addCleanup(relay.close)
        return relay

    def assert_revoked(self, relay):
        self.assertFalse(relay.live())
        self.assertTrue(relay.stop.is_set())
        before = self.gate.refresh.call_count
        self.gate.refresh.side_effect = None
        self.at(101)
        relay.renew()
        self.assertFalse(relay.live())
        self.assertEqual(self.gate.refresh.call_count, before)

    def test_first_probe_budget_is_charged_before_launch(self):
        self.gate.refresh.side_effect = lambda: self.at(105)
        with mock.patch.object(launcher, "signal"), mock.patch.object(launcher, "subprocess") as process:
            with self.assertRaises(Refused):
                launcher.supervise(self.gate, Path("fixture"), [], mock.Mock())
            process.Popen.assert_not_called()
        self.socket.return_value.close.assert_called_once()
        self.hold.close.assert_called_once()

    def test_v6_must_be_reserved_first_and_never_listens_or_forwards(self):
        order = mock.Mock()
        order.attach_mock(self.socket.return_value, "v4")
        order.attach_mock(self.hold, "v6")
        relay = self.relay()
        order.assert_has_calls([
            mock.call.v4.bind(("127.0.0.1", 0)), mock.call.v4.getsockname(),
            mock.call.v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1),
            mock.call.v6.bind(("::1", 49152)), mock.call.v4.listen(16)])
        relay.renew()
        relay.withdraw()
        self.assertEqual(self.hold.method_calls, [
            mock.call.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1),
            mock.call.bind(("::1", 49152))])
        relay.close()
        self.hold.close.assert_called_once()

    def test_v6_unavailable_refuses_before_listen_or_child(self):
        for step in ("bind", "setsockopt", "family"):
            self.hold.reset_mock(side_effect=True)
            self.socket.return_value.reset_mock()
            if step == "family":
                self.socket.side_effect = [self.socket.return_value, OSError()]
            else:
                getattr(self.hold, step).side_effect = OSError()
            with self.subTest(step=step), mock.patch.object(launcher, "subprocess") as process:
                with self.assertRaisesRegex(Refused, "IPv6"):
                    launcher.supervise(self.gate, Path("fixture"), [], mock.Mock())
                process.Popen.assert_not_called()
                self.socket.return_value.listen.assert_not_called()
                self.socket.return_value.close.assert_called_once()
                self.assertEqual(self.hold.close.call_count, int(step != "family"))

    def test_listener_setup_failure_frees_both_addresses(self):
        self.socket.return_value.listen.side_effect = OSError()
        with self.assertRaises(OSError):
            tunnel.Relay(self.gate)
        self.socket.return_value.close.assert_called_once()
        self.hold.close.assert_called_once()

    def test_success_cannot_add_probe_time_to_either_lease(self):
        relay = self.relay()
        self.gate.refresh.side_effect = lambda: self.at(101)
        relay.renew()
        self.assertEqual(relay.live_until, 105)
        self.at(102)
        self.gate.refresh.side_effect = lambda: self.at(104)
        relay.renew()
        self.at(106)
        self.assertTrue(relay.live())
        self.at(107)
        self.assert_revoked(relay)

    def test_previous_lease_expires_during_refresh(self):
        relay = self.relay()
        relay.renew()
        self.at(103)
        self.gate.refresh.side_effect = lambda: self.at(105)
        relay.renew()
        self.assert_revoked(relay)

    def test_sleep_during_first_probe(self):
        relay = self.relay()
        self.gate.refresh.side_effect = lambda: self.at(100, 1101)
        with self.assertRaises(Refused):
            relay.renew()
        self.assert_revoked(relay)

    def test_sleep_backward_step_and_independent_wall_deadline(self):
        for mono, wall in ((101, 1161), (101, 1102), (100.5, 1101), (101.5, 1100.5), (104.9, 1105)):
            with self.subTest(mono=mono, wall=wall):
                self.at(100)
                relay = self.relay()
                relay.renew()
                self.at(101)
                self.assertTrue(relay.live())
                self.at(mono, wall)
                self.assert_revoked(relay)

    def test_invalid_clock_fails_closed_before_and_after_grant(self):
        for clock in (self.clock.monotonic, self.clock.time):
            for invalid in (None, True, float("inf"), float("nan"), -1, OSError("clock")):
                for initial in (True, False):
                    with self.subTest(clock=clock, invalid=invalid, initial=initial):
                        self.at(100)
                        relay = self.relay()
                        if not initial:
                            relay.renew()
                        clock.side_effect = [invalid]
                        try:
                            if initial:
                                with self.assertRaises(Refused):
                                    relay.renew()
                            self.assertFalse(relay.live())
                        finally:
                            clock.side_effect = None
                        self.assert_revoked(relay)

    def test_refused_refresh_is_terminal(self):
        relay = self.relay()
        relay.renew()
        self.gate.refresh.side_effect = Refused("withdrawn")
        with self.assertRaises(Refused):
            relay.renew()
        self.assert_revoked(relay)

    def test_expiry_interrupts_both_directions_and_rejects_new_peers(self):
        relay = self.relay()
        relay.renew()
        client, upstream = mock.Mock(), mock.Mock()
        client.shutdown.side_effect = OSError("gone")
        with relay.track(client), relay.track(upstream):
            self.at(105)
            self.assertFalse(relay.live())
            relay.withdraw()
            for sock in (client, upstream):
                sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            with self.assertRaises(Refused):
                with relay.track(mock.Mock()):
                    self.fail("accepted a peer after withdrawal")

    def test_retired_socket_not_touched_on_later_withdrawal(self):
        relay = self.relay()
        relay.renew()
        retired = mock.Mock()
        with relay.track(retired):
            pass
        relay.close()
        retired.shutdown.assert_not_called()

    def test_expiry_after_initial_verification_prevents_exec(self):
        def slow_environment(*args):
            self.at(105)
            return {}
        with mock.patch.object(launcher, "signal"), mock.patch.object(launcher, "subprocess") as process, \
                mock.patch.object(launcher, "environment", side_effect=slow_environment):
            with self.assertRaisesRegex(Refused, "启动前核验已过期"):
                launcher.supervise(self.gate, Path("fixture"), [], mock.Mock())
        process.Popen.assert_not_called()

    def test_expired_preflight_prevents_child_with_fresh_relay(self):
        final = mock.Mock(side_effect=Refused("expired"))
        with mock.patch.object(launcher, "signal"), mock.patch.object(launcher, "subprocess") as process, \
                self.assertRaisesRegex(Refused, "expired"):
            launcher.supervise(self.gate, Path("fixture"), [], final)
        final.assert_called_once_with(self.gate, arm=mock.ANY)
        process.Popen.assert_not_called()
        self.socket.return_value.close.assert_called_once()

    def test_hangup_or_termination_during_setup_cannot_start_the_cli(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            handlers = {}
            with self.subTest(sig=sig), mock.patch.object(launcher, "subprocess") as process, \
                    mock.patch.object(launcher.signal, "signal", side_effect=lambda s, h: handlers.setdefault(s, h)):
                with self.assertRaises(Refused):
                    launcher.supervise(self.gate, Path("fixture"), [], lambda _, *, arm: handlers[sig]())
                process.Popen.assert_not_called()

    def test_listener_held_until_reap_even_if_terminal_is_gone(self):
        for delayed in (False, True):
            events = []
            relay = tunnel.Relay(self.gate)
            relay.listener.close.side_effect = lambda: events.append("close")
            self.hold.close.side_effect = lambda: events.append("close-v6")
            child = mock.Mock(pid=9001)
            child.poll.return_value = None

            def stopped():
                self.assertTrue(relay.stop.is_set())
                self.assertFalse(relay.live())
                events.append("term")

            def reap(timeout=None):
                if delayed and timeout is not None:
                    raise subprocess.TimeoutExpired(["fixture"], timeout)
                events.append("reap")

            child.terminate.side_effect = stopped
            child.wait.side_effect = reap
            child.kill.side_effect = lambda: events.append("kill")
            self.gate.verify.side_effect = Refused("locked")
            old = {key: signal.getsignal(key) for key in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)}
            handlers = dict(old)

            def install(sig, handler):
                previous = handlers[sig]
                handlers[sig] = handler
                return previous

            ports = mock.Mock(child=child, started=True)
            ports.start.return_value = child
            ports.keeper.poll.return_value = None
            with self.subTest(delayed=delayed), mock.patch.object(tunnel, "Relay", return_value=relay), \
                    mock.patch.object(launcher.port_keeper, "Custody", return_value=ports), \
                    mock.patch.object(launcher.threading, "Thread"), mock.patch.object(launcher.signal, "signal", install), \
                    mock.patch("builtins.print", side_effect=BrokenPipeError()):
                with self.assertRaisesRegex(Refused, "locked"):
                    launcher.supervise(self.gate, Path("fixture"), [], mock.Mock())
            self.assertEqual(events, ["term"] + (["kill"] if delayed else []) + ["reap", "close", "close-v6"])
            ports.close.assert_called_once_with()
            self.assertEqual(handlers, old)

    def test_no_socket_for_proxy_check_stops_the_session(self):
        relay = self.relay()
        relay.renew()
        old = mock.Mock()
        with relay.track(old), mock.patch.object(tunnel.socket, "socket", side_effect=OSError("no fd")):
            with self.assertRaisesRegex(OSError, "no fd"):
                tunnel.connect(self.gate, "claude.ai", relay=relay)
            old.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            self.gate.verify.assert_not_called()
            self.assert_revoked(relay)

    def test_pending_connect_is_interrupted_and_cannot_return_a_late_success(self):
        relay = self.relay()
        relay.renew()
        pending = mock.Mock()

        def reply(sock, budget):
            self.assertIs(sock, pending)
            relay.withdraw()
            pending.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            return b"HTTP/1.1 200 OK"

        with mock.patch.object(tunnel.socket, "socket", return_value=pending) as factory, \
                mock.patch.object(tunnel, "confirm_peer"), mock.patch.object(tunnel, "header", side_effect=reply):
            for _ in range(2):
                with self.assertRaises(Refused):
                    tunnel.connect(self.gate, "claude.ai", relay=relay)
            factory.assert_called_once()
            pending.sendall.assert_called_once()
            pending.close.assert_called_once()
            self.assert_revoked(relay)

    def test_failed_proxy_identity_cuts_existing_streams_before_connect_bytes(self):
        for reason in ("unreachable", "unknown", "peer changed"):
            with self.subTest(reason=reason):
                self.at(100)
                relay = self.relay()
                relay.renew()
                pending = mock.Mock()
                old = [mock.Mock(), mock.Mock()]
                if reason == "unreachable":
                    pending.connect.side_effect = ConnectionRefusedError()
                with relay.track(old[0]), relay.track(old[1]), \
                        mock.patch.object(tunnel.socket, "socket", return_value=pending), \
                        mock.patch.object(tunnel, "confirm_peer", side_effect=Refused(reason)) as owner:
                    with self.assertRaises((ConnectionRefusedError, Refused)):
                        tunnel.connect(self.gate, "claude.ai", relay=relay)
                    self.assertEqual(owner.call_count, int(reason != "unreachable"))
                    for stream in old:
                        stream.shutdown.assert_called_once_with(socket.SHUT_RDWR)
                    pending.sendall.assert_not_called()
                    pending.close.assert_called_once()
                    self.gate.verify.assert_not_called()
                    self.assert_revoked(relay)

    def test_unrelated_inbound_caller_cannot_revoke_or_use_an_existing_session(self):
        relay = self.relay()
        relay.renew()
        prior = mock.Mock()
        caller = mock.MagicMock()
        self.assertTrue(relay.slots.acquire(False))
        with relay.track(prior), mock.patch.object(tunnel, "confirm_peer", side_effect=Refused("unknown")), \
                mock.patch.object(tunnel, "connect") as dial:
            relay.serve(caller)
            dial.assert_not_called()
            caller.recv.assert_not_called()
            caller.sendall.assert_not_called()
            prior.shutdown.assert_not_called()
            self.assertTrue(relay.live())

    def test_revocation_after_read_blocks_the_next_write_in_both_directions(self):
        # No supervisor or route monitor is running. The copy loop itself
        # needs a fresh check after recv, even with time left on the lease.
        for outgoing in (True, False):
            with self.subTest(outgoing=outgoing):
                relay = self.relay()
                relay.renew()
                caller, upstream, prior = mock.MagicMock(), mock.MagicMock(), mock.Mock()
                upstream.__enter__.return_value = upstream
                src, dst = (caller, upstream) if outgoing else (upstream, caller)

                def after_read(_):
                    self.gate.verify.side_effect = Refused("revoked")
                    return b"withheld"

                src.recv.side_effect = after_read
                self.gate.verify.side_effect = None
                self.assertTrue(relay.slots.acquire(False))
                with relay.track(prior), mock.patch.object(tunnel, "confirm_peer"), \
                        mock.patch.object(tunnel, "header", return_value=b"CONNECT claude.ai:443 HTTP/1.1"), \
                        mock.patch.object(tunnel, "connect", return_value=upstream), \
                        mock.patch.object(tunnel.select, "select", side_effect=[([src], [], []), OSError()]):
                    relay.serve(caller)
                src.recv.assert_called_once()
                dst.send.assert_not_called()
                upstream.sendall.assert_not_called()
                caller.sendall.assert_called_once_with(b"HTTP/1.1 200 Connection established\r\n\r\n")
                for stream in (caller, upstream, prior):
                    stream.shutdown.assert_called_once_with(socket.SHUT_RDWR)
                self.assert_revoked(relay)

    def test_partial_write_and_full_send_buffer_require_new_checks(self):
        for outcome in (1, BlockingIOError(), InterruptedError()):
            with self.subTest(outcome=type(outcome).__name__):
                relay = self.relay()
                relay.renew()
                dst = mock.Mock()
                dst.send.side_effect = [outcome, AssertionError("late retry")]
                self.gate.verify.side_effect = [None, Refused("withdrawn")]
                with relay.track(dst), mock.patch.object(tunnel.select, "select", return_value=([], [dst], [])):
                    with self.assertRaisesRegex(Refused, "withdrawn"):
                        relay._forward(dst, b"payload")
                dst.send.assert_called_once()
                dst.shutdown.assert_called_once_with(socket.SHUT_RDWR)
                self.assert_revoked(relay)

    def test_healthy_short_writes_forward_each_byte_once(self):
        relay = self.relay()
        relay.renew()
        dst = mock.Mock()
        dst.send.side_effect = [2, BlockingIOError(), 2, 3]
        with mock.patch.object(tunnel.select, "select", return_value=([], [dst], [])):
            relay._forward(dst, b"payload")
        self.assertEqual([bytes(call.args[0]) for call in dst.send.call_args_list],
                         [b"payload", b"yload", b"yload", b"oad"])
        self.assertEqual(self.gate.verify.call_count, 4)
        self.assertTrue(relay.live())

    def test_renewal_cannot_reset_a_blocked_chunk_deadline(self):
        relay = self.relay()
        relay.renew()
        dst = mock.Mock()
        dst.send.side_effect = BlockingIOError()

        def paused(*args):
            self.at(104)
            relay.renew()
            self.at(105)

        with mock.patch.object(tunnel.exit_proof, "time", self.clock), \
                mock.patch.object(tunnel.select, "select", side_effect=paused), self.assertRaises(Refused):
            relay._forward(dst, b"payload")
        dst.send.assert_called_once()

    def test_wall_time_lag_cannot_keep_lease_live(self):
        relay = self.relay()
        relay.renew()
        self.at(101, 1100.75)
        self.assert_revoked(relay)

    def test_cancel_during_lookup_prevents_a_connect_and_closes_live_peers(self):
        relay = self.relay()
        relay.renew()
        stream = mock.Mock()
        with relay.track(stream), mock.patch.object(tunnel, "confirm_peer"):
            self.gate.verify.side_effect = lambda: setattr(relay, "cancelled", True)
            with self.assertRaises(Refused):
                tunnel.connect(self.gate, "claude.ai", relay=relay)
        self.socket.return_value.sendall.assert_not_called()
        stream.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        self.assert_revoked(relay)

    def test_blocked_probe_cannot_delay_expiry_or_reactivate_on_return(self):
        entered, resume = threading.Event(), threading.Event()

        def blocked():
            entered.set()
            resume.wait(3)

        relay = self.relay()
        relay.renew()
        self.gate.refresh.side_effect = blocked
        worker = threading.Thread(target=relay.renew, daemon=True)
        worker.start()
        try:
            self.assertTrue(entered.wait(2))
            self.at(105)
            self.assertFalse(relay.live())
            self.assertTrue(worker.is_alive())
        finally:
            resume.set()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assert_revoked(relay)

    def test_stale_approval_during_peer_check_never_sends_connect(self):
        for error in (None, Refused("withdrawn")):
            with self.subTest(error=error), mock.patch.object(tunnel, "confirm_peer"):
                self.at(100)
                relay = self.relay()
                relay.renew()
                self.gate.verify.side_effect = error or (lambda: self.at(105))
                with self.assertRaises(Refused):
                    tunnel.connect(self.gate, "claude.ai", relay=relay)
                self.socket.return_value.sendall.assert_not_called()
                self.assert_revoked(relay)

    def test_real_gate_with_simulated_route_probe_and_fresh_daemon_grant(self):
        svc, _, probe, now, *_ = fixed_service(self)
        probe.cores[0]["start"] = (int(now()) - 150, 123456)
        probe.boot = int(now()) - 300
        probe.flclash_ports = lambda *_: [7890]
        svc.tick()
        self.assertEqual(svc.write_status()["phase"], "protected")
        gate = Gate(True, root=Path(paths.STATE).parent, owner=os.getuid(), clock=now, factory=lambda _: probe)
        relay = tunnel.Relay(gate)
        self.addCleanup(relay.close)
        route = probe.route_interface

        def late_route():
            self.at(105)
            return route()

        with mock.patch.object(probe, "route_interface", side_effect=late_route):
            with self.assertRaises(Refused):
                relay.renew()
        gate.verify()
        self.assertFalse(relay.live())
        relay.renew()
        self.assertFalse(relay.live())
