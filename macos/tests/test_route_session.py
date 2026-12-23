"""Synthetic route frames, a temporary file lock and mock sockets only."""
import os
from pathlib import Path
import struct
import unittest
from unittest.mock import Mock, patch

from flow_fixture import fixed_service
from netguard import control, launcher, paths, route_events, tunnel, watch_lease
from netguard.launch_gate import Gate, Rechecking, Refused


def packet(kind, flags=0):
    return struct.pack("=HBB4xI", 12, 5, kind, flags)


class ObserverHandshake(unittest.TestCase):
    """Exercise the guest's pipe reader with no observer, service or interface."""

    def run_script(self, markers=b"SIFAR", times=(1, 2, 3, 4, 1), exited=None):
        from ci import route_approval
        proc = Mock()
        elapsed = 0
        waits = []

        def ready(read, write, error, left):
            nonlocal elapsed
            self.assertEqual((read, write, error), ([proc.stdout], [], []))
            waits.append(left)
            delay = times[len(waits) - 1]
            if delay is None:
                return [], [], []
            elapsed += delay
            return read, [], []

        proc.stdout.read.side_effect = [markers[i:i+1] for i in range(5)]
        proc.poll.return_value = exited
        with patch.object(route_approval, "select") as selector, patch.object(route_approval, "time") as timer, \
                patch("builtins.print"):
            selector.select.side_effect = ready
            timer.monotonic.side_effect = lambda: elapsed
            route_approval.wait_for_observer(proc)
        return waits

    def test_cold_start_does_not_extend_tcp_deadline(self):
        self.assertEqual(self.run_script(times=(1, 2, 3, 3, 4)), [10, 9, 7, 4, 5])
        for delays, stage in [((2, 3, 4, 1, 1), "initial pair"), ((1, 1, 1, 1, 5), "TCP control"),
                              ((1, None), "imports"), ((1, 1, 1, 1, None), "TCP control")]:
            with self.assertRaisesRegex(RuntimeError, stage):
                self.run_script(times=delays)

    def test_no_early_readiness_or_dead_observer(self):
        for frames in (b"", b"R", b"SI", b"SIAR", b"SIFRA", b"SIFAY"):
            with self.assertRaises(RuntimeError):
                self.run_script(markers=frames)
        with self.assertRaises(RuntimeError):
            self.run_script(exited=0)


class RouteSession(unittest.TestCase):
    def setUp(self):
        self.queue = []
        self.stream = Mock()

        def recv(size):
            if not self.queue:
                raise BlockingIOError
            return self.queue.pop(0)

        self.stream.recv.side_effect = recv
        for handle in (patch.object(route_events.sys, "platform", "darwin"),
                       patch.object(route_events.RouteEvents, "_socket", return_value=self.stream)):
            self.opened = handle.start()
            self.addCleanup(handle.stop)
        self.routes = route_events.Session()
        self.addCleanup(self.routes.close)

    def test_first_failure_cannot_reopen(self):
        self.opened.side_effect = OSError("no channel")
        self.assertFalse(self.routes.unchanged())
        self.opened.side_effect = None
        self.assertFalse(self.routes.unchanged())
        self.opened.assert_called_once_with()

    def test_closed_without_setup_never_opens(self):
        self.routes.close()
        self.assertFalse(self.routes.unchanged())
        self.opened.assert_not_called()

    def test_descriptor_failure_and_eof_are_terminal(self):
        for failure in (OSError(), ValueError(), b"", packet(1)[:3]):
            with self.subTest(failure=type(failure).__name__):
                self.stream.reset_mock()
                self.stream.recv.side_effect = [BlockingIOError(), failure, BlockingIOError()]
                routes = route_events.Session()
                self.assertTrue(routes.unchanged())
                self.assertFalse(routes.unchanged())
                # A short non-empty datagram is drained up to EWOULDBLOCK.
                calls = 3 if failure == packet(1)[:3] else 2
                self.assertEqual(self.stream.recv.call_count, calls)
                self.assertFalse(routes.unchanged())
                routes.close()
                self.assertEqual(self.stream.recv.call_count, calls)
                self.stream.close.assert_called_once()

    def test_churn_and_control_traffic(self):
        self.queue.extend([packet(4), packet(1, 0x20000), packet(20)])
        self.assertTrue(self.routes.unchanged())
        self.queue.extend([packet(12), packet(13)])
        self.assertFalse(self.routes.unchanged())
        self.assertFalse(self.routes.unchanged())
        self.assertFalse(self.queue)
        self.opened.assert_called_once()
        self.stream.close.assert_called_once()
        self.stream.send.assert_not_called()

    def test_factory_socket_is_private_and_nonblocking(self):
        fake = Mock()
        with patch("netguard.route_events.socket") as module:
            module.socket.return_value = fake
            # Exercise the real setup method using a fake module.
            self.assertIs(self.original_open(), fake)
        fake.set_inheritable.assert_called_once_with(False)
        fake.setblocking.assert_called_once_with(False)

    original_open = staticmethod(route_events.RouteEvents._socket)

    def test_factory_setup_failure_closes_descriptor(self):
        with patch("netguard.route_events.socket") as module:
            fake = module.socket.return_value
            fake.setblocking.side_effect = OSError("not nonblocking")
            with self.assertRaises(OSError):
                self.original_open()
            fake.close.assert_called_once()

    def test_no_live_paths_without_an_observer(self):
        with patch.object(Path, "lstat") as stat, self.assertRaisesRegex(Refused, "独立路由"):
            Gate(True, root=control.ROOT)
        stat.assert_not_called()

    def test_desktop_recheck_does_not_discard_intervening_events(self):
        seen = []

        def make(code, *, routes):
            self.assertFalse(code)
            seen.append(routes)
            if not routes.unchanged():
                raise Refused("lost")
            self.queue.append(packet(14))
            raise Rechecking("wait")

        with patch.object(launcher, "Gate", side_effect=make), \
                patch.object(launcher.control, "console_uid", return_value=501), \
                patch.object(os, "getuid", return_value=501), patch.object(os, "geteuid", return_value=501), \
                patch.object(launcher, "time") as timer, patch.object(launcher, "prepare") as prepare:
            timer.monotonic.side_effect = [10, 11, 15]
            with self.assertRaisesRegex(Refused, "lost"):
                launcher.launch("desktop", [])
            self.assertEqual(len(seen), 2)
            self.assertIs(seen[0], seen[1])
            self.assertFalse(seen[0].unchanged())
            self.opened.assert_called_once()
            prepare.assert_not_called()
            self.stream.close.assert_called_once()

    def fixture(self):
        svc, _, probe, now, *_ = fixed_service(self)
        root = Path(paths.STATE).parent
        probe.boot = int(now()) - 200_000_000
        probe.flclash_ports = lambda *_: [7890]
        svc.tick()
        self.assertEqual(svc.write_status()["egress_review"]["code"], "observed")

        def gate(code, routes=None):
            return Gate(code, root=root, owner=os.getuid(), clock=now, factory=lambda _: probe, routes=routes)
        return gate

    def test_interrupt_during_last_kernel_read(self):
        gate = self.fixture()
        client = gate(False, self.routes)
        active = watch_lease.active

        def observe(*args):
            answer = active(*args)
            self.assertTrue(answer)
            self.queue.append(packet(3))
            return answer

        with patch.object(watch_lease, "active", side_effect=observe), self.assertRaisesRegex(Refused, "路由通知"):
            client.verify()
        gate(False).verify()
        with self.assertRaisesRegex(Refused, "路由通知"):
            client.refresh()

    def test_pending_change_wins_between_partial_writes_with_unmodified_daemon(self):
        gate = self.fixture()
        client = gate(True, self.routes)
        with patch.object(tunnel.socket, "socket") as socket:
            socket.return_value.getsockname.return_value = (tunnel.LOCAL, 49000)
            relay = tunnel.Relay(client)
        self.addCleanup(relay.close)
        relay.renew()
        sink, other = Mock(), Mock()

        def first(data):
            self.queue.append(packet(6))
            return 1

        sink.send.side_effect = first
        with relay.track(sink), relay.track(other), self.assertRaisesRegex(Refused, "路由通知"):
            relay._forward(sink, b"split")
        sink.send.assert_called_once()
        sink.shutdown.assert_called_once()
        other.shutdown.assert_called_once()
        self.assertFalse(relay.live())
        gate(True).verify()
        with self.assertRaises(Refused):
            client.verify()
