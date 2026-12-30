"""Only synthetic tables and disposable process identities. No live syscalls."""
from contextlib import nullcontext
import ctypes
import errno
import signal
import struct
import unittest
from unittest.mock import Mock, patch

from netguard import held_sockets as hs


def packet(kind=1, proto=6, family=2, variant=2, state=4, flags=0, queued=0,
           pending=0, incomplete=0, remote_port=0):
    data = bytearray(792)
    struct.pack_into("=iii", data, 176, kind, proto, family)
    struct.pack_into("=HHH", data, 192, flags, pending, incomplete)
    struct.pack_into("=I", data, 232, queued)
    struct.pack_into("=i", data, 256, variant)
    struct.pack_into("=i", data, 264, remote_port)
    struct.pack_into("=i", data, 344, state)
    return data


class SocketTests(unittest.TestCase):
    @patch.object(hs.procs, "_libproc")
    def test_recycled_worker_can_be_a_zombie_while_parent_is_stopped(self, lib):
        def inspect(pid, flavor, arg, pointer, size):
            self.assertEqual((flavor, arg), (hs.procs.PROC_PIDTBSDINFO, 1))
            info = ctypes.cast(pointer, ctypes.POINTER(hs.procs._BSDInfo)).contents
            info.pid, info.status, info.start_tvsec = pid, hs.procs.SZOMB, 123
            return size
        lib.return_value.proc_pidinfo.side_effect = inspect
        self.assertTrue(hs._gone({"pid": 300, "start": (123, 0)}))

    def test_tcp_half_close_syn_and_incomplete_are_still_unsafe(self):
        for family in (2, 30):
            for state in (2, 3, 4, 5, 6, 11, -1):
                self.assertTrue(hs._active(packet(family=family, state=state)))
        for props in (dict(queued=1), dict(pending=1), dict(incomplete=1), dict(flags=2), dict(flags=4)):
            self.assertTrue(hs._active(packet(state=1, **props)))

    def test_ipc_empty_listener_and_dead_reset(self):
        self.assertFalse(hs._active(packet(family=1, flags=2, queued=18)))
        self.assertFalse(hs._active(packet(state=1)))
        self.assertFalse(hs._active(packet(state=0)))
        self.assertFalse(hs._active(packet(variant=1, flags=0x2030)))
        self.assertTrue(hs._active(packet(variant=1, flags=0x2030, queued=1)))
        self.assertTrue(hs._active(packet(variant=1, flags=0x10)))

    def test_udp_connected_and_unknown_protocol(self):
        udp = dict(kind=2, proto=17, variant=1)
        self.assertFalse(hs._active(packet(**udp)))
        self.assertTrue(hs._active(packet(flags=2, **udp)))
        self.assertTrue(hs._active(packet(family=30, remote_port=123, **udp)))
        self.assertTrue(hs._active(packet(kind=3, proto=1, variant=0)))
        for invalid in (b"", packet(family=0), packet()[:-1]):
            with self.assertRaises(hs.Error):
                hs._active(invalid)

    @patch.object(hs.procs, "_libproc")
    def test_fd_capacity_retries_and_ignores_non_sockets(self, lib):
        def fds(pid, flavor, arg, buf, size):
            data = hs.FD.pack(1, 1) * 128 + hs.FD.pack(251, 2)
            copied = min(size, len(data))
            ctypes.memmove(buf, data, copied)
            return copied

        def info(pid, fd, flavor, buf, size):
            self.assertEqual((pid, fd, flavor, size), (20, 251, 3, 792))
            ctypes.memmove(buf, bytes(packet()), size)
            return size
        lib.return_value.proc_pidinfo.side_effect = fds
        lib.return_value.proc_pidfdinfo.side_effect = info
        self.assertTrue(hs._sockets(20))
        self.assertEqual(lib.return_value.proc_pidinfo.call_count, 2)
        self.assertEqual(lib.return_value.proc_pidfdinfo.call_count, 1)

    @patch.object(hs.procs, "_libproc")
    def test_short_or_ambiguous_libproc_results_are_errors(self, lib):
        def fd(pid, flavor, arg, buf, size):
            ctypes.memmove(buf, hs.FD.pack(21, 2), hs.FD.size)
            return hs.FD.size

        def denied(*args):
            ctypes.set_errno(errno.EACCES)
            return 0
        kernel = lib.return_value
        for value in [-1, 3, 9999]:
            kernel.proc_pidinfo.return_value = value
            with self.assertRaises(hs.Error):
                hs._sockets(20)
        kernel.proc_pidinfo.side_effect = denied
        with self.assertRaises(hs.Error):
            hs._sockets(20)
        kernel.proc_pidinfo.side_effect = fd
        kernel.proc_pidfdinfo.return_value = 791
        with self.assertRaises(hs.Error):
            hs._sockets(20)


class PrepareTests(unittest.TestCase):
    def setUp(self):
        def install(obj, key, **kw):
            patcher = patch.object(obj, key, **kw)
            self.addCleanup(patcher.stop)
            return patcher.start()

        self.bundle = "/Applications/Claude.app"
        self.main = dict(pid=10, path=self.bundle + "/Contents/MacOS/Claude",
                         uid=501, ruid=501, origin="desktop", start=(20, 4))
        self.worker = dict(self.main, pid=11, path=self.bundle + hs.HELPER)
        self.held = {10: self.main, 11: self.worker}
        self.manager = Mock()
        self.manager.pending.return_value = True
        self.engine = self.manager.engine
        self.engine.sender.return_value = 0
        self.engine.roots.return_value = [self.bundle]
        self.flags = [self.worker["path"], "--type=utility",
                      "--utility-sub-type=network.mojom.NetworkService"]
        self.engine.args_of.return_value = self.flags
        self.context = install(hs.freeze, "_locked", return_value=nullcontext())
        self.maintenance = install(hs.freeze, "_maintenance", return_value=False)
        self.read = install(hs.freeze, "_read", return_value=(self.held, False))
        self.journals = []
        self.save = install(hs.freeze, "_save", side_effect=lambda rows, changing=False:
                            self.journals.append((set(rows), changing)))
        self.stopped = install(hs.procs, "stopped_if_same", return_value=True)
        # Synthetic PIDs must never be looked up on the host. A simulated
        # wake stays a veto unless the fake kernel separately proves death.
        self.exited = install(hs.procs, "exited_while_held", return_value=False)
        self.current = install(hs.procs, "current", return_value=dict(self.worker, ppid=10))
        self.sockets = install(hs, "_sockets", side_effect=lambda pid: pid == 11)
        self.gone = install(hs, "_gone", return_value=True)
        self.clock = install(hs, "time")
        self.clock.monotonic.side_effect = range(100)

    def test_no_journal_no_scan(self):
        self.manager.pending.return_value = False
        self.assertEqual(hs.prepare(self.manager), 0)
        self.context.assert_not_called()
        self.sockets.assert_not_called()

    def test_recycle_only_verified_network_service(self):
        self.assertEqual(hs.prepare(self.manager), 1)
        self.engine.sender.assert_called_once_with(self.worker, signal.SIGKILL)
        self.assertEqual(self.journals, [({10, 11}, True), ({10}, False)])

    def test_other_active_client_prevents_recycling_and_resume(self):
        self.sockets.side_effect = lambda _: True
        with self.assertRaises(hs.Error):
            hs.prepare(self.manager)
        self.engine.sender.assert_not_called()
        self.save.assert_not_called()

    def test_wrong_flags_parent_or_uid_refuse_worker(self):
        for flags in (self.flags[:2], self.flags + ["--type=renderer"]):
            self.engine.args_of.return_value = flags
            with self.assertRaises(hs.Error):
                hs.prepare(self.manager)
        self.engine.args_of.return_value = self.flags
        self.current.return_value["ppid"] = 12
        with self.assertRaises(hs.Error):
            hs.prepare(self.manager)
        self.current.return_value["ppid"] = 10
        self.worker["uid"] = 502
        with self.assertRaises(hs.Error):
            hs.prepare(self.manager)
        self.engine.sender.assert_not_called()

    def test_stale_or_unconfirmed_identity_cannot_be_recycled(self):
        self.stopped.side_effect = [True, True, True, True, True, False]
        with self.assertRaises(hs.Error):
            hs.prepare(self.manager)
        self.engine.sender.assert_not_called()
        self.assertEqual(self.journals, [({10, 11}, True)])

    def test_incomplete_kill_never_forgets_worker(self):
        self.gone.return_value = False
        with self.assertRaises(hs.Waiting) as pending:
            hs.prepare(self.manager)
        self.assertEqual(pending.exception.code, "worker")
        self.assertEqual(self.journals, [({10, 11}, True), ({10, 11}, False)])
        self.assertEqual(set(self.held), {10, 11})
        self.engine.sender.assert_called_once_with(self.worker, signal.SIGKILL)

    def test_interrupted_journal_and_maintenance(self):
        self.maintenance.return_value = True
        with self.assertRaises(hs.Error):
            hs.prepare(self.manager)
        self.maintenance.return_value = False
        self.read.return_value = (self.held, True)
        with self.assertRaises(hs.Error):
            hs.prepare(self.manager)
        self.sockets.assert_not_called()

    def test_preflight_keeps_live_connections_isolated_without_side_effects(self):
        self.held[10]["origin"] = "cli"
        self.sockets.side_effect = lambda pid: pid == 10
        with self.assertRaises(hs.Waiting) as busy:
            hs.before_release(self.manager, seconds=0)
        self.assertEqual(busy.exception.code, "cli")
        self.engine.sender.assert_not_called()
        self.save.assert_not_called()

    def test_incomplete_descriptor_read_never_authorizes_even_when_stopped(self):
        self.sockets.side_effect = OSError("sensitive detail")
        with self.assertRaises(hs.Waiting) as pending:
            hs.prepare(self.manager)
        self.assertEqual(pending.exception.code, "unreadable")
        self.assertNotIn("sensitive detail", str(pending.exception))
        self.engine.sender.assert_not_called()

    def test_scan_does_not_block_watchdog_or_accept_changed_journal(self):
        from contextlib import contextmanager
        active = []

        @contextmanager
        def enter(_):
            active.append(1)
            try:
                yield
            finally:
                active.pop()

        def sockets(_):
            self.assertFalse(active)
            return False
        self.context.side_effect = enter
        self.sockets.side_effect = sockets
        self.read.side_effect = [(self.held, False), ({10: self.main}, False)]
        with self.assertRaises(hs.Waiting):
            hs.before_release(self.manager, seconds=0)
        self.engine.sender.assert_not_called()

    def test_live_socket_cannot_hide_a_changed_process(self):
        self.sockets.side_effect = lambda _: True
        self.stopped.side_effect = [True, True, False]
        with self.assertRaises(hs.Error) as error:
            hs.prepare(self.manager)
        self.assertNotIsInstance(error.exception, hs.Waiting)

    def test_terminal_confirmation_after_live_read_skips_only_the_dead_helper(self):
        self.stopped.side_effect = [True, True, False]
        self.exited.side_effect = lambda row: row is self.worker
        self.assertEqual(hs.prepare(self.manager), 0)
        self.exited.assert_called_once_with(self.worker)
        self.sockets.assert_called_once_with(10)
        self.engine.sender.assert_not_called()
        self.save.assert_not_called()

    def test_relay_reset_before_timeout_preserves_cli(self):
        self.held.pop(11)
        self.main.update(origin="cli", path="/tmp/fixture/claude")
        self.sockets.side_effect = [True, False]
        self.clock.monotonic.side_effect = [0., .2]
        self.assertEqual(hs.prepare(self.manager), 0)
        self.clock.sleep.assert_called_once_with(.025)
        self.engine.sender.assert_not_called()
        self.save.assert_not_called()
