"""Synthetic control channels, descriptors and clocks. No processes or networking."""
import socket
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from netguard import launcher, port_keeper as keeper
from netguard.launch_gate import Refused


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.ports = keeper.Custody()
        self.relay = mock.Mock(port=49152)
        self.relay.listener.fileno.return_value = 11
        self.relay._v6.fileno.return_value = 12
        self.spawn = mock.Mock()
        self.child = self.spawn.return_value
        self.child.pid = 42
        self.child.poll.return_value = None
        self.waiting, self.watch = mock.Mock(), mock.MagicMock()
        self.waiting.recv.return_value = b"W"
        self.watch.recv.return_value = b"K"
        self.right = mock.MagicMock()
        self.right.fileno.return_value = 13
        self.notify = mock.MagicMock()
        pairs = [(self.waiting, self.right), (self.watch, self.notify)]
        self.patch(keeper.socket, "socketpair", side_effect=pairs)
        self.holder = self.patch(keeper.subprocess, "Popen")
        self.holder.return_value.poll.return_value = None
        self.cmd = launcher.sandbox(self.relay.port) + ["/fixture", "argument"]

    def patch(self, obj, name, **kwargs):
        p = mock.patch.object(obj, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def arm(self):
        self.ports.arm(self.relay, self.cmd, {"FIXTURE": "private"}, self.spawn, 1005)

    def test_separate_rights_and_only_one_commit(self):
        self.arm()
        self.waiting.sendall.assert_not_called()
        args, child = self.spawn.call_args
        self.assertEqual(args[0][-len(self.cmd):], self.cmd)
        self.assertEqual(child["pass_fds"], (13,))
        self.assertTrue(child["close_fds"])
        args, holder = self.holder.call_args
        self.assertEqual(args[0][-5:], ["keep", "42", "49152", "11", "12"])
        self.assertNotIn("argument", args[0])
        self.assertEqual(holder["pass_fds"], (11, 12))
        self.assertEqual(holder["env"], {"PATH": "/usr/bin:/bin"})
        self.assertTrue(holder["close_fds"] and holder["start_new_session"])
        self.assertIs(holder["stdin"], self.notify)
        self.assertIs(self.ports.start(), self.child)
        with self.assertRaises(RuntimeError):
            self.ports.start()
        with self.assertRaises(RuntimeError):
            self.arm()
        self.waiting.sendall.assert_called_once_with(b"G")
        self.assertTrue(self.ports.started)

    def test_missing_child_ack_never_starts_keeper_or_exec(self):
        self.waiting.recv.return_value = b""
        with self.assertRaises(RuntimeError):
            self.arm()
        self.ports.close()
        self.holder.assert_not_called()
        self.waiting.sendall.assert_not_called()
        self.waiting.close.assert_called_once_with()

    def test_no_commit_if_descriptor_is_a_standard_stream(self):
        self.relay._v6.fileno.return_value = 1
        with self.assertRaises(RuntimeError):
            self.arm()
        self.holder.assert_not_called()
        self.waiting.sendall.assert_not_called()

    def test_no_commit_after_invalid_keeper_reply_or_guard_death(self):
        self.watch.recv.return_value = b"KK"
        with self.assertRaises(RuntimeError):
            self.arm()
        with self.assertRaises(RuntimeError):
            self.ports.start()
        self.waiting.sendall.assert_not_called()

    def test_no_retry_if_keeper_disappears_after_arming(self):
        self.arm()
        self.holder.return_value.poll.return_value = -9
        with self.assertRaises(RuntimeError):
            self.ports.start()
        self.holder.return_value.poll.return_value = None
        with self.assertRaises(RuntimeError):
            self.ports.start()
        self.waiting.sendall.assert_not_called()

    def test_no_cleanup_signal_to_holder_until_target_reaped(self):
        self.arm()
        process = self.holder.return_value
        process.wait.side_effect = [subprocess.TimeoutExpired([], 2), 0]
        self.ports.close()
        process.wait.assert_not_called()
        process.kill.assert_not_called()
        self.child.poll.return_value = 0
        self.ports.close()
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_args_list, [mock.call(timeout=2), mock.call()])

    def test_child_checks_original_wall_deadline_and_its_own_elapsed_time(self):
        first = (100, 1000)
        self.assertTrue(keeper._fresh(first, (100.3, 1000.3), 1005))
        for mono, wall, deadline in [(100, 1000, 1000), (100, 1000, 1006), (100.1, 1001, 1005),
                                      (105, 1005, 1005), (100, 999.9, 1005), (99.9, 1000, 1005),
                                      (100, 1000, float("inf")), (float("nan"), 1000, 1005)]:
            with self.subTest(values=(mono, wall, deadline)):
                self.assertFalse(keeper._fresh(first, (mono, wall), deadline))

    def test_waiting_exec_rejects_eof_late_parent_loss_and_wrong_command(self):
        sock = self.patch(keeper.socket, "socket").return_value.__enter__.return_value
        sock.family = socket.AF_UNIX
        execute = self.patch(keeper.os, "execv")
        owner = self.patch(keeper.os, "getppid")
        clock = self.patch(keeper, "time")
        self.patch(keeper, "signal")
        for mode in ("eof", "bad", "parent", "late", "wrong", "ok"):
            execute.reset_mock()
            clock.monotonic.side_effect = [3, 8 if mode == "late" else 4]
            clock.time.side_effect = [1000, 1005 if mode == "late" else 1001]
            owner.side_effect = [42, 1 if mode == "parent" else 42]
            sock.recv.return_value = {"eof": b"", "bad": b"GG"}.get(mode, b"G")
            command = ["/fixture"] if mode == "wrong" else self.cmd
            with self.subTest(mode=mode):
                if mode == "ok":
                    keeper._wait(42, 14, 1005, command)
                    execute.assert_called_once_with(launcher.SANDBOX, self.cmd)
                else:
                    with self.assertRaises(RuntimeError):
                        keeper._wait(42, 14, 1005, command)
                    execute.assert_not_called()

    def test_supervisor_interrupts_streams_before_waiting_for_missing_keeper(self):
        self.arm()
        gate = mock.Mock()
        self.holder.return_value.poll.side_effect = [None, -9]
        events = []
        self.relay.withdraw.side_effect = lambda: events.append("cut")
        self.child.terminate.side_effect = lambda: events.append("term")

        def wait(timeout=None):
            if timeout == .25:
                events.append("check")
                raise subprocess.TimeoutExpired([], timeout)
            self.child.poll.return_value = -15

        self.child.wait.side_effect = wait
        with mock.patch.object(launcher.tunnel, "Relay", return_value=self.relay), \
                mock.patch.object(launcher.port_keeper, "Custody", return_value=self.ports), \
                mock.patch.object(launcher, "signal"), mock.patch.object(launcher, "threading"), \
                mock.patch("builtins.print"), self.assertRaisesRegex(Refused, "意外退出"):
            launcher.supervise(gate, Path("/fixture"), [], mock.Mock())
        self.assertEqual(events, ["cut", "check", "cut", "term"])
        self.relay.close.assert_called_once_with()
        gate.verify.assert_not_called()

    def test_ack_requires_both_bound_addresses_and_exit_registration(self):
        api = self.patch(keeper, "select")
        api.KQ_FILTER_PROC, api.KQ_EV_ADD, api.KQ_EV_ONESHOT = -5, 1, 16
        api.KQ_EV_ERROR, api.KQ_NOTE_EXIT = 0x4000, 0x80000000
        # Darwin's system Python has close() but no context-manager protocol.
        queue = mock.Mock(spec_set=["control", "close"])
        api.kqueue.return_value = queue
        factory = self.patch(keeper.socket, "socket")
        self.patch(keeper.os, "getpid", return_value=43)
        result = mock.Mock(ident=42, filter=-5, flags=0, fflags=api.KQ_NOTE_EXIT)
        for mode in ("missing", "alias", "registration", "exit-error", "ok"):
            v4, v6, ack = mock.MagicMock(), mock.MagicMock(), mock.MagicMock()
            for sock in (v4, v6, ack):
                sock.__enter__.return_value = sock
                sock.type = socket.SOCK_STREAM
            v4.family, v6.family, ack.family = socket.AF_INET, socket.AF_INET6, socket.AF_UNIX
            v4.getsockname.return_value = ("127.0.0.1", 49152)
            v6.getsockname.return_value = ("::1", 49151 if mode == "alias" else 49152)
            v6.getsockopt.return_value = int(mode != "missing")
            factory.side_effect = [v4, v6, ack]
            queue.reset_mock()
            queue.control.side_effect = [[result] if mode == "registration" else [],
                                         [] if mode == "exit-error" else [result]]
            with self.subTest(mode=mode):
                if mode == "ok":
                    keeper._keep(42, 49152, 11, 12)
                    api.kevent.assert_called_with(42, filter=-5, flags=17, fflags=api.KQ_NOTE_EXIT)
                else:
                    with self.assertRaises(RuntimeError):
                        keeper._keep(42, 49152, 11, 12)
                if mode in ("ok", "exit-error"):
                    ack.sendall.assert_called_once_with(b"K")
                else:
                    ack.sendall.assert_not_called()
                queue.close.assert_called_once_with()
                for sock in (v4, v6):
                    sock.accept.assert_not_called()
                    sock.recv.assert_not_called()
                    sock.sendall.assert_not_called()
