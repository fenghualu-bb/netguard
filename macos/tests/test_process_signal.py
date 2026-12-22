"""Synthetic identities only. Never read a process or send a real signal."""
import errno
import signal
import unittest
from unittest.mock import call, patch

from fakes import make_service
from netguard import claude, procs, state


ROW = dict(pid=7311, start=(1700000000, 123456), uid=501, ruid=501, ppid=7001, gid=20,
           path="/Applications/Claude.app/Contents/MacOS/Claude")


class MatchBeforeSignal(unittest.TestCase):
    def setUp(self):
        current = patch.object(procs, "current", return_value=dict(ROW))
        self.current = current.start()
        self.addCleanup(current.stop)
        sender = patch.object(procs.os, "kill")
        self.signal = sender.start()
        self.addCleanup(sender.stop)
        own = patch.object(procs.os, "getpid", return_value=7111)
        own.start()
        self.addCleanup(own.stop)

    def test_no_signal_from_ps_or_short_kernel_row(self):
        for start in (None, (), (0, 0), (1, -1), (1, True), (1, 1_000_000), (1,), "unknown"):
            with self.subTest(start=start):
                result = procs.signal_if_same(dict(ROW, start=start), signal.SIGKILL)
                self.assertEqual(result, errno.EAGAIN)
        self.current.assert_not_called()
        self.signal.assert_not_called()

    def test_identity_must_still_be_complete_and_owned(self):
        for changes in (dict(start=None), dict(uid=502), dict(ruid=502), dict(pid=8001), dict(uid=True),
                        dict(ruid=None), dict(path="/Applications/Another.app/Contents/MacOS/Another")):
            with self.subTest(changes=changes):
                self.current.return_value = dict(ROW, **changes)
                self.assertEqual(procs.signal_if_same(ROW, signal.SIGKILL), errno.EAGAIN)
        self.signal.assert_not_called()

    def test_same_path_and_pid_with_new_start_is_not_the_old_process(self):
        self.current.return_value = dict(ROW, start=(ROW["start"][0], 123457))
        self.assertEqual(procs.signal_if_same(ROW, signal.SIGTERM), errno.ESRCH)
        self.signal.assert_not_called()

    def test_unreadable_identity_is_not_assumed_gone(self):
        self.current.return_value = None
        self.signal.side_effect = [None, PermissionError(), ProcessLookupError()]
        for expected in (errno.EAGAIN, errno.EPERM, errno.ESRCH):
            self.assertEqual(procs.signal_if_same(ROW, signal.SIGKILL), expected)
        self.assertEqual(self.signal.call_args_list, [call(ROW["pid"], 0)] * 3)

    def test_reparenting_does_not_drop_the_same_helper(self):
        self.current.return_value = dict(ROW, ppid=1)
        self.assertEqual(procs.signal_if_same(ROW, signal.SIGTERM), 0)
        self.signal.assert_called_once_with(ROW["pid"], signal.SIGTERM)

    def test_own_reserved_or_invalid_identifiers_are_never_targets(self):
        for pid in (None, "123", 7111, True, 0, 1, -1, -2, 2**31):
            with self.subTest(pid=pid):
                self.assertEqual(procs.signal_if_same(dict(ROW, pid=pid), signal.SIGTERM), errno.EINVAL)
        self.current.assert_not_called()
        self.signal.assert_not_called()

    def test_degraded_process_evidence_keeps_pf_and_manual_restriction(self):
        svc, pf, probes, _, _, _ = make_service(self)
        svc.enable(out=lambda *_: None)
        svc.tick()
        probes.egress_ip = "192.0.2.33"
        rows = [dict(ROW, start=None)]
        svc.engine = claude.Engine(svc.cfg, snapshot=lambda: rows, roots=lambda: ["/Applications/Claude.app"])
        svc._killer = None
        svc.tick()
        self.signal.assert_not_called()
        self.assertEqual(svc.engine.isolation_failures, 1)
        self.assertTrue(svc._process_error)
        self.assertTrue(pf.table)
        self.assertEqual(svc.write_status()["phase"], "degraded")
        rows[:] = [dict(ROW)]
        self.assertEqual(svc.enforce_isolation(), 1)
        self.signal.assert_called_once_with(ROW["pid"], signal.SIGKILL)
        current, guard, grant = state.read_with_grant()
        self.assertTrue(current["claude_block"] and guard["lockdown"] and guard["manual_required"])
        self.assertIsNone(grant)
        self.assertIsNone(svc._process_error)
