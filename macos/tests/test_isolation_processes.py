"""Synchronous synthetic process trees. All signals and system calls are simulated."""
import errno
import signal
import unittest
from unittest.mock import patch

from netguard import claude, procs
from test_claude_engine import APP, HELPER, MAIN, NATIVE, SHIPIT, UID, World, desktop_tree, row

OTHER = "/usr/bin/unrelated"
NODE = "/opt/homebrew/bin/node"
SCRIPT = "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"


class SnapshotTests(unittest.TestCase):
    def test_gate_observes_fresh_processes_without_signalling(self):
        w = World([row(45, 1, OTHER)])
        e = w.engine(claude_cleanup="off")
        self.assertTrue(e.isolation_clear())
        for path in (MAIN, HELPER, NATIVE, SHIPIT):
            w.rows[46] = row(46, 1, path)
            self.assertFalse(e.isolation_clear())
            self.assertEqual(e.status()["count"], 1)
            w.exit(46)
            self.assertTrue(e.isolation_clear())
        self.assertEqual(e.status()["count"], 0)
        self.assertFalse(w.signals)

    def test_gate_fails_closed_on_empty_failed_and_invalid_table(self):
        w = World([row(45, 1, OTHER)])
        e = w.engine()
        self.assertTrue(e.isolation_clear())
        for broken in [[], None, [{}]]:
            e.snapshot = lambda: broken
            self.assertFalse(e.isolation_clear())
            self.assertEqual(e.status()["checked_at"], 0)

        def failed():
            raise OSError("no snapshot")
        e.snapshot = failed
        self.assertFalse(e.isolation_clear())
        self.assertFalse(w.signals)

    def test_process_table_error_is_not_silent_success(self):
        with patch.object(procs, "_libproc") as lib:
            lib.return_value.proc_listallpids.return_value = 0
            with self.assertRaises(OSError):
                procs.snapshot()
        with self.assertRaises(OSError):
            procs.ps_snapshot(lambda _: type("Failure", (), {"returncode": 2})())
        with patch.object(procs, "_list_pids", return_value=[4]), patch.object(procs, "current", return_value=None):
            with self.assertRaises(OSError):
                procs.snapshot()

    def test_one_pass_handles_relaunch_and_reports_actual_survivors(self):
        w = World(desktop_tree() + [row(99, 1, OTHER)])
        e = w.engine(claude_cleanup="off")
        e.cleanup_step(UID)
        self.assertFalse(w.signals)
        w.exit(10)
        self.assertFalse(e.isolation_clear())

        def send(r, sig):
            rc = w.send(r, sig)
            if r["pid"] == 11 and r["start"] == (1011, 0):
                w.rows[11] = row(11, 1, MAIN, start=(5000, 0))
            return rc
        e.sender = send
        self.assertEqual(e.isolate_now(), 6)
        self.assertEqual(sorted(w.rows), [99])
        self.assertEqual(e.status()["count"], 0)
        self.assertEqual(e.isolation_failures, 0)
        self.assertTrue(e.isolation_clear())

    def test_successful_signal_is_not_proof_of_exit(self):
        w = World([row(10, 1, MAIN), row(99, 1, OTHER)])
        e = w.engine()
        e.sender = lambda r, sig: 0
        self.assertEqual(e.isolate_now(), 1)
        self.assertEqual(e.isolation_failures, 1)
        self.assertEqual(e.status()["count"], 1)
        self.assertFalse(e.isolation_clear())
        e.sender = w.send
        self.assertEqual(e.isolate_now(), 1)
        self.assertEqual(e.isolation_failures, 0)
        self.assertTrue(e.isolation_clear())

    def test_repeated_launcher_is_bounded_and_reported(self):
        w = World([row(10, 1, MAIN)])
        e = w.engine()

        def send(r, sig):
            w.send(r, sig)
            w.rows[10] = row(10, 1, MAIN, start=(r["start"][0] + 1, 0))
            return 0
        e.sender = send
        self.assertEqual(e.isolate_now(), 2)
        self.assertEqual(len(w.signals), 2)
        self.assertEqual(e.isolation_failures, 1)
        self.assertFalse(e.isolation_clear())


class IdentityTests(unittest.TestCase):
    def test_no_signal_with_ambiguous_identity(self):
        original = row(22, 1, MAIN)
        with patch.object(procs, "current") as current, patch.object(procs.os, "kill") as send:
            for start in [None, (0, 0), (1000, -1), (1000, 1000000)]:
                self.assertEqual(procs.signal_if_same(dict(original, start=start), signal.SIGKILL), errno.EAGAIN)
            for key, value in [("uid", 0), ("ruid", 0), ("pid", 33), ("path", OTHER), ("start", (5200, 0))]:
                current.return_value = dict(original, **{key: value})
                self.assertEqual(procs.signal_if_same(original, signal.SIGKILL), errno.ESRCH)
            send.assert_not_called()

    def test_reused_parent_pid_and_no_start_records_do_not_authorize_signals(self):
        w = World([row(20, 1, MAIN), row(19, 20, OTHER), dict(row(23, 1, HELPER), start=None)])
        e = w.engine()
        self.assertEqual(e.isolate_now(), 1)
        self.assertEqual(w.signals, [(20, signal.SIGKILL)])
        self.assertEqual(e.isolation_failures, 1)
        self.assertFalse(e.isolation_clear())

    def test_node_script_only_and_retry_unreadable_arguments(self):
        for argv in (["node", "/test/run.js", SCRIPT], ["node", "--eval", SCRIPT],
                     ["node", "-p", SCRIPT], ["node", "--require", SCRIPT, "/test/run.js"]):
            self.assertIsNone(claude.role(NODE, argv, [APP]))
        for argv in (["node", SCRIPT], ["node", "--trace-warnings", "-r", "package", SCRIPT]):
            self.assertEqual(claude.role(NODE, argv, [APP]), "cli")
        w = World([row(15, 1, NODE)])
        e = w.engine()
        self.assertFalse(e.classify()["entries"])
        w.args[15] = ["node", SCRIPT]
        self.assertEqual(e.isolate_now(), 1)

    def test_downloaded_app_outside_applications(self):
        main = "/Users/test/Downloads/Claude.app/Contents/MacOS/Claude"
        self.assertEqual(claude.role(main, [], [APP]), "main")
        self.assertIsNone(claude.role(main + "Monitor", [], [APP]))
        self.assertEqual(claude.role(HELPER.replace("/Applications", "/Volumes/Test"), [], [APP]), "helper")


class ContinuityTests(unittest.TestCase):
    def test_short_review_preserves_only_previously_seen_cli_until_full_verdict(self):
        w, engine = self.world([row(20, 1, NATIVE), row(21, 20, "/bin/tool")])
        engine.cleanup_step(UID)
        w.rows[22] = row(22, 1, NATIVE)
        self.assertEqual(engine.continuity_step(UID, reviewing=True), 1)
        self.assertEqual(set(w.rows), {20, 21, 99})
        self.assertEqual(engine.isolate_now(), 2)
        self.assertEqual(set(w.rows), {99})

    def test_short_review_never_adopts_reused_cli_pid(self):
        w, engine = self.world([row(20, 1, NATIVE)])
        engine.cleanup_step(UID)
        w.rows[20] = row(20, 1, NATIVE, start=(2000, 5))
        self.assertEqual(engine.continuity_step(UID, reviewing=True), 1)
        self.assertEqual(set(w.rows), {99})

    def world(self, rows=()):
        # Keep one independent process in the table. A totally empty OS
        # snapshot is an error, never evidence that Claude has gone away.
        w = World([row(99, 1, OTHER)] + list(rows))
        return w, w.engine(claude_cleanup="off")

    def test_existing_desktop_only_pending_and_full_isolation_wins(self):
        w, e = self.world(desktop_tree() + [row(20, 1, NATIVE), row(21, 20, "/bin/tool"),
                                            row(24, 1, SHIPIT), row(25, 1, HELPER)])
        e.cleanup_step(UID)
        self.assertFalse(w.signals)
        self.assertEqual(e.continuity_step(UID), 4)
        self.assertEqual(set(w.rows), {10, 11, 12, 13, 14, 15, 99})
        self.assertFalse(e.isolation_failures)
        self.assertTrue(e.status()["main_running"])
        w.rows[41] = row(41, 10, HELPER)
        w.rows[42] = row(42, 41, NATIVE)
        w.rows[43] = row(43, 42, "/bin/tool")
        w.rows[44] = row(44, 10, MAIN)
        w.rows[45] = row(45, 44, HELPER)
        self.assertEqual(e.continuity_step(UID), 2)
        self.assertIn(43, w.rows)
        self.assertNotIn(44, w.rows)
        self.assertNotIn(45, w.rows)
        self.assertEqual(e.isolate_now(), 9)
        self.assertEqual(list(w.rows), [99])
        self.assertTrue(e.isolation_clear())

    def test_same_pid_replacement_and_orphans_are_not_an_existing_session(self):
        w, e = self.world(desktop_tree())
        e.cleanup_step(UID)
        self.assertEqual(e.continuity_step(UID), 0)
        w.exit(10)
        w.rows[10] = row(10, 1, MAIN, start=(4000, 0))
        self.assertEqual(e.continuity_step(UID), 6)
        self.assertEqual(list(w.rows), [99])
        w.rows[10] = row(10, 1, MAIN)
        self.assertEqual(e.continuity_step(UID), 1)
        self.assertEqual(e.status()["count"], 0)

    def test_relaunch_between_normal_and_first_pending_scan(self):
        w, e = self.world([row(10, 1, MAIN)])
        e.cleanup_step(UID)
        w.exit(10)
        w.rows[22] = row(22, 1, MAIN)
        self.assertEqual(e.continuity_step(UID), 1)
        self.assertNotIn(22, w.rows)

    def test_empty_boundary_stays_empty_until_normal_operation(self):
        w, e = self.world()
        self.assertEqual(e.continuity_step(UID), 0)
        w.rows[18] = row(18, 1, MAIN)
        self.assertEqual(e.continuity_step(UID), 1)
        w.rows[19] = row(19, 1, MAIN)
        e.cleanup_step(UID)
        self.assertEqual(e.continuity_step(UID), 0)
        self.assertIn(19, w.rows)

    def test_empty_normal_scan_is_distinct_from_cold_start(self):
        w, e = self.world()
        e.cleanup_step(UID)
        w.rows[19] = row(19, 1, MAIN)
        self.assertEqual(e.continuity_step(UID), 1)
        self.assertNotIn(19, w.rows)
        e.reset_continuity()
        w.rows[20] = row(20, 1, MAIN)
        self.assertEqual(e.continuity_step(UID), 0)

    def test_lost_session_and_unavailable_identity_are_reported(self):
        w, e = self.world([row(10, 1, MAIN)])
        self.assertEqual(e.continuity_step(UID), 0)
        for uid in (0, None):
            with self.assertRaises(OSError):
                e.continuity_step(uid)
            self.assertEqual(e.status()["checked_at"], 0)
            self.assertEqual(e.isolation_failures, 1)
        self.assertFalse(w.signals)
        self.assertEqual(e.continuity_step(UID), 0)
        self.assertFalse(e.isolation_failures)
        w.rows[30] = dict(row(30, 1, NATIVE), start=None)
        self.assertEqual(e.continuity_step(UID), 0)
        self.assertEqual(e.isolation_failures, 1)
        self.assertFalse(w.signals)
        e.snapshot = lambda: []
        with self.assertRaises(OSError):
            e.continuity_step(UID)
        self.assertEqual(e.status()["checked_at"], 0)
