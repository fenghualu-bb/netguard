"""Root journal and signal tests. The kernel table and all signals are fake."""
import ctypes
import errno
import json
import os
from pathlib import Path
import signal
import unittest
from unittest.mock import patch

from fakes import use_temp_root
from netguard import claude, config, freeze, procs


MAIN = "/Applications/Claude.app/Contents/MacOS/Claude"
CLI = "/usr/local/bin/claude"
WEB = "/Applications/Browser.app/Contents/MacOS/Browser"


def row(pid, path, parent=1, uid=501, stopped=False):
    return dict(pid=pid, uid=uid, ruid=uid, ppid=parent, path=path, gid=20, start=(1700000000, pid),
                stopped=stopped, traced=False)


class TemporaryHold(unittest.TestCase):
    def setUp(self):
        self.base = Path(use_temp_root(self))
        self.path = self.base / "claude-held.json"
        self.rows = {x["pid"]: x for x in (row(10, MAIN), row(11, CLI), row(12, "/bin/zsh", 10),
                                         row(13, WEB), row(14, "/usr/bin/python3", 11),
                                         row(15, "/Applications/NetGuard.app/Contents/MacOS/NetGuard", 10),
                                         row(16, "/bin/zsh", 10, uid=502))}
        self.signals = []
        self.boot = self._patch(freeze, "_boot", return_value="00000000-1111-2222-3333-444444444444")
        self._patch(procs.os, "getpid", return_value=77777)
        self._patch(procs, "current", side_effect=lambda pid, **_: self.rows.get(pid))
        self.kill = self._patch(procs.os, "kill", side_effect=self._kill)
        self.restart()

    def _patch(self, obj, name, **kwargs):
        p = patch.object(obj, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def _kill(self, pid, sig):
        if pid not in self.rows:
            raise ProcessLookupError()
        if not sig:
            return
        self.signals.append((pid, sig))
        if sig == signal.SIGKILL:
            self.rows.pop(pid)
        else:
            self.rows[pid]["stopped"] = sig == signal.SIGSTOP

    def restart(self):
        self.engine = claude.Engine(config.validate({}), snapshot=lambda: list(self.rows.values()),
                                    args_of=lambda *_: [], roots=lambda: ["/Applications/Claude.app"])
        self.h = freeze.Hold(self.engine)

    def test_repeated_pause_restart_reparent_and_resume_preserve_browser(self):
        self.assertEqual(self.h.hold(), 4)
        self.assertEqual(self.h.count(), 4)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.h.pending())
        self.restart()
        self.rows[12]["ppid"] = 1
        self.assertEqual(self.h.hold(), 4)
        self.assertEqual(self.h.resume(lambda: True), 4)
        self.assertFalse(self.h.pending())
        self.assertEqual(self.h.resume(lambda: False), 0)
        self.assertEqual(self.signals, [(p, s) for s in (signal.SIGSTOP, signal.SIGCONT)
                                        for p in (10, 11, 12, 14)])

    def test_user_suspended_and_unrelated_targets_are_not_resumed(self):
        self.rows[10]["stopped"] = True
        self.rows[14]["stopped"] = True
        self.assertEqual(self.h.hold(), 4)
        self.assertEqual(self.h.count(), 2)
        self.restart()
        self.assertEqual(self.h.resume(lambda: True), 2)
        self.assertTrue(all(self.rows[i]["stopped"] for i in (10, 14)))
        self.assertEqual({p for p, _ in self.signals}, {11, 12})

    def test_reject_late_preexisting_stop_before_signal(self):
        old = self.engine.sender

        def interleaved(target, sig):
            if target["pid"] == 10:
                self.rows[10]["stopped"] = True
            return old(target, sig)

        self.engine.sender = interleaved
        self.assertEqual(self.h.hold(), 4)
        self.assertEqual(self.h.resume(lambda: True), 3)
        self.assertTrue(self.rows[10]["stopped"])
        self.assertNotIn(10, {p for p, _ in self.signals})

    def test_fork_before_stop_and_later_relaunch(self):
        def fork(pid, sig):
            if pid == 10 and sig == signal.SIGSTOP:
                self.rows[21] = row(21, "/bin/zsh", 10)
            self._kill(pid, sig)

        self.kill.side_effect = fork
        self.assertEqual(self.h.hold(), 5)
        self.rows[22] = row(22, CLI)
        self.assertEqual(self.h.hold(), 6)
        self.assertEqual(self.h.resume(lambda: True), 6)
        self.assertEqual({p for p, _ in self.signals}, {10, 11, 12, 14, 21, 22})

    def test_strict_authorization_and_reboot(self):
        self.h.hold()
        for value in (False, 1, {}, "yes", None):
            with self.assertRaises(freeze.Error):
                self.h.resume(lambda: value)
        self.assertTrue(self.h.pending())
        self.boot.return_value = "11111111-1111-2222-3333-444444444444"
        self.assertEqual(self.h.resume(lambda: True), 0)
        self.assertFalse(self.h.pending())
        self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))

    def test_reused_pid_and_disappeared_targets_ignored(self):
        self.h.hold()
        self.rows[10]["start"] = (1700000001, 10)
        self.rows.pop(12)
        self.assertEqual(self.h.resume(lambda: True), 2)
        self.assertTrue(self.rows[10]["stopped"])
        self.assertFalse(self.h.pending())

    def _unreadable_child(self):
        self.h.hold()
        self._patch(procs, "current", side_effect=lambda pid, **_: None if pid == 12 else self.rows.get(pid))
        call = self._patch(procs, "_libproc").return_value.proc_pidinfo
        zombie = procs._BSDInfo(status=procs.SZOMB, pid=12, uid=501, ruid=501,
                                start_tvsec=1700000000, start_tvusec=12)

        def lookup(pid, flavor, arg, buf, size):
            self.assertEqual((pid, flavor, arg, size), (12, procs.PROC_PIDTBSDINFO, 1, ctypes.sizeof(zombie)))
            ctypes.memmove(buf, ctypes.byref(zombie), size)
            return size

        call.side_effect = lookup
        return call, zombie

    def test_stopped_parent_resumes_without_signalling_unreaped_child(self):
        call, _ = self._unreadable_child()
        self.assertTrue(self.rows[10]["stopped"])
        self.assertEqual(procs.signal_if_same(self.rows[12], signal.SIGKILL), errno.EAGAIN)
        call.assert_not_called()
        self.assertEqual(procs.signal_if_same(self.rows[12], signal.SIGSTOP), errno.ESRCH)
        self.assertEqual(procs.signal_if_same(self.rows[12], signal.SIGCONT), errno.ESRCH)
        self.assertEqual(self.h.resume(lambda: True), 3)
        self.assertFalse(self.h.pending())
        self.assertEqual([p for p, sig in self.signals if sig == signal.SIGCONT], [10, 11, 14])
        self.assertEqual(call.call_count, 3)

    def test_helper_between_live_and_zombie_never_receives_cont(self):
        call, _ = self._unreadable_child()
        lookup = call.side_effect
        def delayed(*args):
            return 0 if call.call_count < 3 else lookup(*args)
        call.side_effect = delayed
        self.assertEqual(self.h.resume(lambda: True), 3)
        self.assertEqual(call.call_count, 3)
        self.assertEqual([p for p, sig in self.signals if sig == signal.SIGCONT], [10, 11, 14])

    def test_run_before_zombie_does_not_send_cont_to_exiting_worker(self):
        call, info = self._unreadable_child()
        self._patch(procs, "current", side_effect=lambda pid, **_: self.rows.get(pid))
        self.rows[12]["stopped"] = False
        lookup = call.side_effect

        def run_before_death(*args):
            info.status = procs.SZOMB if call.call_count >= 4 else 2
            info.flags = procs.PROC_FLAG_INEXIT if call.call_count > 1 else 0
            return lookup(*args)

        call.side_effect = run_before_death
        with patch.object(procs.time, "monotonic", return_value=3.0):
            self.assertEqual(self.h.resume(lambda: True), 3)
        self.assertEqual(call.call_count, 4)
        self.assertEqual([p for p, sig in self.signals if sig == signal.SIGCONT], [10, 11, 14])
        self.assertFalse(self.h.pending())

    def test_fast_kernel_reads_do_not_shorten_the_existing_exit_check(self):
        call, info = self._unreadable_child()
        self._patch(procs, "current", side_effect=lambda pid, **_: self.rows.get(pid))
        self.rows[12]["stopped"] = False
        lookup = call.side_effect

        def delayed(*args):
            info.status = procs.SZOMB if call.call_count == 194 else procs.SRUN
            info.flags = procs.PROC_FLAG_INEXIT if call.call_count == 193 else 0
            return lookup(*args)

        call.side_effect = delayed
        with patch.object(procs.time, "monotonic", return_value=3.0):
            self.assertEqual(self.h.resume(lambda: True), 3)
        self.assertEqual(call.call_count, 194)
        self.assertEqual([p for p, sig in self.signals if sig == signal.SIGCONT], [10, 11, 14])

    def test_yield_never_resets_deadline_or_proves_worker_death(self):
        call, info = self._unreadable_child()
        lookup = call.side_effect
        for phase in (procs.SRUN, procs.SSTOP, procs.SZOMB):
            call.reset_mock()
            def boundary(*args):
                info.status = phase if call.call_count == 9 else procs.SRUN
                return lookup(*args)
            call.side_effect = boundary
            with patch.object(procs.os, "sched_yield") as give_up, \
                    patch.object(procs.time, "monotonic", side_effect=[1.] * 9 + [1.002]), \
                    patch.object(procs.time, "sleep", side_effect=AssertionError("live task wait")):
                self.assertEqual(procs.exited_while_held(self.rows[12]), phase == procs.SZOMB)
            give_up.assert_called_once_with()
            self.assertEqual(call.call_count, 9)

    def test_sample_once_at_deadline_never_accepts_a_running_or_repaused_task(self):
        call, info = self._unreadable_child()
        lookup = call.side_effect
        for phase in (procs.SRUN, procs.SSTOP, procs.SZOMB):
            call.reset_mock()

            def boundary(*args):
                info.status = phase if call.call_count == 2 else procs.SRUN
                return lookup(*args)

            call.side_effect = boundary
            with patch.object(procs.time, "monotonic", side_effect=[1.0, 1.002]), \
                    patch.object(procs.time, "sleep", side_effect=AssertionError("live task wait")):
                self.assertEqual(procs.exited_while_held(self.rows[12]), phase == procs.SZOMB)
            self.assertEqual(call.call_count, 2)

    def test_unexpected_run_must_not_become_a_stop_or_permission(self):
        call, info = self._unreadable_child()
        self._patch(procs, "current", side_effect=lambda pid, **_: self.rows.get(pid))
        self.rows[12]["stopped"] = False
        for phase, traced, start in ((2, 0, 12), (procs.SSTOP, 0, 12), (procs.SZOMB, 2, 12),
                                     (procs.SZOMB, 0, 13)):
            with self.subTest(status=phase, traced=traced, start=start):
                info.status, info.flags, info.start_tvusec = phase, traced, start
                with patch.object(procs.time, "sleep", side_effect=AssertionError("waited on a live task")):
                    with self.assertRaisesRegex(freeze.Error, "外部恢复"):
                        self.h.resume(lambda: self.fail("grant requested after external resume"))
                self.assertTrue(self.h.pending())
                self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))
        self.assertGreaterEqual(call.call_count, 4)

    def test_already_running_at_last_signal_check_needs_terminal_proof(self):
        call, _ = self._unreadable_child()
        inject = self.engine.sender
        refused = []
        self._patch(procs, "current", side_effect=lambda pid, **_: None if pid in refused else self.rows.get(pid))

        def signal_boundary(row, sig):
            if row["pid"] == 12:
                refused.append(12)
                return errno.EALREADY
            return inject(row, sig)

        self.engine.sender = signal_boundary
        self.assertEqual(self.h.resume(lambda: True), 3)
        self.assertFalse(self.h.pending())
        self.assertEqual([p for p, sig in self.signals if sig == signal.SIGCONT], [10, 11, 14])
        self.assertEqual(refused, [12])
        self.assertEqual(call.call_count, 2)  # before skipping the signal, and the final cohort check

    def test_already_running_still_live_at_last_signal_boundary_aborts(self):
        self.h.hold()
        self.engine.sender = lambda row, sig: errno.EALREADY
        with patch.object(procs, "exited_while_held", return_value=False), self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        self.assertTrue(self.h.pending())
        self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))

    def test_missing_record_with_no_exit_proof_never_wakes_a_sibling(self):
        call, _ = self._unreadable_child()
        call.side_effect = None
        call.return_value = 0
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        self.assertEqual(call.call_count, procs.EXIT_SAMPLES)
        self.assertTrue(self.h.pending())
        self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))

    def test_missing_path_while_same_process_is_exiting_requires_final_zombie(self):
        call, zombie = self._unreadable_child()
        lookup = call.side_effect
        def delayed(*args):
            zombie.flags = procs.PROC_FLAG_INEXIT
            zombie.status = procs.SZOMB if call.call_count == 4 else 2
            return lookup(*args)
        call.side_effect = delayed
        self.assertEqual(self.h.resume(lambda: True), 3)
        self.assertEqual(call.call_count, 4)
        self.assertEqual([p for p, sig in self.signals if sig == signal.SIGCONT], [10, 11, 14])

    def test_inexit_flag_is_not_proof_of_death_or_authority_to_signal(self):
        call, zombie = self._unreadable_child()
        zombie.flags = procs.PROC_FLAG_INEXIT
        zombie.status = 2
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        self.assertEqual(call.call_count, procs.EXIT_SAMPLES)
        self.assertTrue(self.h.pending())
        self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))

    def test_vanished_during_missing_zombie_record_requires_kernel_confirmation(self):
        call, _ = self._unreadable_child()
        call.side_effect = None
        call.return_value = 0
        self.kill.side_effect = [None, ProcessLookupError()]
        self.assertIsNone(procs.stopped_if_same(self.rows[12]))
        self.assertEqual(call.call_count, 1)
        self.assertTrue(self.h.pending())

    def test_live_unknown_and_unreadable_children_never_count_as_zombies(self):
        call, zombie = self._unreadable_child()
        for attr, value in (("status", procs.SSTOP), ("pid", 13), ("uid", 502), ("ruid", 502),
                            ("start_tvsec", 1700000001), ("start_tvusec", 13)):
            old = getattr(zombie, attr)
            try:
                setattr(zombie, attr, value)
                with self.subTest(attr=attr), self.assertRaises(freeze.Error):
                    self.h.resume(lambda: True)
            finally:
                setattr(zombie, attr, old)
        for error in (PermissionError(), ProcessLookupError(), None):
            call.side_effect = error
            call.return_value = ctypes.sizeof(zombie) - 1
            with self.assertRaises(freeze.Error):
                self.h.resume(lambda: True)
        self.assertTrue(self.h.pending())
        self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))

    def test_uid_path_or_trace_change_rejects_resume(self):
        self.h.hold()
        for modification in ({"uid": 502}, {"ruid": 502}, {"path": WEB}, {"traced": True}, {"start": None}):
            with patch.dict(self.rows[11], modification), self.assertRaises(freeze.Error):
                self.h.resume(lambda: True)
        self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))

    def test_permission_failure_and_daemon_restart_cannot_resume_partial_stop(self):
        def deny(pid, sig):
            if pid == 12 and sig == signal.SIGSTOP:
                raise PermissionError()
            self._kill(pid, sig)

        self.kill.side_effect = deny
        with self.assertRaises(freeze.Error):
            self.h.hold()
        self.restart()
        self.assertTrue(self.h.pending())
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        self.assertEqual(self.h.terminate(), 4)
        self.assertEqual(self.engine.isolation_failures, 0)
        self.assertFalse(self.h.pending())
        self.assertEqual(set(self.rows), {13, 15, 16})

    def test_early_authorization_expiry_during_resume_triggers_fallback(self):
        self.h.hold()
        valid = iter([True, True, False])
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: next(valid))
        self.restart()
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        self.assertEqual(sum(sig == signal.SIGCONT for _, sig in self.signals), 1)
        self.assertEqual(self.h.terminate(), 4)
        self.assertFalse(self.h.pending())

    def test_external_continue_during_hold_fails_closed(self):
        self.h.hold()
        self.rows[10]["stopped"] = False
        with patch.object(procs, "_libproc", side_effect=PermissionError()), self.assertRaises(freeze.Error):
            self.h.hold()
        self.assertEqual(self.h.terminate(), 4)

    def test_zero_return_signal_without_actual_stop_not_accepted(self):
        self.kill.side_effect = lambda *_: None
        with self.assertRaises(freeze.Error):
            self.h.hold()
        self.assertTrue(self.h.pending())

    def test_write_failure_before_first_signal(self):
        with patch.object(freeze.util, "write_text", side_effect=OSError()), self.assertRaises(freeze.Error):
            self.h.hold()
        self.assertFalse(self.signals)

    def test_symlink_hardlink_and_permissions(self):
        self.h.hold()
        other = self.path.with_suffix(".copy")
        self.path.rename(other)
        self.path.symlink_to(other)
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        self.path.unlink()
        os.link(other, self.path)
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        other.unlink()
        self.path.chmod(0o644)
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))
        self.assertEqual(self.h.terminate(), 4)
        self.assertGreater(self.engine.isolation_failures, 0)

    def test_malformed_journal_never_authorizes_cont(self):
        self.h.hold()
        original = json.loads(self.path.read_bytes())
        self.path.write_text(json.dumps(dict(original, boot="bad")))
        with self.assertRaises(freeze.Error):
            self.h.resume(lambda: True)
        target = original["rows"][0]
        for rows in ([dict(target, pid=1)], [dict(target, pid=True)], [dict(target, start=None)],
                     [dict(target, path="/Library/NetGuard/bin/netguard")], [target] * 2, []):
            self.path.write_text(json.dumps(dict(original, rows=rows)))
            with self.assertRaises(freeze.Error):
                self.h.resume(lambda: True)
        self.assertFalse(any(sig == signal.SIGCONT for _, sig in self.signals))

    def test_terminate_keeps_error_count_and_retries_detached_children(self):
        self.h.hold()
        self.restart()
        self.engine.snapshot = lambda: [r for r in self.rows.values() if r["pid"] != 12]

        def deny(pid, sig):
            if pid == 12:
                raise PermissionError()
            self._kill(pid, sig)

        self.kill.side_effect = deny
        self.assertEqual(self.h.terminate(), 3)
        self.assertEqual(self.engine.isolation_failures, 1)
        self.assertTrue(self.h.pending())
        self.kill.side_effect = self._kill
        self.assertEqual(self.h.terminate(), 1)
        self.assertFalse(self.h.pending())
        self.assertEqual(self.engine.isolation_failures, 0)

    def test_no_targets_and_no_journal(self):
        self.rows.clear()
        self.assertEqual(self.h.hold(), 0)
        self.assertFalse(self.h.pending())
        self.assertEqual(self.h.count(), 0)
        self.assertEqual(self.h.terminate(), 0)

    def test_emergency_never_resumes_even_without_network(self):
        self.h.hold()
        self.rows[12]["start"] = (1800000000, 123)
        with self.assertRaises(freeze.Error):
            freeze.discard()
        (self.base / "strict.maintenance").touch()
        for action in (self.h.hold, lambda: self.h.resume(lambda: True)):
            with self.assertRaises(freeze.Error):
                action()
        freeze.discard()
        self.assertEqual(set(self.rows), {12, 13, 15, 16})
        self.assertFalse(self.h.pending())
        self.assertFalse(any(s == signal.SIGCONT for _, s in self.signals))

    def test_updater_cannot_replace_live_hold_or_restore_incompatible_code(self):
        from netguard import updater
        self.h.hold()
        with patch.object(updater, "fetch_tree") as fetch, patch.object(updater, "run") as run:
            with self.assertRaises(updater.UpdateHeld):
                updater.install_netguard({}, "1" * 40, {}, 0)
            self.assertFalse(updater.rollback("test")[0])
            fetch.assert_not_called()
            run.assert_not_called()
        self.assertTrue(self.h.pending())
