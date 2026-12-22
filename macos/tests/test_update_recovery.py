"""Offline update faults. All commands are intercepted and all data is temporary."""
import json
import os
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

from fakes import use_temp_root
from netguard import updater


OLD, NEW = "a" * 40, "b" * 40


def status(version="2.0.0-dev-mac", sha=OLD):
    now = int(time.time())
    return dict(version=version, source={"commit": sha}, updated_at=now, phase="protected",
                wanted_killswitch=True, killswitch_complete=True, active_killswitch=True,
                claude_block=False, guard=dict(enabled=True, lockdown=False, last_check=now, last_verified=now))


def result(code=0, stdout=""):
    return subprocess.CompletedProcess([], code, stdout, "")


class RecoveryTests(unittest.TestCase):
    def patch(self, obj, name, *args, **kwargs):
        patch = mock.patch.object(obj, name, *args, **kwargs)
        self.addCleanup(patch.stop)
        return patch.start()

    def setUp(self):
        self.root = Path(use_temp_root(self))
        self.patch(updater.paths, "ROOT", str(self.root))
        self.patch(updater, "WORK", str(self.root / "updates"))
        self.pointer = self.root / "last-backup"
        self.patch(updater, "LAST_BACKUP", str(self.pointer))
        self.patch(updater, "WATCHDOG_PLIST", self.root / "com.netguard.strict.plist")
        self.patch(updater, "RECOVERY_COMMAND", self.root / "restore.command")
        self.run = self.patch(updater, "run", side_effect=AssertionError("unexpected command"))
        self.patch(updater, "github", side_effect=AssertionError("unexpected network"))
        self.state = {"installed": OLD}
        self.before = status()
        (self.root / "status.json").write_text(json.dumps(self.before))
        (self.root / "source.json").write_text(json.dumps(self.before["source"]))
        self.tree = Path(updater.WORK) / "stage" / ("netguard-" + NEW)
        src = self.tree / "macos/netguard"
        src.mkdir(parents=True)
        (src / "__init__.py").write_text('VERSION = "2.0.1-mac"')
        self.patch(updater, "fetch_tree", return_value=str(self.tree))
        self.validate = self.patch(updater, "validate_candidate")

    def install(self):
        return updater.install_netguard(updater.DEFAULT_POLICY, NEW, self.state, time.time())

    def backup(self):
        b = self.root / "backup-current"
        self.pointer.write_text(str(b))
        # Allow for file systems with lower timestamp precision.
        now = time.time() + 1
        os.utime(self.pointer, (now, now))
        for n in ("bin", "lib"):
            (b / n).mkdir(parents=True)
            (b / n / "version").write_text("old")
            (self.root / n).mkdir()
            (self.root / n / "version").write_text("new")
        (b / "source.json").write_text(json.dumps(self.before["source"]))
        (self.root / "source.json").write_text(json.dumps({"commit": NEW}))
        return b

    def release_backup(self):
        backup = self.backup()
        for name in ("uninstall.sh", updater.RECOVERY_COMMAND.name):
            (backup / name).write_text("old script")
            (self.root / name).write_text("new script")
        (backup / "strict.absent").write_text("absent-v1\n")
        updater.WATCHDOG_PLIST.write_text("new watchdog")
        live = dict(killswitch=True, claude_block=True, direct=False,
                    guard=dict(enabled=True, lockdown=True, manual_required=True))
        (self.root / "state.json").write_text(json.dumps(live))
        (self.root / "guard.json").write_text(json.dumps(live["guard"]))
        (backup / "state.json").write_text("{}")
        self.patch(updater, "ensure_services", return_value=True)
        return backup

    def test_legacy_restore_removes_only_new_watchdog_and_restores_scripts(self):
        self.release_backup()
        before = (self.root / "state.json").read_bytes()
        self.run.side_effect = [result(), result(), result(), result(113)]
        self.assertTrue(updater.rollback("revert")[0])
        self.assertEqual(self.run.call_args_list[0].args[0],
                         [updater.paths.PFCTL, "-a", updater.paths.ANCHOR, "-sr"])
        self.assertEqual([c.args[0][1:] for c in self.run.call_args_list[1:]],
                         [[action, "system/com.netguard.strict"] for action in ("print", "bootout", "print")])
        self.assertFalse(updater.WATCHDOG_PLIST.exists())
        self.assertEqual((self.root / "state.json").read_bytes(), before)
        for script in (self.root / "uninstall.sh", updater.RECOVERY_COMMAND):
            self.assertEqual(script.read_text(), "old script")
            self.assertEqual(script.stat().st_mode & 0o777, 0o755)

    def test_prior_watchdog_reinstated_and_verified(self):
        backup = self.release_backup()
        (backup / "strict.absent").unlink()
        (backup / updater.WATCHDOG_PLIST.name).write_text("prior plist")
        self.run.side_effect = [result(), result(), result(), result(113), result(), result()]
        self.assertTrue(updater.rollback("revert")[0])
        self.assertEqual(updater.WATCHDOG_PLIST.read_text(), "prior plist")
        self.assertEqual([c.args[0][1] for c in self.run.call_args_list[1:]],
                         ["print", "bootout", "print", "bootstrap", "print"])

    def test_missing_plist_never_implies_permission_to_remove_watchdog(self):
        backup = self.release_backup()
        absent = backup / "strict.absent"
        absent.unlink()
        self.assertFalse(updater.rollback("missing evidence")[0])
        absent.symlink_to(self.root / "missing")
        self.assertFalse(updater.rollback("symlink")[0])
        absent.unlink()
        absent.write_text("absent-v1\n")
        (backup / updater.WATCHDOG_PLIST.name).write_text("conflicting")
        self.assertFalse(updater.rollback("conflict")[0])
        self.run.assert_not_called()
        self.assertEqual(updater.WATCHDOG_PLIST.read_text(), "new watchdog")
        self.assertEqual((self.root / "bin/version").read_text(), "new")

    def test_legacy_rollback_refused_if_restrictions_or_maintenance_present(self):
        self.release_backup()
        for name in ("strict.required", "strict.target", "strict.bound", "strict.fault", "strict.maintenance", "anchor.rules"):
            with self.subTest(name=name):
                flag = self.root / name
                flag.write_text("ng_strict_closed")
                self.assertFalse(updater.rollback("blocked")[0])
                self.assertTrue(flag.exists())
                flag.unlink()
        snap = self.root / "state.json"
        for state in ('{"strict":{"mode":"blocked"}}', '{"pending":{}}', '{'):
            snap.write_text(state)
            self.assertFalse(updater.rollback("uncertain")[0])
            self.assertEqual(snap.read_text(), state)
        self.run.assert_not_called()
        self.assertEqual(updater.WATCHDOG_PLIST.read_text(), "new watchdog")
        self.assertEqual((self.root / "bin/version").read_text(), "new")

    def test_incomplete_lock_export_blocks_legacy_rollback(self):
        self.release_backup()
        (self.root / "guard.json").write_text('{"enabled":true,"lockdown":false}')
        self.assertFalse(updater.rollback("guard incomplete")[0])
        self.run.assert_not_called()
        self.assertEqual((self.root / "bin/version").read_text(), "new")

    def test_active_rules_or_unverified_job_block_legacy_rollback(self):
        self.release_backup()
        for responses in ([result(1)], [result(0, "ng_strict_closed")], [result(), result(1)]):
            self.run.side_effect = responses
            self.assertFalse(updater.rollback("uncertain")[0])
            self.assertTrue(updater.WATCHDOG_PLIST.exists())
            self.assertEqual((self.root / "bin/version").read_text(), "new")

    def test_registered_service_must_be_running_with_pid(self):
        self.run.side_effect = [result(0, "state = waiting\n"), result(0, "state = running\n"),
                                result(0, "\tstate = running\n\tpid = 3456\n")]
        self.assertFalse(updater.daemon_ok("a"))
        self.assertFalse(updater.daemon_ok("a"))
        self.assertTrue(updater.daemon_ok("a"))

    def test_healthy_cannot_ignore_withdrawn_authorization(self):
        s = dict(status(), flow_authorized=False)
        self.assertIsNotNone(updater.health_problem(s, self.before, OLD, s["updated_at"]))

    def test_heartbeat_does_not_reuse_pre_install_check_or_exit(self):
        self.patch(updater, "daemon_ok", return_value=True)
        for key in ("last_check", "last_verified"):
            s = status()
            s["guard"][key] -= 2
            ok, why = updater.healthy(s["version"], s["updated_at"] - 1, lambda: s, sleep=lambda _: None,
                                      deadline=0.01, expected_commit=OLD, previous=self.before)
            self.assertFalse(ok, key)
            self.assertIn("新检查", why)

    def test_upgrade_cannot_silently_clear_isolation_lock_or_manual_requirement(self):
        old = status()
        old.update(phase="isolated", claude_block=True)
        old["guard"].update(lockdown=True, manual_required=True)
        for new in (status(), dict(old, claude_block=False),
                    dict(old, guard=dict(old["guard"], lockdown=False)),
                    dict(old, guard=dict(old["guard"], manual_required=False))):
            self.assertIsNotNone(updater.health_problem(new, old, OLD, time.time()))
        self.assertIsNone(updater.health_problem(old, old, OLD, time.time()))

    def test_restored_138_status_requires_original_lock_and_active_rules(self):
        old = status(version="1.3.8-mac")
        old.pop("phase")
        old["guard"].pop("last_verified")
        old.update(claude_block=True)
        old["guard"].update(lockdown=True)
        self.assertIsNone(updater.health_problem(old, old, OLD, time.time()))
        for new in (dict(old, claude_block=False), dict(old, active_killswitch=False)):
            self.assertIsNotNone(updater.health_problem(new, old, OLD, time.time()))

    def test_candidate_rejected_before_any_execution_or_restore(self):
        self.validate.side_effect = updater.UpdateError("untrusted")
        restore = self.patch(updater, "rollback")
        with self.assertRaises(updater.UpdateError):
            self.install()
        self.validate.assert_called_once_with(str(self.tree), updater.DEFAULT_POLICY, NEW, self.state)
        self.run.assert_not_called()
        restore.assert_not_called()

    def test_timeout_after_replacement_restores_and_rechecks_new_lock(self):
        def timeout(*args, **kwargs):
            self.backup()
            (self.root / "state.json").write_text(json.dumps(
                dict(claude_block=True, guard=dict(lockdown=True, manual_required=True))))
            raise subprocess.TimeoutExpired("install", 1800)

        self.run.side_effect = timeout
        self.patch(updater, "ensure_services", return_value=True)
        check = self.patch(updater, "healthy", return_value=(True, "ok"))
        ok, note = self.install()
        self.assertFalse(ok)
        self.assertIn("已恢复到安装前", note)
        self.assertEqual(self.state["_recovery"], "rolled_back")
        self.assertEqual((self.root / "bin/version").read_text(), "old")
        self.assertEqual(check.call_args.kwargs["expected_commit"], OLD)
        self.assertTrue(check.call_args.kwargs["previous"]["guard"]["manual_required"])

    def test_no_fresh_backup_checks_unchanged_build_without_restarting_services(self):
        self.run.side_effect = [result(1)]
        self.patch(updater, "healthy", return_value=(True, "ok"))
        rollback = self.patch(updater, "rollback")
        self.assertFalse(self.install()[0])
        rollback.assert_not_called()
        self.assertEqual(self.state["_recovery"], "not_changed")

    def test_health_exception_and_failed_recheck_do_not_report_recovered(self):
        self.backup()
        self.run.side_effect = [result()]
        self.patch(updater, "ensure_services", return_value=True)
        check = self.patch(updater, "healthy", side_effect=[OSError(), (False, "not running")])
        ok, note = self.install()
        self.assertFalse(ok)
        self.assertEqual(check.call_count, 2)
        self.assertIn("未确认回滚", note)
        self.assertEqual(self.state["_recovery"], "unconfirmed")

    def test_failed_restart_does_not_report_recovery(self):
        self.backup()
        self.run.side_effect = [result(1)]
        self.patch(updater, "ensure_services", return_value=False)
        ok, note = self.install()
        self.assertFalse(ok)
        self.assertIn("未确认回滚", note)
        self.assertEqual(self.state["_recovery"], "unconfirmed")

    def test_skip_fresh_pointer_if_backup_has_different_origin(self):
        backup = self.backup()
        (backup / "source.json").write_text(json.dumps({"commit": "c" * 40}))
        self.run.side_effect = [result(1)]
        restore = self.patch(updater, "rollback")
        ok, note = self.install()
        self.assertFalse(ok)
        self.assertIn("未确认回滚", note)
        self.assertEqual(self.state["_recovery"], "unconfirmed")
        restore.assert_not_called()

    def test_restart_attempts_both_services_and_reports_failure(self):
        self.run.side_effect = [result(), result(1), result(1), result(), result()]
        self.assertFalse(updater.ensure_services())
        self.assertEqual([c.args[0][1] for c in self.run.call_args_list],
                         ["print", "kickstart", "print", "bootstrap", "kickstart"])

    def test_failed_copy_does_not_remove_current_program(self):
        self.backup()
        self.patch(updater.shutil, "copytree", side_effect=OSError())
        restart = self.patch(updater, "ensure_services", return_value=True)
        self.assertFalse(updater.rollback("failed copy")[0])
        self.assertEqual((self.root / "lib/version").read_text(), "new")
        restart.assert_called_once()

    def test_failed_bundle_signature_keeps_current_application(self):
        src = self.root / "backup.app"
        target = self.root / "test.app"
        target.mkdir()
        (target / "version").write_text("current")
        self.run.side_effect = [result(), result(1)]
        with self.assertRaises(updater.UpdateError):
            updater._restore_directory(src, target, bundle=True)
        self.assertEqual((target / "version").read_text(), "current")

    def test_log_write_failure_still_checks_successful_install(self):
        self.run.side_effect = [result()]
        self.patch(updater, "WORK", str(self.root / "unavailable"))
        check = self.patch(updater, "healthy", return_value=(True, "ok"))
        ok, note = self.install()
        self.assertTrue(ok)
        self.assertIn("日志写入失败", note)
        self.assertEqual(check.call_args.kwargs["expected_commit"], NEW)

    def test_log_write_failure_still_recovers_failed_install(self):
        self.backup()
        self.run.side_effect = [result(1)]
        self.patch(updater, "WORK", str(self.root / "unavailable"))
        self.patch(updater, "ensure_services", return_value=True)
        self.patch(updater, "healthy", return_value=(True, "ok"))
        ok, note = self.install()
        self.assertFalse(ok)
        self.assertIn("日志写入失败", note)
        self.assertEqual(self.state["_recovery"], "rolled_back")
