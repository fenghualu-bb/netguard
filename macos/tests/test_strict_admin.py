"""Administrator transitions use temporary files, scripted probes and an emulated PF."""
import io
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import cli, config, paths, state, strict, updater, util
from netguard.service import UserError


def quiet(*args):
    pass


class StrictAdminTests(unittest.TestCase):
    def setUp(self):
        self.svc, self.pf, self.probes, self.clock, _, _ = make_service(self, proxy_down="block")
        self.root = Path(paths.STATE).parent
        self.mock(paths, "ROOT", str(self.root))
        for key, name in (("WORK", "updates"), ("POLICY", "update-policy.json"), ("STATE", "update-state.json")):
            self.mock(updater, key, str(self.root / name))
        self.mock(updater, "github", side_effect=AssertionError("unexpected network"))
        self.mock(updater, "run", side_effect=AssertionError("unexpected process"))
        self.mock(cli, "Service", return_value=self.svc)
        self.mock(cli, "_is_root", return_value=True)
        self.mock(strict, "_lease_clock", side_effect=self.clock)
        self.alive = self.mock(strict, "alive", return_value=True)
        config.save(self.svc.cfg)
        self.svc.reload_config()
        self.svc.enable(out=quiet)
        self.svc.tick()
        self.mock(util, "run", side_effect=AssertionError("unexpected external command"))

    def mock(self, module, name, *args, **kwargs):
        p = patch.object(module, name, *args, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def mark(self, mode="paused", marker=True):
        if marker:
            Path(strict.path("required")).touch()
        st, guard = state.read()
        if mode:
            st["strict"] = strict._record(mode, self.clock())
        state.commit(st, guard)

    def locked(self):
        self.svc.isolate(out=quiet)
        st, guard = state.read()
        guard.update(lockdown=True, manual_required=True, reasons=["existing"])
        state.commit(st, guard)
        self.mark()

    def run_cli(self, *argv):
        with patch("sys.stdout", io.StringIO()), patch("sys.stderr", io.StringIO()):
            return cli.main(list(argv))

    def test_active_or_blocked_policy_cannot_be_weakened_by_base_commands(self):
        svc = self.svc
        for mode in ("active", "blocked", "paused"):
            self.mark(mode)
            saved = [Path(path).read_bytes() for path in (paths.CONFIG, paths.STATE)]
            previous = self.pf.anchor_text
            for command, args in (
                (svc.disable, ()), (svc.recover, ()), (svc.remove_rules, ()),
                (svc.enable, ()), (svc.isolate, ()), (svc.unisolate, ()),
                (svc.set_guard, (False,)), (svc.set_guard, (True,)), (svc.set_proxy_down, ("direct",)),
                (svc.set_cleanup, ("off",)), (svc.whitelist, ("add", "192.0.2.2")),
                (svc.whitelist, ("sync-claudeguard", "192.0.2.2")), (svc.verify, ()),
            ):
                with self.subTest(mode=mode, command=command.__name__), self.assertRaises(UserError):
                    command(*args)
            self.assertEqual(self.pf.anchor_text, previous)
            self.assertEqual(saved, [Path(path).read_bytes() for path in (paths.CONFIG, paths.STATE)])

    def test_disable_rechecks_after_cli_preflight(self):
        disable = self.svc.disable

        def queued():
            self.mark("blocked")
            disable(out=quiet)

        with patch.object(self.svc, "disable", side_effect=queued) as command:
            self.assertEqual(self.run_cli("disable"), 1)
        command.assert_called_once()
        self.assertTrue(self.svc.read_state()["killswitch"])
        self.assertTrue(self.pf.anchor_text)

    def test_enable_rechecks_before_rule_changes(self):
        preflight = self.svc.preflight

        def changed():
            result = preflight()
            self.mark("blocked")
            return result

        with patch.object(self.svc, "preflight", side_effect=changed), patch.object(self.svc, "apply_rules") as apply:
            with self.assertRaises(UserError):
                self.svc.enable(out=quiet)
        apply.assert_not_called()
        self.assertIsNone(self.svc.read_state()["pending"])

    def test_missing_marker_or_record_and_corrupt_snapshot_fail_closed(self):
        self.mark(None)
        with self.assertRaises(UserError):
            self.svc.recover(out=quiet)
        Path(strict.path("required")).unlink()
        self.mark("blocked", marker=False)
        with self.assertRaises(UserError):
            self.svc.disable(out=quiet)
        Path(paths.STATE).write_text("{")
        Path(strict.path("target")).touch()
        with self.assertRaises(UserError):
            self.svc.recover(out=quiet)
        Path(strict.path("target")).unlink()
        self.pf.anchor_text += 'block drop in quick all label "ng_strict_closed"\n'
        with self.assertRaises(UserError):
            self.svc.recover(out=quiet)
        self.assertIn("ng_strict_closed", self.pf.anchor_text)

    def test_recovery_never_flushes_without_writer_lock(self):
        with patch.object(util.StateLock, "__enter__", side_effect=util.CommandError("busy")):
            with self.assertRaises(util.CommandError):
                self.svc.recover(out=quiet)
        self.assertTrue(self.pf.anchor_text)
        self.assertTrue(self.svc.read_state()["killswitch"])

    def test_only_explicit_checked_release_during_a_live_pause(self):
        self.locked()
        st, guard = state.read()
        self.assertFalse(self.svc.try_boot_release(st, guard))
        self.probes.claude_ip = None
        with self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.assertTrue(self.svc.read_guard()["manual_required"])
        self.probes.claude_ip = self.svc.cfg["whitelist"][0]
        self.svc.release(out=quiet)
        st, guard, grant = state.read_with_grant()
        self.assertFalse(st["claude_block"] or guard["lockdown"])
        self.assertEqual(strict.mode(st), "paused")
        self.assertIsNone(grant)

    def test_heartbeat_and_pause_expiry_gate_release(self):
        self.locked()
        self.alive.return_value = False
        with self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.alive.return_value = True
        self.clock.advance(strict.PAUSE)
        with self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.assertTrue(self.svc.read_guard()["lockdown"])

    def test_expiry_during_release_restores_closed_fence(self):
        self.locked()
        apply = self.svc.apply_rules

        def expire(gid, st):
            result = apply(gid, st)
            if not st["claude_block"]:
                self.clock.advance(strict.PAUSE)
            return result

        with patch.object(self.svc, "apply_rules", side_effect=expire):
            with self.assertRaises(UserError):
                self.svc.release(out=quiet)
        self.assertTrue(self.svc.read_guard()["lockdown"])
        self.assertIn("ng_strict_closed", self.pf.anchor_text)
        self.assertNotIn("ng_core", self.pf.anchor_text)

    def test_cli_rejects_diagnostics_reconfiguration_and_drill(self):
        self.mark()
        for args in (("drill",), ("verify",), ("guard-off",), ("proxy-down", "direct"),
                     ("init-config",), ("whitelist", "remove", "203.0.113.10")):
            with self.subTest(args=args):
                self.assertEqual(self.run_cli(*args), 1)
        self.assertTrue(self.svc.read_state()["killswitch"])

    def test_cli_registration_and_switch_exclude_update_and_other_admin_work(self):
        with patch.object(strict, "enroll") as enroll, patch.object(strict, "change") as change:
            with updater.update_lock() as acquired:
                self.assertTrue(acquired)
                for op in ("on", "off", "pause", "enroll"):
                    self.assertEqual(self.run_cli("strict", op), 1)
            with util.StateLock(strict.path("admin.lock")):
                self.assertEqual(self.run_cli("strict", "on"), 1)
            enroll.assert_not_called()
            change.assert_not_called()

    def test_failed_strict_command_publishes_restrictive_status(self):
        with patch.object(strict, "change", side_effect=strict.Refused("blocked")), \
                patch.object(self.svc, "write_status") as publish:
            self.assertEqual(self.run_cli("strict", "on"), 1)
        publish.assert_called_once()

    def test_enrollment_blocks_automatic_manual_and_direct_install_paths(self):
        util.write_json(updater.POLICY, updater.DEFAULT_POLICY)
        Path(strict.path("target")).touch()
        with patch.object(updater, "_run_locked") as update, patch.object(updater, "fetch_tree") as fetch:
            for force in (True, False):
                self.assertEqual(updater.run_once(force)["netguard"]["action"], "hold")
            with self.assertRaises(updater.UpdateHeld):
                updater.set_enabled(True)
            self.assertFalse(updater.set_enabled(False)["enabled"])
            self.assertFalse(updater.summary()["enabled"])
            with self.assertRaises(updater.UpdateHeld):
                updater.install_netguard({}, "a" * 40, {}, self.clock())
            self.assertFalse(updater.rollback("test")[0])
            Path(strict.path("bound")).touch()
            Path(strict.path("target")).unlink()
            self.assertEqual(updater.run_once(True)["netguard"]["action"], "hold")
            Path(strict.path("bound")).unlink()
            self.mark("blocked", marker=False)
            self.assertEqual(updater.run_once(True)["netguard"]["action"], "hold")
            update.assert_not_called()
            fetch.assert_not_called()

    def test_enrolled_health_requires_watchdog_and_strict_status(self):
        self.assertEqual(updater._services(), ("com.netguard.daemon", "com.netguard.control"))
        Path(strict.path("target")).touch()
        self.assertIn("com.netguard.strict", updater._services())
        self.assertIsNotNone(updater.health_problem({}, {}, None, self.clock()))
        layer = {"mode": "off", "target": "•••.10"}
        self.assertIsNone(updater.health_problem({"strict": layer}, {}, None, self.clock()))
        self.alive.return_value = False
        self.assertIsNotNone(updater.health_problem({"strict": layer}, {}, None, self.clock()))
