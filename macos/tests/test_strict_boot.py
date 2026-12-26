"""Offline boot and recovery fixtures. Never install, invoke launchctl or touch PF."""
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest

from netguard import config, pfrules

MACOS = Path(__file__).resolve().parents[1]
STRICT = "com.netguard.strict"
ANCHOR = "com.apple/zz.NetGuard"
INSTALL = (MACOS / "install.sh").read_text()
UNINSTALL = (MACOS / "uninstall.sh").read_text()


class InstallContract(unittest.TestCase):
    def test_independent_daemon(self):
        plist = plistlib.loads((MACOS / "launchd" / (STRICT + ".plist")).read_bytes())
        self.assertEqual(plist["Label"], STRICT)
        self.assertEqual(plist["ProgramArguments"], ["/Library/NetGuard/bin/netguard", "strict-watch"])
        self.assertEqual(plist["UserName"], "root")
        self.assertIs(plist["RunAtLoad"], True)
        self.assertIs(plist["KeepAlive"], True)
        self.assertEqual(plist["ThrottleInterval"], 1)
        self.assertLess(INSTALL.index('stop_system_job "$STRICT_LABEL"'), INSTALL.index('rm -rf "$ROOT/lib/netguard"'))
        self.assertLess(INSTALL.index('launchctl bootstrap system "$PLIST"'),
                        INSTALL.index('launchctl bootstrap system "$STRICT_PLIST"'))
        self.assertIn("/Library/LaunchDaemons/com.netguard.strict.plist", UNINSTALL)
        self.assertLess(UNINSTALL.index('"$ROOT/bin/netguard-recover" --stop'), UNINSTALL.index('rm -f "$PLIST"'))

    def test_preserve_local_retains_backups_and_skips_patch(self):
        self.assertIn("--preserve-local) PRESERVE_LOCAL=1", INSTALL)
        self.assertIn('if [ "$PRESERVE_LOCAL" -eq 0 ]; then\n        ls -1d "$ROOT"/backup-', INSTALL)
        self.assertIn('if [ "$PRESERVE_LOCAL" -eq 0 ] && [ -f "$CG_INTEGRITY" ]; then', INSTALL)

    def test_refuse_before_backup_or_bootout(self):
        # Only the pure refusal checks, with the data directory bound to a test fixture.
        checks = (INSTALL[INSTALL.index("refuse_strict() {"):INSTALL.index("plutil -lint")],
                  UNINSTALL[UNINSTALL.index('if [ -e "$ROOT/strict.required"'):UNINSTALL.index("USER_NAME=")])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for check in checks:
                self.assertNotIn("launchctl", check)
                self.assertNotIn("pfctl", check)
                self.assertNotIn("/Library/", check)
                source = 'ROOT="$1"; die() { exit 1; }\n' + check + '\nexit 0'
                for mode in ("off", "required", "dangling", "state_only"):
                    marker = root / "strict.required"
                    marker.unlink(missing_ok=True)
                    if mode == "required":
                        marker.touch()
                    elif mode == "dangling":
                        marker.symlink_to(root / "missing")
                    state = {"strict": {"mode": "paused"}} if mode == "state_only" else {}
                    (root / "state.json").write_text(json.dumps(state))
                    p = subprocess.run(["/bin/bash", "-c", source, "fixture", tmp], capture_output=True)
                    self.assertEqual(p.returncode, 0 if mode == "off" else 1, (mode, p.stderr))


class ShellFixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.trace = self.root / "trace"
        self.trace.touch()
        self.marker = self.root / "strict.required"
        self.marker.touch()

    def shell(self, entry, *args, answer="", failure=""):
        # Substitute every privileged command, including absolute paths. No root override
        # is exposed in the deployed scripts. No copies of binary or configuration data.
        script = "\n".join(line for line in (MACOS / "bin" / entry).read_text().splitlines()
                           if not line.lstrip().startswith("#"))
        script = script.replace("ROOT=/Library/NetGuard", 'ROOT="$FIXTURE"')
        script = script.replace("/Library/LaunchDaemons/", "$FIXTURE/")
        script = script.replace("/sbin/pfctl", "fake_pf").replace("/bin/launchctl", "fake_jobs")
        script = script.replace("/usr/bin/id -u", "echo 0")
        script = script.replace("/usr/sbin/sysctl", "fake_boot").replace("/usr/bin/stat", "fake_stat")
        script = script.replace("/usr/bin/python3", "fake_discard")
        script = script.replace('exec "$ROOT/bin/netguard" watch', 'echo watch >> "$TRACE"')
        for forbidden in ("/Library/", "/sbin/", "/bin/launchctl", 'exec "$ROOT/', "sudo /"):
            self.assertNotIn(forbidden, script)
        shims = r"""
fake_boot() { echo '00000000-1111-2222-3333-444444444444'; }
fake_stat() { echo '0:600:1'; }
fake_discard() {
    echo discard >> "$TRACE"
    [ "$FAILURE" != journal ] && /bin/rm -f "$FIXTURE/claude-held.json"
}
fake_pf() {
    echo "pf $*" >> "$TRACE"
    case "$*" in
        *' -f -') /bin/cat > "$FIXTURE/applied"; [ "$FAILURE" != load ] ;;
        *' -F rules') [ "$FAILURE" != flush ] ;;
        *' -sr') [ "$FAILURE" != list ] ;;
        -E) echo 'Token : 12345' ;;
        *) return 0 ;;
    esac
}
fake_jobs() {
    echo "job $*" >> "$TRACE"
    case "$1" in
        print) return 1 ;;
        bootstrap) [ "$FAILURE" != restart ] ;;
        *) return 0 ;;
    esac
}
"""
        env = dict(FIXTURE=str(self.root), TRACE=str(self.trace), FAILURE=failure, PATH="/usr/bin:/bin")
        return subprocess.run(["/bin/sh", "-c", shims + script, "fixture", *args], text=True,
                              cwd=self.root, env=env, capture_output=True, input=answer, timeout=8)

    def test_static_fence_even_without_snapshot_or_after_torn_pause(self):
        expected = pfrules.render(config.DEFAULTS, 0, 20, strict={"mode": "blocked"})
        actual_rules = [s for s in expected.splitlines() if s and not s.startswith("#")]
        for mode in (None, "malformed", "active", "paused", "blocked", "pending"):
            with self.subTest(mode=mode):
                if mode:
                    state = {"strict": {"mode": mode}, "killswitch": True,
                             "pending": {} if mode == "pending" else None}
                    (self.root / "state.json").write_text("{" if mode == "malformed" else json.dumps(state))
                    (self.root / "anchor.rules").write_text('pass out all label "ng_strict_peer"')
                self.trace.write_text("")
                (self.root / "applied").unlink(missing_ok=True)
                p = self.shell("netguard-boot")
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual((self.root / "applied").read_text().splitlines(), actual_rules)
                trace = self.trace.read_text().splitlines()
                self.assertEqual(trace[0], "pf -a " + ANCHOR + " -f -")
                self.assertEqual(trace[-1], "watch")
                self.assertNotIn("anchor.rules", self.trace.read_text())

    def test_never_fall_back_to_saved_permit_after_failed_load_or_lost_marker(self):
        (self.root / "anchor.rules").write_text('pass out all label "ng_strict_tun"')
        self.marker.unlink()
        self.shell("netguard-boot", failure="load")
        self.assertIn("ng_strict_closed", (self.root / "applied").read_text())
        self.assertNotIn("anchor.rules", self.trace.read_text())
        self.assertIn("加载失败", (self.root / "netguard.log").read_text())
        self.assertIn("watch", self.trace.read_text())

    def test_no_implicit_recovery(self):
        for args, answer in (([], ""), ([], "no\n"), (["--stop"], "RECOVER\n")):
            p = self.shell("netguard-recover", *args, answer=answer)
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(self.trace.read_text(), "")
            self.assertTrue(self.marker.exists())

    @unittest.skipUnless(sys.platform == "darwin", "macOS BSD locks")
    def test_explicit_emergency_recovery_preserves_target_and_restarts_both_jobs(self):
        for name in ("strict.target", "strict.heartbeat", "strict.fault", "strict.peers",
                     "strict.maintenance", "config.json", "com.netguard.daemon.plist", STRICT + ".plist"):
            (self.root / name).write_text("fixture")
        p = self.shell("netguard-recover", answer="RECOVER\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual((self.root / "strict.target").read_text(), "fixture")
        self.assertEqual((self.root / "config.json").read_text(), "fixture")
        for name in ("strict.required", "strict.heartbeat", "strict.fault", "strict.peers", "strict.maintenance"):
            self.assertFalse((self.root / name).exists())
        self.assertIs(json.loads((self.root / "state.json").read_text())["killswitch"], False)
        calls = self.trace.read_text()
        flush = calls.index("pf -a " + ANCHOR + " -F rules")
        for job in (STRICT, "com.netguard.daemon"):
            self.assertLess(calls.index("job bootout system/" + job), flush)
            self.assertGreater(calls.index("job bootstrap system " + str(self.root / (job + ".plist"))), flush)

    @unittest.skipUnless(sys.platform == "darwin", "macOS BSD locks")
    def test_failure_retains_intent_and_releases_maintenance(self):
        p = self.shell("netguard-recover", answer="RECOVER\n", failure="flush")
        self.assertNotEqual(p.returncode, 0)
        self.assertTrue(self.marker.exists())
        self.assertFalse((self.root / "strict.maintenance").exists())
        self.assertNotIn("bootstrap", self.trace.read_text())

    @unittest.skipUnless(sys.platform == "darwin", "macOS BSD locks")
    def test_recovery_drains_pending_processes_before_bootout(self):
        journal = self.root / "claude-held.json"
        journal.write_text('{"boot":"00000000-1111-2222-3333-444444444444"}')
        (self.root / "claude-held.json.lock").touch()
        p = self.shell("netguard-recover", answer="RECOVER\n", failure="journal")
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.trace.read_text().strip(), "discard")
        self.assertTrue(journal.exists())
        self.assertFalse((self.root / "strict.maintenance").exists())
        self.trace.write_text("")
        p = self.shell("netguard-recover", answer="RECOVER\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse(journal.exists())
        calls = self.trace.read_text()
        self.assertLess(calls.index("discard"), calls.index("job bootout"))

    @unittest.skipUnless(sys.platform == "darwin", "macOS BSD locks")
    def test_emergency_after_reboot_needs_no_python(self):
        journal = self.root / "claude-held.json"
        journal.write_text('{"boot":"11111111-1111-2222-3333-444444444444"}')
        p = self.shell("netguard-recover", answer="RECOVER\n", failure="journal")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse(journal.exists())
        self.assertNotIn("discard", self.trace.read_text())

    def test_installer_refuses_to_replace_program_with_pending_journal(self):
        check = INSTALL[INSTALL.index("refuse_strict() {"):INSTALL.index("plutil -lint")]
        self.marker.unlink()
        source = 'ROOT="$1"; die() { exit 1; }\n' + check + '\nexit 0'
        (self.root / "claude-held.json").touch()
        p = subprocess.run(["/bin/bash", "-c", source, "fixture", str(self.root)], capture_output=True)
        self.assertEqual(p.returncode, 1)
