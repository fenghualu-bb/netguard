"""The automatic updater: when it installs, how it checks, and that it never downgrades."""
import json
import os
import time
import unittest
from pathlib import Path
from unittest import mock

from fakes import use_temp_root
from netguard import updater

SHA_OLD = "a" * 40
SHA_NEW = "b" * 40
POLICY = dict(updater.DEFAULT_POLICY)


class FakeGitHub:
    def __init__(self, head=SHA_NEW, ci=True, files=("macos/netguard/service.py",)):
        self.head, self.ci, self.files, self.calls = head, ci, list(files), []

    def __call__(self, path):
        self.calls.append(path)
        if path.startswith("repos/fenghualu-bb/netguard/commits/main"):
            return {"sha": self.head}
        if "/compare/" in path:
            return {"files": [{"filename": f} for f in self.files], "status": "ahead", "behind_by": 0,
                    "base_commit": {"sha": SHA_OLD}, "merge_base_commit": {"sha": SHA_OLD}}
        if "/actions/runs?" in path:
            run = {"id": 7, "head_sha": self.head, "name": "macOS NetGuard", "head_branch": "main",
                   "event": "push", "path": ".github/workflows/macos.yml", "status": "completed",
                   "conclusion": "success" if self.ci else "failure", "html_url": "u"}
            guest = dict(run, head_branch=updater.ACCEPTANCE_BRANCH, id=8)
            return {"workflow_runs": [run, guest, dict(guest, id=9, name="NetGuard independent exit",
                                                       path=".github/workflows/guest-exit.yml")]}
        if "/jobs" in path:
            run_id = int(path.split("/")[-2])
            jobs = {7: updater.MAC_CHECKS, 8: updater.MAC_CHECKS | updater.DESKTOP_CHECKS, 9: updater.GUEST_CHECKS}
            return {"jobs": [{"name": n, "conclusion": "success", "head_sha": self.head, "run_id": run_id}
                             for n in jobs[run_id]]}
        raise AssertionError(path)


class Base(unittest.TestCase):
    def setUp(self):
        root = use_temp_root(self)
        for name, value in (("STATE", "update-state.json"), ("POLICY", "update-policy.json"), ("WORK", "updates"),
                            ("LAST_BACKUP", "last-backup")):
            patcher = mock.patch.object(updater, name, os.path.join(root, value))
            patcher.start()
            self.addCleanup(patcher.stop)
        self.root = root
        mock.patch.object(updater, "WATCHDOG_PLIST", Path(root) / "watchdog.plist").start()
        Path(updater.paths.SOURCE).write_text(json.dumps({"commit": SHA_OLD}))
        Path(updater.POLICY).write_text(json.dumps(POLICY))
        mock.patch.object(updater, "tell", lambda *a: None).start()
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(updater, "console_uid", lambda: 501).start()

    def state(self, installed=SHA_OLD):
        st = updater.load_state()
        st["installed"] = installed
        st["observed_head"] = SHA_NEW
        return st


class DecideTests(Base):
    def test_local_install_wins_over_cached_main_even_for_now(self):
        for status in ("behind", "diverged", "identical", None):
            with self.subTest(status=status):
                gh, st = FakeGitHub(), self.state(installed=SHA_NEW)
                def fetch(path):
                    if "/compare/" in path:
                        self.assertIn(SHA_OLD + "..." + SHA_NEW, path)
                        return dict(gh(path), status=status)
                    return gh(path)
                out = updater.update_netguard(POLICY, st, 1, force=True, fetch=fetch, installer=self.fail)
                self.assertEqual((out["action"], st["installed"]), ("hold", SHA_OLD))
                self.assertFalse(any("/actions/" in path for path in gh.calls))

    def test_unconfirmed_ancestry_or_missing_source_holds(self):
        for change in ({"behind_by": 1}, {"merge_base_commit": {"sha": "c"*40}},
                       {"base_commit": None}, {"files": None}):
            gh = FakeGitHub()
            def fetch(path):
                return dict(gh(path), **change) if "/compare/" in path else gh(path)
            self.assertEqual(updater.decide(POLICY, self.state(), 1, fetch, force=True)[0], "hold")
        for bad in ("", "abc1234", "z"*40, None):
            Path(updater.paths.SOURCE).write_text(json.dumps({"commit": bad}))
            self.assertEqual(updater.decide(POLICY, self.state(), 100, self.fail, force=True)[0], "hold")

    def test_invalid_branch_head_and_renames(self):
        self.assertEqual(updater.decide(POLICY, self.state(), 100, FakeGitHub(head="unknown"))[0], "hold")
        gh = FakeGitHub(files=())
        def fetch(path):
            if "/compare/" in path:
                return dict(gh(path), files=[dict(filename="old/file", previous_filename="macos/lib")])
            return gh(path)
        self.assertEqual(updater.decide(POLICY, self.state(), 100, fetch, force=True)[0], "install")

    def test_non_mac_change_does_not_replace_installed_commit(self):
        gh, st = FakeGitHub(files=("docs/guide.md",)), self.state()
        out = updater.update_netguard(POLICY, st, 100, fetch=gh)
        self.assertEqual(out["action"], "record")
        self.assertEqual(st["installed"], SHA_OLD)
        st["installed"] = SHA_NEW
        updater.save_state(st)
        self.assertEqual(updater.summary()["installed"], SHA_OLD)
        self.assertEqual(updater.summary()["branch"], "main")

    def test_observed_head_switch_restarts_wait(self):
        st = self.state()
        gh = FakeGitHub()
        updater.decide(POLICY, st, 100, gh)
        updater.decide(POLICY, st, 101, FakeGitHub(head=SHA_OLD))
        self.assertEqual(updater.decide(POLICY, st, 100000, gh)[0], "wait")
        self.assertEqual(st["first_seen"], {SHA_NEW: 100000})

    def test_current(self):
        gh = FakeGitHub(head=SHA_OLD)
        self.assertEqual(updater.decide(POLICY, self.state(), 1000, gh)[0], "current")

    def test_waits_24_hours_after_first_seeing_a_commit(self):
        gh, st = FakeGitHub(), self.state()
        action, sha, note = updater.decide(POLICY, st, 1000, gh)
        self.assertEqual((action, sha), ("wait", SHA_NEW))
        self.assertIn("24", note)
        self.assertEqual(updater.decide(POLICY, st, 1000 + 23 * 3600, gh)[0], "wait")
        self.assertEqual(updater.decide(POLICY, st, 1000 + 24 * 3600 + 1, gh)[0], "install")

    def test_old_commit_date_cannot_skip_the_wait(self):
        # A fast-forward merge keeps the original commit date; only the first sighting counts.
        gh, st = FakeGitHub(), self.state()
        self.assertEqual(updater.decide(POLICY, st, 5000, gh)[0], "wait")

    def test_needs_ci_on_that_exact_commit(self):
        gh, st = FakeGitHub(ci=False), self.state()
        st["first_seen"] = {SHA_NEW: 0}
        action, _, note = updater.decide(POLICY, st, 10 ** 6, gh)
        self.assertEqual(action, "wait")
        self.assertIn("CI", note)

    def test_all_acceptance_jobs_must_match_the_candidate(self):
        gh = FakeGitHub()
        for part in ("missing", "stale", "wrong-run", "skipped", "untrusted", "pending", "different-branch"):
            def fetch(path):
                result = gh(path)
                if "/runs?" in path:
                    entries = result["workflow_runs"]
                    if part == "missing":
                        entries.pop()
                    if part == "untrusted":
                        entries[-1]["path"] = ".github/workflows/other.yml"
                    if part == "pending":
                        entries.append(dict(entries[-1], id=10, status="queued"))
                    if part == "different-branch":
                        entries[-1]["head_branch"] = "other"
                if "/9/jobs" in path:
                    job = result["jobs"][0]
                    if part == "skipped":
                        job["conclusion"] = "skipped"
                    if part == "stale":
                        job["head_sha"] = SHA_OLD
                    if part == "wrong-run":
                        job["run_id"] = 8
                return result
            self.assertIsNone(updater.ci_passed(POLICY, SHA_NEW, fetch), part)

    def test_test_branch_cannot_skip_desktop_or_independent_checks(self):
        policy = dict(POLICY, branch=updater.ACCEPTANCE_BRANCH, jobs=["Offline tests (system Python 3.9)"])
        gh = FakeGitHub()
        self.assertEqual(updater.ci_passed(policy, SHA_NEW, gh), "u")
        def fetch(path):
            result = gh(path)
            if "/8/jobs" in path:
                result["jobs"] = [j for j in result["jobs"] if j["name"] not in updater.DESKTOP_CHECKS]
            return result
        self.assertIsNone(updater.ci_passed(policy, SHA_NEW, fetch))

    def test_now_skips_only_the_wait_never_ci(self):
        gh, st = FakeGitHub(ci=False), self.state()
        self.assertEqual(updater.decide(POLICY, st, 1000, gh, force=True)[0], "wait")
        gh.ci = True
        self.assertEqual(updater.decide(POLICY, st, 1000, gh, force=True)[0], "install")

    def test_commits_without_macos_changes_are_only_recorded(self):
        gh, st = FakeGitHub(files=("admin/netguard.ps1", "README.md")), self.state()
        self.assertEqual(updater.decide(POLICY, st, 1000, gh)[0], "record")

    def test_bad_commit_is_not_retried(self):
        gh, st = FakeGitHub(), self.state()
        st["bad"] = [SHA_NEW]
        self.assertEqual(updater.decide(POLICY, st, 10 ** 6, gh)[0], "skip")

    def test_no_console_user_waits(self):
        gh, st = FakeGitHub(), self.state()
        st["first_seen"] = {SHA_NEW: 0}
        with mock.patch.object(updater, "console_uid", lambda: None):
            self.assertEqual(updater.decide(POLICY, st, 10 ** 6, gh)[0], "wait")


class CandidateTests(Base):
    def setUp(self):
        super().setUp()
        self.tree = Path(self.root, "netguard-" + SHA_NEW)
        self.version = self.tree / "macos/netguard/__init__.py"
        self.version.parent.mkdir(parents=True)
        self.version.write_text('VERSION = "' + updater.VERSION + '"')
        self.current = {"source": {"commit": SHA_OLD}, "version": updater.VERSION, "updated_at": time.time()}
        Path(updater.paths.STATUS).write_text(json.dumps(self.current))
        self.head = mock.patch.object(updater, "branch_head", return_value=SHA_NEW).start()
        self.checked = mock.patch.object(updater, "ci_passed", return_value="u").start()

    def test_withdrawn_acceptance_during_download(self):
        self.checked.return_value = None
        with self.assertRaises(updater.UpdateHeld):
            self.validate()

    def validate(self):
        updater.validate_candidate(str(self.tree), POLICY, SHA_NEW, self.state())

    def test_numeric_versions_and_stable_precedence(self):
        self.validate()
        self.assertLess(updater.version_key("1.9.10-mac"), updater.version_key("1.10.0-mac"))
        self.assertLess(updater.version_key("2.0.0-dev-mac"), updater.version_key("2.0.0-mac"))
        # Compare a development candidate to its matching stable release,
        # independently of the version packaged by the working tree.
        self.version.write_text('VERSION = "2.0.0-dev-mac"')
        current = dict(self.current, version="2.0.0-mac")
        Path(updater.paths.STATUS).write_text(json.dumps(current))
        with mock.patch.object(updater, "VERSION", current["version"]):
            with self.assertRaisesRegex(updater.UpdateHeld, "已阻止降级"):
                self.validate()

    def test_lower_version_never_reaches_installer_even_for_now(self):
        self.version.write_text('VERSION = "1.3.8-mac"')
        st = self.state()
        with mock.patch.object(updater, "fetch_tree", return_value=str(self.tree)), \
                mock.patch.object(updater, "run", side_effect=AssertionError("unexpected installer")):
            result = updater.update_netguard(POLICY, st, time.time(), force=True, fetch=FakeGitHub())
        self.assertEqual(result["action"], "hold")
        self.assertIn("降级", result["note"])
        self.assertEqual(st["bad"], [])

    def test_unknown_version_or_unexpected_archive(self):
        with self.assertRaises(updater.UpdateHeld):
            updater.validate_candidate(str(self.tree.parent), POLICY, SHA_NEW, self.state())
        self.version.write_text('VERSION = "latest"')
        with self.assertRaises(updater.UpdateHeld):
            self.validate()

    def test_changes_while_downloading_abort(self):
        for changes in (dict(source={"commit": SHA_NEW}), dict(version="1.3.8-mac"),
                        dict(pending={"prev": {}}), dict(updated_at=time.time() - 60)):
            Path(updater.paths.STATUS).write_text(json.dumps(dict(self.current, **changes)))
            with self.assertRaises(updater.UpdateHeld):
                self.validate()
        Path(updater.paths.STATUS).write_text(json.dumps(self.current))
        self.head.return_value = SHA_OLD
        with self.assertRaises(updater.UpdateHeld):
            self.validate()
        self.head.return_value = SHA_NEW
        Path(updater.POLICY).write_text(json.dumps(dict(POLICY, enabled=False)))
        with self.assertRaises(updater.UpdateHeld):
            self.validate()


class PolicyTests(Base):
    def test_invalid_or_missing_policy_never_reenables_updates(self):
        path = Path(updater.POLICY)
        path.unlink()
        for raw in (None, "{", "null", "{}", json.dumps(dict(POLICY, enabled="false")),
                    json.dumps(dict(POLICY, soak_hours=-1)), json.dumps(dict(POLICY, jobs=[]))):
            if raw is not None:
                path.write_text(raw)
            with mock.patch.object(updater, "github", side_effect=AssertionError("unexpected network")):
                self.assertEqual(updater.run_once(force=True)["netguard"]["action"], "error")
            self.assertTrue(updater.summary()["policy_error"])
            self.assertFalse(updater.summary()["enabled"])

    def test_off_skips_both_components_and_manual_check_does_not_reenable(self):
        updater.set_enabled(False)
        with mock.patch.object(updater, "follow_claudeguard") as cg, \
                mock.patch.object(updater, "update_netguard", return_value={"action": "current"}) as ng, \
                mock.patch.object(updater.util, "log"):
            self.assertEqual(updater.run_once()["netguard"]["action"], "off")
            ng.assert_not_called()
            self.assertEqual(updater.run_once(force=True)["netguard"]["action"], "current")
            cg.assert_not_called()
        self.assertFalse(updater.summary()["enabled"])
        self.assertTrue(updater.load_policy()["claudeguard"])

    def test_concurrent_toggle_rejected(self):
        with updater.update_lock() as acquired:
            self.assertTrue(acquired)
            self.assertEqual(updater.run_once()["netguard"]["action"], "busy")
            with self.assertRaises(updater.UpdateError):
                updater.set_enabled(False)
        self.assertTrue(updater.summary()["enabled"])

    def test_cli_never_reports_failure_as_success(self):
        import io
        with mock.patch.object(updater.os, "geteuid", return_value=0), mock.patch("sys.stdout", io.StringIO()):
            for result in ({"action": "install", "ok": False}, {"action": "error"}, {"action": "busy"}):
                with mock.patch.object(updater, "run_once", return_value={"netguard": result}):
                    self.assertNotEqual(updater.main(["now"]), 0)


class UpdateFlowTests(Base):
    def test_success_records_the_commit(self):
        gh, st = FakeGitHub(), self.state()
        st["first_seen"] = {SHA_NEW: 0}
        out = updater.update_netguard(POLICY, st, 10 ** 6, fetch=gh, installer=lambda *a: (True, "ok"))
        self.assertTrue(out["ok"])
        self.assertEqual(st["installed"], SHA_NEW)

    def test_failure_marks_bad_and_keeps_the_old_commit(self):
        gh, st = FakeGitHub(), self.state()
        st["first_seen"] = {SHA_NEW: 0}
        out = updater.update_netguard(POLICY, st, 10 ** 6, fetch=gh, installer=lambda *a: (False, "rolled back"))
        self.assertFalse(out["ok"])
        self.assertEqual(st["installed"], SHA_OLD)
        self.assertIn(SHA_NEW, st["bad"])
        self.assertEqual(st["history"][-1]["result"], "unconfirmed")
        self.assertNotIn("_recovery", st)

    def test_rollback_never_restores_an_older_backup(self):
        old_backup = os.path.join(self.root, "backup-old")
        os.makedirs(os.path.join(old_backup, "lib"))
        with open(updater.LAST_BACKUP, "w") as stream:
            stream.write(old_backup + "\n")
        os.utime(updater.LAST_BACKUP, (1000, 1000))
        services = []
        with mock.patch.object(updater, "ensure_services", lambda: services.append(1)):
            ok, note = updater.rollback("x", since=time.time())
        self.assertFalse(ok)
        self.assertIn("原版本未受影响", note)
        self.assertEqual(services, [1])  # the installer had stopped the daemon: bring it back

    def test_health_check(self):
        now = time.time()
        with mock.patch.object(updater, "daemon_ok", lambda label: True):
            good = lambda: {"updated_at": now + 1, "version": "1.2.0-mac", "wanted_killswitch": True,
                            "killswitch_complete": True}
            self.assertTrue(updater.healthy("1.2.0-mac", now, good, sleep=lambda s: None)[0])
            broken = lambda: dict(good(), killswitch_complete=False)
            ok, why = updater.healthy("1.2.0-mac", now, broken, sleep=lambda s: None, deadline=0.01)
            self.assertFalse(ok)
            old = lambda: dict(good(), version="1.1.0-mac")
            ok, why = updater.healthy("1.2.0-mac", now, old, sleep=lambda s: None, deadline=0.01)
            self.assertIn("1.1.0-mac", why)


class ClaudeGuardFollowTests(Base):
    def pin(self, **kw):
        path = os.path.join(self.root, "pin.json")
        base = "https://github.com/fenghualu-bb/netguard/releases/download/claudeguard-2.2/"
        data = dict(kind="pkg", version="2.2", url=base + "ClaudeGuard.pkg", sha256="0" * 64,
                    source_url=base + "ClaudeGuard-2.2-source.tar.gz", source_sha256="1" * 64,
                    upstream_tag="v2.2", upstream_commit="a" * 40, installer_team_id="EXAMPLE123")
        data.update(kw)
        with open(path, "w") as stream:
            json.dump(data, stream)
        return path

    def test_source_pin_keeps_the_existing_install(self):
        out = updater.follow_claudeguard(POLICY, {}, 0, pin_path=self.pin(kind="source", version="61b61e1"))
        self.assertEqual(out["action"], "keep")

    def test_pkg_pin_installs_once_and_checks_it_runs(self):
        st, installs = {}, []
        out = updater.follow_claudeguard(POLICY, st, 0, pin_path=self.pin(), installer=installs.append,
                                         running=lambda: True, sleep=lambda s: None)
        self.assertEqual(out["action"], "installed")
        self.assertEqual(st["claudeguard_installed"], "2.2")
        out = updater.follow_claudeguard(POLICY, st, 0, pin_path=self.pin(), installer=installs.append)
        self.assertEqual((out["action"], len(installs)), ("current", 1))

    def test_not_running_afterwards_stops_retrying(self):
        st = {}
        out = updater.follow_claudeguard(POLICY, st, 0, pin_path=self.pin(), installer=lambda p: None,
                                         running=lambda: False, sleep=lambda s: None)
        self.assertEqual(out["action"], "failed")
        out = updater.follow_claudeguard(POLICY, st, 0, pin_path=self.pin(), installer=lambda p: 1 / 0)
        self.assertEqual(out["action"], "skip")

    def test_wrong_hash_is_refused(self):
        st = {}
        with mock.patch.object(updater, "download", lambda url, target, timeout=900: Path(target).write_bytes(b"x")):
            out = updater.follow_claudeguard(POLICY, st, 0, pin_path=self.pin())
        self.assertEqual(out["action"], "failed")
        self.assertIn("哈希不符", out["note"])

    def test_old_or_malformed_pin_cannot_trigger_download(self):
        with mock.patch.object(updater, "download", side_effect=AssertionError("unexpected download")):
            p = Path(self.pin())
            old = json.loads(p.read_text())
            for field in ("installer_team_id", "upstream_commit", "source_sha256"):
                del old[field]
            p.write_text(json.dumps(old))
            self.assertEqual(updater.follow_claudeguard(POLICY, {}, 0, pin_path=p)["action"], "hold")
            for change in (dict(version="../x"), dict(upstream_tag="v2.6"), dict(installer_team_id=""),
                           dict(url="https://example.invalid/ClaudeGuard.pkg"), dict(upstream_commit="missing"),
                           dict(source_url="https://example.invalid/source.tar.gz")):
                with self.subTest(change=change):
                    self.assertEqual(updater.follow_claudeguard(POLICY, {}, 0, pin_path=self.pin(**change))["action"],
                                     "hold")
            state = dict(claudeguard_installed="2.10")
            self.assertEqual(updater.follow_claudeguard(POLICY, state, 0, pin_path=self.pin())["action"], "hold")

    def test_untrusted_pin_permissions_and_links_are_held(self):
        p = Path(self.pin())
        with mock.patch.object(updater, "download", side_effect=AssertionError("unexpected download")):
            p.chmod(0o666)
            self.assertEqual(updater.follow_claudeguard(POLICY, {}, 0, pin_path=p)["action"], "hold")
            p.chmod(0o644)
            link = p.with_name("symlink")
            link.symlink_to(p)
            self.assertEqual(updater.follow_claudeguard(POLICY, {}, 0, pin_path=link)["action"], "hold")

    def test_authenticate_exact_installer_before_use(self):
        import hashlib
        import subprocess
        package = b"mock package"
        path = self.pin(sha256=hashlib.sha256(package).hexdigest())
        signer = "Developer ID Installer: Example (EXAMPLE123)"
        for failure in ["signer", "pkgutil", "gatekeeper", "changed", "ok"]:
            def run(args, **kwargs):
                if args[1] == "--check-signature":
                    return subprocess.CompletedProcess(args, int(failure == "pkgutil"),
                                                       "1. " + (signer if failure != "signer" else "unsigned"), "")
                if args[1] == "--assess":
                    if failure == "changed":
                        Path(args[-1]).write_bytes(b"different")
                    return subprocess.CompletedProcess(args, int(failure == "gatekeeper"), "", "origin=" + signer)
                self.assertEqual((failure, args[0]), ("ok", "/usr/sbin/installer"))
                return subprocess.CompletedProcess(args, 0, "", "")

            with self.subTest(failure=failure), mock.patch.object(updater, "run", side_effect=run), \
                    mock.patch.object(updater, "download", lambda u, p: Path(p).write_bytes(package)):
                result = updater.follow_claudeguard(POLICY, {}, 0, pin_path=path, running=lambda: True)
                self.assertEqual(result["action"], "installed" if failure == "ok" else "failed")
                self.assertEqual(list(Path(updater.WORK).iterdir()), [])

    def test_shipped_pin_is_valid(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, "upstream", "claudeguard.json")) as stream:
            pin = json.load(stream)
        self.assertIn(pin["kind"], ("source", "pkg"))
        if pin["kind"] == "pkg":
            self.assertTrue(pin["url"].startswith("https://github.com/fenghualu-bb/netguard/releases/download/"))
            self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()


class ArchiveTests(Base):
    def make(self, target, members):
        import io
        import tarfile
        with tarfile.open(target, "w:gz") as tar:
            for name, kind in members:
                info = tarfile.TarInfo(name)
                if kind == "file":
                    data = b"#!/bin/bash\n"
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                elif kind == "dir":
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755  # as in GitHub's tarballs
                    tar.addfile(info)
                else:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    tar.addfile(info)

    def fetch(self, members):
        with mock.patch.object(updater, "download", lambda url, target, timeout=900: self.make(target, members)):
            return updater.fetch_tree(POLICY, SHA_NEW)

    def test_normal_archive(self):
        tree = self.fetch([("netguard-x", "dir"), ("netguard-x/macos", "dir"), ("netguard-x/macos/install.sh", "file")])
        self.assertTrue(os.path.isfile(os.path.join(tree, "macos", "install.sh")))
        self.assertEqual(oct(os.stat(updater.WORK).st_mode & 0o777), "0o700")

    def test_links_and_escapes_are_refused(self):
        for bad in (("netguard-x/macos/link", "link"), ("../evil", "file"), ("/abs", "file")):
            with self.subTest(bad=bad):
                with self.assertRaises(updater.UpdateError):
                    self.fetch([("netguard-x/macos/install.sh", "file"), bad])


class UpdateSafetyTests(Base):
    def test_rejects_wrong_commit_stale_proof_or_lost_protection(self):
        now = 1_800_000_000
        guard = dict(enabled=True, last_check=now, last_verified=now)
        current = dict(phase="protected", guard=guard, source={"commit": SHA_NEW}, updated_at=now,
                       wanted_killswitch=True, killswitch_complete=True, claude_block=False, direct=True)
        self.assertIsNone(updater.health_problem(current, current, SHA_NEW, now))
        for patch in (dict(source={"commit": SHA_OLD}), dict(phase="degraded"), dict(phase="initializing"),
                      dict(phase="unverified"), dict(phase="off", wanted_killswitch=False), dict(direct=False),
                      dict(guard=dict(guard, last_verified=now-31)), dict(guard=dict(guard, last_check=now+5)),
                      dict(guard=dict(guard, check_error="broken")), dict(guard=dict(guard, enabled=False)),
                      dict(phase="isolated"), dict(killswitch_complete=False), dict(pending={"prev": {}})):
            with self.subTest(patch=patch):
                self.assertTrue(updater.health_problem(dict(current, **patch), current, SHA_NEW, now))
        locked = dict(current, phase="isolated", claude_block=True, guard=dict(guard, lockdown=True, last_verified=0))
        self.assertIsNone(updater.health_problem(locked, current, SHA_NEW, now))

    def test_rollback_restores_code_source_and_python_without_reverting_live_guard(self):
        root = Path(self.root)
        backup = root / "backup-20261217"
        for name in ("lib", "bin"):
            (backup / name).mkdir(parents=True)
            (backup / name / "version").write_text("v1")
            (root / name).mkdir()
            (root / name / "version").write_text("v2")
        (backup / "source.json").write_text(json.dumps({"commit": SHA_OLD}))
        (backup / "python-path").write_text("/old/python")
        (root / "source.json").write_text(json.dumps({"commit": SHA_NEW}))
        (root / "state.json").write_text("locked")
        (backup / "state.json").write_text("unlocked")
        Path(updater.LAST_BACKUP).write_text(str(backup))
        with mock.patch.object(updater.paths, "ROOT", str(root)), mock.patch.object(updater, "ensure_services"), \
                mock.patch.object(updater, "run", side_effect=AssertionError("unexpected command")):
            self.assertTrue(updater.rollback("test")[0])
        self.assertEqual((root / "state.json").read_text(), "locked")
        self.assertEqual((root / "lib/version").read_text(), "v1")
        self.assertEqual(json.loads((root / "source.json").read_text())["commit"], SHA_OLD)
        self.assertEqual((root / "python-path").read_text(), "/old/python")
