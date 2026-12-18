"""Only synthetic release metadata and mock process responses. No package is executed."""
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("upstream", ROOT / "macos/ci/upstream.py")
mirror = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mirror)
TEAM = "EXAMPLE123"
COMMIT = "a" * 40
TAG = "v2.3"
PACKAGE = b"synthetic package bytes"
SOURCE = b"synthetic archive bytes"
SIGNER = "Developer ID Installer: Example (" + TEAM + ")"


class SupplyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.asset = dict(name=mirror.PKG, id=3, state="uploaded", browser_download_url=mirror.package_url(TAG),
                          digest="sha256:" + mirror.digest(PACKAGE))
        self.release = dict(tag_name=TAG, id=2, draft=False, prerelease=False, assets=[self.asset])
        self.tag = dict(ref="refs/tags/" + TAG, object=dict(type="commit", sha=COMMIT))
        self.api = {"/releases/latest": self.release, "/git/ref/tags/" + TAG: self.tag}
        self.files = {"https://codeload.github.com/ivblz/ClaudeGuard/tar.gz/" + COMMIT: SOURCE,
                      mirror.package_url(TAG): PACKAGE}
        self.swap(mirror, "api", side_effect=self.api.__getitem__)
        self.swap(mirror, "fetch", side_effect=lambda url, *_: self.files[url])
        self.process = self.swap(mirror.subprocess, "run", side_effect=AssertionError("unexpected subprocess"))
        pin = self.work / "pin.json"
        pin.write_text('{"version":"2.2"}')
        self.swap(mirror, "PIN", pin)
        env = patch.dict(os.environ, {"GITHUB_REPOSITORY": mirror.REPO, "GITHUB_REF": "refs/heads/main",
                                      "GITHUB_EVENT_NAME": "schedule", "GITHUB_SHA": "d" * 40,
                                      "GITHUB_OUTPUT": str(self.work / "output")})
        env.start()
        self.addCleanup(env.stop)
        self.info = mirror.resolve("2.2", TEAM)[0]
        self.fingerprint = mirror.fingerprint(self.info)

    def swap(self, obj, key, *args, **kwargs):
        sub = patch.object(obj, key, *args, **kwargs)
        self.addCleanup(sub.stop)
        return sub.start()

    def test_empty_pin_keeps_read_only_checks_but_no_promotion(self):
        with patch("sys.stdout", new_callable=io.StringIO):
            mirror.prepare("discover", self.work, "", "")
        self.assertIn("promote=false", (self.work / "output").read_text())
        self.assertNotIn("team", mirror.resolve("2.2", "")[0])
        self.assertNotIn("team", mirror.resolve("2.3", TEAM)[0])
        self.assertNotIn("team", mirror.resolve("2.10", TEAM)[0])
        with self.assertRaises(mirror.Refused):
            mirror.prepare("stage", self.work, "", self.fingerprint)
        with self.assertRaises(mirror.Refused):
            mirror.resolve("2.2", "invalid")

    def test_reject_release_strings_before_use_in_paths(self):
        for tag in ["v1/2", "v02.2", "v2.3\nother=bad", "v2.3/../4", "v2.3;change", "v2.3-rc1"]:
            with self.subTest(tag=tag), self.assertRaises(mirror.Refused):
                self.release["tag_name"] = tag
                mirror.resolve("2.2", TEAM)

    def test_reject_missing_or_unexpected_asset(self):
        for change in ({"digest": None}, {"digest": "sha256:1234"}, {"state": "new"},
                       {"browser_download_url": "https://example.invalid/" + mirror.PKG}):
            with self.subTest(change=change), patch.dict(self.asset, change), self.assertRaises(mirror.Refused):
                mirror.resolve("2.2", TEAM)
        self.release["assets"].append(dict(self.asset))
        with self.assertRaises(mirror.Refused):
            mirror.resolve("2.2", TEAM)

    def test_annotated_tag_is_bound_to_commit(self):
        self.tag["object"] = dict(type="tag", sha="b" * 40)
        annotation = dict(sha="b" * 40, tag=TAG, object=dict(type="commit", sha=COMMIT))
        self.api["/git/tags/" + "b" * 40] = annotation
        self.assertEqual(mirror.resolve("2.2", TEAM)[0], self.info)
        annotation["tag"] = "v2.9"
        with self.assertRaises(mirror.Refused):
            mirror.resolve("2.2", TEAM)

    def test_release_drift_rejected_in_all_jobs(self):
        for target, key in [(self.release, "id"), (self.asset, "id")]:
            with patch.dict(target, {key: 88}):
                for mode in ("stage", "signature", "source"):
                    with self.subTest(mode=mode), self.assertRaises(mirror.Refused):
                        mirror.prepare(mode, self.work, TEAM, self.fingerprint)
        for url in self.files:
            with patch.dict(self.files, {url: b"altered"}), self.assertRaises(mirror.Refused):
                mirror.prepare("stage", self.work, TEAM, self.fingerprint)

    def test_archive_must_stay_in_exact_commit_root(self):
        for i, (name, kind) in enumerate([("different/install.sh", tarfile.REGTYPE),
                                          ("ClaudeGuard-" + COMMIT + "/../file", tarfile.REGTYPE),
                                          ("ClaudeGuard-" + COMMIT + "/file", tarfile.SYMTYPE),
                                          ("ClaudeGuard-" + COMMIT + "/file", tarfile.REGTYPE)]):
            path = self.work / str(i)
            data = io.BytesIO()
            with tarfile.open(mode="w:gz", fileobj=data) as archive:
                item = tarfile.TarInfo(name)
                item.type = kind
                archive.addfile(item)
            if i < 3:
                with self.assertRaises(mirror.Refused):
                    mirror.unpack(data.getvalue(), path, COMMIT)
            else:
                mirror.unpack(data.getvalue(), path, COMMIT)
                self.assertTrue((path / "file").is_file())

    def signature(self, signer=SIGNER, version="2.3", origin=SIGNER, fail=""):
        def run(args, **kwargs):
            self.assertTrue(kwargs["check"])
            if args[1] == fail:
                raise subprocess.CalledProcessError(1, args)
            if args[1] == "--check-signature":
                return subprocess.CompletedProcess(args, 0, "Chain\n    1. " + signer + "\n 2. Root\n")
            if args[1] == "--assess":
                return subprocess.CompletedProcess(args, 0, "", "origin=" + origin + "\n")
            self.assertEqual(args[1], "--expand")
            directory = Path(args[-1])
            directory.mkdir(exist_ok=True)
            (directory / "PackageInfo").write_text('<pkg-info version="' + version + '"/>')
        self.process.side_effect = run
        mirror.prepare("signature", self.work, TEAM, self.fingerprint)

    def test_signer_must_be_pinned_installer_leaf_and_gatekeeper_origin(self):
        for change in ({"signer": "unsigned"}, {"signer": SIGNER.replace(TEAM, "OTHER12345")},
                       {"signer": SIGNER.replace("Installer", "Application")}, {"origin": "other"},
                       {"signer": "untrusted\n 2. " + SIGNER}, {"version": "2.2"}):
            with self.subTest(change=change), self.assertRaises(mirror.Refused):
                self.signature(**change)
        self.signature()

    def test_signature_or_gatekeeper_process_failure_stops(self):
        for command in ("--check-signature", "--assess", "--expand"):
            with self.subTest(command=command), self.assertRaises(subprocess.CalledProcessError):
                self.signature(fail=command)
            self.assertFalse((self.work / "candidate.json").exists())

    def test_publish_never_unpacks_or_executes_and_rechecks_files(self):
        mirror.prepare("stage", self.work, TEAM, self.fingerprint)
        self.process.assert_not_called()
        with patch.dict(os.environ, GITHUB_EVENT_NAME="push"), self.assertRaises(mirror.Refused):
            mirror.publish(self.work, TEAM, self.fingerprint)
        with self.assertRaises(mirror.Refused):
            mirror.publish(self.work, "OTHER12345", self.fingerprint)
        (self.work / mirror.PKG).write_bytes(b"changed")
        with self.assertRaises(mirror.Refused):
            mirror.publish(self.work, TEAM, self.fingerprint)
        self.process.assert_not_called()

    def test_existing_mirror_with_wrong_asset_cannot_create_pr(self):
        mirror.prepare("stage", self.work, TEAM, self.fingerprint)
        responses = [dict(sha=os.environ["GITHUB_SHA"]), [], [dict(ref="refs/tags/claudeguard-2.3")],
                     dict(tag_name="claudeguard-2.3", draft=False, assets=[])]
        api = self.swap(mirror, "gh", side_effect=list(map(json.dumps, responses)))
        with self.assertRaises(mirror.Refused):
            mirror.publish(self.work, TEAM, self.fingerprint)
        self.assertEqual(api.call_count, 4)

    def test_positive_path_creates_only_the_pin_and_draft_pr(self):
        mirror.prepare("stage", self.work, TEAM, self.fingerprint)
        assets = [self.asset, dict(name=mirror.source_name(self.info), digest="sha256:" + mirror.digest(SOURCE))]
        responses = [dict(sha=os.environ["GITHUB_SHA"]), [], [], None,
                     dict(tag_name="claudeguard-2.3", draft=False, assets=assets),
                     dict(tree=dict(sha="tree")), dict(sha="new"), dict(sha="commit"), None, None]
        fake = self.swap(mirror, "gh", side_effect=list(map(json.dumps, responses)))
        mirror.publish(self.work, TEAM, self.fingerprint)
        calls = fake.call_args_list
        self.assertEqual(calls[3].args[:2], ("release", "create"))
        change, = calls[6].kwargs["payload"]["tree"]
        self.assertEqual(change["path"], str(mirror.PIN))
        pin = json.loads(change["content"])
        self.assertEqual(pin["installer_team_id"], TEAM)
        self.assertEqual(pin["upstream_commit"], COMMIT)
        self.assertEqual(pin["sha256"], mirror.digest(PACKAGE))
        self.assertEqual(calls[-1].args[:3], ("pr", "create", "--draft"))


class WorkflowSafetyTests(unittest.TestCase):
    def test_no_publishing_credentials_in_test_or_discovery_jobs(self):
        yaml = (ROOT / ".github/workflows/upstream.yml").read_text()
        global_policy, jobs = yaml.split("\njobs:\n")
        self.assertIn("permissions:\n  contents: read", global_policy)
        self.assertNotIn(": write", global_policy)
        self.assertNotRegex(jobs, r"actions/(?:cache|upload-artifact|download-artifact)@")
        self.assertEqual(jobs.count("uses:"), jobs.count("persist-credentials: false"))
        self.assertEqual(jobs.count("uses:"), len(re.findall("uses: actions/checkout@[a-f0-9]{40}", jobs)))
        sections = re.split(r"^  ([A-Za-z-]+):\n", jobs, flags=re.M)
        parts = dict(zip(sections[1::2], sections[2::2]))
        for name, job in parts.items():
            if name != "upstream-safety":
                self.assertIn("github.ref == 'refs/heads/main'", job)
                self.assertIn("github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'", job)
            if name not in ("publish", "report"):
                self.assertNotIn(": write", job)
                self.assertNotIn("github.token", job)
        self.assertIn("env -i ", parts["claudeguard"])
        self.assertNotIn("outputs:", parts["claudeguard"])
        self.assertNotIn("outputs:", parts["signature"])
        publish = parts["publish"]
        self.assertIn("needs: [discover, claudeguard, signature]", publish)
        self.assertNotIn("continue-on-error", jobs)
        self.assertNotIn("needs.claudeguard.outputs.", publish)
        self.assertIn("upstream.py stage", publish)
        self.assertNotIn("test_upstream_compat.py", publish)
        self.assertEqual(publish.count("github.token"), 1)
