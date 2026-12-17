"""Offline only. Synthetic profiles and log rows. Never sign, install or open sockets."""
from datetime import datetime
import hashlib
from pathlib import Path
import os
import plistlib
import sys
import tempfile
import unittest
from unittest import mock

MAC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MAC))
from extension import signing
from ci import vm_accept

TEAM = "TEST123456"
CERT = b"fixture-public-cert"
FINGERPRINT = hashlib.sha1(CERT).hexdigest().upper()
NAME = "Developer ID Application: Example (" + TEAM + ")"
IDENTITY = '  1) ' + FINGERPRINT + ' "' + NAME + '"'


class SigningTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 1, 1)
        self.profile = {"TeamIdentifier": [TEAM], "ExpirationDate": datetime(2027, 1, 1),
                        "ProvisionsAllDevices": True, "DeveloperCertificates": [CERT],
                        "Entitlements": signing.entitlements(TEAM, signing.HOST)}

    def verify(self, profile):
        signing.validate_profile(profile, TEAM, signing.HOST, FINGERPRINT, self.now)

    def test_team_and_explicit_certificate_selection(self):
        self.assertEqual(signing.select_identity(IDENTITY, TEAM, ""), FINGERPRINT)
        second = IDENTITY.replace(FINGERPRINT, "F" * 40)
        listing = IDENTITY + "\n" + second
        self.assertEqual(signing.select_identity(listing, TEAM, FINGERPRINT), FINGERPRINT)
        for invalid in [listing, "", IDENTITY.replace(TEAM, "OTHER12345"),
                        IDENTITY.replace("Application", "Installer"), IDENTITY.replace("Developer ID", "Apple")]:
            with self.assertRaises(signing.Invalid):
                signing.select_identity(invalid, TEAM, "")

    def test_profile_and_host_extension_separation(self):
        self.verify(self.profile)
        ext = signing.entitlements(TEAM, signing.PROVIDER)
        self.assertNotIn(signing.INSTALL, ext)
        self.assertEqual(ext[signing.NETWORK], ["content-filter-provider-systemextension"])
        with self.assertRaises(signing.Invalid):
            signing.validate_profile(self.profile, TEAM, signing.PROVIDER, FINGERPRINT, self.now)

    def test_invalid_profiles(self):
        for field, value in [("TeamIdentifier", ["OTHER12345"]), ("ExpirationDate", self.now),
                             ("DeveloperCertificates", [b"other"]), ("ProvisionsAllDevices", False),
                             ("ProvisionedDevices", ["other"]), ("Entitlements", {})]:
            with self.subTest(field=field), self.assertRaises(signing.Invalid):
                self.verify(dict(self.profile, **{field: value}))

    def test_reject_capabilities_and_loose_types(self):
        for field, value in [(signing.APPLICATION, TEAM + ".*"), (signing.NETWORK, ["content-filter-provider"]),
                             (signing.INSTALL, 1), (signing.NETWORK, "content-filter-provider-systemextension")]:
            permissions = dict(self.profile["Entitlements"], **{field: value})
            with self.assertRaises(signing.Invalid):
                self.verify(dict(self.profile, Entitlements=permissions))

    def test_no_credentials_in_ci(self):
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), mock.patch.object(signing, "output") as call:
            with self.assertRaises(signing.Invalid):
                signing.credentials()
            call.assert_not_called()

    def test_signing_order_and_publication_boundary(self):
        for mode in ["--unsigned", "--sign", "--notarize"]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as work:
                app = Path(work) / "Test.app"
                profiles = {signing.HOST: b"host", signing.PROVIDER: b"ext"}
                for identifier, bundle in signing.bundles(app):
                    (bundle / "Contents").mkdir(parents=True, exist_ok=True)
                    info = {"CFBundleIdentifier": identifier,
                            "NetworkExtension": {"NEMachServiceName": TEAM + "." + identifier}}
                    if mode == "--unsigned":
                        info["NetworkExtension"]["NEMachServiceName"] = "UNSIGNED00." + identifier
                    (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
                with mock.patch.object(signing, "credentials", return_value=(TEAM, FINGERPRINT, profiles)) as creds, \
                     mock.patch.object(signing, "output", return_value=b'{"status":"Accepted"}') as run, \
                     mock.patch.dict(os.environ, {"NG_NOTARY_PROFILE": "local-alias"}), \
                     mock.patch.object(signing, "verify") as verify:
                    signing.build(app, mode)
                    calls = [call.args for call in run.call_args_list]
                    self.assertEqual(creds.call_count, 0 if mode == "--unsigned" else 1)
                    self.assertEqual([a[-1] for a in calls if a[0].endswith("codesign")],
                                     [] if mode == "--unsigned" else [str(b) for _, b in signing.bundles(app)])
                    self.assertEqual(any("notarytool" in a for a in calls), mode == "--notarize")
                    self.assertEqual(any("staple" in a for a in calls), mode == "--notarize")
                    self.assertEqual(verify.call_count, {"--unsigned": 0, "--sign": 2, "--notarize": 4}[mode])
                    if mode == "--unsigned":
                        run.assert_not_called()


class VMProofTests(unittest.TestCase):
    def setUp(self):
        self.row = {"subsystem": vm_accept.PROVIDER, "category": "VMTest",
                    "timestamp": "2026-01-01 00:00:02.000000+0000",
                    "processImagePath": "/Library/SystemExtensions/12345678-1234-1234-1234-123456789abc/" +
                                        vm_accept.EXTENSION + "/" + vm_accept.EXE,
                    "eventMessage": "NG_VM_DROP pid=101 port=51789"}

    def test_matching_event_only(self):
        def matches(row):
            return vm_accept.matching_event(row, 101, 51789, 1767225600, 1767225610)
        self.assertTrue(matches(self.row))
        for field, value in [("subsystem", "other"), ("category", "other"), ("processImagePath", "/tmp/other"),
                             ("timestamp", "2025-01-01 00:00:02.000000+0000"), ("timestamp", ""),
                             ("eventMessage", "NG_VM_DROP pid=101 port=8888"),
                             ("eventMessage", "NG_VM_DROP pid=100 port=51789")]:
            self.assertFalse(matches(dict(self.row, **{field: value})))

    def test_timeout_alone_cannot_pass(self):
        with mock.patch.object(vm_accept, "read_command", return_value=""):
            with self.assertRaises(RuntimeError):
                vm_accept.check_drop(101, 51789, 1767225600, 1767225610, TEAM)

    def test_non_guest_refusal_precedes_launch(self):
        with mock.patch.object(vm_accept, "is_guest", return_value=False), \
             mock.patch.object(vm_accept, "client") as start:
            with self.assertRaises(RuntimeError):
                vm_accept.main()
            start.assert_not_called()

    def test_no_enforcer(self):
        with mock.patch.object(vm_accept, "is_guest", return_value=True), \
             mock.patch.object(vm_accept.os.path, "lexists", return_value=True):
            with self.assertRaises(RuntimeError):
                vm_accept.clean_guest()
