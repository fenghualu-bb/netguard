"""Publication and CLI boundary. No live endpoints or privileged operations."""
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from fakes import make_service
from flow_fixture import fixture_writer
from netguard import cli, config, paths, policy, state, strict, util

A = "203.0.113.10"
B = "203.0.113.11"


class AdmissionStepsTests(unittest.TestCase):
    def test_pending_desktop_and_browser_fixture_uses_an_actual_gate(self):
        from flow_fixture import admission_steps
        self.assertEqual(list(admission_steps(self)), [True, False, False, False, False, False, False, True])


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.svc, self.pf, pr, self.clock, _, _ = make_service(
            self, whitelist=[A, B], proxy_down="block", require_claudeguard=False)
        config.save(self.svc.cfg)
        self.svc.reload_config()
        pr.egress_ip = pr.claude_ip = A
        self.svc.enable(out=lambda *_: None)
        fixture_writer(self, self.svc)
        for name in ("target", "bound"):
            util.write_text(strict.path(name), "a" * 64 + "\n", mode=0o600)
        self.svc.tick()
        target = patch.object(strict, "target", return_value=A)
        self.addCleanup(target.stop)
        target.start()

    def test_age_begins_at_measurement_never_at_repaint(self):
        original = self.svc.write_status()
        record = original["egress_review"]
        self.assertEqual(record["code"], "observed", record)
        self.assertFalse(record["can_activate"])
        self.assertFalse(original["strict"]["available"])
        self.clock.advance(5)
        other = self.svc.write_status()
        self.assertEqual(record["valid_until"], other["egress_review"]["valid_until"])
        for now in (record["valid_until"], other["updated_at"] - 1):
            stale = policy.status_view(other, now)
            self.assertFalse(stale["egress_review"]["matched"])
            self.assertFalse(stale["flow_authorized"])
        self.assertTrue(other["egress_review"]["matched"])

    def test_nonadmin_preflight_reports_only_diagnostics(self):
        self.svc.write_status()
        out = io.StringIO()
        reader = cli._saved_status
        with patch.object(cli.time, "time", side_effect=self.clock), patch("sys.stdout", out), \
                patch.object(cli, "_saved_status", side_effect=lambda: reader(os.getuid())), \
                patch.object(cli, "_is_root", return_value=False), patch.object(cli, "Service", side_effect=AssertionError), \
                patch("subprocess.Popen", side_effect=AssertionError):
            self.assertNotEqual(cli.main(["preflight", "--json"]), 0)
        info = json.loads(out.getvalue())
        self.assertEqual(info["code"], "observed")
        self.assertFalse(info["can_activate"])
        self.assertNotIn(A, out.getvalue())
        self.assertNotIn(B, out.getvalue())

    def test_preflight_rejects_stale_files_immediately_after_exit(self):
        self.svc.write_status()
        with patch.object(cli.time, "time", side_effect=self.clock):
            self.assertTrue(cli._saved_status(os.getuid())["egress_review"]["matched"])
            self.svc.fixture_writer.kill()
            self.svc.fixture_writer.wait(timeout=3)
            stale = cli._saved_status(os.getuid())
            self.assertFalse(stale["flow_authorized"])
            self.assertEqual(stale["egress_review"]["code"], "unavailable")

    def test_inconsistent_or_damaged_snapshot_cannot_lend_a_positive_label(self):
        status = self.svc.write_status()
        info = status["egress_review"]
        for change in ({"matched": False}, {"headline": ""}, {"next_step": None},
                       {"detail": 42}, {"code": "unexpected"}, {"valid_until": float("nan")},
                       {"can_activate": True}):
            changed = dict(status, egress_review=dict(info, **change))
            self.assertEqual(policy.status_view(changed, self.clock())["egress_review"],
                             policy.expired_review())
        changed = dict(status, egress_review=dict(info, observations={"address": A}))
        self.assertNotIn("observations", policy.status_view(changed, self.clock())["egress_review"])

    def test_reject_before_any_change_even_with_live_legacy_grant(self):
        before = Path(paths.STATE).read_bytes(), self.pf.anchor_text
        self.assertTrue(state.read_with_grant()[2])
        with patch.object(self.svc, "apply_rules", side_effect=AssertionError), \
                patch.object(self.svc, "kill_claude", side_effect=AssertionError), \
                patch.object(strict.strict_probe, "measure", side_effect=AssertionError), \
                patch.object(state, "commit", side_effect=AssertionError):
            with self.assertRaisesRegex(strict.Refused, "末端未验证"):
                strict.change(self.svc, "on")
        self.assertEqual(before, (Path(paths.STATE).read_bytes(), self.pf.anchor_text))
        self.assertFalse(strict.required())

    def test_lock_survives_passive_review(self):
        self.svc.isolate(out=lambda *_: None)
        before = Path(paths.STATE).read_bytes()
        result = self.svc.write_status()["egress_review"]
        self.assertIn(result["code"], ("isolated", "unconfirmed"))
        self.assertFalse(result["can_activate"])
        self.assertEqual(before, Path(paths.STATE).read_bytes())
