"""An existing Claude-only registration binds all grants, not just resume."""
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import config, inspection, service, state, strict


class EnrolledExit(unittest.TestCase):
    def setUp(self):
        for resource in ("socket.socket", "subprocess.Popen", "os.kill"):
            fake = patch(resource, side_effect=AssertionError("real resource"))
            fake.start()
            self.addCleanup(fake.stop)
        # Registration requires a public IPv4 literal. No probe leaves the fixture.
        self.ip = config.DEFAULTS["bypass_probe_targets"][0]
        self.alt = "203.0.113.12"
        self.s, self.pf, self.p, self.clock, *_ = make_service(
            self, whitelist=[self.ip, self.alt], proxy_down="block", exit_check="claude",
            require_claudeguard=False, require_global_mode=True)
        self.p.egress_ip = self.alt  # ordinary traffic may use another exit
        self.p.claude_ip = self.ip
        config.save(self.s.cfg)
        self.s.reload_config()
        strict.enroll(self.s, hashlib.sha256(self.ip.encode("ascii")).hexdigest())
        self.pin = Path(strict.path("target"))
        self.s.enable(out=lambda *_: None)

    def denied(self, code="exit_changed"):
        st, guard, grant = state.read_with_grant()
        self.assertIsNone(grant)
        self.assertTrue(st["claude_block"] and guard["lockdown"] and guard["manual_required"])
        self.assertIn(code, guard["reason_codes"])

    def test_full_sample_blocks_another_whitelisted_ip_without_a_quick_check(self):
        self.s.tick()
        self.assertTrue(state.read_with_grant()[2])
        self.clock.advance(5)
        self.p.claude_ip = self.alt
        self.s.tick()
        self.denied()

    def test_old_lock_cannot_be_released_on_a_different_whitelisted_ip(self):
        self.p.claude_ip = "192.0.2.45"
        self.s.tick()
        self.denied("egress_claude")
        self.assertNotIn("session_hold", self.s.read_state())
        self.p.claude_ip = self.alt
        with self.assertRaises(service.UserError):
            self.s.release(out=lambda *_: None)
        self.assertTrue(self.s.read_guard()["lockdown"])
        self.assertIsNone(state.read_with_grant()[2])

    def test_first_quick_check_after_enable_rejects_another_allowed_ip(self):
        self.p.claude_ip = self.alt
        self.clock.advance(4)
        self.assertTrue(self.s.fast_egress_due())
        self.assertEqual(self.s._fast_finding["key"], "exit_changed")
        self.p.claude_ip = self.ip
        self.s.tick()
        self.denied()

    def test_last_moment_registration_loss_revokes_a_measured_grant(self):
        self.s.tick()
        st, guard, grant = state.read_with_grant()
        self.assertTrue(grant)
        self.pin.unlink()
        self.assertFalse(self.s._publish_decision(st, guard))
        self.denied()

    def test_corrupt_registration_cannot_be_downgraded_to_a_whitelist(self):
        self.pin.write_text("0" * 64)
        self.assertTrue(self.s.claude_exit_problem(False))
        self.s.tick()
        self.denied()

    def test_pin_loss_between_full_samples_cannot_restore_multi_exit(self):
        self.s.tick()
        self.assertTrue(self.s.read_state()["claude_pin_required"])
        self.pin.unlink()
        self.p.claude_ip = self.alt
        self.assertTrue(self.s.claude_exit_problem(False))
        self.clock.advance(5)
        self.s.tick()
        self.denied()

    def test_exact_preflight_and_other_policy_boundaries(self):
        self.p.claude_ip = self.alt
        self.assertTrue(self.s.claude_exit_problem(False))
        self.assertEqual(inspection.enrolled_exit(self.s.cfg, {}), self.ip)
        for cfg, st in [(dict(self.s.cfg, exit_check="both"), {}),
                        (dict(self.s.cfg, proxy_down="direct"), {}),
                        (self.s.cfg, {"strict": {"mode": "paused"}})]:
            self.assertIsNone(inspection.enrolled_exit(cfg, st))
        self.pin.unlink()
        self.assertIsNone(self.s.claude_exit_problem(False))

    def test_off_list_keeps_high_risk_classification(self):
        self.p.claude_ip = "192.0.2.45"
        self.s.tick()
        self.denied("egress_claude")
