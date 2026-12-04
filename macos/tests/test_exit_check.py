"""exit_check "claude": only claude.ai's exit decides; the ordinary exit is shown, never locks."""
import unittest

from fakes import make_service

from netguard import config
from netguard.service import UserError

ROTATING = "192.0.2.77"  # an ordinary exit that is not whitelisted (e.g. a rotating node)


def quiet(*_):
    pass


class ConfigTests(unittest.TestCase):
    def test_default_checks_both(self):
        self.assertEqual(config.validate({})["exit_check"], "both")

    def test_rejects_unknown_value(self):
        with self.assertRaises(config.ConfigError):
            config.validate({"exit_check": "none"})


class ClaudeOnlyTests(unittest.TestCase):
    def service(self):
        svc, pf, pr, clock, kills, notes = make_service(self, exit_check="claude")
        pr.egress_ip = ROTATING
        return svc, pf, pr, clock, kills, notes

    def test_enable_accepts_unlisted_ordinary_exit(self):
        svc, pf, pr, *_ = self.service()
        svc.enable(out=quiet)
        self.assertTrue(svc.read_state()["killswitch"])

    def test_enable_refuses_unlisted_claude_exit(self):
        svc, pf, pr, *_ = self.service()
        pr.claude_ip = "192.0.2.78"
        with self.assertRaises(UserError) as ctx:
            svc.enable(out=quiet)
        self.assertIn("claude.ai 出口", str(ctx.exception))
        self.assertFalse(svc.read_state()["killswitch"])

    def test_enable_refuses_without_claude_exit(self):
        svc, pf, pr, *_ = self.service()
        pr.claude_ip = None
        with self.assertRaises(UserError) as ctx:
            svc.enable(out=quiet)
        self.assertIn("取不到", str(ctx.exception))

    def test_enable_still_needs_a_working_proxy(self):
        svc, pf, pr, *_ = self.service()
        pr.egress_ip = None
        with self.assertRaises(UserError) as ctx:
            svc.enable(out=quiet)
        self.assertIn("无法通过代理联网", str(ctx.exception))

    def test_rotating_ordinary_exit_never_locks(self):
        svc, pf, pr, clock, kills, _ = self.service()
        svc.enable(out=quiet)
        for ip in ("192.0.2.80", "192.0.2.81", "192.0.2.82"):
            pr.egress_ip = ip
            svc.tick()
            clock.advance(10)
        self.assertFalse(svc.read_guard()["lockdown"])
        self.assertEqual(kills, [])
        findings, obs = svc.observe(svc.read_state())
        self.assertFalse(obs["egress_checked"])
        self.assertEqual(obs["egress"], "192.0.2.82")
        self.assertFalse([f for f in findings if f["code"] == "egress"])

    def test_claude_exit_change_locks_on_first_sighting(self):
        svc, pf, pr, clock, kills, _ = self.service()
        svc.enable(out=quiet)
        pr.claude_ip = "192.0.2.90"
        svc.tick()
        self.assertTrue(svc.read_guard()["lockdown"])
        self.assertEqual(len(kills), 1)

    def test_fast_check_watches_claude_exit(self):
        svc, pf, pr, clock, kills, _ = self.service()
        svc.enable(out=quiet)
        svc.tick()
        clock.advance(4)
        pr.egress_ip = "192.0.2.91"
        self.assertFalse(svc.fast_egress_due())  # ordinary exit moved: not decisive
        clock.advance(4)
        pr.claude_ip = "192.0.2.92"
        self.assertTrue(svc.fast_egress_due())

    def test_both_mode_unchanged(self):
        svc, pf, pr, clock, kills, _ = make_service(self)
        svc.enable(out=quiet)
        pr.egress_ip = ROTATING
        svc.tick()
        self.assertTrue(svc.read_guard()["lockdown"])
        findings, obs = svc.observe(svc.read_state())
        self.assertTrue(obs["egress_checked"])


if __name__ == "__main__":
    unittest.main()
