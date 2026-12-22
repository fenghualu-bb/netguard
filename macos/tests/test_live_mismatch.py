"""A fresh grant must not outlive an explicit, non-whitelisted exit.

Only temporary snapshots, the fake probe, the fake firewall and recorded actions.
"""
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from fakes import make_service
from netguard import config, continuity, events, paths, quick, state
from test_direct_mode import enabled


GOOD = "203.0.113.10"
BAD = "192.0.2.31"


class RoutineMismatch(unittest.TestCase):
    def start(self, *, direct=False, **policy):
        if direct:
            values = enabled(self, **policy)
        else:
            values = make_service(self, proxy_down="block", **policy)
            config.save(values[0].cfg)
            values[0].enable(out=lambda *_: None)
        self.s, self.pf, self.p, self.clock, self.kills, _ = values
        self.s.tick()
        current, guard, grant = state.read_with_grant()
        self.assertTrue(grant and current["killswitch"] and guard["last_verified"])
        self.assertFalse(current["claude_block"] or guard["lockdown"] or self.kills)
        self.clock.advance(2)
        self.start_at = self.clock()

    def restricted(self, expected):
        current, guard, grant = state.read_with_grant()
        self.assertTrue(current["killswitch"] and current["claude_block"])
        self.assertTrue(guard["lockdown"] and guard["manual_required"])
        self.assertIn(expected, guard["reason_codes"])
        self.assertEqual(guard["triggers"], 1)
        self.assertEqual(self.kills, [self.start_at])
        self.assertIsNone(grant)

    def test_ordinary_result_is_enforced_before_second_probe_even_if_both_deny(self):
        self.start()
        self.p.egress_ip = BAD

        def second(url, *, isolated):
            self.restricted("egress")
            self.assertTrue(isolated)
            self.assertTrue(self.pf.table)
            self.assertIn("ng_claude", self.pf.anchor_text)
            self.clock.advance(8)
            return BAD

        with patch.object(self.p, "claude_egress", side_effect=second) as probe:
            self.s.tick()
        probe.assert_called_once()
        self.restricted("egress")
        self.restricted("egress_claude")
        self.assertEqual([e["type"] for e in events.read(100) if e["type"] == "trigger"], ["trigger"])

    def test_exception_after_wrong_ordinary_address_cannot_drop_the_veto(self):
        self.start()
        self.p.egress_ip = BAD
        with patch.object(self.p, "claude_egress", side_effect=OSError("lost second probe")):
            with self.assertRaises(OSError) as failure:
                self.s.tick()
        self.s._record_failure(failure.exception)
        self.restricted("egress")
        self.p.egress_ip = GOOD
        self.s.tick()
        self.restricted("egress")

    def test_wrong_claude_address_is_enforced_before_helper_inventory(self):
        self.start(exit_check="claude", require_claudeguard=True)
        self.p.claude_ip = BAD
        self.p.egress_ip = BAD  # Informational, not a veto in this policy.

        def inventory(*_):
            self.restricted("egress_claude")
            self.assertNotIn("egress", self.s.read_guard()["reason_codes"])
            self.clock.advance(9)
            return dict(self.p.cg, helper_loaded=False)

        with patch.object(self.p, "claudeguard", side_effect=inventory) as query:
            self.s.tick()
        query.assert_called_once()
        self.restricted("egress_claude")
        self.assertIn("guard_helper", self.s.read_guard()["reason_codes"])

    def test_inventory_crash_does_not_erase_wrong_claude_address(self):
        self.start()
        self.p.claude_ip = BAD
        with patch.object(self.p, "claudeguard", side_effect=OSError("inventory unavailable")):
            with self.assertRaises(OSError) as failure:
                self.s.tick()
        self.s._record_failure(failure.exception)
        self.restricted("egress_claude")
        self.assertTrue(self.pf.table)

    def test_failed_isolation_reload_cannot_restore_the_old_grant(self):
        self.start()
        self.p.claude_ip = BAD
        self.pf.fail_load = True
        with patch.object(self.p, "claudeguard", side_effect=OSError("unavailable")):
            with self.assertRaises(OSError):
                self.s.tick()
        self.restricted("egress_claude")
        self.assertIsNone(self.s.read_state()["rules_fp"])
        self.pf.fail_load = False
        self.p.claude_ip = GOOD
        self.s.tick()
        self.restricted("egress_claude")
        self.assertTrue(self.pf.table)

    def test_explicit_wrong_address_during_continuity_precedes_inventory(self):
        self.start(direct=True, exit_check="claude", require_global_mode=True, require_claudeguard=False)
        self.p.quick_trace = Mock(return_value=quick.Sample(ip=BAD))
        with patch.object(continuity, "enabled", return_value=True), \
                patch.object(self.p, "flclash_ui", side_effect=OSError("late inventory")):
            with self.assertRaises(OSError):
                self.s.tick()
        self.p.quick_trace.assert_called_once()
        self.restricted("egress_claude")
        self.assertFalse(self.s.read_guard()["observations"].get("continuity_pending"))

    def test_second_probe_loses_tunnel_after_ordinary_mismatch(self):
        self.start(direct=True)
        self.p.egress_ip = BAD

        def changed(*args, **kwargs):
            self.p.route = "en0"
            return GOOD

        with patch.object(self.p, "claude_egress", side_effect=changed):
            self.s.tick()
        self.restricted("egress")
        self.assertIn("proxy_down", self.s.read_guard()["reason_codes"])
        self.assertFalse(self.s.read_state()["direct_check"]["primary"])
        self.p.egress_ip, self.p.route = GOOD, None
        self.s.tick()
        self.restricted("egress")

    def test_manual_verification_is_still_read_only(self):
        self.start()
        self.p.egress_ip = self.p.claude_ip = BAD
        before = Path(paths.STATE).read_bytes(), self.pf.anchor_text
        current = self.s.read_state()
        integ = dict(self.s.integrity(current), token_live=self.s.token_live())
        findings, obs = self.s.observe(current, integ, require=True)
        self.assertEqual({item["key"] for item in findings}, {"egress", "egress_claude"})
        self.assertIn("claudeguard", obs)
        self.assertFalse(self.kills)
        self.assertEqual(before, (Path(paths.STATE).read_bytes(), self.pf.anchor_text))

    def test_informational_mismatch_is_not_a_trigger(self):
        self.start(exit_check="claude")
        self.p.egress_ip = BAD
        self.s.tick()
        current, guard, grant = state.read_with_grant()
        self.assertFalse(self.kills or current["claude_block"] or guard["lockdown"])
        self.assertTrue(grant)
