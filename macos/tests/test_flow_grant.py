"""Exercise the daemon side of the optional content filter, using only fixtures."""
import json
from pathlib import Path
import unittest
from unittest import mock

from test_direct_mode import enabled
from netguard import config, paths, policy, state


class FlowGrant(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.probes, self.clock, _, _ = enabled(
            self, require_claudeguard=False, require_global_mode=True)
        self.s.tick()
        self.assertIsNotNone(self.grant())

    def grant(self):
        return json.loads(Path(paths.STATE).read_text())["flow_grant"]

    def test_atomic_lock_invalidates_before_enforcement(self):
        observed = []
        self.s._killer = lambda: observed.append(self.grant()) or 1
        self.probes.claude_ip = "192.0.2.87"
        self.s.tick()
        self.assertTrue(self.s.read_guard()["lockdown"])
        self.assertEqual(observed, [None])
        self.assertIsNone(self.grant())

    def test_heartbeat_and_restart_cannot_renew_old_permission(self):
        old = self.grant()
        self.assertEqual(old["ttl"], policy.EXIT_TTL)
        self.clock.advance(policy.EXIT_TTL)
        self.assertNotEqual(self.s.write_status()["phase"], "protected")
        self.assertEqual(old, self.grant())
        saved, guard = state.read()
        self.assertNotIn("flow_grant", saved)
        state.commit(saved, guard)
        self.assertIsNone(self.grant())

    def test_inconclusive_tick_and_recovery(self):
        self.probes.claude_ip = None
        self.s.tick()
        self.assertIsNone(self.grant())
        self.probes.claude_ip = "203.0.113.10"
        self.s.tick()
        self.assertIsNotNone(self.grant())
        self.s._record_failure(RuntimeError("probe failed"))
        self.assertIsNone(self.grant())

    def test_grace_period_cannot_authorize_suspect_traffic(self):
        self.probes.mode = "rule"
        self.s.tick()
        self.assertIsNone(self.grant())

    def test_config_changed_during_probe(self):
        previous = self.s.observe

        def changed(*args, **kwargs):
            result = previous(*args, **kwargs)
            config.save(dict(self.s.cfg, whitelist=["192.0.2.1"]))
            return result
        with mock.patch.object(self.s, "observe", changed):
            self.s.tick()
        self.assertIsNone(self.grant())

    def test_proof_needs_intact_pf_and_explicit_checks(self):
        for field, value in [("token_live", False), ("complete", False)]:
            snapshot, guard = state.read()
            guard["observations"]["integrity"][field] = value
            self.assertIsNone(policy.flow_grant(snapshot, guard, self.s.cfg, self.s._cfg_stamp, self.clock()))
        for field, value in [("egress_checked", False), ("policy_key", None), ("mode_unknown", True),
                             ("path_changed", True), ("claude_egress_ok", False), ("tun_binding", None),
                             ("identity", None), ("claude_egress", "192.0.2.7"), ("egress", "192.0.2.8")]:
            snapshot, guard = state.read()
            guard["observations"][field] = value
            self.assertIsNone(policy.flow_grant(snapshot, guard, self.s.cfg, self.s._cfg_stamp, self.clock()))
