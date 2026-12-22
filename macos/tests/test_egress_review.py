"""Synthetic snapshots only. The review has no service, network or disk dependencies."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from netguard import config, egress_review, policy, state


TARGET = "203.0.113.10"
OTHER = "203.0.113.11"
NOW = 1000


class EgressReviewTests(unittest.TestCase):
    def setUp(self):
        self.cfg = config.validate({"whitelist": [TARGET, OTHER]})
        self.integrity = dict(complete=True, token_live=True, rules_match=True, pf_enabled=True)
        self.state = dict(state.STATE_DEFAULTS, killswitch=True, dns_block=True)
        self.obs = dict(checked_at=NOW, policy_key=policy.config_key(self.cfg), proxy_up=True,
                        tun="utun1", route="utun1", identity="secret-core", tun_binding="secret-binding",
                        egress=TARGET, claude_egress=TARGET, egress_checked=True, egress_ok=True,
                        claude_egress_ok=True, integrity=self.integrity.copy(), foreign_permits=[])
        self.guard = dict(state.GUARD_DEFAULTS, observations=self.obs, last_verified=NOW, last_check=NOW)
        self.args = dict(target=TARGET, now=NOW, phase="protected", authorized=True, integrity=self.integrity)

    def review(self, expected, **kwargs):
        result = egress_review.evaluate(self.state, self.guard, self.cfg, **dict(self.args, **kwargs))
        self.assertEqual(result["code"], expected)
        self.assertIs(result["matched"], expected == "observed")
        self.assertIs(result["can_activate"], False)
        for field in ("headline", "detail", "next_step"):
            self.assertTrue(result[field].strip())
        for secret in (TARGET, OTHER, "secret-", "utun1"):
            self.assertNotIn(secret, str(result))
        return result

    def lock(self, manual=False):
        self.guard.update(lockdown=True, manual_required=manual, reason_codes=["unverified"],
                          reasons=["secret-trigger"], last_verified=0)
        self.state.update(claude_block=True)
        self.integrity.update(table_match=True)
        self.args.update(phase="isolated", authorized=False)

    def test_read_only_and_no_activation(self):
        inputs = self.state, self.guard, self.cfg, self.args
        original = deepcopy(inputs)
        with patch("builtins.open", side_effect=AssertionError), \
                patch("socket.socket", side_effect=AssertionError), \
                patch("subprocess.Popen", side_effect=AssertionError), \
                patch.object(state, "commit", side_effect=AssertionError):
            result = self.review("observed")
        self.assertEqual(inputs, original)
        self.assertIn("无法证明", result["detail"])
        self.assertIn("上游", result["next_step"])

    def test_never_adopt_an_observed_address(self):
        for target in (None, "", TARGET + "/32", "203.0.113.99", "2001:db8::1"):
            self.review("no_target", target=target)

    def test_different_whitelisted_exit_and_partial_pair(self):
        for field in ("egress", "claude_egress"):
            with self.subTest(field=field):
                self.guard["observations"] = dict(self.obs, **{field: OTHER})
                self.review("mismatch", phase="unverified", authorized=False)
        self.guard["observations"] = dict(self.obs, claude_egress="2001:db8::1", egress=None)
        self.review("mismatch")

    def test_ordinary_is_only_informational(self):
        self.cfg.update(exit_check="claude")
        self.obs.update(egress_checked=False, policy_key=policy.config_key(self.cfg))
        self.assertIn("仅供参考", self.review("unavailable")["headline"])
        self.obs.update(egress_checked=True)
        self.review("unavailable")

    def test_incomplete_response_is_not_a_mismatch(self):
        for key, value in (("egress", None), ("claude_egress", "secret-malformed"),
                           ("egress_why", "secret-error"), ("probe_inconclusive", True)):
            self.guard["observations"] = dict(self.obs, **{key: value})
            self.assertIn("不完整", self.review("unavailable")["headline"])

    def test_expiry_uses_observation_not_heartbeat(self):
        self.guard.update(last_check=NOW + policy.EXIT_TTL)
        self.review("unavailable", now=NOW + policy.EXIT_TTL)
        self.review("unavailable", now=NOW - 1)
        self.obs.update(egress=OTHER)
        self.review("unavailable", now=NOW + policy.EXIT_TTL)

    def test_existing_strict_pair_cannot_outlive_its_short_lease(self):
        self.cfg.update(exit_check="claude")
        self.obs.update(policy_key=policy.config_key(self.cfg))
        self.state.update(strict=dict(mode="active", since=NOW, target=TARGET))
        self.review("observed")
        self.review("unavailable", now=NOW + policy.STRICT_TTL)
        self.state["strict"]["target"] = OTHER
        self.review("unavailable")
        self.state["strict"]["mode"] = "paused"
        self.review("unavailable")

    def test_inconsistent_observations_never_match(self):
        for key, value in (("identity", ""), ("tun_binding", None), ("path_changed", True),
                           ("route", "en1"), ("proxy_up", False), ("policy_key", "secret-old"),
                           ("integrity", {}), ("mode_unknown", True), ("egress_ok", False),
                           ("egress_checked", 1), ("claude_egress_ok", False), ("dns_pending", True),
                           ("continuity_pending", True), ("direct_unverified", True)):
            with self.subTest(key=key):
                self.guard["observations"] = dict(self.obs, **{key: value})
                self.review("unavailable")
        self.guard["observations"] = dict(self.obs, foreign_permits=["secret-rule"])
        self.review("unconfirmed")

    def test_distinct_https_endpoints_required(self):
        for url in ("http://example.invalid/trace", self.cfg["claude_check_url"]):
            self.cfg.update(check_url=url)
            self.obs.update(policy_key=policy.config_key(self.cfg))
            self.review("unavailable")

    def test_inconsistent_guard_or_current_firewall(self):
        self.review("unavailable", authorized=False)
        self.review("unavailable", phase="unverified")
        for key in ("complete", "token_live", "pf_enabled", "rules_match"):
            self.review("unconfirmed", integrity=dict(self.integrity, **{key: False}))
        self.state.update(direct=True)
        self.review("unavailable")
        self.state.update(direct=False)
        self.guard.update(last_verified=NOW - 1)
        self.review("unavailable")
        self.guard.update(last_verified=NOW, last_findings=["secret-finding"])
        self.review("unavailable")

    def test_original_lock_survives_fresh_matching_samples(self):
        self.lock()
        self.assertIn("原锁", self.review("isolated")["detail"])
        self.guard.update(manual_required=True)
        self.assertIn("手动", self.review("isolated")["next_step"])
        self.obs.update(claude_egress=OTHER)
        self.assertIn("不同", self.review("isolated")["detail"])
        self.obs.update(claude_egress=None, claude_egress_why="secret-error")
        self.assertIn("有效", self.review("isolated")["detail"])
        self.review("isolated", target=None)
        self.assertTrue(self.guard["lockdown"] and self.guard["manual_required"])

    def test_request_does_not_prove_isolation(self):
        self.lock(manual=True)
        self.review("unconfirmed", phase="degraded")
        self.review("unconfirmed", authorized=True)
        self.review("unconfirmed", integrity=dict(self.integrity, table_match=False))
        self.guard.update(check_error="secret-process")
        self.review("unconfirmed")
        self.guard.update(check_error=None)
        self.state.update(iso_unverified=True)
        self.assertIn("已请求", self.review("unconfirmed", target=None)["detail"])
        self.state.update(iso_unverified=False, claude_block=False)
        self.review("unconfirmed")
