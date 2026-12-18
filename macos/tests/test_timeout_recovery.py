"""Offline replay of quick timeouts, isolation and the checked release gate."""
import unittest
from unittest import mock

from fakes import make_service
from test_direct_mode import types
from netguard import config, direct, policy, quick, recheck, service, state as snapshots


GOOD = "203.0.113.10"
OTHER_ALLOWED = "203.0.113.11"
OUTSIDE = "198.51.100.8"


class TimeoutRecovery(unittest.TestCase):
    def setUp(self):
        updates = mock.patch.object(service.Service, "update_summary", return_value=None)
        updates.start()
        self.addCleanup(updates.stop)
        self.enable()

    def enable(self, require_claudeguard=False, proxy_down="direct"):
        self.s, self.pf, self.p, self.clock, self.kills, _ = make_service(
            self, whitelist=(GOOD, OTHER_ALLOWED), exit_check="claude",
            proxy_down=proxy_down, require_claudeguard=require_claudeguard, require_global_mode=True)
        self.s._spawn = lambda job: job()
        self.s.sleep = lambda seconds: None
        config.save(self.s.cfg)
        self.s.enable(out=lambda *_: None)
        self.s.tick()
        self.assertTrue(snapshots.read_with_grant()[2])
        self.assertNotIn("timeout_recovery", self.s.write_status())
        # This suite exercises actual isolation and post-lock recovery. Keep
        # the outage in effect through the final in-session TUN request.
        self.p.quick_trace = mock.Mock(return_value=quick.Sample(reason="超时", timed_out=True))

    def fast_timeout(self, *, transport=True):
        # Identical display text should make no difference to eligibility.
        timeout = quick.Sample(reason="超时", timed_out=transport)
        with mock.patch.object(self.p, "quick_trace", return_value=timeout) as trace:
            self.assertTrue(self.s.fast_egress_due())
            self.assertGreaterEqual(trace.call_count, 2)

    def tick(self, seconds=3):
        self.clock.advance(seconds)
        self.s.tick()

    def assert_locked(self):
        state, guard, grant = snapshots.read_with_grant()
        self.assertTrue(state["claude_block"] and guard["lockdown"])
        self.assertIsNone(grant)
        self.assertIn('label "ng_claude"', self.pf.anchor_text)
        self.assertNotIn("release", types())

    def isolate(self):
        self.fast_timeout()
        self.s.tick()
        self.assert_locked()
        self.assertEqual(self.s.read_guard()["reason_codes"], ["unverified"])
        self.assertEqual(self.s.write_status()["timeout_recovery"], 0)

    def assert_manual_only(self):
        # Healthy rounds after the fault disappears must not revive eligibility.
        for _ in range(3):
            self.tick(10)
            self.assert_locked()
            self.assertIsNone(self.s.write_status().get("timeout_recovery"))

    def test_new_lock_requires_new_dns_two_rounds_and_the_release_gate(self):
        dns = len(self.p.resolve_public_calls)
        self.isolate()
        self.assertTrue(self.kills and self.pf.table)
        self.assertFalse(direct.confirmed(self.s.read_state()["direct_check"]))
        with mock.patch.object(self.s, "_release_checked", wraps=self.s._release_checked) as release:
            self.tick()
            self.assertGreater(len(self.p.resolve_public_calls), dns)
            self.assertEqual(self.s.write_status()["timeout_recovery"], 1)
            self.assert_locked()
            self.tick(.5)
            self.assert_locked()
            release.assert_not_called()
            self.tick(1)
            release.assert_called_once()
        state, guard, grant = snapshots.read_with_grant()
        self.assertFalse(state["claude_block"] or guard["lockdown"])
        self.assertEqual(types().count("release"), 1)
        self.assertNotIn("timeout_recovery", self.s.write_status())
        self.assertIsNone(grant)
        self.tick()
        self.assertTrue(snapshots.read_with_grant()[2])
        self.assertEqual(self.s.read_guard()["triggers"], 1)

    def test_timeout_text_alone_does_not_qualify(self):
        self.fast_timeout(transport=False)
        self.s.tick()
        self.assert_locked()
        self.assert_manual_only()

    def test_strict_mode_preserves_base_block_and_claudeguard(self):
        self.enable(proxy_down="block", require_claudeguard=True)
        self.isolate()
        self.tick()
        self.assert_locked()
        self.tick()
        self.assertFalse(self.s.read_guard()["lockdown"])
        self.assertIn('label "ng_block_all"', self.pf.anchor_text)
        self.assertTrue(self.s.integrity(self.s.read_state())["complete"])

    def test_missing_grant_even_with_recent_observations(self):
        snapshots.commit(*snapshots.read())
        self.fast_timeout()
        self.s.tick()
        self.assert_manual_only()

    def test_mismatched_grant_is_not_authorization(self):
        state, guard, grant = snapshots.read_with_grant()
        snapshots.commit(state, guard, flow_grant=dict(grant, config="stale"))
        self.fast_timeout()
        self.s.tick()
        self.assert_manual_only()

    def test_grant_expires_before_isolation(self):
        self.clock.advance(policy.EXIT_TTL - 1)
        self.fast_timeout()
        self.tick(1)
        self.assert_manual_only()

    def test_delayed_trigger(self):
        self.fast_timeout()
        self.tick(5)
        self.assert_manual_only()

    def test_full_probe_budget_does_not_consume_the_handoff_window(self):
        def timed_out(*args):
            self.clock.advance(2)
            return quick.Sample(reason="超时", timed_out=True)

        with mock.patch.object(self.p, "quick_trace", side_effect=timed_out):
            self.assertTrue(self.s.fast_egress_due())
        self.s.tick()
        self.assert_locked()
        self.assertEqual(self.s.write_status()["timeout_recovery"], 0)

    def test_grant_withdrawn_before_isolation(self):
        self.fast_timeout()
        snapshots.commit(*snapshots.read())
        self.s.tick()
        self.assert_manual_only()

    def test_state_rewritten_between_rounds_even_if_identical(self):
        self.isolate()
        self.tick()
        snapshots.commit(*snapshots.read())
        self.assert_manual_only()

    def test_daemon_restart_cannot_inherit_or_reconstruct_eligibility(self):
        self.isolate()
        self.tick()
        self.s = service.Service(cfg=self.s.cfg, probes=self.p, pf=self.s.pf, clock=self.clock,
                                 notifier=self.s._notifier, killer=self.s._killer, sleeper=self.s.sleep)
        self.s._spawn = lambda job: job()
        self.assert_manual_only()

    def test_user_isolation_overrides_pending_recovery(self):
        self.isolate()
        self.tick()
        self.s.isolate(out=lambda *_: None)
        self.assert_manual_only()

    def test_failed_process_enforcement_even_if_subsequently_repaired(self):
        self.fast_timeout()
        with mock.patch.object(self.s, "_killer", side_effect=PermissionError):
            self.s.tick()
        self.assert_locked()
        self.s.enforce_isolation()
        self.assert_manual_only()

    def test_failed_process_enforcement_between_rounds_is_not_forgotten(self):
        self.isolate()
        self.tick()
        with mock.patch.object(self.s, "_killer", side_effect=PermissionError):
            self.s.enforce_isolation()
        self.s.enforce_isolation()
        self.assert_manual_only()

    def test_damaged_base_rules_must_not_be_hidden_by_initial_lock_reload(self):
        self.fast_timeout()
        self.pf.direct = []
        self.s.tick()
        self.assert_locked()
        self.assertTrue(self.pf.direct)
        self.assert_manual_only()

    def test_lost_base_token_must_not_be_hidden_by_initial_lock_reload(self):
        self.fast_timeout()
        self.pf.tokens = []
        self.s.tick()
        self.assert_locked()
        self.assertTrue(self.s.token_live())
        self.assert_manual_only()

    def test_failed_isolation_rules_even_if_subsequently_repaired(self):
        self.fast_timeout()
        self.pf.fail_load = True
        self.s.tick()
        self.assertTrue(self.s.read_guard()["lockdown"])
        self.assertIsNone(snapshots.read_with_grant()[2])
        self.pf.fail_load = False
        self.assert_manual_only()

    def test_damaged_isolation_table_between_rounds_cancels_recovery(self):
        self.isolate()
        self.tick()
        self.pf.table = []
        self.assert_manual_only()
        self.assertTrue(self.pf.table)

    def test_lost_pf_token_between_rounds_cancels_recovery(self):
        self.isolate()
        self.tick()
        self.pf.tokens = []
        self.assert_manual_only()
        self.assertTrue(self.s.token_live())

    def test_expired_recovery_window(self):
        self.isolate()
        self.tick()
        self.tick(91)
        self.assert_manual_only()

    def test_backward_wall_clock_jump(self):
        self.isolate()
        self.tick(-1)
        self.assert_manual_only()

    def test_elapsed_monotonic_time_cannot_be_hidden_by_wall_clock(self):
        with mock.patch.object(recheck, "time") as timer:
            timer.monotonic.return_value = 0
            self.isolate()
            self.tick()
            timer.monotonic.return_value = 91
            self.tick()
        self.assert_manual_only()

    def test_stale_first_round_must_be_repeated(self):
        self.isolate()
        self.tick()
        self.tick(policy.EXIT_TTL)
        self.assert_locked()
        self.tick()
        self.assertFalse(self.s.read_guard()["lockdown"])

    def test_route_notification_even_if_same_route_returns(self):
        self.isolate()
        self.tick()
        self.s._path_changed = True
        self.assert_manual_only()

    def test_reused_tun_name_is_not_the_same_path(self):
        self.isolate()
        self.p.tun_id = "new-binding"
        self.assert_manual_only()

    def test_proxy_outage_during_recovery_cannot_use_proxy_down_exception(self):
        self.isolate()
        self.tick()
        self.p.tun = None
        self.tick()
        self.p.tun = "utun5"
        self.assert_manual_only()

    def test_replaced_proxy_between_probe_and_lock(self):
        self.fast_timeout()
        self.p.cores[0]["pid"] += 1
        self.s.tick()
        self.assert_manual_only()

    def test_config_rewrite_invalidates_recovery(self):
        self.isolate()
        config.save(self.s.cfg)
        self.assert_manual_only()

    def test_proxy_profile_replaced_while_pid_and_tun_remain_the_same(self):
        self.isolate()
        self.tick()
        replacement = dict(self.p.flclash_config(), mtime=2)
        with mock.patch.object(self.p, "flclash_config", return_value=replacement):
            self.tick()
        self.assert_manual_only()

    def test_other_whitelisted_claude_exit_requires_manual_release(self):
        self.isolate()
        self.p.claude_ip = OTHER_ALLOWED
        self.tick()
        self.p.claude_ip = GOOD
        self.assert_manual_only()

    def test_new_exit_risk_during_recovery_is_sticky(self):
        self.isolate()
        self.tick()
        self.p.claude_ip = OUTSIDE
        self.tick()
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.p.claude_ip = GOOD
        self.assert_manual_only()

    def test_required_claudeguard_block_on_first_round_is_not_ignored(self):
        self.enable(require_claudeguard=True)
        self.isolate()
        self.p.cg["network_blocked"] = True
        self.tick()
        self.p.cg["network_blocked"] = False
        self.assert_manual_only()

    def test_late_dns_finding_blocks_release(self):
        self.isolate()
        jobs = []
        self.s._spawn = jobs.append
        for _ in range(3):
            self.tick()
            self.assert_locked()
        self.p.public_answers = {"claude.ai": [OUTSIDE]}
        jobs.pop()()
        self.tick()
        self.assertIn(OUTSIDE, self.pf.direct)
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.s._spawn = lambda job: job()
        self.p.public_answers = None
        self.assert_manual_only()

    def test_rounds_before_delayed_dns_answer_do_not_count(self):
        self.isolate()
        jobs = []
        self.s._spawn = jobs.append
        for _ in range(2):
            self.tick()
            self.assert_locked()
            self.assertEqual(self.s.write_status()["timeout_recovery"], 0)
        jobs.pop()()
        self.tick()
        self.assert_locked()
        self.assertEqual(self.s.write_status()["timeout_recovery"], 1)
        self.tick()
        self.assertFalse(self.s.read_guard()["lockdown"])

    def missing_exit_resets_rounds(self, field):
        self.isolate()
        self.tick()
        self.assertEqual(self.s.write_status()["timeout_recovery"], 1)
        setattr(self.p, field, None)
        for _ in range(3):
            self.tick()
            self.assert_locked()
            self.assertEqual(self.s.write_status()["timeout_recovery"], 0)
        setattr(self.p, field, GOOD)
        self.tick()
        self.assert_locked()
        self.assertEqual(self.s.write_status()["timeout_recovery"], 1)
        self.tick()
        self.assertFalse(self.s.read_guard()["lockdown"])

    def test_ordinary_exit_required_even_in_claude_only_mode(self):
        self.missing_exit_resets_rounds("egress_ip")

    def test_missing_claude_exit_resets_both_rounds(self):
        self.missing_exit_resets_rounds("claude_ip")

    def test_ordinary_exit_follows_claude_only_policy(self):
        self.p.egress_ip = OUTSIDE
        self.s.tick()
        self.isolate()
        self.tick()
        self.tick()
        self.assertFalse(self.s.read_guard()["lockdown"])

    def test_final_gate_rechecks_original_exit_even_when_new_one_is_allowed(self):
        self.isolate()
        self.tick()
        release = self.s._release_checked

        def switch(*args, **kwargs):
            self.p.claude_ip = OTHER_ALLOWED
            return release(*args, **kwargs)

        with mock.patch.object(self.s, "_release_checked", side_effect=switch) as gate:
            self.tick()
            gate.assert_called_once()
        self.assert_locked()
        self.p.claude_ip = GOOD
        self.assert_manual_only()

    def test_recovery_deadline_crossed_during_final_pf_write_rolls_back(self):
        self.isolate()
        self.tick(78)
        apply = self.s.apply_rules

        def slow_release(gid, state):
            result = apply(gid, state)
            if not state["claude_block"]:
                self.clock.advance(10)  # Recovery window expired, exit probe still fresh.
            return result

        with mock.patch.object(self.s, "apply_rules", side_effect=slow_release):
            self.tick(3)
        self.assertIn("release_refused", types())
        self.assert_locked()
        self.assertTrue(self.s.integrity(self.s.read_state())["complete"])
        self.assert_manual_only()

    def test_failed_final_commit_restores_isolation_and_never_retries(self):
        self.isolate()
        self.tick()
        commit = snapshots.commit
        refused = []

        def fail_release(state, guard, **kwargs):
            if not state["claude_block"]:
                refused.append(True)
                raise OSError("simulated disk error")
            commit(state, guard, **kwargs)

        with mock.patch.object(snapshots, "commit", side_effect=fail_release):
            self.tick()
        self.assertEqual(refused, [True])
        self.assert_locked()
        self.assertTrue(self.pf.table)
        self.assertTrue(self.s.integrity(self.s.read_state())["complete"])
        self.assertIn("release_refused", types())
        self.assert_manual_only()
