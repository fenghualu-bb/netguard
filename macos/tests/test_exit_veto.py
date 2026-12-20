"""No live sockets, processes, pf, or configuration on the host."""
import subprocess
import threading
import unittest
from unittest import mock

from netguard import config, continuity, direct, paths, policy, probes, quick, service, state, util, veto
from test_direct_mode import enabled

GOOD = "203.0.113.10"
SECOND = "198.51.100.6"
BAD = "192.0.2.9"


class DualExitTests(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.p, self.clock, self.kills, _ = enabled(
            self, whitelist=(GOOD, SECOND), exit_check="claude", require_global_mode=True,
            require_claudeguard=False, claude_cleanup="off")
        self.s.tick()
        marker = mock.patch.object(continuity, "enabled", return_value=True)
        marker.start()
        self.addCleanup(marker.stop)
        self.p.quick_trace = mock.Mock(return_value=quick.Sample(ip=SECOND))
        self.p.isolated_proxy = mock.Mock(return_value="127.0.0.1:7890")
        self.assertTrue(self.sample()[2])
        self.p.quick_trace.reset_mock()

    def sample(self):
        self.clock.advance(10)
        self.s.tick()
        return state.read_with_grant()

    def enforce_once(self):
        stop = threading.Event()
        self.s.enforcer_loop(stop, wait=lambda _: stop.set())

    def offlist(self):
        self.p.egress_ip = BAD
        self.p.quick_trace.return_value = quick.Sample(ip=BAD)
        current, guard, grant = self.sample()
        self.assertTrue(current["claude_block"] and guard["lockdown"])
        self.assertTrue(guard["manual_required"])
        self.assertFalse(grant)
        self.assertTrue(self.kills)
        self.p.quick_trace.assert_called_once()
        self.assertEqual(guard["reason_codes"], ["egress_claude"])

    def test_distinct_whitelisted_exits(self):
        current, guard, grant = self.sample()
        obs = guard["observations"]
        self.assertTrue(obs["global_exit_gate"])
        self.assertEqual((obs["egress"], obs["claude_egress"]), (GOOD, SECOND))
        self.assertTrue(grant)
        self.assertFalse(current["claude_block"] or self.kills)

    def test_vendor_refusal_stops_before_second_request_and_denies_unlock(self):
        self.offlist()
        with mock.patch.object(self.p, "claude_egress", return_value=BAD) as vendor:
            self.sample()
            vendor.assert_not_called()  # No background traffic after a known bad pair.
            with self.assertRaises(service.UserError):
                self.s.release(out=lambda *_: None)
            vendor.assert_called_once()
        self.p.egress_ip = GOOD
        current, guard, grant = self.sample()
        self.assertTrue(current["claude_block"] and guard["manual_required"])
        self.assertFalse(grant)

    def test_rotation_rechecks_both_directions_and_stable_offlist(self):
        anchor = self.pf.anchor_text
        def probe(*args, **kwargs):
            self.assertTrue(kwargs["continuity"])
            st, guard, grant = state.read_with_grant()
            self.assertIsNone(grant)
            self.assertFalse(guard["last_verified"] or guard["lockdown"] or st["claude_block"])
            self.assertTrue(guard["observations"]["ordinary_review_active"])
            info = util.read_json(paths.STATUS)
            self.assertEqual(info["phase"], "unverified")
            self.assertFalse(info["flow_authorized"])
            self.assertEqual(info["observations"]["ordinary_review"], "pending")
            return quick.Sample(ip=SECOND)
        self.p.quick_trace.side_effect = probe
        for ordinary in [BAD, BAD, GOOD, SECOND, GOOD] * 3:
            self.p.quick_trace.reset_mock()
            self.p.egress_ip = ordinary
            st, guard, grant = self.sample()
            obs = guard["observations"]
            self.assertEqual(self.p.quick_trace.call_count, 2)
            self.assertEqual(obs["ordinary_review"], "verified")
            self.assertEqual(obs["claude_confirmation"], SECOND)
            self.assertEqual(obs["egress_ok"], ordinary != BAD)
            self.assertTrue(grant and not self.kills and not st["claude_block"])
            self.assertEqual(self.pf.anchor_text, anchor)
        self.p.quick_trace.side_effect = None
        self.p.quick_trace.reset_mock()
        self.assertTrue(self.sample()[2])
        self.p.quick_trace.assert_called_once()

    def test_one_good_then_bad_is_immediately_manual_even_in_grace(self):
        self.p.egress_ip = BAD
        self.p.quick_trace.side_effect = [quick.Sample(ip=SECOND), quick.Sample(ip=BAD)]
        self.s.resume_at = self.clock()
        st, guard, grant = self.sample()
        self.assertTrue(self.kills and guard["manual_required"] and st["claude_block"])
        self.assertFalse(grant)
        self.assertEqual(guard["reason_codes"], ["egress_claude"])
        self.assertEqual(guard["observations"]["claude_egress"], BAD)
        self.assertEqual(guard["observations"]["ordinary_review"], "failed")

    def test_timeout_or_two_different_allowed_addresses_do_not_grant_or_kill(self):
        self.p.egress_ip = BAD
        missing = quick.Sample(reason="超时", inconclusive=True)
        for samples in ([missing], [quick.Sample(ip=SECOND), missing],
                        [quick.Sample(ip=SECOND), quick.Sample(ip=GOOD)]):
            self.p.quick_trace.side_effect = samples
            st, guard, grant = self.sample()
            self.assertFalse(st["claude_block"] or self.kills or grant)
            self.assertTrue(guard["observations"]["continuity_pending"])
            self.assertEqual(guard["observations"]["ordinary_review"], "pending")
        self.p.quick_trace.side_effect = None
        self.assertTrue(self.sample()[2])

    def test_incomplete_ordinary_cannot_upgrade_to_a_grant(self):
        self.p.egress_ip = BAD
        self.p.why["ordinary_incomplete"] = "truncated"
        st, guard, grant = self.sample()
        self.assertFalse(st["claude_block"] or self.kills or grant)
        self.assertTrue(guard["observations"]["ordinary_incomplete"])
        self.p.why.clear()
        self.assertTrue(self.sample()[2])

    def test_second_request_never_starts_if_proxy_or_tun_disappears(self):
        self.p.egress_ip = BAD
        def interrupted(*args, **kwargs):
            self.p.tun = None
            return quick.Sample(ip=GOOD)
        self.p.quick_trace.side_effect = interrupted
        st, guard, grant = self.sample()
        self.p.quick_trace.assert_called_once()
        self.assertTrue(self.kills and st["claude_block"])
        self.assertIn("proxy_down", guard["reason_codes"])
        self.assertIsNone(grant)

    def test_listener_lost_after_second_match_wins(self):
        self.p.egress_ip = BAD
        def trace(*args, **kwargs):
            if self.p.quick_trace.call_count == 2:
                self.p.isolated_proxy.return_value = None
            return quick.Sample(ip=SECOND)
        self.p.quick_trace.side_effect = trace
        st, guard, grant = self.sample()
        self.assertIn("proxy_down", guard["reason_codes"])
        self.assertTrue(st["claude_block"] and self.kills)
        self.assertFalse(grant)

    def test_same_path_veto_during_second_probe_wins_even_if_tun_returns(self):
        self.p.egress_ip = BAD
        def trace(*args, **kwargs):
            if self.p.quick_trace.call_count == 2:
                self.p.tun = None
                self.enforce_once()
                self.assertTrue(self.kills and veto.exists())
                self.p.tun = "utun5"
            return quick.Sample(ip=SECOND)
        self.p.quick_trace.side_effect = trace
        st, guard, grant = self.sample()
        self.assertTrue(st["claude_block"] and not grant)
        self.assertIn("proxy_down", guard["reason_codes"])

    def test_grant_rejects_stale_or_missing_pair_evidence(self):
        self.p.egress_ip = BAD
        st, guard, grant = self.sample()
        self.assertTrue(grant)
        for key, value in [("claude_confirmation", GOOD), ("ordinary_policy", None),
                           ("ordinary_review", None), ("ordinary_review", "pending"),
                           ("egress_ok", True), ("ordinary_review_active", True),
                           ("ordinary_incomplete", True), ("egress", "not-an-address"),
                           ("egress", None), ("global_exit_gate", False)]:
            view = dict(guard, observations=dict(guard["observations"], **{key: value}))
            self.assertIsNone(policy.flow_grant(st, view, self.s.cfg, self.s._cfg_stamp, self.clock()), key)

    def test_release_requires_two_matching_allowed_proxy_checks_then_fresh_tun_grant(self):
        self.offlist()
        st, guard = state.read()
        direct.invalidate(st)
        state.commit(st, guard)
        with mock.patch.object(self.p, "claude_egress", side_effect=[SECOND, BAD, SECOND, SECOND]) as probe:
            with self.assertRaises(service.UserError):
                self.s.release(out=lambda *_: None)
            self.assertTrue(state.read()[0]["claude_block"])
            self.s.release(out=lambda *_: None)
            self.assertEqual(probe.call_count, 4)
            self.assertTrue(all(c.kwargs["isolated"] for c in probe.call_args_list))
        st, guard, grant = state.read_with_grant()
        self.assertFalse(st["claude_block"] or grant)
        self.p.quick_trace.return_value = quick.Sample(ip=SECOND)
        self.assertTrue(self.sample()[2])

    def test_bad_second_response_remains_a_veto_after_timeout(self):
        self.p.egress_ip = BAD
        self.p.quick_trace.return_value = quick.Sample(inconclusive=True)
        self.assertIsNone(self.sample()[2])
        self.p.quick_trace.side_effect = [quick.Sample(ip=SECOND), quick.Sample(ip=BAD, changed=True)]
        self.assertIn("egress_claude", self.sample()[1]["reason_codes"])

    def test_timeout_does_not_end_original_session_or_grant(self):
        self.p.egress_ip = None
        for _ in range(5):
            current, guard, grant = self.sample()
            self.assertFalse(current["claude_block"] or grant or self.kills)
            self.assertTrue(guard["observations"]["continuity_pending"])
        self.assertEqual(self.p.quick_trace.call_count, 5)
        with mock.patch.object(self.s.engine, "continuity_step", return_value=0) as enforce:
            self.enforce_once()
            enforce.assert_called_once()
        self.p.egress_ip = GOOD
        self.assertTrue(self.sample()[2])

    def test_explicit_direct_and_stopped_core(self):
        self.p.mode = "direct"
        self.p.cores = []
        with mock.patch.object(self.p, "bound_exit") as ordinary:
            self.assertTrue(self.sample()[0]["claude_block"])
            ordinary.assert_not_called()
        self.p.quick_trace.assert_not_called()

    def test_resampling_cannot_reset_the_original_session(self):
        self.p.egress_ip = None
        self.assertTrue(self.sample()[1]["observations"]["continuity_pending"])
        self.s._path_changed = True
        def resampling(*args, **kwargs):
            self.assertFalse(state.read_with_grant()[2])
            self.enforce_once()
            return None
        with mock.patch.object(self.s.engine, "continuity_step", return_value=0) as enforce:
            with mock.patch.object(self.p, "bound_exit", side_effect=resampling):
                self.assertFalse(self.sample()[2])
            enforce.assert_called_once()
            self.p.egress_ip = GOOD
            self.assertTrue(self.sample()[2])
            self.enforce_once()
            enforce.assert_called_once()

    def test_ambiguous_dns_answer_is_not_an_ordinary_timeout(self):
        self.p.egress_ip = None
        self.p.why["egress_path"] = "unexpected address"
        self.assertTrue(self.sample()[0]["claude_block"])
        self.p.quick_trace.assert_not_called()

    def test_ordinary_timeout_does_not_hide_a_bad_claude_exit(self):
        self.p.egress_ip = None
        self.p.quick_trace.return_value = quick.Sample(ip=BAD)
        st, guard, grant = self.sample()
        self.p.quick_trace.assert_called_once()
        self.assertTrue(st["claude_block"] and guard["manual_required"] and self.kills)
        self.assertIn("egress_claude", guard["reason_codes"])
        self.assertFalse(grant)

    def test_late_listener_loss_cannot_publish_a_new_grant(self):
        self.p.egress_ip = BAD
        grace = self.s.grace_info
        def disconnect():
            self.p.isolated_proxy.return_value = None
            return grace()
        with mock.patch.object(self.s, "grace_info", side_effect=disconnect):
            st, guard, grant = self.sample()
        self.assertTrue(st["claude_block"] and self.kills)
        self.assertTrue(self.s.proxy_down_artifact(st, guard))
        self.assertFalse(grant)

    def test_tun_interruption_of_ordinary_dns_allows_only_checked_recovery(self):
        def down(*args, **kwargs):
            self.p.tun = None
            self.p.why["egress_path"] = "no tun"
        with mock.patch.object(self.p, "bound_exit", side_effect=down):
            st, guard, grant = self.sample()
        self.assertTrue(self.s.proxy_down_artifact(st, guard))
        self.assertTrue(st["claude_block"] and self.kills and not grant)
        self.p.quick_trace.assert_not_called()

    def test_tun_interruption_of_vendor_recheck_keeps_proxy_only_cause(self):
        self.p.egress_ip = BAD
        def down(*args, **kwargs):
            self.p.tun = None
            return quick.Sample(changed=True, route_changed=True, reason="route")
        self.p.quick_trace.side_effect = down
        st, guard, grant = self.sample()
        self.assertTrue(st["claude_block"] and self.kills and not grant)
        self.assertTrue(self.s.proxy_down_artifact(st, guard))
        self.assertFalse(st["direct_check"]["primary"])

    def test_local_outage_does_not_excuse_invalid_response(self):
        def down(*args, **kwargs):
            self.p.tun = None
            return quick.Sample(changed=True, reason="invalid response")
        self.p.quick_trace.side_effect = down
        st, guard, grant = self.sample()
        self.assertTrue(st["claude_block"] and self.kills and not grant)
        self.assertIn("unverified", guard["reason_codes"])
        self.assertFalse(self.s.proxy_down_artifact(st, guard))

    def test_route_event_discards_pair_and_rechecks_without_killing(self):
        self.p.egress_ip = BAD
        self.s._route_events = mock.Mock()
        self.s._route_events.wait.side_effect = [True, False]
        baseline = state.read()[1]["last_verified"]
        st, guard, grant = self.sample()
        self.assertFalse(grant or st["claude_block"] or self.kills or guard["last_verified"])
        self.assertEqual(guard["watchdog_verified"], baseline)
        self.assertTrue(self.s._resample and self.s._path_changed)
        self.assertTrue(self.sample()[2])
        self.assertEqual(self.p.quick_trace.call_count, 4)

    def test_dns_deferral_requires_another_full_pair_on_recovery(self):
        jobs = []
        self.s._spawn = jobs.append
        self.p.egress_ip = BAD
        self.p.quick_trace.return_value = quick.Sample(inconclusive=True)
        self.assertFalse(self.sample()[2])
        self.p.egress_ip = SECOND
        self.p.quick_trace.return_value = quick.Sample(ip=SECOND)
        self.assertFalse(self.sample()[2])
        jobs.pop()()
        self.p.quick_trace.reset_mock()
        self.p.quick_trace.side_effect = [quick.Sample(ip=GOOD), quick.Sample(ip=BAD)]
        st, guard, grant = self.sample()
        self.assertEqual(self.p.quick_trace.call_count, 2)
        self.assertIn("egress_claude", guard["reason_codes"])
        self.assertTrue(st["claude_block"] and not grant)

    def test_listener_disappears_during_release_restores_isolation(self):
        self.offlist()
        self.p.egress_ip = GOOD
        self.sample()
        anchor = self.pf.anchor_text
        apply = self.s.apply_rules
        def disconnect(*args, **kwargs):
            result = apply(*args, **kwargs)
            self.p.isolated_proxy.return_value = None
            return result
        with mock.patch.object(self.s, "apply_rules", side_effect=disconnect) as change:
            with self.assertRaises(service.UserError):
                self.s.release(out=lambda *_: None)
            self.assertTrue(change.called)
        st, guard, grant = state.read_with_grant()
        self.assertTrue(st["claude_block"] and guard["lockdown"] and not grant)
        self.assertEqual(anchor, self.pf.anchor_text)

    def test_invalid_second_target_cannot_extend_desktop_continuity(self):
        self.p.egress_ip = BAD
        self.p.quick_trace.side_effect = [quick.Sample(ip=SECOND), quick.Sample(reason="ambiguous target")]
        current, guard, grant = self.sample()
        self.assertTrue(current["claude_block"] and guard["lockdown"])
        self.assertFalse(grant)
        self.assertIn("unverified", guard["reason_codes"])

    def test_stale_tun_without_listener_stops_even_before_http(self):
        self.p.isolated_proxy.return_value = None
        with mock.patch.object(self.p, "bound_exit") as ordinary:
            current, guard, grant = self.sample()
            ordinary.assert_not_called()
        self.p.quick_trace.assert_not_called()
        self.assertTrue(current["claude_block"] and self.kills)
        self.assertIn("proxy_down", guard["reason_codes"])
        self.assertFalse(grant)

    def test_outage_while_https_waits_then_old_route_returns(self):
        def interrupted(*args, **kwargs):
            self.p.tun = None
            self.enforce_once()
            self.assertTrue(self.kills and veto.exists())
            self.p.tun = "utun5"
            return quick.Sample(ip=GOOD)
        self.p.quick_trace.side_effect = interrupted
        current, _, grant = self.sample()
        self.assertTrue(current["claude_block"])
        self.assertFalse(grant or veto.exists())

    def test_disk_veto_survives_new_watcher_until_committed(self):
        self.s._loss.trip()
        self.s._loss = veto.LocalLoss()
        self.assertTrue(self.s._loss.active())
        with self.assertRaises(ValueError):
            self.s._loss.acknowledge({"claude_block": False})
        self.enforce_once()
        self.assertTrue(self.kills)
        current, _, grant = self.sample()
        self.assertTrue(current["claude_block"])
        self.assertFalse(grant or veto.exists())

    def test_removal_failure_does_not_stop_process_enforcement(self):
        self.s._loss.trip()
        with mock.patch.object(veto.os, "unlink", side_effect=PermissionError):
            self.s._loss.acknowledge({"claude_block": True})
        self.enforce_once()
        self.assertTrue(self.s._loss.active() and self.kills)

    def test_active_process_accelerates_only_when_verified(self):
        with mock.patch.object(self.s.engine, "status", return_value=dict(self.s.engine.status(), count=1)):
            self.clock.advance(4)
            self.assertTrue(self.s.fast_egress_due())
            self.p.egress_ip = None
            self.sample()
            self.clock.advance(4)
            self.assertFalse(self.s.fast_egress_due())

    def test_process_returns_during_release_rolls_back(self):
        self.offlist()
        self.p.egress_ip = GOOD
        self.sample()
        anchor = self.pf.anchor_text
        self.s.engine.isolation_clear = mock.Mock(side_effect=[True, False])
        with self.assertRaises(service.UserError):
            self.s.release(out=lambda *_: None)
        self.assertEqual(self.s.engine.isolation_clear.call_count, 2)
        current, guard, grant = state.read_with_grant()
        self.assertTrue(current["claude_block"] and guard["lockdown"])
        self.assertFalse(grant)
        self.assertEqual(anchor, self.pf.anchor_text)


class LocalObservations(unittest.TestCase):
    def setUp(self):
        self.runner = mock.Mock()
        self.p = probes.Probes(config.validate({"whitelist": [GOOD]}), runner=self.runner)

    @mock.patch.object(probes.socket, "if_nametoindex", return_value=2)
    def test_route_failure_is_not_confirmed_departure(self, _):
        for rc, value, expected in [(1, "", False), (0, "interface: utun1", False),
                                    (0, "interface: en0", True)]:
            self.runner.return_value = subprocess.CompletedProcess([], rc, value, "")
            self.assertEqual(self.p.local_path_lost("utun1", {}), expected)

    @mock.patch.object(probes.socket, "if_nametoindex", return_value=2)
    @mock.patch.object(probes.os, "kill", side_effect=ProcessLookupError)
    def test_proxy_disappears_even_with_tun(self, check, _):
        self.assertTrue(self.p.local_path_lost("utun1", {"pid": 120}))
        check.assert_called_once_with(120, 0)
        self.runner.assert_not_called()

    def test_partial_offlist_can_only_veto(self):
        self.p.claude_target = mock.Mock(return_value=("utun1", "example.com", "198.18.0.1"))
        self.p.tun_binding = mock.Mock(return_value="binding")
        for ip, expected in [(BAD, BAD), (GOOD, None)]:
            self.runner.return_value = subprocess.CompletedProcess([], 28, "ip=" + ip + "\n\n200", "")
            self.assertEqual(self.p.bound_exit("https://example.com/", "utun1"), expected)

    def test_dns_conflict_then_silent_timeout(self):
        self.p.claude_target = mock.Mock(side_effect=[None, ("utun1", "example.com", None)])
        for expected in (True, False):
            self.assertIsNone(self.p.bound_exit("https://example.com/", "utun1"))
            self.assertEqual("egress_path" in self.p.why, expected)
        self.runner.assert_not_called()

    def test_first_bad_line_survives_transient_errors_and_byte_timeout(self):
        self.p.claude_target = mock.Mock(return_value=("utun1", "example.com", "198.18.0.1"))
        self.p.tun_binding = mock.Mock(return_value="binding")
        for rc, body in [(56, "ip=" + BAD + "\n\n200"), (124, ("ip=" + BAD + "\n").encode())]:
            self.runner.reset_mock()
            self.runner.side_effect = [subprocess.CompletedProcess([], rc, body, ""),
                                       subprocess.CompletedProcess([], 0, "ip=" + GOOD + "\n\n200", "")]
            self.assertEqual(self.p.bound_exit("https://example.com/", "utun1", max_time=5), BAD)
            self.runner.assert_called_once()

    def test_isolated_release_does_not_shop_for_a_better_answer(self):
        self.p.isolated_proxies = mock.Mock(return_value=["127.0.0.1:7801", "127.0.0.1:7802"])
        self.runner.side_effect = [subprocess.CompletedProcess([], 56, "ip=" + BAD + "\n", ""),
                                   subprocess.CompletedProcess([], 0, "ip=" + GOOD + "\n\n200", "")]
        self.assertEqual(self.p.claude_egress("https://example.com/", isolated=True), BAD)
        self.runner.assert_called_once()
