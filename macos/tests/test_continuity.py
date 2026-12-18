"""Desktop continuity uses fixture-only TUN, proxy, process and pf state."""
import json
import os
from pathlib import Path
import subprocess
import time
import unittest
from unittest import mock

from test_direct_mode import enabled, types
from netguard import config, continuity, paths, policy, probes, quick, service, state


GOOD = "203.0.113.10"
BAD = "192.0.2.9"
MISSING = quick.Sample(reason="超时", inconclusive=True)
PARTIAL = quick.Sample(reason="检测页响应不完整", inconclusive=True)


class Desktop(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.p, self.clock, self.kills, self.notes = enabled(
            self, exit_check="claude", require_global_mode=True, require_claudeguard=False)
        self.s.tick()
        self.initial = self.snapshot()["flow_grant"]
        self.assertTrue(self.initial)
        self.marker = mock.patch.object(continuity, "enabled", return_value=True)
        self.flag = self.marker.start()
        self.addCleanup(self.marker.stop)
        self.p.quick_trace = mock.Mock(return_value=MISSING)
        self.p.isolated_proxy = mock.Mock(return_value="127.0.0.1:7890")
        summary = mock.patch.object(service.Service, "update_summary", return_value=None)
        summary.start()
        self.addCleanup(summary.stop)
        self.anchor = self.pf.anchor_text

    def snapshot(self):
        return json.loads(Path(paths.STATE).read_bytes())

    def tick(self):
        self.clock.advance(10)
        self.s.tick()
        return self.s.write_status()

    def pending(self):
        s = self.tick()
        self.assertTrue(s["desktop_continuity"] and s["continuity_pending"])
        self.assertEqual(s["phase"], "unverified")
        self.assertTrue(s["active_killswitch"])
        self.assertFalse(s["flow_authorized"] or s["claude_block"])
        self.assertFalse(s["guard"]["last_verified"] or s["guard"]["lockdown"])
        self.assertFalse(s["observations"].get("claude_egress"))
        self.assertFalse(s["guard"]["last_findings"])
        self.assertFalse(self.kills)
        self.assertEqual(self.pf.anchor_text, self.anchor)
        current, guard, grant = state.read_with_grant()
        self.assertIsNone(grant)
        self.assertFalse(policy.stalled(current, guard, self.clock()))
        self.assertFalse(policy.flow_grant(current, guard, self.s.cfg, self.s._cfg_stamp, self.clock()))
        self.assertFalse(policy.verified(guard["observations"], self.clock()))
        self.assertEqual(guard["watchdog_verified"], self.initial["verified"])

    def test_minutes_of_incomplete_responses_no_grant_no_exit_then_fresh_grant(self):
        for i in range(16):
            self.p.quick_trace.return_value = MISSING if i % 2 else PARTIAL
            self.pending()
        self.assertEqual(types().count("suspect"), 1)
        self.assertFalse(self.notes)
        self.p.quick_trace.return_value = quick.Sample(ip=GOOD)
        s = self.tick()
        self.assertFalse(s["continuity_pending"])
        self.assertEqual(s["phase"], "protected")
        self.assertEqual(self.snapshot()["flow_grant"]["verified"], self.clock())
        self.assertNotIn("watchdog_verified", self.snapshot()["guard"])
        self.assertTrue(s["flow_authorized"])
        self.assertEqual(types().count("recovered"), 1)
        self.assertFalse(self.kills)

    def test_local_checks_continue_without_bursts(self):
        self.pending()
        for _ in range(3):
            self.clock.advance(3)
            self.assertFalse(self.s.fast_egress_due())
        self.assertEqual(self.p.quick_trace.call_count, 1)
        self.p.route = "en0"
        self.clock.advance(3)
        self.assertTrue(self.s.fast_egress_due())
        self.s.tick()
        self.assertIn("proxy_down", self.s.read_guard()["reason_codes"])
        self.assertTrue(self.kills)

    def test_wrong_exit_immediately_overrides_pending(self):
        self.pending()
        self.p.quick_trace.return_value = quick.Sample(ip=BAD)
        s = self.tick()
        self.assertTrue(s["guard"]["lockdown"] and s["guard"]["manual_required"])
        self.assertIn("egress_claude", s["guard"]["reason_codes"])
        self.assertFalse(s["flow_authorized"] or s["continuity_pending"])
        self.assertTrue(self.kills)

    def test_real_tunnel_loss_during_request(self):
        self.pending()
        def cut(*args, **kw):
            self.p.tun = None
            return MISSING
        self.p.quick_trace.side_effect = cut
        s = self.tick()
        self.assertIn("proxy_down", s["guard"]["reason_codes"])
        self.assertTrue(self.kills)
        self.assertFalse(s["continuity_pending"])

    def test_lost_local_listener_is_not_a_remote_timeout(self):
        self.p.isolated_proxy.return_value = None
        self.assertIn("proxy_down", self.tick()["guard"]["reason_codes"])
        self.assertTrue(self.kills)

    def test_unsupported_risks_still_deny(self):
        self.p.quick_trace.return_value = quick.Sample(reason="认证异常", changed=True)
        self.assertTrue(self.tick()["guard"]["lockdown"])
        self.assertFalse(self.snapshot()["flow_grant"])

    def test_no_previous_proof(self):
        current, guard = state.read()
        policy.clear(guard)
        state.commit(current, guard)
        self.assertTrue(self.tick()["guard"]["lockdown"])

    def test_heartbeat_watchdog_retained_on_crash(self):
        self.pending()
        self.clock.advance(policy.EXIT_TTL + 1)
        self.assertTrue(policy.stalled(*state.read(), self.clock()))
        with self.assertRaises(state.SnapshotError):
            state.commit(*state.read(), flow_grant=self.initial)

    def test_no_defer_with_broken_integrity(self):
        self.pending()
        self.pf.main_ref = False
        self.tick()
        self.assertTrue(self.kills)
        self.assertFalse(self.snapshot()["flow_grant"])

    def test_no_defer_on_changed_path_or_core(self):
        self.pending()
        self.p.tun_id = "changed"
        s = self.tick()
        self.assertFalse(s["flow_authorized"] or s["continuity_pending"])
        self.assertTrue(self.kills)

    def test_no_defer_on_dns_anomaly(self):
        self.pending()
        ctx = self.s.read_state()
        ctx["direct_check"]["moved"] = [BAD]
        self.s.write_state(ctx)
        self.assertIn("anthropic_moved", self.tick()["guard"]["reason_codes"])
        self.assertTrue(self.kills)

    def test_temporary_dns_failure_after_timeout_does_not_kill_on_recovery(self):
        self.pending()
        self.p.quick_trace.return_value = quick.Sample(ip=GOOD)
        self.p.public_answers = {}
        for _ in range(5):
            s = self.tick()
            self.assertTrue(s["continuity_pending"])
            self.assertFalse(s["flow_authorized"] or s["guard"]["lockdown"])
        self.p.public_answers = {"claude.ai": ["160.79.104.10"]}
        self.assertTrue(self.tick()["flow_authorized"])
        self.assertFalse(self.kills)

    def begin_dns(self):
        jobs = []
        self.s._spawn = jobs.append
        self.p.quick_trace.return_value = quick.Sample(ip=GOOD)
        self.clock.advance(service.DIRECT_REFRESH)
        self.tick()
        self.assertTrue(self.s._direct.pending)
        self.initial = self.snapshot()["flow_grant"]
        self.p.quick_trace.return_value = MISSING
        return jobs

    def test_same_path_late_dns_cannot_lock_or_authorize(self):
        jobs = self.begin_dns()
        key = self.snapshot()["direct_check"]["path_key"]
        self.p.quick_trace.side_effect = lambda *a, **kw: jobs.pop()() or MISSING
        self.pending()
        self.p.quick_trace.side_effect = None
        check = self.snapshot()["direct_check"]
        self.assertFalse(check["primary"])
        self.assertEqual(check["path_key"], key)
        self.pending()
        self.p.quick_trace.return_value = quick.Sample(ip=GOOD)
        self.assertTrue(self.tick()["continuity_pending"])
        self.assertFalse(self.snapshot()["flow_grant"])
        jobs.pop()()
        self.assertTrue(self.tick()["flow_authorized"])
        self.assertFalse(self.kills)

    def test_late_anomaly_always_denies_during_timeout(self):
        jobs = self.begin_dns()
        self.p.public_answers = {"claude.ai": [BAD]}
        self.p.quick_trace.side_effect = lambda *a, **kw: jobs.pop()() or MISSING
        self.assertIn("anthropic_moved", self.tick()["guard"]["reason_codes"])
        self.assertIn(BAD, self.pf.direct)
        self.assertTrue(self.kills)

    def test_pending_refresh_does_not_grant_on_old_dns(self):
        jobs = []
        self.s._spawn = jobs.append
        self.pending()
        self.p.quick_trace.return_value = quick.Sample(ip=GOOD)
        s = self.tick()
        self.assertFalse(s["flow_authorized"])
        self.assertTrue(s["continuity_pending"])
        jobs.pop()()
        self.assertTrue(self.tick()["flow_authorized"])

    def test_replaced_tunnel_cannot_reuse_previous_dns_even_with_good_exit(self):
        self.pending()
        self.s._spawn = lambda _: None
        self.p.tun_id = "replacement"
        self.p.quick_trace.return_value = quick.Sample(ip=GOOD)
        self.assertFalse(self.tick()["flow_authorized"])
        self.assertIsNone(self.snapshot()["flow_grant"])
        self.assertFalse(self.snapshot()["direct_check"]["primary"])

    def test_heartbeat_not_replaced_by_authorization_when_route_event_arrives(self):
        self.pending()
        self.s._path_changed = True
        self.pending()
        self.assertFalse(self.kills)

    def test_disabled_marker_preserves_strict_behavior(self):
        self.flag.return_value = False
        self.p.claude_ip = None
        self.clock.advance(policy.EXIT_TTL + 1)
        s = self.tick()
        self.assertTrue(s["guard"]["lockdown"])
        self.assertFalse(s["desktop_continuity"] or s["continuity_pending"])

    def test_activation_does_not_clear_a_prior_lock_or_relax_release(self):
        self.flag.return_value = False
        self.p.claude_ip = BAD
        self.tick()
        self.flag.return_value = True
        self.p.claude_ip = None
        with self.assertRaises(service.UserError):
            self.s.release(out=lambda *_: None)
        self.assertTrue(self.tick()["guard"]["lockdown"])
        self.assertFalse(self.snapshot()["flow_grant"])
        self.p.quick_trace.assert_not_called()

    def test_marker_requires_exact_root_file_and_policy(self):
        self.marker.stop()
        file = Path(paths.CONTINUITY)
        cfg = self.s.cfg
        self.assertFalse(continuity.enabled(cfg))
        file.write_bytes(b"v1\n")
        file.chmod(0o600)
        real = os.fstat
        if os.getuid() != 0:
            self.assertFalse(continuity.enabled(cfg))
        def as_root(fd):
            s = list(real(fd))
            s[4:6] = [0, 0]
            return os.stat_result(s)
        with mock.patch.object(os, "fstat", side_effect=as_root):
            self.assertTrue(continuity.enabled(cfg))
            for opts in [dict(exit_check="both"), dict(require_global_mode=False),
                         dict(require_claudeguard=True)]:
                self.assertFalse(continuity.enabled(dict(cfg, **opts)))
            file.chmod(0o644)
            self.assertFalse(continuity.enabled(cfg))
            file.chmod(0o600)
            file.write_bytes(b"v1\nX")
            self.assertFalse(continuity.enabled(cfg))
            file.write_bytes(b"v1\n")
            other = file.with_suffix(".link")
            os.link(file, other)
            self.assertFalse(continuity.enabled(cfg))
            file.unlink()
            file.symlink_to(other)
            self.assertFalse(continuity.enabled(cfg))


class Transport(unittest.TestCase):
    def trace(self, rc, stdout, *, moved=False):
        runner = mock.Mock(return_value=subprocess.CompletedProcess([], rc, stdout, "sensitive"))
        p = probes.Probes(config.validate(dict(whitelist=[GOOD])), runner=runner)
        with mock.patch.object(probes.Probes, "claude_target", return_value=("utun5", "claude.ai", "198.18.0.2")), \
                mock.patch.object(probes.Probes, "route_interface", return_value="en0" if moved else "utun5"):
            result = p.quick_trace(p.cfg["claude_check_url"], "utun5", time.monotonic()+5.5,
                                   quick.Round(), continuity=True)
        args = runner.call_args.args[0]
        self.assertEqual(args[args.index("--interface")+1], "if!utun5")
        self.assertNotIn("sensitive", str(result))
        return result

    def test_transport_and_partial_matches_cannot_authorize(self):
        for rc, data in [(28, "\n000 0.010000 0.000000 0.000000"), (28, "partial\n200"),
                         (124, b"partial"), (18, "ip="+GOOD+"\n\n200"), (56, ""), (0, "bad\n503")]:
            result = self.trace(rc, data)
            self.assertTrue(result.inconclusive)
            self.assertFalse(result.ip or result.changed)
        self.assertEqual(self.trace(0, "ip="+GOOD+"\n\n200").ip, GOOD)

    def test_danger_in_partial_output_is_never_lost(self):
        for rc in (0, 18, 28, 56, 124):
            self.assertEqual(self.trace(rc, "ip="+BAD+"\n\n200").ip, BAD)
        self.assertEqual(self.trace(124, ("ip="+BAD).encode()).ip, BAD)
        self.assertTrue(self.trace(28, "ip="+GOOD+"\nip="+GOOD).changed)
        self.assertTrue(self.trace(28, "partial", moved=True).changed)
        self.assertTrue(self.trace(60, "").changed)
