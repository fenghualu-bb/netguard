"""Real state machine and disposable config. No host firewall, process or network."""
import hashlib
import unittest
from unittest.mock import Mock, patch
from fakes import make_service
from netguard import config, events, freeze, held_sockets, policy, quick, service, state, strict


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.ip = config.DEFAULTS["bypass_probe_targets"][0]
        self.alt = "203.0.113.14"
        svc, pf, p, clock, *_ = make_service(
            self, whitelist=[self.ip, self.alt], proxy_down="block", exit_check="claude",
            require_claudeguard=False, require_global_mode=True)
        self.s, self.pf, self.p, self.clock = svc, pf, p, clock
        p.egress_ip = p.claude_ip = p.cg["ip"] = self.ip
        svc._killer = None
        self.tree = Mock()
        scan = patch("netguard.held_sockets.before_release", return_value=None)
        self.scan = scan.start()
        self.addCleanup(scan.stop)
        retired = patch("netguard.session_hold.held_sockets.prepare", return_value=0)
        self.prepare = retired.start()
        self.addCleanup(retired.stop)
        svc.sessions._manager = self.tree
        svc.engine.isolate_now = Mock(return_value=2)
        self.paused = False
        self.tree.hold.side_effect = self.stop
        self.tree.snapshot.side_effect = lambda: (
            {1: {"uid": 502}, 2: {"uid": 502}} if self.paused else {})
        self.tree.pending.side_effect = lambda: self.paused
        self.tree.resume.side_effect = self.resume
        self.tree.terminate.return_value = 2
        config.save(svc.cfg)
        svc.reload_config()
        svc.enable(out=lambda *_: None)
        svc.tick()
        strict.enroll(svc, hashlib.sha256(self.ip.encode("ascii")).hexdigest())
        clock.advance(4)
        svc.tick()
        self.assertTrue(state.read_with_grant()[2])

    def stop(self):
        self.paused = True
        return 2

    def resume(self, check):
        self.assertTrue(check())
        self.assertTrue(state.read_with_grant()[2])
        self.paused = False
        return 2

    def lock(self):
        self.clock.advance(4)
        self.s._fast_finding = {"key": "unverified", "text": "超时、核验超时"}
        self.s.tick()

    def held(self):
        st, g, grant = state.read_with_grant()
        self.assertTrue(st.get("session_hold"), g["last_findings"])
        self.assertTrue(st["claude_block"] and g["lockdown"] and self.paused)
        self.assertFalse(grant)
        self.assertTrue(self.s.integrity(st)["complete"])
        self.tree.resume.assert_not_called()
        self.tree.terminate.assert_not_called()
        self.s.engine.isolate_now.assert_not_called()

    def test_missing_worker_no_blind_recovery(self):
        self.lock()
        self.held()
        self.assertEqual(self.s.write_status()["session_count"], 2)
        for _ in range(3):
            self.clock.advance(6)
            self.s.tick()
        self.held()
        self.s.release(out=lambda *_: None)
        self.assertTrue(self.paused)
        self.assertIsNone(state.read_with_grant()[2])
        self.clock.advance(4)
        self.s.tick()
        self.assertFalse(self.paused)
        self.assertNotIn("session_hold", self.s.read_state())
        self.assertTrue(state.read_with_grant()[2])

    def test_wrong_ip_manual_release_requires_original_even_after_an_allowed_ip(self):
        self.p.claude_ip = "192.0.2.31"
        self.clock.advance(5)
        self.assertTrue(self.s.fast_egress_due())
        self.s.tick()
        self.held()
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.p.claude_ip = self.alt
        with self.assertRaises(service.UserError):
            self.s.release(out=lambda *_: None)
        self.held()

    def test_stall_and_clean_timeout_need_two_samples_final_and_new_grant(self):
        self.clock.advance(31)
        self.s.sessions.enforce()
        self.assertTrue(self.paused)
        self.p.claude_ip = None
        self.p.empty_trace_timeout = True
        self.s.tick()
        self.held()
        self.assertIsNotNone(self.s._timeout_recovery)
        self.p.claude_ip = self.ip
        self.p.empty_trace_timeout = False
        self.clock.advance(6)
        self.s.tick()
        self.held()
        self.clock.advance(6)
        self.s.tick()
        self.held()
        self.assertTrue(self.s.read_guard()["session_request"]["auto"])
        self.assertFalse(state.read_with_grant()[2])
        self.assertTrue(self.paused)
        self.clock.advance(3)
        self.s.tick()
        self.assertFalse(self.paused)
        self.tree.resume.assert_called_once()

    def test_old_lock_never_upgraded_to_auto_release(self):
        self.s._killer = lambda: 0
        self.lock()
        self.s._killer = None
        self.assertNotIn("session_hold", self.s.read_state())
        for _ in range(3):
            self.clock.advance(5)
            self.s.tick()
        self.assertTrue(self.s.read_guard()["lockdown"])
        self.tree.resume.assert_not_called()

    def test_expired_ambiguous_transfer_keeps_isolation(self):
        self.clock.advance(31)
        self.p.claude_ip = None
        self.s.tick()
        self.held()
        self.assertIsNone(self.s._timeout_recovery)

    def test_conflicting_tun_after_release_cannot_wake_process(self):
        self.lock()
        self.s.release(out=lambda *_: None)
        self.p.claude_ip = self.alt
        self.clock.advance(5)
        self.s.tick()
        self.held()

    def test_external_resume_means_hard_isolation(self):
        self.lock()
        self.held()
        self.tree.hold.side_effect = freeze.Error("resumed")
        self.s.sessions.enforce()
        self.tree.terminate.assert_called_once()
        self.assertTrue(self.s.read_guard()["lockdown"])

    def test_failed_freeze_enforces_existing_kill_policy(self):
        self.tree.hold.side_effect = freeze.Error()
        self.lock()
        self.assertFalse(state.read_with_grant()[2])
        self.assertTrue(self.s.read_guard()["lockdown"])
        self.assertNotIn("session_hold", self.s.read_state())
        self.assertTrue(self.s.engine.isolate_now.called)

    def test_failed_flow_cut_does_not_claim_preservation(self):
        with patch.object(self.s.sessions, "cut", return_value=False):
            self.lock()
        self.assertNotIn("session_hold", self.s.read_state())
        self.tree.terminate.assert_called_once()
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.assertIsNone(self.s._timeout_recovery)

    def test_control_release_uses_full_sample_across_process_boundary(self):
        self.lock()
        # The release caller and the already running sampler share disk
        # state but no Python attributes or in-memory resample flag.
        cli = service.Service(cfg=self.s.cfg, probes=self.p, pf=self.s.pf, clock=self.clock, engine=self.s.engine)
        cli.sessions._manager = self.tree
        cli.release(out=lambda *_: None)
        self.assertTrue(cli._resample)
        self.assertFalse(self.s._resample)
        self.assertFalse(state.read_with_grant()[2])
        self.clock.advance(4)
        with patch.object(self.p, "quick_trace", return_value=quick.Sample(timed_out=True)) as quick_trace:
            self.assertTrue(self.s.fast_egress_due())
            quick_trace.assert_not_called()
            self.assertIsNone(self.s._fast_finding)
            self.s.tick()
        self.tree.resume.assert_called_once()
        self.tree.terminate.assert_not_called()
        self.assertTrue(state.read_with_grant()[2])
        self.assertEqual(self.s.read_guard()["triggers"], 1)

    def test_wait_before_release_does_not_lift_pf_or_terminate(self):
        self.lock()
        original = self.s.read_guard()
        self.scan.side_effect = held_sockets.Waiting("cli")
        with patch.object(self.s, "apply_rules", side_effect=AssertionError("premature PF change")):
            for _ in range(2):
                with self.assertRaisesRegex(service.UserError, "旧连接仍在"):
                    self.s.release(out=lambda *_: None)
        self.held()
        status = self.s.write_status()
        self.assertTrue(status["session_waiting"])
        self.assertFalse(status["flow_authorized"])
        self.assertEqual(status["guard"]["triggers"], original["triggers"])
        self.assertEqual(status["guard"]["since"], original["since"])
        self.assertEqual([e["type"] for e in events.read() if e["type"].startswith("session")],
                         ["session_waiting", "session_waiting"])
        self.assertEqual([e["detail"]["attempt"] for e in events.read() if e["type"] == "session_waiting"],
                         [1, 2])
        self.prepare.assert_not_called()
        self.scan.side_effect = None
        messages = []
        self.s.release(out=messages.append)
        self.assertIn("尚未恢复", messages[0])
        self.assertEqual(events.read()[-1]["type"], "release_pending")
        self.assertFalse(state.read_with_grant()[2])
        self.assertTrue(self.paused)
        self.clock.advance(4)
        self.s.tick()
        self.assertEqual([e["type"] for e in events.read()[-2:]], ["session_resumed", "release"])
        self.assertFalse(self.paused)
        self.assertTrue(state.read_with_grant()[2])

    def test_late_active_socket_never_lifts_original_isolation_or_kills(self):
        self.lock()
        count = self.s.read_guard()["triggers"]
        self.s.release(out=lambda *_: None)
        self.prepare.side_effect = held_sockets.Waiting("mixed")
        self.clock.advance(4)
        self.s.tick()
        self.held()
        self.assertTrue(self.s.read_guard()["session_request"])
        self.assertTrue(self.s.write_status()["session_waiting"])
        self.assertEqual(self.s.read_guard()["triggers"], count)
        self.assertEqual(events.read()[-1]["type"], "session_waiting")
        self.prepare.side_effect = None
        self.s.release(out=lambda *_: None)
        self.clock.advance(4)
        self.s.tick()
        self.tree.resume.assert_called_once()
        self.tree.terminate.assert_not_called()

    def test_late_wait_with_lost_isolation_still_forces_hard_containment(self):
        self.lock()
        self.s.release(out=lambda *_: None)
        self.prepare.side_effect = held_sockets.Waiting("unreadable")
        self.clock.advance(4)
        with patch.object(self.s.sessions, "cut", return_value=False):
            self.s.tick()
        self.tree.terminate.assert_called_once()
        self.assertFalse(state.read_with_grant()[2])
        self.assertFalse(self.s.write_status().get("session_waiting"))

    def test_socket_wait_cannot_extend_verification_lifetime(self):
        self.lock()
        self.scan.side_effect = lambda *_, **kw: self.clock.advance(31)
        with self.assertRaisesRegex(service.UserError, "核验条件发生变化"):
            self.s.release(out=lambda *_: None)
        self.held()

    def test_preexisting_flow_blocks_resume(self):
        self.lock()
        self.s.release(out=lambda *_: None)
        self.prepare.side_effect = RuntimeError("still connected")
        self.clock.advance(5)
        self.s.tick()
        self.assertFalse(state.read_with_grant()[2])
        self.assertTrue(self.s.read_guard()["lockdown"])
        self.tree.terminate.assert_called_once()
        self.tree.resume.assert_not_called()

    def test_renewal_failure_stops_remaining_processes(self):
        self.lock()
        self.held()
        with patch.object(self.s.sessions, "cut", return_value=False):
            self.s.tick()
        self.tree.terminate.assert_called_once()
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.assertNotIn("session_hold", self.s.read_state())

    def test_held_policy_cannot_change_in_place(self):
        self.lock()
        for op in [self.s.enable, lambda: self.s.set_proxy_down("direct"),
                   lambda: self.s.set_guard(False)]:
            with self.assertRaises(service.UserError):
                op()
            self.held()
        self.assertEqual(config.load()["proxy_down"], "block")

    def test_no_held_permission(self):
        self.lock()
        st, g = state.read()
        with self.assertRaises(state.SnapshotError):
            state.commit(st, g, flow_grant={"version": 1})

    def test_only_negative_evidence_from_late_workers(self):
        t = quick.Transfer()
        t.start(1)
        t.start(2)
        t.finish(1, quick.Sample(timed_out=True), True)
        self.assertFalse(t.timeouts_only())
        t.finish(2, quick.Sample(ip=self.ip), False)
        self.assertFalse(t.timeouts_only())
        t.finish(2, quick.Sample(timed_out=True), False)
        self.assertTrue(t.timeouts_only())
        self.assertFalse(t.consistent(self.ip))

    def deadline(self, returned):
        evidence = quick.Transfer()
        evidence.start(1)
        evidence.start(2)
        timeout = quick.Sample(timed_out=True, reason="超时")
        evidence.finish(1, timeout, True)
        if returned is not None:
            evidence.finish(2, returned, False)

        def run(*args, stats, **kwargs):
            stats["deadline_evidence"] = evidence
            return quick.Sample(reason="超时、核验超时")
        self.clock.advance(5)
        with patch.object(quick, "check", side_effect=run):
            self.assertTrue(self.s.fast_egress_due())
        with patch.object(self.s, "_review_timeout", side_effect=AssertionError("must isolate first")):
            self.s.tick()
        self.held()

    def test_late_timeout_needs_fresh_release_evidence(self):
        self.deadline(quick.Sample(timed_out=True))
        for _ in range(2):
            self.clock.advance(5)
            self.s.tick()
            self.assertTrue(self.paused)
            self.assertFalse(state.read_with_grant()[2])
        self.held()
        self.assertTrue(self.s.read_guard()["session_request"]["auto"])
        self.clock.advance(3)
        self.s.tick()
        self.assertFalse(self.paused)
        self.tree.resume.assert_called_once()

    def test_deadline_with_conflicting_late_result_does_not_resume(self):
        self.deadline(quick.Sample(ip=self.alt))
        for _ in range(3):
            self.clock.advance(5)
            self.s.tick()
            self.held()

    def test_deadline_without_second_measurement_does_not_resume(self):
        self.deadline(None)
        for _ in range(3):
            self.clock.advance(4)
            self.s.tick()
            self.held()

    def test_expired_multiple_full_timeouts_do_not_extend_grant(self):
        self.p.claude_ip = None
        self.p.empty_trace_timeout = True
        for _ in range(2):
            self.clock.advance(11)
            self.s.tick()
            self.assertFalse(self.s.read_state()["claude_block"])
            self.assertFalse(state.read_with_grant()[2])
        self.clock.advance(9)
        self.s.sessions.enforce()
        self.s.tick()
        self.held()
        self.assertIsNotNone(self.s._timeout_recovery)

    def test_daemon_restart_does_not_inherit_automatic_review(self):
        self.deadline(quick.Sample(timed_out=True))
        svc = service.Service(cfg=self.s.cfg, probes=self.p, pf=self.s.pf, clock=self.clock,
                              engine=self.s.engine, notifier=lambda *args: None)
        svc.sessions._manager = self.tree
        for _ in range(4):
            self.clock.advance(6)
            svc.tick()
        self.held()
