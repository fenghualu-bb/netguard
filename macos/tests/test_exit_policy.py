"""Exit on a real isolation decision. No client, network, or system PF in this lab."""
import signal
import unittest
from unittest.mock import patch

from netguard import config, events, flow_cut, held_sockets, policy, quick, service, state, strict
from test_recovery_cycle import Lab, PIN, ALT


ACTION = "claude_risk_action"
CLIENTS = (10, 11, 12, 13, 14, 15)  # Desktop, helpers, embedded and independent CLI trees
WEB = 16
STALE = ("198.18.0.1", 54872, "198.18.0.107", 443)


class ExitPolicyTests(unittest.TestCase):
    def test_legacy_configuration_and_explicit_opt_in(self):
        self.assertEqual(config.validate({})[ACTION], "pause")
        for action in ("exit", "pause"):
            cfg = config.validate({ACTION: action, "claude_cleanup": "desktop"})
            self.assertEqual(cfg[ACTION], action)
            self.assertEqual(cfg["claude_cleanup"], "desktop")
        for invalid in ("", "off", "EXIT", None, False, 1, [], {}):
            with self.subTest(value=invalid), self.assertRaises(config.ConfigError):
                config.validate({ACTION: invalid})

    def no_pause(self, lab):
        self.assertFalse(lab.s.sessions.pending())
        self.assertFalse(lab.marked(signal.SIGSTOP) or lab.marked(signal.SIGCONT))
        self.assertIn(WEB, lab.tab)
        self.assertFalse(lab.tab[WEB]["stopped"])

    def complete(self, lab):
        # A separate controller may schedule a daemon inspection. Wait at
        # most three synthetic sampling ticks; never resubmit the request.
        for _ in range(3):
            if lab.grant():
                break
            lab.advance()
        self.assertTrue(lab.grant())
        self.assertEqual(strict.target(lab.s.cfg), PIN)
        self.assertEqual(lab.s.read_guard()["observations"]["claude_egress"], PIN)
        self.no_pause(lab)

    def try_release(self, lab):
        try:
            lab.release()
        except service.UserError:
            pass
        lab.blocked()
        for _ in range(2):
            lab.advance()
            lab.blocked()
        self.no_pause(lab)

    def test_half_closed_embedded_connection_missing_from_current_dns_never_stalls_exit(self):
        with Lab(*CLIENTS, WEB, action="exit") as lab:
            original = dict(lab.s.cfg)
            # The old peer is a synthetic TUN address, but no longer in
            # the current isolation set. The stopped owner cannot close it.
            lab.p.fake_ips = ["198.18.0.58", "198.18.0.79"]
            def sockets(pid):
                return held_sockets._Half([STALE]) if pid == 12 and pid in lab.tab else False
            with patch.object(held_sockets, "_sockets", side_effect=sockets), \
                    patch.object(flow_cut, "revoke", wraps=flow_cut.revoke) as cut, \
                    patch.object(lab.p, "held_tun", wraps=lab.p.held_tun) as tunnel:
                for cycle in range(2):
                    if cycle:
                        lab.add(*CLIENTS)
                        lab.signals.clear()
                        lab.advance()
                        self.assertTrue(lab.grant())
                        self.assertFalse(lab.signals)
                    self.assertEqual(sockets(12), "half")
                    if cycle:
                        lab.trigger()
                    else:
                        # Replay the two stages of the outage: both the
                        # quick check and the independent review time out.
                        lab.c.advance(4)
                        timeout = quick.Sample(timed_out=True, reason="超时")
                        with patch.object(lab.p, "quick_trace", return_value=timeout) as trace:
                            self.assertTrue(lab.s.fast_egress_due())
                            quick_calls = trace.call_count
                            self.assertGreaterEqual(quick_calls, 2)
                            lab.s.tick()
                            self.assertGreater(trace.call_count, quick_calls)
                        lab.blocked()
                    self.no_pause(lab)
                    self.assertEqual(set(lab.tab), {WEB})
                    self.assertEqual(set(lab.marked(signal.SIGKILL)), set(CLIENTS))
                    self.assertNotIn(STALE[2], lab.s.read_state()["iso_addresses"])
                    self.assertNotIn(STALE[2], lab.pf.table)
                    self.assertTrue(cut.called, "existing web states must be revoked on isolation")
                    cut.reset_mock()
                    tunnel.assert_not_called()
                    lab.release()
                    self.complete(lab)
                    self.assertTrue(tunnel.called)
                    self.assertTrue(cut.called)
                    self.assertNotIn(STALE[2], lab.pf.anchor_text)
                    self.assertEqual(config.load(), original)
                    self.assertEqual(set(lab.tab), {WEB}, "never relaunch a terminated client")
                    tunnel.reset_mock()
                    cut.reset_mock()
            self.assertFalse(any(e["type"] == "session_waiting" for e in events.read()))

    def test_watchdog_expires_without_waiting_for_a_sampler_and_rechecks_relaunches(self):
        with Lab(*CLIENTS, WEB, action="exit") as lab:
            lab.c.advance(policy.EXIT_TTL - 1)
            lab.s.sessions.enforce()
            self.assertFalse(lab.signals)
            lab.c.advance(2)
            lab.s.sessions.enforce()
            self.assertEqual(set(lab.tab), {WEB})
            self.no_pause(lab)
            lab.add(17, 18)
            lab.s.sessions.enforce()
            self.assertEqual(set(lab.tab), {WEB})
            self.no_pause(lab)

    def test_relaunch_under_hard_lock_still_terminated(self):
        with Lab(10, WEB, action="exit") as lab:
            lab.trigger("exit_changed")
            lab.add(17, 18, 13, 14)
            lab.s.sessions.enforce()
            lab.blocked()
            self.assertEqual(set(lab.tab), {WEB})
            self.no_pause(lab)

    def test_reused_pid_never_authorizes_a_kill_of_an_unrelated_process(self):
        with Lab(10, 12, WEB, action="exit") as lab:
            send = lab.signal
            def replaced(pid, sig):
                if pid == 10 and sig == signal.SIGKILL:
                    # Change the executable and kernel birth time after the
                    # snapshot, before delivery to the embedded child's PID.
                    lab.tab[12] = dict(lab.tab[12], path="/usr/bin/true", ppid=1,
                                       start=(1800000000, 12345))
                return send(pid, sig)
            with patch("netguard.procs.os.kill", side_effect=replaced):
                lab.trigger()
                lab.s.sessions.enforce()
                lab.blocked()
            self.assertEqual(set(lab.tab), {WEB, 12})
            self.assertEqual(lab.marked(signal.SIGKILL), [10])
            self.no_pause(lab)

    def test_delivery_is_not_death_even_when_peer_is_missing_from_isolation_table(self):
        for lost in ("delayed", "denied"):
            with self.subTest(lost=lost), Lab(10, 12, WEB, action="exit") as lab:
                send = lab.signal
                def signal_kernel(pid, sig):
                    if pid == 12 and lost == "denied" and sig in (signal.SIGKILL, signal.SIGTERM):
                        raise PermissionError()
                    return send(pid, sig)
                lab.delay_kill.add(12)
                with patch("netguard.procs.os.kill", side_effect=signal_kernel), \
                        patch.object(held_sockets, "_sockets", return_value=held_sockets._Half([STALE])):
                    lab.trigger()
                    self.assertIn(12, lab.tab)
                    self.assertNotIn(STALE[2], lab.pf.table)
                    self.try_release(lab)
                    self.assertIn(12, lab.tab)
                    self.assertFalse(any(e["type"] == "release" for e in events.read()))

    def test_missing_inventory_is_not_evidence_that_clients_exited(self):
        with Lab(10, WEB, action="exit") as lab:
            lab.delay_kill.add(10)
            lab.trigger()
            ctl = lab.controller()
            with patch.object(ctl.engine, "snapshot", return_value=[]):
                with self.assertRaises(service.UserError):
                    ctl.release(out=lambda *_: None, require_enrolled=True)
            lab.blocked()
            self.assertIn(10, lab.tab)
            self.no_pause(lab)

    def test_new_process_during_tunnel_inspection_must_be_gone_before_publication(self):
        with Lab(10, WEB, action="exit") as lab:
            lab.trigger()
            lab.delay_kill.add(13)
            def race(*_):
                lab.add(13)
                return PIN
            with patch.object(lab.p, "held_tun", side_effect=race) as proof:
                self.try_release(lab)
                self.assertTrue(proof.called)
                self.assertIn(13, lab.tab)

    def test_pin_and_reference_are_required_before_any_release(self):
        for field, value in (("claude_ip", None), ("claude_ip", ALT), ("egress_ip", None)):
            with self.subTest(field=field, value=value), Lab(10, 13, WEB, action="exit") as lab:
                lab.trigger()
                setattr(lab.p, field, value)
                with patch.object(lab.p, "held_tun", return_value=PIN) as tunnel:
                    self.try_release(lab)
                    tunnel.assert_not_called()

    def test_new_risk_during_an_automatic_attempt_requires_a_fresh_decision(self):
        for change in ("exit", "path", "expired"):
            with self.subTest(change=change), Lab(10, 12, 13, WEB, action="exit") as lab:
                lab.timeout()
                lab.advance()
                lab.blocked()
                if change == "exit":
                    lab.p.claude_ip = ALT
                elif change == "path":
                    lab.s._path_changed = True
                else:
                    lab.c.advance(91)
                lab.advance()
                lab.blocked()
                lab.p.claude_ip = PIN
                for _ in range(3):
                    lab.advance()
                    lab.blocked()
                self.no_pause(lab)

    def test_stale_when_inspection_finishes_is_never_a_grant(self):
        with Lab(WEB, action="exit") as lab:
            lab.trigger()
            def slow(*_):
                lab.c.advance(policy.EXIT_TTL + 1)
                return PIN
            with patch.object(lab.p, "held_tun", side_effect=slow) as proof:
                self.try_release(lab)
                self.assertTrue(proof.called)

    def test_web_only_requires_clean_queues_original_exit_and_independent_tunnel(self):
        for method, value in (("held_tun", ALT), ("held_tun", None), ("handoff_tcp", None)):
            with self.subTest(method=method, value=value), Lab(WEB, action="exit") as lab:
                lab.trigger()
                with patch.object(lab.p, method, return_value=value) as failed:
                    self.try_release(lab)
                    self.assertTrue(failed.called)
                self.assertFalse(lab.signals)

    def test_unverified_web_state_cut_cannot_be_substituted_by_a_matching_probe(self):
        with Lab(WEB, action="exit") as lab:
            lab.trigger()
            with patch.object(flow_cut, "revoke", side_effect=flow_cut.Failure("旧连接归属")) as cut, \
                    patch.object(lab.p, "held_tun", return_value=PIN):
                self.try_release(lab)
                self.assertTrue(cut.called)
            self.assertFalse(lab.signals)

    def test_old_browser_tcp_rejected_before_any_permit_after_unlock(self):
        with Lab(WEB, action="exit") as lab:
            lab.trigger()
            dest = lab.s.read_state()["iso_addresses"][0]
            old = [["198.18.0.1", 51347, dest, 443]]
            with patch.object(lab.p, "handoff_tcp", return_value=old):
                lab.release()
                self.complete(lab)
            self.assertEqual(lab.s.read_state().get("retired_tcp"), old)
            self.assertIn('port = 51347', lab.pf.anchor_text)
            self.assertLess(lab.pf.anchor_text.index("ng_retired_0"), lab.pf.anchor_text.index("pass out"))
            self.assertFalse(lab.signals)

    def test_brief_transport_failure_reviewed_before_any_termination(self):
        with Lab(*CLIENTS, WEB, action="exit") as lab:
            previous = state.read_with_grant()[2]
            lab.c.advance(4)
            with patch.object(lab.p, "quick_trace", return_value=quick.Sample(timed_out=True)):
                self.assertTrue(lab.s.fast_egress_due())
            lab.s.tick()
            self.assertTrue(lab.grant())
            self.assertGreater(state.read_with_grant()[2]["verified"], previous["verified"])
            self.assertEqual(lab.status()["quick_checks"][-1]["outcome"], "reverified")
            self.assertFalse(lab.signals)

    def test_timeout_can_recover_only_after_new_checks_and_no_relaunch(self):
        with Lab(*CLIENTS, WEB, action="exit") as lab:
            with patch.object(lab.p, "held_tun", wraps=lab.p.held_tun) as proof:
                lab.timeout()
                self.no_pause(lab)
                self.assertEqual(set(lab.tab), {WEB})
                lab.advance(5)
                lab.blocked()
                proof.assert_not_called()
                self.complete(lab)
                self.assertTrue(proof.called)
                self.assertEqual(set(lab.tab), {WEB})

    def test_legacy_hold_not_converted_to_an_exit_or_release_by_policy_change(self):
        for pending in (True, False):
            with self.subTest(request=pending), Lab(10, 12, 13, WEB, action="pause") as lab:
                lab.trigger()
                if pending:
                    lab.release()
                lab.blocked()
                self.assertTrue(lab.s.sessions.pending())
                initial = set(lab.marked(signal.SIGSTOP))
                self.assertEqual(initial, {10, 12, 13})
                config.save(dict(lab.s.cfg, claude_risk_action="exit"))
                lab.s.reload_config()
                for _ in range(2):
                    lab.s.sessions.enforce()
                    lab.advance()
                    lab.blocked()
                    self.assertTrue(lab.s.sessions.pending())
                    self.assertTrue(all(lab.tab[pid]["stopped"] for pid in initial))
                self.assertFalse(any(sig in (signal.SIGCONT, signal.SIGTERM, signal.SIGKILL)
                                     for _, sig in lab.signals))
