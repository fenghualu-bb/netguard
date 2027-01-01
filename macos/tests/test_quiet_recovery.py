"""Silence is not a wrong address. Second check point, bounded patience, automatic unlock.

Synthetic kernel, PF, clock and probes only. No network, process or administrator.
"""
from contextlib import contextmanager
import unittest
from unittest import mock
from unittest.mock import patch

from netguard import config, events, flow_cut, policy, quick, recheck, service, state, util
from test_recovery_cycle import Lab, PIN, ALT, quiet


CLIENTS = (10, 11, 12, 13, 14, 15)
WEB = 16
OUTSIDE = "198.51.100.8"
TIMEOUT = quick.Sample(reason="超时", timed_out=True)
RESET = quick.Sample(reason="连接中断", interrupted=True, reviewable=True)
MATCH = quick.Sample(ip=PIN)


class Silence(unittest.TestCase):
    def setUp(self):
        p = patch.object(recheck, "EMPTY_PAUSE", 0)
        p.start()
        self.addCleanup(p.stop)

    @contextmanager
    def lab(self, *ids):
        with Lab(*(ids or CLIENTS + (WEB,)), action="exit") as lab:
            self.reply = MATCH
            lab.p.quick_trace = lambda url, tun, deadline, stop, **_: self.reply
            # One clock for wall and monotonic time, so that holds are exact.
            with patch.object(util, "elapsed", side_effect=lambda: lab.c()):
                yield lab

    def silent(self, lab, reply=TIMEOUT, peer=None):
        self.reply = reply
        lab.p.claude_ip, lab.p.peer_ip = None, peer
        lab.p.empty_trace_timeout = reply is TIMEOUT

    def back(self, lab, ip=PIN):
        self.reply = quick.Sample(ip=ip)
        lab.p.claude_ip, lab.p.empty_trace_timeout = ip, False

    def quick(self, lab, seconds=4):
        lab.c.advance(seconds)
        self.assertTrue(lab.s.fast_egress_due())
        lab.s.tick()

    def again(self, lab):
        return bool((lab.s._fast_finding or {}).get("again"))

    def proof(self, lab):
        return lab.s.read_guard()["last_verified"]

    def locked_by_silence(self, lab, reply=TIMEOUT):
        self.silent(lab, reply)
        self.quick(lab)
        lab.blocked()
        self.assertFalse(lab.s.read_guard()["manual_required"])
        self.assertNotIn(10, lab.tab)

    def stays_locked(self, lab, ticks=14, seconds=10):
        for _ in range(ticks):
            lab.advance(seconds)
            lab.blocked()

    def unlocks_after(self, lab, limit=200, step=5):
        start = lab.c()
        while lab.c() - start < limit:
            lab.advance(step)
            if not lab.s.read_guard()["lockdown"]:
                return lab.c() - start
            lab.blocked()
        self.fail("never unlocked")


class SecondPoint(Silence):
    def test_agreement_keeps_the_session_but_never_past_the_original_proof(self):
        for reply in (TIMEOUT, RESET):
            with self.subTest(reply=reply.reason), self.lab() as lab:
                verified = self.proof(lab)
                self.silent(lab, reply, peer=PIN)
                self.quick(lab)
                while lab.s.read_state()["claude_block"] is False:
                    self.assertTrue(self.again(lab))
                    # It is patience, not proof: nothing may be started on it.
                    self.assertFalse(lab.grant())
                    self.assertEqual(self.proof(lab), verified)
                    self.assertNotIn("timeout_review_until", lab.s.read_state())
                    self.assertFalse(lab.signals)
                    self.assertLess(lab.c() - verified, policy.EXIT_TTL)
                    lab.c.advance(1)
                    lab.s.sessions.enforce()  # its own thread in the daemon
                    if lab.c() - verified >= policy.EXIT_TTL:
                        self.assertNotIn(10, lab.tab)
                    else:
                        self.assertIn(10, lab.tab)
                    lab.s.tick()
                lab.blocked()
                self.assertLessEqual(lab.c() - verified, policy.EXIT_TTL)
                self.assertNotIn(10, lab.tab)

    def test_watchdog_enforces_the_same_limit_if_the_sampler_hangs_between_rounds(self):
        with self.lab() as lab:
            self.silent(lab, peer=PIN)
            self.quick(lab)
            self.assertTrue(self.again(lab))
            lab.c.advance(policy.EXIT_TTL)
            lab.s.sessions.enforce()
            self.assertNotIn(10, lab.tab)

    def test_answer_from_claude_ends_the_wait_with_a_new_full_proof(self):
        with self.lab() as lab:
            verified = self.proof(lab)
            self.silent(lab, peer=PIN)
            self.quick(lab)
            self.back(lab)
            lab.advance(3)
            self.assertTrue(lab.grant())
            self.assertGreater(self.proof(lab), verified)
            self.assertFalse(lab.signals or self.again(lab))

    def test_conflict_is_a_veto_even_if_claude_answers_correctly(self):
        for address, code in ((ALT, "exit_changed"), (OUTSIDE, "egress_claude")):
            for reply in (TIMEOUT, MATCH):
                with self.subTest(code=code, claude=reply.ip), self.lab() as lab:
                    self.silent(lab, peer=address)
                    lab.c.advance(4)
                    self.assertTrue(lab.s.fast_egress_due())
                    gate = mock.Mock()

                    def claude(*_, **__):
                        gate()
                        # The second point answers first. Never wait for a later reply.
                        util.time.sleep(.05)
                        return reply
                    lab.p.quick_trace = claude
                    lab.s.tick()
                    lab.blocked()
                    guard = lab.s.read_guard()
                    self.assertEqual(guard["reason_codes"], [code])
                    self.assertTrue(guard["manual_required"])
                    self.assertNotIn(address, str(events.read()))
                    self.back(lab)
                    self.stays_locked(lab)

    def test_failure_of_the_second_point_changes_nothing(self):
        for failure in (OSError("x"), None, quick.Sample(changed=True, reason="TLS 证书核验异常")):
            with self.subTest(failure=failure), self.lab() as lab:
                self.silent(lab)
                answer = mock.Mock(side_effect=failure) if isinstance(failure, Exception) else \
                    mock.Mock(return_value=failure)
                with patch.object(lab.p, "peer_trace", answer):
                    self.quick(lab)
                answer.assert_called_once()
                lab.blocked()

    def test_path_or_rule_damage_is_not_covered_by_agreement(self):
        def core(lab):
            lab.p.cores[0]["start"] = (1700000500, 1)
        damage = {"core": core, "tun": lambda lab: setattr(lab.p, "tun_id", "other"),
                  "rules": lambda lab: setattr(lab.pf, "anchor_text", ""), "token": lambda lab: lab.pf.tokens.clear()}
        for name, change in damage.items():
            with self.subTest(name=name), self.lab() as lab:
                self.silent(lab, peer=PIN)
                lab.c.advance(4)
                self.assertTrue(lab.s.fast_egress_due())
                change(lab)
                lab.s.tick()
                lab.blocked()
                self.back(lab)
                self.assertIsNone(lab.s._quiet)

    def test_user_command_between_rounds_wins(self):
        with self.lab() as lab:
            self.silent(lab, peer=PIN)
            self.quick(lab)
            self.assertTrue(self.again(lab))
            lab.controller().isolate(out=quiet)
            lab.advance(1)
            self.assertTrue(lab.s.read_state()["claude_block"])
            self.assertFalse(lab.grant())
            self.back(lab)
            for _ in range(10):
                lab.advance(10)
                self.assertTrue(lab.s.read_state()["claude_block"])

    def test_history_names_the_outcome_without_an_address(self):
        with self.lab() as lab:
            self.silent(lab, peer=PIN)
            self.quick(lab)
            row = lab.status()["quick_checks"][-1]
            self.assertEqual(row["peer"], "matched")
            self.assertNotIn(PIN, str(row))


class Attempts(unittest.TestCase):
    def test_instant_resets_do_not_spend_all_attempts_at_once(self):
        with patch.object(recheck, "EMPTY_PAUSE", .2), Lab(*CLIENTS, WEB, action="exit") as lab:
            lab.c.advance(4)
            lab.p.quick_trace = lambda *_, **__: RESET
            self.assertTrue(lab.s.fast_egress_due())
            asked = []

            def trace(*_, **__):
                asked.append(util.time.monotonic())
                return RESET
            lab.p.quick_trace = trace
            lab.s.tick()
            lab.blocked()
            self.assertEqual(len(asked), 3)
            self.assertTrue(all(b - a >= .19 for a, b in zip(asked, asked[1:])), asked)


class FullCheck(Silence):
    def test_second_point_is_asked_only_when_claude_fails(self):
        with self.lab() as lab, patch.object(lab.p, "peer_trace", wraps=lab.p.peer_trace) as peer:
            lab.advance(10)
            self.assertTrue(lab.grant())
            peer.assert_not_called()
            verified = self.proof(lab)
            self.silent(lab, peer=PIN)
            lab.advance(10)
            peer.assert_called_once()
            self.assertEqual(peer.call_args[0][0], recheck.PEER_URL)
            self.assertEqual(lab.s.read_guard()["observations"]["claude_peer"], "matched")
            self.assertEqual(self.proof(lab), verified)
            self.assertFalse(lab.grant())

    def test_conflict_locks_at_once_and_stays_manual(self):
        for address, code in ((ALT, "exit_changed"), (OUTSIDE, "egress_claude")):
            with self.subTest(code=code), self.lab() as lab:
                self.silent(lab, peer=address)
                lab.advance(10)
                lab.blocked()
                self.assertEqual(lab.s.read_guard()["reason_codes"], [code])
                self.back(lab)
                self.stays_locked(lab)

    def test_request_is_bounded_by_the_proof_that_is_running(self):
        with self.lab() as lab:
            limits = []
            original = lab.p.claude_egress

            def ask(url, isolated=False, **kw):
                limits.append(kw.get("max_time"))
                return original(url, isolated=isolated)
            with patch.object(lab.p, "claude_egress", side_effect=ask):
                self.silent(lab, peer=PIN)
                for _ in range(3):
                    lab.advance(9)
            self.assertEqual(limits[:2], [None, None])
            self.assertTrue(0 < limits[2] <= policy.EXIT_TTL - 27 + 1)


class AutomaticUnlock(Silence):
    def test_short_silence_unlocks_after_two_clean_full_checks_and_opens_nothing(self):
        for reply in (TIMEOUT, RESET):
            with self.subTest(reply=reply.reason), self.lab() as lab:
                self.locked_by_silence(lab, reply)
                self.stays_locked(lab, 2)
                self.back(lab)
                self.assertLessEqual(self.unlocks_after(lab), 15)
                for _ in range(2):
                    lab.advance(5)
                self.assertTrue(lab.grant())
                self.assertEqual(set(lab.tab), {WEB})
                self.assertIn("release", [e["type"] for e in events.read()])

    def test_status_tells_how_far_the_automatic_unlock_is(self):
        with self.lab() as lab:
            self.assertNotIn("auto_unlock", lab.s.write_status())
            self.locked_by_silence(lab, RESET)
            self.assertEqual(lab.s.write_status()["auto_unlock"], {"clean": 0, "need": recheck.QUIET_HOLD})
            lab.s._quiet.unsettle()
            self.assertEqual(lab.s.write_status()["auto_unlock"], {"clean": 0, "need": recheck.QUIET_HOLD_LONG})
            self.back(lab)
            lab.advance(5)
            lab.advance(5)
            lab.blocked()
            shown = lab.s.write_status()["auto_unlock"]
            self.assertTrue(0 < shown["clean"] < shown["need"], shown)
            self.back(lab, OUTSIDE)
            lab.advance(5)
            self.assertNotIn("auto_unlock", lab.s.write_status())
            lab.blocked()

    def test_one_miss_starts_the_count_again(self):
        with self.lab() as lab:
            self.locked_by_silence(lab, RESET)
            self.back(lab)
            lab.advance(4)
            lab.blocked()
            self.silent(lab, RESET)
            lab.advance(4)
            lab.blocked()
            self.back(lab)
            lab.advance(4)
            lab.blocked()

    def test_unclear_cases_need_a_stable_minute(self):
        def notice(lab):
            lab.s._path_changed = True

        def long(lab):
            self.stays_locked(lab, 10)
        for name, event in (("notice", notice), ("long", long)):
            with self.subTest(name=name), self.lab() as lab:
                self.locked_by_silence(lab, RESET)
                event(lab)
                self.back(lab)
                self.assertGreaterEqual(self.unlocks_after(lab), recheck.QUIET_HOLD_LONG)

    def test_repeat_within_a_quarter_of_an_hour_needs_a_stable_minute(self):
        with self.lab() as lab:
            self.locked_by_silence(lab, RESET)
            self.back(lab)
            self.assertLess(self.unlocks_after(lab), 30)
            for _ in range(3):
                lab.advance(5)
            self.assertTrue(lab.grant())
            self.locked_by_silence(lab, RESET)
            self.back(lab)
            self.assertGreaterEqual(self.unlocks_after(lab), recheck.QUIET_HOLD_LONG)

    def test_wrong_address_while_locked_ends_it_for_good(self):
        for address in (ALT, OUTSIDE):
            with self.subTest(address=address), self.lab() as lab:
                self.locked_by_silence(lab, RESET)
                self.back(lab, address)
                lab.advance(5)
                lab.blocked()
                self.back(lab)
                self.stays_locked(lab)
                self.assertTrue(lab.s.read_guard()["manual_required"])

    def test_replaced_path_or_settings_while_locked_end_it_for_good(self):
        def core(lab):
            lab.p.cores[0]["start"] = (1700000500, 1)

        def settings(lab):
            config.save(dict(lab.s.cfg, notify=not lab.s.cfg.get("notify", True)))
        for name, change in (("core", core), ("tun", lambda lab: setattr(lab.p, "tun_id", "other")),
                             ("settings", settings)):
            with self.subTest(name=name), self.lab() as lab:
                self.locked_by_silence(lab, RESET)
                change(lab)
                self.back(lab)
                self.stays_locked(lab)

    def test_user_isolation_or_restart_ends_it_for_good(self):
        def isolate(lab):
            lab.controller().isolate(out=quiet)

        def restart(lab):
            lab.s = lab.controller()
        for name, change in (("isolate", isolate), ("restart", restart)):
            with self.subTest(name=name), self.lab() as lab:
                self.locked_by_silence(lab, RESET)
                change(lab)
                self.back(lab)
                self.stays_locked(lab)

    def test_lock_for_any_other_reason_never_qualifies(self):
        with self.lab() as lab:
            lab.trigger()  # same public code "unverified", but not classified as silence
            self.assertIsNone(lab.s._quiet)
            self.back(lab)
            self.stays_locked(lab)

    def test_proof_that_ran_out_in_full_checks_qualifies_only_on_the_same_path(self):
        for moved in (False, True):
            with self.subTest(moved=moved), self.lab() as lab:
                self.silent(lab, RESET)
                while not lab.s.read_state()["claude_block"]:
                    lab.advance(10)
                    if moved:
                        lab.p.tun_id = "other"
                lab.blocked()
                self.assertEqual(lab.s._quiet is not None, not moved)
                self.back(lab)
                if moved:
                    self.stays_locked(lab)
                else:
                    self.assertLess(self.unlocks_after(lab), 30)

    def test_unreadable_connection_table_restarts_the_count_and_unlocks_nothing(self):
        with self.lab() as lab:
            self.locked_by_silence(lab, RESET)
            self.back(lab)
            with patch.object(flow_cut, "revoke", side_effect=flow_cut.Failure("连接表读取")), \
                    patch.object(flow_cut, "empty", side_effect=flow_cut.Failure("连接表复读"), create=True):
                self.stays_locked(lab, 4, 5)
            self.assertLess(self.unlocks_after(lab), 30)

    def test_ownership_conflict_in_the_connection_table_stays_manual(self):
        with self.lab() as lab:
            self.locked_by_silence(lab, RESET)
            self.back(lab)
            with patch.object(flow_cut, "revoke", side_effect=flow_cut.Failure("旧连接归属")):
                lab.advance(5)
            self.stays_locked(lab)
            self.assertTrue(lab.s.read_guard()["manual_required"])

    def test_same_gate_as_a_manual_unlock(self):
        with self.lab() as lab:
            self.locked_by_silence(lab, RESET)
            self.back(lab)
            with patch.object(lab.p, "held_tun", return_value=None) as tunnel:
                self.stays_locked(lab, 3, 6)
                self.assertTrue(tunnel.called)
            self.assertGreaterEqual(self.unlocks_after(lab), recheck.QUIET_HOLD_LONG)


class Notices(Silence):
    def notices(self, lab, *answers):
        rest = list(answers)
        lab.s._route_events = mock.Mock()
        lab.s._route_events.wait.side_effect = lambda *_: rest.pop(0) if rest else False

    def test_notice_without_a_change_costs_a_round_not_the_session(self):
        for before in (0, 1, 2):
            with self.subTest(before=before), self.lab() as lab:
                self.silent(lab)
                lab.c.advance(4)
                self.assertTrue(lab.s.fast_egress_due())
                self.back(lab)
                self.notices(lab, *([False] * before), True)
                lab.s.tick()
                if self.again(lab):
                    self.assertFalse(lab.grant())
                    lab.s.tick()
                self.assertTrue(lab.grant())
                self.assertFalse(lab.signals)

    def test_endless_notices_end_within_the_same_cap(self):
        with self.lab() as lab:
            self.silent(lab)
            lab.c.advance(4)
            self.assertTrue(lab.s.fast_egress_due())
            self.back(lab)
            start = lab.c()
            lab.s._route_events = mock.Mock()
            lab.s._route_events.wait.return_value = True
            while not lab.s.read_state()["claude_block"]:
                lab.s.tick()
                lab.c.advance(1)
            self.assertLessEqual(lab.c() - start, recheck.REVIEW_SECONDS + 1)
            lab.blocked()

    def test_real_change_behind_a_notice_locks_at_once_and_stays_manual(self):
        with self.lab() as lab:
            self.silent(lab)
            lab.c.advance(4)
            self.assertTrue(lab.s.fast_egress_due())
            self.back(lab)
            self.notices(lab, True)
            lab.p.tun_id = "other"
            lab.s.tick()
            lab.blocked()
            self.assertIsNone(lab.s._quiet)
            self.stays_locked(lab)


class ReleaseEvidence(Silence):
    def slow(self, lab, *seconds):
        rest = list(seconds)
        original = lab.p.claude_egress

        def ask(*args, **kw):
            if rest:
                lab.c.advance(rest.pop(0))
            return original(*args, **kw)
        return patch.object(lab.p, "claude_egress", side_effect=ask)

    def test_evidence_that_aged_while_collected_is_measured_again(self):
        with self.lab(WEB) as lab:
            lab.trigger()
            with self.slow(lab, 20):
                lab.release()
            guard = lab.s.read_guard()
            self.assertFalse(guard["lockdown"])
            self.assertLessEqual(lab.c() - guard["last_verified"], service.RELEASE_AGE)

    def test_nearly_expired_evidence_never_unlocks(self):
        with self.lab(WEB) as lab:
            lab.trigger()
            original = lab.p.held_tun

            def proof(*args):
                lab.c.advance(policy.EXIT_TTL - service.RELEASE_LEFT + 1)
                return original(*args)
            with patch.object(lab.p, "held_tun", side_effect=proof):
                with self.assertRaisesRegex(service.UserError, "核验用时过长"):
                    lab.release()
            lab.blocked()


if __name__ == "__main__":
    unittest.main()
