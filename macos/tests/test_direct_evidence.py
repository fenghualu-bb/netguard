"""Replay background DoH completion orders without a resolver or a real pf instance."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from test_direct_mode import enabled
from netguard import claude, config, direct, paths, probes, service

BAD = "198.51.100.44"
OTHER = "198.51.100.45"
GOOD = "160.79.104.10"
AUX = "assets.claude.ai"
HOST = "claude.ai"


class Decisions(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.p, self.clock, self.kills, _ = enabled(
            self, exit_check="claude", require_claudeguard=False)
        self.s.tick()
        self.assertTrue(self.snapshot()["flow_grant"])

    def snapshot(self):
        return json.loads(Path(paths.STATE).read_bytes())

    def refresh(self, answers):
        self.p.public_answers = answers
        self.clock.advance(service.DIRECT_REFRESH + 1)
        self.s.tick()
        return self.snapshot()

    def test_same_tick_restricts_before_kill(self):
        self.s._killer = lambda: self.assertIsNone(self.snapshot()["flow_grant"]) or 0
        s = self.refresh({HOST: [BAD], AUX: [OTHER]})
        self.assertEqual(s["direct_check"]["moved"], [BAD])
        self.assertTrue(s["guard"]["lockdown"] and s["claude_block"])
        self.assertIn(BAD, self.pf.direct)
        self.assertIsNone(s["flow_grant"])

    def test_completed_before_tick_never_waits_for_exit_probe(self):
        jobs = []
        self.s._spawn = jobs.append
        self.refresh({HOST: [BAD]})
        jobs.pop()()
        self.assertTrue(self.s._direct.ready())
        self.p.claude_egress = lambda *a, **kw: self.fail("slow check before urgent lockdown")
        self.s.tick()
        self.assertTrue(self.snapshot()["guard"]["lockdown"])

    def test_completed_inside_exit_probe_is_not_deferred(self):
        jobs = []
        self.s._spawn = jobs.append
        self.refresh({HOST: [BAD]})
        old = self.p.claude_egress
        self.p.claude_egress = lambda *a, **kw: jobs.pop()() or old(*a, **kw)
        self.s.tick()
        self.assertTrue(self.snapshot()["guard"]["lockdown"])
        self.assertIsNone(self.snapshot()["flow_grant"])

    def test_auxiliary_answer_cannot_clear_missing_main_or_unlock(self):
        self.refresh({HOST: [BAD]})
        self.clock.advance(service.DIRECT_KEEP)
        s = self.refresh({AUX: [OTHER]})
        self.assertFalse(direct.confirmed(s["direct_check"]))
        self.assertEqual(s["direct_check"]["moved"], [BAD])
        self.assertIn(BAD, self.pf.direct)
        with self.assertRaises(service.UserError):
            self.s.release(out=lambda *_: None)
        self.refresh({HOST: [GOOD]})
        self.assertTrue(self.snapshot()["guard"]["lockdown"])
        self.s.release(out=lambda *_: None)
        self.assertFalse(self.snapshot()["guard"]["lockdown"])

    def test_incomplete_answer_cannot_clear_another_host_or_same_host(self):
        self.refresh({"www.claude.ai": [BAD], HOST: [OTHER]})
        s = self.refresh({HOST: [GOOD]})
        self.assertEqual(s["direct_check"]["moved"], [BAD])
        source = self.p.resolve_public
        def missing_v6(*args, **kwargs):
            a = source(*args, **kwargs)
            a.confirmed.discard(("www.claude.ai", 6))
            return a
        self.p.resolve_public = missing_v6
        s = self.refresh({HOST: [GOOD], "www.claude.ai": [GOOD]})
        self.assertEqual(s["direct_check"]["moved"], [BAD])

    def test_legacy_violation_needs_full_confirmation(self):
        st = self.s.read_state()
        st["direct_check"] = dict(moved=[BAD], at=self.clock())
        self.p.public_answers = {HOST: [GOOD]}
        self.s.merge_direct(st, self.s.resolve_direct_hosts("doh"))
        self.assertEqual(st["direct_check"]["moved"], [BAD])
        self.p.public_answers = {h: [GOOD] for h in claude.MAIN_HOSTS}
        self.s.merge_direct(st, self.s.resolve_direct_hosts("doh"))
        self.assertEqual(st["direct_check"]["moved"], [])

    def test_reload_failure_cannot_lose_violation(self):
        with patch.object(self.s.pf, "load", side_effect=service.pfrules.PFError("test")):
            s = self.refresh({HOST: [BAD]})
        self.assertIsNone(s["flow_grant"])
        self.assertTrue(s["guard"]["lockdown"])
        self.assertEqual(s["direct_check"]["moved"], [BAD])
        self.s.tick()
        self.assertIn(BAD, self.pf.direct)

    def test_missing_answer_withholds_grant_then_recovers(self):
        self.clock.advance(service.DIRECT_REFRESH - 4)
        self.s.tick()
        self.clock.advance(5)
        self.p.public_answers = {AUX: [OTHER]}
        self.s.tick()
        s = self.snapshot()
        self.assertFalse(s["direct_check"]["primary"])
        self.assertIsNone(s["flow_grant"])
        self.assertFalse(s["guard"]["lockdown"])
        self.assertFalse(self.s.verify(out=lambda *_: None))
        self.clock.advance(direct.RETRY + 1)
        self.p.public_answers = {HOST: [GOOD]}
        self.s.tick()
        self.assertTrue(self.snapshot()["flow_grant"])
        self.assertFalse(self.kills)

    def test_old_clean_answer_cannot_overwrite_newer_anomaly(self):
        jobs = []
        self.s._spawn = jobs.append
        self.refresh({HOST: [GOOD]})
        jobs.pop()()
        st = self.s.read_state()
        self.p.public_answers = {HOST: [BAD]}
        self.s.merge_direct(st, self.s.resolve_direct_hosts("doh"))
        self.s.write_state(st)
        self.s.tick()
        self.assertEqual(self.snapshot()["direct_check"]["moved"], [BAD])
        self.assertIn(BAD, self.pf.direct)
        self.assertTrue(self.s.read_guard()["manual_required"])

    def test_late_good_answer_requires_fresh_check_after_tunnel_replacement(self):
        jobs = []
        self.s._spawn = jobs.append
        self.refresh({HOST: [GOOD]})
        self.p.tun_id = "changed"
        jobs.pop()()
        self.s.tick()
        self.assertFalse(self.snapshot()["direct_check"]["primary"])
        self.assertIsNone(self.snapshot()["flow_grant"])
        self.assertTrue(jobs)

    def test_old_route_anomaly_still_denies(self):
        jobs = []
        self.s._spawn = jobs.append
        self.refresh({HOST: [BAD]})
        jobs.pop()()
        self.s._path_changed = True
        self.s.tick()
        self.assertTrue(self.s.read_guard()["lockdown"])
        self.assertIn(BAD, self.pf.direct)
        self.assertIsNone(self.snapshot()["flow_grant"])

    def test_outage_during_https_requires_fresh_dns_before_recovery(self):
        jobs = []
        self.s._spawn = jobs.append

        def disconnect(*args, **kwargs):
            self.p.tun = None
            return None

        with patch.object(self.p, "claude_egress", side_effect=disconnect):
            self.s.tick()
        s = self.snapshot()
        self.assertTrue(s["claude_block"])
        self.assertIsNone(s["flow_grant"])
        self.assertFalse(s["direct_check"]["primary"])
        self.assertIn("proxy_down", s["guard"]["reason_codes"])
        self.assertNotIn("unverified", s["guard"]["reason_codes"])
        self.assertFalse(s["guard"]["observations"]["proxy_up"])
        self.p.tun = "utun5"
        self.s.tick()
        self.assertTrue(self.snapshot()["claude_block"])
        jobs.pop()()
        self.s.tick()
        self.assertFalse(self.snapshot()["claude_block"])
        self.assertIsNone(self.snapshot()["flow_grant"])
        self.s.tick()
        self.assertTrue(self.snapshot()["flow_grant"])

    def test_outage_at_publication_revokes_grant_and_old_dns(self):
        original = self.s.observe

        def disconnect(*args):
            result = original(*args)
            self.p.route = "en0"
            return result

        with patch.object(self.s, "observe", side_effect=disconnect):
            self.s.tick()
        s = self.snapshot()
        self.assertTrue(s["claude_block"])
        self.assertIsNone(s["flow_grant"])
        self.assertFalse(s["direct_check"]["primary"])
        self.assertIn("proxy_down", s["guard"]["reason_codes"])
        self.assertNotIn("unverified", s["guard"]["reason_codes"])

    def test_outage_cannot_reclassify_an_observed_wrong_exit(self):
        def disconnect(*args, **kwargs):
            self.p.route = "en0"
            return BAD

        with patch.object(self.p, "claude_egress", side_effect=disconnect):
            self.s.tick()
        g = self.snapshot()["guard"]
        self.assertIn("egress_claude", g["reason_codes"])
        self.assertTrue(g["manual_required"])
        self.p.route = None
        for _ in range(3):
            self.s.tick()
        self.assertTrue(self.snapshot()["claude_block"])
        self.assertIsNone(self.snapshot()["flow_grant"])

    def test_recovery_waits_for_new_answer_after_fast_outage_even_across_restart(self):
        jobs = []
        self.s._spawn = jobs.append
        before = dict(self.snapshot()["direct_block"])
        self.p.tun = None
        self.assertTrue(self.s.fast_egress_due())
        self.s.tick()
        self.assertFalse(self.snapshot()["direct_check"]["primary"])
        self.assertEqual(self.snapshot()["direct_block"], before)
        self.p.tun = "utun5"
        self.s._direct = direct.Refresh()
        self.s.tick()
        self.assertTrue(self.snapshot()["claude_block"])
        self.assertIsNone(self.snapshot()["flow_grant"])
        with self.assertRaises(service.UserError):
            self.s.release(out=lambda *_: None)
        self.assertEqual(len(jobs), 1)
        jobs.pop()()
        self.s.tick()
        self.assertFalse(self.snapshot()["claude_block"])
        self.assertIsNone(self.snapshot()["flow_grant"])
        self.s.tick()
        self.assertTrue(self.snapshot()["flow_grant"])
        self.assertEqual(self.snapshot()["guard"]["triggers"], 1)

    def test_pre_outage_and_partial_results_cannot_end_isolation(self):
        jobs = []
        self.s._spawn = jobs.append
        self.refresh({HOST: [GOOD]})
        self.p.tun = None
        self.s.tick()
        self.p.tun = "utun5"
        jobs.pop()()
        self.s.tick()
        self.assertTrue(self.snapshot()["claude_block"])
        self.assertEqual(len(jobs), 1)
        self.p.public_answers = {AUX: [OTHER]}
        jobs.pop()()
        self.s.tick()
        self.assertIn(OTHER, self.pf.direct)
        self.assertTrue(self.snapshot()["claude_block"])
        self.assertEqual(self.snapshot()["guard"]["reason_codes"], ["proxy_down"])
        self.clock.advance(direct.RETRY + 1)
        self.s.tick()
        self.p.public_answers = {HOST: [BAD]}
        jobs.pop()()
        self.s.tick()
        self.assertIn(BAD, self.pf.direct)
        self.assertTrue(self.snapshot()["guard"]["manual_required"])
        self.assertTrue(self.snapshot()["claude_block"])
        self.assertIsNone(self.snapshot()["flow_grant"])

    def test_recovery_answer_bound_to_same_tunnel_even_for_manual_release(self):
        self.p.tun = None
        self.s.tick()
        self.p.tun = "utun5"
        with patch.object(self.s, "try_boot_release", return_value=False):
            self.s.tick()
        self.assertTrue(self.snapshot()["direct_check"]["primary"])
        self.p.tun_id = "replacement"
        with self.assertRaisesRegex(service.UserError, "主站解析"):
            self.s.release(out=lambda *_: None)
        self.assertTrue(self.snapshot()["claude_block"])
        self.assertIsNone(self.snapshot()["flow_grant"])

    def test_tun_loss_during_existing_manual_lock_preserves_cause_and_denies(self):
        exit_ip = self.p.claude_ip
        self.p.claude_ip = BAD
        self.s.tick()
        self.p.claude_ip = exit_ip
        old = self.snapshot()
        self.assertTrue(old["guard"]["manual_required"])
        self.assertTrue(old["direct_check"]["primary"])
        self.p.tun = None
        self.s.tick()
        self.p.tun = "utun5"
        self.assertFalse(self.snapshot()["direct_check"]["primary"])
        self.assertEqual(self.snapshot()["direct_block"], old["direct_block"])
        with self.assertRaisesRegex(service.UserError, "主站解析"):
            self.s.release(out=lambda *_: None)
        self.s.tick()
        st = self.snapshot()
        self.assertTrue(st["claude_block"] and st["guard"]["manual_required"])
        self.assertEqual(st["guard"]["reason_codes"], old["guard"]["reason_codes"])
        self.assertTrue(st["direct_check"]["primary"])
        self.s.release(out=lambda *_: None)
        self.assertFalse(self.snapshot()["claude_block"])
        self.assertIsNone(self.snapshot()["flow_grant"])

    def test_unisolate_cannot_use_dns_after_unsignalled_tunnel_swap(self):
        self.s.isolate(out=lambda *_: None)
        self.p.tun_id = "replaced"
        with self.assertRaisesRegex(service.UserError, "主站解析"):
            self.s.unisolate(out=lambda *_: None)
        self.assertFalse(self.snapshot()["direct_check"]["primary"])
        self.s.tick()
        self.assertTrue(self.snapshot()["claude_block"])
        self.assertFalse(self.snapshot()["guard"]["lockdown"])
        self.s.unisolate(out=lambda *_: None)
        self.assertFalse(self.snapshot()["claude_block"])

    def test_missing_or_moved_main_cannot_enable(self):
        for answers in ({AUX: [OTHER]}, {HOST: [BAD]}, {}):
            with self.subTest(answers=answers):
                self.p.public_answers = answers
                prior = self.pf.anchor_text
                with self.assertRaises(service.UserError):
                    self.s.enable(out=lambda *_: None)
                self.assertEqual(prior, self.pf.anchor_text)


class Resolver(unittest.TestCase):
    def answer(self, errors=None):
        def run(args, **kwargs):
            paths_out = [Path(args[i + 1]) for i, arg in enumerate(args) if arg == "--output"]
            for target, code in zip(paths_out, (1, 28)):
                data = {"Status": 0, "TC": False, "Question": [{"name": HOST + ".", "type": code}]}
                if code == 1:
                    data["Answer"] = [{"type": 1, "data": GOOD}]
                else:
                    data.update(errors or {})
                target.write_text(json.dumps(data))
            return subprocess.CompletedProcess(args, 0, "0 200 0\n1 200 0\n")
        cfg = config.validate({})
        with patch.object(probes.Probes, "tun_interface", return_value="utun5"), \
                patch.object(probes.Probes, "tun_binding", return_value="instance"), \
                patch.object(probes.Probes, "route_interface", return_value="utun5"), \
                patch.object(probes.Probes, "claude_target", return_value=("utun5", "cloudflare-dns.com", "198.18.0.8")):
            answers = probes.Probes(cfg, runner=run).resolve_public([HOST])
        return direct.assess(answers, cfg, 1, 'doh')

    def test_clean_empty_aaaa_is_valid_but_not_a_timeout_or_unrelated_reply(self):
        self.assertIn(HOST, self.answer()["complete"])
        for failure in [{"TC": True}, {"Status": 2}, {"Question": []}, {"Answer": [{}]},
                        {"Question": [{"name": AUX, "type": 28}]}]:
            with self.subTest(failure=failure):
                self.assertNotIn(HOST, self.answer(failure)["complete"])
