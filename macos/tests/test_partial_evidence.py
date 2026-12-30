"""A broken HTTPS transfer never authorizes traffic, even with a matching IP."""
import subprocess
import time
import unittest
from unittest import mock

from netguard import config, probes, quick
from test_quick_budget import CURL_TIMEOUT, GOOD, OTHER, Schedule


HOST = "claude.ai"
TUN = "utun5"
FAKE = "198.18.0.8"
BODY = "fl=abc\nh=claude.ai\nip=" + GOOD.ip + "\nts=123.45\nvisit_scheme=https\nuag=curl/8.1\n"
TRAILER = "\n200 0.000031 2.102000 3.400000|0"
CUT = quick.Sample(changed=True, interrupted=True, partial_target=GOOD.ip, incomplete="partial_field")


class PartialTransport(unittest.TestCase):
    def trace(self, body=BODY, trailer=TRAILER, rc=18, *, route=TUN, interface=TUN,
              url=None, whitelist=None, http1=False):
        cfg = config.validate({"whitelist": whitelist or [GOOD.ip]})
        runner = mock.Mock(return_value=subprocess.CompletedProcess([], rc, body + trailer, "private"))
        p = probes.Probes(cfg, runner)
        with mock.patch.object(probes.Probes, "tun_interface", side_effect=[TUN, TUN, interface]), \
                mock.patch.object(probes.Probes, "route_interface", side_effect=[TUN] * 3 + [route, TUN]), \
                mock.patch.object(probes.Probes, "tun_addresses", return_value=[FAKE]):
            result = p.quick_trace(url or cfg["claude_check_url"], TUN, time.monotonic() + 4,
                                   quick.Round(http1=http1))
        self.args = runner.call_args.args[0]
        self.assertNotIn("private", str(result))
        self.assertFalse(result.ip or result.timed_out or result.pure_timeout or result.inconclusive)
        self.assertTrue(result.changed)
        return result

    def test_only_complete_fields_from_known_https_transfer_cuts(self):
        for rc in (18, 28, 56, 92):
            with self.subTest(rc=rc):
                row = self.trace(rc=rc)
                self.assertTrue(row.matching_cut(GOOD.ip))
                self.assertFalse(row.reviewable or row.headers_only or row.verified_header_cut())
                self.assertEqual(row.incomplete, "partial_field")
        self.assertEqual(self.trace(body="").incomplete, "headers_only")
        self.assertEqual(self.trace(body="ip=" + GOOD.ip + "\n").incomplete, "partial_other")

    def test_http1_still_binds_tls_hostname_and_interface(self):
        self.trace(http1=True)
        self.assertIn("--http1.1", self.args)
        self.assertEqual(self.args[self.args.index("--resolve") + 1], HOST + ":443:" + FAKE)
        self.assertEqual(self.args[self.args.index("--interface") + 1], "if!" + TUN)
        self.assertEqual(self.args[self.args.index("--noproxy") + 1], "*")
        self.assertFalse({"-k", "-L", "--insecure", "--location"}.intersection(self.args))

    def test_fragment_or_ambiguous_fields_never_qualify(self):
        for body in (BODY.rstrip(), BODY.split("\nts=")[0], BODY.replace("h=claude.ai\n", ""),
                     BODY.replace("claude.ai", "other.test"), BODY.replace("https", "http"),
                     BODY.replace(GOOD.ip, OTHER.ip), BODY.replace(GOOD.ip, "203.0.113.010"),
                     BODY.replace(GOOD.ip, "::ffff:203.0.113.10"), BODY.replace(GOOD.ip, "203.0.113."),
                     BODY.replace("ip=", " ip="), BODY + "ip=" + GOOD.ip + "\n",
                     BODY + "ip=" + OTHER.ip + "\n", BODY + "IP=" + OTHER.ip + "\n",
                     BODY + "loc=ip=" + OTHER.ip + "\n", BODY + "ip =bad\n",
                     BODY + "\x00ip=a\n", BODY + "\rip=a\n", BODY + "h=claude.ai\n",
                     BODY + "new=bad\n", BODY + "loc=" + "a" * 8192 + "\n"):
            with self.subTest(body=body[:100]):
                row = self.trace(body)
                self.assertFalse(row.partial_target or row.interrupted or row.reviewable)
                self.assertNotIn(OTHER.ip, str(row))

    def test_status_cert_timing_path_and_authorized_url_are_required(self):
        for rc in (7, 16, 35, 52, 60, 63, 124):
            self.assertFalse(self.trace(rc=rc).partial_target)
        for trailer in ("", TRAILER[:-2], TRAILER[:-1] + "1", TRAILER + "\n",
                        TRAILER.replace("200", "302", 1), TRAILER.replace("0.000031", "0.000000"),
                        TRAILER.replace("3.400000", "1.000000"), TRAILER.replace("2.102000", "0.000000")):
            self.assertFalse(self.trace(trailer=trailer).partial_target)
        for kw in (dict(route="en0"), dict(interface="utun9"), dict(url="https://claude.ai/other"),
                   dict(whitelist=["203.0.113.0/24"])):
            self.assertFalse(self.trace(**kw).partial_target)

    def test_unique_raw_answer_required_before_any_request(self):
        cfg = config.validate({"whitelist": [GOOD.ip]})
        for raw in (FAKE + "\n" + FAKE, FAKE + "\n" + OTHER.ip, "alias.test.\n" + FAKE, OTHER.ip):
            runner = mock.Mock()
            reply = subprocess.CompletedProcess([], 0, raw, "")
            with mock.patch.object(probes.Probes, "tun_interface", return_value=TUN), \
                    mock.patch.object(probes.Probes, "route_interface", return_value=TUN), \
                    mock.patch.object(probes.Probes, "_tun_queries", return_value={(HOST, "A"): reply}):
                row = probes.Probes(cfg, runner).quick_trace(cfg["claude_check_url"], TUN,
                                                           time.monotonic() + 4, quick.Round())
            runner.assert_not_called()
            self.assertTrue(row.changed)
            self.assertFalse(row.partial_target or row.ip)


class PartialRound(unittest.TestCase):
    def test_either_order_waits_for_peer_without_permitting_this_round(self):
        for peer in (GOOD, CURL_TIMEOUT):
            for a, b in ((CUT, peer), (peer, CUT)):
                trace = Schedule((.25, a), (.8, b))
                result = trace.run(shared_window=True, enrolled=GOOD.ip)
                self.assertTrue(result.changed and result.interrupted)
                self.assertFalse(result.ip or result.reviewable or result.pure_timeout or result.partial_target)
                self.assertAlmostEqual(trace.now, .95)
                self.assertEqual(trace.stats["incomplete"], "partial_field")
                self.assertNotIn(GOOD.ip, str(trace.stats))
                evidence = trace.stats["transfer"]
                self.assertTrue(evidence.has_partial() and evidence.consistent(GOOD.ip))
                self.assertFalse(evidence.consistent(GOOD.ip, session=True))
                self.assertFalse(evidence.consistent(OTHER.ip) or evidence.timeouts_only())

    def test_early_or_unenrolled_cut_stays_locked(self):
        for opts in ({}, dict(shared_window=True), dict(shared_window=True, enrolled=OTHER.ip),
                     dict(shared_window=True, enrolled=GOOD.ip, whitelist=["203.0.113.0/24"])):
            trace = Schedule((.25, CUT), (1, GOOD))
            self.assertTrue(trace.run(**opts).changed)
            self.assertNotIn("transfer", trace.stats)
            self.assertEqual(trace.now, .25)
        trace = Schedule((.1, CUT))
        self.assertTrue(trace.run(shared_window=True, enrolled=GOOD.ip).changed)
        self.assertNotIn("transfer", trace.stats)
        self.assertEqual(trace.requests, [(0, 3.5)])

    def test_missing_unknown_changed_or_second_cut_cannot_prompt_recovery(self):
        for peer in (quick.Sample(), quick.Sample(changed=True), quick.Sample(reviewable=True), CUT,
                     CUT._replace(partial_target=OTHER.ip), GOOD._replace(inconclusive=True),
                     CURL_TIMEOUT._replace(changed=True), CURL_TIMEOUT._replace(pure_timeout=True)):
            trace = Schedule((.25, CUT), (.6, peer))
            result = trace.run(shared_window=True, enrolled=GOOD.ip)
            self.assertFalse(result.ip or result.pure_timeout)
            self.assertNotIn("transfer", trace.stats)
        for valid in (True, False):
            trace = Schedule((.3, CUT), (5, GOOD))
            self.assertFalse(trace.run(shared_window=True, enrolled=GOOD.ip, valid=valid).ip)
            self.assertNotIn("transfer", trace.stats)
            self.assertLessEqual(trace.now, 4)

    def test_wrong_address_veto_does_not_wait_for_stalled_peer(self):
        for veto in (OTHER, CUT._replace(partial_target=OTHER.ip), quick.Sample(changed=True)):
            trace = Schedule((.3, veto), (6, GOOD))
            self.assertTrue(trace.run(shared_window=True, enrolled=GOOD.ip, whitelist=[GOOD.ip, OTHER.ip]).changed)
            self.assertNotIn("transfer", trace.stats)
            self.assertEqual(trace.now, .3)

    def test_third_inflight_veto_must_be_drained(self):
        trace = Schedule((.3, CURL_TIMEOUT), (.5, CUT), (1, OTHER))
        self.assertEqual(trace.run(shared_window=True, rescue=True, enrolled=GOOD.ip), OTHER)
        self.assertAlmostEqual(trace.now, 1.3)
        self.assertNotIn("transfer", trace.stats)

    def test_late_worker_cannot_supply_missing_evidence(self):
        stream = quick.Transfer()
        stream.start(1)
        stream.start(2)
        stream.finish(1, CUT, True)
        self.assertFalse(stream.consistent(GOOD.ip))
        stream.finish(2, GOOD, False)
        self.assertFalse(stream.consistent(GOOD.ip))

    def test_a_queued_reply_dispatched_after_its_deadline_cannot_qualify(self):
        class Delayed(Schedule):
            def get(self, timeout):
                number, sample = super().get(timeout)
                if number == 1:
                    self.now = 3.51
                return number, sample

        for pair in ((CUT, GOOD), (CURL_TIMEOUT, CUT)):
            trace = Delayed((3.4, pair[0]), (.4, pair[1]))
            result = trace.run(shared_window=True, enrolled=GOOD.ip)
            self.assertFalse(result.interrupted or result.ip)
            self.assertNotIn("transfer", trace.stats)

    def test_grant_changes_while_waiting_for_last_peer(self):
        trace = Schedule((.45, GOOD), (.1, CUT))
        self.assertFalse(trace.run(shared_window=True, enrolled=GOOD.ip, valid=False).ip)
        self.assertEqual(trace.validated, [.45])
        self.assertNotIn("transfer", trace.stats)

    def test_http1_retry_shares_cancel_and_overhead_only_in_shared_window(self):
        class Requests(Schedule):
            def attempt(self, deadline, stop):
                self.transports.append(stop)
                return super().attempt(deadline, stop)

        for shared in (False, True):
            trace = Requests((.25, GOOD), (.8, GOOD))
            trace.transports = []
            self.assertEqual(trace.run(shared_window=shared), GOOD)
            first, second = trace.transports
            self.assertEqual([first.http1, second.http1], [False, shared])
            self.assertTrue(first.is_set() and second.is_set())
            self.assertEqual(first.reserve(.05), second.reserve(.35))
