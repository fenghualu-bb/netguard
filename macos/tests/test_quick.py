"""Scripted probes, no real sockets, processes, system DNS, or firewall changes."""
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
import unittest
from unittest import mock

from fakes import FakePfctl
from test_direct_mode import enabled
from netguard import config, paths, policy, probes, quick, service

GOOD = "203.0.113.10"
BAD = "192.0.2.9"
OK = quick.Sample(ip=GOOD)
FAIL = quick.Sample(reason="超时")


class Scheduling(unittest.TestCase):
    def test_normal_path_makes_only_one_request(self):
        attempt = mock.Mock(return_value=OK)
        self.assertEqual(quick.check(attempt, [GOOD]), OK)
        self.assertEqual(attempt.call_count, 1)
        self.assertTrue(attempt.call_args.args[1].is_set())

    def overlap(self, a, b, whitelist=(GOOD,)):
        calls = []
        ready = threading.Event()

        def attempt(deadline, stop):
            calls.append(deadline)
            if len(calls) == 1:
                if not ready.wait(1):
                    raise AssertionError("no concurrent confirmation")
                return a
            ready.set()
            return b

        sample = quick.check(attempt, whitelist, interval=1, stagger=0.03)
        self.assertEqual(len(calls), 2)
        self.assertAlmostEqual(calls[1] - calls[0], 1)
        return sample

    def test_consistent_or_one_timeout(self):
        self.assertEqual(self.overlap(OK, OK), OK)
        self.assertEqual(self.overlap(FAIL, OK), OK)
        self.assertEqual(self.overlap(OK, FAIL), OK)

    def test_conflicting_results_are_never_accepted(self):
        wrong = quick.Sample(ip=BAD)
        for a, b in [(wrong, OK), (OK, wrong), (FAIL, wrong)]:
            self.assertEqual(self.overlap(a, b), wrong)
        self.assertFalse(self.overlap(OK, wrong, [GOOD, BAD]).ip)
        self.assertFalse(self.overlap(OK, quick.Sample(reason="TUN 变化", changed=True)).ip)

    def test_bad_exit_interrupts_stalled_first_probe(self):
        started = threading.Event()
        cancelled = threading.Event()

        def attempt(deadline, stop):
            if started.is_set():
                return quick.Sample(ip=BAD)
            started.set()
            if stop.wait(1):
                cancelled.set()
            return OK

        self.assertEqual(quick.check(attempt, [GOOD], stagger=.04).ip, BAD)
        self.assertTrue(cancelled.wait(1))

    def test_lost_route_interrupts_two_slow_requests_at_first_deadline(self):
        # Synchronize actual worker threads, but advance the scheduler to
        # each timer explicitly. Host load must not skip the midpoint.
        started, cancelled = queue.Queue(), queue.Queue()
        now, deadlines = [0.0], []

        def blocked(deadline, stop):
            started.put(deadline)
            if stop.wait(5):
                cancelled.put(deadline)
            return OK

        def timer(timeout):
            deadlines.append(started.get(timeout=5))
            now[0] += timeout
            raise queue.Empty

        replies = queue.Queue()
        check = mock.Mock(return_value=False)
        with mock.patch.object(replies, 'get', side_effect=timer), \
                mock.patch.object(quick.queue, 'Queue', return_value=replies):
            answer = quick.check(blocked, [GOOD], clock=lambda: now[0], still_valid=check)
        self.assertTrue(answer.changed)
        self.assertFalse(answer.ip)
        self.assertEqual(now[0], 2)
        self.assertEqual(deadlines, [2, 4])
        self.assertEqual(sorted(cancelled.get(timeout=5) for _ in range(2)), deadlines)
        check.assert_called_once_with()

    def test_no_second_probe_when_first_failure_loses_path(self):
        attempt = mock.Mock(side_effect=[FAIL, OK])
        self.assertTrue(quick.check(attempt, [GOOD], still_valid=lambda: False).changed)
        self.assertEqual(attempt.call_count, 1)

    def test_late_first_success_cannot_override_failed_retry(self):
        now = [0]
        retried = threading.Event()

        def attempt(deadline, stop):
            if deadline == 2:
                retried.wait(1)
                now[0] = 2.1
                return OK
            retried.set()
            return FAIL

        result = quick.check(attempt, [GOOD], clock=lambda: now[0], stagger=0)
        self.assertTrue(retried.is_set())
        self.assertFalse(result.ip)

    def test_worker_cannot_change_an_expired_result(self):
        cancelled = threading.Event()

        def blocked(deadline, stop):
            if stop.wait(1):
                cancelled.set()
            return OK

        result = quick.check(blocked, [GOOD], interval=.08, stagger=.03)
        self.assertTrue(cancelled.wait(1))
        self.assertFalse(result.ip)
        self.assertIn("超时", result.reason)
        self.assertEqual(quick.check(lambda *_: FAIL, [GOOD]).reason, "超时、超时")

    def test_immediate_failure_does_not_increase_retry_budget(self):
        deadlines = []

        def attempt(deadline, stop):
            deadlines.append(deadline)
            return FAIL if len(deadlines) == 1 else OK

        self.assertEqual(quick.check(attempt, [GOOD], clock=lambda: 10.0), OK)
        self.assertEqual(deadlines, [12.0, 12.0])

    def test_deadline_crossed_while_processing_response(self):
        now = [0.]

        def attempt(deadline, stop):
            now[0] += 4.01
            return OK

        self.assertFalse(quick.check(attempt, [GOOD], clock=lambda: now[0]).ip)


class Transport(unittest.TestCase):
    def setUp(self):
        self.cfg = config.validate({"whitelist": [GOOD]})
        self.runner = mock.Mock()
        self.p = probes.Probes(self.cfg, self.runner)
        self.stop = quick.Round()

    def trace(self, rc=0, data="ip=" + GOOD + "\n\n200 0.002000 0.075000 0.152000|0",
              addresses=("198.18.0.8",), budget=2, final_route="utun5", error="user:private"):
        self.runner.return_value = subprocess.CompletedProcess([], rc, data, error)
        with mock.patch.object(probes.Probes, "tun_interface", return_value="utun5"), \
                mock.patch.object(probes.Probes, "tun_addresses", return_value=addresses), \
                mock.patch.object(probes.Probes, "route_interface",
                                  side_effect=["utun5"] * 3 + [final_route]):
            return self.p.quick_trace(self.cfg["claude_check_url"], "utun5", time.monotonic()+budget, self.stop)

    def test_only_structured_empty_curl_timeouts_are_eligible(self):
        for stages in ("0.000000 0.000000", "0.053743 0.000000", "0.008273 0.314056"):
            result = self.trace(28, "\n000 " + stages + " 0.000000|0")
            self.assertTrue(result.timed_out)
            self.assertFalse(result.ip or result.changed or result.pure_timeout)
        empty = "\n000 0.005000 0.260000 0.000000|0"
        for rc in (7, 35, 52, 56, 60, 124):
            self.assertFalse(self.trace(rc, empty).timed_out)
        for rc in (28, 124):
            self.assertFalse(self.trace(rc, "").timed_out)
        moved = self.trace(28, empty, final_route="en0")
        self.assertTrue(moved.changed)
        self.assertFalse(moved.timed_out)

    def test_http2_framing_requires_zero_body_and_verified_tls(self):
        empty = "\n000 0.021000 0.260000 0.000000|0"
        sample = self.trace(16, empty)
        self.assertTrue(sample.interrupted and sample.reviewable)
        self.assertFalse(sample.ip or sample.timed_out)
        for value in ("", "ip=" + GOOD + empty, "ip=" + BAD + empty, empty[:-1] + "1",
                      empty.replace("0.260000", "0.000000"), empty.replace("000 ", "403 ", 1)):
            self.assertFalse(self.trace(16, value).reviewable)
        self.assertFalse(self.trace(16, empty, final_route="en0").reviewable)

    def test_interruption_requires_a_trusted_curl_trailer_and_empty_body(self):
        headers = "\n200 0.001000 1.450000 1.774000|0"
        empty = "\n000 0.001000 0.000000 0.000000|0"
        for rc in (18, 28, 56, 92):
            cut = self.trace(rc, headers)
            self.assertTrue(cut.changed and cut.interrupted and cut.verified_header_cut())
            self.assertFalse(cut.ip or cut.timed_out)
            self.assertFalse(self.trace(rc, headers, final_route="en0").interrupted)
        for rc in (7, 52, 56):
            self.assertTrue(self.trace(rc, empty).interrupted)
            self.assertFalse(self.trace(rc, empty, final_route="en0").interrupted)
        for rc in (35, 60, 124):
            for data in (headers, empty):
                self.assertFalse(self.trace(rc, data).interrupted)
        for data in ("", "\n000", "\n200", "ip=" + GOOD + headers, "ip=" + BAD + headers,
                     b"ip=192.", "\n" + headers, headers.replace("200", "403"),
                     headers.replace("1.450000", "0.000000"), headers + " unrelated"):
            self.assertFalse(self.trace(28, data).interrupted)
            self.assertFalse(self.trace(28, data).verified_header_cut())

    def test_session_review_needs_structured_no_body_and_no_certificate_error(self):
        handshake = "\n000 0.000342 0.000000 0.000000|0"
        headers = "\n200 0.011000 0.501000 0.662000|0"
        error = "curl: (35) Recv failure: Connection reset by peer\n"
        tls = self.trace(35, handshake, error=error)
        self.assertIn("%{ssl_verify_result}", self.runner.call_args.args[0][-2])
        self.assertTrue(tls.reviewable)
        self.assertFalse(tls.ip or tls.changed or tls.interrupted or tls.timed_out)
        for code, text in ((18, headers), (28, headers), (52, handshake), (56, handshake)):
            sample = self.trace(code, text)
            self.assertTrue(sample.reviewable and sample.interrupted)
            self.assertFalse(sample.ip or sample.timed_out)
        for code, text in ((35, handshake), (18, headers), (56, handshake)):
            for invalid in (text[:-2], text[:-1], text[:-1] + "20", "ip=" + BAD + text, b"private", text + "|0"):
                with self.subTest(code=code, invalid=invalid):
                    s = self.trace(code, invalid, error=error)
                    self.assertFalse(s.reviewable or s.interrupted or s.ip)
                    self.assertTrue(s.changed)
            self.assertFalse(self.trace(code, text, final_route="en0", error=error).reviewable)
        for rc in (60, 77, 124):
            self.assertFalse(self.trace(rc, handshake).reviewable)
        for trailer in (handshake.split("|")[0], handshake.replace("0.000342", "0.000000"),
                        "\n000 0.003000 0.020000 0.000000|0", headers):
            self.assertFalse(self.trace(35, trailer, error=error).reviewable)
        self.assertFalse(self.trace(0, "ip=" + GOOD + headers[:-2]).ip)
        self.assertTrue(self.trace(0, "ip=" + GOOD + headers[:-1] + "51").changed)
        self.assertEqual(self.trace(0, "ip=" + GOOD + headers).ip, GOOD)

    def test_macos_pre_handshake_default_is_not_a_certificate_verdict(self):
        trailer = "\n000 0.000033 0.000000 0.000000|1"
        error = "curl: (35) TLS connect error: error:00000000:lib(0):func(0):reason(0)\n"
        self.assertTrue(self.trace(35, trailer, error=error).reviewable)
        self.assertTrue(self.trace(28, trailer).timed_out)
        for malformed in (trailer[:-1] + "20", trailer.replace("0.000033", "0.000000"),
                          "\n000 0.000033 0.090000 0.000000|1", "ip=" + BAD + trailer):
            self.assertFalse(self.trace(35, malformed, error=error).reviewable)
        for detail in ("", "certificate verify failed", error + "private", "unknown"):
            for value in ("0", "1"):
                failure = self.trace(35, trailer[:-1] + value, error=detail)
                self.assertTrue(failure.changed)
                self.assertFalse(failure.reviewable)
                self.assertNotIn("private", str(failure))
        self.assertTrue(self.trace(60, trailer, error=error).changed)

    def test_partial_curl_responses_veto_other_results(self):
        for data in ("\n000", "\n000 0.005000 0.250000 0.300000",
                     "\n000 0.005000 0.250000 bad", "\n200 0.005000 0.250000 0.000000",
                     "ip=" + BAD + "\n\n200 0.005000 0.250000 0.300000",
                     b"ip=192.0.2.9", "partial\n000 0.005000 0.250000 0.000000"):
            for rc in (28, 56, 124):
                with self.subTest(rc=rc, data=data):
                    result = self.trace(rc, data)
                    self.assertTrue(result.changed)
                    self.assertFalse(result.ip or result.timed_out)
                    self.assertNotIn(BAD, str(result))

    def test_curl_has_time_to_report_before_worker_cleanup(self):
        def limits(budget):
            with mock.patch.object(probes.time, "monotonic", return_value=10.0):
                self.trace(budget=budget)
            args = self.runner.call_args.args[0]
            duration = float(args[args.index("--max-time") + 1])
            process = self.runner.call_args.kwargs["timeout"]
            self.assertAlmostEqual(process - duration, .50)
            self.assertLess(duration, budget)
            return duration

        first = limits(2)
        second = .15 + limits(4 - .15)
        self.assertGreaterEqual(first, 1.80)
        self.assertGreaterEqual(second, 3.66)
        self.assertGreater(first + 2 - second, .13)

    def test_busy_host_reserve_is_shared_across_workers_and_never_carried_over(self):
        slow = quick.Round()
        self.assertAlmostEqual(slow.reserve(.35), .25)
        self.assertAlmostEqual(slow.reserve(.01), .25)
        self.assertAlmostEqual(quick.Round().reserve(.004), .20)
        # A fast setup did not predict fast curl launch and final route checks.
        self.assertAlmostEqual(self.stop.reserve(.062), .200)
        ends = []
        for budget, start, overhead in [(2, 0, .185), (3.85, .15, .159)]:
            with mock.patch.object(probes.time, "monotonic", return_value=10.0):
                self.trace(budget=budget)
            args = self.runner.call_args.args[0]
            ends.append(start + float(args[args.index("--max-time") + 1]) + overhead)
        self.assertLess(ends[0], 2)
        self.assertLess(ends[1], ends[0] + 2)

    def test_stage_timings_record_only_completed_parts(self):
        x = self.trace(data="ip=" + GOOD + "\n\n200 0.020000 0.130000 0.231000|0")
        self.assertEqual(x.ip, GOOD)
        self.assertIn("resolve_ms", x.stages)
        self.assertEqual([x.stages[k] for k in ("connect_ms", "tls_ms", "first_byte_ms")], [20, 110, 101])
        x = self.trace(rc=28, data="\n000 0.028000 0.000000 0.000000|0")
        self.assertEqual(x.reason, "超时")
        self.assertEqual(set(x.stages), {"resolve_ms", "connect_ms"})
        self.assertEqual(x.stages["connect_ms"], 28)
        x = self.trace(data="ip=" + GOOD + "\n\n200 user:private")
        self.assertFalse(x.ip)
        self.assertNotIn("private", str(x))

    def test_only_pinned_tun_over_verified_tls(self):
        self.assertEqual(self.trace().ip, GOOD)
        args = self.runner.call_args.args[0]
        self.assertEqual(args[:2], [paths.CURL, "-q"])
        self.assertEqual(args[-1], self.cfg["claude_check_url"])
        self.assertEqual(args[args.index("--resolve")+1], "claude.ai:443:198.18.0.8")
        self.assertEqual(args[args.index("--interface")+1], "if!utun5")
        self.assertNotIn("--http1.1", args)
        self.assertEqual(args[args.index("--noproxy")+1], "*")
        self.assertLessEqual(float(args[args.index("--max-time")+1]), 2)
        self.assertFalse(set(args).intersection(("-k", "--insecure", "--proxy", "--location", "--socks5-hostname")))
        self.assertEqual(self.p.why, {})

    def test_review_uses_fresh_http1_on_same_tun(self):
        self.stop = quick.Round(http1=True)
        self.assertEqual(self.trace().ip, GOOD)
        args = self.runner.call_args.args[0]
        self.assertIn("--http1.1", args)
        self.assertEqual(args[args.index("--interface")+1], "if!utun5")

    def test_no_curl_when_cancelled_or_resolution_ambiguous(self):
        for addresses in ([], ["198.18.0.5", "198.18.0.4"]):
            self.assertFalse(self.trace(addresses=addresses).ip)
        self.stop.set()
        self.assertFalse(self.trace().ip)
        self.runner.assert_not_called()

    def test_no_leak_of_curl_diagnostics_or_acceptance_of_error_page(self):
        for rc in (28, 124, 35, 60, 56):
            result = self.trace(rc=rc)
            self.assertFalse(result.ip)
            self.assertNotIn("private", result.reason)
        for data in ("ip=" + GOOD + "\n\n302", "ip=" + GOOD + "\nip=" + BAD + "\n\n200",
                     "not a trace\n200", "ip=" + GOOD + "\n" + "a"*8192 + "\n200"):
            self.assertTrue(self.trace(data=data).changed)


class Enforcement(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.p, self.clock, self.kills, _ = enabled(
            self, exit_check="claude", require_claudeguard=False, require_global_mode=True)
        self.assertIsInstance(self.pf, FakePfctl)
        self.s.tick()

    def snapshot(self):
        return json.loads(Path(paths.STATE).read_text())

    def test_recovered_probe_never_mints_or_renews_a_grant(self):
        before = self.snapshot()
        self.assertTrue(before["flow_grant"])
        self.clock.advance(5)
        self.p.quick_trace = mock.Mock(side_effect=[FAIL, OK])
        self.assertFalse(self.s.fast_egress_due())
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.kills, [])
        trace, = self.s.write_status()["quick_checks"]
        self.assertEqual((trace["attempts"], trace["timeouts"], trace["outcome"]), (2, 1, "confirmed"))
        self.assertEqual(set(trace), {"at", "ms", "outcome", "attempts", "timeouts"})
        self.assertNotIn(GOOD, str(trace))

    def recovered(self):
        self.p.tun = None
        self.fail_closed("proxy_down")
        self.p.tun = "utun5"
        self.clock.advance(5)
        with self.assertRaisesRegex(service.UserError, "主站解析"):
            self.s.release(out=lambda *_: None)
        self.assertTrue(self.snapshot()["claude_block"])
        # Finish post-outage DNS, keeping the actual release for the manual path.
        with mock.patch.object(self.s, "try_boot_release", return_value=False):
            self.s.tick()
        self.assertTrue(self.snapshot()["guard"]["lockdown"])
        self.s.release(out=lambda *_: None)
        state = self.snapshot()
        self.assertFalse(state["claude_block"])
        self.assertFalse(state["guard"]["lockdown"])
        self.assertFalse(state["guard"]["observations"])
        self.assertIsNone(state["flow_grant"])
        return state

    def test_fast_between_verified_release_and_tick_needs_fresh_baseline_not_relock(self):
        state = self.recovered()
        self.assertTrue(self.s.fast_egress_due())
        self.assertEqual(state, self.snapshot())
        self.s.tick()
        after = self.snapshot()
        self.assertFalse(after["guard"]["lockdown"], after["guard"]["reasons"])
        self.assertEqual(after["guard"]["triggers"], state["guard"]["triggers"])
        self.assertTrue(after["flow_grant"])

    def test_release_cannot_mask_immediately_failed_egress(self):
        self.recovered()
        self.p.claude_ip = None
        self.fail_closed("unverified")

    def test_release_cannot_mask_immediately_wrong_egress(self):
        self.recovered()
        self.p.claude_ip = BAD
        self.fail_closed("egress_claude")

    def test_proxy_change_before_first_complete_post_release_check_is_not_ignored(self):
        self.recovered()
        self.replace_core_during_check()

    def test_first_fast_after_automatic_recovery_does_not_relock(self):
        self.p.tun = None
        self.fail_closed("proxy_down")
        self.p.tun = "utun5"
        self.clock.advance(10)
        self.s.tick()
        self.assertFalse(self.snapshot()["guard"]["lockdown"])
        self.assertIsNone(self.snapshot()["flow_grant"])
        self.assertTrue(self.s.fast_egress_due())
        self.assertIsNone(self.snapshot()["flow_grant"])
        self.s.tick()
        self.assertTrue(self.snapshot()["flow_grant"])
        self.assertEqual(self.snapshot()["guard"]["triggers"], 1)

    def test_watch_prioritizes_full_tun_check_when_proxy_returns(self):
        self.p.tun = None
        self.fail_closed("proxy_down")
        self.p.tun = "utun5"
        self.clock.advance(10)
        # Stop at the next watchdog iteration. No probe may veto a baseline
        # that is deliberately empty between the two different probe paths.
        with mock.patch.object(self.s, "fast_egress_due") as fast:
            self.s.watch(forever=False)
            fast.assert_not_called()
        self.assertFalse(self.snapshot()["claude_block"])
        self.assertIsNone(self.snapshot()["flow_grant"])
        self.s.tick()
        self.assertTrue(self.snapshot()["flow_grant"])
        self.assertEqual(self.snapshot()["guard"]["triggers"], 1)

    def test_full_tun_recheck_vetoes_wrong_exit_after_automatic_release(self):
        self.p.tun = None
        self.fail_closed("proxy_down")
        self.p.tun = "utun5"
        self.clock.advance(10)
        self.s.watch(forever=False)
        self.p.claude_ip = BAD
        self.s.tick()
        st = self.snapshot()
        self.assertTrue(st["claude_block"] and st["guard"]["manual_required"])
        self.assertIsNone(st["flow_grant"])

    def test_retry_records_its_own_completed_stages(self):
        self.clock.advance(5)
        timings = {"resolve_ms": 12, "connect_ms": 20, "tls_ms": 300, "first_byte_ms": 283}
        self.p.quick_trace = mock.Mock(side_effect=[FAIL, quick.Sample(ip=GOOD, stages=timings)])
        self.assertFalse(self.s.fast_egress_due())
        entry, = self.s.write_status()["quick_checks"]
        self.assertEqual(entry["stages"], timings)
        self.assertNotIn(GOOD, str(entry))

    def test_recent_history_bounded_and_cannot_authorize_after_failure(self):
        for _ in range(13):
            self.clock.advance(4)
            self.s.tick()
            self.assertFalse(self.s.fast_egress_due())
        history = self.s.write_status()["quick_checks"]
        self.assertEqual(len(history), 12)
        self.assertTrue(all(r["outcome"] == "matched" and r["attempts"] == 1 for r in history))
        self.clock.advance(4)
        self.p.quick_trace = mock.Mock(return_value=FAIL)
        self.fail_closed("unverified")
        status = self.s.write_status()
        self.assertEqual(status["quick_checks"][-1]["outcome"], "unverified")
        self.assertEqual(status["quick_checks"][-1]["timeouts"], 2)
        self.assertEqual(status["phase"], "isolated")
        self.assertIsNone(self.snapshot()["flow_grant"])

    def test_missing_full_result_needs_a_new_full_check_not_a_spurious_mismatch(self):
        self.p.claude_ip = None
        self.clock.advance(5)
        self.s.tick()
        failed = self.snapshot()
        self.assertIsNone(failed["flow_grant"])
        self.assertIsNone(failed["guard"]["observations"]["claude_egress"])
        self.p.claude_ip = GOOD
        self.assertTrue(self.s.fast_egress_due())
        self.assertEqual(self.snapshot(), failed)
        self.s.tick()
        self.assertFalse(self.snapshot()["guard"]["lockdown"])
        self.assertTrue(self.snapshot()["flow_grant"])
        self.assertFalse(self.kills)

    def fail_closed(self, reason):
        self.assertTrue(self.s.fast_egress_due())
        self.s.tick()
        st = self.snapshot()
        self.assertTrue(st["claude_block"] and st["guard"]["lockdown"])
        self.assertEqual(st["guard"]["reason_codes"], [reason])
        self.assertIsNone(st["flow_grant"])
        self.assertTrue(self.kills)
        self.assertIn('label "ng_claude"', self.pf.anchor_text)
        if self.p.tun:
            self.assertTrue(self.pf.table)
        else:
            self.assertTrue(st["iso_unverified"])
            self.assertFalse(self.s.write_status()["killswitch_complete"])

    def test_core_replacement_invalidates_delayed_success(self):
        self.replace_core_during_check()

    def replace_core_during_check(self):
        def replace(*args):
            self.p.cores[0]["pid"] += 1
            return OK
        self.p.quick_trace = replace
        self.fail_closed("unverified")

    def test_expiry_during_recheck_never_extends_old_lease(self):
        self.clock.advance(policy.EXIT_TTL-1)
        self.p.quick_trace = lambda *_: self.clock.advance(1) or OK
        self.fail_closed("unverified")

    def test_tun_lost_during_probe(self):
        def drop(*args):
            self.p.tun = None
            return OK
        self.p.quick_trace = drop
        self.fail_closed("proxy_down")

    def test_exception_is_sanitized_and_cannot_leave_grant(self):
        self.p.quick_trace = mock.Mock(side_effect=RuntimeError("secret"))
        self.fail_closed("unverified")
        self.assertNotIn("secret", str(self.snapshot()))

    def test_wrong_exit_not_masked_by_next_full_check(self):
        self.p.quick_trace = mock.Mock(side_effect=[FAIL, quick.Sample(ip=BAD)])
        self.fail_closed("egress_claude")
        self.assertFalse(self.s.fast_egress_due())
        self.assertEqual(self.p.quick_trace.call_count, 2)

    def test_double_timeout_stays_locked_after_network_recovers(self):
        self.p.quick_trace = mock.Mock(return_value=FAIL)
        self.fail_closed("unverified")
        self.assertIn("超时", self.snapshot()["guard"]["reasons"][0])
        self.clock.advance(10)
        self.s.tick()
        self.assertIsNone(self.snapshot()["flow_grant"])
        self.assertTrue(self.snapshot()["guard"]["lockdown"])
