"""Fixture-only TUN DNS faults for the desktop continuity probe."""
import subprocess
import time
import unittest
from unittest import mock

from netguard import config, paths, probes, quick


TIMEOUT = ";; connection timed out; no servers could be reached\n"
SOURCE = "198.18.0.1"
ANSWER = "198.18.0.9"
GOOD = "203.0.113.10"


class ContinuityDNS(unittest.TestCase):
    def trace(self, rc, out="", err="", *, continuity=True, source=SOURCE, after=SOURCE,
              route="utun5", final="utun5", budget=5.5, cancelled=False):
        called = []

        def run(args, **kwargs):
            stdout = ""
            if args[0] == paths.IFCONFIG:
                addr = after if called else source
                stdout = "utun5: flags=8051<UP,POINTOPOINT>\n inet " + addr + "\n"
            elif args[0] == paths.ROUTE:
                stdout = "interface: " + (final if called else route)
            elif args[0] == paths.DIG:
                called.append(args[0])
                self.assertEqual(args[1:], ["@1.1.1.1", "-b", SOURCE, "+short", "+time=1", "+tries=1",
                                            "A", "claude.ai"])
                return subprocess.CompletedProcess(args, rc, out, err)
            elif args[0] == paths.CURL:
                called.append(args[0])
                self.assertIn("claude.ai:443:" + ANSWER, args)
                self.assertIn("if!utun5", args)
                stdout = "ip=" + GOOD + "\n\n200"
            else:
                self.fail("unexpected external command")
            return subprocess.CompletedProcess(args, 0, stdout, "")

        cfg = config.validate({"whitelist": [GOOD]})
        stop = quick.Round()
        if cancelled:
            stop.set()
        result = probes.Probes(cfg, run).quick_trace(cfg["claude_check_url"], "utun5",
                                                      time.monotonic() + budget, stop, continuity=continuity)
        return result, called

    def test_only_confirmed_silent_timeout_defers_and_never_authorizes(self):
        for rc, out, err in [(9, TIMEOUT, ""), (9, "", TIMEOUT), (124, "", "timeout after 4s"),
                             (9, ";; communications error to 1.1.1.1#53: timed out\n;; no servers could be reached", "")]:
            with self.subTest(rc=rc, out=out):
                sample, called = self.trace(rc, out, err)
                self.assertEqual(called, [paths.DIG])
                self.assertTrue(sample.inconclusive)
                self.assertFalse(sample.ip or sample.changed or sample.timed_out or sample.pure_timeout)
                strict, called = self.trace(rc, out, err, continuity=False)
                self.assertFalse(strict.inconclusive or strict.ip or strict.timed_out)
                self.assertEqual(called, [paths.DIG])

    def test_ambiguous_failure_or_unexpected_answer_is_never_tolerated(self):
        for rc, out, err in [(0, "", ""), (9, "", ""), (9, ";; no servers could be reached", ""),
                             (9, ANSWER, TIMEOUT), (9, TIMEOUT, "connection refused"), (124, b"partial", ""),
                             (124, "", "other"), (0, GOOD, ""), (0, ANSWER + "\n" + GOOD, ""),
                             (0, ANSWER + "\n" + ANSWER, ""), (0, "198.18.0.8\n" + ANSWER, ""),
                             (0, "invalid", ""), (1, TIMEOUT, ""), (0, ANSWER, TIMEOUT)]:
            with self.subTest(rc=rc, out=out):
                sample, called = self.trace(rc, out, err)
                self.assertFalse(sample.inconclusive or sample.ip)
                self.assertEqual(called, [paths.DIG])

    def test_unbound_or_changed_query_is_never_tolerated(self):
        for kwargs in [dict(source="192.0.2.1"), dict(route="en0"), dict(after="198.18.0.2"), dict(final="en0"),
                       dict(budget=-1), dict(cancelled=True)]:
            with self.subTest(kwargs=kwargs):
                sample, called = self.trace(9, TIMEOUT, **kwargs)
                self.assertFalse(sample.inconclusive or sample.ip)
                self.assertEqual(called, [] if "source" in kwargs or "route" in kwargs else [paths.DIG])

    def test_next_sample_requires_a_new_bound_lookup_and_https_trace(self):
        self.assertTrue(self.trace(9, TIMEOUT)[0].inconclusive)
        sample, called = self.trace(0, ANSWER + "\n")
        self.assertEqual(called, [paths.DIG, paths.CURL])
        self.assertEqual(sample.ip, GOOD)
        self.assertFalse(sample.inconclusive or sample.changed)

    def test_second_lookup_overruns_remaining_budget_without_new_authority(self):
        for addr in (None, ANSWER):
            probe = probes.Probes(config.validate({"whitelist": [GOOD]}), mock.Mock())
            with mock.patch.object(probes.Probes, "claude_target", return_value=("utun5", "claude.ai", addr)), \
                    mock.patch.object(probes.Probes, "tun_interface", return_value="utun5"), \
                    mock.patch.object(probes.Probes, "route_interface", return_value="utun5"), \
                    mock.patch.object(probes.time, "monotonic", side_effect=[0, 1.7, 1.8]):
                sample = probe.quick_trace("https://claude.ai", "utun5", 1.5, quick.Round(), continuity=True)
            self.assertTrue(sample.inconclusive and not sample.ip and not sample.changed)
            probe.runner.assert_not_called()
