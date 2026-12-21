"""Offline DoH tests: all interface, route, DNS and HTTPS observations are synthetic."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from netguard import claude, config, direct, paths, probes


HOST = "claude.ai"
RESOLVER = "cloudflare-dns.com"
FAKE = "198.18.0.9"
SOURCE = "198.18.0.1"
# Derive a synthetic globally routable answer from the built-in provider prefix.
SERVICE = str(probes.ipaddress.ip_network(config.ANTHROPIC_V4[0])[10])


class BoundResolution(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.interface = self.route = "utun5"
        self.instance = 5
        self.dns = FAKE
        self.reply = "200"
        self.change = False
        self.failures = []
        self.address = SERVICE
        self.change_on_retry = False
        self.cfg = config.validate({})
        self.probe = probes.Probes(self.cfg, runner=self.run_fake)
        index = patch.object(probes.socket, "if_nametoindex", side_effect=lambda _: self.instance)
        index.start()
        self.addCleanup(index.stop)

    def run_fake(self, args, **kwargs):
        self.calls.append(args)
        if args[0] == paths.IFCONFIG:
            output = self.interface + ": flags=8051<UP,POINTOPOINT>\n\tinet " + SOURCE + " netmask 0xffff0000\n"
        elif args[0] == paths.ROUTE:
            output = "  interface: " + self.route
        elif args[0] == paths.DIG:
            self.assertEqual(args[-2:], ["A", RESOLVER])
            self.assertEqual(args[args.index("-b") + 1], SOURCE)
            self.assertIn("@1.1.1.1", args)
            output = self.dns
        else:
            self.assertEqual(args[:2], [paths.CURL, "-q"])
            self.assertEqual(args[args.index("--interface") + 1], "if!utun5")
            self.assertEqual(args[args.index("--resolve") + 1], RESOLVER + ":443:" + FAKE)
            self.assertEqual(args[args.index("--proxy") + 1], "")
            self.assertEqual(args[args.index("--noproxy") + 1], "*")
            self.assertNotIn("-k", args)
            self.assertNotIn("-L", args)
            self.assertIn("--parallel", args)
            self.assertEqual(args[args.index("--max-filesize") + 1], "65536")
            lines = []
            failures = self.failures.pop(0) if self.failures else {}
            for i, j in enumerate(n for n, arg in enumerate(args) if arg == "--output"):
                url = urlsplit(args[j+2])
                self.assertEqual((url.scheme, url.netloc, url.path), ("https", RESOLVER, "/dns-query"))
                query = parse_qs(url.query)
                family = 1 if query["type"] == ["A"] else 28
                payload = {"Status": 0, "TC": False, "Question": [{"name": query["name"][0], "type": family}]}
                if family == 1:
                    payload["Answer"] = [{"type": 1, "data": self.address}]
                Path(args[j+1]).write_text(json.dumps(payload))
                lines.append(f"{i} " + failures.get(i, self.reply + " 0"))
            if self.change or (self.change_on_retry and not self.failures):
                self.instance = 6
            output = "\n".join(reversed(lines)) + "\n"
        return subprocess.CompletedProcess(args, 0, output, "")

    def test_only_bound_fake_address_and_valid_https_can_supply_proof(self):
        answers = self.probe.resolve_public([HOST])
        self.assertEqual(answers[HOST], [SERVICE])
        self.assertEqual(answers.confirmed, {(HOST, 4), (HOST, 6)})
        self.assertEqual(len([a for a in self.calls if a[0] == paths.DIG]), 1)
        self.reply = "302"
        self.assertFalse(self.probe.resolve_public([HOST]).confirmed)

    def test_missing_or_ambiguous_fake_address_never_starts_https(self):
        for self.dns in ("", FAKE + "\n" + SERVICE, FAKE + "\n" + FAKE, SERVICE):
            self.assertFalse(self.probe.resolve_public([HOST]).confirmed)
        self.assertFalse(any(a[0] == paths.CURL for a in self.calls))

    def test_no_resolver_traffic_without_the_tunnel_and_its_route(self):
        for self.interface, self.route in (("en0", "en0"), ("utun5", "en0")):
            self.assertFalse(self.probe.resolve_public([HOST]).confirmed)
        self.assertFalse(any(a[0] in (paths.CURL, paths.DIG) for a in self.calls))

    def test_replacement_stops_following_batches_and_cannot_clear_old_denies(self):
        self.change = True
        answers = self.probe.resolve_public([HOST] + ["h%d.test" % n for n in range(20)])
        self.assertEqual(len(self.batches()), 2)
        self.assertFalse(answers.confirmed)
        self.assertEqual(answers[HOST], [SERVICE])
        result = direct.assess(answers, self.cfg, 1, "doh")
        self.assertEqual(result["answered"], 0)
        self.assertEqual(result["complete"], [])
        state = {"direct_block": {"192.0.2.10": 1}}
        direct.merge(state, result, direct.KEEP + 2)
        self.assertIn("192.0.2.10", state["direct_block"])

    def batches(self):
        return [a for a in self.calls if a[0] == paths.CURL]

    def test_full_refresh_runs_two_processes_and_removes_all_response_files(self):
        hosts = claude.MAIN_HOSTS + claude.AUX_HOSTS
        answers = self.probe.resolve_public(hosts)
        self.assertEqual(answers.confirmed, {(n, v) for n in hosts for v in (4, 6)})
        self.assertEqual(len(self.batches()), 2)
        for args in self.batches():
            self.assertFalse(Path(args[args.index("--output")+1]).parent.exists())

    def test_only_missing_transfer_retried_once_and_not_status_or_bad_cert(self):
        for error, attempts in (("000 35", 2), ("000 28", 2), ("503 22", 1), ("000 60", 1),
                                ("200 18", 1), ("200 0\n1 200 0", 1), ("invalid", 1)):
            with self.subTest(error=error):
                self.calls.clear()
                self.failures = [{1: error}]
                result = self.probe.resolve_public([HOST])
                self.assertEqual(len(self.batches()), attempts)
                self.assertEqual(result[HOST], [SERVICE])
                self.assertEqual((HOST, 6) in result.confirmed, attempts == 2)
                if attempts == 2:
                    self.assertEqual(self.batches()[-1].count("--output"), 1)
                    self.assertTrue(self.batches()[-1][-1].endswith("=AAAA"))

    def test_timeout_twice_stays_incomplete_and_a_changed_path_revokes_every_proof(self):
        self.failures = [{1: "000 35"}, {0: "000 28"}]
        self.assertEqual(self.probe.resolve_public([HOST]).confirmed, {(HOST, 4)})
        self.assertEqual(len(self.batches()), 2)
        self.change_on_retry = True
        self.failures = [{1: "000 35"}, {}]
        answers = self.probe.resolve_public([HOST])
        self.assertFalse(answers.confirmed)
        self.assertEqual(answers[HOST], [SERVICE])

    def test_out_of_range_address_does_not_wait_for_retry(self):
        self.address = str(probes.ipaddress.ip_network(config.ANTHROPIC_V4[0]).broadcast_address + 1000)
        self.failures = [{1: "000 28"}]
        result = self.probe.resolve_public([HOST])
        self.assertEqual(len(self.batches()), 1)
        self.assertEqual(direct.assess(result, self.cfg, 1, "doh")["moved"], [self.address])
