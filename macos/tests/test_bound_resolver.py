"""Offline DoH tests: all interface, route, DNS and HTTPS observations are synthetic."""
import json
import subprocess
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from netguard import config, direct, paths, probes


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
            url = urlsplit(args[-1])
            self.assertEqual((url.scheme, url.netloc, url.path), ("https", RESOLVER, "/dns-query"))
            query = parse_qs(url.query)
            family = 1 if query["type"] == ["A"] else 28
            payload = {"Status": 0, "TC": False, "Question": [{"name": query["name"][0], "type": family}]}
            if family == 1:
                payload["Answer"] = [{"type": 1, "data": SERVICE}]
            if self.change:
                self.instance = 6
            output = json.dumps(payload) + "\n" + self.reply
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
        self.assertEqual(len([a for a in self.calls if a[0] == paths.CURL]), 16)
        self.assertFalse(answers.confirmed)
        self.assertEqual(answers[HOST], [SERVICE])
        result = direct.assess(answers, self.cfg, 1, "doh")
        self.assertEqual(result["answered"], 0)
        self.assertEqual(result["complete"], [])
        state = {"direct_block": {"192.0.2.10": 1}}
        direct.merge(state, result, direct.KEEP + 2)
        self.assertIn("192.0.2.10", state["direct_block"])
