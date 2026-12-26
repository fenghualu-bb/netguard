"""Replay route notifications and committed grants without touching the host."""
from collections import deque
import hashlib
from pathlib import Path
import subprocess
import time
import unittest
from unittest.mock import Mock, patch

import fakes
from netguard import config, paths, prefix_guard as guard, route_events, state, strict
from test_prefix_event import packet
from test_prefix_proof import IFACE, KEY, NDP

LOCAL = "fd12:3456:789a:7::42"
REMOVE, ADD = packet(True), packet(False)
PAIR = (REMOVE, ADD)
ROUTES = """Routing tables

Internet6:
Destination Gateway Flags Netif Expire
default fe80::abcd%en7 UGcg en7
fd12:3456:789a:7::/64 link#7 UC en7
fd12:3456:789a:7::42 02:00:00:00:00:07 UHL lo0
"""
SOCKETS = """Active Internet connections (including servers)
Proto Recv-Q Send-Q Local Address Foreign Address (state)
tcp6 0 0 2001:db8::1.5678 2001:db8::a.443 ESTABLISHED
udp6 0 0 *.57575 *.*
icm6 0 0 *.* *.*
Active Multipath Internet connections
Proto/ID Flags Local Address Foreign Address (state)
"""
DNS = "  nameserver[0] : 2001:db8::2\n  nameserver[1] : 192.0.2.1\n"


class Stream:
    def __init__(self, packets):
        self.packets = deque(packets)
        self.closed = False

    def recv(self, size):
        if not self.packets:
            raise BlockingIOError
        return self.packets.popleft()

    def close(self):
        self.closed = True


class PairedEvents(unittest.TestCase):
    def listener(self, packets=PAIR, proof=True):
        return route_events.RouteEvents(Stream(packets), prefix_check=Mock(return_value=proof))

    def test_repeated_pairs_are_checked_once_but_never_cached(self):
        listener = self.listener(PAIR * 6)
        self.assertFalse(listener.interrupted())
        listener._prefix_check.assert_called_once_with(KEY)
        listener.stream.packets.extend(PAIR)
        listener._prefix_check.return_value = False
        self.assertTrue(listener.interrupted())
        self.assertTrue(listener.wait(0))

    def test_unpaired_and_mixed_never_wait_for_a_future_packet(self):
        other = dict(name="en8", index=8)
        for group in ((ADD,), (REMOVE,), (ADD, REMOVE), (REMOVE, REMOVE, ADD),
                      (*PAIR, REMOVE), (REMOVE, packet(False, **other)),
                      (*PAIR, packet(True, **other), packet(False, **other)), PAIR * 32,
                      (*PAIR, b"short"), (*PAIR, ADD[:-1]), (REMOVE, b"", ADD)):
            listener = self.listener(group)
            self.assertTrue(listener.interrupted())
            listener._prefix_check.assert_not_called()
        for kind in (1, 2, 3, 6, 9, 10, 12, 13, 14, 18):
            msg = ADD[:3] + bytes([kind]) + ADD[4:]
            for group in ((msg, *PAIR), (*PAIR, msg), (REMOVE, msg, ADD)):
                self.assertTrue(self.listener(group).interrupted())

    def test_proof_failure_race_and_independent_session(self):
        for failed in (False, None, 1):
            self.assertTrue(self.listener(proof=failed).interrupted())
        listener = self.listener()
        listener._prefix_check.side_effect = OSError
        self.assertTrue(listener.interrupted())
        listener = self.listener()
        def changed(_):
            listener.stream.packets.append(REMOVE)
            return True
        listener._prefix_check.side_effect = changed
        self.assertTrue(listener.interrupted())
        self.assertTrue(route_events.RouteEvents(Stream(PAIR)).interrupted())

    def test_local_tables_must_exclude_ambiguous_or_in_use_prefixes(self):
        self.assertTrue(guard._restored(KEY, ROUTES, LOCAL))
        self.assertTrue(guard._unused(KEY, SOCKETS, DNS))
        for bad in (ROUTES.replace("::42", "::44"), ROUTES.replace("00:07", "00:01"),
                    ROUTES + "fd12:3456:789a:7::99 02:00:00:00:00:07 UHL lo0\n",
                    ROUTES * 2, ROUTES.replace("UC", "UCI"),
                    ROUTES.replace("link#7", "link#8"), ROUTES.replace("en7", "utun3"),
                    ROUTES.replace("fe80::abcd", "fd12:3456:789a:7::1"),
                    ROUTES + "fd12:3456:789a:7::70 link#7 UH en7\n"):
            self.assertFalse(guard._restored(KEY, bad, LOCAL))
        for bad in ("", SOCKETS.replace("2001:db8::a", "fd12:3456:789a:7::1"),
                    SOCKETS.replace("2001:db8::1", "fd12:3456:789a:7::1")):
            self.assertFalse(guard._unused(KEY, bad, DNS))
        for bad in ("", DNS + "nameserver[2] : fd12:3456:789a:7::30"):
            self.assertFalse(guard._unused(KEY, SOCKETS, bad))

    def test_proof_queries_only_fixed_read_only_commands(self):
        answers = {("/sbin/ifconfig", "-L", "-a"): IFACE, ("/usr/sbin/ndp", "-np"): NDP,
                   ("/usr/sbin/netstat", "-rnW", "-f", "inet6"): ROUTES,
                   ("/usr/sbin/netstat", "-anWl", "-f", "inet6"): SOCKETS,
                   ("/usr/sbin/scutil", "--dns"): DNS}
        def run(args, input, timeout):
            self.assertLessEqual(timeout, guard.BUDGET)
            self.assertIsNone(input)
            return subprocess.CompletedProcess(args, 0, answers[tuple(args)], "")
        with patch.object(guard.socket, "if_nametoindex", return_value=7) as idx, \
                patch.object(guard.util, "run", side_effect=run):
            self.assertTrue(guard.local_proof(KEY, time.monotonic()+guard.BUDGET))
            idx.side_effect = [7, 9]
            self.assertFalse(guard.local_proof(KEY, time.monotonic()+guard.BUDGET))
            idx.side_effect = None
            with self.assertRaises(TimeoutError):
                guard.local_proof(KEY, time.monotonic()-1)


class ProtectedPath(unittest.TestCase):
    def setUp(self):
        ip = config.DEFAULTS["bypass_probe_targets"][0]
        self.s, self.pf, self.pr, self.clock, _, _ = fakes.make_service(
            self, whitelist=[ip], exit_check="claude", proxy_down="block",
            require_global_mode=True, require_claudeguard=False)
        self.pr.egress_ip = self.pr.claude_ip = self.pr.cg["ip"] = ip
        config.save(self.s.cfg)
        self.s.reload_config()
        self.s.enable(out=lambda *_: None)
        self.s.tick()
        strict.enroll(self.s, hashlib.sha256(ip.encode("ascii")).hexdigest())
        self.clock.advance(1)
        self.s.tick()
        self.assertTrue(state.read_with_grant()[2])
        mocked = patch.object(guard, "local_proof", return_value=True)
        self.proof = mocked.start()
        self.addCleanup(mocked.stop)

    def test_valid_batch_cannot_renew_ttl_or_touch_state(self):
        prior = Path(paths.STATE).read_bytes()
        self.assertTrue(guard.unchanged(self.s, KEY))
        self.clock.advance(30)
        self.assertFalse(guard.unchanged(self.s, KEY))
        self.assertEqual(Path(paths.STATE).read_bytes(), prior)
        self.assertEqual(1, self.proof.call_count)

    def test_veto_changes_during_check(self):
        def changed(*_):
            snap, g = state.read()
            state.commit(snap, g, resampling=True)
            return True
        self.proof.side_effect = changed
        self.assertFalse(guard.unchanged(self.s, KEY))
        self.assertIsNone(state.read_with_grant()[2])

    def test_unclear_path_and_policy_do_not_qualify(self):
        for obj, field, value in ((self.pr, "mode", "rule"), (self.pr, "tun", None),
                                  (self.pr, "tun_id", "replaced"), (self.pr, "route", "en7"),
                                  (self.s, "_path_changed", True), (self.s, "_watch_error", "error"),
                                  (self.s, "_fast_finding", {"key": "unverified"}),
                                  (self.s, "_cfg_stamp", None), (self.pf, "tokens", []),
                                  (self.pf, "anchor_text", "")):
            with self.subTest(field=field), patch.object(obj, field, value):
                self.assertFalse(guard.unchanged(self.s, KEY))
        for k, value in (("lan_v6", []), ("tun_v6", KEY.prefix), ("exit_check", "both"),
                         ("require_claudeguard", True), ("require_global_mode", False),
                         ("anthropic_v6", [KEY.prefix]), ("proxy_down", "direct")):
            with self.subTest(k=k), patch.dict(self.s.cfg, {k:value}):
                self.assertFalse(guard.unchanged(self.s, KEY))
        with patch.object(strict, "target", return_value=None):
            self.assertFalse(guard.unchanged(self.s, KEY))
        with patch.object(strict, "required", return_value=True):
            self.assertFalse(guard.unchanged(self.s, KEY))
        self.proof.side_effect = TimeoutError
        self.assertFalse(guard.unchanged(self.s, KEY))
