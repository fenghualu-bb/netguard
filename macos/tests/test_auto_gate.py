"""Controller-only failure injection. Never opens sockets or touches PF."""
from dataclasses import replace
from itertools import product
import unittest

from netguard.admission import Admission, Path, Proof, Receipt, Stage, Transport
from netguard.auto_gate import AutoGate, CHECK_NS

A = "203.0.113.8"
B = "203.0.113.9"
PIN = Transport("en0", "192.0.2.3", "utun3", "198.18.0.0/16", ("192.0.2.5",), 443, 502)
LINK = Path("boot-1", 1, "wifi-1", A, PIN)
START = AutoGate(Admission(LINK, attached=True, confirmed=True))


def pair(g, addr=A, *, enforced=True, life=90):
    a = g.admission
    return Proof(a.path, a.started_ns, a.started_ns + life, enforced, tuple(
        Receipt(a.path, a.round_id, name, value)
        for name, value in (("fixture-a", A), ("fixture-b", addr))), a.round_id)


def sample(g, n, addr=A, enforce=True):
    pending = g.begin(n)
    result = pair(pending, addr, enforced=enforce) if addr is not None else None
    return pending.finish(result, n + 1)


LIVE = sample(sample(START, 1), 3)


class AutoGateTests(unittest.TestCase):
    def test_all_paths_up_to_six_rounds(self):
        # 4^6 paths, including changes on a single receiver, inconclusive
        # checks and the case of an opaque relay reporting two perfect echoes.
        for sequence in product("AB?U", repeat=6):
            g, count = START, 0
            for idx, event in enumerate(sequence):
                n = 1 + 3 * idx
                g = sample(g, n, {"A": A, "B": B, "?": None, "U": A}[event], event != "U")
                count = count + 1 if event == "A" else 0
                self.assertEqual(g.admission.stage(n + 1) is Stage.OPEN, count >= 2, sequence)
                self.assertEqual(g.deadline(n + 1) > 0, count >= 2, sequence)
                self.assertEqual(g.admission.path.target, A)
                self.assertTrue(g.admission.attached and g.admission.confirmed)

    def test_first_miss_invalidates_valid_lease(self):
        for result in (None, B, "", "bad", "2001:db8::3"):
            bad = sample(LIVE, 6, result)
            self.assertEqual(bad.deadline(7), 0)
            self.assertIs(bad.admission.stage(7), Stage.VERIFY)
            first = sample(bad, 9)
            self.assertEqual(first.deadline(10), 0)
            self.assertGreater(sample(first, 12).deadline(13), 13)

    def test_no_auto_release_of_legacy_incident(self):
        g = replace(START, admission=replace(START.admission, incident=True))
        for i, addr in enumerate([B, None, A, A, A]):
            g = sample(g, i * 3, addr)
        self.assertIs(g.admission.stage(15), Stage.LOCKED)
        self.assertEqual(g.deadline(15), 0)
        self.assertTrue(g.changed(16, identity="new").admission.incident)

    def test_no_replay_or_cross_path_credit(self):
        g = LIVE.changed(5, identity="new", transport=replace(PIN, source_ip="192.0.2.4"))
        old = LIVE.last
        g = g.begin(6)
        self.assertEqual(g.finish(old, 7).deadline(7), 0)
        first = g.finish(pair(g), 8)
        self.assertEqual(first.finish(first.last, 9).deadline(9), 0)
        self.assertGreater(sample(first, 10).deadline(11), 11)
        self.assertEqual(LIVE.finish(replace(old, enforced=False), 8).deadline(8), 0)

    def test_stale_timeout_and_clock_regression(self):
        self.assertEqual(LIVE.tick(93).deadline(93), 0)
        self.assertEqual(LIVE.tick(3).deadline(4), 0)
        self.assertEqual(LIVE.tick(12).tick(11).deadline(13), 0)
        first = sample(START, 1)
        self.assertEqual(sample(first, 91).deadline(92), 0)
        pending = START.begin(1)
        self.assertEqual(pending.finish(pair(pending, life=CHECK_NS + 90), CHECK_NS + 1).deadline(CHECK_NS + 2), 0)
        g = START
        for n in (1, 4):
            g = g.begin(n)
            g = g.finish(pair(g, life=6_000_000_000), n + 1)
        checking = g.begin(12)
        self.assertEqual(checking.deadline(14), 12 + CHECK_NS)
        self.assertEqual(checking.tick(12 + CHECK_NS).deadline(13 + CHECK_NS), 0)
        self.assertEqual(checking.begin(15).deadline(16), 0)

    def test_link_loss_does_not_grant_and_never_imports_live_permission(self):
        with self.assertRaises(ValueError):
            AutoGate(LIVE.admission)
        down = LIVE.changed(7, identity="detached", attached=False)
        self.assertIs(down.begin(8).admission.stage(8), Stage.CONNECT)
        self.assertEqual(down.deadline(9), 0)
        uncertain = LIVE.changed(7, identity="unk", confirmed=False)
        self.assertIs(uncertain.begin(8).admission.stage(8), Stage.UNKNOWN)
        self.assertEqual(uncertain.deadline(9), 0)

    def test_distinct_rounds_only(self):
        g = LIVE.begin(6)
        proof = pair(g)
        for bad in (replace(proof, receipts=(proof.receipts[0],) * 2),
                    replace(proof, issued_ns=5), replace(proof, expires_ns=7),
                    replace(proof, receipts=()), replace(proof, enforced=1)):
            self.assertEqual(g.finish(bad, 7).deadline(7), 0)
