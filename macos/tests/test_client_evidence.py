"""Deterministic denial controls. No sockets, guest scripts or firewall."""
import unittest
from unittest.mock import Mock, patch

from ci.gateway_lab import client_evidence as evidence


class EstablishedPeer(unittest.TestCase):
    client = "p21\nf9\nn127.0.0.1:3010->127.0.0.1:4000\n"
    server = "p31\nf8\nn127.0.0.1:4000->127.0.0.1:3010\n"

    def pair(self, fields, rc=0, err=""):
        output = Mock(stdout=fields, returncode=rc, stderr=err)
        return evidence.peer_pair(output, 3010, 4000, (31, 8), "after veto")

    def test_exact_server_descriptor_and_client_survive_unrelated_traffic(self):
        other = self.client.replace("3010", "3011").replace("p21", "p12")
        self.assertEqual(self.pair(self.server + other + self.client), (21, 9))
        self.assertNotEqual(self.pair(self.client.replace("f9", "f12") + self.server), (21, 9))

    def test_reject_missing_reversed_or_ambiguous_pairs_without_exposing_inventory(self):
        good = self.client + self.server
        for bad in (self.client, self.server, good[:-1], good + "p45\n", good + "f90\n",
                    good.replace("p21\n", ""), good.replace("p21", "p31"),
                    good.replace("f8", "f11"), good.replace("3010", "3011"),
                    good.replace("f9\n", ""), good + self.server, good + self.client,
                    good + self.client.replace("p21", "p61"),
                    self.client + self.client[4:].replace("f9", "f2") + self.server,
                    self.client + self.client[4:].replace("3010", "3011") + self.server):
            with self.assertRaisesRegex(RuntimeError, "after veto") as caught:
                self.pair(bad)
            self.assertNotIn("3010", str(caught.exception))

    def test_reject_unsuccessful_or_warning_reads(self):
        for rc, err in ((1, ""), (0, "fixture warning")):
            with self.assertRaises(RuntimeError):
                self.pair(self.client + self.server, rc, err)


class Challenge(unittest.TestCase):
    def observe(self, counters, ready, reply=None, elapsed=1.5):
        self.conn, self.counter = Mock(), Mock(side_effect=counters)
        self.conn.recv.side_effect = [reply]
        with patch.object(evidence, "select") as select, patch.object(evidence, "time") as clock:
            select.select.side_effect = [([self.conn] if event else [], [], []) for event in ready]
            clock.monotonic.side_effect = [100, 100 + elapsed]
            self.pause = clock.sleep
            return evidence.measure(self.conn, b"fixture", self.counter)

    def test_silence_needs_fresh_exact_hits(self):
        for end in (0, 8, 9):
            result = self.observe([8, end], [False, False, False])
            self.assertEqual(result.denied, end > 8)
            self.assertEqual(result.outcome, "quiet")
            self.pause.assert_not_called()
            self.conn.sendall.assert_called_once_with(b"fixture")
            self.conn.recv.assert_not_called()

    def test_eof_or_reset_alone_never_passes(self):
        for event, label in [(b"", "EOF"), (ConnectionResetError(), "reset")]:
            for end in (4, 5):
                result = self.observe([4, end], [False, True], event, .25)
                self.assertEqual(result.denied, end == 5)
                self.assertEqual(result.elapsed_ms, 250)
                self.assertEqual(result.outcome, label)
                self.pause.assert_called_once_with(1.25)
                self.conn.sendall.assert_called_once_with(b"fixture")
                self.assertEqual(self.counter.call_count, 2)

    def test_data_overrides_counter_increase_even_at_end(self):
        for ready in ([False, True], [False, False, True]):
            with self.assertRaisesRegex(RuntimeError, "after revocation"):
                self.observe([0, 50], ready, b"one")
            self.conn.sendall.assert_called_once_with(b"fixture")

    def test_already_closed_or_early_data_cannot_be_challenged(self):
        with self.assertRaisesRegex(RuntimeError, "already readable"):
            self.observe([0], [True])
        self.conn.sendall.assert_not_called()

    def test_invalid_time_is_not_positive(self):
        with self.assertRaisesRegex(RuntimeError, "clock"):
            self.observe([0, 2], [False, False], elapsed=-1)
