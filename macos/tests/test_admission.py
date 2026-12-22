"""No PF calls; network addresses are synthetic or existing public CI fixtures."""
from dataclasses import replace
import unittest

from netguard import config, pfrules
from netguard.admission import Admission, MAX_PROOF_NS, Path, Proof, Receipt, Stage, Transport


A = "203.0.113.8"
B = "203.0.113.9"
PINS = Transport("en1", "192.0.2.2", "utun2", config.DEFAULTS["tun_v4"],
                 tuple(config.DEFAULTS["bypass_probe_targets"]), 8443, 502, "192.0.2.1")
LINK = Path("boot-1", 1, "config-link-1", A, PINS)
PENDING = Admission(LINK, confirmed=True, attached=True)


def receipts(state=PENDING, addresses=(A, A)):
    return tuple(Receipt(state.path, state.round_id, name, addr)
                 for name, addr in zip(("fixture-a", "fixture-b"), addresses))


VALID = Proof(LINK, 5, 10, True, receipts(), PENDING.round_id)
LIVE = PENDING.receive(VALID, 6)


class AdmissionTests(unittest.TestCase):
    def test_only_current_enforced_lease_opens(self):
        self.assertIs(LIVE.stage(9), Stage.OPEN)
        self.assertIs(LIVE.stage(10), Stage.VERIFY)
        self.assertIs(LIVE.stage(4), Stage.UNKNOWN)
        for change in [dict(enforced=False), dict(issued_ns=7), dict(expires_ns=6),
                       dict(receipts=receipts(addresses=(A,))), dict(receipts=receipts(addresses=(None, A))),
                       dict(receipts=receipts(addresses=(A, B))),
                       dict(path=replace(LINK, boot="new")), dict(path=replace(LINK, target=B))]:
            self.assertIsNot(PENDING.receive(replace(VALID, **change), 6).stage(6), Stage.OPEN)

    def test_partial_diagnostic_never_renews_or_outvotes_conflict(self):
        retry = LIVE.next_round(6)
        partial = Proof(LINK, 6, 50, True, receipts(retry, (A, None)), retry.round_id)
        delayed = retry.receive(partial, 7)
        self.assertIs(delayed.stage(9), Stage.OPEN)
        self.assertIs(delayed.stage(10), Stage.VERIFY)
        changed = delayed.receive(replace(VALID, receipts=receipts(addresses=(B, A))), 8)
        self.assertTrue(changed.incident)
        self.assertIsNot(changed.receive(VALID, 9).stage(9), Stage.OPEN)
        self.assertIsNot(LIVE.receive(replace(VALID, enforced=False), 7).stage(7), Stage.OPEN)

    def test_manual_confirmation_requires_another_complete_check(self):
        state = LIVE.revoke(7, incident=True, link=True, confirmed=True)
        good = replace(VALID, path=state.path, issued_ns=8, expires_ns=15, receipts=receipts(state))
        locked = state.receive(good, 8)
        self.assertIs(locked.stage(8), Stage.LOCKED)
        self.assertIs(locked.acknowledge(True, good, 9).stage(9), Stage.LOCKED)
        locked = locked.next_round(9)
        again = replace(good, issued_ns=9, round_id=locked.round_id, receipts=receipts(locked))
        self.assertIs(locked.acknowledge(False, again, 9).stage(9), Stage.LOCKED)
        self.assertIs(locked.acknowledge(True, again, 9).stage(9), Stage.OPEN)
        self.assertTrue(locked.revoke(10, identity="other-link").incident)

    def test_loss_and_renewal_preserve_block_until_new_proof(self):
        revoked = LIVE.revoke(7)
        self.assertIs(revoked.stage(7), Stage.UNKNOWN)
        link = replace(revoked, confirmed=True)
        self.assertIs(link.stage(7), Stage.CONNECT)
        checking = replace(link, attached=True)
        self.assertIs(checking.receive(VALID, 8).stage(8), Stage.VERIFY)
        renewed = checking.receive(replace(VALID, path=link.path, issued_ns=8, receipts=receipts(checking)), 8)
        self.assertIs(renewed.stage(8), Stage.OPEN)

    def test_receivers_must_be_distinct_and_bound_to_one_request(self):
        first, second = VALID.receipts
        for altered in [first, replace(second, receiver="other"), replace(second, round_id=2),
                        replace(second, path=replace(LINK, generation=2)),
                        replace(second, path=replace(LINK, transport=replace(PINS, peer_port=443)))]:
            bad = replace(VALID, receipts=(first, altered))
            self.assertIs(PENDING.receive(bad, 6).stage(6), Stage.VERIFY)
        self.assertIs(PENDING.receive(replace(VALID, receipts=(A, A)), 6).stage(6), Stage.VERIFY)

    def test_only_controller_issued_rounds_can_renew_within_the_time_limit(self):
        repeated = replace(VALID, issued_ns=7, expires_ns=16)
        self.assertIs(LIVE.receive(repeated, 8).stage(10), Stage.VERIFY)
        retry = LIVE.next_round(7)
        good = replace(repeated, round_id=retry.round_id, receipts=receipts(retry))
        self.assertIs(LIVE.receive(good, 8).stage(10), Stage.VERIFY)
        self.assertIs(retry.receive(good, 8).stage(10), Stage.OPEN)
        for change in [dict(issued_ns=6), dict(expires_ns=7 + MAX_PROOF_NS + 1),
                       dict(issued_ns=8, expires_ns=8 + MAX_PROOF_NS), dict(receipts=VALID.receipts)]:
            self.assertIs(retry.receive(replace(good, **change), 8).stage(10), Stage.VERIFY)

    def test_can_only_render_bound_bootstrap_and_business(self):
        cfg = config.validate({})
        lease = dict(server="192.0.2.1", path=LINK, deadline_ns=11)
        transport = dict(mode="active", path=LINK, interface="en1", peer_port=8443,
                         tun="utun2", source_ip="192.0.2.2", peer_ips=cfg["bypass_probe_targets"])
        def rules(a, **overrides):
            params = dict(interface="en1", helper_gid=502, transport=transport, lease=lease)
            return pfrules.candidate_rules(cfg, a, 7, **dict(params, **overrides))
        self.assertIn("ng_strict_closed", rules(Admission(LINK)))
        for state in [replace(PENDING, attached=False), PENDING, replace(LIVE, incident=True), LIVE]:
            text = rules(state)
            self.assertIn("ng_link_dhcp", text)
            self.assertIn("ng_link_renew", text)
            self.assertNotIn("keep state", text)
            self.assertNotIn("ng_lan", text)
            self.assertNotIn("ng_core", text)
            self.assertEqual("ng_strict_peer" in text, state.attached)
            self.assertEqual("ng_strict_tun" in text, state is LIVE)
        for change in [dict(interface="en1\\npass out all"), dict(helper_gid=0), dict(helper_gid=503),
                       dict(transport=dict(transport, peer_port=443)),
                       dict(transport=dict(transport, peer_ips=[PINS.peer_ips[0]])),
                       dict(transport=dict(transport, source_ip="192.0.2.3")),
                       dict(transport=dict(transport, tun="utun3")),
                       dict(interface="en2", transport=dict(transport, interface="en2")),
                       dict(lease=dict(lease, server="192.0.2.3")),
                       dict(lease=dict(lease, deadline_ns=7)), dict(lease=dict(lease, path=None)),
                       dict(transport=dict(transport, path=replace(LINK, generation=2)))]:
            with self.assertRaises(pfrules.PFError):
                rules(LIVE, **change)
        with self.assertRaises(pfrules.PFError):
            rules(replace(PENDING, attached=False), interface="en2")
        with self.assertRaises(pfrules.PFError):
            rules(PENDING, transport=dict(transport, peer_port=443))
        with self.assertRaises(pfrules.PFError):
            pfrules.candidate_rules(dict(cfg, tun_v4="198.18.0.0/15"), LIVE, 7, interface="en1",
                                    helper_gid=502, transport=transport)
