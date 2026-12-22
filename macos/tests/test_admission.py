"""No PF calls; network addresses are synthetic or existing public CI fixtures."""
from dataclasses import replace
import unittest

from netguard import config, pfrules
from netguard.admission import Admission, Path, Proof, Stage


A = "203.0.113.8"
B = "203.0.113.9"
LINK = Path("boot-1", 1, "config-link-1", A)
PENDING = Admission(LINK, confirmed=True, attached=True)
VALID = Proof(LINK, 5, 10, True, (A, A))
LIVE = PENDING.receive(VALID, 6)


class AdmissionTests(unittest.TestCase):
    def test_only_current_enforced_lease_opens(self):
        self.assertIs(LIVE.stage(9), Stage.OPEN)
        self.assertIs(LIVE.stage(10), Stage.VERIFY)
        self.assertIs(LIVE.stage(4), Stage.UNKNOWN)
        for change in [dict(enforced=False), dict(issued_ns=7), dict(expires_ns=6),
                       dict(receipts=(A,)), dict(receipts=(None, A)), dict(receipts=(A, B)),
                       dict(path=replace(LINK, boot="new")), dict(path=replace(LINK, target=B))]:
            self.assertIsNot(PENDING.receive(replace(VALID, **change), 6).stage(6), Stage.OPEN)

    def test_partial_diagnostic_never_renews_or_outvotes_conflict(self):
        delayed = LIVE.receive(replace(VALID, issued_ns=6, expires_ns=50, receipts=(A, None)), 7)
        self.assertIs(delayed.stage(9), Stage.OPEN)
        self.assertIs(delayed.stage(10), Stage.VERIFY)
        changed = delayed.receive(replace(VALID, receipts=(B, A)), 8)
        self.assertTrue(changed.incident)
        self.assertIsNot(changed.receive(VALID, 9).stage(9), Stage.OPEN)
        self.assertIsNot(LIVE.receive(replace(VALID, enforced=False), 7).stage(7), Stage.OPEN)

    def test_manual_confirmation_requires_another_complete_check(self):
        state = LIVE.revoke(7, incident=True, link=True, confirmed=True)
        good = replace(VALID, path=state.path, issued_ns=8, expires_ns=15)
        locked = state.receive(good, 8)
        self.assertIs(locked.stage(8), Stage.LOCKED)
        self.assertIs(locked.acknowledge(True, good, 9).stage(9), Stage.LOCKED)
        again = replace(good, issued_ns=9)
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
        renewed = checking.receive(replace(VALID, path=link.path, issued_ns=8), 8)
        self.assertIs(renewed.stage(8), Stage.OPEN)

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
        for change in [dict(interface="en1\\npass out all"), dict(helper_gid=0),
                       dict(lease=dict(lease, deadline_ns=7)), dict(lease=dict(lease, path=None)),
                       dict(transport=dict(transport, path=replace(LINK, generation=2)))]:
            with self.assertRaises(pfrules.PFError):
                rules(LIVE, **change)
