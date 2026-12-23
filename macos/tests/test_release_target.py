"""Release must preserve the enrolled exit. No sockets or real system state."""
import hashlib
import ipaddress
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import config, state, strict, util
from netguard.service import UserError


A, B = "203.0.113.10", "203.0.113.11"


class FixtureAddress(ipaddress.IPv4Address):
    @property
    def is_global(self):
        return str(self) in (A, B)


def digest(address):
    return hashlib.sha256(address.encode("ascii")).hexdigest()


def quiet(*_):
    pass


class ReleaseTarget(unittest.TestCase):
    def setUp(self):
        self.svc, self.pf, self.p, *_ = make_service(
            self, whitelist=(A, B), exit_check="both", proxy_down="block")
        config.save(self.svc.cfg)
        self.svc.enable(out=quiet)
        synthetic = patch.object(strict, "ipaddress", SimpleNamespace(IPv4Address=FixtureAddress))
        synthetic.start()
        self.addCleanup(synthetic.stop)
        self.target, self.bound = (Path(strict.path(k)) for k in ("target", "bound"))

    def lock(self, enrolled=True, automatic=True):
        if enrolled:
            strict.enroll(self.svc, digest(A))
        self.svc.isolate(out=quiet)
        if automatic:
            st, guard = state.read()
            guard.update(lockdown=True, reasons=["fixture"], reason_codes=["core"])
            state.commit(st, guard)
        self.anchor = self.pf.anchor_text

    def retained(self, automatic=True):
        st, guard, grant = state.read_with_grant()
        self.assertTrue(st["claude_block"] and st["killswitch"])
        self.assertEqual(guard["lockdown"], automatic)
        self.assertIsNone(grant)
        self.assertEqual(self.pf.anchor_text, self.anchor)

    def test_verify_does_not_count_another_allowlisted_exit_as_the_target(self):
        strict.enroll(self.svc, digest(A))
        initial = state.read_with_grant()
        for ordinary, client in ((A, A), (B, B), (A, B), (B, A), (A, None), (None, A)):
            self.p.egress_ip, self.p.claude_ip = ordinary, client
            lines = []
            matched = ordinary == client == A
            self.assertEqual(self.svc.verify(out=lines.append), matched)
            self.assertEqual([s[:1] for s in lines if "两次抽查均匹配指定出口" in s],
                             ["✅" if matched else "❌"])
            self.assertEqual(state.read_with_grant(), initial)

    def test_verify_rechecks_registration_after_physical_control(self):
        strict.enroll(self.svc, digest(A))
        before = self.svc._verify_physical

        def changed(*args):
            before(*args)
            util.write_text(str(self.bound), digest(A) + "\n", mode=0o600)

        with patch.object(self.svc, "_verify_physical", side_effect=changed):
            self.assertFalse(self.svc.verify(out=quiet))
        self.assertTrue(self.svc.verify(out=quiet))
        self.bound.unlink()
        self.target.unlink()
        self.assertFalse(self.svc.verify(out=quiet))
        self.assertTrue(state.read()[0]["killswitch"])

    def test_another_allowed_address_cannot_release_either_leg(self):
        self.lock()
        for ordinary, client in ((B, B), (A, B), (B, A)):
            self.p.egress_ip, self.p.claude_ip = ordinary, client
            with patch.object(self.svc, "apply_rules", wraps=self.svc.apply_rules) as apply:
                with self.assertRaises(UserError):
                    self.svc.release(out=quiet)
                apply.assert_not_called()
            self.retained()
        self.assertTrue(state.read()[1]["manual_required"])
        self.p.egress_ip = self.p.claude_ip = A
        self.assertFalse(self.svc.try_boot_release(*state.read()))
        self.svc.release(out=quiet)
        st, guard, grant = state.read_with_grant()
        self.assertFalse(st["claude_block"] or guard["lockdown"] or grant)

    def test_boot_cannot_release_on_another_whitelisted_address(self):
        self.lock()
        self.p.egress_ip = self.p.claude_ip = B
        self.assertFalse(self.svc.try_boot_release(*state.read()))
        self.retained()

    def test_both_markers_lost_after_enrollment_before_isolation(self):
        strict.enroll(self.svc, digest(A))
        self.target.unlink()
        self.bound.unlink()
        self.lock(enrolled=False)
        with self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.retained()

    def test_administrative_migration_remembers_the_requirement(self):
        from netguard import cli
        util.write_text(str(self.target), digest(A) + "\n", mode=0o600)
        with util.StateLock(), patch("builtins.print"):
            self.assertEqual(cli._init_config(), 0)
        self.assertIs(state.read()[0]["target_enrolled"], True)
        self.target.unlink()
        self.bound.unlink()
        self.lock(enrolled=False)
        with self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.retained()

    def test_damaged_first_registration_only_refuses_release(self):
        from netguard import cli
        util.write_text(str(self.bound), "malformed\n", mode=0o600)
        with util.StateLock(), patch("builtins.print"):
            self.assertEqual(cli._init_config(), 0)
        current, _ = state.read()
        self.assertTrue(current["release_requires_target"])
        self.assertNotIn("target_enrolled", current)
        self.lock(enrolled=False)
        with self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.retained()

    def test_enrollment_while_isolated_stays_required_after_loss(self):
        self.lock(enrolled=False)
        strict.enroll(self.svc, digest(A))
        self.target.unlink()
        self.bound.unlink()
        self.assertFalse(self.svc.try_boot_release(*state.read()))
        self.retained()

    def test_manual_lock_cannot_be_cleared_by_the_automatic_gate(self):
        self.lock()
        st, guard = state.read()
        guard["manual_required"] = True
        state.commit(st, guard)
        self.assertFalse(self.svc.try_boot_release(*state.read()))
        self.retained()

    def test_reference_only_exit_cannot_substitute_for_registered_target(self):
        self.svc.cfg["exit_check"] = "claude"
        config.save(self.svc.cfg)
        self.svc.reload_config()
        self.lock()
        for ordinary in (None, B):
            self.p.egress_ip = ordinary
            with self.assertRaises(UserError):
                self.svc.release(out=quiet)
            self.retained()
        self.p.egress_ip = A
        self.svc.release(out=quiet)
        self.assertFalse(state.read()[0]["claude_block"])

    def test_older_registration_is_remembered_when_isolation_starts(self):
        for marker in (self.target, self.bound):
            util.write_text(str(marker), digest(A) + "\n", mode=0o600)
        self.lock(enrolled=False)
        self.target.unlink()
        self.bound.unlink()
        with self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.retained()

    def test_explicit_enable_recognizes_an_existing_valid_private_pair(self):
        for marker in (self.target, self.bound):
            util.write_text(str(marker), digest(A) + "\n", mode=0o600)
        self.assertNotIn("target_enrolled", state.read()[0])
        self.svc.enable(out=quiet)
        st, _ = state.read()
        self.assertIs(st["target_enrolled"], True)
        self.assertIs(st["release_requires_target"], True)

    def test_one_marker_or_disagreement_denies_unisolate(self):
        self.lock(automatic=False)
        self.target.unlink()
        for other in (None, B):
            if other:
                util.write_text(str(self.target), digest(other) + "\n", mode=0o600)
            with self.assertRaises(UserError):
                self.svc.unisolate(out=quiet)
            self.retained(False)
        util.write_text(str(self.target), digest(A) + "\n", mode=0o600)
        self.svc.unisolate(out=quiet)
        self.assertFalse(state.read()[0]["claude_block"])

    def test_missing_observation_stamp_denies_even_with_both_addresses(self):
        self.lock()
        observe = self.svc.observe

        def without_stamp(*args, **kwargs):
            findings, obs = observe(*args, **kwargs)
            obs.pop("enrollment_stamp", None)
            return findings, obs

        with patch.object(self.svc, "observe", side_effect=without_stamp), self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.retained()

    def test_same_target_replaced_after_sample_never_touches_base(self):
        self.lock()
        observe = self.svc.observe

        def replace(*args, **kwargs):
            result = observe(*args, **kwargs)
            util.write_text(str(self.target), digest(A) + "\n", mode=0o600)
            return result

        with patch.object(self.svc, "observe", side_effect=replace), \
                patch.object(self.svc, "apply_rules", wraps=self.svc.apply_rules) as apply:
            with self.assertRaises(UserError):
                self.svc.release(out=quiet)
            apply.assert_not_called()
        self.retained()

    def test_post_load_replacement_restores_isolation(self):
        self.lock()
        apply = self.svc.apply_rules
        changes = []

        def replace(gid, candidate):
            result = apply(gid, candidate)
            changes.append(candidate["claude_block"])
            if not changes[-1]:
                util.write_text(str(self.bound), digest(A) + "\n", mode=0o600)
            return result

        with patch.object(self.svc, "apply_rules", side_effect=replace), self.assertRaises(UserError):
            self.svc.release(out=quiet)
        self.assertEqual(changes, [False, True])
        self.retained()

    def test_successful_boot_release_needs_new_grant_afterwards(self):
        self.lock()
        self.assertTrue(self.svc.try_boot_release(*state.read()))
        st, guard, grant = state.read_with_grant()
        self.assertFalse(st["claude_block"] or guard["lockdown"] or grant)

    def test_never_enrolled_retains_existing_gate(self):
        self.lock(enrolled=False)
        self.p.egress_ip = self.p.claude_ip = B
        self.svc.release(out=quiet)
        self.assertFalse(state.read()[0]["claude_block"])
