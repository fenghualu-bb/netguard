"""Offline guard regressions. Only the fake runner, fake clock and private temp files."""
import json
import sys
from pathlib import Path
import unittest
from unittest import mock

from fakes import FakePfctl, make_service
from test_direct_mode import enabled
from netguard import paths, pfrules, policy, state as snapshots, util
from netguard.service import Service, UserError

BAD = "192.0.2.91"
GOOD = "203.0.113.10"


def quiet(*_):
    pass


class FirstObservation(unittest.TestCase):
    def test_slow_legacy_export_cannot_delay_enforcement(self):
        svc, _, probes, clock, kills, _ = make_service(self)
        probes.egress_ip = BAD
        start = clock()
        save = util.write_json
        exports = []

        def slow_copy(path, data, *args, **kwargs):
            if path == paths.GUARD and data.get("lockdown") and not exports:
                exports.append(list(kills))
                clock.advance(7)
            return save(path, data, *args, **kwargs)

        with mock.patch.object(util, "write_json", side_effect=slow_copy):
            svc.tick()
        self.assertEqual(exports, [[start]])
        self.assertEqual(kills, [start])
        self.assertTrue(json.loads(Path(paths.GUARD).read_text())["lockdown"])

    def test_first_process_action_already_has_durable_lock_and_no_grant(self):
        svc, _, probes, _, _, _ = make_service(self)
        probes.egress_ip = BAD
        seen = []

        def observe():
            state, guard, grant = snapshots.read_with_grant()
            seen.append((state["claude_block"], guard["lockdown"], grant, state["rules_fp"]))
            return 3

        svc._killer = observe
        svc.tick()
        self.assertEqual(seen, [(True, True, None, None)])

    def test_failed_primary_write_never_starts_process_action_or_export(self):
        svc, _, _, _, kills, _ = make_service(self)
        state, guard = snapshots.read()
        with mock.patch.object(util, "write_json", side_effect=OSError("no commit")) as save:
            with self.assertRaises(OSError):
                svc._restrict(state, guard)
        self.assertFalse(kills)
        self.assertEqual([call.args[0] for call in save.call_args_list], [paths.STATE])

    def test_restrictive_commit_rejects_open_and_already_verified_states(self):
        make_service(self)
        state, guard = snapshots.read()
        for changes in (dict(claude_block=False), dict(claude_block=1),
                        dict(claude_block=True, rules_fp="old")):
            with self.subTest(changes=changes), mock.patch.object(util, "write_json") as write:
                with self.assertRaises(snapshots.SnapshotError):
                    with snapshots.committed_restriction(dict(state, **changes), guard):
                        self.fail("not restricted")
                write.assert_not_called()

    def test_interrupted_enforcement_preserves_restriction_and_export(self):
        svc, _, probes, _, _, _ = make_service(self)
        probes.egress_ip = BAD
        with mock.patch.object(svc, "kill_claude", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                svc.tick()
        state, guard, grant = snapshots.read_with_grant()
        self.assertTrue(state["claude_block"] and guard["lockdown"] and guard["manual_required"])
        self.assertIsNone(grant)
        self.assertIsNone(state["rules_fp"])
        self.assertEqual(json.loads(Path(paths.GUARD).read_text())["reason_codes"], ["egress"])

    def test_mismatch_is_committed_and_enforced_before_slow_inventory(self):
        svc, _, probes, clock, kills, _ = make_service(self)
        probes.tun = None
        probes.egress_ip = BAD
        probes.cg["fresh"] = False
        start = clock()

        def inventory():
            state, guard, grant = snapshots.read_with_grant()
            self.assertTrue(state["claude_block"] and guard["lockdown"] and guard["manual_required"])
            self.assertIsNone(grant)
            self.assertEqual(guard["observations"]["egress"], BAD)
            self.assertEqual(guard["reason_codes"], ["egress"])
            self.assertEqual(kills, [start])
            clock.advance(20)
            return []

        probes.find_core = inventory
        svc.tick()
        state, guard, grant = snapshots.read_with_grant()
        self.assertEqual(probes.egress_calls, 1)
        self.assertEqual(kills, [start])
        self.assertEqual(guard["triggers"], 1)
        self.assertTrue(state["claude_block"] and guard["lockdown"])
        self.assertIsNone(grant)
        self.assertEqual(set(guard["reason_codes"]), {"egress", "core", "tun", "guard_daemon"})

    def test_failed_inventory_does_not_lose_the_first_mismatch(self):
        svc, _, probes, _, kills, _ = make_service(self)
        probes.tun = None
        probes.egress_ip = BAD
        with mock.patch.object(probes, "find_core", side_effect=OSError("inventory unavailable")):
            with self.assertRaises(OSError) as failed:
                svc.tick()
            svc._record_failure(failed.exception)
        state, guard, grant = snapshots.read_with_grant()
        self.assertTrue(state["claude_block"] and guard["lockdown"] and guard["manual_required"])
        self.assertIn("egress", guard["reason_codes"])
        self.assertEqual(len(kills), 1)
        self.assertIsNone(grant)

    def test_with_tun_no_claude_probe_after_isolation_and_no_duplicate_trigger(self):
        svc, _, probes, _, kills, _ = make_service(self)
        probes.egress_ip = BAD
        with mock.patch.object(probes, "claude_egress", side_effect=AssertionError("already isolated")):
            guard = svc.tick()
            self.assertTrue(guard["lockdown"])
            self.assertIn("claudeguard", guard["observations"])
            self.assertIsNone(guard["observations"]["claude_egress"])
            self.assertEqual(guard["observations"]["egress"], BAD)
            self.assertEqual(probes.egress_calls, 1)
            self.assertEqual(svc.tick()["triggers"], 1)
        self.assertEqual(len(kills), 1)

    def test_matching_missing_or_informational_sample_cannot_trigger_a_veto(self):
        for check, ip in (("both", GOOD), ("both", None), ("claude", BAD)):
            with self.subTest(check=check, ip=ip):
                svc, _, probes, _, kills, _ = make_service(self, exit_check=check)
                probes.egress_ip = ip
                guard = svc.tick()
                self.assertIn("claudeguard", guard["observations"])
                self.assertFalse(guard["lockdown"])
                self.assertFalse(kills)
                self.assertIsNone(snapshots.read_with_grant()[2])

    def test_verification_and_enforced_modes_require_complete_observations(self):
        svc, _, probes, _, kills, _ = make_service(self)
        probes.egress_ip = BAD
        state = svc.read_state()
        findings, obs = svc.observe(state, require=True)
        self.assertIn("egress", [item["key"] for item in findings])
        self.assertIn("claudeguard", obs)
        self.assertFalse(kills)
        for inputs, require in ((state, True), (dict(state, killswitch=True), False),
                                (dict(state, claude_block=True), False)):
            with self.assertRaises(ValueError):
                svc.inspector().observe(inputs, require=require, on_mismatch=mock.Mock())


class GuardSafety(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.r, self.clock, self.kills, _ = enabled(
            self, exit_check="claude", require_claudeguard=False,
            require_global_mode=True, claude_cleanup="off")
        self.assertIsInstance(self.pf, FakePfctl)
        self.assertFalse(paths.STATE.startswith("/Library/"))
        self.s.sleep = self.clock.advance
        self.s.tick()

    def tick(self, after=10):
        self.clock.advance(after)
        return self.s.tick()

    def lock(self):
        self.r.claude_ip = BAD
        self.tick()
        self.r.claude_ip = GOOD
        self.assert_locked()

    def assert_locked(self):
        state, guard = snapshots.read()
        self.assertTrue(guard["lockdown"])
        self.assertTrue(state["claude_block"])
        self.assertIn('label "ng_claude"', self.pf.anchor_text)
        self.assertTrue(self.pf.table)

    def test_timeout_has_a_deadline_and_cannot_unlock(self):
        self.r.claude_ip = None
        self.tick(policy.EXIT_TTL - 1)
        self.assertFalse(self.s.read_guard()["lockdown"])
        self.assertEqual(self.s.write_status()["phase"], "unverified")
        self.tick(1)
        self.assert_locked()
        self.assertIn("unverified", self.s.read_guard()["reason_codes"])
        with self.assertRaises(UserError):
            self.s.release(out=quiet)
        for _ in range(60):
            self.tick()
        self.assert_locked()

    def test_recovery_refreshes_the_deadline(self):
        self.r.claude_ip = None
        self.tick(19)
        self.r.claude_ip = GOOD
        self.tick(1)
        self.r.claude_ip = None
        self.tick(20)
        self.assertFalse(self.s.read_guard()["lockdown"])

    def test_first_missing_sample_without_proof_restricts(self):
        self.s.set_guard(False, out=quiet)
        self.s.set_guard(True, out=quiet)
        self.r.claude_ip = None
        self.tick()
        self.assert_locked()

    def test_clock_rollback_cannot_extend_lease(self):
        self.r.claude_ip = None
        self.tick(-60)
        self.assert_locked()

    def test_fast_bad_exit_survives_a_good_next_sample(self):
        self.r.claude_ip = BAD
        self.assertTrue(self.s.fast_egress_due())
        self.r.claude_ip = GOOD
        self.tick(0)
        self.assert_locked()
        self.assertEqual(self.s.read_guard()["reason_codes"], ["egress_claude"])

    def test_fast_upstream_outage_rejects_stale_grant(self):
        self.r.claude_ip = None
        self.assertTrue(self.s.fast_egress_due())
        self.r.claude_ip = GOOD
        self.tick(0)
        self.assert_locked()
        self.assertEqual(self.s.read_guard()["reason_codes"], ["unverified"])
        self.assertIsNone(util.read_json(paths.STATE)["flow_grant"])

    def test_fast_transient_needs_confirmation_but_wrong_exit_locks(self):
        self.r.claude_egress = mock.Mock(side_effect=[None, GOOD, None, BAD])
        self.assertFalse(self.s.fast_egress_due())
        self.clock.advance(4)
        self.assertTrue(self.s.fast_egress_due())
        self.tick(0)
        self.assert_locked()
        self.assertEqual(self.s.read_guard()["reason_codes"], ["egress_claude"])

    def test_unrelated_failures_do_not_accumulate(self):
        self.r.mode = "rule"
        self.tick()
        self.r.mode = "global"
        self.r.cores.append(dict(self.r.cores[0], proxy_client="Clash Verge", pid=333))
        self.assertFalse(self.tick()["lockdown"])
        self.assertTrue(self.tick()["lockdown"])

    def test_bad_exit_during_proxy_outage_cancels_auto_release(self):
        self.r.tun = None
        self.tick()
        self.r.tun = "utun5"
        self.r.claude_ip = BAD
        self.tick()
        self.r.claude_ip = GOOD
        self.tick()
        self.assert_locked()
        self.assertTrue(self.s.read_guard()["manual_required"])
        self.s.release(out=quiet)
        self.assertFalse(self.s.read_state()["claude_block"])

    def test_process_guard_active_before_slow_table_fill(self):
        def resolve(domains):
            self.assertTrue(self.s.read_state()["claude_block"])
            self.assertTrue(self.kills)
            return self.r.fake_ips
        self.r.tun_addresses = resolve
        self.lock()

    def test_load_failure_is_visible_and_repaired_next_tick(self):
        self.pf.fail_load = True
        self.r.claude_ip = BAD
        self.tick()
        self.assertTrue(self.kills)
        self.assertNotIn("ng_claude", self.pf.anchor_text)
        st = self.s.write_status()
        self.assertTrue(st["guard"]["lockdown"])
        self.assertEqual(st["phase"], "degraded")
        self.assertFalse(st["killswitch_complete"])
        self.assertFalse(st["last_event"]["detail"]["isolated"])
        self.pf.fail_load = False
        self.tick()
        self.assert_locked()
        self.assertTrue(self.s.write_status()["killswitch_complete"])

    def test_base_fingerprint_alone_is_not_proof_of_isolation(self):
        normal = self.pf.anchor_text
        self.lock()
        self.pf.anchor_text = normal
        state = self.s.read_state()
        state["rules_fp"] = pfrules.fingerprint(self.pf.rules_output())
        self.s.write_state(state)
        self.assertFalse(self.s.write_status()["integrity"]["mode_match"])
        self.tick()
        self.assert_locked()

    def test_table_mismatch_repaired_without_anchor_reload(self):
        self.lock()
        before = self.pf.anchor_text
        self.pf.table = ["198.18.9.6"]
        self.assertFalse(self.s.write_status()["killswitch_complete"])
        self.tick()
        self.assertEqual(self.pf.table, self.r.fake_ips)
        self.assertEqual(self.pf.anchor_text, before)

    def test_empty_answers_never_clear_a_good_table(self):
        self.lock()
        prior = list(self.pf.table)
        self.r.fake_ips = []
        self.tick(70)
        self.assertEqual(self.pf.table, prior)

    def test_empty_table_cannot_be_reported_complete_or_unlock(self):
        self.r.fake_ips = []
        self.r.claude_ip = BAD
        self.tick()
        self.r.claude_ip = GOOD
        self.assertFalse(self.s.write_status()["killswitch_complete"])
        with self.assertRaises(UserError):
            self.s.release(out=quiet)
        self.r.fake_ips = ["198.18.1.5"]
        self.tick()
        self.assert_locked()

    def test_real_ip_wizard_obeys_all_release_requirements(self):
        self.s.isolate(out=quiet)
        for name, value in (("route", "en0"), ("mode", None), ("tun", None), ("cores", []),
                            ("mode", "rule"), ("egress_ip", None), ("claude_ip", BAD)):
            with self.subTest(name=name, value=value), mock.patch.object(self.r, name, value):
                with self.assertRaises(UserError):
                    self.s.unisolate(out=quiet)
                self.assertTrue(self.s.read_state()["claude_block"])
                self.assertTrue(self.pf.table)
        # The observed route failure invalidated the old public DNS proof.
        with self.assertRaisesRegex(UserError, "主站解析"):
            self.s.unisolate(out=quiet)
        self.tick()
        self.assertTrue(self.s.read_state()["claude_block"])
        self.s.unisolate(out=quiet)
        self.assertFalse(self.s.read_state()["claude_block"])

    def test_read_error_blocks_release(self):
        self.lock()
        with mock.patch.object(self.s.pf, "foreign_permits", side_effect=pfrules.PFError("mock")):
            with self.assertRaises(UserError):
                self.s.release(out=quiet)
        self.assert_locked()

    def test_after_probe_route_change_rolls_back(self):
        self.lock()
        load = self.s.pf.load
        def changed(text):
            load(text)
            if "ng_claude" not in text:
                self.r.route = "en0"
        with mock.patch.object(self.s.pf, "load", side_effect=changed):
            with self.assertRaises(UserError):
                self.s.release(out=quiet)
        self.assert_locked()

    def test_interrupted_commit_restores_kernel_and_preserves_intent(self):
        self.lock()
        save = util.write_json
        def fail_commit(path, data, *args, **kwargs):
            if path == paths.STATE and not data["claude_block"]:
                raise OSError("interrupted write")
            return save(path, data, *args, **kwargs)
        with mock.patch.object(util, "write_json", side_effect=fail_commit):
            with self.assertRaises(UserError):
                self.s.release(out=quiet)
        self.assert_locked()
        self.assertGreater(self.s.enforce_isolation(), 0)

    def test_hard_crash_repaired_by_new_daemon(self):
        self.lock()
        with mock.patch.object(snapshots, "commit", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                self.s.release(out=quiet)
        self.assertTrue(self.s.read_state()["claude_block"])
        self.assertNotIn("ng_claude", self.pf.anchor_text)
        other = Service(cfg=self.s.cfg, probes=self.r, pf=self.s.pf, clock=self.clock,
                        notifier=quiet, killer=lambda: 0)
        other._spawn = lambda fn: fn()
        other.tick()
        self.assert_locked()

    def test_compatibility_export_failure_does_not_split_state(self):
        self.lock()
        save = util.write_json
        def export_failure(path, *args, **kwargs):
            if path == paths.GUARD:
                raise OSError("export failure")
            return save(path, *args, **kwargs)
        with mock.patch.object(util, "write_json", side_effect=export_failure):
            self.s.release(out=quiet)
        self.assertTrue(json.loads(Path(paths.GUARD).read_text())["lockdown"])
        self.assertFalse(self.s.read_guard()["lockdown"])
        self.assertFalse(self.s.read_state()["claude_block"])

    def test_legacy_half_release_repaired_on_startup(self):
        legacy = self.s.read_state()
        Path(paths.STATE).write_text(json.dumps(legacy))
        Path(paths.GUARD).write_text(json.dumps({"lockdown": True, "reason_codes": ["proxy_down"]}))
        self.tick()
        self.assert_locked()
        self.assertTrue(self.s.read_guard()["manual_required"])

    def test_corrupt_state_reports_fault_without_rewriting_firewall(self):
        before = self.pf.anchor_text
        Path(paths.STATE).write_text("{")
        with self.assertRaises(snapshots.SnapshotError):
            self.s.tick()
        self.assertEqual(self.s.write_status()["phase"], "degraded")
        self.assertEqual(self.pf.anchor_text, before)
        self.s.recover(out=quiet)
        self.assertFalse(self.s.read_state()["killswitch"])

    def test_stale_success_not_renewed_by_writing_status(self):
        self.assertEqual(self.s.write_status()["phase"], "protected")
        self.clock.advance(120)
        status = self.s.write_status()
        self.assertEqual(status["phase"], "unverified")
        self.assertEqual(status["updated_at"] - status["guard"]["last_verified"], 120)

    def test_guard_exceptions_invalidate_observations_and_lock_on_expiry(self):
        with mock.patch.object(self.r, "claude_egress", side_effect=RuntimeError("mock")):
            self.s.watch(forever=False)
            status = self.s.write_status()
            self.assertEqual(status["phase"], "degraded")
            self.assertEqual(status["observations"], {})
            self.assertTrue(status["guard"]["check_error"])
            for _ in range(4):
                self.s.watch(forever=False)
        self.assert_locked()
        self.tick()
        self.assertEqual(self.s.write_status()["phase"], "isolated")

    def test_killer_failure_does_not_prevent_rule_install(self):
        with mock.patch.object(self.s, "_killer", side_effect=PermissionError("denied")):
            self.lock()
            status = self.s.write_status()
            self.assertTrue(status["killswitch_complete"])
            self.assertEqual(status["phase"], "degraded")
            self.assertIn("进程", status["guard"]["check_error"])
        self.s.enforce_isolation()
        self.assertEqual(self.s.write_status()["phase"], "isolated")

    def test_proxy_replacement_during_probe_never_removes_isolation(self):
        self.lock()
        before = self.pf.anchor_text
        def replace(*args, **kwargs):
            self.r.cores[0]["pid"] += 1
            return GOOD
        with mock.patch.object(self.r, "claude_egress", side_effect=replace):
            with self.assertRaises(UserError):
                self.s.release(out=quiet)
        self.assertEqual(before, self.pf.anchor_text)
        self.assert_locked()

    def test_proxy_replacement_during_release_restores_isolation(self):
        self.lock()
        load = self.s.pf.load
        def replace(text):
            load(text)
            if "ng_claude" not in text:
                self.r.cores[0]["start"] = (777, 0)
        with mock.patch.object(self.s.pf, "load", side_effect=replace):
            with self.assertRaises(UserError):
                self.s.release(out=quiet)
        self.assert_locked()

    def test_valid_json_with_invalid_state_cannot_touch_rules(self):
        self.lock()
        original = json.loads(Path(paths.STATE).read_text())
        for corrupt in ({}, dict(original, guard={}), dict(original, pending={"prev": {}}),
                        dict(original, direct="false"), dict(original, guard=dict(original["guard"], strikes=[])),
                        dict(original, guard=dict(original["guard"], last_verified="yesterday"))):
            Path(paths.STATE).write_text(json.dumps(corrupt))
            with self.assertRaises(snapshots.SnapshotError):
                self.s.tick()
            self.assertEqual(self.s.write_status()["phase"], "degraded")
            self.assertIn("ng_claude", self.pf.anchor_text)
        Path(paths.STATE).unlink()
        self.assertEqual(self.s.write_status()["phase"], "degraded")

    def test_expired_table_resolution_blocks_unlock_until_refreshed(self):
        self.lock()
        self.r.fake_ips = []
        self.tick(70)
        self.assertTrue(self.pf.table)
        self.assertTrue(self.s.write_status()["integrity"]["resolution_failed"])
        with self.assertRaises(UserError):
            self.s.release(out=quiet)
        self.r.fake_ips = ["198.18.2.4"]
        self.tick()
        self.assertTrue(self.s.write_status()["killswitch_complete"])

    def test_invalid_config_blocks_unlock_and_recovers(self):
        self.lock()
        cfg = Path(paths.CONFIG)
        original = cfg.read_bytes()
        cfg.write_text("{")
        with self.assertRaises(UserError):
            self.s.release(out=quiet)
        self.assertEqual(self.s.write_status()["phase"], "degraded")
        self.assert_locked()
        cfg.write_bytes(original)
        self.s.release(out=quiet)
        self.assertFalse(self.s.read_state()["claude_block"])

    def test_whitelist_change_invalidates_previous_success(self):
        self.assertEqual(self.s.write_status()["phase"], "protected")
        util.write_json(paths.CONFIG, dict(self.s.cfg, whitelist=[BAD]))
        status = self.s.write_status()
        self.assertEqual(status["phase"], "unverified")
        self.assertFalse(status["observations"])
        self.tick()
        self.assert_locked()

    def test_tun_change_cannot_reuse_previous_proof(self):
        self.r.tun = "utun8"
        self.r.claude_ip = None
        self.assertTrue(self.s.fast_egress_due())
        self.tick(1)
        self.assert_locked()

    def test_route_event_interrupts_timer_and_invalidates_proof(self):
        listener = mock.Mock()
        listener.wait.return_value = True
        start = self.clock()
        self.s.watch(forever=False, route_events=listener)
        listener.wait.assert_called_once()
        self.assertEqual(self.clock(), start)
        self.r.claude_ip = None
        self.tick(0)
        self.assert_locked()

    def test_no_global_block_when_direct_mode_fails(self):
        self.r.tun = None
        for _ in range(5):
            self.tick()
            self.assertTrue(self.s.read_state()["direct"])
            self.assertIn('label "ng_direct"', self.pf.anchor_text)
            self.assertNotIn("ng_block_all", self.pf.anchor_text)
            self.assertNotIn("ng_dns", self.pf.anchor_text)
            self.assertFalse(self.s.read_state()["dns_block"])
        self.assertTrue(self.s.read_state()["claude_block"])
        self.r.tun = "utun8"
        self.tick()
        self.assertFalse(self.s.read_state()["claude_block"])
        self.assertNotIn("ng_block_all", self.pf.anchor_text)

    def test_rollback_preserves_previous_policy_and_dynamic_addresses(self):
        before = self.s.read_state()
        self.r.bypass = True
        with mock.patch.object(self.s, "resolve_direct_hosts", return_value={
                "answered": 1, "aux": ["198.51.100.36"], "moved": [], "via": "doh", "at": self.clock()}):
            with self.assertRaises(UserError):
                self.s.enable(out=quiet)
        after = self.s.read_state()
        for field in ("direct", "direct_block", "direct_check", "dns_block", "killswitch"):
            self.assertEqual(before[field], after[field])
        self.assertEqual(sorted(before["direct_block"]), sorted(self.pf.direct))
        self.assertNotIn("ng_block_all", self.pf.anchor_text)


class EnableBothTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "flock checks use macOS semantics")
    def test_interrupted_enable_holds_lock_until_exit_then_watch_removes_rules(self):
        from fakes import make_service
        s, pf, *_ = make_service(self)

        def interrupt(*args, **kwargs):
            self.assertTrue(pf.anchor_text and pf.tokens)
            self.assertFalse(s.read_state()["pending"]["prev"]["killswitch"])
            with self.assertRaises(util.CommandError), util.StateLock(timeout=0):
                self.fail("concurrent writer entered an enable transaction")
            raise SystemExit(73)

        s.post_check = interrupt
        with self.assertRaises(SystemExit):
            s.enable(out=quiet)
        s.tick()
        self.assertIsNone(s.read_state()["pending"])
        self.assertFalse(s.read_state()["killswitch"])
        self.assertFalse(pf.anchor_text)
        self.assertFalse(pf.tokens)

    def test_preflight_checks_claude_even_if_ordinary_is_good(self):
        from fakes import make_service
        s, pf, r, *_ = make_service(self)
        r.claude_ip = BAD
        with self.assertRaises(UserError):
            s.enable(out=quiet)
        self.assertFalse(pf.calls)

    def test_enable_rolls_back_if_claude_changes_during_self_check(self):
        from fakes import make_service
        s, pf, r, *_ = make_service(self)
        r.claude_egress = lambda *args, **kwargs: BAD if pf.anchor_text else GOOD
        with self.assertRaises(UserError):
            s.enable(out=quiet)
        self.assertFalse(s.read_state()["killswitch"])
        self.assertFalse(pf.anchor_text)
        self.assertFalse(pf.tokens)


class RouteNotifications(unittest.TestCase):
    def test_darwin_notifications_and_noise(self):
        import struct
        from netguard import route_events as routes
        def packet(kind, flags=0):
            return struct.pack("=HBB4xI", 12, 5, kind, flags)
        for kind in (1, 2, 3, 12, 13, 14, 18):
            self.assertTrue(routes.relevant(packet(kind)))
        for invalid in (b"", packet(1)[:5], packet(4), packet(1, 0x20000)):
            self.assertFalse(routes.relevant(invalid))

    def test_listener_coalesces_burst_and_falls_back_on_error(self):
        from netguard import route_events as routes
        stream = mock.Mock()
        listener = routes.RouteEvents(stream, clock=lambda: 100)
        stream.recv.side_effect = [bytes([12, 0, 5, 12] + [0] * 8)] * 3 + [BlockingIOError()]
        with mock.patch.object(routes.select, "select", return_value=([stream], [], [])), \
                mock.patch.object(routes.time, "sleep") as sleep, mock.patch.object(util, "log"):
            self.assertTrue(listener.wait(1))
            self.assertFalse(listener.wait(1))
            sleep.assert_called_once_with(1)
            listener.next_allowed = 0
            stream.recv.side_effect = OSError("lost")
            self.assertTrue(listener.wait(1))
            self.assertFalse(listener.wait(1))
            stream.close.assert_called_once()
            self.assertEqual(stream.send.call_count, 0)


@unittest.skipUnless(sys.platform == "darwin", "macOS plutil")
class BootFiles(unittest.TestCase):
    def test_only_replay_committed_mode_and_isolation(self):
        import subprocess
        from fakes import use_temp_root
        root = Path(use_temp_root(self))
        script = (Path(__file__).resolve().parents[1] / "bin/netguard-boot").read_text()
        function = script[script.index("boot_marker() {"):script.index("if marker=$(boot_marker")]
        self.assertNotIn("pfctl", function)
        self.assertNotIn("launchctl", function)
        def marker(data, labels):
            util.write_json(paths.STATE, data)
            Path(paths.ANCHOR_FILE).write_text("\n".join('block label "%s"' % s for s in labels))
            result = subprocess.run(["/bin/sh", "-c", function + 'boot_marker "$1"', "test", str(root)],
                                    check=False, text=True, capture_output=True)
            return result.stdout.strip()
        st = dict(killswitch=True, direct=True, pending=None, claude_block=False)
        self.assertEqual(marker(st, ["ng_direct"]), 'label "ng_direct"')
        self.assertEqual(marker(st, ["ng_block_all"]), "")
        self.assertEqual(marker(st, ["ng_direct", "ng_block_all"]), "")
        self.assertEqual(marker(dict(st, killswitch=False, prev=st), ["ng_direct"]), "")
        self.assertEqual(marker(dict(st, pending={"prev": st}), ["ng_direct"]), "")
        self.assertEqual(marker(dict(st, claude_block=True), ["ng_direct"]), "")
        self.assertEqual(marker(dict(st, claude_block=True), ["ng_direct", "ng_claude"]), 'label "ng_direct"')
        self.assertEqual(marker(dict(st, direct=False), ["ng_block_all"]), 'label "ng_block_all"')


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.r, self.clock, self.kills, _ = enabled(self, claude_cleanup="off")
        self.s.tick()

    def run_enforcer(self, step):
        import threading
        stop = threading.Event()
        calls = []
        def wait(seconds):
            calls.append(seconds)
            if len(calls) == 3:
                stop.set()
            else:
                step(len(calls))
        self.s.enforcer_loop(stop, wait)
        return calls

    def test_stalled_sampler_process_fallback_does_not_modify_rules(self):
        previous = list(self.pf.calls)
        self.clock.advance(policy.EXIT_TTL)
        self.run_enforcer(lambda n: None)
        self.assertEqual(len(self.kills), 3)
        self.assertEqual(self.pf.calls, previous)
        self.s.tick()
        self.run_enforcer(lambda n: None)
        self.assertEqual(len(self.kills), 3)

    def test_disabled_guard_never_enables_stall_fallback(self):
        self.s.set_guard(False, out=quiet)
        self.clock.advance(300)
        self.run_enforcer(lambda n: None)
        self.assertFalse(self.kills)

    def test_corrupt_snapshot_keeps_only_confirmed_isolation(self):
        self.s.isolate(out=quiet)
        self.kills.clear()
        self.run_enforcer(lambda n: Path(paths.STATE).write_text("{"))
        self.assertEqual(len(self.kills), 3)
        self.kills.clear()
        self.run_enforcer(lambda n: None)
        self.assertFalse(self.kills)

    def test_missing_partner_confirmation_never_unlocks(self):
        self.s.isolate(out=quiet)
        for key in ("helper_loaded", "protection_enabled"):
            with self.subTest(key=key), mock.patch.dict(self.r.cg, {key: None}):
                with self.assertRaises(UserError):
                    self.s.unisolate(out=quiet)
                self.assertTrue(self.s.read_state()["claude_block"])

    def test_status_json_expires_with_no_daemon(self):
        from netguard import cli
        import io
        import contextlib
        self.s.write_status()
        self.clock.advance(31)
        out = io.StringIO()
        with mock.patch.object(cli.time, "time", self.clock), contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["status", "--json"]), 0)
        status = json.loads(out.getvalue())
        self.assertEqual(status["phase"], "unverified")
        self.assertFalse(status["observations"])

    def test_route_change_while_sample_in_flight_does_not_renew_success(self):
        def switched(*args, **kwargs):
            self.r.route = "en0"
            return GOOD
        self.clock.advance(30)
        self.r.claude_egress = switched
        self.s.tick()
        self.assertTrue(self.s.read_guard()["lockdown"])

    def test_invalid_config_never_bypasses_required_checks(self):
        from netguard import config
        for key, value in (("bypass_probe_targets", []), ("bypass_probe_targets", ["bad"]),
                           ("require_claudeguard", None), ("require_global_mode", "false"),
                           ("core_names", "FlClash"), ("claude_app_paths", None)):
            with self.subTest(key=key):
                with self.assertRaises(config.ConfigError):
                    config.validate({key: value})

    def test_subnet_and_invalid_addresses_never_reach_pf(self):
        data = json.loads(Path(paths.STATE).read_text())
        before = list(self.pf.calls)
        for addr in ("0.0.0.0/0", "::/0", "not-an-ip", "127.0.0.1", "224.0.0.1"):
            with self.subTest(addr=addr):
                util.write_json(paths.STATE, dict(data, direct_block={addr: self.clock()}))
                with self.assertRaises(snapshots.SnapshotError):
                    self.s.tick()
        self.assertEqual(self.pf.calls, before)

    def test_self_test_does_not_remove_existing_rule_for_probe_address(self):
        canary = self.s.cfg["bypass_probe_targets"][-1]
        self.pf.direct.append(canary)
        self.s.direct_canary()
        self.assertIn(canary, self.pf.direct)

    def test_complete_check_rejects_result_that_aged_out(self):
        def slow():
            self.clock.advance(policy.EXIT_TTL)
            return True
        self.r.dns_ok = slow
        self.assertFalse(self.s.verify(out=quiet))
