"""Offline observations, with no real process, tunnel, or firewall changes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from netguard import config, paths, policy, probes, util
from netguard.launch_gate import Gate, Refused
from test_direct_mode import enabled


class InFlightIdentity(unittest.TestCase):
    def setUp(self):
        self.service, _, self.p, self.clock, *_ = enabled(self, require_claudeguard=False, exit_check="claude")
        self.p.boot = int(self.clock()) - 200_000_000
        self.p.flclash_ports = lambda *args: [7890]
        self.service.tick()
        self.service.write_status()
        self.assertIsNotNone(self.grant())
        self.clock.advance(5)

    def grant(self):
        return util.read_json(paths.STATE)["flow_grant"]

    def gate(self, code=False):
        return Gate(code, root=Path(paths.STATE).parent, owner=os.getuid(), clock=self.clock,
                    factory=lambda cfg: self.p)

    def test_full_tick_rejects_replacement_on_same_tunnel(self):
        def replace(*args, **kwargs):
            self.p.cores[0]["pid"] += 1
            return self.p.claude_ip

        with mock.patch.object(self.p, "claude_egress", side_effect=replace):
            self.service.tick()
        self.assertIsNone(self.grant())
        self.assertNotEqual(self.service.write_status()["phase"], "protected")
        with self.assertRaises(Refused):
            self.gate()

    def test_same_pid_different_start_and_config_changes_are_detected(self):
        for case in ("start", "profile_stamp", "source", "path", "ports", "mixed_port", "mtime", "mode"):
            with self.subTest(case=case):
                profile = self.p.flclash_config()
                original_start = self.p.cores[0]["start"]

                def replace(*args, **kwargs):
                    if case == "start":
                        self.p.cores[0]["start"] = (original_start[0], original_start[1] + 1)
                    else:
                        profile[case] = {"mtime": 42, "ports": [8103], "mixed_port": 8103}.get(case, "changed")
                    return self.p.claude_ip

                with mock.patch.object(self.p, "flclash_config", return_value=profile), \
                        mock.patch.object(self.p, "claude_egress", side_effect=replace):
                    findings, obs = self.service.observe(self.service.read_state())
                self.assertIn("core", [f["key"] for f in findings])
                self.assertTrue(obs["path_changed"])
                self.assertFalse(policy.verified(obs, self.clock()))
                self.assertFalse(obs["claude_egress_ok"])
                self.assertIsNone(obs["claude_egress"])
                self.p.cores[0]["start"] = original_start

    def test_missing_process_start_cannot_issue_or_renew_grant(self):
        self.p.cores[0]["start"] = None
        self.service.tick()
        self.assertIsNone(self.grant())

    def test_unrelated_profile_counters_ignored(self):
        profile = self.p.flclash_config()
        with mock.patch.object(self.p, "flclash_config", return_value=profile):
            who = self.service.inspector().identity()
            profile.update(rx_bytes=34390, last_update=100)
            self.assertEqual(self.service.inspector().identity(), who)

    def test_wrong_ip_remains_decisive_even_if_core_also_changes(self):
        def replace(*args, **kwargs):
            self.p.cores[0]["pid"] += 1
            return "192.0.2.71"

        with mock.patch.object(self.p, "claude_egress", side_effect=replace):
            self.service.tick()
        guard = self.service.read_guard()
        self.assertTrue(guard["lockdown"])
        self.assertIn("egress_claude", guard["reason_codes"])
        self.assertIsNone(self.grant())

    def test_recovered_route_does_not_mask_interrupted_sample(self):
        with mock.patch.object(self.p, "route_interface", side_effect=[self.p.tun, "en0", self.p.tun]), \
                mock.patch.object(self.p, "claude_egress", side_effect=AssertionError("unsafe trace")):
            findings, obs = self.service.observe(self.service.read_state())
        self.assertIn("tun", [item["key"] for item in findings])
        self.assertTrue(obs["path_changed"])
        self.assertFalse(policy.verified(obs, self.clock()))

    def test_tun_replaced_during_ordinary_egress(self):
        def replace(*args, **kwargs):
            self.p.tun_id = "next-tun"
            return self.p.egress_ip

        with mock.patch.object(self.p, "egress", side_effect=replace):
            findings, obs = self.service.observe(self.service.read_state())
        self.assertIn("tun", [item["key"] for item in findings])
        self.assertTrue(obs["path_changed"])
        self.assertFalse(policy.verified(obs, self.clock()))

    def test_path_recheck_invalidates_sample_after_inspection(self):
        findings, obs = self.service.observe(self.service.read_state())
        self.assertFalse(findings)
        self.assertEqual(self.service.inspector().confirm_path(obs), [])
        self.p.cores[0]["pid"] += 1
        self.assertTrue(self.service.inspector().confirm_path(obs))
        self.assertFalse(policy.verified(obs, self.clock()))

    def test_proxy_replacement_before_publication_cannot_get_a_grant(self):
        original = self.service.observe

        def replace_after_observation(*args, **kwargs):
            result = original(*args, **kwargs)
            self.p.cores[0]["pid"] += 1
            return result

        with mock.patch.object(self.service, "observe", side_effect=replace_after_observation):
            self.service.tick()
        self.assertIsNone(self.grant())
        self.assertNotEqual(self.service.write_status()["phase"], "protected")

    def test_both_launchers_reject_reused_tun_and_replaced_core(self):
        for code in (False, True):
            gate = self.gate(code)
            with mock.patch.object(self.p, "tun_id", "another"), self.assertRaises(Refused):
                gate.refresh()
            with mock.patch.dict(self.p.cores[0], {"pid": 615}), self.assertRaises(Refused):
                gate.refresh()
            with mock.patch.dict(self.p.cores[0], {"start": (1700000000, 180)}), self.assertRaises(Refused):
                gate.refresh()

    def test_user_gate_can_recheck_daemon_identity_with_short_process_record(self):
        start = self.p.cores[0]["start"]
        row = subprocess.CompletedProcess([], 0, time.asctime(time.gmtime(start[0])) + "\n")
        with mock.patch.dict(self.p.cores[0], {"start": None}), mock.patch.object(util, "run", return_value=row):
            self.gate().refresh()
            row.stdout = time.asctime(time.gmtime(start[0] + 1)) + "\n"
            with self.assertRaises(Refused):
                self.gate()

    def test_old_grant_without_instance_proof_requires_new_tick(self):
        snapshot = util.read_json(paths.STATE)
        del snapshot["guard"]["observations"]["tun_binding"]
        util.write_json(paths.STATE, snapshot)
        with self.assertRaises(Refused):
            self.gate()
        self.service.tick()
        self.service.write_status()
        self.gate()


class ProbeIdentity(unittest.TestCase):
    def setUp(self):
        self.p = probes.Probes(config.validate({}), runner=mock.Mock(side_effect=AssertionError("no subprocess")))

    def test_tun_identity_excludes_unrelated_addresses_and_detects_reuse(self):
        info = {"flags": {"UP"}, "inet": ["198.18.0.1"], "inet6": ["fe80::2"]}
        self.p.interfaces = lambda: {"utun5": info}
        with mock.patch.object(probes.socket, "if_nametoindex", return_value=12) as index:
            first = self.p.tun_binding("utun5")
            self.assertTrue(first)
            info["inet6"] = ["fe80::3"]
            self.assertEqual(first, self.p.tun_binding("utun5"))
            info["inet"] = ["198.18.0.2"]
            self.assertNotEqual(first, self.p.tun_binding("utun5"))
            info["inet"] = ["198.18.0.1"]
            index.return_value = 13
            self.assertNotEqual(first, self.p.tun_binding("utun5"))
            index.side_effect = [12, 13]
            self.assertIsNone(self.p.tun_binding("utun5"))
            index.side_effect = OSError("removed")
            self.assertIsNone(self.p.tun_binding("utun5"))

    def test_same_mtime_and_size_profile_replacement_is_visible(self):
        with tempfile.TemporaryDirectory() as home:
            self.p.user_home = lambda: home
            path = Path(home) / "Library/Application Support/com.follow.clash/config.yaml"
            path.parent.mkdir(parents=True)
            path.write_text("mode: global\nmixed-port: 9001\n")
            original = self.p.flclash_config()
            candidate = path.with_suffix(".new")
            candidate.write_text("mode: global\nmixed-port: 9002\n")
            os.utime(candidate, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns))
            candidate.replace(path)
            changed = self.p.flclash_config()
            self.assertEqual(original["mtime"], changed["mtime"])
            self.assertNotEqual(original["profile_stamp"], changed["profile_stamp"])
            self.assertNotIn("mixed-port", json.dumps(changed))

    def test_moving_profile_during_read_cannot_fall_back_to_preferences(self):
        with tempfile.TemporaryDirectory() as home:
            self.p.user_home = lambda: home
            path = Path(home) / "Library/Application Support/com.follow.clash/config.yaml"
            path.parent.mkdir(parents=True)
            path.write_text("mode: global\n")
            patch = json.dumps({"patchClashConfig": {"mode": "global"}})
            path.with_name("shared_preferences.json").write_text(json.dumps({"flutter.config": patch}))
            with mock.patch.object(self.p, "_profile_stamp", side_effect=["before", "after"]):
                current = self.p.flclash_config()
            self.assertTrue(current["unstable"])
            self.assertIsNone(current["mode"])

    def test_preferences_bind_proxy_patch_without_ui_state(self):
        with tempfile.TemporaryDirectory() as home:
            self.p.user_home = lambda: home
            path = Path(home) / "Library/Application Support/com.follow.clash/shared_preferences.json"
            path.parent.mkdir(parents=True)

            def write(port, theme):
                patch = json.dumps({"patchClashConfig": {"mode": "global", "mixed-port": port}})
                path.write_text(json.dumps({"flutter.config": patch, "theme": theme}))
                return self.p.flclash_config()["profile_stamp"]

            first = write(9001, "light")
            self.assertEqual(write(9001, "dark"), first)
            self.assertNotEqual(write(9002, "dark"), first)
