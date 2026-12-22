"""Fixture-only tests. No real launch, network access, signals or pf calls."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import unittest
from unittest import mock

from flow_fixture import fixed_service
from netguard import cli, config, launcher, paths, policy, state, tunnel, util
from netguard.launch_gate import Gate, Rechecking, Refused, port_for, started
from netguard.probes import Probes

FIXTURE_HOME = str(Path("/") / "Users" / "fixture")
DESKTOP_CONFLICTS = (
    FIXTURE_HOME + "/Applications/Claude.app/Contents/MacOS/Claude",
    "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
    FIXTURE_HOME + "/Library/Caches/com.anthropic.claudefordesktop.ShipIt/ShipIt",
    FIXTURE_HOME + "/Library/Application Support/Claude/claude-code/bin/claude",
    "/Volumes/Fixture/Claude.app/Contents/MacOS/Claude",
    "/private/tmp/Fixture.app/Contents/MacOS/Claude",
    "/private/tmp/Fixture.app/Contents/MacOS/Claude Helper (Renderer)",
)


class LaunchGate(unittest.TestCase):
    def setUp(self):
        self.s, _, self.p, self.now, *_ = fixed_service(self)
        self.p.cores[0]["start"] = (int(self.now()) - 150, 123456)
        self.p.boot = int(self.now()) - 300
        self.p.flclash_ports = lambda profile, keys: [7890]
        self.s.tick()
        self.assertEqual(self.s.write_status()["phase"], "protected")
        self.root = Path(paths.STATE).parent
        self.gate = self.make()

    def make(self, code=True):
        return Gate(code, root=self.root, owner=os.getuid(), clock=self.now, factory=lambda _: self.p)

    def test_valid_for_new_and_renewed_checks(self):
        self.assertEqual((self.gate.pid, self.gate.port), (50, 7890))
        original = self.gate.last_verified
        self.now.advance(12)
        self.s.tick()
        self.s.write_status()
        self.gate.refresh()
        self.assertGreater(self.gate.last_verified, original)

    def test_fresh_green_status_cannot_override_newer_lock(self):
        self.p.claude_ip = "192.0.2.53"
        self.s.tick()
        self.assertEqual(util.read_json(paths.STATUS)["phase"], "protected")
        with self.assertRaises(Refused):
            self.gate.verify()

    def test_new_state_requires_new_grant(self):
        snapshot, guard = state.read()
        state.commit(snapshot, guard)
        with self.assertRaises(Refused) as exc:
            self.make(False)
        self.assertNotIsInstance(exc.exception, Rechecking)

    def test_route_resampling_never_authorizes_a_connection(self):
        self.s._path_changed = True
        observe = self.s.observe

        def during(*args):
            self.assertIsNone(util.read_json(paths.STATE)["flow_grant"])
            with self.assertRaises(Rechecking):
                self.make(False)
            with self.assertRaises(Refused) as exc:
                self.gate.verify()
            self.assertNotIsInstance(exc.exception, Rechecking)
            return observe(*args)

        with mock.patch.object(self.s, "observe", side_effect=during) as sampled:
            self.s.tick()
            sampled.assert_called_once()
        self.assertNotIn("resampling", util.read_json(paths.STATE))
        with self.assertRaises(Refused):
            self.make(False)  # Same-second old publication cannot approve the new grant.
        self.s.write_status()
        self.make(False)
        with self.assertRaises(Refused):
            self.gate.verify()

    def test_recheck_marker_cannot_defer_an_unsafe_or_expired_state(self):
        current, guard = state.read()
        for patch in (dict(bad_streak=1), dict(check_error="failed"), dict(last_verified=0),
                      dict(triggers=99), dict(manual_required=True), dict(last_findings=["failed"])):
            state.commit(current, dict(guard, **patch), resampling=True)
            with self.assertRaises(Refused) as exc:
                self.make(False)
            self.assertNotIsInstance(exc.exception, Rechecking)
        state.commit(current, guard, resampling=True)
        self.now.advance(policy.EXIT_TTL)
        with self.assertRaises(Refused) as exc:
            self.make(False)
        self.assertNotIsInstance(exc.exception, Rechecking)
        state.commit(*state.read())
        self.assertNotIn("resampling", util.read_json(paths.STATE))

    def test_desktop_rechecks_signature_and_exit_on_reissue(self):
        with self.as_user() as run, mock.patch.object(launcher, "time") as clock, \
                mock.patch.object(tunnel, "check_exit", side_effect=[Rechecking("wait"), mock.Mock()]) as trace:
            clock.monotonic.return_value = 10
            self.assertEqual(launcher.launch("desktop", []), 0)
            clock.sleep.assert_called_once()
            self.assertEqual(trace.call_count, 2)
            self.assertEqual([c.args[0][0] for c in run.call_args_list],
                             ["/usr/bin/codesign", "/usr/bin/codesign", "/usr/bin/open"])

    def test_wait_stops_on_refusal_or_timeout_before_any_launch(self):
        for reason in (Refused("lock"), Rechecking("pending")):
            with self.as_user() as run, mock.patch.object(launcher, "time") as clock:
                launcher.Gate.side_effect = [Rechecking("wait"), reason]
                clock.monotonic.side_effect = [10, 10, 14]
                with self.assertRaises(Refused) as exc:
                    launcher.launch("desktop", [])
                self.assertIs(exc.exception, reason)
                clock.sleep.assert_called_once()
                run.assert_not_called()

    def test_expiry_clock_reversal_and_resume(self):
        self.now.advance(policy.EXIT_TTL)
        with self.assertRaises(Refused):
            self.gate.verify()
        self.now.advance(-policy.EXIT_TTL - 1)
        with self.assertRaises(Refused):
            self.gate.verify()
        self.now.advance(1)
        self.p.wake = int(self.now())
        with self.assertRaises(Refused):
            self.gate.refresh()
        self.p.boot = int(self.now())
        with self.assertRaises(Refused):
            self.make(False)

    def test_full_read_must_finish_with_a_fresh_grant_on_consistent_clocks(self):
        original = self.gate._still_current
        for age, wall, mono in ((29, 1, 1), (1, -.25, 0), (1, 1, 0), (1, 0, 1)):
            self.now.advance(age)

            def late(*args):
                original(*args)
                self.now.advance(wall)

            try:
                with self.subTest(age=age, wall=wall, mono=mono), \
                        mock.patch.object(self.gate, "_still_current", side_effect=late), \
                        mock.patch("netguard.launch_gate.time.monotonic", side_effect=[10, 10 + mono]):
                    with self.assertRaisesRegex(Refused, "读取期间"):
                        self.gate.verify()
            finally:
                self.now.advance(-age - wall)
        self.gate.verify()

    def test_changed_directory_is_denied_even_with_the_same_files(self):
        self.gate.directory = (self.root.stat().st_dev, -1)
        with self.assertRaisesRegex(Refused, "目录"):
            self.gate.verify()

    def test_invalid_and_replaced_config(self):
        config.save(self.s.cfg)
        with self.assertRaises(Refused):
            self.make()
        with self.assertRaises(Refused):
            self.gate.refresh()
        config.save(dict(self.s.cfg, whitelist=[]))
        with self.assertRaises(Refused):
            self.gate.verify()

    def test_stale_heartbeat_or_incomplete_pf(self):
        status = util.read_json(paths.STATUS)
        for k, v in (("phase", "degraded"), ("updated_at", self.now() - 31), ("status_version", 1),
                     ("killswitch_complete", False), ("pending", {}), ("claude_block", True)):
            util.write_json(paths.STATUS, dict(status, **{k: v}))
            with self.subTest(k=k), self.assertRaises(Refused):
                self.gate.verify()

    def test_damaged_snapshot(self):
        saved = util.read_json(paths.STATE)
        for key, value in (("flow_grant", None), ("pending", {}), ("guard", {}), ("claude_block", True)):
            util.write_json(paths.STATE, dict(saved, **{key: value}))
            with self.subTest(key=key), self.assertRaises((Refused, state.SnapshotError)):
                self.gate.verify()

    def test_insecure_permissions_and_symlink(self):
        for path in (self.root, Path(paths.STATUS), Path(paths.STATE), Path(paths.CONFIG)):
            mode = path.stat().st_mode
            path.chmod(mode | 0o020)
            with self.subTest(path=path.name), self.assertRaises(Refused):
                self.make()
            path.chmod(mode)
        path = Path(paths.STATE)
        other = path.rename(self.root / "other")
        path.symlink_to(other)
        with self.assertRaises(OSError):
            self.gate.verify()

    def test_live_conditions(self):
        for key, value in (("mode", "rule"), ("tun", None), ("tun", "utun6"), ("route", "en0"),
                           ("cores", []), ("cores", self.p.cores * 2)):
            with self.subTest(key=key), mock.patch.object(self.p, key, value), self.assertRaises(Refused):
                self.gate.refresh()
        for key, value in (("start", (1, 12)), ("pid", 91), ("privileged", False), ("uid", 501),
                           ("comm", "unrelated")):
            with self.subTest(key=key), mock.patch.dict(self.p.cores[0], {key: value}), self.assertRaises(Refused):
                self.gate.refresh()

    def test_changed_or_missing_mixed_port(self):
        for ports in ([], None, [0], [7891], [True], [65536], ["7890"], [7890, 7891]):
            self.p.flclash_ports = lambda *_: ports
            with self.subTest(ports=ports), self.assertRaises(Refused):
                self.gate.refresh()
        with self.assertRaises(Refused):
            self.make(False)

    def test_mixed_is_not_socks(self):
        p = Probes(self.s.cfg)
        path = self.root / "test.yaml"
        profile = dict(source="config.yaml", client="FlClash", path=str(path))
        for yaml in ("socks-port: 7890", "mixed-port: 0", "mixed-port: 3210\nmixed-port: 3120"):
            path.write_text(yaml)
            with self.assertRaises(Refused):
                port_for(p, profile)
        path.write_text("socks-port: 7890\nmixed-port: 3128\n")
        self.assertEqual(port_for(p, profile), 3128)
        self.assertEqual(port_for(p, dict(client="Clash Verge", mixed_port=3128)), 3128)

    def test_start_time_fallback(self):
        expected = [1800000000, 234]
        import time
        row = subprocess.CompletedProcess([], 0, time.asctime(time.gmtime(expected[0])) + "\n")
        with mock.patch.object(util, "run", return_value=row):
            self.assertTrue(started({"pid": 50}, expected))
            self.assertFalse(started({"pid": 50}, [1800000001, 234]))
            self.assertFalse(started({"pid": 50}, None))

    def test_keep_required_guard(self):
        config.save(dict(self.s.cfg, require_claudeguard=True))
        with self.assertRaisesRegex(Refused, "ClaudeGuard"):
            self.make()

    def test_code_argv_no_shell(self):
        with mock.patch.object(launcher, "main", return_value=0) as command:
            self.assertEqual(cli.main(["launch", "code", "--", "-p", "a b $var"]), 0)
            command.assert_called_once_with("code", ["-p", "a b $var"])

    @contextlib.contextmanager
    def as_user(self):
        self.bundle = self.root / "Claude.app"
        self.helper = self.bundle / "Contents/Frameworks/Claude Helper.app"
        for app in (self.bundle, self.helper):
            contents = app / "Contents"
            (contents / "MacOS").mkdir(parents=True, exist_ok=True)
            (contents / "Info.plist").write_bytes(b"fixture")
            (contents / "MacOS" / app.stem).write_bytes(b"fixture")
        with mock.patch.object(os, "getuid", return_value=501), mock.patch.object(os, "geteuid", return_value=501), \
                mock.patch.object(launcher.control, "console_uid", return_value=501), \
                mock.patch.object(self.p, "user_home", return_value=FIXTURE_HOME, create=True), \
                mock.patch.object(launcher.probes, "find_claude_apps", return_value=[]), \
                mock.patch.object(launcher, "Gate", return_value=self.gate), \
                mock.patch.object(launcher, "executable", return_value=self.bundle), \
                mock.patch.object(util, "run") as run, contextlib.redirect_stdout(io.StringIO()):
            run.return_value.returncode = 0
            self.p.procs = [{"uid": 501, "comm": "/bin/sh"}]
            yield run

    def test_desktop_only_after_signature_and_policy(self):
        with self.as_user() as run, mock.patch.object(tunnel, "check_exit") as trace:
            self.assertEqual(launcher.launch("desktop", []), 0)
            trace.assert_called_once_with(self.gate)
            trace.return_value.assert_called_once_with(self.gate, check_image=mock.ANY)
            self.assertEqual(run.call_args_list[-1].args[0][-2:],
                             ["--args", "--proxy-server=http://127.0.0.1:7890"])
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["/usr/bin/codesign", "/usr/bin/open"])
            self.assertIn("com.anthropic.claudefordesktop", run.call_args_list[0].args[0][3])
            run.reset_mock()
            run.return_value.returncode = 1
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            self.assertEqual(run.call_count, 1)

    def test_desktop_never_falls_back_on_failed_proxy_trace(self):
        with self.as_user() as run, mock.patch.object(tunnel, "check_exit", side_effect=Refused("peer")):
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            self.assertEqual(run.call_count, 1)

    def test_desktop_late_final_check_or_unknown_target_never_opens(self):
        with self.as_user() as run, mock.patch.object(tunnel, "check_exit") as trace:
            trace.return_value.side_effect = Refused("expired")
            with self.assertRaisesRegex(Refused, "expired"):
                launcher.launch("desktop", [])
            with self.assertRaises(Refused):
                launcher.launch("other", [])
            trace.return_value.assert_called_once_with(self.gate, check_image=mock.ANY)
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["/usr/bin/codesign"])

    def test_lock_while_verifying_signature(self):
        def lock(*args, **kw):
            state.commit(*state.read())
            return subprocess.CompletedProcess([], 0)
        with self.as_user() as run:
            run.side_effect = lock
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            self.assertEqual(run.call_count, 1)

    def test_in_place_update_during_codesign_never_probes_or_opens(self):
        with self.as_user() as run, mock.patch.object(tunnel, "check_exit") as trace:
            def changed(*args, **kw):
                (self.bundle / "Contents/MacOS/Claude").write_bytes(b"new main")
                return subprocess.CompletedProcess([], 0)
            run.side_effect = changed
            with self.assertRaisesRegex(Refused, "签名检查期间"):
                launcher.launch("desktop", [])
            self.assertEqual(run.call_count, 1)
            trace.assert_not_called()

    def test_helper_plist_or_main_changed_at_dispatch_never_opens(self):
        for part in ("Contents/Info.plist", "Contents/MacOS/Claude",
                     "Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"):
            with self.subTest(part=part), self.as_user() as run, mock.patch.object(tunnel, "check_exit") as trace:
                def late(current, *, check_image):
                    (self.bundle / part).write_bytes(b"new version")
                    check_image()
                trace.return_value.side_effect = late
                with self.assertRaisesRegex(Refused, "核验期间"):
                    launcher.launch("desktop", [])
                self.assertEqual([c.args[0][0] for c in run.call_args_list], ["/usr/bin/codesign"])

    def test_missing_helper_or_symlink_is_not_an_image_stamp(self):
        with self.as_user() as run:
            stub = self.helper / "Contents/MacOS/Claude Helper"
            stub.unlink()
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            stub.symlink_to(self.bundle / "Contents/MacOS/Claude")
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            run.assert_not_called()

    def test_code_replacement_after_relay_setup_is_refused(self):
        with self.as_user() as run, mock.patch.object(os, "access", return_value=True), \
                mock.patch.object(tunnel, "check_exit") as trace:
            path = self.root / "fixture-cli"
            path.write_bytes(b"fixture")
            launcher.executable.return_value = path
            trace.return_value.side_effect = lambda current, *, check_image: check_image()
            _, final = launcher.prepare(self.gate, True)
            replacement = self.root / "updated"
            replacement.write_bytes(b"fixture")
            replacement.replace(path)
            with self.assertRaisesRegex(Refused, "核验期间"):
                final(self.gate)
            self.assertEqual(run.call_count, 1)

    def test_existing_desktop_refused(self):
        with self.as_user() as run:
            self.p.procs = [{"uid": 501, "comm": "/Applications/Claude.app/Contents/MacOS/Claude"}]
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            run.assert_not_called()

    def test_foreign_entry_points_veto_desktop_without_authorizing_code(self):
        for path in DESKTOP_CONFLICTS:
            with self.subTest(path=path), self.as_user() as run:
                self.p.procs = [{"uid": 501, "path": path, "comm": "/bin/sh"}]
                self.assertFalse(launcher.desktop_running(self.gate))
                with self.assertRaises(Refused):
                    launcher.launch("desktop", [])
                run.assert_not_called()

    def test_new_conflict_after_slow_checks_prevents_open(self):
        for path in DESKTOP_CONFLICTS:
            with self.subTest(path=path), self.as_user() as run, \
                    mock.patch.object(tunnel, "check_exit") as trace:
                trace.side_effect = lambda gate: self.p.procs.append({"uid": 501, "comm": path})
                with self.assertRaises(Refused):
                    launcher.launch("desktop", [])
                self.assertEqual([c.args[0][0] for c in run.call_args_list], ["/usr/bin/codesign"])

    def test_rediscover_renamed_desktop_before_open(self):
        with self.as_user() as run, mock.patch.object(tunnel, "check_exit"):
            app = FIXTURE_HOME + "/Applications/Fixture.app"
            self.p.procs.append({"uid": 501, "path": app + "/Contents/MacOS/Fixture"})
            launcher.probes.find_claude_apps.side_effect = [[], [app]]
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            self.assertEqual(launcher.probes.find_claude_apps.call_args_list, [mock.call(FIXTURE_HOME)] * 2)
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["/usr/bin/codesign"])

    def test_desktop_veto_does_not_capture_unrelated_processes(self):
        with self.as_user() as run, mock.patch.object(tunnel, "check_exit"):
            self.p.procs.extend({"uid": 502, "path": path} for path in DESKTOP_CONFLICTS)
            self.p.procs.extend({"uid": 501, "path": path} for path in (
                "/opt/homebrew/bin/claude", "/Applications/ClaudeGuard.app/Contents/MacOS/ClaudeGuard",
                "/Applications/Fixture.app/Contents/MacOS/Claude Helper Tool",
                "/usr/local/bin/Claude", "/Applications/OtherClaude.app/Contents/MacOS/OtherClaude"))
            self.assertEqual(launcher.launch("desktop", []), 0)
            self.assertEqual(run.call_args_list[-1].args[0][0], "/usr/bin/open")

    def test_incomplete_snapshot_or_console_change_never_opens_desktop(self):
        for rows in ([], [None], [{}], [{"uid": 501}], [{"uid": True, "comm": "/bin/sh"}],
                     [{"uid": 501, "path": "", "comm": "/bin/sh"}], [{"uid": 501, "comm": "Claude"}]):
            with self.subTest(rows=rows), self.as_user() as run:
                self.p.procs = rows
                with self.assertRaises(Refused):
                    launcher.launch("desktop", [])
                run.assert_not_called()
        with self.as_user() as run, mock.patch.object(tunnel, "check_exit") as trace:
            trace.side_effect = lambda gate: setattr(self.p, "user", ("other", 502))
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["/usr/bin/codesign"])

    def test_no_admin_or_foreign_session(self):
        with self.as_user() as run:
            for uid in (0, 502):
                with mock.patch.object(os, "geteuid", return_value=uid), self.assertRaises(Refused):
                    launcher.launch("desktop", [])
            run.assert_not_called()

    def test_missing_sandbox_and_full_cleanup_never_fall_back(self):
        with self.as_user() as run, mock.patch.object(os, "access", return_value=False):
            with self.assertRaises(Refused):
                launcher.launch("code", [])
            run.assert_not_called()
        with self.as_user() as run, mock.patch.object(os, "access", return_value=True):
            self.gate.cfg["claude_cleanup"] = "full"
            with self.assertRaises(Refused):
                launcher.launch("code", [])
            run.assert_not_called()


class RelayTests(unittest.TestCase):
    def test_stalled_live_probe_expires_even_if_grant_remains_fresh(self):
        with mock.patch.object(tunnel.socket, "socket"), mock.patch.object(tunnel, "time") as clocks:
            clock = clocks.monotonic
            clocks.time.side_effect = lambda: clock.return_value + 1000
            relay = tunnel.Relay(mock.Mock())
            clock.return_value = 101
            relay.renew()
            clock.return_value = 105
            self.assertTrue(relay.live())
            clock.return_value = 106
            relay.renew()  # reply arrived too late
            self.assertFalse(relay.live())
            relay.renew()
            self.assertFalse(relay.live())
            relay.close()

    def test_late_probe_error_cannot_reopen_the_tunnel(self):
        with mock.patch.object(tunnel.socket, "socket"):
            relay = tunnel.Relay(mock.Mock())
            relay.renew()
            relay.gate.refresh.side_effect = Refused("changed")
            with mock.patch.object(relay.stop, "wait", return_value=False):
                relay.monitor()
            self.assertFalse(relay.live())
            relay.close()

    def test_exact_tcp_peer_across_os_versions(self):
        for name, value in (("process:pid", "core:345"), ("pid", "345")):
            header = "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat " + name
            row = "tcp4 0 0 127.0.0.1.3128 127.0.0.1.48031 ESTABLISHED 0 0 1 2 " + value
            table = header + "\n" + row
            self.assertEqual(tunnel.owner(table, 3128, 48031), 345)
            self.assertIsNone(tunnel.owner(table, 48031, 3128))
            self.assertIsNone(tunnel.owner(table.replace("ESTABLISHED", "CLOSED"), 3128, 48031))
            self.assertIsNone(tunnel.owner(table + "\n" + row, 3128, 48031))
            self.assertIsNone(tunnel.owner(row, 3128, 48031))

    def test_never_send_to_wrong_process(self):
        with mock.patch.object(tunnel.socket, "socket") as sock, \
                mock.patch.object(tunnel, "confirm_peer", side_effect=Refused("unknown")):
            with self.assertRaises(Refused):
                tunnel.connect(mock.Mock(port=7890, pid=50), "api.anthropic.com")
            sock.return_value.connect.assert_called_once_with(("127.0.0.1", 7890))
            sock.return_value.sendall.assert_not_called()
            sock.return_value.close.assert_called_once()

    def test_connect_only(self):
        self.assertEqual(tunnel.target(b"CONNECT API.ANTHROPIC.COM:443 HTTP/1.1"), "api.anthropic.com")
        for line in (b"GET / HTTP/1.1", b"CONNECT api.anthropic.com.evil.test:443 HTTP/1.1",
                     b"CONNECT api.anthropic.com:80 HTTP/1.1", b"CONNECT 127.0.0.1:443 HTTP/1.1",
                     b"CONNECT x@api.anthropic.com:443 HTTP/1.1", b"CONNECT api.anthropic.com:443 HTTP/2"):
            with self.subTest(line=line), self.assertRaises(Refused):
                tunnel.target(line)

    def test_bounded_header_and_no_pipelining(self):
        sock = mock.Mock()
        sock.gettimeout.return_value = 5
        sock.recv.side_effect = [b"CONNECT claude.ai:443 HTTP/1.1\r\n", b"Host: claude.ai\r\n\r\n"]
        self.assertEqual(tunnel.target(tunnel.header(sock)), "claude.ai")
        for data in (b"x" * 8192, b"abc\r\n\r\nsmuggled", b""):
            sock.recv.side_effect = [data]
            with self.assertRaises(Refused):
                tunnel.header(sock)

    def test_environment_and_no_profile_injection(self):
        original = {"All_Proxy": "other", "NO_PROXY": "*", "no_proxy": "localhost", "http_proxy": "other",
                    "DYLD_INSERT_LIBRARIES": "x", "PATH": "kept"}
        env = launcher.environment(9000, original)
        self.assertEqual(original["NO_PROXY"], "*")
        self.assertEqual(env["NO_PROXY"], "")
        self.assertEqual(env["PATH"], "kept")
        self.assertNotIn("All_Proxy", env)
        self.assertNotIn("DYLD_INSERT_LIBRARIES", env)
        self.assertEqual(env["https_proxy"], "http://127.0.0.1:9000")
        self.assertIn('(remote tcp "localhost:9000")', launcher.sandbox(9000)[-1])
        for port in ('1")(allow default)', 0, True, 65536):
            with self.assertRaises(Refused):
                launcher.sandbox(port)
