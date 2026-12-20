"""Fixture-only tests. No real launch, network access, signals or pf calls."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import unittest
from unittest import mock

from test_direct_mode import enabled
from netguard import cli, config, continuity, launcher, paths, policy, quick, state, tunnel, util
from netguard.launch_gate import Gate, Rechecking, Refused, ReviewPaused, port_for, started
from netguard.probes import Probes


class LaunchGate(unittest.TestCase):
    def setUp(self):
        self.s, _, self.p, self.now, *_ = enabled(self, require_claudeguard=False, exit_check="claude",
                                                 claude_cleanup="off")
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

    def test_cli_exit_racing_a_revocation_must_report_refusal(self):
        for stopped, revoked in ((True, False), (False, True), (False, False)):
            with self.subTest(stopped=stopped, revoked=revoked), \
                    mock.patch.object(launcher.tunnel, "Relay") as factory, \
                    mock.patch.object(launcher.threading, "Thread"), \
                    mock.patch.object(launcher.signal, "signal"), \
                    mock.patch.object(launcher.subprocess, "Popen") as popen:
                relay = factory.return_value
                relay.port = 7890
                relay.live.side_effect = [True, not stopped]
                relay.supervise.side_effect = [None, Refused("locked") if revoked else None]
                child = popen.return_value
                child.poll.side_effect = [None, 0, 0]
                child.returncode = 0
                if stopped or revoked:
                    with self.assertRaises(Refused):
                        launcher.supervise(self.gate, "fixture", [])
                else:
                    self.assertEqual(launcher.supervise(self.gate, "fixture", []), 0)
                relay.close.assert_called_once()
                child.terminate.assert_not_called()

    def test_fresh_green_status_cannot_override_newer_lock(self):
        self.p.claude_ip = "192.0.2.53"
        self.s.tick()
        self.assertEqual(util.read_json(paths.STATUS)["phase"], "protected")
        with self.assertRaises(Refused):
            self.gate.verify()

    def test_exit_veto_overrides_green_status_and_pending_resample(self):
        marker = self.root / "exit-veto"
        marker.write_bytes(b"")
        for code in (True, False):
            with self.assertRaises(Refused) as error:
                self.make(code)
            self.assertNotIsInstance(error.exception, Rechecking)
        marker.unlink()
        marker.symlink_to(self.root / "missing")
        with self.assertRaises(Refused):
            self.gate.verify()
        state.commit(*state.read(), resampling=True)
        with self.assertRaises(Refused) as error:
            self.make(False)
        self.assertNotIsInstance(error.exception, Rechecking)

    def test_veto_arriving_during_verification(self):
        original = policy.flow_grant

        def interrupt(*args):
            (self.root / "exit-veto").touch()
            return original(*args)

        with mock.patch.object(policy, "flow_grant", side_effect=interrupt), self.assertRaises(Refused):
            self.gate.verify()

    def test_dns_proof_for_another_instance_cannot_authorize(self):
        snapshot, guard, grant = state.read_with_grant()
        snapshot["direct_check"]["path_key"] = "prior"
        state.commit(snapshot, guard, flow_grant=grant)
        with self.assertRaises(Refused):
            self.gate.verify()

    def test_no_connect_if_route_changes_during_peer_lookup(self):
        def change_route(*_):
            self.p.route = "en0"

        with mock.patch.object(tunnel.socket, "socket") as client, \
                mock.patch.object(tunnel, "confirm_peer", side_effect=change_route):
            with self.assertRaises(Refused):
                tunnel.connect(self.gate, "api.anthropic.com")
            client.return_value.sendall.assert_not_called()
            client.return_value.close.assert_called_once()

    def test_no_forward_after_veto_while_waiting_for_connect_response(self):
        def block(*_):
            (self.root / "exit-veto").touch()
            return b"HTTP/1.1 200 OK"

        with mock.patch.object(tunnel.socket, "socket") as client, \
                mock.patch.object(tunnel, "confirm_peer"), mock.patch.object(tunnel, "header", side_effect=block):
            with self.assertRaises(Refused):
                tunnel.connect(self.gate, "api.anthropic.com")
            client.return_value.sendall.assert_called_once()
            client.return_value.close.assert_called_once()

    def test_early_veto_stops_existing_relay_without_grant_poll(self):
        with mock.patch.object(tunnel.socket, "socket"):
            relay = tunnel.Relay(self.gate)
            self.addCleanup(relay.close)
            relay.renew()
            self.assertTrue(relay.live())
            marker = self.root / "exit-veto"
            marker.touch()
            self.assertFalse(relay.live())
            marker.unlink()
            self.assertFalse(relay.live())

    def test_new_state_requires_new_grant(self):
        snapshot, guard = state.read()
        state.commit(snapshot, guard)
        with self.assertRaises(Refused) as exc:
            self.make(False)
        self.assertNotIsInstance(exc.exception, Rechecking)

    def reviewed_relay(self):
        marker = mock.patch.object(continuity, "enabled", return_value=True)
        marker.start()
        self.addCleanup(marker.stop)
        self.p.quick_trace = mock.Mock(return_value=quick.Sample(ip=self.p.claude_ip))
        self.now.advance(2)
        self.s.tick()
        self.s.write_status()
        with mock.patch.object(tunnel.socket, "socket"):
            relay = tunnel.Relay(self.gate)
            self.addCleanup(relay.close)
            relay.renew()
            relay.client = 12345
        self.now.advance(3)
        self.p.egress_ip = "192.0.2.2"
        return relay

    def test_cli_keeps_pending_view_across_benign_dns_refresh(self):
        relay = self.reviewed_relay()
        self.s._direct.paused = True
        commit = state.commit
        views = []
        def watch(*args, **kwargs):
            commit(*args, **kwargs)
            if kwargs.get("resampling"):
                views.append(state.read()[1]["observations"].get("ordinary_review_active"))
            relay.supervise()
        with mock.patch.object(state, "commit", side_effect=watch):
            self.s.tick()
        self.assertEqual(views, [True])
        self.s.write_status()
        relay.renew()
        self.assertTrue(relay.forwarding(self.gate.generation))

    def test_cli_waits_without_relay_for_new_matching_grant(self):
        relay = self.reviewed_relay()
        original = self.gate.generation
        green = Path(paths.STATUS).read_bytes()

        def observed(*args, **kwargs):
            # The committed denial leads its pending status by a short interval.
            pending = Path(paths.STATUS).read_bytes()
            Path(paths.STATUS).write_bytes(green)
            relay.supervise()
            Path(paths.STATUS).write_bytes(pending)
            with self.assertRaises(ReviewPaused):
                self.gate.verify()
            with self.assertRaises(Refused):
                self.make()
            with self.assertRaises(Refused):
                self.make(False)
            relay.renew()
            self.assertTrue(relay.live())
            self.assertFalse(relay.forwarding(original))
            self.assertFalse(relay.forwarding(self.gate.generation))
            return quick.Sample(ip=self.p.claude_ip)

        self.p.quick_trace.side_effect = observed
        self.s.tick()
        # Completed state arrived but status still advertises the ongoing review.
        self.assertTrue(state.read_with_grant()[2])
        relay.supervise()
        self.assertFalse(relay.forwarding(original))
        self.s.write_status()
        relay.supervise()
        self.assertFalse(relay.forwarding(self.gate.generation))
        relay.renew()
        self.assertFalse(relay.forwarding(original))
        self.assertTrue(relay.forwarding(self.gate.generation))

    def test_cli_existing_tunnel_never_reused_after_successful_review(self):
        relay = self.reviewed_relay()
        conn = mock.MagicMock()
        conn.recv.return_value = b"pending payload"

        def ready(*_):
            # Neither the live monitor nor the supervisor ran during the review.
            self.s.tick()
            self.s.write_status()
            return [conn], [], []

        with mock.patch.object(tunnel, "confirm_peer"), mock.patch.object(tunnel, "connect") as connect, \
                mock.patch.object(tunnel, "header", return_value=b"CONNECT claude.ai:443 HTTP/1.1"), \
                mock.patch.object(tunnel.select, "select", side_effect=ready):
            relay.slots.acquire()
            relay.serve(conn, self.gate.generation)
            conn.recv.assert_called_once()
            connect.return_value.__enter__.return_value.sendall.assert_not_called()
            self.assertFalse(relay.stop.is_set())
            self.assertFalse(relay.forwarding(self.gate.generation))
            relay.renew()
            self.assertTrue(relay.forwarding(self.gate.generation))

    def test_cli_complete_review_between_polls_revokes_old_generation(self):
        relay = self.reviewed_relay()
        for supervise in (True, False):
            old = self.gate.generation
            self.s.tick()
            self.s.write_status()
            if supervise:
                relay.supervise()
                self.assertFalse(relay.forwarding(self.gate.generation))
            relay.renew()
            self.assertFalse(relay.forwarding(old))
            self.assertTrue(relay.forwarding(self.gate.generation))

    def test_cli_missing_or_replayed_review_id_fails_closed(self):
        relay = self.reviewed_relay()
        self.s.tick()
        first = self.s.write_status()["guard"]["ordinary_review_id"]
        relay.renew()
        self.s.tick()
        self.s.write_status()
        relay.renew()
        self.assertNotEqual(first, self.gate.review_id)
        snapshot, guard, grant = state.read_with_grant()
        for invalid in (None, "not-an-id", first):
            state.commit(snapshot, dict(guard, ordinary_review_id=invalid), flow_grant=grant)
            self.s.write_status()
            with self.assertRaises(Refused):
                relay.supervise()
        self.assertFalse(relay.forwarding(self.gate.generation))

    def test_cli_requires_both_matching_results_after_review(self):
        relay = self.reviewed_relay()
        self.p.quick_trace.side_effect = lambda *a, **kw: relay.supervise() or quick.Sample(ip=self.p.claude_ip)
        self.s.tick()
        published = self.s.write_status()
        for field in ("claude_egress", "claude_confirmation", "egress", "tun_binding"):
            bad = dict(published, observations=dict(published["observations"], **{field: "192.0.2.99"}))
            util.write_json(paths.STATUS, bad)
            with self.assertRaises(Refused):
                relay.supervise()
            self.assertFalse(relay.forwarding(self.gate.generation))

    def test_cli_rejects_uncertain_or_confirmed_bad_exit_without_extending_pause(self):
        relay = self.reviewed_relay()
        self.p.quick_trace.side_effect = lambda *a, **kw: relay.supervise() or quick.Sample(inconclusive=True)
        self.s.tick()
        for _ in range(2):
            with self.assertRaises(Refused) as exc:
                relay.supervise()
            self.assertNotIsInstance(exc.exception, ReviewPaused)
            self.s.write_status()
        self.p.quick_trace.side_effect = None
        self.p.quick_trace.return_value = quick.Sample(ip="192.0.2.9")
        self.s.tick()
        with self.assertRaises(Refused):
            relay.supervise()

    def test_pause_is_bounded_and_veto_wins(self):
        relay = self.reviewed_relay()
        def during(*args, **kwargs):
            relay.supervise()
            marker = self.root / "exit-veto"
            marker.touch()
            with self.assertRaises(Refused):
                relay.supervise()
            marker.unlink()
            with mock.patch.object(self.p, "route", "en0"), self.assertRaises(Refused):
                relay.renew()
            self.now.advance(10)
            with self.assertRaises(Refused):
                relay.supervise()
            return quick.Sample(inconclusive=True)
        self.p.quick_trace.side_effect = during
        self.s.tick()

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
        self.make(False)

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
                mock.patch.object(tunnel, "check_exit", side_effect=[Rechecking("wait"), None]) as trace:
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
        with mock.patch.object(os, "getuid", return_value=501), mock.patch.object(os, "geteuid", return_value=501), \
                mock.patch.object(launcher.control, "console_uid", return_value=501), \
                mock.patch.object(launcher, "Gate", return_value=self.gate), \
                mock.patch.object(launcher, "executable", return_value=Path(paths.CONFIG)), \
                mock.patch.object(util, "run") as run, contextlib.redirect_stdout(io.StringIO()):
            run.return_value.returncode = 0
            self.p.procs = [{"uid": 501, "comm": "/bin/sh"}]
            yield run

    def test_desktop_only_after_signature_and_policy(self):
        with self.as_user() as run, mock.patch.object(tunnel, "check_exit") as trace:
            self.assertEqual(launcher.launch("desktop", []), 0)
            trace.assert_called_once_with(self.gate)
            command = run.call_args_list[-1].args[0]
            self.assertEqual(command[-2:],
                             ["--args", "--proxy-server=http://127.0.0.1:7890"])
            self.assertEqual(command[1:-3:2], ["--env"] * 8)
            expected = {k: "http://127.0.0.1:7890" for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
            expected["NO_PROXY"] = "localhost,127.0.0.1,::1"
            self.assertEqual(dict(item.split("=", 1) for item in command[2:-3:2]),
                             {key: v for k, v in expected.items() for key in (k, k.lower())})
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

    def test_lock_while_verifying_signature(self):
        def lock(*args, **kw):
            state.commit(*state.read())
            return subprocess.CompletedProcess([], 0)
        with self.as_user() as run:
            run.side_effect = lock
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            self.assertEqual(run.call_count, 1)

    def test_existing_desktop_refused(self):
        with self.as_user() as run:
            self.p.procs = [{"uid": 501, "comm": "/Applications/Claude.app/Contents/MacOS/Claude"}]
            with self.assertRaises(Refused):
                launcher.launch("desktop", [])
            run.assert_not_called()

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
        with mock.patch.object(tunnel.socket, "socket"), mock.patch.object(tunnel.time, "monotonic") as clock:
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
