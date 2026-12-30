"""Exit-on-risk acceptance for session_continuity.py's empty Darwin guest.

PF, identities and signal delivery are real. All processes are sleeping
stand-ins created by this test and all exit observations are synthetic.
"""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


def run(runner, pf, start_children):
    if not (__debug__ and sys.platform == "darwin" and os.geteuid() == 0
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("GITHUB_RUN_ID")
            and os.environ.get("SUDO_USER") == runner.pw_name == "runner" and runner.pw_uid != 0
            and Path(__file__).resolve().parents[1] == Path(os.environ["GITHUB_WORKSPACE"]).resolve() / "macos"
            and not any(os.path.lexists(p) for p in ("/Library/NetGuard", "/Applications/NetGuard.app",
                                                      "/Library/LaunchDaemons/com.netguard.daemon.plist"))):
        raise RuntimeError("Only for a disposable guest under session_continuity.py")
    import fakes
    from netguard import claude, config, freeze, held_sockets, paths, policy, procs, service, state, strict

    assert not pf.anchor_rules().strip()
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/private/tmp")))
        # A real half-closed socket with unread data, held only by the
        # desktop-bundled worker. The peer is outside all synthetic targets.
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)
        stream = stack.enter_context(socket.create_connection(listener.getsockname(), timeout=3))
        peer = stack.enter_context(listener.accept()[0])
        listener.close()
        peer.settimeout(3)
        peer.sendall(b"x" * 512)
        peer.shutdown(socket.SHUT_WR)
        assert stream.recv(1, socket.MSG_PEEK) == b"x"
        children, snapshot, replace_cli = start_children(stack, root, runner, procs, embedded_fd=stream.fileno())
        stream.close()
        worker = children["embedded"].pid
        end = time.monotonic() + 3
        while held_sockets._sockets(worker) != "half":
            assert time.monotonic() < end
            time.sleep(.01)
        identities = {r["pid"]: r for r in snapshot()}
        case = unittest.TestCase()
        stack.callback(case.doCleanups)
        target, alternate = config.DEFAULTS["bypass_probe_targets"][0], "203.0.113.14"
        svc, _, pr, clock, _, _ = fakes.make_service(
            case, whitelist=[target, alternate], proxy_down="block", exit_check="claude",
            require_global_mode=True, require_claudeguard=False, claude_cleanup="desktop",
            claude_risk_action="exit", claude_app_paths=[str(root / "Claude.app")])
        assert Path(paths.STATE).resolve().parent.parent == Path(tempfile.gettempdir()).resolve()
        pr.egress_ip = pr.claude_ip = pr.cg["ip"] = target
        sent = []

        def deliver(row, sig):
            # Never forward a signal to anything but the exact targets.
            pid = row["pid"]
            assert pid in (children["main"].pid, children["cli"].pid, worker)
            assert claude.identity(row) == claude.identity(identities[pid])
            snap, guard, grant = state.read_with_grant()
            assert snap["claude_block"] and guard["lockdown"] and grant is None
            result = procs.signal_if_same(row, sig)
            sent.append((pid, sig, result))
            return result

        def unaffected():
            for role in ("control", "browser"):
                child = children[role]
                row = identities[child.pid]
                assert child.poll() is None and procs.current(child.pid) == row
                assert procs.stopped_if_same(row) is False

        def isolated():
            snap, guard, grant = state.read_with_grant()
            assert snap["killswitch"] and snap["claude_block"] and guard["lockdown"] and grant is None
            assert not snap.get("session_hold") and not guard.get("session_request")
            assert not svc.sessions.pending() and not os.path.lexists(freeze._path())
            assert "ng_claude" in pf.anchor_rules() and sorted(pf.table_addresses()) == sorted(pr.fake_ips)
            assert svc.integrity(snap)["complete"] and svc.token_live()
            assert strict.target(svc.cfg) == target
            unaffected()

        def cleanup():
            token = svc.read_token()
            if token:
                pf.release_token(token)

        def deadline(*_):
            raise TimeoutError("exit policy guest timeout")

        svc.pf, svc._killer = pf, None
        svc.engine = claude.Engine(svc.cfg, snapshot=snapshot, sender=deliver)
        stack.enter_context(patch.object(svc, "update_summary", return_value=None))
        stack.callback(cleanup)
        stack.callback(pf.flush)
        prior = signal.signal(signal.SIGALRM, deadline)
        stack.callback(signal.signal, signal.SIGALRM, prior)
        signal.alarm(60)
        stack.callback(signal.alarm, 0)
        config.save(svc.cfg)
        svc.reload_config()
        svc.enable(out=lambda *_: None)
        svc.tick()
        strict.enroll(svc, hashlib.sha256(target.encode("ascii")).hexdigest())
        clock.advance(4)
        svc.tick()
        base = pf.anchor_rules()
        assert "ng_block_all" in base and "ng_claude" not in base and not sent
        assert config.load()["claude_risk_action"] == "exit"

        for explicit in (False, True):
            roles = ("main", "embedded", "cli")
            if explicit:
                # A newly launched independent Code must still be protected
                # after the first incident, without reusing an old identity.
                replacement = replace_cli()
                identities[replacement["pid"]] = replacement
                roles = ("cli",)
            wanted = {children[r].pid for r in roles}
            assert {e["row"]["pid"] for e in svc.engine.classify()["entries"]} == wanted
            previous = state.read_with_grant()[2]
            assert previous and strict.target(svc.cfg) == target
            if not explicit:
                assert held_sockets._sockets(worker) == "half"
                assert "127.0.0.1" not in pr.fake_ips
            sent.clear()
            clock.advance(5)
            svc._fast_finding = {"key": "unverified", "text": "fixture deadline"}
            svc.tick()
            for role in roles:
                child = children[role]
                assert child.wait(timeout=5) == -signal.SIGKILL
                now = procs.current(child.pid)
                assert now is None or now["start"] != identities[child.pid]["start"]
            assert sorted(sent) == sorted((pid, signal.SIGKILL, 0) for pid in wanted)
            assert "unverified" in svc.read_guard()["reason_codes"]
            isolated()
            restrictive = pf.anchor_rules()
            if not explicit:
                assert "127.0.0.1" not in pf.table_addresses()
                try:
                    assert peer.recv(1) == b""
                except ConnectionResetError:
                    pass  # Darwin may reset on close with unread receive data.
                print("PASS exit closed the real out-of-table CLOSE_WAIT worker with unread bytes")

            def release():
                clock.advance(1)
                svc.release(out=lambda *_: None, require_enrolled=explicit)

            def refuse():
                with case.assertRaises(service.UserError):
                    release()
                isolated()
                assert pf.anchor_rules() == restrictive

            # A second whitelisted address is still the wrong pin. A fresh
            # reference, independent tunnel result and queue check are required
            # with both forms of release even after all clients have exited.
            pr.claude_ip = alternate
            refuse()
            pr.claude_ip = target
            pr.egress_ip = None
            refuse()
            pr.egress_ip = target
            for proof in (None, alternate):
                with patch.object(pr, "held_tun", return_value=proof) as check:
                    refuse()
                    check.assert_called_once()
            with patch.object(pr, "handoff_tcp", return_value=None) as queues:
                refuse()
                queues.assert_called_once()

            observations = []
            measure = pr.held_tun

            def inspect(*args):
                isolated()
                assert pf.anchor_rules() == restrictive
                observations.append(measure(*args))
                return observations[-1]

            with patch.object(pr, "held_tun", side_effect=inspect):
                release()
            snap, guard, grant = state.read_with_grant()
            assert observations == [target] and not snap["claude_block"] and not guard["lockdown"]
            assert grant is None and not svc.sessions.pending() and pf.anchor_rules() == base
            clock.advance(4)
            svc.tick()
            snap, guard, grant = state.read_with_grant()
            assert grant and grant["verified"] > previous["verified"]
            assert grant == policy.flow_grant(snap, guard, svc.cfg, svc._cfg_stamp, clock())
            assert snap["killswitch"] and svc.integrity(snap)["complete"] and svc.token_live()
            assert not svc.engine.classify()["entries"] and not svc.sessions.pending()
            unaffected()
            print("PASS exit mode: targets reaped, browser/control alive, restrictive PF until pin and TUN proof,"
                  " fresh grant only after new tick, explicit pin=%s" % explicit)
