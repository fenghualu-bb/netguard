"""Disposable Darwin guest: real pf, process identities and signals, simulated exits.

Use only our own sleeping children. No account, actual proxy or remote probe.
Use a clean guest. Another daemon could kill the CLI fixture before the
session under test even starts, independently of its simulated exits.
"""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


def stop_child(child):
    if child.poll() is None:
        child.kill()
    child.wait(timeout=5)


def start_children(stack, root, runner, procs, *, embedded_fd=None):
    # Use canonical paths, as libproc returns /private/tmp rather than /tmp.
    app = root / "Claude.app"
    for directory in (root, app, app / "Contents", app / "Contents/MacOS"):
        if directory != root:
            directory.mkdir()
        directory.chmod(0o755)
    children = {}
    identities = {}
    # Copies of Apple platform executables can be killed by macOS before
    # classification. Build a non-networked stand-in for these guest PIDs.
    program = root / "stand-in"
    subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", str(program)],
                   input=b"#include <unistd.h>\nint main(void) { sleep(240); return 0; }\n",
                   check=True, timeout=30)
    binaries = [("main", root / "Claude.app/Contents/MacOS/Claude"),
                ("cli", root / "claude"), ("control", root / "unrelated")]
    if embedded_fd is not None:
        (app / "Contents/Resources").mkdir(mode=0o755)
        binaries.append(("embedded", app / "Contents/Resources/claude"))
        binaries.append(("browser", root / "Google Chrome"))
    for name, executable in binaries:
        shutil.copyfile(program, executable)
        executable.chmod(0o755)
        inherited = (embedded_fd,) if name == "embedded" else ()
        child = subprocess.Popen([str(executable)], user=runner.pw_uid, pass_fds=inherited,
                                 group=runner.pw_gid, extra_groups=())
        stack.callback(stop_child, child)
        until = time.monotonic() + 5
        row = procs.current(child.pid)
        while (not row or row["path"] != str(executable)) and time.monotonic() < until:
            assert child.poll() is None
            time.sleep(.05)
            row = procs.current(child.pid)
        assert row and row["pid"] == child.pid and row["ppid"] == os.getpid()
        assert row["uid"] == row["ruid"] == runner.pw_uid
        assert row["start"] and row["path"] == str(executable)
        children[name] = child
        identities[child.pid] = row

    def snapshot():
        # Never enumerate arbitrary processes in the guest. signal_if_same
        # checks kernel identity again immediately before sending a signal.
        live = []
        for child in children.values():
            if child.poll() is None:
                row = procs.current(child.pid)
                assert row == identities[child.pid]
                live.append(row)
        return live

    def replace_cli():
        assert children["cli"].poll() is not None
        child = subprocess.Popen([str(root / "claude")], user=runner.pw_uid,
                                 group=runner.pw_gid, extra_groups=())
        stack.callback(stop_child, child)
        deadline = time.monotonic() + 3
        while True:
            row = procs.current(child.pid)
            if row and row["path"] == str(root / "claude"):
                break
            assert child.poll() is None and time.monotonic() < deadline
            time.sleep(.02)
        assert row["ppid"] == os.getpid() and row["uid"] == row["ruid"] == runner.pw_uid
        identities[child.pid] = row
        children["cli"] = child
        return row

    return children, snapshot, replace_cli


def main():
    if not (__debug__ and sys.platform == "darwin" and os.geteuid() == 0
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("GITHUB_RUN_ID")
            and not os.path.lexists("/Library/NetGuard")
            and not os.path.lexists("/Library/LaunchDaemons/com.netguard.daemon.plist")
            and not os.path.lexists("/Applications/NetGuard.app")):
        raise SystemExit("Only for a disposable macOS integration guest")
    runner = pwd.getpwnam(os.environ["SUDO_USER"])
    assert runner.pw_name == "runner" and runner.pw_uid != 0
    src = Path(__file__).resolve().parents[1]
    assert src == Path(os.environ["GITHUB_WORKSPACE"]).resolve() / "macos"
    sys.path.insert(0, str(src))
    from netguard import claude, config, paths, pfrules, procs, quick, recovery, service, state, strict, util
    sys.path.insert(0, str(src / "tests"))
    import fakes

    pf = pfrules.PF()
    assert Path(service.__file__).resolve() == src / "netguard/service.py"
    if sys.argv[1:] == ["--controller"]:
        # A real exec, not a fork or a second Service inside the sampler.
        # Use only the guest's synthetic measurements, known children and test files.
        data = json.load(sys.stdin)
        with ExitStack() as stack:
            case = unittest.TestCase()
            stack.callback(case.doCleanups)
            fakes.use_temp_root(case, data["root"])
            cfg = config.load()
            target = config.DEFAULTS["bypass_probe_targets"][0]
            assert strict.target(cfg) == target and state.read()[1]["lockdown"]
            assert "ng_claude" in pf.anchor_rules() and not state.read_with_grant()[2]
            pr = fakes.FakeProbes(cfg)
            pr.egress_ip = pr.claude_ip = pr.cg["ip"] = target
            clock = fakes.Clock(data["now"])

            def live_children():
                rows = [procs.current(row["pid"]) for row in data["rows"]]
                assert len(rows) == 3 and json.loads(json.dumps(rows)) == data["rows"]
                assert all(r["ppid"] == os.getppid() and r["uid"] == runner.pw_uid for r in rows)
                return rows

            live_children()
            ctl = service.Service(cfg=cfg, probes=pr, pf=pf, clock=clock, sleeper=clock.advance,
                                  notifier=lambda *_: None, engine=claude.Engine(cfg, snapshot=live_children))
            ctl.release(out=lambda *_: None, require_enrolled=True)
            assert state.read()[1]["session_request"] and not state.read_with_grant()[2]
        return
    assert len(sys.argv) == 1
    assert not pf.anchor_rules().strip()
    def baseline():
        main = subprocess.check_output(["/sbin/pfctl", "-sr"], stderr=subprocess.DEVNULL)
        info = subprocess.check_output(["/sbin/pfctl", "-s", "info"], stderr=subprocess.DEVNULL)
        enabled = next(row.split()[1] for row in info.splitlines() if row.startswith(b"Status:"))
        return (main, enabled, Path("/etc/pf.conf").read_bytes(), Path("/etc/hosts").read_bytes())

    # Reproduce a daemon older than an entire request window. No test client,
    # rule or block is active during the wait.
    from netguard import recheck
    launched = util.elapsed()
    time.sleep(recheck.WINDOW + 1)
    assert util.elapsed() - launched >= recheck.WINDOW
    original = baseline()
    # Separate real exit and legacy continuation exercises, both with a
    # pristine guest PF baseline. Keep the full continuation stress suite.
    sys.path.insert(0, str(src / "ci"))
    import exit_vm
    exit_vm.run(runner, pf, start_children)
    assert not pf.anchor_rules().strip() and baseline() == original
    print("PASS exit exercise restored the empty anchor and guest firewall baseline")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/private/tmp")))
        children, snapshot, replace_cli = start_children(stack, root, runner, procs)
        identities = {row["pid"]: row for row in snapshot()}
        case = unittest.TestCase()
        stack.callback(case.doCleanups)
        # Enrollment requires a global literal. As in strict_lifecycle.py this
        # is a configuration fixture only. All measurements use FakeProbes.
        target = config.DEFAULTS["bypass_probe_targets"][0]
        alternate = "203.0.113.14"
        svc, _, pr, clock, _, _ = fakes.make_service(
            case, whitelist=[target, alternate], proxy_down="block", exit_check="claude",
            require_claudeguard=False, require_global_mode=True, claude_cleanup="full",
            claude_app_paths=[str(root / "Claude.app")])
        import held_sockets_vm
        held_sockets_vm.run(root, runner)
        svc.pf = pf
        svc.engine = claude.Engine(svc.cfg, snapshot=snapshot)
        svc._killer = None
        pr.egress_ip = pr.claude_ip = pr.cg["ip"] = target
        stack.enter_context(patch.object(svc, "update_summary", return_value=None))

        def check_alive():
            exits = {k: p.poll() for k, p in children.items()}
            assert all(code is None for code in exits.values()), exits
            matches = svc.engine.classify()["entries"]
            assert {(e["role"], e["row"]["pid"]) for e in matches} == {
                (role, children[role].pid) for role in ("main", "cli")}

        def release_token():
            token = svc.read_token()
            if token:
                pf.release_token(token)

        def deadline(*_):
            raise TimeoutError("session continuity fixture deadline")

        check_alive()
        stack.callback(release_token)
        stack.callback(pf.flush)
        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(125)
        stack.callback(signal.alarm, 0)
        config.save(svc.cfg)
        svc.reload_config()
        svc.enable(out=lambda *_: None)
        svc.tick()
        strict.enroll(svc, hashlib.sha256(target.encode("ascii")).hexdigest())
        base = pf.anchor_rules()
        assert "ng_block_all" in base and "ng_claude" not in base
        check_alive()
        previous = state.read_with_grant()[2]
        before = config.load()
        assert previous and before["claude_cleanup"] == "full"
        svc.set_cleanup("desktop", out=lambda *_: None)
        assert config.load() == dict(before, claude_cleanup="desktop")
        svc = service.Service(pf=pf, probes=pr, clock=clock, notifier=lambda *_: None, sleeper=clock.advance,
                              engine=claude.Engine(config.load(), snapshot=snapshot))
        stack.enter_context(patch.object(svc, "update_summary", return_value=None))
        recovery.restart(svc)
        clock.advance(4)
        svc.tick()
        fresh = state.read_with_grant()[2]
        assert fresh and fresh["verified"] > previous["verified"] and fresh["config"] != previous["config"]
        assert pf.anchor_rules() == base and strict.target(svc.cfg) == target and svc.token_live()
        check_alive()
        assert all(procs.stopped_if_same(row) is False for row in identities.values())
        print("PASS warm restart with fresh grant, same PF, enrolled target and live identities")
        import route_continuity_vm
        route_continuity_vm.run(svc, pr, clock, check_alive, identities)

        timeout = quick.Sample(timed_out=True, reason="超时")
        tls = quick.Sample(reviewable=True, reason="TLS 握手失败")
        headers = quick.Sample(changed=True, interrupted=True, reviewable=True,
                               headers_only=True, reason="检测页响应不完整")
        for name, failure, interruptions in (
                ("timeout", timeout, ()),
                ("tls_no_response", tls, ()),
                ("headers_only", headers, ()),
                ("timeout_then_headers", timeout, (headers,)),
                ("repeat_empty_then_fresh", tls, (tls, headers))):
            before = state.read_with_grant()[2]
            assert before and before["verified"]
            clock.advance(5)
            with patch.object(pr, "quick_trace", return_value=failure):
                assert svc.fast_egress_due()
            seen = []

            def retry(*_):
                # Capture the on-disk denial inside the in-flight review.
                # Check it outside the worker, where failures can't be swallowed.
                seen.append((state.read_with_grant(), json.loads(Path(paths.STATUS).read_bytes()),
                             pf.anchor_rules()))
                if len(seen) <= len(interruptions):
                    return interruptions[len(seen) - 1]
                return quick.Sample(ip=target)

            # The second check point stays silent, so only claude.ai's own answers count here.
            with patch.object(pr, "quick_trace", side_effect=retry), \
                    patch.object(pr, "peer_trace", return_value=timeout):
                svc.tick()
            assert len(seen) == len(interruptions) + 1, name
            for (snap, guard, grant), status, rules in seen:
                assert grant is None and not status["flow_authorized"] and status["phase"] == "unverified"
                assert snap["killswitch"] and not snap["claude_block"] and not guard["lockdown"]
                assert guard["last_verified"] == before["verified"] and rules == base
            check_alive()
            snap, guard, grant = state.read_with_grant()
            assert grant and grant["verified"] > before["verified"] and guard["triggers"] == 0
            assert not snap["claude_block"] and not guard["lockdown"] and svc.write_status()["flow_authorized"]
            assert pf.anchor_rules() == base and svc.integrity(snap)["complete"]
            print("PASS %s: revoked during review, recovered with same processes and real pf" % name)

        def paused(yes):
            check_alive()
            for role, child in children.items():
                assert procs.stopped_if_same(identities[child.pid]) is (yes and role != "control"), role

        # Simulate a terminal sampler deadline, not a classified short timeout.
        # Unanswered work never supplies positive evidence for a release.
        clock.advance(4)
        svc._fast_finding = {"key": "unverified", "text": "快速核验超过时限"}
        svc.tick()
        snap, guard, grant = state.read_with_grant()
        assert snap["session_hold"] and snap["claude_block"] and not grant and guard["lockdown"]
        assert svc.write_status()["session_count"] == 2 and svc.integrity(snap)["complete"]
        paused(True)
        # Real identities, pf and journal. Inject a busy descriptor at
        # each distinct gate. The companion test uses real TCP and UDP.
        from netguard import held_sockets, events
        triggers = guard["triggers"]
        deny_rules = pf.anchor_rules()
        with patch.object(held_sockets, "before_release", side_effect=held_sockets.Waiting("cli")):
            try:
                svc.release(out=lambda *_: None)
            except service.UserError:
                assert svc.write_status()["session_waiting"]
            else:
                raise AssertionError("busy socket cleared the deny anchor")
        assert pf.anchor_rules() == deny_rules and not state.read_with_grant()[2]
        assert svc.read_guard()["triggers"] == triggers
        paused(True)

        def submit_from_controller(*, repeat):
            previous = svc.read_guard().get("session_request")
            assert bool(previous) == repeat
            anchor = pf.anchor_rules()
            sent = util.elapsed()
            subprocess.run([sys.executable, "-IB", __file__, "--controller"], check=True, timeout=25,
                           text=True, input=json.dumps(dict(root=os.path.dirname(paths.STATE), now=clock(),
                                                            rows=snapshot())))
            assert events.read()[-1]["type"] == "release_pending"
            st, saved, issued = state.read_with_grant()
            req = saved["session_request"]
            assert not req["auto"] and not issued and pf.anchor_rules() == anchor
            assert recovery.current(svc, st, saved, req), recovery.rejection(svc, st, saved, req)
            if repeat:
                assert req == previous and req["timer"] <= sent
            else:
                assert sent <= req["timer"] <= util.elapsed()
            paused(True)

        # The busy-socket path already saved a request. A new interpreter
        # must retain the original start and deadline, even on a fresh click.
        submit_from_controller(repeat=True)
        print("PASS separate controller preserved the existing busy-socket request without renewal")
        clock.advance(4)
        with patch.object(pr, "quick_trace", return_value=timeout) as veto_only:
            assert svc.fast_egress_due() and svc._fast_finding is None
            veto_only.assert_not_called()
        with patch.object(held_sockets, "prepare", side_effect=held_sockets.Waiting("mixed")):
            svc.tick()
        paused(True)
        snap, guard, grant = state.read_with_grant()
        assert guard["triggers"] == triggers and guard["lockdown"] and not grant
        assert snap["claude_block"] and snap["session_hold"] and svc.integrity(snap)["complete"]
        assert pf.anchor_rules() == deny_rules and svc.write_status()["session_waiting"]
        assert events.read()[-1]["type"] == "session_waiting"
        svc.release(out=lambda *_: None)
        paused(True)
        assert state.read_with_grant()[2] is None
        clock.advance(4)
        svc.tick()
        assert state.read_with_grant()[2]
        paused(False)
        print("PASS missed deadline: no traffic grant, two processes stopped, original PIDs resumed after new TUN grant")

        # The independent enforcer may act before a slow inspector returns.
        clock.advance(31)
        svc.sessions.enforce()
        paused(True)
        pr.claude_ip = None
        pr.empty_trace_timeout = True
        svc.tick()
        snap, guard, grant = state.read_with_grant()
        assert snap["session_hold"] and guard["lockdown"] and not grant
        assert svc._timeout_recovery
        paused(True)
        pr.claude_ip = target
        pr.empty_trace_timeout = False
        for _ in range(2):
            clock.advance(6)
            svc.tick()
            paused(True)
            assert not state.read_with_grant()[2]
        assert svc.read_state()["claude_block"] and svc.read_guard()["session_request"]["auto"]
        assert "ng_claude" in pf.anchor_rules()
        clock.advance(3)
        svc.tick()
        paused(False)
        assert state.read_with_grant()[2]
        print("PASS expiry watchdog: automatic checked release, no early SIGCONT and no unrelated stop")

        clock.advance(5)
        pr.claude_ip = "192.0.2.31"
        assert svc.fast_egress_due()
        svc.tick()
        snap, guard, grant = state.read_with_grant()
        assert grant is None and snap["killswitch"] and snap["claude_block"] and guard["lockdown"]
        assert guard["manual_required"] and guard["triggers"] == 3 and "egress_claude" in guard["reason_codes"]
        assert "ng_claude" in pf.anchor_rules() and svc.integrity(snap)["complete"]
        assert sorted(pf.table_addresses()) == sorted(pr.fake_ips)
        paused(True)
        assert snap["session_hold"] and svc._timeout_recovery is None
        print("PASS wrong exit: stopped both targets and refused automatic release, unrelated process live")
        pr.claude_ip = alternate
        try:
            svc.release(out=lambda *_: None, require_enrolled=True)
        except service.UserError:
            assert svc.read_guard()["lockdown"] and svc.read_state()["claude_block"]
            assert "ng_claude" in pf.anchor_rules() and not state.read_with_grant()[2]
        else:
            raise AssertionError("an alternate whitelisted IP was accepted")
        pr.claude_ip = target
        # The previous mismatch could not have started a request. Now the
        # fresh controller really is the first writer, with the aged sampler
        # consuming its timestamp in the independent TUN check below.
        submit_from_controller(repeat=False)
        assert svc.read_guard()["lockdown"] and state.read_with_grant()[2] is None
        assert svc.integrity(svc.read_state())["complete"] and "ng_claude" in pf.anchor_rules()
        clock.advance(5)
        svc.tick()
        assert state.read_with_grant()[2] and children["control"].poll() is None
        assert svc.integrity(svc.read_state())["complete"] and pf.anchor_rules() == base
        paused(False)
        print("PASS first request from fresh controller verified by sampler older than 90s with real PF")
        # Exercise the administrative action on an actual stopped native
        # process while the other foreground session and PF stay intact.
        from netguard import session_actions
        pr.user = ("runner", runner.pw_uid)
        clock.advance(5)
        svc._fast_finding = {"key": "unverified", "text": "fixture"}
        svc.tick()
        paused(True)
        original_anchor = pf.anchor_rules()
        assert "ng_claude" in original_anchor
        choices = svc.write_status()["session_choices"]
        assert sorted(d["kind"] for d in choices) == ["cli", "desktop"]
        ticket = next(d["ticket"] for d in choices if d["kind"] == "cli")
        session_actions.close(svc, ticket, out=lambda *_: None)
        assert children["cli"].wait(timeout=3) == -signal.SIGKILL
        assert procs.stopped_if_same(identities[children["main"].pid]) is True
        assert children["control"].poll() is None and pf.anchor_rules() == original_anchor
        assert not state.read_with_grant()[2] and svc.write_status()["session_count"] == 1
        svc.release(out=lambda *_: None, require_enrolled=True)
        with patch.object(pr, "held_tun", return_value=None):
            for _ in range(2):
                clock.advance(4)
                svc.tick()
                assert not state.read_with_grant()[2] and pf.anchor_rules() == original_anchor
                assert procs.stopped_if_same(identities[children["main"].pid]) is True
        clock.advance(4)
        svc.tick()
        assert state.read_with_grant()[2] and pf.anchor_rules() == base
        assert procs.stopped_if_same(identities[children["main"].pid]) is False
        print("PASS selected CLI exited, same Desktop PID resumed only after fresh TUN, independent control survived")
        replacement_row = replace_cli()
        identities[replacement_row["pid"]] = replacement_row
        check_alive()
        # A lost guarantee must still cost the original session.
        clock.advance(4)
        svc._fast_finding = {"key": "unverified", "text": "模拟隔离失败"}
        with patch.object(svc.sessions, "cut", return_value=False):
            svc.tick()
        assert not state.read_with_grant()[2] and svc.read_guard()["lockdown"]
        for role in ("main", "cli"):
            assert children[role].wait(timeout=5) == -signal.SIGKILL
        assert children["control"].poll() is None
        print("PASS isolation uncertainty: hard fallback on both identities")
        print("PASS enrolled release: rejected another allowed IP, required fresh grant on the original exit")
    assert not pf.anchor_rules().strip() and baseline() == original
    print("PASS empty anchor, original firewall state, main rules, configuration and hosts")


if __name__ == "__main__":
    main()
