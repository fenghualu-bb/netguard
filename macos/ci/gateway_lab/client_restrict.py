"""One verified parent, then its paused helper in the sealed Desktop CI guest.

The fixture exercises the real state writer, approval revocation, process
classification and signal path. Its addresses, clock and service PF are
synthetic. The outer, independent PF fence remains in force throughout.
"""
import os
from pathlib import Path
import signal
import sys
import threading
import time
import unittest
from unittest.mock import patch

from client_fence import GID, ROLE, require, selected
from desktop import BUNDLE
from netguard import claude, cli, paths, procs, state, watch_lease


def _check_guest(user):
    # The original clean guest check precedes the first app launch. Its
    # empty-home test cannot describe an app that has already run.
    require(sys.platform == "darwin" and sys.flags.isolated and not sys.flags.optimize
            and os.getuid() == os.geteuid() == 0 and user.pw_uid > 0 and user.pw_name == "runner"
            and ROLE == "fence-desktop" and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_EVENT_NAME") == "push"
            and os.environ.get("GITHUB_REPOSITORY") == "fenghualu-bb/netguard"
            and os.environ.get("GITHUB_REF") == "refs/heads/codex/single-egress-independent-20261222"
            and not os.path.lexists("/Library/NetGuard"), "expected isolated Desktop fixture")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))


def verify_parent(user, proc, parent):
    """Replace the parent's scheduled teardown with a real quick veto.

    Only the authenticated main process is exposed to the fixture scanner.
    Its paused helper is reserved for the separate orphan test below.
    """
    _check_guest(user)
    from flow_fixture import fixed_service
    pid = parent["pid"]
    identity = claude.identity(parent)
    require(pid == proc.pid and pid > 1 and parent["start"] and parent["uid"] == user.pw_uid
            and parent["gid"] == GID and Path(parent["path"]) == BUNDLE / "Contents/MacOS/Claude"
            and claude.role(parent["path"], (), [str(BUNDLE)]) == "main", "unexpected main process")

    def exact():
        row = procs.current(pid)
        require(proc.poll() is None and row and claude.identity(row) == identity
                and row["uid"] == user.pw_uid and selected(pid, user.pw_uid)
                and os.getpgid(pid) == pid, "lost signed guest parent")
        return row

    case = unittest.TestCase()
    sent = []
    try:
        svc, fake, probe, now, *_ = fixed_service(case, second_entry=True, supervised=True)
        root = Path(paths.STATE).parent
        require(root != Path("/Library/NetGuard") and root.stat().st_uid == 0, "unsafe fixture directory")
        probe.boot = int(now()) - 200_000_000
        anchor = fake.anchor_text

        def sweep():
            stop = threading.Event()
            svc.enforcer_loop(stop, wait=lambda _: stop.set())

        # The client has not entered the synthetic process inventory yet.
        svc._killer = lambda: 0
        svc.tick()
        require(not svc.write_status()["egress_review"]["matched"], "no initial scan")
        sweep()
        svc.tick()
        require(svc.write_status()["egress_review"]["matched"], "no process approval")
        stamp = svc._watch_stamp
        require(stamp and watch_lease.active(root, 0, stamp), "no live approval")

        def deliver(row, sig):
            st, guard = state.read()
            require(not sent and sig == signal.SIGKILL and claude.identity(row) == identity
                    and st["killswitch"] and not st["claude_block"] and not guard["lockdown"]
                    and not watch_lease.active(root, 0, stamp), "unexpected main process signal")
            result = procs.signal_if_same(exact(), sig)
            require(result == 0, "parent signal failed")
            sent.append(True)
            return result

        svc.engine = claude.Engine(svc.cfg, snapshot=lambda: [exact()], args_of=lambda _: (),
                                   roots=lambda: [str(BUNDLE)], sender=deliver)
        svc._killer = None
        sweep()
        require(not sent and exact(), "matched process interrupted")
        # Use the fixture clock, but the reader must find a real POSIX
        # writer held by a different process. No synthetic lock result.
        cached = Path(paths.STATUS).read_bytes()
        with patch.object(cli.time, "time", now):
            before = cli._saved_status()
        require(before["target_process_policy"] and before["flow_authorized"]
                and before["egress_review"]["matched"], "no initial reader evidence")
        probe.egress_ip = svc.cfg["whitelist"][1]
        require(svc.fast_egress_due() and svc._fast_finding is None and not svc._watch_stamp,
                "other allowed exit retained permission")
        with patch.object(cli.time, "time", now):
            after = cli._saved_status()
        require(after["phase"] == "unverified" and not after["flow_authorized"]
                and not after["egress_review"]["matched"] and Path(paths.STATUS).read_bytes() == cached,
                "reader still reports a stale approval")
        sweep()
        require(sent == [True] and proc.wait(timeout=5) == -signal.SIGKILL and fake.anchor_text == anchor,
                "parent did not exit under the process-only veto")
        print("PASS CLI reader rejected unchanged healthy file before signed parent exit", flush=True)
        print("PASS signed Desktop parent killed by independent process scan after another allowed "
              "fixture exit, watch withdrawn and service PF unchanged, simulated exit and inventory scope",
              flush=True)
    finally:
        case.doCleanups()


def verify_orphan(user, group, worker):
    _check_guest(user)
    pid = worker["pid"]
    identity = claude.identity(worker)
    require(group > 1 and pid > 1 and pid != group and worker["start"] and worker["gid"] == GID
            and worker["uid"] == user.pw_uid and BUNDLE in Path(worker["path"]).parents
            and claude.role(worker["path"], (), [str(BUNDLE)]) == "helper", "unexpected helper")

    def exact():
        row = procs.current(pid)
        require(row and claude.identity(row) == identity and row["ppid"] != group
                and row["uid"] == user.pw_uid and selected(pid, user.pw_uid)
                and os.getpgid(pid) == group, "missing original reparented peer")
        return row

    exact()
    from flow_fixture import fixed_service
    case = unittest.TestCase()
    sent = []
    try:
        svc, fake, probe, now, *_ = fixed_service(case)
        root = Path(paths.STATE).parent
        require(root != Path("/Library/NetGuard") and root.stat().st_uid == 0, "unsafe fixture directory")
        probe.boot = int(now()) - 200_000_000
        svc.tick()
        require(svc.write_status()["egress_review"]["code"] == "observed", "initial approval missing")
        original = svc._watch_stamp
        require(original and watch_lease.active(root, 0, original), "no initial kernel approval")

        def locked():
            current, guard, grant = state.read_with_grant()
            require(current["claude_block"] and current["killswitch"] and guard["lockdown"]
                    and guard["manual_required"] and "egress" in guard["reason_codes"]
                    and guard["triggers"] == 1 and grant is None
                    and not watch_lease.active(root, 0, original), "missing early restriction")

        def deliver(row, sig):
            locked()
            require(not sent and sig == signal.SIGKILL and claude.identity(row) == identity,
                    "unexpected signal target")
            result = procs.signal_if_same(exact(), sig)
            require(result == 0, "signal not delivered")
            sent.append(time.monotonic())
            return result

        # The inventory and sender can only refer to the single signed
        # helper identified by both ends of the earlier TCP connection.
        svc.engine = claude.Engine(svc.cfg, snapshot=lambda: [exact()], args_of=lambda _: (),
                                   roots=lambda: [str(BUNDLE)], sender=deliver)
        svc._killer = None
        probe.egress_ip = "192.0.2.31"

        class LaterFailure(OSError):
            pass

        def second(url, *, isolated):
            locked()
            require(isolated and len(sent) == 1 and fake.table, "second probe before isolation")
            while time.monotonic() < sent[0] + 3:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(.025)
            else:
                require(False, "helper did not exit")
            raise LaterFailure("simulated second probe interruption")

        probe.claude_egress = second
        try:
            svc.tick()
        except LaterFailure as failure:
            svc._record_failure(failure)
        else:
            require(False, "missing controlled fault")
        locked()
        require(len(sent) == 1 and svc.fixture_writer.poll() is None, "unexpected writer loss")
        print("PASS signed orphan termination and kernel approval withdrawal before second fixture probe, "
              "manual restriction survived probe error, synthetic exits and service PF", flush=True)
    finally:
        case.doCleanups()
