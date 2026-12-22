"""Receiver-only signed Desktop check. No upstream, NE activation or account.

A fresh guest runs the official client in its usual sandbox, with a local test
proxy. This cannot constrain unrelated/independent sockets. The other guest
tests additional process confinement and must report its own result.
"""
import contextlib
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time
import unittest

from desktop import BUNDLE, PRIMARY, app_owns, desktop, require


def owner(port, source):
    rows = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-iTCP:" + str(port),
                           "-sTCP:ESTABLISHED", "-Fpn"], timeout=5, capture_output=True, text=True)
    pid = None
    matches = set()
    for line in rows.stdout.splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        if line == f"n127.0.0.1:{source}->127.0.0.1:{port}":
            matches.add(pid)
    require(rows.returncode == 0 and len(matches) == 1 and app_owns(port, os.getpid(), source),
            "missing live signed socket pair")
    current = [r for r in desktop() if r["pid"] in matches]
    require(len(current) == 1 and current[0]["start"], "unknown process start")
    return current[0]["pid"], current[0]["start"]


def check(first, port, source, tmp, root, now, verdict):
    require(first == owner(port, source), "peer changed before decision")
    command = [str(tmp / "decision"), str(first[0]), str(root), str(now)]
    decision = subprocess.run(command, timeout=8, text=True, capture_output=True)
    require(decision.returncode == 0 and decision.stdout.strip() == "target " + verdict,
            "signed owner or policy did not match " + verdict)
    require(first == owner(port, source), "peer changed after decision")


@contextlib.contextmanager
def stream_policy(first, port, source, tmp, root, now):
    command = [str(tmp / "decision"), str(first[0]), str(root), str(now), "--stream"]
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, bufsize=0, close_fds=True)

    def step(code, response):
        require(first == owner(port, source), "stream peer changed before check")
        require(proc.stdin.write(code) == 1 and select.select([proc.stdout], [], [], 5)[0]
                and proc.stdout.read(1) == response, "unexpected stream verdict")
        require(first == owner(port, source), "stream peer changed after check")

    try:
        yield step
        require(proc.wait(timeout=3) == 0 and not proc.stdout.read(1), "stream control failure")
    finally:
        proc.stdin.close()
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=3)
        proc.stdout.close()


def exercise(proc, gate, tmp, case):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
    from flow_fixture import fixed_service, fixture_writer
    from netguard import paths, util

    svc, _, probes, clock, *_ = fixed_service(case, second_entry=True)
    root = Path(paths.STATE).parent
    svc.tick()
    require(svc.write_status()["egress_review"]["code"] == "observed", "bad fixture state")
    port = gate.getsockname()[1]
    primary = {(name + ":443").encode() for name in PRIMARY}
    control = False
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        require(proc.poll() is None, "Desktop peer exited before receipt")
        if not select.select([gate], [], [], .2)[0]:
            continue
        conn, peer = gate.accept()
        with conn:
            conn.settimeout(4)
            with conn.makefile("rb", buffering=0) as stream:
                first = stream.readline(512).split()
                if len(first) != 3 or first[0] != b"CONNECT" or first[1].lower() not in primary:
                    continue
                for _ in range(48):
                    if stream.readline(2048) == b"\r\n":
                        break
                else:
                    continue
            source = peer[1]
            identity = owner(port, source)
            if not control:
                check(identity, port, source, tmp, root, clock(), "allow")
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                require(conn.recv(3, socket.MSG_WAITALL)[:2] == b"\x16\x03", "no TLS positive control")
                require(owner(port, source) == identity, "changed owner in positive control")
                control = True
                print("PASS signed Desktop peer audit token, local CONNECT and TLS positive control", flush=True)
                continue
            # Exercise fresh, expired, refreshed and locked policy on the exact
            # *pending* connection before any permission is returned to the app.
            check(identity, port, source, tmp, root, clock(), "allow")
            clock.advance(31)
            check(identity, port, source, tmp, root, clock(), "deny")
            svc.tick()
            require(svc.write_status()["phase"] == "protected", "stale fixture")
            check(identity, port, source, tmp, root, clock(), "allow")
            with stream_policy(identity, port, source, tmp, root, clock()) as step:
                files = [root / "status.json", root / "state.json"]
                old = [p.read_bytes() for p in files]
                writer = svc.fixture_writer
                step(b"1", b"A")
                probes.egress_ip = "203.0.113.11"
                require(svc.fast_egress_due() and not svc._fast_finding and old == [f.read_bytes() for f in files],
                        "missing independent quick veto")
                check(identity, port, source, tmp, root, clock(), "deny")
                probes.egress_ip = "203.0.113.10"
                svc.tick()
                require(svc.write_status()["egress_review"]["code"] == "observed", "missing quick recovery")
                check(identity, port, source, tmp, root, clock(), "allow")
                # No callback crossed the negative interval. The original stream
                # must be denied even while a new one is accepted.
                step(b"2", b"D")
                for f, data in zip(files, old):
                    f.write_bytes(data)
                check(identity, port, source, tmp, root, clock(), "deny")
                step(b"3", b"D")
                require(writer.poll() is None, "unexpected fixture exit")
            print("PASS signed Desktop source with synthetic outbound counts, old stream refused after recovery, "
                  "new stream allowed until replay. No NE callbacks.", flush=True)
            print("PASS signed Desktop receiver, stale healthy files and their replay denied with same writer",
                  flush=True)
            probes.claude_ip = probes.egress_ip = "203.0.113.11"
            svc.tick()
            wrong = svc.write_status()
            require(wrong["flow_authorized"] and wrong["egress_review"]["code"] == "mismatch",
                    "same-list mismatch was not distinguished")
            check(identity, port, source, tmp, root, clock(), "deny")
            notes = [root / name for name in ("strict.bound", "strict.target")]
            original = [note.read_text() for note in notes]
            for note in notes:
                note.unlink()
            probes.claude_ip = probes.egress_ip = "203.0.113.10"
            svc.tick()
            lost = svc.write_status()
            require(lost["flow_authorized"] and lost["egress_review"]["code"] == "no_target",
                    "missing ordinary grant control")
            check(identity, port, source, tmp, root, clock(), "deny")
            for note, content in zip(notes, original):
                util.write_text(str(note), content, mode=0o600)
            require(svc.write_status()["egress_review"]["code"] == "unavailable", "old grant after rewrite")
            check(identity, port, source, tmp, root, clock(), "deny")
            svc.tick()
            require(svc.write_status()["egress_review"]["code"] == "observed", "missing fresh pair")
            check(identity, port, source, tmp, root, clock(), "allow")
            print("PASS signed Desktop receiver denied same-list change, missing registration and "
                  "repaint, fresh pair accepted only by receiver", flush=True)
            svc.fixture_writer.kill()
            svc.fixture_writer.wait(timeout=3)
            check(identity, port, source, tmp, root, clock(), "deny")
            fixture_writer(case, svc)
            check(identity, port, source, tmp, root, clock(), "deny")
            svc.tick()
            require(svc.write_status()["egress_review"]["code"] == "observed", "fresh writer missing")
            check(identity, port, source, tmp, root, clock(), "allow")
            print("PASS signed Desktop receiver denied dead and replaced fixture writer before TLS, "
                  "fresh sample accepted only by receiver", flush=True)
            probes.claude_ip = "192.0.2.73"
            svc.tick()
            require(svc.read_guard()["lockdown"], "failed to lock")
            check(identity, port, source, tmp, root, clock(), "deny")
            require(not select.select([conn], [], [], .1)[0], "data before CONNECT authorization")
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            require(conn.recv(1) == b"" and proc.poll() is None, "did not close without TLS on refusal")
            print("PASS pending signed Desktop CONNECT: allow/expire/renew/lock, stale status veto, "
                  "403 then EOF before TLS. Receiver only, no system enforcement.", flush=True)
            return
    require(False, "missing two primary Desktop CONNECT attempts")


def run(tmp):
    from netguard.launcher import verify_signature

    require(not desktop(), "existing Desktop guest")
    mac = Path(__file__).resolve().parents[2]
    subprocess.run(["/usr/bin/xcrun", "swiftc", "-swift-version", "5", "-parse-as-library",
                    "-DNETGUARD_FILTER_TESTS", "-target", "x86_64-apple-macos13.0", "-o", str(tmp / "decision"),
                    "ci/ProbeDecision.swift", "WatchLease.swift", "extension/FlowPolicy.swift", "extension/Identity.swift",
                    "extension/StreamPolicy.swift", "-framework", "Security"], cwd=mac, check=True, timeout=90)
    verify_signature(BUNDLE, False)
    env = {k: os.environ[k] for k in ("USER", "HOME", "LOGNAME", "TMPDIR", "PATH", "LANG")}
    case = unittest.TestCase()
    with socket.socket() as gate:
        gate.bind(("127.0.0.1", 0))
        gate.listen(48)
        args = [str(BUNDLE / "Contents/MacOS/Claude"), "--proxy-server=http://127.0.0.1:%d" % gate.getsockname()[1]]
        proc = subprocess.Popen(args, env=env, cwd=tmp, start_new_session=True, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            exercise(proc, gate, tmp, case)
        finally:
            case.doCleanups()
            if proc.poll() is None and os.getpgid(proc.pid) == proc.pid:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)
