"""Receiver-side decisions and a separate macOS child sandbox control. No NE activation."""
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import unittest


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def client_env(home, endpoint):
    return {"HOME": str(home), "TMPDIR": str(home), "PATH": "/usr/bin:/bin",
            "LANG": "en_US.UTF-8", "TERM": "dumb", "CLAUDE_CONFIG_DIR": str(home / ".claude"),
            "ANTHROPIC_API_KEY": "local-test-placeholder", "ANTHROPIC_BASE_URL": endpoint,
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
            "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1", "CLAUDE_CODE_MAX_RETRIES": "0",
            "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1"}


def arguments():
    return ["--bare", "--no-session-persistence", "--tools", "",
            "--model", "claude-sonnet-4-6", "-p", "local test"]


def client(binary, home, port, sandbox=None):
    endpoint = "http://127.0.0.1:%d" % port
    env = client_env(home, endpoint)
    if binary:
        args = [str(binary)] + arguments()
        if sandbox:
            require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "Disposable VM only")
            args.extend(["--debug-file", str(home / "diagnostic")])
            args = sandbox + args
    else:
        args = ["/usr/bin/curl", "-q", "--max-time", "10", "-s", endpoint + "/control"]
    channel = subprocess.PIPE if sandbox else subprocess.DEVNULL
    return subprocess.Popen(args, cwd=home, env=env, stdin=subprocess.DEVNULL, stdout=channel, stderr=channel)


def sandbox_control(port, tmp, profile, stage):
    """Independent negative control. The OS restricts only this new child.
    No running process is reconfigured, and no global policy is installed.
    """
    home = tmp / stage
    home.mkdir(mode=0o700)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen()
        proc = client(tmp / "claude", home, port, sandbox=profile)
        try:
            stdout, stderr = proc.communicate(timeout=35)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
            raise RuntimeError("Child timeout is not evidence of a sandbox denial")
        require(proc.returncode > 0 and not select.select([listener], [], [], 0.5)[0],
                "Expected unsuccessful CLI with zero connections")
        # Never export raw diagnostics, request content or system logs.
        trace = home / "diagnostic"
        lines = (stdout + stderr + (trace.read_bytes() if trace.is_file() else b"")).decode(
            "utf-8", errors="replace").splitlines()
        explicit = any(re.search(r"EPERM|EACCES|operation not permitted", line, re.I) and
                       ("127.0.0.1:%d" % port in line or "connect" in line.lower()) for line in lines)
        predicate = 'eventMessage CONTAINS "network-outbound" AND eventMessage CONTAINS "claude(%d)"' % proc.pid
        records = subprocess.run(["/usr/bin/log", "show", "--last", "60s", "--style", "compact",
                                  "--predicate", predicate], timeout=15, capture_output=True, text=True)
        kernel = any("deny" in line and "network-outbound" in line and "claude(%d)" % proc.pid in line
                     and "127.0.0.1:%d" % port in line for line in records.stdout.splitlines())
        require(kernel or explicit, "Missing explicit connection rejection. Result inconclusive")
        print("PASS", stage, "child only: zero connections, explicit denial from",
              "sandbox log" if kernel else "CLI socket error", flush=True)


def check_socket_owner(peer, pid, port):
    # Require a live outbound connection from the exact child PID to our listener.
    out = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:ESTABLISHED",
                          "-Fpn"], capture_output=True, text=True, timeout=4, check=False)
    fields = out.stdout.splitlines()
    require(out.returncode == 0 and "p%d" % pid in fields and
            "n127.0.0.1:%d->127.0.0.1:%d" % (peer[1], port) in fields, "cannot prove socket owner")


def run_peer(port, tmp, root, now, stage, expectation, use_cli):
    # The CLI may queue more than one connection. Discard any pending sockets
    # before comparing the next process at the same loopback endpoint.
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen()
        listener.settimeout(20)
        port = listener.getsockname()[1]
        exercise(listener, port, tmp, root, now, stage, expectation, use_cli)
        return port


def exercise(listener, port, tmp, root, now, stage, expectation, use_cli):
    home = tmp / (stage + "-" + expectation.replace(" ", "-"))
    home.mkdir(mode=0o700)
    proc = client(tmp / "claude" if use_cli else None, home, port)
    try:
        conn, peer = listener.accept()
        with conn:
            conn.settimeout(6)
            check_socket_owner(peer, proc.pid, port)
            header = conn.recv(4096, socket.MSG_PEEK)
            require(header.startswith(b"POST /v1/messages") if use_cli else
                    header.startswith(b"GET /control "), "unexpected request from " + expectation)
            decision = subprocess.run([str(tmp / "decision"), str(proc.pid), str(root), str(now)],
                                      text=True, capture_output=True, timeout=6)
            if decision.returncode:
                print("Audit lookup status:", decision.returncode)
            require(decision.returncode == 0 and decision.stdout.strip() == expectation,
                    "signature or policy did not match " + stage + " " + expectation)
            check_socket_owner(peer, proc.pid, port)
            # The decision is made after TCP has connected. Denied requests stop
            # here. Allowed requests reach the stand-in service, never an API.
            if expectation.endswith("allow"):
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            print("PASS receiver policy", stage, expectation, flush=True)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("GITHUB_RUN_ID") and
            os.geteuid() != 0 and not Path("/Library/NetGuard").exists(), "VM only")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
    from flow_fixture import enrollment_fixture, fixed_service, fixture_writer
    from netguard import launcher, paths
    tmp = Path(sys.argv[1]).resolve(strict=True)
    require(tmp.parent == Path(os.environ["RUNNER_TEMP"]).resolve() and
            tmp.name.startswith("ng-peer."), "expected private runner directory")
    case = unittest.TestCase()
    try:
        service, _, probes, clock, *_ = fixed_service(case)
        service.tick()
        require(service.write_status()["phase"] == "protected", "bad service fixture")
        root = Path(paths.STATE).parent
        port = 0
        for stage, decision in [("healthy", "allow"), ("expired", "deny"),
                                ("renewed", "allow"), ("locked", "deny")]:
            if stage == "expired":
                clock.advance(31)
            elif stage == "renewed":
                service.tick()
                require(service.write_status()["phase"] == "protected", "failed to renew the stale fixture")
            elif stage == "locked":
                # Deliberately keep a fresh green status file alongside the
                # newly committed lockdown. Expiry cannot explain this drop.
                probes.claude_ip = "192.0.2.73"
                service.tick()
                require(service.read_guard()["lockdown"], "bad lock fixture")
            port = run_peer(port, tmp, root, clock(), stage, "target " + decision, True)
            run_peer(port, tmp, root, clock(), stage, "control allow", False)
        print("PASS live socket attribution and fixture decisions. NE NOT LOADED.")
        sandbox_control(port, tmp, ["/usr/bin/sandbox-exec", "-p",
                                    "(version 1)(allow default)(deny network-outbound)"], "sandbox-control")
        with socket.socket() as allowed:
            allowed.bind(("127.0.0.1", 0))
            sandbox_control(port, tmp, launcher.sandbox(allowed.getsockname()[1]), "netguard-profile")
        run_peer(port, tmp, root, clock(), "after-sandbox", "control allow", False)
        probes.claude_ip = "203.0.113.10"
        service.release(out=lambda *_: None)
        service.tick()
        require(service.write_status()["phase"] == "protected", "release failed")
        run_peer(port, tmp, root, clock(), "after-release", "target allow", True)
        service.fixture_writer.kill()
        service.fixture_writer.wait(timeout=3)
        run_peer(port, tmp, root, clock(), "watch-lost", "target deny", True)
        run_peer(port, tmp, root, clock(), "watch-lost", "control allow", False)
        fixture_writer(case, service)
        run_peer(port, tmp, root, clock(), "watch-replaced", "target deny", True)
        service.tick()
        require(service.write_status()["egress_review"]["code"] == "observed", "fresh sample missing")
        run_peer(port, tmp, root, clock(), "watch-fresh", "target allow", True)
        print("PASS signed CLI receiver denied dead and replaced fixture writer, fresh sample accepted.")
        target_root, at = enrollment_fixture(case)
        run_peer(port, tmp, target_root, at, "enrolled", "target allow", True)
        review = target_root / "status.json"
        approved = review.read_bytes()
        for stage in ("before-marker", "mismatch", "replaced"):
            if stage == "replaced":
                review.write_bytes(approved)
                marker = target_root / "strict.target"
                marker.unlink()
                marker.write_text("b" * 64 + "\n")
                marker.chmod(0o600)
            else:
                review.write_bytes((target_root / stage).read_bytes())
            run_peer(port, tmp, target_root, at, stage, "target deny", True)
            run_peer(port, tmp, target_root, at, stage, "control allow", False)
        print("PASS enrollment and same-list mismatch on live peers, receiver only, NE NOT LOADED.")
        # Simulate a stale ordinary status alongside either surviving file.
        # The signed client is a new process each time, with no prior history.
        review.write_bytes((target_root / "before-marker").read_bytes())
        for name in ("strict.target", "strict.bound"):
            marker = target_root / name
            marker.unlink()
            run_peer(port, tmp, target_root, at, name + "-missing", "target deny", True)
            run_peer(port, tmp, target_root, at, name + "-missing", "control allow", False)
            marker.write_text("a" * 64 + "\n")
            marker.chmod(0o600)
        print("PASS fresh signed peer denied with either registration file missing, control allowed")
        for name in ("strict.target", "strict.bound"):
            (target_root / name).unlink()
        run_peer(port, tmp, target_root, at, "both-missing", "target deny", True)
        run_peer(port, tmp, target_root, at, "both-missing", "control allow", False)
        print("PASS fresh signed peer denied with both files gone and ordinary grant, control allowed")
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from cli_relay import verify_relay
        verify_relay(case, tmp, client_env, arguments)
    finally:
        case.doCleanups()


if __name__ == "__main__":
    main()
