"""A real CLI connects to an HTTP test double. No kernel-level blocking claim."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def client(binary, home, port):
    endpoint = "http://127.0.0.1:%d" % port
    env = {"HOME": str(home), "TMPDIR": str(home), "PATH": "/usr/bin:/bin",
           "LANG": "en_US.UTF-8", "TERM": "dumb", "CLAUDE_CONFIG_DIR": str(home / ".claude"),
           "ANTHROPIC_API_KEY": "local-test-placeholder", "ANTHROPIC_BASE_URL": endpoint,
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
           "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1", "CLAUDE_CODE_MAX_RETRIES": "0",
           "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1"}
    if binary:
        args = [str(binary), "--bare", "--no-session-persistence", "--tools", "",
                "--model", "claude-sonnet-4-6", "-p", "local test"]
    else:
        args = ["/usr/bin/curl", "-q", "--max-time", "10", "-s", endpoint + "/control"]
    return subprocess.Popen(args, cwd=home, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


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
    from test_direct_mode import enabled
    from netguard import paths
    tmp = Path(sys.argv[1]).resolve(strict=True)
    require(tmp.parent == Path(os.environ["RUNNER_TEMP"]).resolve() and
            tmp.name.startswith("ng-peer."), "expected private runner directory")
    case = unittest.TestCase()
    try:
        service, _, probes, clock, *_ = enabled(case, require_claudeguard=False, exit_check="claude")
        service.tick()
        require(service.write_status()["phase"] == "protected", "bad service fixture")
        root = Path(paths.STATE).parent
        port = 0
        for stage, decision in [("healthy", "allow"), ("expired", "deny"), ("locked", "deny")]:
            if stage == "expired":
                clock.advance(31)
            elif stage == "locked":
                probes.claude_ip = "192.0.2.73"
                service.tick()
                require(service.read_guard()["lockdown"], "bad lock fixture")
            port = run_peer(port, tmp, root, clock(), stage, "target " + decision, True)
            run_peer(port, tmp, root, clock(), stage, "control allow", False)
        print("PASS live socket attribution and fixture decisions. NE NOT LOADED.")
    finally:
        case.doCleanups()


if __name__ == "__main__":
    main()
