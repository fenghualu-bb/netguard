"""Guest-only signed Desktop experiment. All listeners are loopback sinks.

No forwarding, login, TLS termination, certificate installation, system policy,
or configuration changes. A CONNECT and a TLS record are counted separately.
"""
import contextlib
import errno
import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time


LOOP = "127.0.0.1"
APP = Path("/Applications/Claude.app")
EXECUTABLE = APP / "Contents/MacOS/Claude"


def require(ok, reason):
    if not ok:
        raise SystemExit("FAIL Desktop guard: " + reason)


def clean_guest():
    expected = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push",
                    GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222",
                    RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="macOS")
    arch = os.getenv("NG_CLIENT_ARCH") if os.getenv("NG_SIGNED_GUEST") == "fence-desktop" else "x86_64"
    require(all(os.environ.get(k) == v for k, v in expected.items())
            and os.environ.get("GITHUB_RUN_ID", "").isdigit() and sys.platform == "darwin"
            and arch in ("x86_64", "arm64") and os.uname().machine == arch
            and sys.flags.isolated and not sys.flags.optimize
            and os.getuid() == os.geteuid() != 0, "dedicated disposable Mac job required")
    account = pwd.getpwuid(os.getuid())
    require(account.pw_name == "runner" and Path.home() == Path(account.pw_dir), "unexpected runner")
    require(not any(name.upper().startswith(("CLAUDE", "ANTHROPIC", "AWS_", "BEDROCK_", "VERTEX_",
                                              "GOOGLE_APPLICATION_CREDENTIALS", "DYLD_"))
                    or name.upper().endswith(("_TOKEN", "_API_KEY", "_PASSWORD", "_PROXY"))
                    for name in os.environ), "authentication or proxy environment present")
    pristine_home()
    require(not any(os.path.lexists(name) for name in ("/Library/NetGuard", "/Applications/NetGuard.app",
                                                        "/Applications/FlClash.app")), "dirty guest")
    tmp = Path(sys.argv[1]).resolve(strict=True)
    require(tmp.parent == Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
            and tmp.name.startswith("ng-desktop.") and tmp.is_dir() and tmp.stat().st_uid == os.getuid()
            and stat.S_IMODE(tmp.stat().st_mode) == 0o700 and EXECUTABLE.resolve(strict=True) == EXECUTABLE
            and os.access(EXECUTABLE, os.X_OK), "expected private fixture and installed Desktop")
    return tmp


def pristine_home():
    # Presence checks only. Never open, copy, import or remove account material.
    locations = (".claude", ".claude.json", ".config/claude", ".config/claude-code", ".config/anthropic",
                 ".aws/credentials", ".config/gcloud/application_default_credentials.json",
                 "Library/Application Support/Claude", "Library/Application Support/com.follow.clash",
                 "Library/Application Support/com.anthropic.claudefordesktop",
                 "Library/Preferences/com.anthropic.claudefordesktop.plist",
                 "Library/Caches/com.anthropic.claudefordesktop")
    require(not any(os.path.lexists(Path.home() / p) for p in locations), "existing account or app profile")


def environment(folder):
    folder.mkdir(mode=0o700)
    for name in ("home", "profile", "tmp"):
        (folder / name).mkdir(mode=0o700)
    home = str(folder / "home")
    return dict(HOME=home, CFFIXED_USER_HOME=home, TMPDIR=str(folder / "tmp") + "/",
                USER="runner", LOGNAME="runner", SHELL="/bin/zsh", PATH="/usr/bin:/bin:/usr/sbin:/sbin",
                LANG="en_US.UTF-8", LC_CTYPE="UTF-8")


def desktop_sandbox(port):
    """Electron uses local Unix sockets. Restrict all IP traffic independently."""
    from netguard.launcher import SANDBOX

    require(type(port) is int and 0 < port <= 65535, "invalid local listener")
    return [SANDBOX, "-p", '(version 1)(allow default)'
            '(deny network-outbound (remote ip))(deny network-inbound (local ip))'
            '(allow network-outbound (remote tcp "localhost:%d"))' % port]


def errors(stream, flags):
    # Drain the pipe to avoid a blocked child. Retain no credentials, hostnames,
    # paths, stderr text, or crash reports; emit only preselected booleans.
    patterns = {
        "permission": rb"permission denied|operation not permitted|eacces|eperm",
        "sandbox": rb"sandbox_init|seatbelt|sandbox profile|already sandboxed",
        "ipc": rb"singleton|unix.socket|singletonlock|mach_port|socketpair",
        "long_path": rb"enametoolong|too long|sun_path",
        "crashpad": rb"crashpad|crash reporter",
        "fatal": rb"fatal|uncaught exception|check failed|abort trap",
        "gpu": rb"gpu process|gpu-process|gpu_process_host",
        "flags": rb"command.line|argument|flag|unsupported|switch",
        "quit": rb"quitting|quit|exiting|shutdown",
        "profile": rb"user.data.dir|app support|application support|failed to create directory",
    }
    with stream:
        while True:
            part = stream.readline(8192)
            if not part:
                return
            for key, pattern in patterns.items():
                if re.search(pattern, part, re.I):
                    flags.add(key)


def listener():
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((LOOP, 0))
    sock.listen(32)
    return sock


def sandbox_controls(tmp, gate, canary):
    """The same profile must deny the wrong TCP port AND UDP, without touching a remote."""
    probe = """
import errno, os, socket, sys
gate, other = map(int, sys.argv[1:])
path = os.path.join(os.environ['TMPDIR'], 'ipc')
with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
    server.bind(path)
    server.listen(1)
    client.connect(path)
    peer, _ = server.accept()
    peer.close()
with socket.create_connection(('127.0.0.1', gate), timeout=2) as s:
    s.sendall(b'control')
for af, host, kind, port in [(socket.AF_INET, '127.0.0.1', socket.SOCK_STREAM, other),
                             (socket.AF_INET6, '::1', socket.SOCK_STREAM, other),
                             (socket.AF_INET, '127.0.0.1', socket.SOCK_DGRAM, gate),
                             (socket.AF_INET6, '::1', socket.SOCK_DGRAM, gate)]:
    with socket.socket(af, kind) as s:
        s.settimeout(2)
        try:
            if kind == socket.SOCK_DGRAM:
                s.sendto(b'control', (host, port))
            else:
                s.connect((host, port))
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EACCES):
                sys.exit(2)
        else:
            sys.exit(1)
"""
    port, other = gate.getsockname()[1], canary.getsockname()[1]
    cmd = desktop_sandbox(port) + [sys.executable, "-IB", "-c", probe, str(port), str(other)]
    child = subprocess.run(cmd, env=environment(tmp / "control"), cwd=tmp, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    require(child.returncode == 0 and select.select([gate, canary], [], [], 1)[0] == [gate],
            "inconclusive independent sandbox controls")
    conn, _ = gate.accept()
    with conn:
        conn.settimeout(2)
        require(conn.recv(7, socket.MSG_WAITALL) == b"control", "control not received")
    print("PASS independent sandbox control: Unix IPC, local TCP, explicit other TCP and UDP v4/v6 denials",
          flush=True)


@contextlib.contextmanager
def signed_child(tmp, phase, permit, other):
    from desktop import desktop
    from netguard.launcher import verify_signature

    require(not desktop(), "existing Desktop process")
    pristine_home()
    verify_signature(APP, False)
    folder = tmp / phase
    folder.mkdir(mode=0o700)
    # Exactly one launch on an unused hosted guest. Never reuse its profile.
    # The fault injection offers a second loopback-only proxy. The sandbox
    # can only use the first, even when its listener disappears.
    env = {key: os.environ[key] for key in ("USER", "HOME", "LOGNAME", "TMPDIR", "PATH", "LANG")}
    args = [str(EXECUTABLE), "--disable-gpu",
            "--proxy-server=http://127.0.0.1:%d,http://127.0.0.1:%d" % (permit, other)]
    print("VM signed Desktop", phase, flush=True)
    proc = subprocess.Popen(desktop_sandbox(permit) + args, env=env, cwd=folder, start_new_session=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    flags = set()
    reader = threading.Thread(target=errors, args=(proc.stdout, flags), daemon=True)
    reader.start()
    try:
        end = time.monotonic() + 8
        while not any(r["pid"] == proc.pid and r["path"] == str(EXECUTABLE) for r in desktop()):
            require(proc.poll() is None and time.monotonic() < end, "signed app not running under sandbox")
            time.sleep(.1)
        yield proc
    finally:
        early = proc.poll()
        if early is None:
            require(os.getpgid(proc.pid) == proc.pid, "unexpected process group")
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=4)
        reader.join(timeout=2)
        print("OBS Desktop diagnostics: early_exit=%s status=%s" % (early is not None, early),
              " ".join("%s=%s" % (key, key in flags) for key in
                       ("permission", "sandbox", "ipc", "long_path", "crashpad", "fatal", "gpu", "profile",
                        "flags", "quit")),
              flush=True)
        end = time.monotonic() + 5
        while desktop():
            require(time.monotonic() < end, "Desktop helpers did not exit")
            time.sleep(.1)


def audit(proc, permit, seen):
    """Reject any sampled connected Internet socket outside the one local port."""
    from desktop import desktop

    pids = {row["pid"] for row in desktop()}
    require(proc.poll() is None and proc.pid in pids, "app exit cannot prove denial")
    seen.update(pids)
    result = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(map(str, sorted(pids))),
                             "-i", "-Fpn"], capture_output=True, timeout=5)
    require(result.returncode in (0, 1) and not result.stderr, "socket audit unavailable")
    for field in result.stdout.splitlines():
        if field.startswith(b"n") and b"->" in field:
            require(re.fullmatch(rb"n127\.0\.0\.1:\d+->127\.0\.0\.1:%d" % permit, field),
                    "unexpected Desktop or helper socket")


def positive(proc, sink, other, proxy):
    from desktop import app_owns, PRIMARY

    port = sink.getsockname()[1]
    deadline = time.monotonic() + 38
    seen = set()
    count = attempts = primary = 0
    while time.monotonic() < deadline:
        audit(proc, port, seen)
        ready = select.select([sink, other], [], [], .25)[0]
        require(other not in ready, "nonpermitted listener reached")
        if sink not in ready:
            continue
        conn, peer = sink.accept()
        attempts += 1
        with conn:
            conn.settimeout(3)
            try:
                if proxy:
                    # Count CONNECTs and discard the remaining headers.
                    with conn.makefile("rb") as stream:
                        first = stream.readline(512).split()
                        if len(first) != 3 or first[0] != b"CONNECT":
                            continue
                        count += 1
                        if first[1].lower() not in {(name + ":443").encode() for name in PRIMARY}:
                            continue
                        primary += 1
                        for _ in range(64):
                            if stream.readline(2048) == b"\r\n":
                                break
                        else:
                            continue
                    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                # Never terminate TLS. Stop at the first record and close the
                # accepted stream to revoke this local sink's only permission.
                if conn.recv(3, socket.MSG_WAITALL)[:2] != b"\x16\x03":
                    continue
                require(app_owns(port, os.getpid(), peer[1]), "unattributed TLS connection")
                audit(proc, port, seen)
                conn.shutdown(socket.SHUT_RDWR)
                print("PASS signed socket pair: local TLS record, CONNECT count", count, flush=True)
                return seen
            except (ConnectionError, socket.timeout):
                continue
    print("OBS Desktop listeners: processes", len(seen), "accepts", attempts, "CONNECT", count,
          "primary", primary, flush=True)
    evidence = subprocess.run(["/usr/bin/log", "show", "--last", "50s", "--style", "compact", "--info",
                               "--predicate", 'eventMessage CONTAINS "deny" AND eventMessage CONTAINS "Claude"'],
                              capture_output=True, timeout=20)
    records = [row for row in evidence.stdout.splitlines()
               if any(b"(%d)" % pid in row for pid in seen)]
    for key in (b"network-outbound", b"network-bind", b"file-write", b"process-exec",
                b"mach-lookup", b"network-inbound", b"network-socket"):
        print("OBS Desktop denied", key.decode("ascii"), sum(key in row for row in records), flush=True)
    require(False, "no app-owned local TLS record")


def observe(proc, permit, canary, seconds, reject=None):
    # When revoked, any additional CONNECT is refused locally. With the gate
    # gone there is no proxy listener, and the direct sink must remain empty.
    seen = set()
    rejected = 0
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        audit(proc, permit, seen)
        ready = select.select([canary] + ([reject] if reject else []), [], [], .2)[0]
        require(canary not in ready, "direct canary reached")
        if reject in ready:
            conn, _ = reject.accept()
            with conn:
                conn.settimeout(.4)
                with contextlib.suppress(OSError):
                    if conn.recv(8, socket.MSG_WAITALL) == b"CONNECT ":
                        rejected += 1
                        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
    require(proc.poll() is None, "Desktop did not survive observation")
    print("OBS live Desktop, no sampled bypass, rejected CONNECT count", rejected, flush=True)
    return seen


def main():
    tmp = clean_guest()
    sys.path[:0] = [str(Path(__file__).resolve().parents[i]) for i in (1, 2)]
    if os.environ.get("NG_SIGNED_GUEST") == "fence-desktop":
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import client_fence
        client_fence.main()
        return
    if os.environ.get("NG_SIGNED_GUEST") == "desktop-peer":
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import client_desktop
        client_desktop.run(tmp)
        return
    require(os.environ.get("NG_SIGNED_GUEST") == "desktop", "unknown guest role")
    # Darwin sockaddr_un paths have a small fixed limit. Keep Chromium's
    # generated singleton socket names clear of long runner checkout paths.
    with tempfile.TemporaryDirectory(prefix="ngd-", dir="/tmp") as short:
        experiment(Path(short))


def experiment(tmp):
    with listener() as gate, listener() as canary, socket.socket() as reserved:
        sandbox_controls(tmp, gate, canary)
        port, other = gate.getsockname()[1], canary.getsockname()[1]
        with signed_child(tmp, "proxy", port, other) as proc:
            seen = positive(proc, gate, canary, True)
            seen.update(observe(proc, port, canary, 4, reject=gate))
            gate.close()
            # Leave the now-dead port bound but not listening. It cannot
            # become a different service during either remaining observation.
            reserved.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            reserved.bind((LOOP, port))
            with socket.socket() as control:
                control.settimeout(2)
                require(control.connect_ex((LOOP, port)) == errno.ECONNREFUSED, "gate still listening")
            seen.update(observe(proc, port, canary, 14))
        # Include late attempts until the entire app tree has exited. Never
        # reuse an old queued connection as the positive control below.
        require(not select.select([canary], [], [], .5)[0], "late direct connection")
        records = subprocess.run(["/usr/bin/log", "show", "--last", "45s", "--style", "compact", "--info",
                                  "--predicate", 'eventMessage CONTAINS "network-outbound" AND '
                                  'eventMessage CONTAINS "127.0.0.1:%d"' % other],
                                 timeout=20, capture_output=True)
        denied = sum(b"deny" in row and any(b"(%d)" % pid in row for pid in seen)
                     for row in records.stdout.splitlines())
        print("OBS wrong-port matching kernel denial count", denied, flush=True)
        with socket.create_connection((LOOP, other), timeout=2) as client:
            client.sendall(b"control")
            with canary.accept()[0] as pair:
                pair.settimeout(2)
                require(pair.recv(7, socket.MSG_WAITALL) == b"control", "inactive wrong-port trap")
        require(records.returncode == 0 and denied > 0, "no explicit wrong-port denial evidence")
    print("PASS logged-out signed Desktop loopback controls only; no external destination tested", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit("FAIL Desktop guard (" + type(exc).__name__ + ")")
