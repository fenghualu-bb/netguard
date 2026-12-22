"""Disposable guest only. Can an independent observer confirm BOTH accepted FDs?

A one-shot fixture for systems where the ordinary client cannot see an
unrelated privileged receiver. The driver already knows both test children.
The caller cannot choose a PID, a command, a host or a receiver. All TCP
sockets stay empty. Nothing installs, grants network access or changes the
production peer check. There is no connection to the release interface.
"""
import contextlib
import os
from pathlib import Path
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from client_fence import LOOP, ROLE, command, guest, identity, require
from netguard import control, procs, tcp_inventory, util

# The independent receiver never reads a hostname, an address or a port.
# It delays accept until the observer has run a negative control.
RECEIVER = r"""
import os, socket, sys
if sys.platform != "darwin" or not sys.flags.isolated or os.getuid() != 0:
    sys.exit(91)
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(4)
    print(listener.getsockname()[1], flush=True)
    if sys.stdin.buffer.read(1) != b"A":
        sys.exit(92)
    with listener.accept()[0] as conn:
        conn.settimeout(12)
        print(conn.getpeername()[1], flush=True)
        if conn.recv(1) != b"":
            sys.exit(93)
"""


def read_exact(conn, n):
    result = bytearray()
    while len(result) < n:
        data = conn.recv(n - len(result))
        require(data, "early witness EOF")
        result.extend(data)
    return bytes(result)


def matches(reply, challenge, pair):
    return reply == challenge + struct.pack("!HH", *pair)


def ordinary():
    user = guest()
    parent = os.getppid()
    require(ROLE == "fence-probe" and os.getuid() == user.pw_uid != 0 and parent > 1
            and len(sys.argv) == 2, "ordinary witness guest only")
    path = Path(sys.argv[1])
    require(path.parent.parent == Path("/private/tmp") and path.parent.name.startswith("ng-pair-")
            and path.name == "judge" and path.parent.lstat().st_uid == 0
            and stat.S_ISDIR(path.parent.lstat().st_mode)
            and not path.parent.lstat().st_mode & 0o022 and stat.S_ISSOCK(path.lstat().st_mode),
            "unexpected guest path")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as witness:
        witness.settimeout(10)
        witness.connect(str(path))
        challenge = os.urandom(16)
        witness.sendall(challenge)
        port, = struct.unpack("!H", read_exact(witness, 2))
        require(1024 < port < 65536 and control.peer_uid(witness) == 0
                and control.peer_pid(witness) == parent == os.getppid(), "untrusted guest observer")
        with socket.create_connection((LOOP, port), timeout=2) as sock:
            pair = sock.getsockname()[1], port
            witness.sendall(struct.pack("!H", pair[0]))
            reply = read_exact(witness, 20)
            require(control.peer_uid(witness) == 0 and control.peer_pid(witness) == parent == os.getppid()
                    and sock.getsockname() == (LOOP, pair[0]) and sock.getpeername() == (LOOP, pair[1])
                    and not select.select([sock], [], [], 0)[0] and matches(reply, challenge, pair)
                    and not matches(reply, bytes([challenge[0] ^ 1]) + challenge[1:], pair)
                    and not matches(reply, challenge, pair[::-1]), "ambiguous guest confirmation")
            # No TCP bytes even on success. The observer cannot approve a
            # subsequent socket or skip the normal launch policy.
        witness.sendall(b"C")


def descriptor(pid, first, second, *, empty=False):
    result = util.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP",
                       "-sTCP:ESTABLISHED", "-Fpfn"], timeout=2)
    if empty:
        require(result.returncode == 1 and not result.stderr and not result.stdout,
                "unaccepted descriptor check inconclusive")
        return False
    require(result.returncode == 0 and not result.stderr and result.stdout,
            "missing guest descriptor evidence")
    return tcp_inventory.descriptor_match(result.stdout, pid, first, second)


def instance(proc, uid):
    row = procs.current(proc.pid)
    require(proc.poll() is None and row and row["start"] and row["pid"] == proc.pid
            and row["uid"] == row["ruid"] == uid and row["ppid"] == os.getpid(),
            "unexpected guest child")
    return row["pid"], row["start"], row["path"]


def number(proc):
    require(select.select([proc.stdout], [], [], 5)[0], "guest receiver timeout")
    value = int(proc.stdout.readline(8))
    require(1024 < value < 65536, "guest receiver port unavailable")
    return value


def cleanup(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=3)
    for stream in (proc.stdin, proc.stdout):
        if stream is not None:
            stream.close()


def exercise(user):
    require(ROLE == "fence-probe" and os.getuid() == 0 and guest() == user and sys.argv[1:] == ["--fixture"],
            "isolated observer only")
    with contextlib.ExitStack() as scope:
        tmp = scope.enter_context(tempfile.TemporaryDirectory(dir="/private/tmp", prefix="ng-pair-"))
        path = Path(tmp) / "judge"
        listener = scope.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        listener.settimeout(5)
        listener.bind(str(path))
        os.chmod(path, 0o600)
        os.chown(path, user.pw_uid, user.pw_gid)
        listener.listen(1)
        os.chmod(tmp, 0o711)  # No other user can create or replace the directory entry.
        receiver = subprocess.Popen(["/usr/bin/python3", "-ISB", "-c", RECEIVER], cwd="/",
                                    env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
        scope.callback(cleanup, receiver)
        port = number(receiver)
        service = instance(receiver, 0)
        args = command(user, user.pw_gid, ["/usr/bin/python3", "-IB", str(Path(__file__).resolve()), str(path)])
        env = {k: os.environ[k] for k in ("GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_REPOSITORY",
                                          "GITHUB_REF", "GITHUB_RUN_ID", "RUNNER_ENVIRONMENT", "RUNNER_OS",
                                          "NG_SIGNED_GUEST", "NG_CLIENT_ARCH")}
        env.update(PATH="/usr/bin:/bin:/usr/sbin:/sbin", HOME=user.pw_dir, LANG="en_US.UTF-8")
        caller = subprocess.Popen(args, cwd="/tmp", env=env, **identity(user, user.pw_gid))
        scope.callback(cleanup, caller)
        local = scope.enter_context(listener.accept()[0])
        listener.close()
        path.unlink()
        os.chmod(tmp, 0o700)
        local.settimeout(5)
        nonce = read_exact(local, 16)
        client = instance(caller, user.pw_uid)
        require(control.peer_uid(local) == user.pw_uid and control.peer_pid(local) == caller.pid,
                "unrelated guest caller")
        local.sendall(struct.pack("!H", port))
        source, = struct.unpack("!H", read_exact(local, 2))
        require(1024 < source < 65536 and source != port and descriptor(caller.pid, source, port)
                and not descriptor(receiver.pid, port, source, empty=True), "queued socket passed acceptance")
        receiver.stdin.write(b"A")
        receiver.stdin.flush()
        require(number(receiver) == source, "different connection accepted")
        require(not descriptor(receiver.pid, source, port) and not descriptor(caller.pid, port, source),
                "reversed descriptor accepted")
        started = time.monotonic()
        require(instance(caller, user.pw_uid) == client and instance(receiver, 0) == service
                and control.peer_pid(local) == caller.pid and control.peer_uid(local) == user.pw_uid
                and descriptor(caller.pid, source, port) and descriptor(receiver.pid, port, source)
                and instance(caller, user.pw_uid) == client and instance(receiver, 0) == service
                and control.peer_pid(local) == caller.pid, "independent witness could not match the pair")
        elapsed = time.monotonic() - started
        require(0 <= elapsed < 2, "observer was too slow")
        local.sendall(nonce + struct.pack("!HH", source, port))
        require(read_exact(local, 1) == b"C" and caller.wait(timeout=3) == 0
                and receiver.wait(timeout=3) == 0, "unconfirmed caller or data reached test receiver")
        print("PASS independent guest observer, kernel Unix peer and accepted TCP descriptors, "
              "queue, reversed pair and stale reply refused, zero TCP payload, elapsed %.3fs" % elapsed,
              flush=True)


if __name__ == "__main__":
    ordinary()
