"""Exercise an established socket and a stale port across PF revocation.

Only disposable hosted PF fixtures may call this. The supervisor never gives
a worker sole custody of a listening socket. A replacement gets a new port.
The local gate has no upstream. No ordinary proof can authorize raw forwarding.
"""
import contextlib
import errno
import os
import select
import signal
import socket
import subprocess
import sys

from client_fence import GID, LOOP, command, control, guest, identity, require
from client_offline import listing

PENDING = """
import socket, sys
with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=3) as s:
    s.sendall(b'initial')
    if sys.stdin.buffer.read(1) != b'x':
        sys.exit(93)
    try:
        s.sendall(b'after')
    except OSError:
        pass
    print('attempt', flush=True)
    sys.stdin.buffer.read(1)
"""

HOLDER = """
import signal, socket, sys
try:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM, fileno=0)
    if listener.getsockname() != ('127.0.0.1',int(sys.argv[1])):
        sys.exit(94)
except OSError as exc:
    sys.exit(exc.errno)
print('custody', flush=True)
signal.pause()
"""


@contextlib.contextmanager
def child(user, gid, program, value, *, listener=None):
    options = identity(user, gid)
    # Use a standard descriptor across Apple's Python launcher rather
    # than assuming an arbitrary descriptor survives the launcher.
    options.update(stdin=listener or subprocess.PIPE, stdout=subprocess.PIPE)
    cmd = command(user, gid, ["/usr/bin/python3", "-IB", "-c", program, str(value)])
    proc = subprocess.Popen(cmd, env={"PATH": "/usr/bin:/bin"}, cwd="/tmp", **options)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=3)
        if proc.stdin:
            proc.stdin.close()
        proc.stdout.close()


def expect(proc, token):
    ready = bool(select.select([proc.stdout], [], [], 4)[0] and proc.stdout.readline().strip() == token)
    print("OBS child", token.decode(), ready, "status", proc.poll(), flush=True)
    require(ready, "missing child signal")


def exclusive(port):
    with socket.socket() as challenger:
        challenger.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            challenger.bind((LOOP, port))
        except OSError as exc:
            require(exc.errno == errno.EADDRINUSE, "unexpected custody error")
        else:
            require(False, "listener port available during worker outage")


def rotate(user, pf, gate, fresh, replace):
    require(guest() == user and os.getuid() == 0 and sys.argv[1:] == ["--fixture"], "hosted only")
    old = gate.getsockname()[1]
    require(fresh.getsockname()[1] != old and pf.packet_count("ng_vm_gate") > 0, "unproven old endpoint")
    with child(user, GID, PENDING, old) as client:
        require(select.select([gate], [], [], 5)[0], "no established socket")
        with gate.accept()[0] as conn:
            conn.settimeout(2)
            require(conn.recv(7, socket.MSG_WAITALL) == b"initial", "initial socket not usable")
            with child(user, user.pw_gid, HOLDER, old, listener=gate) as worker:
                expect(worker, b"custody")
                listing(old, True, owner=worker.pid)
                worker.kill()
                require(worker.wait(timeout=4) == -signal.SIGKILL, "worker did not exit")
            exclusive(old)
            # Leave both endpoints of the established stream open. PF alone
            # must prevent the next bytes before the supervisor closes it.
            replace(None, source=conn.getpeername()[1])
            before = pf.packet_count("ng_vm_inflight")
            client.stdin.write(b"x")
            client.stdin.flush()
            expect(client, b"attempt")
            if select.select([conn], [], [], .7)[0]:
                try:
                    require(not conn.recv(16), "post-veto payload received")
                except ConnectionResetError:
                    pass
            require(pf.packet_count("ng_vm_inflight") > before, "no established-stream denial")
            control(user, pf, gate, False, "ng_vm_sealed")
            control(user, pf, fresh, False, "ng_vm_tcp4")
            print("PASS listener retained on worker death, PF alone stopped established writes and new sockets",
                  flush=True)
    gate.close()
    with socket.socket() as replacement:
        replacement.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        replacement.bind((LOOP, old))
        replacement.listen(8)
        control(user, pf, replacement, True, "ng_vm_sealed", ordinary=True)
        control(user, pf, replacement, False, "ng_vm_sealed")
        print("OBS separate retired-stream PF hits", pf.packet_count("ng_vm_inflight"), flush=True)
        try:
            replace(replacement)
        except SystemExit as exc:
            require(str(exc).endswith("stale endpoint"), "unexpected stale decision")
        else:
            require(False, "old port reauthorized")
        from client_verdict import recover_local
        try:
            replace(fresh)
        except SystemExit as exc:
            require(str(exc).endswith("new TLS pair required"), "unexpected restart decision")
        else:
            require(False, "restarted without new evidence")
        recover_local(replace, fresh)
        control(user, pf, fresh, True, "ng_vm_gate")
        control(user, pf, replacement, False, "ng_vm_tcp4")
        control(user, pf, replacement, True, "ng_vm_tcp4", ordinary=True)
        print("PASS different listener rebound the old port, no stale permission during hold or recovery, "
              "only a fresh gate accepted selected TCP", flush=True)
