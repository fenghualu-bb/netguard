"""Disposable Darwin guest only. No account, real app or external connection.

The parent test already supplied a compiled local stand-in and a relocated
journal. Enumerate only this test's child process, never arbitrary PIDs.
"""
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time


def run(root, runner):
    from netguard import claude, config, freeze, held_sockets, paths, procs
    if not (__debug__ and sys.platform == "darwin" and os.geteuid() == 0
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("GITHUB_RUN_ID")
            and runner.pw_name == "runner" and runner.pw_uid != 0
            and root.parent == Path("/private/tmp") and not os.path.lexists("/Library/NetGuard")
            and Path(paths.STATE).resolve().parent.parent == Path(tempfile.gettempdir()).resolve()
            and not os.path.lexists(freeze._path())):
        raise RuntimeError("Only for a disposable guest under session_continuity.py")
    # Assert the ABI used by held_sockets._active against the selected SDK.
    src = """
    #include <libproc.h>
    #include <stddef.h>
    #define OFFSET(field, n) _Static_assert(offsetof(struct socket_fdinfo, psi.field) == n, #field)
    _Static_assert(sizeof(struct proc_fdinfo) == 8 && sizeof(struct socket_fdinfo) == 792, "size");
    OFFSET(soi_type, 176); OFFSET(soi_protocol, 180); OFFSET(soi_family, 184);
    OFFSET(soi_state, 192); OFFSET(soi_qlen, 194); OFFSET(soi_incqlen, 196);
    OFFSET(soi_snd.sbi_cc, 232); OFFSET(soi_kind, 256);
    OFFSET(soi_proto.pri_tcp.tcpsi_state, 344); OFFSET(soi_proto.pri_in.insi_fport, 264);
    """
    subprocess.run(["/usr/bin/clang", "-x", "c", "-fsyntax-only", "-"], input=src.encode(),
                   check=True, timeout=10)
    for mode in ("empty", "relay", "udp"):
        with ExitStack() as stack:
            listen = stack.enter_context(socket.socket())
            listen.bind(("127.0.0.1", 0))
            listen.listen()
            listen.settimeout(1)
            if mode == "relay":
                inherited = stack.enter_context(socket.create_connection(listen.getsockname(), timeout=1))
                peer = stack.enter_context(listen.accept()[0])
                peer.settimeout(1)
            elif mode == "udp":
                inherited = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                inherited.connect(listen.getsockname())
            else:
                inherited = listen  # listener plus a UNIX socket, no Internet connection
            local, other = socket.socketpair()
            stack.enter_context(local)
            stack.enter_context(other)
            exe = root / "claude"
            child = subprocess.Popen([str(exe)], user=runner.pw_uid, group=runner.pw_gid, extra_groups=(),
                                     pass_fds=(inherited.fileno(), local.fileno()))

            def stop():
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=3)

            stack.callback(stop)
            inherited.close()
            local.close()
            until = time.monotonic() + 2
            while True:
                row = procs.current(child.pid)
                if row and row["path"] == str(exe):
                    break
                assert child.poll() is None and time.monotonic() < until
                time.sleep(.02)
            assert row["uid"] == runner.pw_uid and row["ppid"] == os.getpid()
            manager = freeze.Hold(claude.Engine(config.validate({}), snapshot=lambda: [row]))
            assert manager.hold() == 1
            assert procs.stopped_if_same(row)
            if mode != "empty":
                try:
                    held_sockets.prepare(manager)
                except held_sockets.Error:
                    assert procs.stopped_if_same(row) and manager.count() == 1
                else:
                    raise AssertionError("live old socket accepted")
            if mode == "udp":
                assert manager.terminate() == 1 and not manager.pending()
                print("PASS connected UDP refused and contained")
                continue
            if mode == "relay":
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                peer.close()
            assert held_sockets.prepare(manager) == 0
            assert manager.resume(lambda: True) == 1 and procs.stopped_if_same(row) is False
            assert not manager.pending() and child.poll() is None
            print("PASS %s: same process after socket check, no active old connection" % mode)
