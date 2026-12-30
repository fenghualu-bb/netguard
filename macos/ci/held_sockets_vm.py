"""Disposable Darwin guest only. No account, real app or external connection.

The parent test already supplied a compiled local stand-in and a relocated
journal. Enumerate only this test's child process, never arbitrary PIDs.
"""
from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


def run(root, runner):
    from netguard import claude, config, freeze, held_sockets, paths, procs, session_actions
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
    _Static_assert(PROC_FLAG_INEXIT == 4 && PROC_FLAG_TRACED == 2, "BSD status flags");
    OFFSET(soi_type, 176); OFFSET(soi_protocol, 180); OFFSET(soi_family, 184);
    OFFSET(soi_state, 192); OFFSET(soi_qlen, 194); OFFSET(soi_incqlen, 196);
    OFFSET(soi_rcv.sbi_cc, 208); OFFSET(soi_snd.sbi_cc, 232); OFFSET(soi_kind, 256);
    OFFSET(soi_proto.pri_tcp.tcpsi_state, 344); OFFSET(soi_proto.pri_in.insi_fport, 264);
    OFFSET(soi_proto.pri_tcp.tcpsi_ini.insi_fport, 264);
    OFFSET(soi_proto.pri_tcp.tcpsi_ini.insi_lport, 268);
    OFFSET(soi_proto.pri_tcp.tcpsi_ini.insi_vflag, 288);
    OFFSET(soi_proto.pri_tcp.tcpsi_ini.insi_faddr.ina_46.i46a_addr4, 308);
    OFFSET(soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4, 324);
    _Static_assert(sizeof(((struct in_sockinfo *)0)->insi_fport) == 4 &&
                   sizeof(((struct in_sockinfo *)0)->insi_lport) == 4, "port fields");
    _Static_assert(INI_IPV4 == 1 && TSI_S__CLOSE_WAIT == 5, "IPv4 CLOSE_WAIT");
    _Static_assert(SOI_S_ISCONNECTED == 2 && SOI_S_CANTRCVMORE == 0x20, "peer FIN");
    """
    subprocess.run(["/usr/bin/clang", "-x", "c", "-fsyntax-only", "-"], input=src.encode(),
                   check=True, timeout=10)
    for mode in ("empty", "relay", "half", "udp", "wake", "desktop"):
        with ExitStack() as stack:
            listen = stack.enter_context(socket.socket())
            listen.bind(("127.0.0.1", 0))
            listen.listen()
            listen.settimeout(1)
            if mode in ("relay", "half", "desktop"):
                inherited = stack.enter_context(socket.create_connection(listen.getsockname(), timeout=1))
                peer = stack.enter_context(listen.accept()[0])
                peer.settimeout(1)
                if mode == "half":
                    peer.shutdown(socket.SHUT_WR)
                    assert inherited.recv(1) == b""
                if mode == "desktop":
                    _desktop(root, runner, inherited, peer, stack)
                    continue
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
            if mode == "wake":
                # Separate control case: a truly resumed process is alive,
                # not a SIGKILL in transit. Never treat it as retired.
                assert procs.signal_if_same(row, signal.SIGCONT) == 0
                end = time.monotonic() + 1
                while procs.stopped_if_same(row):
                    assert time.monotonic() < end
                    time.sleep(.005)
                assert child.poll() is None and procs.current(child.pid) == row
                called = []
                try:
                    manager.resume(lambda: called.append(True) or True)
                except freeze.Error as exc:
                    assert "外部恢复" in str(exc)
                else:
                    raise AssertionError("external CONT mistaken for worker death")
                assert manager.pending() and not called and child.poll() is None
                assert manager.terminate() == 1 and not manager.pending()
                assert child.wait(timeout=3) == -signal.SIGKILL
                print("PASS live external CONT refused before authorization, strict fallback retained")
                continue
            if mode != "empty":
                # Both CLI-side preflight and daemon-side final gate see a
                # real live stream. Neither can grant, signal or lose the PID.
                for _ in range(2):
                    try:
                        held_sockets.before_release(manager, seconds=0)
                    except held_sockets.Waiting as exc:
                        assert exc.code == "cli", exc.code
                        assert procs.stopped_if_same(row) and manager.count() == 1
                    else:
                        raise AssertionError("old socket passed release preflight")
                try:
                    held_sockets.prepare(manager)
                except held_sockets.Waiting as exc:
                    assert exc.code == "cli" and procs.stopped_if_same(row) and manager.count() == 1
                else:
                    raise AssertionError("live old socket accepted")
            if mode == "half":
                # A localhost relay cannot be retired using a synthetic
                # tunnel tuple. Both gates above must keep this CLI stopped.
                assert manager.terminate() == 1 and not manager.pending()
                assert child.wait(timeout=3) == -signal.SIGKILL
                print("PASS stopped CLI with peer FIN on localhost refused at both gates")
                continue
            if mode == "udp":
                from types import SimpleNamespace
                user = SimpleNamespace(console_user=lambda: ("runner", runner.pw_uid))
                guard = dict(triggers=42, since=1200)
                n, choices, complete = session_actions.describe(manager, user, guard)
                assert complete and n == len(choices) == 1 and choices[0]["kind"] == "cli"
                data = session_actions._close(manager, user, guard, choices[0]["ticket"])
                assert child.wait(timeout=4) == -signal.SIGKILL
                assert data["sent"] == data["exited"] == 1 and not data["pending"] and not manager.pending()
                try:
                    session_actions._close(manager, user, guard, choices[0]["ticket"])
                except freeze.Error:
                    pass
                else:
                    raise AssertionError("replayed ticket accepted")
                print("PASS real paused UDP owner closed without CONT, stale ticket rejected")
                continue
            if mode == "relay":
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                peer.close()
            held_sockets.before_release(manager)
            assert held_sockets.prepare(manager) == 0
            assert manager.resume(lambda: True) == 1 and procs.stopped_if_same(row) is False
            assert not manager.pending() and child.poll() is None
            print("PASS %s: same process after socket check, no active old connection" % mode)


def _desktop(root, runner, inherited, peer, stack):
    """The first worker owns the old TCP stream. Its parent starts exactly one
    replacement after reaping SIGKILL. Never alter the other running fixtures.
    """
    from netguard import claude, config, freeze, held_sockets, procs
    app = root / "electron" / "Claude.app"
    main = app / "Contents/MacOS/Claude"
    worker = Path(str(app) + held_sockets.HELPER)
    for executable in (main, worker):
        for directory in reversed(executable.parents):
            if root in directory.parents:
                directory.mkdir(exist_ok=True)
                directory.chmod(0o755)
    shutil.copyfile(root / "stand-in", worker)
    worker.chmod(0o755)
    src = r"""
    #include <errno.h>
    #include <signal.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <sys/wait.h>
    #include <unistd.h>
    int main(int argc, char **argv) {
        if (argc != 3) return 1;
        for (int pass = 0; pass < 97; ++pass) {
            pid_t pid = fork();
            if (pid < 0) return 2;
            if (!pid) {
                execl(argv[1], argv[1], "--type=utility",
                      "--utility-sub-type=network.mojom.NetworkService", (char *)NULL);
                _exit(3);
            }
            if (!pass && close(atoi(argv[2]))) return 4;
            printf("%d\n", (int)pid);
            fflush(stdout);
            int status;
            pid_t waited;
            do {
                waited = waitpid(pid, &status, 0);
            } while (waited < 0 && errno == EINTR);
            if (waited != pid || !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) return 5;
        }
        return 0;
    }
    """
    subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", str(main)],
                   input=src.encode(), check=True, timeout=30)
    main.chmod(0o755)
    proc = subprocess.Popen([str(main), str(worker), str(inherited.fileno())],
                            user=runner.pw_uid, group=runner.pw_gid, extra_groups=(),
                            pass_fds=(inherited.fileno(),), stdout=subprocess.PIPE,
                            start_new_session=True)
    stack.enter_context(proc.stdout)

    def cleanup():
        # The freshly created session contains only this fixture and its worker.
        if proc.poll() is None and os.getpgid(proc.pid) == proc.pid:
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=3)

    stack.callback(cleanup)
    inherited.close()

    def next_worker():
        assert select.select([proc.stdout], [], [], 3)[0], "fixture did not start a worker"
        pid = int(proc.stdout.readline())
        until = time.monotonic() + 3
        while True:
            row = procs.current(pid)
            if row and row["path"] == str(worker):
                break
            assert proc.poll() is None and time.monotonic() < until
            time.sleep(.01)
        assert row["ppid"] == proc.pid and row["uid"] == row["ruid"] == runner.pw_uid
        return row

    old = next_worker()
    window = procs.current(proc.pid)
    assert window["path"] == str(main) and window["ppid"] == os.getpid()
    assert window["uid"] == window["ruid"] == runner.pw_uid
    rows = [window, old]
    cfg = config.validate({"claude_app_paths": [str(app)]})
    manager = freeze.Hold(claude.Engine(cfg, snapshot=lambda: rows))
    assert manager.hold() == 2 and manager.count() == 2
    assert all(procs.stopped_if_same(row) for row in rows)
    assert held_sockets._sockets(old["pid"]) and not held_sockets._sockets(proc.pid)
    assert held_sockets.prepare(manager) == 1
    assert manager.count() == 1 and procs.stopped_if_same(window)
    assert procs.stopped_if_same(old) is None  # exited, but its parent is still frozen
    assert peer.recv(1) == b"" and not select.select([proc.stdout], [], [], 0)[0]
    assert manager.resume(lambda: True) == 1 and not manager.pending()
    new = next_worker()
    assert new["pid"] != old["pid"] and procs.current(proc.pid) == window
    assert procs.stopped_if_same(window) is False
    # A subsequent hold must leave the new, idle network worker intact.
    rows[1] = new
    assert manager.hold() == 2 and held_sockets.prepare(manager) == 0
    assert manager.resume(lambda: True) == 2 and not manager.pending()
    assert all(procs.current(row["pid"]) == row for row in rows)
    print("PASS old worker and stream retired, same window rebuilt an idle network worker")
    # A worker can die exactly between descriptor validation and resume.
    # The frozen parent will reap it and finish normally, without an
    # assumption that a missing/short record alone proves its death.
    for trial in range(96):
        if trial:
            rows[1] = next_worker()
            assert procs.current(proc.pid) == window
        assert manager.hold() == 2 and held_sockets.prepare(manager) == 0
        assert procs.signal_if_same(rows[1], signal.SIGKILL) == 0
        checks = []
        try:
            assert manager.resume(lambda: checks.append(True) is None) in (1, 2) and not manager.pending()
        except Exception:
            # Record only the phase after failure. Never retry, signal or
            # turn a vanished record into a successful continuation.
            print("Continuation refused", trial, "authorization checks", len(checks))
            for name, row in zip(("parent", "worker"), rows):
                info = procs._BSDInfo()
                size = procs._libproc().proc_pidinfo(row["pid"], procs.PROC_PIDTBSDINFO, 1,
                                                    ctypes.byref(info), ctypes.sizeof(info))
                if (size == ctypes.sizeof(info) and info.pid == row["pid"]
                        and (info.start_tvsec, info.start_tvusec) == row["start"]):
                    print(name, "phase", info.status, "exiting", bool(info.flags & procs.PROC_FLAG_INEXIT))
                else:
                    print(name, "unconfirmed")
            raise
    assert proc.wait(timeout=3) == 0
    print("PASS 96 worker exits at continuation boundary, same parent resumed and reaped every worker")
