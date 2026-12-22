"""Unprivileged, per-launch custody of both local addresses.

The waiting child has no listener. The independent keeper has no proxy
configuration, does no forwarding, and owns no permission to start the CLI.
No daemon, public control endpoint, PID file or persistent state.
"""
from contextlib import closing
import math
import os
import select
import signal
import socket
import subprocess
import sys
import time


def _require(ok):
    if not ok:
        raise RuntimeError("不能确认本次回环端口的保留状态。")


def _fresh(start, now, deadline):
    # Python 3.9 on macOS may use per-process monotonic origins. Compare
    # local durations, never a monotonic timestamp from another process.
    elapsed, wall = now[0] - start[0], now[1] - start[1]
    return (all(math.isfinite(n) and n >= 0 for n in (*start, *now, deadline))
            and min(elapsed, wall) >= 0 and abs(elapsed - wall) < .25
            and 0 < deadline - start[1] <= 5 and now[1] < deadline)


def _wait(parent, fd, deadline, command):
    started = time.monotonic(), time.time()
    _require(fd >= 3 and parent > 1 and os.getppid() == parent
             and command[:2] == ["/usr/bin/sandbox-exec", "-p"] and len(command) >= 4
             and _fresh(started, started, deadline))
    with socket.socket(fileno=fd) as control:
        _require(control.family == socket.AF_UNIX)
        control.settimeout(deadline - started[1])
        control.sendall(b"W")
        _require(control.recv(2) == b"G")
    # Match Popen's restore_signals behavior across this extra Python exec.
    for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ"):
        sig = getattr(signal, name, None)
        if sig is not None:
            signal.signal(sig, signal.SIG_DFL)
    _require(os.getppid() == parent and _fresh(started, (time.monotonic(), time.time()), deadline))
    os.execv(command[0], command)


def _keep(pid, port, a, b):
    _require(pid > 1 and pid != os.getpid() and min(a, b) >= 3 and a != b and 0 < port <= 65535)
    with socket.socket(fileno=a) as v4, socket.socket(fileno=b) as v6, closing(select.kqueue()) as watcher:
        _require(v4.family == socket.AF_INET and v4.type == socket.SOCK_STREAM
                 and v4.getsockname() == ("127.0.0.1", port)
                 and v6.family == socket.AF_INET6 and v6.type == socket.SOCK_STREAM
                 and v6.getsockname()[:2] == ("::1", port)
                 and v6.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY))
        change = select.kevent(pid, filter=select.KQ_FILTER_PROC,
                               flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)
        _require(not watcher.control([change], 1, 0))
        with socket.socket(fileno=0) as status:
            _require(status.family == socket.AF_UNIX)
            status.sendall(b"K")
        # An unrelated terminal, pipe closure or the relay's own death must
        # never release the port while the direct child is still running.
        events = watcher.control(None, 1, None)
        _require(len(events) == 1 and events[0].ident == pid and events[0].filter == select.KQ_FILTER_PROC
                 and not events[0].flags & select.KQ_EV_ERROR and events[0].fflags & select.KQ_NOTE_EXIT)


def _helper(role, *args):
    return [sys.executable, "-ISB", os.path.abspath(__file__), role, *map(str, args)]


class Custody:
    """One shot. The launcher remains the direct parent of the signed child."""
    def __init__(self):
        self.child = self.keeper = self.control = None
        self.armed = False
        self.started = False

    def arm(self, relay, command, env, spawn, deadline):
        _require(self.control is None and self.child is None and relay.live())
        self.control, other = socket.socketpair()
        with other:
            _require(other.fileno() >= 3)
            self.child = spawn(_helper("wait", os.getpid(), other.fileno(), deadline) + command,
                               close_fds=True, pass_fds=(other.fileno(),), env=env)
        self.control.settimeout(2)
        _require(self.control.recv(2) == b"W" and relay.live())
        a, b = relay.listener.fileno(), relay._v6.fileno()
        _require(min(a, b) >= 3 and a != b)
        ready, other = socket.socketpair()
        with ready:
            with other:
                self.keeper = subprocess.Popen(_helper("keep", self.child.pid, relay.port, a, b),
                                               pass_fds=(a, b), close_fds=True, start_new_session=True,
                                               stdin=other, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                               cwd="/", env={"PATH": "/usr/bin:/bin"})
            ready.settimeout(2)
            _require(ready.recv(2) == b"K")
        self.armed = True

    def start(self):
        _require(self.armed)
        self.armed = False
        _require(self.child.poll() is None and self.keeper.poll() is None)
        self.control.sendall(b"G")
        self.control.close()
        self.started = True
        return self.child

    def close(self):
        """Call only after the waiting or running child has been reaped."""
        if self.control is not None:
            self.control.close()
        if self.keeper is not None and self.child.poll() is not None:
            try:
                self.keeper.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.keeper.kill()
                self.keeper.wait()


if __name__ == "__main__":
    try:
        _require(sys.flags.isolated and sys.flags.no_site and sys.platform == "darwin"
                 and os.getuid() == os.geteuid() != 0)
        if sys.argv[1] == "wait":
            _wait(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), sys.argv[5:])
        elif sys.argv[1] == "keep":
            _keep(*map(int, sys.argv[2:]))
        else:
            raise SystemExit(125)
    except Exception:
        raise SystemExit(125) from None
