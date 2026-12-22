"""Guest experiment only. Kill an unprivileged relay while its direct
sandboxed child remains alive. No listener accepts or forwards any data.
"""
import contextlib
import errno
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent.parent)]
from client_fence import LOOP, ROLE, V6, command, guest, identity, require
from netguard import launcher, tunnel

STAGE = """
import os, select, sys
if not select.select([0], [], [], 10)[0] or os.read(0, 1) != b'G':
    sys.exit(91)
os.execv(sys.argv[1], sys.argv[1:])
"""

CHILD = """
import os, select, sys
parent = int(sys.argv[1])
if os.getppid() != parent:
    sys.exit(91)
print('ready', flush=True)
if not select.select([0], [], [], 10)[0] or os.read(0, 1) != b'P' or os.getppid() == parent:
    sys.exit(92)
print('orphan', flush=True)
if not select.select([0], [], [], 10)[0] or os.read(0, 1) != b'X':
    sys.exit(93)
print('leaving', flush=True)
"""

KEEP = """
from contextlib import closing
import os, select, socket, sys
pid, port, a, b = map(int, sys.argv[1:])
if os.geteuid() == 0 or pid <= 1 or len({a, b}) != 2 or min(a, b) < 3:
    sys.exit(91)
with socket.socket(fileno=a) as v4, socket.socket(fileno=b) as v6, closing(select.kqueue()) as watcher:
    if v4.getsockname() != ('127.0.0.1', port) or v6.getsockname()[:2] != ('::1', port):
        sys.exit(92)
    change = select.kevent(pid, filter=select.KQ_FILTER_PROC,
                           flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)
    if watcher.control([change], 1, 0):
        sys.exit(93)
    print('armed', flush=True)
    # Bounded guest lifetime, never a production authorization or lease.
    events = watcher.control(None, 1, 24)
    if (len(events) != 1 or events[0].ident != pid or events[0].filter != select.KQ_FILTER_PROC
            or events[0].flags & select.KQ_EV_ERROR or not events[0].fflags & select.KQ_NOTE_EXIT):
        sys.exit(94)
print('released', flush=True)
"""


def leader(keep):
    with contextlib.closing(tunnel.Relay(None)) as relay:
        print(relay.port, flush=True)
        cmd = launcher.sandbox(relay.port) + [sys.executable, "-IB", "-c", CHILD, str(os.getpid())]
        target = subprocess.Popen([sys.executable, "-IB", "-c", STAGE] + cmd, close_fds=True)
        if keep:
            fds = relay.listener.fileno(), relay._v6.fileno()
            subprocess.Popen([sys.executable, "-IB", "-c", KEEP, str(target.pid), str(relay.port),
                              str(fds[0]), str(fds[1])], pass_fds=fds,
                             stdin=subprocess.DEVNULL, start_new_session=True)
        else:
            print("control", flush=True)
        time.sleep(18)
        require(False, "guest controller timed out")


def occupied(port, address):
    with socket.socket(socket.AF_INET6 if address == V6 else socket.AF_INET) as other:
        if address == V6:
            other.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            other.bind((address, port))
        except OSError as exc:
            require(exc.errno == errno.EADDRINUSE, "unexpected bind error")
            return True
    return False


def exercise(keep):
    mode = "--keep" if keep else "--baseline"
    proc = subprocess.Popen([sys.executable, "-IB", str(Path(__file__).resolve()), mode],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

    def read():
        require(select.select([proc.stdout], [], [], 6)[0], "guest stage timeout")
        return proc.stdout.readline(22).strip()

    def check_pair(held):
        for addr in (LOOP, V6):
            require(occupied(port, addr) == held, "wrong address lifetime")

    stage = "relay"
    try:
        line = read()
        require(line.isdigit() and 1024 < int(line) < 65536, "no test relay")
        port = int(line)
        stage = "registration"
        require(read() == (b"armed" if keep else b"control"), "holder registration failed")
        stage = "child"
        proc.stdin.write(b"G")
        require(read() == b"ready", "staged child did not exec")
        check_pair(True)
        stage = "leader-exit"
        proc.kill()
        require(proc.wait(timeout=3) == -signal.SIGKILL, "guest relay survived")
        proc.stdin.write(b"P")
        require(read() == b"orphan", "target did not survive leader")
        stage = "bind"
        check_pair(keep)
        stage = "target-exit"
        proc.stdin.write(b"X")
        require(read() == b"leaving", "target did not exit")
        if keep:
            require(read() == b"released", "child exit was not observed")
        stage = "release"
        require(read() == b"", "unexpected guest output")
        check_pair(False)
    except (Exception, SystemExit):
        print("OBS holder control stopped", mode, stage, flush=True)
        raise
    finally:
        proc.stdin.close()
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=3)
        proc.stdout.close()
    print("PASS guest-only holder kept both addresses until direct child exit" if keep else
          "OBS both addresses reusable after launcher SIGKILL while child remained alive", flush=True)


def run(user):
    require(ROLE == "fence-probe" and guest() == user and os.getuid() == 0, "clean guest only")
    options = identity(user, user.pw_gid)
    options["stdout"] = None
    cmd = command(user, user.pw_gid, ["/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--driver"])
    result = subprocess.run(cmd, cwd="/tmp", timeout=45, **options)
    require(result.returncode == 0, "read-only holder controls failed")


if __name__ == "__main__":
    require(ROLE == "fence-probe" and guest().pw_uid == os.getuid() != 0, "ordinary guest only")
    if sys.argv[1:] == ["--driver"]:
        exercise(False)
        exercise(True)
    elif sys.argv[1:] in (["--baseline"], ["--keep"]):
        leader(sys.argv[1] == "--keep")
    else:
        require(False, "invalid mode")
