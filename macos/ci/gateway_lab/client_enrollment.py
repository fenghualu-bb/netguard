"""Guest-only decision fixture for the isolated Chrome and Desktop receivers.

The ordinary, network-free test process consumes eight one-byte triggers on
inherited pipes. No service, command argument, caller-supplied address, app
data, or privileged configuration enters a trial. Positive replies only
admit a local handshake. No decision can open PF or forward to a real site.
"""
import contextlib
import io
import os
from pathlib import Path
import select
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from client_fence import ROLE, command, guest, identity, require


def worker():
    user = guest()
    require(ROLE in ("fence-chrome", "fence-desktop") and sys.argv[1:] == ["--samples"]
            and os.getuid() == user.pw_uid != 0 and os.getgid() == user.pw_gid,
            "ordinary isolated worker required")
    sys.path.insert(0, str(HERE.parents[1] / "tests"))
    from flow_fixture import admission_steps

    case = unittest.TestCase()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            pending = admission_steps(case)
            os.write(1, b"R")
            for key in (b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8"):
                require(os.read(0, 1) == key, "unexpected challenge")
                answer = next(pending)
                require(type(answer) is bool, "missing decision")
                os.write(1, b"A" if answer else b"D")
            require(next(pending, None) is None, "extra decision")
    finally:
        case.doCleanups()


@contextlib.contextmanager
def decisions(user):
    require(os.geteuid() == 0 and ROLE in ("fence-desktop", "fence-chrome") and guest() == user,
            "requires a clean guest before starting the app")
    options = identity(user, user.pw_gid)
    options.update(stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    cmd = command(user, user.pw_gid, ["/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--samples"])
    env = {k: os.environ[k] for k in ("GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_REPOSITORY",
                                      "GITHUB_REF", "GITHUB_RUN_ID", "RUNNER_ENVIRONMENT", "RUNNER_OS",
                                      "NG_SIGNED_GUEST", "NG_CLIENT_ARCH")}
    env.update(PATH="/usr/bin:/bin:/usr/sbin:/sbin", HOME=user.pw_dir, LANG="en_US.UTF-8")
    proc = subprocess.Popen(cmd, cwd="/tmp", env=env, **options)

    def result():
        require(select.select([proc.stdout], [], [], 4)[0], "decision timeout")
        return os.read(proc.stdout.fileno(), 1)

    stages = iter(((b"1", "initial", b"A"), (b"2", "quick", b"D"), (b"3", "route", b"D"),
                   (b"4", "observer", b"D"), (b"5", "mismatch", b"D"), (b"6", "missing", b"D"),
                   (b"7", "crash", b"D"), (b"8", "restored", b"A")))

    def sample(event):
        trigger, expected, decision = next(stages)
        require(event == expected and proc.poll() is None, "out-of-order decision")
        proc.stdin.write(trigger)
        proc.stdin.flush()
        received = result()
        require(received == decision, "unexpected enrollment verdict")
        print("OBS synthetic enrollment", event, "allowed", received == b"A", flush=True)
        return received == b"A"

    try:
        require(result() == b"R", "missing ordinary guest worker")
        yield sample
        require(next(stages, None) is None and proc.wait(timeout=4) == 0 and result() == b"",
                "incomplete enrollment sequence")
        print("PASS real launch policy on synthetic dual exits: initial, quick veto with unchanged display, "
              "missed fault rejected after recovery, queued route and observer loss denied, mismatch, missing pair, "
              "writer crash, replacement and repaint denied, new session only. Local handshake only.", flush=True)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=3)
        proc.stdout.close()
        proc.stdin.close()


if __name__ == "__main__":
    worker()
