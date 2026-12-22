"""Exercise the real launcher and passive keeper in a hosted Mac guest.

Only an unprivileged sandboxed fixture, private pipes and local bind checks.
No service, account, personal profile or client traffic.
"""
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
from unittest import mock

GUEST = dict(GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="macOS",
             GITHUB_EVENT_NAME="push", GITHUB_REPOSITORY="fenghualu-bb/netguard",
             GITHUB_REF="refs/heads/codex/single-egress-independent-20261222")

TARGET = """
import os, select, stat, sys, time
for fd in range(3, 256):
    try:
        sock = stat.S_ISSOCK(os.fstat(fd).st_mode)
    except OSError:
        continue
    if sock:
        sys.exit(91)
port = int(os.environ['HTTPS_PROXY'].rsplit(':', 1)[-1])
parent = int(sys.argv[1])
if parent <= 1 or os.getppid() != parent:
    sys.exit(92)
print('exec', port, flush=True)
if sys.argv[2] == "holder":
    time.sleep(12)
    sys.exit(97)
if not select.select([0], [], [], 10)[0]:
    sys.exit(93)
mode = os.read(0, 1)
if mode == b'P':
    if os.getppid() == parent:
        sys.exit(94)
    print('orphan', flush=True)
    if not select.select([0], [], [], 10)[0] or os.read(0, 1) != b'X':
        sys.exit(95)
elif mode != b'X':
    sys.exit(96)
print('done', flush=True)
sys.exit(23)
"""


def hosted():
    return (sys.platform == "darwin" and sys.flags.isolated and os.getuid() == os.geteuid() != 0
            and os.environ.get("GITHUB_RUN_ID", "").isdigit() and not Path("/Library/NetGuard").exists()
            and all(os.environ.get(k) == v for k, v in GUEST.items()))


def supervise(mode):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from netguard import launcher, port_keeper, tunnel
    from netguard.launch_gate import Refused
    gate = mock.Mock()
    relay, custody = tunnel.Relay(gate), port_keeper.Custody()

    def preflight(_gate, *, arm):
        arm(time.time() + tunnel.LIVE_TTL)
        if mode == "setup":
            print("armed", relay.port, flush=True)
            time.sleep(12)
            raise Refused("fixture timed out")

    def verify():
        if mode == "holder" and select.select([0], [], [], 0)[0]:
            # The target never reads this channel in the holder failure case.
            if os.read(0, 1) == b"K":
                custody.keeper.kill()
                custody.keeper.wait(timeout=3)

    gate.verify.side_effect = verify
    args = ["-IB", "-c", TARGET, str(os.getpid()), mode]
    with mock.patch.object(tunnel, "Relay", return_value=relay), \
            mock.patch.object(port_keeper, "Custody", return_value=custody):
        try:
            return launcher.supervise(gate, Path(sys.executable), args, preflight)
        except Refused as exc:
            if mode == "holder" and "保留进程意外退出" in str(exc) and custody.child.poll() is not None:
                print("withdrawn", flush=True)
                return 0
            raise


def verify_custody(case, tmp, address_held):
    case.assertTrue(hosted())
    env = dict(GUEST, GITHUB_RUN_ID=os.environ["GITHUB_RUN_ID"], HOME=str(tmp),
               TMPDIR=str(tmp), PATH="/usr/bin:/bin", LANG="en_US.UTF-8")
    for mode in ("normal", "setup", "killed", "holder"):
        cmd = [sys.executable, "-IB", str(Path(__file__).resolve()), mode]
        proc = subprocess.Popen(cmd, cwd=tmp, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True)

        def read():
            case.assertTrue(select.select([proc.stdout], [], [], 7)[0], mode)
            return proc.stdout.readline(32).strip()

        def held():
            return [address_held(port, addr) for addr in ("127.0.0.1", "::1")]

        try:
            line = read().split()
            case.assertTrue(len(line) == 2 and line[0] == (b"armed" if mode == "setup" else b"exec")
                            and line[1].isdigit(), mode)
            port = int(line[1])
            case.assertTrue(1024 < port < 65536)
            case.assertEqual(held(), [True, True])
            if mode in ("killed", "setup"):
                proc.kill()
                case.assertEqual(proc.wait(timeout=4), -signal.SIGKILL)
                if mode == "killed":
                    proc.stdin.write(b"P")
                    case.assertEqual(read(), b"orphan")
                    case.assertEqual(held(), [True, True])
                    proc.stdin.write(b"X")
                    case.assertEqual(read(), b"done")
            elif mode == "normal":
                proc.stdin.write(b"X")
                case.assertEqual(read(), b"done")
                case.assertEqual(proc.wait(timeout=4), 23)
            else:
                proc.stdin.write(b"K")
                case.assertEqual(read(), b"withdrawn")
                case.assertEqual(proc.wait(timeout=4), 0)
            case.assertEqual(read(), b"")
            deadline = time.monotonic() + 3
            while any(held()) and time.monotonic() < deadline:
                time.sleep(.025)
            case.assertEqual(held(), [False, False])
        finally:
            proc.stdin.close()
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=4)
            proc.stdout.close()
        print("PASS launcher custody", mode, "both addresses released after exit", flush=True)


if __name__ == "__main__":
    if not hosted() or len(sys.argv) != 2 or sys.argv[1] not in ("normal", "setup", "killed", "holder"):
        sys.exit(2)
    sys.exit(supervise(sys.argv[1]))
