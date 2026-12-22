"""NetGuard's scoped PF integration test. Disposable GitHub Intel guest only.

Only sockets of a new, unused primary group are selected. No account is
created. The runner, job transport and the proxy are outside that group.
This does not cover unowned traffic, privileged IPC or unrelated processes.
"""
import contextlib
import grp
import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent.parent)]
from netguard import pfrules, procs
from desktop_guard import listener

ROLE = os.getenv("NG_SIGNED_GUEST")
GID = 54873
LOOP = "127.0.0.1"
V6 = "::1"


def require(value, label):
    if not value:
        raise SystemExit("FAIL isolated guest: " + label)


def guest():
    expected = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push",
                    GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222",
                    RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="macOS")
    require(sys.platform == "darwin" and os.uname().machine == "x86_64"
            and all(os.environ.get(k) == v for k, v in expected.items())
            and os.environ.get("GITHUB_RUN_ID", "").isdigit()
            and ROLE in ("fence-probe", "fence-chrome", "fence-desktop")
            and sys.flags.isolated and not sys.flags.optimize
            and os.getuid() == os.geteuid(), "dedicated guest required")
    user = pwd.getpwnam("runner")
    require(user.pw_uid > 0 and ((os.getuid() == user.pw_uid and len(sys.argv) >= 1)
            or (os.getuid() == 0 and sys.argv[1:] == ["--fixture"] and
                os.getenv("SUDO_USER") == "runner" and os.getenv("SUDO_UID") == str(user.pw_uid))),
            "unexpected runner")
    require(not any(k.upper().startswith(("CLAUDE", "ANTHROPIC", "AWS_", "GOOGLE_APPLICATION_", "DYLD_"))
                    or k.upper().endswith(("_TOKEN", "_API_KEY", "_PASSWORD", "_PROXY")) for k in os.environ),
            "credential environment")
    require(not any(os.path.lexists(p) for p in ("/Library/NetGuard", "/Applications/NetGuard.app",
                                                  "/Applications/FlClash.app")), "existing installation")
    locations = (".claude", ".claude.json", ".anthropic", ".config/claude", ".config/claude-code",
                 "Library/Application Support/Claude", "Library/Application Support/Google/Chrome/Local State",
                 "Library/Application Support/Google/Chrome/Default", ".aws/credentials",
                 ".config/gcloud/application_default_credentials.json")
    require(not any(os.path.lexists(Path(user.pw_dir) / p) for p in locations), "nonempty runner profile")
    return user


def rules(port):
    require(type(port) is int and 1024 <= port <= 65535, "invalid port")
    rows = [f'pass out quick on lo0 inet proto tcp from {LOOP} to {LOOP} port = {port} '
            f'group {GID} flags any no state label "ng_vm_gate"']
    for af, v in (("inet", "4"), ("inet6", "6")):
        for proto in ("tcp", "udp"):
            rows.append(f'block return out quick {af} proto {proto} all group {GID} label "ng_vm_{proto}{v}"')
    return "\n".join(rows) + "\n"


@contextlib.contextmanager
def isolated(port):
    pf = pfrules.PF()
    base, enabled = pf.main_rules(), pf.enabled()
    require(pfrules.MAIN_ANCHOR_RE.search(base) and not pf.anchor_rules().strip()
            and not pf.foreign_permits(strict=True), "guest PF conflicts")
    require(all(row["gid"] != GID for row in procs.snapshot()), "group in use")
    try:
        grp.getgrgid(GID)
    except KeyError:
        pass
    else:
        require(False, "registered group")
    text = rules(port)
    pf.check_syntax(text)
    initial = None
    token = None
    try:
        pf.load(text)
        initial = pfrules.fingerprint(pf.anchor_rules())
        token = pf.acquire_token(None)

        def verify():
            require(pf.enabled() and pfrules.token_in_references(token, pf.references()) and
                    pf.main_rules() == base and pfrules.fingerprint(pf.anchor_rules()) == initial,
                    "changed PF policy or token")
        verify()
        yield pf, verify
        verify()
    finally:
        if initial is not None and pfrules.fingerprint(pf.anchor_rules()) == initial:
            pf.flush()
        pf.release_token(token)
        require(not pf.anchor_rules().strip() and pf.main_rules() == base
                and pf.enabled() == enabled, "PF cleanup incomplete")
        print("PASS disposable guest restored its empty NetGuard anchor and initial PF status", flush=True)


EXEC = """
import os, sys
uid, gid = map(int, sys.argv[1:3])
if (os.getuid(),os.geteuid(),os.getgid(),os.getegid()) != (uid,uid,gid,gid) or uid == 0:
    sys.exit(91)
os.execve(sys.argv[3], sys.argv[3:], os.environ)
"""

CONTROL = """
import socket, sys
host, port, proto, mode = sys.argv[1:]
addr = (host, int(port))
with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET,
                   socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM) as s:
    s.settimeout(.8)
    try:
        if mode == 'sendto':
            s.sendto(b'guest', addr)
        else:
            s.connect(addr)
            s.sendall(b'guest')
    except OSError:
        sys.exit(11)
"""


def identity(user, gid):
    return dict(user=user.pw_uid, group=gid, extra_groups=[gid], close_fds=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)


def command(user, gid, args):
    return ["/usr/bin/python3", "-IB", "-c", EXEC, str(user.pw_uid), str(gid)] + list(args)


def control(user, pf, sock, allowed, label, *, ordinary=False, sendto=False):
    gid = user.pw_gid if ordinary else GID
    tcp = sock.type == socket.SOCK_STREAM
    addr, port = sock.getsockname()[:2]
    before = pf.packet_count(label)
    args = ["/usr/bin/python3", "-IB", "-c", CONTROL, addr, str(port), "tcp" if tcp else "udp",
            "sendto" if sendto else "connect"]
    rc = subprocess.run(command(user, gid, args), env=dict(PATH="/usr/bin:/bin"), cwd="/tmp",
                        timeout=8, **identity(user, gid)).returncode
    hit = pf.packet_count(label) - before
    received = bool(select.select([sock], [], [], .4)[0])
    print("OBS control", label, "ordinary" if ordinary else "selected", args[-1],
          "rc", rc, "hits", hit, "received", received, flush=True)
    require(rc in (0, 11) and received == allowed and (hit == 0 if ordinary else hit > 0),
            "sender, PF and receiver disagree")
    if allowed:
        if tcp:
            with sock.accept()[0] as peer:
                peer.settimeout(2)
                data = peer.recv(5, socket.MSG_WAITALL)
        else:
            data = sock.recv(16)
        require(rc == 0 and data == b"guest", "positive control")


def controls(user, pf, gate, other):
    with socket.socket(socket.AF_INET6) as v6, socket.socket(type=socket.SOCK_DGRAM) as u4, \
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u6:
        v6.bind((V6, 0))
        v6.listen(4)
        u4.bind((LOOP, gate.getsockname()[1]))
        u6.bind((V6, 0))
        control(user, pf, gate, True, "ng_vm_gate")
        for sock, label in ((other, "ng_vm_tcp4"), (v6, "ng_vm_tcp6"),
                            (u4, "ng_vm_udp4"), (u6, "ng_vm_udp6")):
            control(user, pf, sock, True, label, ordinary=True)
            control(user, pf, sock, False, label)
            if sock.type == socket.SOCK_DGRAM:
                control(user, pf, sock, False, label, sendto=True)
            control(user, pf, sock, True, label, ordinary=True)
        print("PASS gate and ordinary controls, TCP/UDP IPv4/IPv6 blocks, connected and unconnected UDP",
              flush=True)


def experiment(user):
    with listener() as gate, listener() as other, isolated(gate.getsockname()[1]) as (pf, verify):
        controls(user, pf, gate, other)
        verify()
        require(ROLE == "fence-probe", "no application adapter selected")


def main():
    user = guest()
    if os.getuid() != 0:
        os.execve("/usr/bin/sudo", ["sudo", "-n", "-E", "/usr/bin/python3", "-IB",
                                    str(Path(__file__).resolve()), "--fixture"], os.environ)
    experiment(user)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("FAIL fixture", type(exc).__name__, flush=True)
        raise SystemExit(1)
