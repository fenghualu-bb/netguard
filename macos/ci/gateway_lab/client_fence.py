"""NetGuard's scoped PF integration test. Disposable GitHub Mac guest only.

Only sockets of a new, unused primary group are selected. No account is
created. The runner, job transport and the proxy are outside that group.
This does not cover unowned traffic, privileged IPC or unrelated processes.
"""
import contextlib
import ctypes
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
from netguard import pfrules, procs, util
from desktop_guard import listener

ROLE = os.getenv("NG_SIGNED_GUEST")
GID = 54873
LOOP = "127.0.0.1"
V6 = "::1"


def require(value, label):
    if not value:
        raise SystemExit("FAIL isolated guest: " + label)


def established_peer(conn, stage):
    from client_evidence import peer_pair
    local, remote = conn.getsockname(), conn.getpeername()
    require(local[0] == remote[0] == LOOP, "unexpected socket family")
    result = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-iTCP:" + str(local[1]),
                             "-sTCP:ESTABLISHED", "-Fpfn"], timeout=5, capture_output=True, text=True)
    try:
        return peer_pair(result, remote[1], local[1], (os.getpid(), conn.fileno()), stage)
    except RuntimeError as exc:
        raise SystemExit("FAIL isolated guest: " + str(exc)) from None


def guest():
    expected = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push",
                    GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222",
                    RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="macOS")
    require(sys.platform == "darwin" and os.uname().machine in ("x86_64", "arm64")
            and os.uname().machine == os.getenv("NG_CLIENT_ARCH")
            and all(os.environ.get(k) == v for k, v in expected.items())
            and os.environ.get("GITHUB_RUN_ID", "").isdigit()
            and ROLE in ("fence-probe", "fence-chrome", "fence-desktop")
            and sys.flags.isolated and not sys.flags.optimize
            and os.getuid() == os.geteuid(), "dedicated guest required")
    user = pwd.getpwnam("runner")
    require(user.pw_uid > 0 and ((os.getuid() == user.pw_uid)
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


def rules(port, forbidden, *, closed=False, pending=None):
    require(type(forbidden) is int and 1024 <= forbidden <= 65535 and port != forbidden, "invalid trap")
    require(type(port) is int and 1024 <= port <= 65535, "invalid port")
    rows = [f'pass out quick on lo0 inet proto tcp from {LOOP} to {LOOP} port = {port} '
            f'group {GID} flags any no state label "ng_vm_gate"',
            f'block return out quick on lo0 inet proto tcp from {LOOP} to {LOOP} port = {forbidden} '
            f'group {GID} label "ng_vm_wrong"']
    if ROLE == "fence-chrome":
        rows.append(f'block return out quick inet proto udp from any to {LOOP} port = {forbidden} '
                    f'group {GID} label "ng_vm_ice"')
    for af, v in (("inet", "4"), ("inet6", "6")):
        for proto in ("tcp", "udp"):
            rows.append(f'block return out quick {af} proto {proto} all group {GID} label "ng_vm_{proto}{v}"')
    if closed:
        rows[0] = (f'block return out quick on lo0 inet proto tcp from {LOOP} to {LOOP} port = {port} '
                   f'group {GID} label "ng_vm_sealed"')
    if pending is not None:
        # Retransmissions can outlive the process. Keep them blocked and
        # count this exact old tuple separately from every new connection.
        source, retired = pending
        require(all(type(n) is int and 1024 <= n <= 65535 for n in pending), "invalid pending socket")
        rows.insert(0, f'block return out quick on lo0 inet proto tcp from {LOOP} port = {source} '
                       f'to {LOOP} port = {retired} group {GID} label "ng_vm_inflight"')
    return "\n".join(rows) + "\n"


def browser_denials(active, forbidden, traps):
    """Keep pre-outage retries, page and worker SYNs in disjoint counters."""
    require(ROLE == "fence-chrome" and len(traps) == 6, "missing browser traps")
    labels = ("old4", "old6", "page4", "page6", "worker4", "worker6")
    seen = {(LOOP, active)}
    rows = []
    for trap, host, label in zip(traps, (LOOP, V6) * 3, labels):
        endpoint = trap.getsockname()
        require(endpoint[0] == host and 1024 <= endpoint[1] <= 65535
                and trap.type == socket.SOCK_STREAM and trap.fileno() >= 0,
                "inactive browser trap")
        port = endpoint[1]
        require((host, port) not in seen and (label != "old4" or port == forbidden),
                "duplicate or unexpected browser trap")
        seen.add((host, port))
        family = "inet" if host == LOOP else "inet6"
        rows.append(f'block return out quick on lo0 {family} proto tcp from {host} to {host} '
                    f'port = {port} group {GID} flags S/SA label "ng_vm_{label}"')
    return "\n".join(rows) + "\n"


@contextlib.contextmanager
def isolated(port, forbidden):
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
    text = rules(port, forbidden, closed=True)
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
        used, active, pending = set(), None, None

        def replace(next_gate, *, source=None, report=None, receipt=None, traps=()):
            nonlocal initial, active, pending
            verify()
            require(not traps or (report is not None and ROLE == "fence-chrome"), "unexpected browser traps")
            next_active, next_pending = active, pending
            if report is not None:
                # Narrow an existing listener allowance to one established
                # local tuple. PF cannot check payload or enforce its lifetime.
                require(ROLE in ("fence-chrome", "fence-probe") and active is not None and next_gate is None
                        and source is None and report.getsockname() == (LOOP, active)
                        and report.getpeername()[0] == LOOP, "invalid verdict socket")
                src = report.getpeername()[1]
                replacement = (
                    f'pass out quick on lo0 inet proto tcp from {LOOP} port = {src} to {LOOP} '
                    f'port = {active} group {GID} flags A/SA no state label "ng_vm_report"\n'
                    f'block return out quick on lo0 inet proto tcp from {LOOP} to {LOOP} '
                    f'port = {active} group {GID} flags S/SA label "ng_vm_new"\n'
                    f'block return out quick inet proto udp from any to {LOOP} port = {active} '
                    f'group {GID} label "ng_vm_offline_ice"\n'
                    + (browser_denials(active, forbidden, traps) if ROLE == "fence-chrome" else "")
                    + rules(active, forbidden, closed=True, pending=pending))
            elif next_gate is None:
                require(active is not None, "already sealed")
                if source is not None:
                    # A previous generation's retired port stays under
                    # default deny. Attribute hits only to this exact pair.
                    require(pending is None or active != pending[1], "duplicate pending tuple")
                    next_pending = (source, active)
                replacement = rules(active, forbidden, closed=True, pending=next_pending)
                next_active = None
            else:
                from client_offline import listing
                from client_verdict import AdmissionReceipt
                require(active is None and next_gate.getsockname()[0] == LOOP, "new live local endpoint required")
                candidate = next_gate.getsockname()[1]
                listing(candidate, True)
                require(candidate not in used, "stale endpoint")
                require(type(receipt) is AdmissionReceipt, "new TLS pair required")
                receipt.consume(next_gate)
                replacement = rules(candidate, forbidden, pending=pending)
                next_active = candidate
            pf.load(replacement)
            initial = pfrules.fingerprint(pf.anchor_rules())
            verify()
            active, pending = next_active, next_pending
            if next_gate is not None:
                used.add(next_active)

        verify()
        yield pf, verify, replace
        verify()
    finally:
        require(not any(row["gid"] == GID for row in procs.snapshot()),
                "selected processes remain, keep guest restrictions until disposal")
        if initial is not None and pfrules.fingerprint(pf.anchor_rules()) == initial:
            pf.flush()
        pf.release_token(token)
        require(not pf.anchor_rules().strip() and pf.main_rules() == base
                and pf.enabled() == enabled, "PF cleanup incomplete")
        print("PASS disposable guest restored its empty NetGuard anchor and initial PF status", flush=True)


CHECK_IDS = """
import os, sys
uid, gid = map(int, sys.argv[1:3])
if (os.getuid(),os.geteuid(),os.getgid(),os.getegid()) != (uid,uid,gid,gid) or uid == 0:
    sys.exit(91)
"""

EXEC = CHECK_IDS + """
os.execve(sys.argv[3], sys.argv[3:], os.environ)
"""

SENDER_PREFIX = """
os.write(1, b'I')
del sys.argv[1:3]
import socket
os.write(1, b'S')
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


def send_control(user, gid, args, *, link=False):
    """One isolated interpreter for a fixed control, never a client binary.

    The same identity check still precedes importing socket. Mark the two
    milestones without emitting arguments, endpoints or child process output.
    A timeout is fatal, even when the kernel recorded a hit.
    """
    from client_link import PEER, SENDER, SOURCE
    require(user.pw_uid > 0 and gid in (GID, user.pw_gid), "unexpected sender identity")
    if link:
        require(len(args) == 5 and re.fullmatch("utun[0-9]+", args[0]) and args[1:3] == [SOURCE, PEER]
                and args[3] in {str(n) for n in range(52000, 52009)}
                and args[4] in ("tcp", "udp", "sendto"), "unexpected link control")
        script, timeout = SENDER, 6
    else:
        require(len(args) == 4 and args[0] in (LOOP, V6) and re.fullmatch("[0-9]{4,5}", args[1])
                and 1024 <= int(args[1]) <= 65535 and args[2] in ("tcp", "udp")
                and (args[3] == "connect" or args[2:] == ["udp", "sendto"]), "expected loopback control")
        script, timeout = CONTROL, 8
    cmd = ["/usr/bin/python3", "-ISB", "-c", CHECK_IDS + SENDER_PREFIX + script,
           str(user.pw_uid), str(gid), *args]
    options = identity(user, gid)
    options["stdout"] = subprocess.PIPE
    try:
        result = subprocess.run(cmd, env=dict(PATH="/usr/bin:/bin"), cwd="/tmp",
                                timeout=timeout, **options)
    except subprocess.TimeoutExpired as exc:
        stage = {b"": "startup", b"I": "imports", b"IS": "socket or exit"}.get(exc.stdout or b"", "unknown")
        print("OBS control timeout", "link" if link else "loopback",
              "selected" if gid == GID else "ordinary", stage, flush=True)
        require(False, "control exceeded its deadline")
    require(result.stdout == b"IS", "unverified sender startup")
    return result.returncode


def control(user, pf, sock, allowed, label, *, ordinary=False, sendto=False):
    gid = user.pw_gid if ordinary else GID
    tcp = sock.type == socket.SOCK_STREAM
    addr, port = sock.getsockname()[:2]
    before = pf.packet_count(label)
    args = [addr, str(port), "tcp" if tcp else "udp", "sendto" if sendto else "connect"]
    rc = send_control(user, gid, args)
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
        for sock, label in ((other, "ng_vm_wrong"), (v6, "ng_vm_tcp6"),
                            (u4, "ng_vm_udp4"), (u6, "ng_vm_udp6")):
            control(user, pf, sock, True, label, ordinary=True)
            control(user, pf, sock, False, label)
            if sock.type == socket.SOCK_DGRAM:
                control(user, pf, sock, False, label, sendto=True)
            control(user, pf, sock, True, label, ordinary=True)
        print("PASS gate and ordinary controls, TCP/UDP IPv4/IPv6 blocks, connected and unconnected UDP",
              flush=True)


def selected(pid, uid):
    # snapshot() exposes real gid. PF uses the socket creator's effective gid.
    info = procs._BSDInfo()
    size = ctypes.sizeof(info)
    got = procs._libproc().proc_pidinfo(pid, procs.PROC_PIDTBSDINFO, 0, ctypes.byref(info), size)
    return got == size and info.pid == pid and info.uid == info.ruid == uid and info.gid == info.rgid == GID


def applications(user, pf, verify, replace, gate, other, directory):
    from client_enrollment import decisions
    from client_verdict import cut_live, prepare_cut
    if ROLE == "fence-chrome":
        import client_chrome as adapter
    elif ROLE == "fence-desktop":
        import client_native as adapter
    else:
        require(False, "unknown client")
    tmp = directory / "work"
    tmp.mkdir(mode=0o700)
    os.chown(tmp, user.pw_uid, user.pw_gid)
    contexts = prepare_cut()
    children = []

    def spawn(args, env, cwd):
        binary = adapter.BINARY
        require(guest() == user and not children and Path(args[0]) == binary and binary.resolve(strict=True) == binary
                and (cwd == tmp or tmp in cwd.resolve(strict=True).parents)
                and env.get("USER") == user.pw_name
                and not any(key.startswith(("DYLD_", "CLAUDE", "ANTHROPIC", "AWS_")) for key in env),
                "unexpected client entry")
        verify()
        proc = subprocess.Popen(command(user, GID, args), env=env, cwd=cwd, **identity(user, GID))
        children.append(proc)
        require(selected(proc.pid, user.pw_uid), "unconfined child")
        return proc

    labels = ("ng_vm_gate", "ng_vm_wrong", "ng_vm_tcp4", "ng_vm_tcp6", "ng_vm_udp4", "ng_vm_udp6")
    if ROLE == "fence-chrome":
        labels += ("ng_vm_ice",)
    before = pf.packet_counts(labels)
    changes = []
    endpoint = gate.getsockname()
    report_socket = []

    def checkpoint():
        require(not changes, "second live transition")
        changes.extend(value - n for value, n in zip(pf.packet_counts(labels), before))

    browser_labels = ("ng_vm_page4", "ng_vm_page6", "ng_vm_worker4", "ng_vm_worker6")
    offline_labels = ("ng_vm_report", "ng_vm_new", *browser_labels, "ng_vm_offline_ice")
    offline_baseline = []

    def narrow(conn, tcp_traps):
        checkpoint()
        replace(None, report=conn, traps=tcp_traps)
        report_socket.append(conn)
        require(not any(pf.packet_counts(offline_labels[2:])), "early direct traffic")

        def check_quiet():
            verify()
            # Prior destinations remain blocked even when a SYN outlives
            # the first fetch. They cannot satisfy any new evidence check.
            print("OBS earlier TCP targets after narrowing, excluded v4/v6",
                  pf.packet_counts(("ng_vm_old4", "ng_vm_old6")), flush=True)
            counts = pf.packet_counts(offline_labels)
            require(not offline_baseline and not any(counts[2:]), "unexpected browser baseline")
            offline_baseline.extend(counts)

        return check_quiet

    def live_cut(conn, challenge, recheck):
        # Desktop creates its own empty support directory after exec.
        # Revalidate this live child and socket, never re-use a clean
        # startup predicate to identify a running process.
        require(len(children) == 1 and children[0].poll() is None
                and selected(children[0].pid, user.pw_uid) and conn.getsockname() == endpoint
                and conn.getpeername()[0] == LOOP,
                "unexpected live socket")
        require(callable(recheck), "missing live signed client attribution")
        if ROLE == "fence-chrome":
            require(len(offline_baseline) == len(offline_labels), "missing offline browser baseline")
            hits = [n - old for n, old in zip(pf.packet_counts(offline_labels), offline_baseline)]
            print("OBS browser while down: verdict/new SYN/page v4/v6/worker v4/v6/new STUN port", hits, flush=True)
            require(report_socket == [conn] and min(hits) > 0, "insufficient offline browser evidence")
        else:
            checkpoint()
        cut_live(conn, challenge, pf, replace, contexts, recheck)
        verify()

    try:
        with decisions(user) as sample:
            if ROLE == "fence-desktop":
                adapter.run(tmp, spawn, gate, other, live_cut, sample)
            else:
                adapter.run(tmp, spawn, gate, other, narrow, live_cut, sample)
        require(changes and pf.packet_count("ng_vm_inflight") > 0, "no signed client veto")
        verify()
        require(len(children) == 1 and children[0].poll() is not None, "client still running")
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=4)
        end = time.monotonic() + 5
        while True:
            remaining = [row for row in procs.snapshot() if row["gid"] == GID]
            if not remaining:
                break
            if time.monotonic() > end:
                for row in remaining:
                    if selected(row["pid"], user.pw_uid):
                        procs.signal_if_same(row, signal.SIGKILL)
                time.sleep(.5)
                break
            time.sleep(.1)
        if not changes:
            checkpoint()
        print("OBS isolated application only: gate/wrong/TCP4/TCP6/other UDP4/UDP6", changes[:6], flush=True)
    require(changes[0] > 0 and changes[1] > 0, "app did not exercise both local PF decisions")
    if ROLE == "fence-chrome":
        require(changes[3] > 0, "no browser TCP6 deny evidence")
        require(changes[6] > 0, "no first browser STUN port hit")
        print("PASS exact browser UDP destination denied before and during outage on separate ports,"
              " first hits", changes[6], flush=True)
    require(not select.select([other], [], [], .2)[0], "late application connection")
    control(user, pf, other, True, "ng_vm_wrong", ordinary=True)
    print("PASS scoped client with unrelated receiver still accessible", flush=True)


def experiment(user):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ngf-") as name:
        directory = Path(name).resolve()
        directory.chmod(0o711)
        with util.StateLock(directory / "lock"), listener() as gate, listener() as other, \
                isolated(gate.getsockname()[1], other.getsockname()[1]) as (pf, verify, replace):
            from client_verdict import exercise, recover_local
            control(user, pf, gate, False, "ng_vm_sealed")
            control(user, pf, gate, True, "ng_vm_sealed", ordinary=True)
            try:
                replace(gate)
            except SystemExit as exc:
                require(str(exc).endswith("new TLS pair required"), "unexpected initial decision")
            else:
                require(False, "opened before first pair")
            control(user, pf, gate, False, "ng_vm_sealed")
            print("PASS initial rules sealed, missing evidence refused, ordinary control unaffected", flush=True)
            recover_local(replace, gate)
            controls(user, pf, gate, other)
            verify()
            from client_link import verify_link
            verify_link(user, pf, send_control, GID)
            verify()
            from client_rollover import rotate
            with listener() as checked, listener() as fresh:
                exercise(user, pf, gate, checked, replace)
                verify()
                rotate(user, pf, checked, fresh, replace)
                verify()
                if ROLE != "fence-probe":
                    applications(user, pf, verify, replace, fresh, other, directory)
                else:
                    from client_watch import run
                    replace(None)
                    run(user, pf, replace, other)
                    verify()


def main():
    user = guest()
    if os.getuid() != 0:
        if ROLE == "fence-probe":
            from client_socket import verify
            verify(user)
        os.execve("/usr/bin/sudo", ["sudo", "-n", "-E", "/usr/bin/python3", "-IB",
                                    str(Path(__file__).resolve()), "--fixture"], os.environ)
    if ROLE == "fence-probe":
        from client_owner import exercise as verify_descriptors
        from client_hold import run as check_hold
        from client_witness import exercise as verify_independent
        verify_descriptors(user)
        verify_independent(user)
        check_hold(user)
    experiment(user)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        tb = exc.__traceback__
        while tb:
            filename = Path(tb.tb_frame.f_code.co_filename)
            if filename.parent == HERE:
                print("OBS fixture stage", filename.name, tb.tb_lineno, flush=True)
            tb = tb.tb_next
        print("FAIL fixture", type(exc).__name__, flush=True)
        raise SystemExit(1)
