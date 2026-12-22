"""One fresh, normally sandboxed Desktop in the scoped macOS VM fixture.
The second local listener is deliberately offered *first* as a proxy.
It is reachable by ordinary controls and must never receive an app socket.
"""
import contextlib
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import time

from client_fence import LOOP, guest, require, selected
from client_offline import unplug
from desktop import BUNDLE, PRIMARY
from netguard import launcher, procs

BINARY = BUNDLE / "Contents/MacOS/Claude"
HOSTS = {(name + ":443").encode() for name in PRIMARY}


def tree(user):
    return [r for r in procs.snapshot() if r["uid"] == user.pw_uid
            and r["path"].startswith(str(BUNDLE) + "/")]


def audit(proc, user, observed):
    rows = {r["pid"]: r for r in tree(user)}
    require(proc.poll() is None and proc.pid in rows and rows[proc.pid]["path"] == str(BINARY),
            "Desktop exited before verification")
    for row in rows.values():
        pid = row["pid"]
        if not selected(pid, user.pw_uid):
            # A helper can exit between list and identity readback.
            require(not procs.current(pid), "Desktop helper lost network identity")
            continue
        observed.add((pid, row["start"]))
    return rows


def peer_owner(proc, user, conn, observed):
    rows = audit(proc, user, observed)
    port = conn.getsockname()[1]
    source = conn.getpeername()[1]
    result = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-iTCP:" + str(port),
                             "-sTCP:ESTABLISHED", "-Fpn"], timeout=5, capture_output=True, text=True)
    pid = None
    clients, servers = set(), set()
    for line in result.stdout.splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        if line == f"n{LOOP}:{source}->{LOOP}:{port}":
            clients.add(pid)
        if line == f"n{LOOP}:{port}->{LOOP}:{source}":
            servers.add(pid)
    require(result.returncode == 0 and len(clients) == 1 and servers == {os.getpid()}, "TCP peer not proven")
    child = clients.pop()
    row = rows.get(child)
    require(row and row["start"] and selected(child, user.pw_uid), "unidentified proxy client")
    current = child
    for _ in range(16):
        if current == proc.pid:
            break
        current = rows.get(current, {}).get("ppid")
    require(current == proc.pid, "peer outside signed tree")
    path = Path(row["path"]).resolve(strict=True)
    require(BUNDLE in path.parents, "peer outside bundle")
    if path != BINARY:
        helper = next(p for p in path.parents if p.suffix == ".app")
        rule = launcher.REQUIREMENT % "com.anthropic.claudefordesktop.helper"
        require(subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + rule, str(helper)],
                               timeout=10, capture_output=True).returncode == 0, "unexpected helper signature")
    live = procs.current(child)
    require(live and live["start"] == row["start"] and live["path"] == row["path"]
            and selected(child, user.pw_uid), "peer identity changed")
    return child, row["start"]


def orphan_test(proc, user, peer, start):
    """Only after the sealed outage test, keep this exact verified helper alive
    through its parent's exit. No second launch and no synthetic process table.
    """
    rows = {r["pid"]: r for r in tree(user)}
    parent, worker = rows.get(proc.pid), rows.get(peer)
    require(proc.poll() is None and parent and worker and parent["start"] and start
            and parent["path"] == str(BINARY) and worker["start"] == start
            and peer != proc.pid and selected(proc.pid, user.pw_uid) and selected(peer, user.pw_uid)
            and os.getpgid(proc.pid) == os.getpgid(peer) == proc.pid, "no verified guest helper")
    require(procs.signal_if_same(worker, signal.SIGSTOP) == 0, "could not pause exact guest helper")
    try:
        until = time.monotonic() + 3
        while time.monotonic() < until:
            status = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(peer)],
                                    capture_output=True, timeout=2)
            if status.returncode == 0 and status.stdout.strip().startswith(b"T"):
                break
            time.sleep(.05)
        else:
            require(False, "helper did not pause")
        require(procs.signal_if_same(parent, signal.SIGKILL) == 0
                and proc.wait(timeout=5) == -signal.SIGKILL, "guest parent did not exit")
        live = tree(user)
        require(all(r["path"] != str(BINARY) for r in live)
                and any(r["pid"] == peer and r["start"] == start and r["path"] == worker["path"]
                        and r["ppid"] != proc.pid for r in live)
                and selected(peer, user.pw_uid), "no live reparented network helper")
        require(launcher.has_desktop_conflict(live, user.pw_uid, [str(BUNDLE)])
                and launcher.has_desktop_conflict([r for r in live if r["pid"] == peer],
                                                  user.pw_uid, [str(BUNDLE)]),
                "orphan did not veto launch")
        print("PASS actual signed network helper after parent death vetoed re-entry without main process",
              flush=True)
        from client_restrict import verify_orphan
        verify_orphan(user, proc.pid, worker)
    finally:
        procs.signal_if_same(worker, signal.SIGCONT)
        for row in tree(user):
            if row["start"] and selected(row["pid"], user.pw_uid):
                procs.signal_if_same(row, signal.SIGTERM)


def observe(proc, user, gate, other, live_cut, sample):
    observed = set()
    tls = denied = sealed = False
    deadline = time.monotonic() + 50
    try:
        while time.monotonic() < deadline:
            require(proc.poll() is None, "early app exit")
            ready = select.select([gate, other], [], [], .2)[0]
            require(other not in ready, "forbidden proxy received a socket")
            if gate not in ready:
                continue
            with gate.accept()[0] as conn:
                conn.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 16384:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                header, sep, extra = data.partition(b"\r\n\r\n")
                first, *fields = header.split(b"\r\n")
                parts = first.split()
                if not sep or len(parts) != 3 or parts[0] != b"CONNECT" or parts[1].lower() not in HOSTS:
                    continue
                require(not extra and not any(h.lower().startswith((b"cookie:", b"authorization:",
                                                                   b"proxy-authorization:")) for h in fields),
                        "unexpected early data or authentication")
                owner, start = peer_owner(proc, user, conn, observed)
                if not tls:
                    live_rows = tree(user)
                    helpers = [row for row in live_rows if row["pid"] != proc.pid]
                    require(launcher.has_desktop_conflict(live_rows, user.pw_uid, [str(BUNDLE)])
                            and helpers and launcher.has_desktop_conflict(helpers, user.pw_uid, [str(BUNDLE)]),
                            "live Desktop helpers did not veto a second launch")
                    require(not launcher.has_desktop_conflict(live_rows, user.pw_uid + 1, [str(BUNDLE)]),
                            "cross-user conflict")
                    print("PASS actual signed Desktop tree and its helpers alone veto a second launch, "
                          "other UID unaffected", flush=True)
                    require(sample("initial"), "fresh enrollment required")
                    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    # Consume the whole first record before closing the control.
                    # Unread bytes at close can reset an otherwise healthy peer.
                    header = conn.recv(5, socket.MSG_WAITALL)
                    size = int.from_bytes(header[3:], "big")
                    require(len(header) == 5 and header[:2] == b"\x16\x03" and 4 <= size <= 16384
                            and conn.recv(1) == b"\x01" and len(conn.recv(size - 1, socket.MSG_WAITALL)) == size - 1,
                            "missing complete TLS ClientHello record")
                    conn.shutdown(socket.SHUT_WR)
                    current = procs.current(owner)
                    require(current and current["start"] == start and selected(owner, user.pw_uid),
                            "client disappeared during TLS")
                    tls = True
                    print("PASS confined signed Desktop, live app-owned CONNECT and local ClientHello", flush=True)
                elif not denied:
                    require(not sample("quick"), "quick mismatch ignored during a current publication")
                    require(not sample("route") and not sample("observer"), "interrupted path accepted")
                    require(not sample("mismatch") and not sample("missing"), "stale enrollment accepted")
                    require(not sample("crash"), "dead fixture writer accepted")
                    require((owner, start) == peer_owner(proc, user, conn, observed), "owner changed during denial")
                    require(not select.select([conn], [], [], .1)[0], "data before permission")
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    require(conn.recv(1) == b"", "TLS after refusal")
                    denied = True
                else:
                    require(sample("restored"), "missing new-session control")
                    require((owner, start) == peer_owner(proc, user, conn, observed), "owner changed before cut")

                    def verify_pending():
                        require((owner, start) == peer_owner(proc, user, conn, observed),
                                "signed Desktop peer no longer established at challenge")

                    live_cut(conn, b"HTTP/1.1 200 Connection established\r\n\r\n", verify_pending)
                    audit(proc, user, observed)
                    sealed = True
                    break
        require(tls and denied and sealed, "missing Desktop connection evidence")
        with unplug(gate, other):
            until = time.monotonic() + 8
            while time.monotonic() < until:
                audit(proc, user, observed)
                require(not select.select([other], [], [], .25)[0], "wrong listener reached after shutdown")
        require(proc.poll() is None, "app crashed during outage")
        print("PASS denied CONNECT closed before TLS, Desktop alive for eight seconds with no gate", flush=True)
        return owner, start
    finally:
        print("OBS Desktop limited group alive/TLS/refusal/observed processes",
              proc.poll() is None, tls, denied, len(observed), flush=True)


def run(tmp, spawn, gate, other, live_cut, sample):
    user = guest()
    require(os.geteuid() == 0 and tmp.stat().st_uid == user.pw_uid and not tree(user), "existing guest process")
    launcher.verify_signature(BUNDLE, False)
    env = dict(HOME=user.pw_dir, LOGNAME=user.pw_name, USER=user.pw_name, LANG="en_US.UTF-8",
               TMPDIR=str(tmp) + "/", PATH="/usr/bin:/bin:/usr/sbin:/sbin")
    proxies = [f"http://{LOOP}:{s.getsockname()[1]}" for s in (other, gate)]
    proc = spawn([str(BINARY), "--proxy-server=" + ",".join(proxies)], env, tmp)
    try:
        peer, start = observe(proc, user, gate, other, live_cut, sample)
        orphan_test(proc, user, peer, start)
    finally:
        if proc.poll() is None and os.getpgid(proc.pid) == proc.pid:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
    require(not select.select([other], [], [], .5)[0], "late forbidden connection")
