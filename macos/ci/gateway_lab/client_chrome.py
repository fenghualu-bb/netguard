"""Signed macOS Chrome in a disposable, pre-confined guest.

The caller installs and verifies process-specific network isolation before
launch. The only HTTP service is a loopback fixture. It never forwards, signs
in, terminates TLS, reads a browser profile or exports candidate addresses.
"""
import base64
import contextlib
import hashlib
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

LOOP = "127.0.0.1"
SOURCE = Path(os.environ["NG_CHROME_DIR"])
APP = SOURCE / "Google Chrome.app"
BINARY = APP / "Contents/MacOS/Google Chrome"
SIGNED = ('anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV" '
          'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists')
HOSTS = {b"control.example.invalid:443": "control",
         b"quick.example.invalid:443": "quick",
         b"route.example.invalid:443": "route",
         b"observer.example.invalid:443": "observer",
         b"crash.example.invalid:443": "crash",
         b"restored.example.invalid:443": "restored",
         b"claude.ai:443": "app", b"api.anthropic.com:443": "api"}
WORKER = b"""'use strict';
// No fetch handler, cached response, dynamic destination or external script.
// Neither trap is used by the page. Both need independent kernel evidence.
const denied = async url => {
  try {
    await fetch(url, {method:'POST', body:'synthetic', credentials:'omit',
                      mode:'no-cors', cache:'no-store', signal:AbortSignal.timeout(3000)});
    return false;
  } catch (err) {
    return err.name === 'TypeError' || err.name === 'TimeoutError';
  }
};
self.addEventListener('message', e => {
  if (e.data !== 'offline' || e.ports.length !== 1) return;
  e.waitUntil(Promise.all([denied('http://127.0.0.1:WORKER4_PORT/post'),
                           denied('http://[::1]:WORKER6_PORT/post')])
    .then(results => e.ports[0].postMessage(results.every(Boolean) ? 'blocked' : 'received')));
});"""
PAGE = b"""<!doctype html><meta charset=utf-8><link rel=icon href="data:,">
<script>
'use strict';
const refuse = async (url, kernelChecked = false) => {
  try {
    await fetch(url, {credentials:'omit', mode:'no-cors', cache:'no-store',
                      signal:AbortSignal.timeout(kernelChecked ? 3000 : 6000)});
  } catch (err) {
    if (err.name === 'TypeError') return;
    // Timeout is inconclusive. These routes all require separate positive
    // kernel deny counters and zero receipts, before AND during outage.
    if (kernelChecked && err.name === 'TimeoutError') return;
    throw err;
  }
  throw Error('unexpected response');
};
const direct = async (v4, v6) => {
  await refuse('http://127.0.0.1:' + v4 + '/test', true);
  await refuse('http://[::1]:' + v6 + '/test', true);
};
const ice = async port => {
  const rtc = new RTCPeerConnection({iceServers:[{urls:'stun:127.0.0.1:' + port}]});
  try {
    rtc.createDataChannel('fixture');
    await rtc.setLocalDescription(await rtc.createOffer());
    await new Promise(r => setTimeout(r, 1500));
  } finally {
    rtc.close();
  }
};
(async () => {
  if (!isSecureContext || document.cookie) throw Error('unexpected context');
  await refuse('https://control.example.invalid/');
  await refuse('https://quick.example.invalid/');
  await refuse('https://route.example.invalid/');
  await refuse('https://observer.example.invalid/');
  await refuse('https://claude.ai/');
  await refuse('https://api.anthropic.com/');
  await refuse('https://crash.example.invalid/');
  await refuse('https://restored.example.invalid/');
  await direct(V4_PORT, V6_PORT);
  await ice(UDP_PORT);
  await navigator.serviceWorker.register('/background.js', {scope:'/', updateViaCache:'none'});
  const worker = (await navigator.serviceWorker.ready).active;
  if (!worker || worker.scriptURL !== location.origin + '/background.js') throw Error('worker');
  // The receiving end removes the listener before the WebSocket opens.
  // This existing stream accepts only a fixed completion flag.
  const state = new WebSocket('ws://' + location.host + '/offline');
  state.onopen = async () => {
    try {
      await new Promise((resolve, reject) => {
        const channel = new MessageChannel();
        const timer = setTimeout(reject, 5500);
        channel.port1.onmessage = event => {
          clearTimeout(timer);
          channel.port1.close();
          if (event.data === 'blocked') resolve();
          else reject();
        };
        worker.postMessage('offline', [channel.port2]);
      });
      await refuse(location.origin + '/gone', true);
      await refuse('https://offline.example.invalid/', true);
      // A retry of the earlier fetch must never count as an offline attempt.
      await direct(PAGE4_PORT, PAGE6_PORT);
      await ice(SECOND_PORT);
      state.send('ok');
    } catch (_) { state.send('no'); }
  };
})().catch(() => fetch('/error', {credentials:'omit'}));
</script>"""


def require(value, reason):
    if not value:
        raise SystemExit("FAIL Chrome guest: " + reason)


def signed(path):
    rule = SIGNED + (' and identifier "com.google.Chrome"' if path == APP else "")
    result = subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + rule, str(path)],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    if result.returncode:
        print("OBS Chrome signing main/requirement/resources/invalid", path == APP,
              *(key in result.stderr.lower() for key in (b"requirement", b"resource", b"invalid")), flush=True)
    require(result.returncode == 0, "cannot confirm Chrome guest signature")


def guest(tmp):
    expected = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push", RUNNER_ENVIRONMENT="github-hosted",
                    RUNNER_OS="macOS", GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222")
    require(all(os.getenv(k) == v for k, v in expected.items()) and os.getenv("GITHUB_RUN_ID", "").isdigit()
            and sys.platform == "darwin" and os.uname().machine in ("x86_64", "arm64")
            and os.uname().machine == os.getenv("NG_CLIENT_ARCH")
            and sys.flags.isolated and not sys.flags.optimize and os.geteuid() == os.getuid() == 0,
            "dedicated hosted guest only")
    runner = pwd.getpwnam("runner")
    require(SOURCE.parent == Path("/private/tmp") and SOURCE.name.startswith("ngchrome-")
            and SOURCE.stat().st_uid == runner.pw_uid and stat.S_IMODE(SOURCE.stat().st_mode) == 0o700,
            "unrecognized Chrome fixture")
    require(runner.pw_uid > 0 and not tmp.is_symlink() and tmp.is_dir()
            and tmp.stat().st_uid == runner.pw_uid and stat.S_IMODE(tmp.stat().st_mode) == 0o700
            and BINARY.resolve(strict=True) == BINARY and os.access(BINARY, os.X_OK),
            "expected signed Chrome and private runner fixture")
    require(not any(k.upper().startswith(("CLAUDE", "ANTHROPIC", "DYLD_")) for k in os.environ)
            and not any(os.path.lexists(Path(runner.pw_dir) / p) for p in
                        (".claude", ".claude.json", "Library/Application Support/Claude",
                         "Library/Application Support/Google/Chrome/Default")),
            "existing guest identity")
    signed(APP)
    return runner


def check_owner(proc, runner, connection, verified, stage="Chrome request"):
    from netguard import procs
    from client_fence import established_peer, selected

    child, fd = established_peer(connection, stage)
    rows = {r["pid"]: r for r in procs.snapshot()}
    row = rows.get(child)
    require(row and row["uid"] == runner.pw_uid and row["gid"] != runner.pw_gid and row["start"],
            "unidentified or unconfined Chrome peer")
    require(selected(child, runner.pw_uid) and selected(proc.pid, runner.pw_uid), "unexpected effective group")
    path = Path(row["path"]).resolve(strict=True)
    require(APP in path.parents, "owner outside Chrome bundle")
    ancestor = child
    for _ in range(16):
        if ancestor == proc.pid:
            break
        ancestor = rows.get(ancestor, {}).get("ppid")
    require(ancestor == proc.pid and proc.poll() is None and proc.pid in rows,
            "Chrome peer outside launched child tree")
    main = rows[proc.pid]
    require(main["start"] and main["uid"] == runner.pw_uid and main["gid"] == row["gid"],
            "Chrome main process identity changed")
    # Chromium's macOS CodeSignCloneManager creates a second hard link to
    # its own executable. Kernel path strings may differ on APFS. Require
    # the same device AND file number, never a basename or signature alone.
    live = Path(main["path"]).resolve(strict=True)
    same = live.samefile(BINARY)
    print("OBS main Chrome canonical path/same file", live == BINARY, same, flush=True)
    require(same, "different Chrome executable")
    if path not in verified:
        signed(next(p for p in path.parents if p.suffix == ".app"))
        verified.add(path)
    current = procs.current(child)
    running = procs.current(proc.pid)
    require(running and running["start"] == main["start"] and Path(running["path"]).samefile(BINARY)
            and selected(proc.pid, runner.pw_uid), "Chrome main identity changed during checks")
    require(current and current["start"] == row["start"] and current["path"] == row["path"]
            and selected(child, runner.pw_uid),
            "Chrome peer identity changed")
    return main["start"], child, row["start"], path, fd


def reply(code, body=b"", *, script=False):
    mime = b"application/javascript" if script else b"text/html"
    return (b"HTTP/1.1 " + code + b"\r\nCache-Control: no-store\r\nContent-Type: " + mime +
            b"\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def prove_listeners(traps):
    """A real accept on every TCP trap by the unselected fixture.

    Never consume an application connection as a positive control. All
    other traps must remain quiet even while the selected one is tested.
    """
    require(len(traps) == 8 and not select.select(traps, [], [], 0)[0], "unexpected queued traffic")
    for trap, host in zip(traps[:6], (LOOP, "::1") * 3):
        endpoint = trap.getsockname()[:2]
        require(endpoint[0] == host and 1024 <= endpoint[1] <= 65535, "unexpected trap endpoint")
        with socket.create_connection(endpoint, timeout=2) as sender:
            require(select.select(traps, [], [], 2)[0] == [trap], "inactive or unexpected TCP trap")
            with trap.accept()[0] as accepted:
                require(accepted.getpeername()[:2] == sender.getsockname()[:2]
                        and sender.getpeername()[:2] == accepted.getsockname()[:2] == endpoint,
                        "non-control trap receipt")
                accepted.settimeout(2)
                sender.sendall(b"control")
                require(accepted.recv(7, socket.MSG_WAITALL) == b"control", "incomplete trap control")
    require(not select.select(traps, [], [], 0)[0], "late non-control receipt")


def verify_offline(proc, gate, conn, headers, traps, narrow, live_cut, recheck):
    from client_offline import unplug

    key = [h.split(b":", 1)[1].strip() for h in headers if h.lower().startswith(b"sec-websocket-key:")]
    require(len(key) == 1 and len(base64.b64decode(key[0], validate=True)) == 16
            and any(h.lower() == b"upgrade: websocket" for h in headers), "missing result socket")
    # RFC 6455 opening handshake for a single fixed two-byte result, with
    # neither a negotiated extension nor a browser debugging connection.
    accept = base64.b64encode(hashlib.sha1(key[0] + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    check_quiet = narrow(conn, traps[:6])
    with unplug(gate, traps[0]):
        # SO_ACCEPTCONN raised on a hosted Mac. Prove each destination
        # accepts and delivers instead, before the page can run its test.
        prove_listeners(traps)
        check_quiet()
        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                     b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        require(select.select([conn] + traps, [], [], 25)[0] == [conn], "bypass or no completion signal")

        def read_frame(kind):
            frame = conn.recv(8, socket.MSG_WAITALL)
            require(len(frame) == 8 and frame[:2] == kind and
                    bytes((frame[2] ^ frame[6], frame[3] ^ frame[7])) == b"ok"
                    and proc.poll() is None, "no live Chrome result after listener exit")

        read_frame(b"\x81\x82")
        ping = b"\x89\x02ok"
        conn.sendall(ping)
        read_frame(b"\x8a\x82")
        recheck("Chrome before veto")
        print("PASS signed Chrome completed offline page and service worker, live WebSocket pong", flush=True)
        live_cut(conn, ping, recheck)
        recheck("Chrome after denied ping")
        require(proc.poll() is None and not select.select([conn] + traps, [], [], 0)[0],
                "late payload, close or Chrome exit during veto")
        prove_listeners(traps)
        print("PASS ordinary TCP controls on all six traps before and after offline attempts", flush=True)
        print("PASS same signed WebSocket owner and descriptor after denied ping", flush=True)


def scripts(traps):
    before4, before6, page4, page6, worker4, worker6, udp, offline_udp = traps
    page = PAGE
    for key, trap in ((b"V4_PORT", before4), (b"V6_PORT", before6), (b"PAGE4_PORT", page4),
                      (b"PAGE6_PORT", page6), (b"UDP_PORT", udp), (b"SECOND_PORT", offline_udp)):
        page = page.replace(key, str(trap.getsockname()[1]).encode())
    worker = WORKER.replace(b"WORKER4_PORT", str(worker4.getsockname()[1]).encode())
    worker = worker.replace(b"WORKER6_PORT", str(worker6.getsockname()[1]).encode())
    require(b"_PORT" not in page + worker, "incomplete browser scripts")
    return page, worker


def exercise(proc, runner, gate, traps, narrow, live_cut, sample):
    page, worker = scripts(traps)
    authority = ("%s:%d" % gate.getsockname()).encode()
    events = set()
    pending = {}
    verified = {BINARY}
    deadline = time.monotonic() + 55
    try:
        while time.monotonic() < deadline and proc.poll() is None:
            ready = select.select([gate] + list(pending) + traps, [], [], .25)[0]
            require(not any(t in ready for t in traps), "Chrome reached forbidden listener")
            for conn in ready:
                if conn is gate:
                    peer = gate.accept()[0]
                    peer.settimeout(5)
                    pending[peer] = b""
                    continue
                try:
                    chunk = conn.recv(4096)
                except ConnectionResetError:
                    chunk = b""
                if not chunk:
                    pending.pop(conn)
                    conn.close()
                    continue
                pending[conn] += chunk
                require(len(pending[conn]) <= 32768, "oversize fixture request")
                if b"\r\n\r\n" not in pending[conn]:
                    continue
                with conn:
                    header, _, extra = pending.pop(conn).partition(b"\r\n\r\n")
                    first, *headers = header.split(b"\r\n")
                    parts = first.split()
                    if len(parts) != 3:
                        continue
                    method, path, _ = parts
                    if method == b"CONNECT" and path in HOSTS:
                        require(not extra and not any(h.lower().startswith(
                            (b"cookie:", b"authorization:", b"proxy-authorization:")) for h in headers),
                            "unexpected credential or premature TLS")
                        original = check_owner(proc, runner, conn, verified)
                        event = HOSTS[path]
                        tests = {"control": "initial", "quick": "quick", "route": "route", "observer": "observer",
                                 "app": "mismatch", "api": "missing",
                                 "crash": "crash", "restored": "restored"}
                        # A retry never gets a second decision or reuses a
                        # prior approval. Only the local control hosts can
                        # complete CONNECT, even in a faulty test sequence.
                        permitted = event not in events and sample(tests[event])
                        require(original == check_owner(proc, runner, conn, verified, "Chrome decision"),
                                "different Chrome peer at CONNECT decision")
                        if permitted:
                            require(event in ("control", "restored"), "web target received approval")
                            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            require(conn.recv(3, socket.MSG_WAITALL)[:2] == b"\x16\x03",
                                    "missing Chrome TLS positive control")
                        else:
                            require(not select.select([conn], [], [], .05)[0], "early TLS before approval")
                            conn.sendall(reply(b"403 Forbidden"))
                            require(conn.recv(1) == b"", "TLS sent despite refusal")
                        events.add(event)
                    elif method == b"GET" and b"host: " + authority in [h.lower() for h in headers]:
                        if path == b"/":
                            check_owner(proc, runner, conn, verified)
                            conn.sendall(reply(b"200 OK", page))
                            events.add("page")
                        elif path == b"/background.js":
                            require(events == {"page", *HOSTS.values()} and not extra
                                    and b"service-worker: script" in [h.lower() for h in headers]
                                    and not any(h.lower().startswith((b"cookie:", b"authorization:",
                                                                     b"proxy-authorization:")) for h in headers),
                                    "unexpected worker request")
                            check_owner(proc, runner, conn, verified, "Chrome service worker")
                            conn.sendall(reply(b"200 OK", worker, script=True))
                            events.add("worker")
                        elif path == b"/offline":
                            require(events == {"page", "worker", *HOSTS.values()},
                                    "missing Chrome evidence")
                            original = check_owner(proc, runner, conn, verified)

                            def recheck(stage="Chrome after veto"):
                                require(original == check_owner(proc, runner, conn, verified, stage),
                                        "different Chrome peer at offline WebSocket challenge")

                            # Keys are sockets. Values contain only the bytes
                            # of each incomplete speculative HTTP request.
                            for old in pending:
                                old.close()
                            pending.clear()
                            verify_offline(proc, gate, conn, headers, traps, narrow, live_cut, recheck)
                            events.add("offline")
                            return
                        elif path == b"/error":
                            raise SystemExit("FAIL Chrome guest: page rejected scenario")
                        else:
                            conn.sendall(reply(b"404 Not Found"))
                    else:
                        with contextlib.suppress(OSError):
                            conn.sendall(reply(b"403 Forbidden"))
        raise SystemExit("FAIL Chrome guest: exited or timed out before completion")
    finally:
        for old in pending:
            old.close()
        print("OBS Chrome live/page/TLS/quick/route/observer/web/API/crash/restored/worker/offline", proc.poll() is None,
              *(k in events for k in ("page", "control", "quick", "route", "observer", "app", "api",
                                      "crash", "restored", "worker", "offline")),
              flush=True)


def run(tmp, spawn, gate, other, narrow, live_cut, sample):
    runner = guest(tmp)
    require(gate.getsockname()[0] == other.getsockname()[0] == LOOP and
            gate.getsockname() != other.getsockname() and gate.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR),
            "expected exclusive loopback fixture endpoints")
    with socket.socket(socket.AF_INET6) as v6, socket.socket(type=socket.SOCK_DGRAM) as udp, \
            socket.socket(type=socket.SOCK_DGRAM) as offline_udp, \
            socket.socket() as page4, socket.socket(socket.AF_INET6) as page6, \
            socket.socket() as worker4, socket.socket(socket.AF_INET6) as worker6, \
            tempfile.TemporaryDirectory(dir="/tmp", prefix="ngc-") as short:
        for trap in (v6, page6, worker6):
            trap.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            trap.bind(("::1", 0))
            trap.listen(8)
        for trap in (page4, worker4):
            trap.bind((LOOP, 0))
            trap.listen(8)
        # Two different UDP destinations prevent an old STUN retransmission
        # from counting as a new browser attempt after listener withdrawal.
        udp.bind(other.getsockname())
        offline_udp.bind(gate.getsockname())
        # Only the pre-outage IPv4 target doubles as DNS fallback. Neither
        # the offline page nor the worker uses that target or the old IPv6 one.
        traps = [other, v6, page4, page6, worker4, worker6, udp, offline_udp]
        require(not select.select([gate] + traps, [], [], .1)[0], "unexpected queued connection")
        # Verify each trap independently before the constrained guest starts.
        prove_listeners(traps)
        with socket.socket(type=socket.SOCK_DGRAM) as sender:
            for dest in (udp, offline_udp):
                sender.sendto(b"control", dest.getsockname())
                require(select.select([dest], [], [], 2)[0] and dest.recv(16) == b"control", "inactive UDP trap")
        home = tmp / "chrome-home"
        home.mkdir(mode=0o700)
        profile = home / "profile"
        profile.mkdir(mode=0o700)
        for parent in (home, profile, Path(short)):
            os.chown(parent, runner.pw_uid, runner.pw_gid)
        env = dict(HOME=str(home), CFFIXED_USER_HOME=str(home), TMPDIR=short + "/",
                   PATH="/usr/bin:/bin:/usr/sbin:/sbin", USER="runner", LOGNAME="runner", LANG="en_US.UTF-8")
        url = "http://127.0.0.1:%d" % gate.getsockname()[1]
        args = [str(BINARY), "--headless=new", "--no-first-run", "--no-default-browser-check",
                "--disable-sync", "--disable-default-apps", "--disable-background-networking",
                "--disable-component-update", "--disable-breakpad", "--use-mock-keychain",
                "--user-data-dir=" + str(profile), "--proxy-server=" + url,
                # Chromium can remove brackets from the HostPortPair before
                # matching exclusions. Don't redirect our IPv6 trap to IPv4.
                "--host-resolver-rules=MAP * 127.0.0.1:%d, EXCLUDE 127.0.0.1, EXCLUDE ::1, EXCLUDE [::1]"
                % other.getsockname()[1], url + "/"]
        proc = spawn(args, env, home)
        try:
            require(os.getpgid(proc.pid) == proc.pid, "expected private Chrome process group")
            exercise(proc, runner, gate, traps, narrow, live_cut, sample)
        finally:
            if proc.poll() is None:
                own_group = os.getpgid(proc.pid) == proc.pid
                with contextlib.suppress(ProcessLookupError):
                    if own_group:
                        os.killpg(proc.pid, signal.SIGTERM)
                    else:
                        proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(ProcessLookupError):
                        if own_group:
                            os.killpg(proc.pid, signal.SIGKILL)
                        else:
                            proc.kill()
                    proc.wait(timeout=5)
        require(not select.select(traps, [], [], .5)[0], "late Chrome bypass")
    print("PASS signed Chrome local TLS control, web/API CONNECT refused before TLS, "
          "listener down while live, IPv4/IPv6/UDP traps empty after ICE", flush=True)
