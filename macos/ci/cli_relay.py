"""Disposable macOS VM. All listening peers bind to loopback only."""
import contextlib
import errno
import os
import queue
import re
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from unittest import mock

from flow_fixture import fixed_service
from netguard import launcher, paths, route_events, tunnel
from netguard.launch_gate import Gate, Refused
from peer_shape import schema


def address_held(port, address, reuse=None):
    """Try a bind only. Never listen on a wildcard, even on an unexpected success."""
    v6 = ":" in address
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET) as test:
        if v6:
            test.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if reuse is not None:
            test.setsockopt(socket.SOL_SOCKET, reuse, 1)
        try:
            test.bind((address, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                return True
            raise
    return False


def address_controls(case, tmp):
    """Use the real relay and a real Seatbelt child, without an upstream."""
    def state(sock, expected, code=0):
        # SO_ACCEPTCONN is not a readable socket option on these guests.
        # Check the inherited descriptor's actual TCP state in a fresh process.
        result = subprocess.run([str(tmp / "socket-state"), expected], stdin=sock,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4)
        case.assertEqual(result.returncode, code, expected)

    script = """
import errno, socket, sys
port = int(sys.argv[1])
if sys.argv[2] == "held":
    with socket.socket() as v4:
        v4.settimeout(2)
        v4.connect(('127.0.0.1', port))
with socket.socket(socket.AF_INET6) as v6:
    v6.settimeout(2)
    rc = v6.connect_ex(('::1', port))
    if sys.argv[2] == "free":
        sys.exit(0 if rc == 0 else 77)
    if rc == 0:
        sys.exit(70)
    try:
        v6.getpeername()
    except OSError as exc:
        if exc.errno != errno.ENOTCONN:
            sys.exit(71)
    else:
        sys.exit(70)
    if rc in (errno.EPERM, errno.EACCES, errno.ECONNREFUSED):
        sys.exit(0)
    if rc in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ETIMEDOUT):
        sys.exit(72)
    sys.exit(73)
"""
    contest = """
import errno, socket, sys
with socket.socket(socket.AF_INET6) as other:
    other.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    try:
        other.bind(('::1', int(sys.argv[1])))
    except OSError as exc:
        sys.exit(0 if exc.errno == errno.EADDRINUSE else 74)
    sys.exit(75)
"""
    with contextlib.closing(tunnel.Relay(mock.Mock())) as relay:
        port = relay.port
        state(relay.listener, "v4-listen")
        case.assertTrue(relay._v6.getsockname()[:2] == ("::1", port))
        case.assertTrue(relay._v6.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY))
        state(relay._v6, "v6-closed")
        state(relay._v6, "v6-listen", 5)
        for flag in (None, socket.SO_REUSEADDR, socket.SO_REUSEPORT):
            case.assertTrue(address_held(port, "::1", flag), str(flag))
        case.assertTrue(address_held(port, "::"))
        result = subprocess.run([sys.executable, "-IB", "-c", contest, str(port)], capture_output=True, timeout=8)
        case.assertEqual(result.returncode, 0)
        command = launcher.sandbox(port) + [sys.executable, "-IB", "-c", script, str(port)]
        result = subprocess.run(command + ["held"], capture_output=True, timeout=8)
        case.assertIn(result.returncode, (0, 72))
        state(relay._v6, "v6-closed")
        case.assertTrue(address_held(port, "::1"))
        with relay.listener.accept()[0] as peer:
            peer.settimeout(1)
            case.assertEqual(peer.recv(1), b"")
        case.assertFalse(select.select([relay.listener], [], [], .1)[0])
        relay.withdraw()
        state(relay._v6, "v6-closed")
        case.assertTrue(address_held(port, "::1"))
    # A bound, non-listening TCP socket can silently drop a SYN on Darwin.
    # Require the very same address, port and sandbox to work on release.
    with socket.socket(socket.AF_INET6) as released:
        released.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        released.bind(("::1", port))
        released.listen(1)
        released.settimeout(3)
        state(released, "v6-listen")
        state(released, "v6-closed", 5)
        reopened = subprocess.run(command + ["free"], capture_output=True, timeout=8)
        case.assertEqual(reopened.returncode, 0)
        with released.accept()[0] as peer:
            peer.settimeout(1)
            case.assertEqual(peer.recv(1), b"")
    print("OBS held alias", "no peer, timed out" if result.returncode == 72 else "explicit refusal", flush=True)
    print("PASS IPv4 reached, IPv6 non-listening, competing bind denied, same sandbox reached IPv6 on release",
          flush=True)

    reserve = tunnel._reserve_v6
    for address in ("::1", "::"):
        with socket.socket(socket.AF_INET6) as conflict:
            conflict.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)

            def compete(number):
                conflict.bind((address, number))
                return reserve(number)

            with mock.patch.object(tunnel, "_reserve_v6", compete), mock.patch.object(launcher, "subprocess") as sp:
                with case.assertRaisesRegex(Refused, "IPv6"):
                    launcher.supervise(mock.Mock(), Path(sys.executable), [], mock.Mock())
                sp.Popen.assert_not_called()
            claimed = conflict.getsockname()[1]
            case.assertGreater(claimed, 0)
            case.assertFalse(address_held(claimed, "127.0.0.1"))
        case.assertFalse(address_held(claimed, "::1"))
    print("PASS occupied IPv6 loopback or wildcard prevents process creation and releases IPv4", flush=True)


def shutdown_control(case, home):
    """Hang up only this test launcher. Its sandboxed fixture ignores TERM."""
    gate = mock.Mock()
    relay = tunnel.Relay(gate)
    ready = home / "child-ready"
    script = ("import pathlib, signal, sys, time\n"
              "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
              "pathlib.Path(sys.argv[1]).touch()\n"
              "time.sleep(15)\n")
    original = subprocess.Popen
    prior = signal.getsignal(signal.SIGHUP)
    children, events = [], []
    deadline = time.monotonic() + 7

    def observe(method, stage):
        def action():
            try:
                events.append((stage, relay.stop.is_set(), address_held(relay.port, "127.0.0.1"),
                               address_held(relay.port, "::1")))
            finally:
                method()
        return action

    def start(*args, **kwargs):
        child = original(*args, **kwargs)
        children.append(child)
        child.terminate = observe(child.terminate, "term")
        child.kill = observe(child.kill, "kill")
        return child

    def verify():
        case.assertLess(time.monotonic(), deadline)
        if ready.is_file():
            case.assertTrue(callable(signal.getsignal(signal.SIGHUP)) and signal.getsignal(signal.SIGHUP) != prior)
            signal.raise_signal(signal.SIGHUP)

    gate.verify.side_effect = verify
    env = {"HOME": str(home), "TMPDIR": str(home), "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
    try:
        with mock.patch.object(tunnel, "Relay", return_value=relay), mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(launcher, "subprocess") as sp:
            sp.Popen = start
            sp.TimeoutExpired = subprocess.TimeoutExpired
            with case.assertRaisesRegex(Refused, "受限连接已关闭"):
                launcher.supervise(gate, Path(sys.executable), ["-IB", "-c", script, str(ready)],
                                   lambda _, *, arm: arm(time.time() + tunnel.LIVE_TTL))
        case.assertEqual(signal.getsignal(signal.SIGHUP), prior)
        case.assertTrue(ready.is_file() and len(children) == 1 and children[0].returncode == -signal.SIGKILL)
        case.assertEqual(events, [("term", True, True, True), ("kill", True, True, True)])
        case.assertFalse(address_held(relay.port, "127.0.0.1"))
        case.assertFalse(address_held(relay.port, "::1"))
    finally:
        for child in children:
            if child.poll() is None:
                child.send_signal(signal.SIGKILL)
                child.wait(timeout=3)
        relay.close()
    print("PASS HUP revoked relay, both families held across TERM and KILL, reusable after child exit", flush=True)


def refused_peer_control(case):
    """A real loopback accept with the right tuple but a different expected owner."""
    confirm = tunnel.confirm_peer
    with contextlib.ExitStack() as scope:
        server = scope.enter_context(socket.socket())
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(3)
        wrong = mock.Mock(port=server.getsockname()[1], pid=os.getppid())
        case.assertTrue(wrong.pid > 0 and wrong.pid != os.getpid())
        accepted = []

        def after_accept(sock, pid):
            peer = scope.enter_context(server.accept()[0])
            peer.settimeout(2)
            case.assertEqual(peer.getpeername(), sock.getsockname())
            a, b = wrong.port, sock.getsockname()[1]
            for flags in ("-anv", "-anvlW"):
                result = tunnel.util.run(["/usr/sbin/netstat", flags, "-p", "tcp"], timeout=2)
                case.assertTrue(result.returncode == 0 and not result.stderr)
                if not result.stdout and tunnel.platform.mac_ver()[0].split(".")[0] == "27":
                    print("OBS macOS 27 empty TCP inventory", flags, flush=True)
                    continue
                for left, right in ((a, b), (b, a)):
                    if tunnel.owner(result.stdout, left, right) != os.getpid():
                        print("OBS rejected accepted fixture", flags,
                              schema(result.stdout, left, right, os.getpid()), flush=True)
                        case.fail("accepted loopback identity was not confirmed")
            files = tunnel.util.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(os.getpid()),
                                     "-iTCP", "-sTCP:ESTABLISHED", "-Fpfn"], timeout=2)
            case.assertTrue(files.returncode == 0 and not files.stderr)
            for left, right in ((a, b), (b, a)):
                if not tunnel.tcp_inventory.descriptor_match(files.stdout, os.getpid(), left, right):
                    print("OBS fixture descriptor categories",
                          [s[:1] if s[:1] in ("p", "n", "f") else "?" for s in files.stdout.splitlines()][:16],
                          flush=True)
                    case.fail("expected connected descriptor missing")
            confirm(sock, os.getpid())
            confirm(peer, os.getpid())
            accepted.append(peer)
            return confirm(sock, pid)

        relay = scope.enter_context(contextlib.closing(tunnel.Relay(wrong)))
        relay.renew()
        case.assertTrue(relay.live())
        wrong.refresh.assert_called_once_with()
        old = []
        for _ in range(2):
            outgoing = scope.enter_context(socket.create_connection(server.getsockname(), timeout=3))
            incoming = scope.enter_context(server.accept()[0])
            incoming.settimeout(2)
            scope.enter_context(relay.track(outgoing))
            old.append(incoming)
        case.assertFalse(relay.stop.is_set())
        with mock.patch.object(tunnel, "confirm_peer", after_accept):
            with case.assertRaisesRegex(Refused, "连接归属"):
                tunnel.connect(wrong, "api.anthropic.com", relay=relay)
        wrong.verify.assert_not_called()
        case.assertEqual(len(accepted), 1)
        case.assertEqual(accepted[0].recv(32), b"")
        case.assertTrue(relay.stop.is_set())
        for peer in old:
            case.assertEqual(peer.recv(1), b"")
        relay.renew()
        wrong.refresh.assert_called_once_with()
        case.assertTrue(relay.stop.is_set())
    print("PASS exact descriptor and production peer checks both directions, wrong PID received zero CONNECT bytes",
          flush=True)
    print("PASS proxy identity loss closed two prior TCP peers and prevented session renewal", flush=True)


def withdrawal_control(case):
    """Keep an actual CONNECT unanswered. Withdrawal must interrupt the read."""
    with socket.socket() as server:
        server.bind((tunnel.LOCAL, 0))
        server.listen(1)
        server.settimeout(4)
        gate = mock.Mock(port=server.getsockname()[1], pid=os.getpid())
        with contextlib.closing(tunnel.Relay(gate)) as relay:
            relay.renew()
            result = []

            def dial():
                try:
                    with tunnel.connect(gate, "claude.ai", relay=relay):
                        result.append("returned")
                except (OSError, Refused):
                    result.append("closed")

            worker = threading.Thread(target=dial, daemon=True)
            worker.start()
            with server.accept()[0] as peer:
                peer.settimeout(2)
                case.assertEqual(tunnel.target(tunnel.header(peer)), "claude.ai")
                case.assertTrue(worker.is_alive() and relay.live())
                started = time.monotonic()
                relay.withdraw()
                case.assertEqual(peer.recv(1), b"")
                worker.join(2)
                case.assertLess(time.monotonic() - started, 2)
                case.assertFalse(worker.is_alive())
                case.assertEqual(result, ["closed"])
    print("PASS withdrawn while waiting for CONNECT reply, receiver EOF, no application bytes", flush=True)


def pending_control(case):
    """A completed handshake in a listen queue has no accepted fd yet."""
    with socket.socket() as server:
        server.bind((tunnel.LOCAL, 0))
        server.listen(1)
        server.settimeout(3)
        pid, port = os.getpid(), server.getsockname()[1]
        with socket.create_connection(server.getsockname(), timeout=3) as client:
            remote = client.getsockname()[1]

            def inspect(accepted):
                files = tunnel.util.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid),
                                         "-iTCP", "-sTCP:ESTABLISHED", "-Fpfn"], timeout=2)
                case.assertTrue(files.returncode == 0 and not files.stderr)
                match = tunnel.tcp_inventory.descriptor_match
                case.assertTrue(match(files.stdout, pid, remote, port))
                case.assertIs(match(files.stdout, pid, port, remote), accepted)

            inspect(False)
            with server.accept()[0] as peer:
                inspect(True)
                client.shutdown(socket.SHUT_WR)
                peer.settimeout(2)
                case.assertEqual(peer.recv(1), b"")
    print("PASS exact receiver descriptor absent in listen queue and present after accept, zero bytes", flush=True)


@contextlib.contextmanager
def accept_loop(proxy):
    """Accept promptly like a proxy even while the fixture serializes HTTP.

    A second metadata connection may arrive before the preceding TLS exchange
    finishes. The production check must still refuse any unconfirmed owner.
    """
    ready = queue.Queue(maxsize=12)
    stop = threading.Event()
    failures = []
    proxy.settimeout(.2)

    def pump():
        try:
            while not stop.is_set():
                try:
                    conn, _ = proxy.accept()
                except socket.timeout:
                    continue
                try:
                    ready.put_nowait(conn)
                except BaseException:
                    conn.close()
                    raise
        except Exception as exc:
            failures.append(type(exc).__name__)

    worker = threading.Thread(target=pump, daemon=True)
    worker.start()
    try:
        yield ready
    finally:
        stop.set()
        worker.join(2)
        while True:
            try:
                ready.get_nowait().close()
            except queue.Empty:
                break
        ready.put_nowait(None)
        if failures or worker.is_alive():
            raise RuntimeError("guest accept loop failed")


def measured_check(gate, port):
    """Explain guest PID refusals without printing an address or changing a verdict."""
    confirm, owner = tunnel.confirm_peer, tunnel.owner

    def observed(sock, pid):
        remote, local = sock.getpeername(), sock.getsockname()
        if (pid != os.getpid() or remote != ("127.0.0.1", port) or local[0] != "127.0.0.1"):
            raise Refused("unexpected fixture peer")

        def parse(table, a, b):
            result = owner(table, a, b)
            if result != pid:
                print("OBS refused guest schema", schema(table, a, b, pid), flush=True)
            return result

        try:
            with mock.patch.object(tunnel, "owner", parse):
                confirm(sock, pid)
        except Refused:
            # A second look may distinguish delayed accept from a persistent
            # format change. It never authorizes a second attempt or a write.
            result = tunnel.util.run(["/usr/sbin/netstat", "-anv", "-p", "tcp"], timeout=2)
            fields = tunnel.util.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP",
                                      "-sTCP:ESTABLISHED", "-Fpn"], timeout=2)
            name = "n127.0.0.1:%d->127.0.0.1:%d" % (port, local[1])
            match = (fields.returncode == 0 and fields.stdout.splitlines().count(name) == 1)
            print("OBS diagnostic only, descriptor", match, "inventory", result.returncode == 0,
                  "owner", result.returncode == 0 and owner(result.stdout, port, local[1]) == pid,
                  flush=True)
            raise

    with mock.patch.object(tunnel, "confirm_peer", observed):
        return tunnel.check_exit(gate)


def verify_relay(case, tmp, client_env, arguments):
    case.assertEqual(os.environ.get("RUNNER_ENVIRONMENT"), "github-hosted")
    case.assertNotEqual(os.geteuid(), 0)
    # Collect each independent control even if another one fails. ExitStack
    # preserves the exceptions. A failed control still fails the entire job.
    with contextlib.ExitStack() as controls:
        controls.callback(address_controls, case, tmp)
        if (os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REPOSITORY") ==
                "fenghualu-bb/netguard" and os.environ.get("GITHUB_REF") ==
                "refs/heads/codex/single-egress-independent-20261222"):
            from peer_service import verify_service
            from cli_custody import verify_custody
            controls.callback(verify_custody, case, tmp, address_held)
            controls.callback(verify_service, case)
        controls.callback(pending_control, case)
        controls.callback(withdrawal_control, case)
        controls.callback(registration_loss, case)
        controls.callback(stream_recheck, case)
        verify_signed_relay(case, tmp, client_env, arguments)


def stream_recheck(case):
    """Real loopback relay, no supervisor or renewal thread to hide a stale write."""
    from netguard import state

    def receive(sock, data):
        buf = bytearray()
        while len(buf) < len(data):
            part = sock.recv(len(data) - len(buf))
            case.assertTrue(part)
            buf.extend(part)
        case.assertTrue(buf == data)

    for reason in ("outbound-lock", "inbound-grant", "outbound-files", "outbound-daemon", "inbound-daemon",
                   "outbound-recovered", "inbound-recovered"):
        with contextlib.ExitStack() as scope:
            service, _, probes, clock, *_ = fixed_service(case, second_entry=True)
            root = Path(paths.STATE).parent
            case.assertNotEqual(root.resolve(), Path("/Library/NetGuard"))
            server = scope.enter_context(socket.socket())
            server.bind((tunnel.LOCAL, 0))
            server.listen(2)
            port = server.getsockname()[1]
            probes.cores[0].update(pid=os.getpid(), start=(int(clock()) - 60, 123))
            probes.boot = int(clock()) - 300
            probes.flclash_ports = lambda *_: [port]
            service.tick()
            case.assertEqual(service.write_status()["egress_review"]["code"], "observed")
            green = Path(paths.STATUS).read_bytes()
            gate = Gate(True, root=root, owner=os.getuid(), clock=clock, factory=lambda _: probes)
            relay = scope.enter_context(contextlib.closing(tunnel.Relay(gate)))
            relay.client = os.getpid()
            relay.renew()
            caller = scope.enter_context(socket.create_connection((tunnel.LOCAL, relay.port), timeout=3))
            client = scope.enter_context(relay.listener.accept()[0])
            queue_in = scope.enter_context(accept_loop(server))
            case.assertTrue(relay.slots.acquire(False))
            worker = threading.Thread(target=relay.serve, args=(client,), daemon=True)
            worker.start()
            scope.callback(worker.join, 2)
            scope.callback(relay.withdraw)
            caller.sendall(b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n")
            upstream = scope.enter_context(queue_in.get(timeout=4))
            upstream.settimeout(3)
            case.assertEqual(tunnel.target(tunnel.header(upstream)), "claude.ai")
            upstream.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            case.assertEqual(tunnel.header(caller), b"HTTP/1.1 200 Connection established")
            # Prove both directions delivered multiple buffers before the fault.
            for src, dst in ((caller, upstream), (upstream, caller)):
                payload = os.urandom(49157)
                src.sendall(payload)
                receive(dst, payload)
            if reason == "outbound-lock":
                probes.claude_ip = "192.0.2.73"
                service.tick()
                case.assertTrue(service.read_guard()["lockdown"])
            elif reason == "inbound-grant":
                state.commit(*state.read())
                case.assertIsNone(state.read_with_grant()[2])
            elif reason.endswith("-daemon"):
                service.fixture_writer.kill()
                service.fixture_writer.wait(timeout=3)
                case.assertTrue(state.read_with_grant()[2])
            elif reason.endswith("-recovered"):
                # No supervisor or renewal. Restore the same address before
                # the active relay even gets to read the first new byte.
                writer = service.fixture_writer
                probes.egress_ip = "203.0.113.11"
                if reason == "outbound-recovered":
                    case.assertTrue(service.fast_egress_due())
                    case.assertIsNone(service._fast_finding)
                    case.assertTrue(Path(paths.STATUS).read_bytes() == green)
                else:
                    probes.claude_ip = probes.egress_ip
                    service.tick()
                    case.assertEqual(service.write_status()["egress_review"]["code"], "mismatch")
                probes.egress_ip = probes.claude_ip = "203.0.113.10"
                service.tick()
                case.assertEqual(service.write_status()["egress_review"]["code"], "observed")
                fresh = Gate(True, root=root, owner=os.getuid(), clock=clock, factory=lambda _: probes)
                case.assertEqual(fresh.binding[:-1], gate.binding[:-1])
                case.assertNotEqual(fresh.binding[-1], gate.binding[-1])
                case.assertIsNone(writer.poll())
            else:
                for name in ("strict.target", "strict.bound"):
                    (root / name).unlink()
                case.assertTrue(state.read_with_grant()[2])
            if not reason.endswith("-recovered"):
                case.assertTrue(Path(paths.STATUS).read_bytes() == green)
            case.assertTrue(relay.live() and worker.is_alive())
            src, dst = (upstream, caller) if reason.startswith("inbound-") else (caller, upstream)
            started = time.monotonic()
            src.sendall(b"not-authorized")
            try:
                case.assertEqual(dst.recv(256), b"")
            except ConnectionResetError:
                pass
            worker.join(1)
            case.assertFalse(worker.is_alive())
            case.assertTrue(relay.stop.is_set() and time.monotonic() - started < 2)
            case.assertLess(time.monotonic(), relay.live_until)  # Expiry cannot explain the drop.
            print("PASS rechecked before write", reason, "prior traffic both ways, no late bytes",
                  "fresh replacement" if reason.endswith("-recovered") else "stale display")


def registration_loss(case):
    """Unregistered, still-green fixture must cut a tracked local TCP stream."""
    service, _, probes, clock, *_ = fixed_service(case)
    probes.cores[0].update(start=(int(clock()) - 60, 123))
    probes.boot = int(clock()) - 300
    probes.flclash_ports = lambda *_: [7890]
    service.tick()
    case.assertEqual(service.write_status()["egress_review"]["code"], "observed")
    root = Path(paths.STATE).parent
    case.assertNotEqual(root.resolve(), Path("/Library/NetGuard"))

    def open_gate():
        return Gate(True, root=root, owner=os.getuid(), clock=clock, factory=lambda _: probes)

    old = open_gate()
    with contextlib.closing(tunnel.Relay(old)) as relay:
        relay.renew()
        with socket.create_connection(("127.0.0.1", relay.port), timeout=2) as client:
            with relay.listener.accept()[0] as local, relay.track(local):
                local.sendall(b"T")
                case.assertEqual(client.recv(1), b"T")
                files = [root / name for name in ("strict.target", "strict.bound")]
                originals = [file.read_bytes() for file in files]
                for file in files:
                    file.unlink()
                ordinary = service.write_status()
                case.assertTrue(ordinary["flow_authorized"])
                case.assertEqual(ordinary["egress_review"]["code"], "no_target")
                with case.assertRaises(Refused):
                    relay.renew()
                case.assertFalse(relay.live())
                case.assertEqual(client.recv(1), b"")
                with case.assertRaises(Refused):
                    open_gate()
                for file, data in zip(files, originals):
                    file.write_bytes(data)
                    file.chmod(0o600)
                case.assertEqual(service.write_status()["egress_review"]["code"], "unavailable")
                with case.assertRaises(Refused):
                    open_gate()
                service.tick()
                case.assertEqual(service.write_status()["egress_review"]["code"], "observed")
                open_gate().verify()
                with case.assertRaises(Refused):
                    old.verify()
                relay.renew()
                case.assertFalse(relay.live())
    print("PASS missing pair revoked tracked TCP at recheck despite ordinary grant, fresh gate only")


def verify_signed_relay(case, tmp, client_env, arguments):
    refused_peer_control(case)
    home = tmp / "relay"
    home.mkdir(mode=0o700)
    shutdown_control(case, home)
    # A throwaway self-signed test certificate, trusted only by the two test clients.
    cfg = home / "server.cnf"
    cfg.write_text("[req]\ndistinguished_name=dn\nx509_extensions=leaf\nprompt=no\n"
                   "[dn]\nCN=api.anthropic.com\n[leaf]\nbasicConstraints=CA:TRUE\n"
                   "subjectAltName=DNS:api.anthropic.com,DNS:claude.ai\n")
    pem = str(home / "cert.pem")
    key = str(home / "key")
    subprocess.run(["/usr/bin/openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509",
                    "-days", "1", "-config", str(cfg), "-out", pem, "-keyout", key],
                   timeout=20, capture_output=True, check=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(pem, key)
    server.set_alpn_protocols(["http/1.1"])
    client = ssl.create_default_context(cafile=pem)
    binary = tmp / "claude"
    signed = launcher.verify_signature(binary, True)
    case.assertTrue(len(signed) == 1 and signed == launcher.image_stamp(binary, True))
    with socket.socket() as proxy:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(16)
        port = proxy.getsockname()[1]
        transport_controls(case, port)
        service, _, probes, clock, *_ = fixed_service(case)
        probes.cores[0].update(pid=os.getpid(), start=(int(clock()) - 60, 123))
        probes.boot = int(clock()) - 300
        probes.flclash_ports = lambda *_: [port]
        service.tick()
        case.assertEqual(service.write_status()["phase"], "protected")
        gate = Gate(True, root=Path(paths.STATE).parent, owner=os.getuid(), clock=clock, factory=lambda _: probes)
        observed = []
        errors = []
        cut = threading.Event()
        dropped = []
        probe_stalled = threading.Event()
        resume = threading.Event()
        original_route = probes.route_interface

        def delayed_route():
            if "post" in observed:
                probe_stalled.set()
                resume.wait(8)
            return original_route()

        probes.route_interface = delayed_route

        def endpoint():
            try:
                nonces = set()
                for attempt in range(12):
                    conn = accepted.get(timeout=20)
                    if conn is None:
                        return
                    with conn:
                        conn.settimeout(8)
                        name = tunnel.target(tunnel.header(conn))
                        if attempt < 3 and name != "claude.ai":
                            raise RuntimeError("Unexpected local CONNECT target")
                        observed.append("connect")
                        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        with server.wrap_socket(conn, server_side=True) as tls:
                            observed.append("tls")
                            buf = b""
                            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                                chunk = tls.recv(8192)
                                if not chunk:
                                    break
                                buf += chunk
                            if attempt < 3:
                                for step in range(2):
                                    if step:
                                        buf = b""
                                        while b"\r\n\r\n" not in buf and len(buf) < 8192:
                                            part = tls.recv(8192)
                                            if not part:
                                                break
                                            buf += part
                                    match = re.fullmatch(
                                        rb"GET /cdn-cgi/trace HTTP/1\.1\r\nHost: claude\.ai\r\n"
                                        rb"User-Agent: (NetGuardDiagnostic/[a-f0-9]{32})\r\n"
                                        rb"Cache-Control: no-store\r\n\r\n", buf)
                                    if not match or match[1] in nonces:
                                        raise RuntimeError("Missing or reused challenge")
                                    nonces.add(match[1])
                                    body = (b"h=claude.ai\nip=203.0.113.10\nuag=" + match[1] +
                                            b"\nvisit_scheme=https\nhttp=http/1.1\n")
                                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                                                b"Content-Length: %d\r\n\r\n" % len(body) + body)
                                observed.append("trace")
                                continue
                            if name != "api.anthropic.com" or not buf.startswith(b"POST /v1/messages"):
                                # Some releases also probe the API or fetch metadata on startup.
                                # Report only a fixed category, never headers, URLs or request data.
                                observed.append("other-http" if b"HTTP/1." in buf else "other" if buf else "empty")
                                if buf:
                                    with contextlib.suppress(OSError):
                                        tls.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                                                    b"Connection: close\r\n\r\n")
                                continue
                            observed.append("post")
                            case.assertTrue(probe_stalled.wait(6))
                            probes.route_interface = original_route
                            # Keep the request open and the UI green while the durable grant is revoked.
                            probes.claude_ip = "192.0.2.87"
                            started = time.monotonic()
                            service.tick()
                            case.assertTrue(service.read_guard()["lockdown"])
                            tls.settimeout(4)
                            try:
                                while tls.recv(4096):
                                    pass
                            except ConnectionResetError:
                                pass
                            dropped.append(time.monotonic() - started)
                            cut.set()
                            return
            except Exception as exc:
                errors.append(type(exc).__name__)

        confirm = tunnel.confirm_peer

        def trace_failure(sock, pid):
            try:
                confirm(sock, pid)
            except Refused:
                print("OBS relay identity refused", "receiver" if pid == os.getpid() else "client", flush=True)
                raise

        worker = threading.Thread(target=endpoint, daemon=True)
        env = client_env(home, "https://api.anthropic.com")
        env.update(NODE_EXTRA_CA_CERTS=pem, SSL_CERT_FILE=pem, NO_PROXY="*", all_proxy="http://127.0.0.1:1")
        timer = threading.Timer(35, lambda: clock.advance(31))
        timer.daemon = True
        with accept_loop(proxy) as accepted, mock.patch.object(tunnel, "confirm_peer", trace_failure), \
                contextlib.ExitStack() as cleanup:
            cleanup.callback(lambda: print("Local mock stages:", observed, "errors:", errors, flush=True))
            cleanup.callback(timer.cancel)
            cleanup.callback(resume.set)
            timer.start()
            worker.start()
            with mock.patch.object(ssl, "create_default_context", return_value=client):
                expired = measured_check(gate, port)
                time.sleep(tunnel.LIVE_TTL + .25)
                gate.verify()  # The durable fixture is still green.
                with mock.patch.object(launcher, "subprocess") as denied:
                    with case.assertRaisesRegex(Refused, "网络核验已过期"):
                        launcher.supervise(gate, binary, arguments(), expired)
                    with case.assertRaisesRegex(Refused, "不可重复"):
                        expired(gate)
                    denied.Popen.assert_not_called()
                case.assertEqual(observed, ["connect", "tls", "trace"])
                print("PASS expired TLS pair denied before exec, replay refused with green daemon", flush=True)
                interrupted = measured_check(gate, port)
                files = [Path(paths.STATE), Path(paths.STATUS)]
                saved = [f.read_bytes() for f in files]

                def revoke_in_image():
                    case.assertTrue(launcher.image_stamp(binary, True) == signed)
                    probes.egress_ip = None
                    case.assertTrue(service.fast_egress_due())
                    case.assertTrue(saved == [f.read_bytes() for f in files])

                with case.assertRaisesRegex(Refused, "后台进程"):
                    interrupted(gate, check_image=revoke_in_image)
                with case.assertRaisesRegex(Refused, "不可重复"):
                    interrupted(gate)
                case.assertEqual(observed, ["connect", "tls", "trace"] * 2)
                probes.egress_ip = probes.claude_ip
                service.tick()
                case.assertEqual(service.write_status()["egress_review"]["code"], "observed")
                with case.assertRaises(Refused):
                    gate.verify()
                routes = cleanup.enter_context(contextlib.closing(route_events.Session()))
                gate = Gate(True, root=Path(paths.STATE).parent, owner=os.getuid(), clock=clock,
                            factory=lambda _: probes, routes=routes)
                case.assertTrue(routes.unchanged())
                print("PASS signed image check interrupted after TLS pair, stale display and replay refused, "
                      "fresh gate required before launch", flush=True)
                final = measured_check(gate, port)

            def unchanged():
                case.assertTrue(launcher.image_stamp(binary, True) == signed)
                observed.append("image")

            print("PASS loopback CONNECT, peer PID check, TLS and two fresh simulated egress echoes", flush=True)
            original = subprocess.Popen

            def quiet(*args, **kwargs):
                return original(*args, cwd=home, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, **kwargs)

            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(launcher, "subprocess") as sp:
                sp.Popen = quiet
                sp.TimeoutExpired = subprocess.TimeoutExpired
                with case.assertRaises(Refused):
                    launcher.supervise(gate, binary, arguments(),
                                       lambda current, *, arm: final(current, check_image=unchanged, arm=arm))
                with case.assertRaisesRegex(Refused, "不可重复"):
                    final(gate)
            worker.join(timeout=6)
            case.assertTrue(routes.unchanged())
            print("PASS independent route observer remained healthy through the signed relay control", flush=True)
        case.assertEqual(observed[:9], ["connect", "tls", "trace"] * 3)
        case.assertEqual(observed[9:10], ["image"])
        case.assertEqual(observed[-3:], ["connect", "tls", "post"])
        case.assertTrue(cut.is_set() and not worker.is_alive() and not errors)
        case.assertTrue(probe_stalled.is_set())
        case.assertLess(dropped[0], 2)
        with case.assertRaises(Refused):
            gate.verify()
        print("PASS native Claude Code sent a TLS POST to a local mock through the restricted relay")
        print("PASS active tunnel closed in %.3fs on fixture lockdown despite stalled route probe" % dropped[0])
        print("PASS stale green UI could not reauthorize a locked session")


def transport_controls(case, port):
    """Test the production Seatbelt profile on TCP v4/v6 and UDP without an external destination."""
    script = """
import errno, socket, sys
for family, addr, kind, port in [(socket.AF_INET, '127.0.0.1', socket.SOCK_STREAM, int(sys.argv[1])),
                                 (socket.AF_INET6, '::1', socket.SOCK_STREAM, int(sys.argv[2])),
                                 (socket.AF_INET, '127.0.0.1', socket.SOCK_DGRAM, int(sys.argv[3]))]:
    with socket.socket(family, kind) as sock:
        try:
            if kind == socket.SOCK_DGRAM:
                sock.sendto(b'x',(addr, port))
            else:
                sock.connect((addr, port))
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EACCES):
                raise
        else:
            sys.exit(1)
"""
    with socket.socket() as tcp, socket.socket(socket.AF_INET6) as v6, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        v6.bind(("::1", 0))
        v6.listen()
        udp.bind(("127.0.0.1", port))
        ports = [str(s.getsockname()[1]) for s in (tcp, v6, udp)]
        case.assertNotEqual(ports[1], ports[2])
        command = launcher.sandbox(port) + [sys.executable, "-IB", "-c", script] + ports
        subprocess.run(command, timeout=10, check=True)
        with socket.create_connection(tcp.getsockname(), timeout=4):
            peer, _ = tcp.accept()
            peer.close()
    print("PASS child IPv4, IPv6, UDP denied; independent TCP client still connected")
    # The earlier IPv6 probe used a different port. Test the permitted port
    # separately, in this guest only, without sending any application bytes.
    with socket.socket(socket.AF_INET6) as alias:
        alias.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        alias.bind(("::1", port))
        alias.listen(1)
        script = ("import errno, socket, sys\n"
                  "with socket.socket(socket.AF_INET6) as s:\n"
                  "    s.settimeout(2)\n"
                  "    rc = s.connect_ex(('::1', int(sys.argv[1])))\n"
                  "    sys.exit(0 if rc in (errno.EPERM, errno.EACCES) else 73 if rc == 0 else 1)\n")
        result = subprocess.run(launcher.sandbox(port) + [sys.executable, "-IB", "-c", script, str(port)],
                                timeout=8, capture_output=True)
        received = bool(select.select([alias], [], [], .25)[0])
        if result.returncode == 73 and received:
            with alias.accept()[0] as accepted:
                accepted.settimeout(1)
                case.assertEqual(accepted.recv(1), b"")
            print("CONTROL sandbox alone allows IPv6 loopback on the approved port, zero application bytes", flush=True)
        else:
            case.assertTrue(result.returncode == 0 and not received)
            print("PASS sandbox rejected IPv6 loopback on the approved IPv4 port", flush=True)
