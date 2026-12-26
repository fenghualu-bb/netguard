"""End-to-end in a disposable macOS VM. All peers bind to IPv4 loopback."""
import contextlib
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import time
from unittest import mock

from test_direct_mode import enabled
from netguard import launcher, paths, tunnel
from netguard.launch_gate import Gate, Refused


def verify_hold(case, home, client, server):
    """Exercise the same sandbox and real loopback relay across a synthetic offline hold."""
    from fakes import make_service
    from netguard import config, state, util

    case.assertEqual(os.environ.get("RUNNER_ENVIRONMENT"), "github-hosted")
    case.assertNotEqual(os.geteuid(), 0)
    refused = home / "refused"
    program = r"""
import os, socket, sys, time
from pathlib import Path
port = int(os.environ["HTTP_PROXY"].rsplit(":", 1)[1])
def dial():
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=4)
    except (ConnectionResetError, ConnectionAbortedError):
        return None
    try:
        s.sendall(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        response = b""
        while not response.endswith(b"\r\n\r\n"):
            b = s.recv(512)
            if not b:
                break
            response += b
        if response.startswith(b"HTTP/1.1 200"):
            return s
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        pass
    s.close()
    return None

def send_pid(s):
    s.sendall(str(os.getpid()).encode() + b"\n")
    assert s.recv(1) == b"1"

with dial() as active:
    send_pid(active)
    active.sendall(b"2")
    try:
        active.recv(1)
    except (ConnectionResetError, ConnectionAbortedError):
        pass
    else:
        raise AssertionError("Expected an abortive close of the old stream")
for _ in range(3):
    assert dial() is None
Path(sys.argv[1]).touch()
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    time.sleep(.2)
    fresh = dial()
    if fresh is not None:
        with fresh:
            send_pid(fresh)
        sys.exit(0)
sys.exit(1)
"""
    with socket.socket() as proxy:
        proxy.bind((tunnel.LOCAL, 0))
        proxy.listen(8)
        proxy.settimeout(10)
        service, _, probes, clock, *_ = make_service(case, require_claudeguard=False, exit_check="claude",
                                                    claude_cleanup="desktop")
        probes.cores[0].update(pid=os.getpid(), start=(int(clock()) - 60, 123))
        probes.boot = int(clock()) - 300
        probes.flclash_ports = lambda *_: [proxy.getsockname()[1]]
        config.save(service.cfg)
        service.enable(out=lambda *_: None)
        service.tick()
        initial_status = service.write_status()
        initial = util.read_json(paths.STATE)
        gate = Gate(True, root=Path(paths.STATE).parent, owner=os.getuid(), clock=clock, factory=lambda _: probes)
        # Obtain a genuine second grant from the fixture daemon for later publication.
        clock.advance(7)
        service.tick()
        fresh_status = service.write_status()
        fresh = util.read_json(paths.STATE)
        case.assertGreater(fresh["flow_grant"]["verified"], initial["flow_grant"]["verified"])
        util.write_json(paths.STATE, initial)
        util.write_json(paths.STATUS, initial_status)
        seen, errors = [], []

        def accept(name):
            conn, _ = proxy.accept()
            conn.settimeout(6)
            case.assertEqual(tunnel.target(tunnel.header(conn)), name)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            return conn

        def pid(conn):
            buf = b""
            while len(buf) < 16 and not buf.endswith(b"\n"):
                data = conn.recv(16)
                case.assertTrue(data)
                buf += data
            seen.append(int(buf))
            conn.sendall(b"1")

        def endpoint():
            try:
                with accept("api.anthropic.com") as conn:
                    pid(conn)
                    case.assertEqual(conn.recv(1), b"2")
                    current, guard = state.read()
                    state.commit(dict(current, session_hold=True, claude_block=True), dict(guard, lockdown=True))
                    try:
                        case.assertFalse(conn.recv(1))
                    except ConnectionResetError:
                        pass
                deadline = time.monotonic() + 6
                while not refused.exists() and time.monotonic() < deadline:
                    time.sleep(.02)
                case.assertTrue(refused.exists())
                # Any queued client request would fail the next CONNECT target check.
                util.write_json(paths.STATE, fresh)
                util.write_json(paths.STATUS, fresh_status)
                with accept("claude.ai") as raw, server.wrap_socket(raw, server_side=True) as tls:
                    case.assertTrue(tunnel.header(tls).startswith(b"GET /cdn-cgi/trace "))
                    body = b"ip=203.0.113.10\n"
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                with accept("api.anthropic.com") as conn:
                    pid(conn)
            except Exception as exc:
                errors.append(type(exc).__name__)

        worker = threading.Thread(target=endpoint, daemon=True)
        worker.start()
        with mock.patch.object(ssl, "create_default_context", return_value=client):
            result = launcher.supervise(gate, sys.executable, ["-IB", "-c", program, str(refused)])
        worker.join(timeout=5)
        case.assertFalse(worker.is_alive())
        case.assertEqual(errors, [])
        case.assertEqual(result, 0)
        case.assertEqual(len(seen), 2)
        case.assertEqual(seen[0], seen[1])
        print("PASS sandbox hold: old stream reset, three new connections denied, fresh CONNECT trace, same child PID")


def verify_relay(case, tmp, client_env, arguments):
    case.assertEqual(os.environ.get("RUNNER_ENVIRONMENT"), "github-hosted")
    case.assertNotEqual(os.geteuid(), 0)
    home = tmp / "relay"
    home.mkdir(mode=0o700)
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
    client = ssl.create_default_context(cafile=pem)
    verify_hold(case, home, client, server)
    binary = tmp / "claude"
    launcher.verify_signature(binary, True)
    with socket.socket() as proxy:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(16)
        proxy.settimeout(20)
        port = proxy.getsockname()[1]
        transport_controls(case, port)
        service, _, probes, clock, *_ = enabled(case, require_claudeguard=False, exit_check="claude",
                                               claude_cleanup="off")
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
                for attempt in range(12):
                    conn, _ = proxy.accept()
                    with conn:
                        conn.settimeout(8)
                        name = tunnel.target(tunnel.header(conn))
                        if not attempt and name != "claude.ai":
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
                            if not attempt:
                                if not buf.startswith(b"GET /cdn-cgi/trace "):
                                    raise RuntimeError("No trace")
                                body = b"ip=203.0.113.10\n"
                                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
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

        worker = threading.Thread(target=endpoint, daemon=True)
        worker.start()
        env = client_env(home, "https://api.anthropic.com")
        env.update(NODE_EXTRA_CA_CERTS=pem, SSL_CERT_FILE=pem, NO_PROXY="*", all_proxy="http://127.0.0.1:1")
        timer = threading.Timer(35, lambda: clock.advance(31))
        timer.daemon = True
        timer.start()
        try:
            with mock.patch.object(ssl, "create_default_context", return_value=client):
                tunnel.check_exit(gate)
            print("PASS loopback CONNECT, peer PID check, TLS and simulated egress preflight", flush=True)
            original = subprocess.Popen

            def quiet(*args, **kwargs):
                return original(*args, cwd=home, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, **kwargs)

            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(launcher, "subprocess") as sp:
                sp.Popen = quiet
                sp.TimeoutExpired = subprocess.TimeoutExpired
                with case.assertRaises(Refused):
                    launcher.supervise(gate, binary, arguments())
            worker.join(timeout=6)
        finally:
            resume.set()
            timer.cancel()
            print("Local mock stages:", observed, "errors:", errors, flush=True)
        case.assertEqual(observed[:3], ["connect", "tls", "trace"])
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
