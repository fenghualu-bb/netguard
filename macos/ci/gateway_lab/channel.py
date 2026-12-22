"""Hosted test fixture. One HTTPS request on the exact connection tested.

No HTTP pool, alternate route, real auth, session ticket cache, redirects, automatic
retry, certificate installation, or authorization for other sockets. This
deliberately supports only the lab origin's narrow HTTP/1.1 response format.
"""
import http.client
import http.server
import ipaddress
import os
import re
import secrets
import socket
import ssl
import subprocess
import threading
import time


HOST = "origin.example.invalid"
MAX = 1 << 20
PATHS = ("/v1/messages", "/v1/messages?beta=true")
TYPES = ("text/event-stream", "application/json")


class Denied(Exception):
    """The caller must not retry a business request after an ambiguous failure."""


def verify(value, reason):
    if not value:
        raise Denied(reason)


def fixture_tls(folder):
    verify(os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and
           os.getenv("GITHUB_ACTIONS") == "true" and
           os.getenv("GITHUB_REPOSITORY") == "fenghualu-bb/netguard" and
           os.getenv("GITHUB_EVENT_NAME") == "push" and
           os.getenv("GITHUB_REF") == "refs/heads/codex/single-egress-independent-20261222",
           "disposable VM only")
    config, pem, key = (folder / name for name in ("test.cnf", "test.pem", "test.key"))
    config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=leaf\nprompt=no\n"
                      "[dn]\nCN=" + HOST + "\n[leaf]\nbasicConstraints=critical,CA:TRUE\n"
                      "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n"
                      "subjectKeyIdentifier=hash\nsubjectAltName=DNS:" + HOST + "\n")
    subprocess.run(["/usr/bin/openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-sha256",
                    "-days", "1", "-config", str(config), "-out", str(pem), "-keyout", str(key)],
                   timeout=20, capture_output=True, check=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(str(pem), str(key))
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=str(pem))
    for ctx in (server, client):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["http/1.1"])
    key.unlink()
    pem.unlink()
    config.unlink()
    return server, client


def response(sock, size, mime):
    # HTTPResponse reads only. It cannot create, replace or retry a socket.
    with http.client.HTTPResponse(sock) as reply:
        reply.begin()
        headers = reply.headers
        lengths = headers.get_all("Content-Length", [])
        encodings = headers.get_all("Transfer-Encoding", [])
        fixed = (not encodings and len(lengths) == 1 and re.fullmatch("[1-9][0-9]{0,4}", lengths[0])
                 and int(lengths[0]) <= size)
        chunked = not lengths and encodings == ["chunked"] and reply.chunked
        content = headers.get_all("Content-Type", [])
        choices = (mime,) if isinstance(mime, str) else mime
        keep = headers.get_all("Connection", [])
        verify(reply.version == 11 and reply.status == 200 and
               not headers.defects and not reply.will_close and (fixed or chunked) and
               (not keep or (len(keep) == 1 and keep[0].lower() == "keep-alive")) and
               len(content) == 1 and any(content[0].lower() in (m, m + "; charset=utf-8") for m in choices) and
               not any(x in headers for x in ("Location", "Content-Encoding",
                                              "Upgrade", "Age", "Via", "Set-Cookie")),
               "unexpected framing, cache, redirect or status")
        data = reply.read(size + 1)
        verify(len(data) <= size and (chunked or len(data) == int(lengths[0])), "truncated or oversized")
        return data if isinstance(mime, str) else (content[0].split(";")[0].lower(), data)


def trace(data, nonce, target, host=HOST):
    fields = {}
    for row in data.decode("ascii").splitlines():
        key, sep, value = row.partition("=")
        verify(sep and re.fullmatch("[a-z0-9_]+", key) and key not in fields and
               value.isprintable(), "ambiguous fields")
        fields[key] = value
    verify(fields.get("h") == host and fields.get("uag") == nonce and
           fields.get("http") == "http/1.1" and fields.get("visit_scheme") == "https" and
           fields.get("ip") == target, "unverified observation")


def diagnostic(sock, host):
    """Read-only transaction, no session state or business headers."""
    nonce = "NetGuardDiagnostic/" + secrets.token_hex(16)
    sock.sendall((f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                  f"User-Agent: {nonce}\r\nCache-Control: no-store\r\n\r\n").encode())
    return response(sock, 4096, "text/plain"), nonce


class Driver:
    """Only this writer has the socket. The permission never leaves submit()."""

    def __init__(self, target, context, dial, *, ready=lambda: True, budget=2.0):
        self.target = str(ipaddress.IPv4Address(target))
        self.context, self.dial, self.ready = context, dial, ready
        self.budget = budget
        self.serial = threading.Lock()

    def submit(self, body):
        verify(type(body) is bytes and 0 < len(body) <= MAX, "size")
        return self._exchange(body)

    def observe(self):
        """Readiness signal only. This cannot authorize any other connection."""
        return self._exchange(None)

    def messages(self, path, version, body):
        verify(type(body) is bytes and 0 < len(body) <= MAX and type(path) is str and
               path in PATHS and version == "2023-06-01", "unsupported synthetic API request")
        return self._exchange(body, path=path, messages=True)

    def _exchange(self, body, path=PATHS[0], messages=False):
        verify(self.serial.acquire(blocking=False), "busy")
        try:
            verify(self.context.check_hostname and self.context.verify_mode == ssl.CERT_REQUIRED,
                   "TLS verification required")
            deadline = time.monotonic() + self.budget

            def active(sock):
                verify(self.ready() is True, "path or local hold")
                left = deadline - time.monotonic()
                verify(left > 0, "deadline")
                sock.settimeout(left)

            verify(self.ready() is True, "not ready")
            with self.dial() as raw:
                active(raw)
                with self.context.wrap_socket(raw, server_hostname=HOST) as sock:
                    verify(sock.selected_alpn_protocol() == "http/1.1" and not sock.session_reused,
                           "unexpected TLS channel")
                    for _ in range(2):
                        active(sock)
                        data, nonce = diagnostic(sock, HOST)
                        trace(data, nonce, self.target)
                    if body is None:
                        active(sock)
                        return True
                    fields = ("x-api-key: local-test-placeholder\r\nanthropic-version: 2023-06-01\r\n"
                              "Content-Type: application/json\r\n") if messages else ""
                    header = (f"POST {path} HTTP/1.1\r\nHost: {HOST}\r\n"
                              f"{fields}Content-Length: {len(body)}\r\n\r\n").encode()
                    active(sock)
                    sock.sendall(header + body)
                    if messages:
                        return response(sock, 16384, TYPES)
                    result = response(sock, 2, "text/plain")
                    verify(result == b"OK", "response")
                    return result
        except (OSError, ValueError, http.client.HTTPException) as error:
            raise Denied("channel lost or invalid") from error
        finally:
            self.serial.release()


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle(self):
        self.connection.settimeout(4)
        self.ident = self.server.next_id()
        self.traces = 0
        super().handle()

    def reply(self, data, status=200, extra=(), mime="text/plain"):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        if self.server.owner.fault != "no_type":
            self.send_header("Content-Type", mime)
        for pair in extra:
            self.send_header(*pair)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        origin = self.server.owner
        address = self.client_address[0]
        nonce = self.headers.get("User-Agent", "")
        if (self.path != "/cdn-cgi/trace" or self.headers.get("Host") != HOST or
                self.headers.get("Cache-Control") != "no-store" or
                not re.fullmatch("NetGuardDiagnostic/[a-f0-9]{32}", nonce) or
                len(self.headers) != 3 or set(self.headers) != {"Host", "User-Agent", "Cache-Control"}):
            origin.events.append((self.ident, address, "unexpected"))
            self.close_connection = True
            return
        self.traces += 1
        origin.events.append((self.ident, address, "trace"))
        fault = origin.fault
        if fault == "drop":
            self.close_connection = True
            return
        if fault == "stall":
            time.sleep(.5)
        if fault == "redirect":
            return self.reply(b"redirect", 302, [("Location", "https://elsewhere.invalid/")])
        if fault == "replay" and self.traces == 2:
            return self.reply(self.previous)
        reported = origin.lie if fault == "false_origin" else address
        data = (f"h={HOST}\nip={reported}\nuag={nonce}\n"
                "visit_scheme=https\nhttp=http/1.1\n").encode()
        if fault == "duplicate":
            data += b"ip=192.0.2.88\n"
        if fault == "missing":
            data = b"no=address\n"
        if fault == "wrong_host":
            data = data.replace(HOST.encode(), b"elsewhere.invalid")
        if fault == "too_large":
            data += b"x" * 5000
        self.previous = data
        if fault == "chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=UTF-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n0\r\n\r\n")
            return
        self.reply(data, extra={"age": [("Age", "1")], "close": [("Connection", "close")],
                                "framing": [("Content-Length", str(len(data)))]}.get(fault, ()))

    def do_POST(self):
        origin = self.server.owner
        # Count attempted business headers even when a body is incomplete.
        address = self.client_address[0]
        origin.events.append((self.ident, address, "business"))
        length = int(self.headers.get("Content-Length", 0))
        if (self.path not in PATHS or self.headers.get("Host") != HOST or
                self.traces != 2 or not 0 < length <= MAX):
            self.close_connection = True
            return
        body = self.rfile.read(length)
        if len(body) != length:
            self.close_connection = True
            return
        if origin.messages is not None:
            if (self.headers.get_all("x-api-key") != ["local-test-placeholder"] or
                    self.headers.get_all("anthropic-version") != ["2023-06-01"] or
                    self.headers.get_all("Content-Type") != ["application/json"] or len(self.headers) != 5):
                self.close_connection = True
                return
            mime, result = origin.messages(self.path, self.headers["anthropic-version"], body)
            origin.completed += 1
            return self.reply(result, mime=mime)
        origin.completed += 1
        if origin.fault == "lost_ack":
            self.close_connection = True
            return
        self.reply(b"OK")


class Receiver:
    """Observer records the actual TCP peer independently from the reported field."""

    def __init__(self, context, address, port=0):
        verify(address in ("127.0.0.1", "::1", "203.0.113.3"), "fixture address")
        self.events, self.fault, self.lie, self.completed = [], None, None, 0
        self.messages = None
        owner_ref = self

        class Site(http.server.ThreadingHTTPServer):
            address_family = socket.AF_INET6 if ":" in address else socket.AF_INET
            owner = owner_ref
            count = 0

            def server_bind(self):
                # HTTPServer normally performs a reverse DNS lookup here.
                self.socket.bind(self.server_address)
                self.server_address = self.socket.getsockname()
                self.server_name, self.server_port = HOST, self.server_address[1]

            def next_id(self):
                self.count += 1
                return self.count

            def get_request(self):
                raw, peer = self.socket.accept()
                with raw:
                    raw.settimeout(3)
                    return context.wrap_socket(raw, server_side=True), peer

            def handle_error(self, request, client_address):
                # Deliberate timeout and disconnect tests can close during a reply.
                import sys
                if not isinstance(sys.exc_info()[1], OSError):
                    super().handle_error(request, client_address)

        self.site = Site((address, port), _Handler)
        self.address = self.site.server_address[:2]
        self.thread = threading.Thread(target=self.site.serve_forever, args=(.05,), daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *ignored):
        self.site.shutdown()
        self.site.server_close()
        self.thread.join(3)
