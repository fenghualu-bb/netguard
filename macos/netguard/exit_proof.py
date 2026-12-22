"""Connection-local observations. No trust is transferable to a later connection."""
import contextlib
import http.client
import math
import re
import secrets
import socket
import threading
import time


class Denied(Exception):
    """No permission may be inferred after an ambiguous failure."""


def verify(value, reason):
    if not value:
        raise Denied(reason)


class Budget:
    """One deadline for fragmented reads, TLS and the entire observation pair."""

    def __init__(self, seconds):
        verify(type(seconds) in (int, float) and math.isfinite(seconds) and seconds > 0, "deadline")
        self.seconds = seconds
        self.start = time.monotonic(), time.time()
        self.last = self.start

    def remaining(self):
        now = time.monotonic(), time.time()
        elapsed = [n - start for n, start in zip(now, self.start)]
        verify(all(math.isfinite(n) and n >= old >= 0 for n, old in zip(now, self.last))
               and abs(elapsed[0] - elapsed[1]) < .25 and max(elapsed) < self.seconds, "deadline")
        self.last = now
        return self.seconds - max(elapsed)

    @contextlib.contextmanager
    def watch(self, raw):
        # Duplicate before TLS takes ownership. A late timer must never act on
        # a recycled descriptor. Closing a duplicate alone would not stop recv.
        with raw.dup() as control:
            def expire():
                with contextlib.suppress(OSError):
                    control.shutdown(socket.SHUT_RDWR)

            timer = threading.Timer(self.remaining(), expire)
            timer.daemon = True
            timer.start()
            try:
                yield
            finally:
                timer.cancel()
                timer.join()
            self.remaining()  # Reject late success, even if the timer was descheduled.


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


def trace(data, nonce, target, host):
    fields = {}
    verify(type(data) is bytes and 0 < len(data) <= 4096 and
           all(32 <= c < 127 or c == 10 for c in data.replace(b"\r\n", b"\n")), "ambiguous fields")
    for row in data.decode("ascii").splitlines():
        key, sep, value = row.partition("=")
        verify(sep and re.fullmatch("[a-z0-9_]+", key) and key not in fields and
               value.isprintable(), "ambiguous fields")
        fields[key] = value
    verify(type(target) is str and bool(target) and fields.get("h") == host and fields.get("uag") == nonce and
           fields.get("http") == "http/1.1" and fields.get("visit_scheme") == "https" and
           fields.get("ip") == target, "unverified observation")


def diagnostic(sock, host):
    """Read-only transaction, no session state or business headers."""
    verify(re.fullmatch("[a-z0-9.-]{1,253}", host), "invalid host")
    nonce = "NetGuardDiagnostic/" + secrets.token_hex(16)
    sock.sendall((f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                  f"User-Agent: {nonce}\r\nCache-Control: no-store\r\n\r\n").encode())
    return response(sock, 4096, "text/plain"), nonce


def observe_pair(sock, host, target, before):
    previous = None
    for _ in range(2):
        before(sock)
        data, nonce = diagnostic(sock, host)
        verify(nonce != previous, "repeated challenge")
        trace(data, nonce, target, host)
        previous = nonce
