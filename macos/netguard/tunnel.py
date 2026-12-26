"""A short-lived, local CONNECT relay for one sandboxed Claude Code process."""
import http.client
import re
import select
import socket
import ssl
import struct
import threading
import time

from . import claude, probes, util
from .launch_gate import check, Refused

LOCAL = "127.0.0.1"
LIMIT = 8192
DOMAINS = frozenset(claude.DOMAINS)
LIVE_TTL = 5


def owner(table, local, foreign):
    """Match the exact connected socket, never the listener or a process name."""
    column = None
    result = []
    for line in table.splitlines():
        row = line.split()
        if not row:
            continue
        if row[0] == "Proto":
            # Local Address and Foreign Address take one field each in the data.
            column = next((row.index(key) - 2 for key in ("process:pid", "pid") if key in row), None)
        if (column is None or len(row) <= column or column < 6 or row[0] != "tcp4"
                or row[3:6] != [LOCAL + "." + str(local), LOCAL + "." + str(foreign), "ESTABLISHED"]):
            continue
        pid = row[column].rsplit(":", 1)[-1]
        result.append(int(pid) if pid.isdigit() else None)
    return result[0] if len(result) == 1 else None


def confirm_peer(conn, expected):
    local, foreign = conn.getsockname(), conn.getpeername()
    check(local[0] == foreign[0] == LOCAL and type(expected) is int and expected > 0, "连接身份无效。")
    rows = util.run(["/usr/sbin/netstat", "-anv", "-p", "tcp"], timeout=2)
    check(rows.returncode == 0 and owner(rows.stdout, foreign[1], local[1]) == expected,
          "无法确认本地连接归属，拒绝转发。")


def header(sock):
    buf = bytearray()
    deadline = time.monotonic() + 5
    while len(buf) < LIMIT and time.monotonic() < deadline:
        part = sock.recv(LIMIT - len(buf))
        if not part:
            break
        buf.extend(part)
        if b"\r\n\r\n" in buf:
            check(buf.index(b"\r\n\r\n") == len(buf) - 4, "拒绝混合请求。")
            return bytes(buf).split(b"\r\n", 1)[0]
    raise Refused("本地代理请求无效。")


def target(line):
    match = re.fullmatch(rb"CONNECT ([A-Za-z0-9.-]+):443 HTTP/1\.[01]", line)
    check(match, "仅支持 HTTPS 隧道。")
    name = match[1].decode("ascii").lower()
    check(name in DOMAINS, "目标不在 Claude 域名列表。")
    return name


def abort(sock):
    """A FIN leaves a stopped peer in CLOSE_WAIT. Request an abortive TCP close instead."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass  # An already closed socket is harmless. The daemon checks peer state independently.
    try:
        sock.close()
    except OSError:
        pass


def connect(gate, name, *, register=None, send=None):
    """Only dial a numeric loopback address. Forward no caller-controlled headers or credentials."""
    check(name in DOMAINS, "未授权的代理目标。")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(5)
        sock.connect((LOCAL, gate.port))
        if register is not None:
            register(sock)
        confirm_peer(sock, gate.pid)
        gate.verify()
        request = "CONNECT {0}:443 HTTP/1.1\r\nHost: {0}:443\r\n\r\n".format(name)
        if send is None:
            sock.sendall(request.encode("ascii"))
        else:
            send(sock, request.encode("ascii"))
        check(re.fullmatch(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?", header(sock)), "代理拒绝连接。")
        return sock
    except BaseException:
        abort(sock)
        raise


def check_exit(gate):
    """Probe the actual CONNECT path once, before starting the client. No unproxied fallback."""
    with connect(gate, "claude.ai") as raw:
        context = ssl.create_default_context(cafile="/etc/ssl/cert.pem")
        with context.wrap_socket(raw, server_hostname="claude.ai") as tls:
            tls.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: claude.ai\r\nConnection: close\r\n\r\n")
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                data = response.read(LIMIT + 1)
                check(response.status == 200 and len(data) <= LIMIT
                      and probes.parse_trace(data.decode("ascii", "replace")) == gate.binding[2],
                      "代理实际出口与后台核验结果不一致。")


class Relay:
    """A single grant generation. A revoked generation can never resume."""
    def __init__(self, gate, *, listener=None):
        self.gate = gate
        self.stop = threading.Event()
        self.slots = threading.BoundedSemaphore(16)
        self.client = None
        self.live_until = 0
        self.lock = threading.RLock()
        self.streams = {}
        if listener is not None:
            # The sandbox permits exactly one port. Keep ownership even when offline.
            self.listener = listener
            self.port = listener.getsockname()[1]
            return
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind((LOCAL, 0))
            self.port = self.listener.getsockname()[1]
            self.listener.listen(16)
            self.listener.settimeout(0.2)
        except BaseException:
            self.listener.close()
            raise

    def renew(self):
        self.gate.refresh()
        if not self.live_until or self.live():
            self.live_until = time.monotonic() + LIVE_TTL

    def monitor(self):
        """Route and process probes may block. Never delay the main grant watchdog for them."""
        try:
            while not self.stop.wait(2):
                self.renew()
        except Exception:
            self.revoke()

    def live(self):
        if time.monotonic() >= self.live_until and not self.stop.is_set():
            self.revoke()
        return not self.stop.is_set()

    def run(self, pid):
        self.client = pid
        threading.Thread(target=self.monitor, daemon=True).start()
        while self.live():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                self.revoke()
                return
            with self.lock:
                if not self.live() or not self.slots.acquire(False):
                    abort(conn)
                    continue
                self.streams[conn] = None  # Revoke even before the worker starts.
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def send(self, sock, data):
        """Serialize a single nonblocking write with revocation. Never wait under the lock."""
        end = time.monotonic() + 5
        pending = memoryview(data)
        while pending:
            with self.lock:
                check(self.live(), "转发授权已撤销。")
                sock.setblocking(False)
                try:
                    sent = sock.send(pending)
                    check(sent > 0, "转发连接已关闭。")
                    pending = pending[sent:]
                except BlockingIOError:
                    pass
                finally:
                    sock.settimeout(5)
            if pending:
                left = end - time.monotonic()
                if left <= 0:
                    raise socket.timeout()
                select.select([], [sock], [], min(left, .2))

    def serve(self, conn):
        def register(upstream):
            with self.lock:
                check(self.live(), "转发授权已撤销。")
                self.streams[conn] = upstream

        established = False
        try:
            conn.settimeout(5)
            confirm_peer(conn, self.client)
            name = target(header(conn))
            if not self.live():
                return
            upstream = connect(self.gate, name, register=register, send=self.send)
            self.gate.verify()
            self.send(conn, b"HTTP/1.1 200 Connection established\r\n\r\n")
            established = True
            while self.live():
                ready, _, _ = select.select([conn, upstream], [], [], 0.2)
                for src in ready:
                    chunk = src.recv(65536)
                    if not chunk:
                        return
                    self.send(upstream if src is conn else conn, chunk)
        except (OSError, Refused):
            pass
        except Exception:
            # A corrupt state or an unexpected lookup failure cannot authorize a retry.
            self.revoke()
        finally:
            with self.lock:
                if conn in self.streams:
                    upstream = self.streams.pop(conn)
                    for sock in (conn, upstream):
                        if sock is not None:
                            if established and not self.stop.is_set():
                                sock.close()
                            else:
                                abort(sock)
            self.slots.release()

    def revoke(self):
        """Never let a late sender re-enter this generation, even during a partial write."""
        with self.lock:
            self.stop.set()
            for conn, upstream in self.streams.items():
                abort(conn)
                if upstream is not None:
                    abort(upstream)
            self.streams.clear()

    def discard(self, timeout):
        """Refuse queued clients while offline. The accept loop must already have exited."""
        for _ in range(64):
            if not select.select([self.listener], [], [], timeout)[0]:
                return
            conn, _ = self.listener.accept()
            abort(conn)
            timeout = 0
        raise Refused("等待核验期间本地连接过多，拒绝继续转发。")

    def close(self):
        self.revoke()
        self.listener.close()
