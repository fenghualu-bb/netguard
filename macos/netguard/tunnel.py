"""A short-lived, local CONNECT relay for one sandboxed Claude Code process."""
import http.client
import re
import select
import socket
import ssl
import threading
import time

from . import claude, probes, util
from .launch_gate import check, Refused, ReviewPaused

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


def connect(gate, name):
    """Only dial a numeric loopback address. Forward no caller-controlled headers or credentials."""
    check(name in DOMAINS, "未授权的代理目标。")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(5)
        sock.connect((LOCAL, gate.port))
        confirm_peer(sock, gate.pid)
        # Peer ownership can be slow. Re-read the live route, core and
        # grant before disclosing the destination to this connection.
        gate.refresh()
        request = "CONNECT {0}:443 HTTP/1.1\r\nHost: {0}:443\r\n\r\n".format(name)
        sock.sendall(request.encode("ascii"))
        check(re.fullmatch(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?", header(sock)), "代理拒绝连接。")
        gate.verify()
        return sock
    except BaseException:
        sock.close()
        raise


def check_exit(gate):
    """Probe the actual CONNECT path once, before starting the client. No unproxied fallback."""
    with connect(gate, "claude.ai") as raw:
        context = ssl.create_default_context(cafile="/etc/ssl/cert.pem")
        with context.wrap_socket(raw, server_hostname="claude.ai") as tls:
            gate.verify()
            tls.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: claude.ai\r\nConnection: close\r\n\r\n")
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                data = response.read(LIMIT + 1)
                check(response.status == 200 and len(data) <= LIMIT
                      and probes.parse_trace(data.decode("ascii", "replace")) == gate.binding[2],
                      "代理实际出口与后台核验结果不一致。")


class Relay:
    """A review can keep the sandbox alive. Old tunnels never reopen."""
    def __init__(self, gate):
        self.gate = gate
        self.stop = threading.Event()
        self.slots = threading.BoundedSemaphore(16)
        self.client = None
        self.authorized = None
        self.live_until = 0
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
        try:
            generation = self.gate.refresh()
        except ReviewPaused as pause:
            if self.client is None:
                raise  # Never start a new CLI during a review.
            self.gate.check_live(pause.observation)
            self.gate.check_veto()
        else:
            # Only a full live refresh of the new grant can reopen forwarding.
            self.authorized = generation
        if not self.live_until or self.live():
            self.live_until = time.monotonic() + LIVE_TTL

    def supervise(self):
        try:
            self.gate.verify()
        except ReviewPaused:
            # The child is sandboxed to this relay. Keep it, without a forwarder.
            return

    def forwarding(self, generation):
        if not self.live() or self.authorized != generation or generation != self.gate.generation:
            return False
        # Check atomic replacements before each payload, independently of
        # the supervisor's polling cadence. Never forward on a lagging view.
        try:
            self.gate.verify_if_changed()
        except ReviewPaused:
            return False
        except Exception:
            self.stop.set()
            return False
        return self.authorized == generation == self.gate.generation and self.live()

    def monitor(self):
        """Route and process probes may block. Never delay the main grant watchdog for them."""
        try:
            while not self.stop.wait(2):
                self.renew()
        except Exception:
            self.stop.set()

    def live(self):
        if time.monotonic() >= self.live_until:
            self.stop.set()
        if not self.stop.is_set():
            try:
                self.gate.check_veto()
            except Refused:
                self.stop.set()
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
                self.stop.set()
                return
            generation = self.gate.generation
            if not self.forwarding(generation) or not self.slots.acquire(False):
                conn.close()
                continue
            threading.Thread(target=self.serve, args=(conn, generation), daemon=True).start()

    def serve(self, conn, generation):
        try:
            with conn:
                conn.settimeout(5)
                confirm_peer(conn, self.client)
                name = target(header(conn))
                self.gate.verify()
                if not self.forwarding(generation):
                    return
                with connect(self.gate, name) as upstream:
                    self.gate.verify()
                    if not self.forwarding(generation):
                        return
                    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    while self.forwarding(generation):
                        ready, _, _ = select.select([conn, upstream], [], [], 0.2)
                        for src in ready:
                            chunk = src.recv(65536)
                            if not chunk or not self.forwarding(generation):
                                return
                            (upstream if src is conn else conn).sendall(chunk)
        except (OSError, Refused):
            pass
        except Exception:
            # A corrupt state or an unexpected lookup failure cannot authorize a retry.
            self.stop.set()
        finally:
            self.slots.release()

    def close(self):
        self.stop.set()
        self.listener.close()
