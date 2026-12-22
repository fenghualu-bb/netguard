"""A short-lived, local CONNECT relay for one sandboxed Claude Code process."""
import contextlib
import http.client
import math
import platform
import re
import select
import socket
import ssl
import threading
import time

from . import claude, exit_proof, tcp_inventory, util
from .launch_gate import check, Refused

LOCAL = "127.0.0.1"
LIMIT = 8192
DOMAINS = frozenset(claude.DOMAINS)
LIVE_TTL = 5
# Neither a suspend nor a backwards clock adjustment may prolong a lease.
# Small scheduling differences between the two reads must not look like sleep.
SUSPEND_GAP = 0.25


def owner(table, local, foreign):
    """Match the exact connected socket, never the listener or a process name."""
    pair = (LOCAL + "." + str(local), LOCAL + "." + str(foreign))
    try:
        peer, = tcp_inventory.established(table, pair)
    except ValueError:
        return None
    return peer.pid if peer.family == "tcp4" and peer.pid > 0 else None


def confirm_peer(conn, expected):
    local, foreign = conn.getsockname(), conn.getpeername()
    check(local[0] == foreign[0] == LOCAL and type(expected) is int and expected > 0, "连接身份无效。")
    rows = util.run(["/usr/sbin/netstat", "-anv", "-p", "tcp"], timeout=2)
    failure = "无法确认本地连接归属，拒绝转发。"
    check(rows.returncode == 0 and not rows.stderr and isinstance(rows.stdout, str), failure)
    if rows.stdout:
        check(owner(rows.stdout, foreign[1], local[1]) == expected, failure)
    else:
        # The macOS 27 guest returned success but no inventory or header.
        # An error, conflicting row, partial output or unknown schema is final.
        check(platform.mac_ver()[0].split(".")[0] == "27", failure)
        files = util.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(expected), "-iTCP",
                          "-sTCP:ESTABLISHED", "-Fpfn"], timeout=2)
        check(files.returncode == 0 and not files.stderr and tcp_inventory.descriptor_match(
            files.stdout, expected, foreign[1], local[1]), failure)
    check(conn.getsockname() == local and conn.getpeername() == foreign, failure)


def _remaining(budget):
    try:
        return budget.remaining()
    except exit_proof.Denied:
        raise Refused("网络核验已过期或时钟发生变化。") from None


def header(sock, budget=None):
    buf = bytearray()
    budget = budget or exit_proof.Budget(LIVE_TTL)
    previous = sock.gettimeout()
    try:
        while len(buf) < LIMIT:
            left = _remaining(budget)
            sock.settimeout(min(previous, left) if previous is not None else left)
            part = sock.recv(LIMIT - len(buf))
            _remaining(budget)
            if not part:
                break
            buf.extend(part)
            if b"\r\n\r\n" in buf:
                check(buf.index(b"\r\n\r\n") == len(buf) - 4, "拒绝混合请求。")
                return bytes(buf).split(b"\r\n", 1)[0]
    finally:
        sock.settimeout(previous)
    raise Refused("本地代理请求无效。")


def target(line):
    match = re.fullmatch(rb"CONNECT ([A-Za-z0-9.-]+):443 HTTP/1\.[01]", line)
    check(match, "仅支持 HTTPS 隧道。")
    name = match[1].decode("ascii").lower()
    check(name in DOMAINS, "目标不在 Claude 域名列表。")
    return name


def _verify(gate, relay):
    try:
        gate.verify()
    except Exception:
        if relay is not None:
            relay.withdraw()
        raise
    # Peer lookup and grant verification may themselves take the rest of
    # the lease. Revalidate before sending even the upstream CONNECT name.
    if relay is not None:
        check(relay.live(), "本次受限连接的核验已过期。")


def connect(gate, name, *, relay=None, budget=None):
    """Only dial a numeric loopback address. Forward no caller-controlled headers or credentials."""
    check(name in DOMAINS, "未授权的代理目标。")
    budget = budget or exit_proof.Budget(LIVE_TTL)
    sock = None
    identified = False
    try:
        if relay is not None:
            check(relay.live(), "本次受限连接的核验已过期。")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(_remaining(budget))
        sock.connect((LOCAL, gate.port))
        # A stalled CONNECT response must not leave the upstream open after
        # withdrawal. The caller re-enrolls the socket before any data flows.
        with relay.track(sock) if relay is not None else contextlib.nullcontext():
            confirm_peer(sock, gate.pid)
            identified = True
            _verify(gate, relay)
            request = "CONNECT {0}:443 HTTP/1.1\r\nHost: {0}:443\r\n\r\n".format(name)
            sock.settimeout(_remaining(budget))
            sock.sendall(request.encode("ascii"))
            check(re.fullmatch(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?", header(sock, budget)), "代理拒绝连接。")
            if relay is not None:
                check(relay.live(), "本次受限连接的核验已过期。")
            sock.settimeout(LIVE_TTL)
            return sock
    except BaseException:
        # All streams in this session rely on this proxy identity. An
        # unrelated caller rejected at the listener never reaches here.
        if not identified and relay is not None:
            relay.withdraw()
        if sock is not None:
            sock.close()
        raise


def _binding(gate):
    return gate.binding, gate.enrollment, gate.pid, gate.port, gate.code


def check_exit(gate):
    """Return a one-use final check. No socket or transferable network grant escapes."""
    host = "claude.ai"
    binding = _binding(gate)
    expected = gate.binding[2]
    budget = exit_proof.Budget(LIVE_TTL)

    def check_time(sock):
        sock.settimeout(budget.remaining())

    try:
        with connect(gate, host, budget=budget) as raw, budget.watch(raw):
            context = ssl.create_default_context(cafile="/etc/ssl/cert.pem")
            context.set_alpn_protocols(["http/1.1"])
            check_time(raw)
            with context.wrap_socket(raw, server_hostname=host) as tls:
                check(tls.selected_alpn_protocol() == "http/1.1" and not tls.session_reused,
                      "出口核验需要新的 HTTPS 连接。")
                exit_proof.observe_pair(tls, host, expected, check_time)
        gate.verify()
        budget.remaining()
    except (exit_proof.Denied, OSError, ValueError, http.client.HTTPException):
        raise Refused("无法及时确认两次新的代理出口回显均与后台一致，拒绝启动。") from None
    check(_binding(gate) == binding, "核验期间出口或代理发生变化。")

    # The timer stops when the TLS descriptor closes. Keep its original deadline
    # through any later process scan, relay setup and signature checks.
    lock = threading.Lock()
    spent = False

    def before_launch(current, *, check_image=None, arm=None):
        nonlocal spent
        with lock:
            check(not spent, "本次启动核验不可重复使用。")
            spent = True
        check(current is gate, "启动会话已更换。")
        _remaining(budget)
        gate.verify()
        check(_binding(gate) == binding, "启动前出口或代理发生变化。")
        if arm is not None:
            # No CLI code runs during setup. Give the waiting process the
            # original deadline, then recheck the grant before final exec.
            _remaining(budget)
            arm(budget.start[1] + budget.seconds)
            _remaining(budget)
            gate.verify()
            check(_binding(gate) == binding, "准备期间出口或代理发生变化。")
        if check_image is not None:
            check_image()
            # Bundle traversal and signature checks can span a withdrawal.
            # Re-read the live authorization after the last filesystem access
            # while the CLI child is still waiting and Desktop has not opened.
            _remaining(budget)
            gate.verify()
            check(_binding(gate) == binding, "检查应用版本期间出口或代理发生变化。")
        _remaining(budget)

    return before_launch


def _reserve_v6(port):
    """Seatbelt's localhost rule also admits ::1. Never listen on that alias."""
    hold = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        hold.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        hold.bind(("::1", port))
        return hold
    except BaseException:
        hold.close()
        raise


class Relay:
    """Stop forwarding on revocation, including existing tunnels. Never resume a revoked session."""
    def __init__(self, gate):
        self.gate = gate
        self.stop = threading.Event()
        self.cancelled = False
        self.slots = threading.BoundedSemaphore(16)
        self.client = None
        self._streams_lock = threading.Lock()
        self._streams = set()
        self._lease_lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._last = None
        self.live_until = 0
        self._wall_until = 0
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._v6 = None
        try:
            self.listener.bind((LOCAL, 0))
            self.port = self.listener.getsockname()[1]
            try:
                self._v6 = _reserve_v6(self.port)
            except OSError:
                raise Refused("无法独占本次中继的 IPv6 回环端口，拒绝启动。") from None
            self.listener.listen(16)
            self.listener.settimeout(0.2)
        except BaseException:
            self.close()
            raise

    @contextlib.contextmanager
    def track(self, stream):
        # Serialize enrollment with withdrawal. Use the socket object, never
        # an fd number that could be recycled after another thread exits.
        with self._streams_lock:
            check(not self.cancelled and not self.stop.is_set(), "本次转发已关闭。")
            self._streams.add(stream)
        try:
            yield
        finally:
            with self._streams_lock:
                self._streams.discard(stream)

    def withdraw(self):
        """Interrupt blocked reads and writes on both sides of every active tunnel."""
        with self._streams_lock:
            self.stop.set()
            streams = tuple(self._streams)
            self._streams.clear()
        for stream in streams:
            with contextlib.suppress(OSError):
                stream.shutdown(socket.SHUT_RDWR)

    def _sample_locked(self):
        """Serialize both clock reads with expiry checks, including across worker threads."""
        if self.cancelled:
            self.withdraw()
            return None
        if self.stop.is_set():
            return None
        try:
            mono, wall = time.monotonic(), time.time()
            valid = all(type(n) in (int, float) and math.isfinite(n) and n >= 0 for n in (mono, wall))
            if valid and self._last is not None:
                elapsed, real = mono - self._last[0], wall - self._last[1]
                valid = min(elapsed, real) >= 0 and abs(real - elapsed) < SUSPEND_GAP
            if valid and self.live_until:
                valid = mono < self.live_until and wall < self._wall_until
        except Exception:
            valid = False
        if not valid:
            self.withdraw()
            return None
        self._last = mono, wall
        return self._last

    def renew(self):
        # Serialize probes separately. A stalled probe cannot prevent live()
        # from expiring the old lease while the route check is still pending.
        with self._refresh_lock:
            with self._lease_lock:
                if self.stop.is_set():
                    return
                first = not self.live_until
                start = self._sample_locked()
            if start is not None:
                try:
                    self.gate.refresh()
                except BaseException:
                    self.withdraw()
                    raise
                with self._lease_lock:
                    end = self._sample_locked()
                    # All probe time counts, even on the very first launch.
                    if end is not None and end[0] < start[0] + LIVE_TTL and end[1] < start[1] + LIVE_TTL:
                        self.live_until = start[0] + LIVE_TTL
                        self._wall_until = start[1] + LIVE_TTL
                        return
            self.withdraw()
            # The first call precedes Popen. Do not launch on a stale reply.
            if first:
                raise Refused("首次核验超时或时钟异常，拒绝启动。")

    def monitor(self):
        """Route and process probes may block. Never delay the main grant watchdog for them."""
        try:
            while not self.stop.wait(2):
                self.renew()
        except Exception:
            self.withdraw()

    def live(self):
        with self._lease_lock:
            if not self.live_until:
                self.withdraw()
            return self._sample_locked() is not None

    def run(self, pid):
        self.client = pid
        threading.Thread(target=self.monitor, daemon=True).start()
        while self.live():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                self.withdraw()
                return
            if not self.slots.acquire(False):
                conn.close()
                continue
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def _forward(self, dst, chunk):
        """Check the durable grant at each non-blocking write, including retries.

        A supervisor tick or a route lease can be older than a committed
        lock. A write already accepted by the kernel cannot be recalled.
        """
        remaining = memoryview(chunk)
        budget = exit_proof.Budget(LIVE_TTL)
        while remaining:
            _verify(self.gate, self)
            _remaining(budget)
            try:
                sent = dst.send(remaining)
            except (BlockingIOError, InterruptedError):
                select.select([], [dst], [], min(0.2, _remaining(budget)))
                continue
            check(0 < sent <= len(remaining), "本次转发未能完成。")
            remaining = remaining[sent:]

    def serve(self, conn):
        try:
            with conn, self.track(conn):
                conn.settimeout(5)
                confirm_peer(conn, self.client)
                name = target(header(conn))
                if not self.live():
                    return
                with connect(self.gate, name, relay=self) as upstream, self.track(upstream):
                    _verify(self.gate, self)
                    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    # Blocking sendall can wait on capacity and resume with a
                    # stale decision. Recheck after reading and before retries.
                    conn.setblocking(False)
                    upstream.setblocking(False)
                    while self.live():
                        ready, _, _ = select.select([conn, upstream], [], [], 0.2)
                        for src in ready:
                            try:
                                chunk = src.recv(16384)
                            except (BlockingIOError, InterruptedError):
                                continue
                            if not chunk or not self.live():
                                return
                            self._forward(upstream if src is conn else conn, chunk)
        except (OSError, Refused):
            pass
        except Exception:
            # A corrupt state or an unexpected lookup failure cannot authorize a retry.
            self.withdraw()
        finally:
            self.slots.release()

    def close(self):
        try:
            self.withdraw()
        finally:
            try:
                self.listener.close()
            finally:
                if self._v6 is not None:
                    self._v6.close()
                    self._v6 = None
