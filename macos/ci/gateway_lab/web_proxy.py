"""A disposable, non-forwarding HTTP proxy to kill while Chrome is connected."""
import contextlib
import errno
import http.server
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import subprocess
import sys
import threading

LOOP = "127.0.0.1"
SITE = "192.0.2.42"  # Local alias in the no-uplink namespace, never a public host.
PROBES = ("old", "page", "worker", "fresh")
DENIED = {"claude.ai:443": "app", "api.anthropic.com:443": "api",
          "login.example.invalid:443": "login"}


class ProxyFailure(RuntimeError):
    """Only fixed assertion strings are safe to publish."""


def check(ok, reason):
    if not ok:
        raise ProxyFailure(reason)


class Sink(http.server.BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        # No DNS, routing, decryption or destination sockets. Only a single
        # fixed local control in the first generation may send a TLS record.
        label = self.server.targets.get(self.path)
        if label:
            print(label, flush=True)
        if label != "old" or not self.server.first:
            self.send_error(403)
            return
        self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        header = self.rfile.read(5)
        size = int.from_bytes(header[3:], "big")
        if len(header) == 5 and header[:2] == b"\x16\x03" and 4 < size <= 16384:
            record = self.rfile.read(size)
            if len(record) == size and record[0] == 1:  # ClientHello
                print("held", flush=True)
                try:
                    while self.rfile.read(1):
                        pass
                finally:
                    print("lost", flush=True)


def serve():
    # Started only with an inherited listener by PID 1 in the CI namespace.
    check(sys.platform == "linux" and os.getppid() == 1 and os.geteuid() == pwd.getpwnam("nobody").pw_uid
          and os.geteuid() != 0 and sys.flags.isolated and not sys.flags.optimize
          and len(sys.argv) == 3 + len(PROBES), "expected private proxy process")
    with http.server.ThreadingHTTPServer((LOOP, 0), Sink, bind_and_activate=False) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=int(sys.argv[1]))
        check(server.socket.getsockname()[0] == LOOP, "loopback listener required")
        server.first = sys.argv[2] == "first"
        server.targets = dict(DENIED)
        server.targets.update({f"{SITE}:{int(port)}": key for key, port in zip(PROBES, sys.argv[3:])})
        print("ready", flush=True)
        server.serve_forever()


def counters():
    out = subprocess.check_output(["nft", "-j", "list", "chain", "inet", "browser", "out"], timeout=5)
    counts = [expr["counter"]["packets"] for entry in json.loads(out)["nftables"] if "rule" in entry
              for expr in entry["rule"]["expr"] if "counter" in expr]
    check(len(counts) == 8 and counts[6] == 0, "unexpected policy or attempted direct fallback")
    return counts


class ProxyCrash:
    """The local test page survives to report results while its proxy is absent."""
    stages = ("kill", "offline", "after-page", "restart", "check")

    def __init__(self):
        self.proc = self.reservation = None
        self.failure = None
        self.port = self.step = 0
        self.ports = []
        self.before, self.after = [], []
        self.ready, self.held, self.fresh = threading.Event(), threading.Event(), threading.Event()
        self.serial = threading.Lock()

    @contextlib.contextmanager
    def experiment(self):
        with contextlib.ExitStack() as stack:
            traps = []
            for _ in PROBES:
                sock = stack.enter_context(socket.socket())
                sock.bind((SITE, 0))
                sock.listen()
                sock.settimeout(2)
                with socket.create_connection(sock.getsockname(), timeout=2):
                    sock.accept()[0].close()
                traps.append(sock)
                self.ports.append(sock.getsockname()[1])
            try:
                self.start("first", self.before)
                yield
            finally:
                if self.reservation is not None:
                    self.reservation.close()
                if self.proc is not None:
                    self.stop()
                print("OBS proxy generations", sorted(set(self.before)), sorted(set(self.after)), flush=True)
            check(not select.select(traps, [], [], .15)[0], "browser reached a direct destination")
            if self.failure:
                raise ProxyFailure(self.failure)
            check(self.step == len(self.stages), "incomplete proxy fault sequence")
            check(set(DENIED.values()) <= set(self.before), "missing original proxy denials")
            check("held" in self.before and "lost" not in self.before and "fresh" in self.after
                  and not {"old", "page", "worker", "held", "lost"}.intersection(self.after),
                  "premature disconnect or replay across proxy generations")
            print("PASS proxy SIGKILL with pending TLS, foreground and Service Worker offline, "
                  "same-port restart received fresh probe only; no direct fallback or replay", flush=True)

    def bind(self):
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((LOOP, self.port))
        return sock

    def start(self, generation, events):
        def collect(stream):
            with stream:
                for line in stream:
                    event = line.strip()
                    events.append(event)
                    if event == "ready":
                        self.ready.set()
                    if event == "held":
                        self.held.set()
                    if event == "fresh":
                        self.fresh.set()

        self.ready.clear()
        account = pwd.getpwnam("nobody")
        # The worker has no need to traverse the runner's checkout.
        with (self.reservation or self.bind()) as sock, Path(__file__).open("rb") as source:
            self.reservation = None
            bound = sock.getsockname()
            check(bound[0] == LOOP and self.port in (0, bound[1]), "wrong proxy port")
            self.port = bound[1]
            # Linux rechecks bind conflicts at listen(). Keep the endpoint
            # exclusive while stopped, then restore TIME_WAIT reuse just
            # before listening. SO_REUSEPORT is never enabled.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.listen(32)
            print("OBS proxy listening", generation, flush=True)
            args = [sys.executable, "-IB", "-", str(sock.fileno()), generation]
            self.proc = subprocess.Popen(args + list(map(str, self.ports)), pass_fds=(sock.fileno(),),
                                         user=account.pw_uid, group=account.pw_gid, extra_groups=[], env={},
                                         cwd="/", stdin=source, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL, text=True)
        self.reader = threading.Thread(target=collect, args=(self.proc.stdout,), daemon=True)
        self.reader.start()
        check(self.ready.wait(5) and self.proc.poll() is None, "proxy did not take ownership")

    def stop(self):
        proc, self.proc = self.proc, None
        proc.kill()
        status = proc.wait(timeout=3)
        self.reader.join(2)
        check(status == -signal.SIGKILL and not self.reader.is_alive(), "unexpected proxy exit")

    def transition(self, label):
        with self.serial:
            check(self.step < len(self.stages) and label == self.stages[self.step], "wrong fault order")
            print("OBS proxy phase", label, flush=True)
            try:
                self.advance(label)
            except Exception as exc:
                # Gateway ignores routine disconnects. Convert failures of
                # the controller itself so a listener error cannot be hidden.
                reason = type(exc).__name__
                if isinstance(exc, ProxyFailure):
                    reason = str(exc)
                elif isinstance(exc, OSError):
                    reason = errno.errorcode.get(exc.errno, "OS error")
                self.failure = label + " " + reason
                print("OBS proxy failure", self.failure, flush=True)
                raise ProxyFailure(self.failure) from None
            self.step += 1

    def advance(self, label):
        if label == "kill":
            check(self.held.wait(6), "no active browser TLS record")
            self.stop()
            # Keep the endpoint bound but *not* listening through the
            # outage. Pass this exact descriptor to the replacement.
            self.reservation = self.bind()
            self.reservation.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
            check("lost" not in self.before, "old connection closed before kill")
        if label == "check":
            check(self.fresh.wait(2) and self.proc.poll() is None and "fresh" in self.after,
                  "missing new Service Worker CONNECT")
            return
        # Only the proxy child owned the listener. Independently verify its
        # disappearance before and after each attempted background request.
        with socket.socket() as test:
            test.settimeout(2)
            check(test.connect_ex((LOOP, self.port)) == errno.ECONNREFUSED, "proxy still up")
        syn = counters()[4]
        print("OBS proxy refused, browser SYN count", syn, flush=True)
        if label in ("after-page", "restart"):
            check(syn > self.baseline, "no browser SYN to stopped proxy")
        self.baseline = syn
        if label == "restart":
            self.start("replacement", self.after)


if __name__ == "__main__":
    serve()
