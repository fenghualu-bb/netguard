"""Synthetic Chrome replay test. One unprivileged sender per experiment epoch.

A trusted fixture supplies the operations. Chrome can present a ticket but
cannot choose a payload, obtain a network grant or restore a sender's memory.
Only the sender owns its TLS sockets. Nothing is written to a browser profile.
"""
import contextlib
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from channel import Receiver, verify
from client_session import ClientGroup, ClientScope

LOOP = "127.0.0.1"
FIRST, UNUSED, FRESH = b'{"action":1}', b'{"action":2}', b'{"action":3}'


def sender():
    verify(sys.platform == "linux" and os.getppid() == 1 and os.geteuid() != 0
           and os.geteuid() == pwd.getpwnam("nobody").pw_uid
           and sys.flags.isolated and not sys.flags.optimize and str(HERE).startswith("/run/")
           and len(sys.argv) == 3 and sys.argv[1] in ("initial", "new"), "isolated sender required")
    port = int(sys.argv[2])
    verify(1024 <= port <= 65535, "invalid port")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.set_alpn_protocols(["http/1.1"])
    tls.load_verify_locations(cadata=bytes.fromhex(sys.stdin.readline(8192)))
    scope = ClientScope(ClientGroup(LOOP), tls, lambda: socket.create_connection((LOOP, port), 2))
    scope.recover()
    actions = (FIRST, UNUSED) if sys.argv[1] == "initial" else (FRESH,)
    pending = {secrets.token_hex(16): body for body in actions}
    verify(len(pending) == len(actions), "ticket collision")
    print(" ".join(pending), flush=True)
    for line in sys.stdin:
        verify(re.fullmatch("[0-9a-f]{32}\n", line), "unexpected action")
        key = line[:-1]
        body = pending.pop(key, None)
        if body is None:
            print("refused", flush=True)
            continue
        # An error retires the whole process. This writer has no retry path.
        got = scope.messages(key, "/v1/messages", "2023-06-01", body)
        verify(got == ("application/json", b"{}"), "no receipt")
        print("confirmed", flush=True)


class Dispatch:
    def __init__(self, origin, ca, script):
        self.origin, self.ca, self.script = origin, ca, script
        self.accepted, self.results = [], []
        self.serial = threading.Lock()
        self.arrived, self.release = threading.Event(), threading.Event()
        self.proc = None
        self.stage = 0
        origin.messages = self.receive

    def receive(self, path, version, body):
        self.accepted.append(body)
        if body == FIRST:
            self.arrived.set()
            verify(self.release.wait(4), "sender was not interrupted")
        return "application/json", b"{}"

    def read(self):
        verify(select.select([self.proc.stdout], [], [], 4)[0], "sender not responsive")
        result = self.proc.stdout.readline(128)
        verify(result.endswith(b"\n"), "sender exited early")
        return result[:-1]

    def stop(self):
        if self.proc is not None:
            proc, self.proc = self.proc, None
            proc.kill()
            status = proc.wait(timeout=3)
            proc.stdin.close()
            proc.stdout.close()
            verify(status == -signal.SIGKILL, "unexpected sender exit")

    def start(self, label):
        verify(self.proc is None and (self.stage, label) in ((0, "initial"), (2, "new")), "wrong restart")
        uid = pwd.getpwnam("nobody")
        previous = len(self.origin.events)
        self.proc = subprocess.Popen([sys.executable, "-IB", str(self.script), label, str(self.origin.address[1])],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     user=uid.pw_uid, group=uid.pw_gid, extra_groups=[], cwd="/", env={})
        self.proc.stdin.write(self.ca.hex().encode() + b"\n")
        self.proc.stdin.flush()
        tickets = self.read()
        pattern = b"[0-9a-f]{32} [0-9a-f]{32}" if label == "initial" else b"[0-9a-f]{32}"
        verify(re.fullmatch(pattern, tickets) and len(self.origin.events) == previous + 4, "no new check pair")
        self.stage += 1
        return 200, tickets

    def handle(self, path, value):
        with self.serial:
            if path == "/actions":
                return self.start(value)
            verify(self.proc is not None and re.fullmatch("[0-9a-f]{32}", value), "invalid request")
            before = len(self.origin.events)
            self.proc.stdin.write(value.encode() + b"\n")
            self.proc.stdin.flush()
            if self.stage == 1:
                # Stop between acceptance and response. Delivery is unknowable
                # to the sender even though our independent observer saw it.
                verify(self.arrived.wait(3) and self.accepted == [FIRST], "no first delivery")
                try:
                    self.stop()
                finally:
                    self.release.set()
                self.stage = 2
                return 409, b"unconfirmed"
            result = self.read()
            self.results.append(result)
            if result == b"refused":
                verify(len(self.origin.events) == before, "stale action dialed upstream")
                return 403, result
            verify(result == b"confirmed" and len(self.origin.events) == before + 3, "wrong receipt")
            return 200, result

    def verify(self):
        verify(self.stage == 3 and self.results.count(b"refused") == 4
               and self.results.count(b"confirmed") == 1 and self.accepted == [FIRST, FRESH]
               and self.origin.completed == 2 and len(self.origin.events) == 14, "replay or missing control")
        for index, (stream, peer, tag) in enumerate(self.origin.events):
            verify(peer == LOOP and (tag == "trace" or tag == "business"
                   and self.origin.events[index-2:index] == [(stream, LOOP, "trace")] * 2),
                   "unexpected dispatch connection")
        print("PASS sender killed after receipt before reply, old and unused actions refused after restart, "
              "Chrome page and Service Worker racing a fresh action delivered once", flush=True)


@contextlib.contextmanager
def experiment(server, tls):
    verify(sys.platform == "linux" and os.getpid() == 1 and os.geteuid() == 0
           and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted", "private namespace only")
    ca, = tls.get_ca_certs(binary_form=True)
    with tempfile.TemporaryDirectory(dir="/run") as tmp, Receiver(server, LOOP) as origin:
        root = Path(tmp)
        # Copy only these public source files to the private tmpfs. The sender
        # never needs access to the checkout, signing material or browser home.
        files = ("ci/gateway_lab/web_dispatch.py", "ci/gateway_lab/client_session.py",
                 "ci/gateway_lab/channel.py", "netguard/exit_proof.py", "netguard/__init__.py")
        for name in files:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((HERE.parents[1] / name).read_bytes())
            target.chmod(0o444)
        for path in (root / "ci", root / "ci/gateway_lab", root / "netguard", root):
            path.chmod(0o755)
        test = Dispatch(origin, ca, root / files[0])
        try:
            yield test
        finally:
            test.release.set()
            test.stop()
        test.verify()


if __name__ == "__main__":
    sender()
