"""A separate unprivileged checker and a supervising PF owner in the Mac lab.

No business forwarding. Only loopback TLS fixture receipts go over private pipes.
The owner cannot turn a late result or an old command into a second admission.
"""
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import ssl
import sys
import tempfile
import time

from channel import Receiver, fixture_tls
from client_fence import GID, LOOP, control, guest, require
from client_rollover import PENDING, child, expect
from client_verdict import AdmissionReceipt
from desktop_guard import listener

WORKER = r"""
import json, os, socket, ssl, sys
sys.path.insert(0, sys.argv[1])
from client_session import ClientGroup, ClientScope

if os.geteuid() == 0 or not sys.flags.isolated:
    sys.exit(96)
port, pem = json.loads(sys.stdin.buffer.readline(8192))
if type(port) is not int or not 1024 <= port <= 65535:
    sys.exit(97)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
tls.minimum_version = ssl.TLSVersion.TLSv1_2
tls.load_verify_locations(cadata=pem)
tls.set_alpn_protocols(["http/1.1"])
dial = lambda: socket.create_connection(("127.0.0.1", port), timeout=2)
scope = ClientScope(ClientGroup("127.0.0.1"), tls, dial)
for line in sys.stdin.buffer:
    if len(line) != 33 or not line.endswith(b'\n'):
        sys.exit(98)
    scope.recover()
    os.write(1, line)
"""


class Watch:
    """Only the owner can apply a response. One transaction at a time."""
    def __init__(self, proc, replace, gate):
        self.proc, self.replace, self.gate = proc, replace, gate
        self.challenge = None
        self.active = self.retired = False

    def begin(self, seconds):
        require(not self.retired and self.challenge is None, "invalid check lifecycle")
        self.challenge = secrets.token_hex(16).encode() + b"\n"
        self.start = (time.monotonic(), time.time())
        self.limit = seconds
        self.proc.stdin.write(self.challenge)
        self.proc.stdin.flush()

    def remaining(self):
        a, b = time.monotonic() - self.start[0], time.time() - self.start[1]
        if not (0 <= a < self.limit and 0 <= b < self.limit and abs(a - b) < .5):
            return 0
        return min(self.limit - a, self.limit - b)

    def consume(self, reply):
        if self.retired or self.challenge is None or self.challenge != reply:
            return False
        self.challenge = None
        if not self.remaining() or self.proc.poll() is not None:
            return False
        if not self.active:
            self.replace(self.gate, receipt=AdmissionReceipt(self.gate, self.start))
            self.active = True
        return True

    def wait(self, source=None):
        admitted = False
        try:
            while self.remaining() and self.proc.poll() is None:
                if select.select([self.proc.stdout], [], [], min(.05, self.remaining()))[0]:
                    # One bounded atomic pipe write. Partial replies fail closed.
                    admitted = self.consume(os.read(self.proc.stdout.fileno(), 64))
                    break
            return admitted
        finally:
            if not admitted:
                self.retired, self.challenge = True, None
                if self.active:
                    self.replace(None, source=source)
                    self.active = False


def run(user, pf, replace, other):
    require(guest() == user and os.getuid() == 0 and sys.argv[1:] == ["--fixture"], "hosted only")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as folder:
        server, tls = fixture_tls(Path(folder))
    certs = tls.get_ca_certs(binary_form=True)
    require(len(certs) == 1, "test CA missing")
    with Receiver(server, LOOP) as origin, listener() as first, listener() as second:
        for gate, fault in ((first, signal.SIGSTOP), (second, signal.SIGKILL)):
            port = gate.getsockname()[1]
            with child(user, user.pw_gid, WORKER, str(Path(__file__).resolve().parent)) as verifier:
                args = (origin.address[1], ssl.DER_cert_to_PEM_cert(certs[0]))
                verifier.stdin.write(json.dumps(args).encode() + b"\n")
                owner = Watch(verifier, replace, gate)
                count = len(origin.events)
                owner.begin(5)
                require(owner.wait() and len(origin.events) == count + 4, "initial fresh TLS pair absent")
                with child(user, GID, PENDING, port) as client:
                    require(select.select([gate], [], [], 5)[0], "missing admitted socket")
                    with gate.accept()[0] as conn:
                        conn.settimeout(3)
                        require(conn.recv(7, socket.MSG_WAITALL) == b"initial", "initial transport failed")
                        # Independent owner watches an unanswered request. No
                        # call from the injector modifies the PF rules.
                        if fault == signal.SIGSTOP:
                            verifier.send_signal(fault)
                            pid, status = os.waitpid(verifier.pid, os.WUNTRACED)
                            require(pid == verifier.pid and os.WIFSTOPPED(status), "checker not stopped")
                            owner.begin(.65)
                        else:
                            verifier.kill()
                            require(verifier.wait(timeout=4) == -signal.SIGKILL, "checker still alive")
                        require(not owner.wait(conn.getpeername()[1]) and owner.retired and not owner.active,
                                "dead checker remained admitted")
                        if fault == signal.SIGSTOP:
                            verifier.send_signal(signal.SIGCONT)
                            require(select.select([verifier.stdout], [], [], 6)[0], "no delayed result")
                            late = os.read(verifier.stdout.fileno(), 64)
                            require(len(late) == 33 and len(origin.events) == count + 8
                                    and not owner.consume(late), "late receipt reopened a retired path")
                        before = pf.packet_count("ng_vm_inflight")
                        client.stdin.write(b"x")
                        client.stdin.flush()
                        expect(client, b"attempt")
                        if select.select([conn], [], [], .7)[0]:
                            try:
                                require(not conn.recv(16), "late data at listener")
                            except ConnectionResetError:
                                pass
                        require(pf.packet_count("ng_vm_inflight") > before, "missing old-stream PF evidence")
                        control(user, pf, gate, False, "ng_vm_sealed")
                        control(user, pf, gate, True, "ng_vm_sealed", ordinary=True)
                        control(user, pf, other, False, "ng_vm_wrong")
                        print("PASS separate checker", fault.name, "old TCP write and new TCP refused,",
                              "ordinary control live, retired path stayed closed", flush=True)
        from client_freeze import exercise
        exercise(user, pf, replace, origin, certs[0])
        require(not origin.completed and all(t == "trace" for _, _, t in origin.events),
                "unexpected origin submission")
        print("PASS delayed good TLS answer could not release a closed path, no origin business", flush=True)
