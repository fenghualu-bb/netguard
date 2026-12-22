"""Hosted Mac only. Stop a complete CLI relay including its monitor, plus the TLS checker.

The PF owner narrows one already accepted socket before the fault, then takes no
policy action until the independent receiver result. Kernel queuing on the old
loopback tuple is measured separately from delivery through the relay.
"""
import json
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import sys
import time

from client_fence import GID, LOOP, ROLE, control, guest, require, selected
from client_rollover import child, expect
from client_watch import Watch, WORKER
from desktop_guard import listener
from netguard.tunnel import LIVE_TTL


# Only the test client has the selected group. All other endpoints are fixed
# loopback fixtures. Nothing resolves the CONNECT name or contacts an API.
CLIENT = r"""
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=8) as conn:
    conn.sendall(b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n")
    expected = b"HTTP/1.1 200 Connection established\r\n\r\n"
    if conn.recv(len(expected), socket.MSG_WAITALL) != expected:
        sys.exit(91)
    conn.sendall(b"initial")
    if sys.stdin.buffer.read(1) != b"x":
        sys.exit(92)
    conn.sendall(b"after")
    print("attempt", flush=True)
    sys.stdin.buffer.read(1)
"""

RECEIVER = r"""
import socket, sys
with socket.socket() as gate:
    if sys.argv[1] != "loopback":
        sys.exit(91)
    gate.bind(("127.0.0.1", 0))
    gate.listen(1)
    print(gate.getsockname()[1], flush=True)
    with gate.accept()[0] as peer:
        peer.settimeout(20)
        expected = b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"
        if peer.recv(len(expected), socket.MSG_WAITALL) != expected:
            sys.exit(92)
        peer.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if peer.recv(7, socket.MSG_WAITALL) != b"initial":
            sys.exit(93)
        print("initial", flush=True)
        try:
            data = peer.recv(5, socket.MSG_WAITALL)
        except ConnectionResetError:
            data = b""
        if data not in (b"", b"after"):
            sys.exit(94)
        print("delivered" if data else "empty", flush=True)
"""

RELAY = r"""
import json, os, socket, sys, threading
root, client, pid, port, expected = json.loads(sys.argv[1])
if os.geteuid() == 0 or not sys.flags.isolated:
    sys.exit(91)
sys.path.insert(0, root)
from netguard.tunnel import Relay

# Simulate an otherwise green daemon to isolate the real relay's own
# expiration and stream termination. No real daemon, proxy profile or token.
class Green:
    def verify(self):
        return True

    def refresh(self):
        return True

gate = Green()
gate.pid, gate.port = pid, port
link = socket.socket(fileno=0)
if link.getsockname() != ("127.0.0.1", expected) or link.getpeername()[0] != "127.0.0.1":
    sys.exit(92)
relay = Relay(gate)
relay.listener.close()  # The parent has already accepted exactly one peer.
relay.client = client
relay.renew()
threading.Thread(target=relay.monitor, daemon=True).start()
if not relay.slots.acquire(False):
    sys.exit(93)
relay.serve(link)
print("revoked" if relay.stop.is_set() else "closed", flush=True)
relay.close()
"""


def stop_worker(proc):
    require(proc.poll() is None, "missing guest worker before fault")
    proc.send_signal(signal.SIGSTOP)
    pid, status = os.waitpid(proc.pid, os.WUNTRACED)
    require(pid == proc.pid and os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP,
            "worker freeze not confirmed")


def exercise(user, pf, replace, origin, cert):
    require(ROLE == "fence-probe" and guest() == user and os.getuid() == 0
            and sys.argv[1:] == ["--fixture"], "isolated Mac probe required")
    here = Path(__file__).resolve().parent
    with listener() as normal, listener() as frozen, listener() as killed:
        for gate, fault in ((normal, None), (frozen, "suspend"), (killed, "terminate")):
            port = gate.getsockname()[1]
            with child(user, user.pw_gid, RECEIVER, "loopback") as proxy, \
                    child(user, user.pw_gid, WORKER, str(here)) as checker:
                require(select.select([proxy.stdout], [], [], 5)[0], "no loopback fixture")
                port_line = proxy.stdout.readline(8).strip()
                require(port_line.isdigit() and 1024 <= int(port_line) <= 65535, "unexpected sink port")
                args = (origin.address[1], ssl.DER_cert_to_PEM_cert(cert))
                checker.stdin.write(json.dumps(args).encode() + b"\n")
                owner = Watch(checker, replace, gate)
                offset = len(origin.events)
                owner.begin(5)
                require(owner.wait() and len(origin.events) == offset + 4, "missing new admission pair")
                with child(user, GID, CLIENT, port) as client:
                    require(select.select([gate], [], [], 6)[0] and selected(client.pid, user.pw_uid),
                            "client not in selected group")
                    with gate.accept()[0] as link:
                        src = link.getpeername()[1]
                        replace(None, report=link)  # no new SYN after this point
                        info = json.dumps([str(here.parents[1]), client.pid, proxy.pid, int(port_line), port])
                        with child(user, user.pw_gid, RELAY, info, listener=link) as relay:
                            expect(proxy, b"initial")
                            if fault == "suspend":
                                stop_worker(checker)
                                stop_worker(relay)
                                owner.begin(.65)
                                time.sleep(LIVE_TTL + .4)
                            elif fault == "terminate":
                                for proc in (checker, relay):
                                    proc.kill()
                                    require(proc.wait(timeout=4) == -signal.SIGKILL, "worker still running")
                            if fault:
                                control(user, pf, gate, False, "ng_vm_new")
                                control(user, pf, gate, True, "ng_vm_new", ordinary=True)
                            before = pf.packet_count("ng_vm_report")
                            client.stdin.write(b"x")
                            client.stdin.flush()
                            expect(client, b"attempt")
                            if fault:
                                # The parent deliberately retains a duplicate for this counterexample.
                                # PF rejects new SYNs but has no deadline for the old local connection.
                                require(select.select([link], [], [], 2)[0] and
                                        link.recv(5, socket.MSG_PEEK) == b"after",
                                        "no queued bytes at the old loopback socket")
                                print("LIMIT old local queue received bytes despite loss of both workers",
                                      fault, flush=True)
                            require(pf.packet_count("ng_vm_report") > before, "missing exact tuple PF hits")
                            if fault == "suspend":
                                relay.send_signal(signal.SIGCONT)
                                expect(relay, b"revoked")
                            expect(proxy, b"empty" if fault else b"delivered")
                            require(proxy.wait(timeout=3) == 0, "independent receiver failed")
                            if fault != "terminate":
                                require(relay.wait(timeout=3) == 0, "relay worker failed")
                            # Only after the receiver verdict may the owner retire the PF exception.
                            if fault:
                                require(not owner.wait(src) and owner.retired and not owner.active,
                                        "stale checker retained permission")
                            else:
                                replace(None, source=src)
                            control(user, pf, gate, False, "ng_vm_sealed")
                            control(user, pf, gate, True, "ng_vm_sealed", ordinary=True)
                            print("PASS actual Relay.serve", fault or "control",
                                  "peer attribution and independent sink", "empty" if fault else "delivered",
                                  flush=True)
