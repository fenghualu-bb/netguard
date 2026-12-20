"""Opt-in process-lifetime supplemental DNS. No edits to resolvers or interfaces."""
import contextlib
import ipaddress
import os
import re
import secrets
import socket
import socketserver
import struct
import sys
import threading

from . import continuity, paths, policy, state, vendor_packets, vendor_store, veto

LOOP = "127.0.0.1"
FAKE = ipaddress.IPv4Network("198.18.0.0/16")
ENDPOINT = "198.18.0.2"
IP_BOUND_IF = 25  # Darwin, netinet/in.h. Never use an unbound fallback.
MAX_QUERY = 4096


def _query(name, index):
    """One fresh standard A lookup at the TUN DNS address, never at a LAN resolver."""
    labels = [part.encode("ascii") for part in name.split(".")]
    question = b"".join(bytes([len(p)]) + p for p in labels) + b"\0\0\1\0\1"
    ident = secrets.randbits(16)
    packet = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(.55)
        sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, index)
        sock.connect((ENDPOINT, 53))
        if ipaddress.IPv4Address(sock.getsockname()[0]) not in FAKE:
            return None
        sock.sendall(packet)
        raw = sock.recv(MAX_QUERY + 1)
    if len(raw) < 12 or len(raw) > MAX_QUERY:
        return None
    xid, flags, qd, an, ns, ar = struct.unpack_from("!6H", raw)
    if (xid != ident or flags & 0xfa0f != 0x8000 or (qd, an, ns, ar) != (1, 1, 0, 0)
            or raw[12:12 + len(question)] != question):
        return None
    record = raw[12 + len(question):]
    owner = b"\xc0\x0c" if record.startswith(b"\xc0\x0c") else question[:-4]
    if not record.startswith(owner) or len(record) != len(owner) + 14:
        return None
    kind, cls, _, size = struct.unpack_from("!HHIH", record, len(owner))
    ip = ipaddress.IPv4Address(record[-4:])
    if (kind, cls, size) == (1, 1, 4) and ip in FAKE and ip > FAKE.network_address + 2 and ip < FAKE.broadcast_address:
        return str(ip)
    return None


def _binding(svc):
    current, guard, grant = state.read_with_grant()
    cfg = svc.cfg
    if (not grant or veto.exists() or svc._config_error or cfg["tun_v4"] != str(FAKE)
            or not continuity.eligible(current, guard, cfg)
            or svc._cfg_stamp != svc._config_stamp()
            or grant != policy.flow_grant(current, guard, cfg, svc._cfg_stamp, svc.clock())):
        return None
    obs = guard["observations"]
    name = obs["tun"]
    if not re.fullmatch("utun[0-9]+", name):
        return None
    index = socket.if_nametoindex(name)
    if (not index or svc.probes.route_interface(ENDPOINT) != name
            or svc.probes.tun_binding(name) != obs["tun_binding"]
            or socket.if_nametoindex(name) != index or veto.exists()):
        return None
    return index, obs["tun_binding"], obs["identity"], guard.get("ordinary_review_id")


def respond(svc, packet):
    # The local service cannot grant access. A stale view, interrupted lookup,
    # isolated Desktop, or changed tunnel always yields a local negative reply.
    def resolve(name):
        binding = _binding(svc)
        if binding:
            value = _query(name, binding[0])
            if value and _binding(svc) == binding:
                return value
        return None

    try:
        if veto.exists() or not state.read_with_grant()[2]:
            return vendor_packets.answer(packet, None)
        return vendor_packets.answer(packet, resolve)
    except Exception:
        return vendor_packets.answer(packet, None)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        if self.client_address[0] != LOOP:
            return
        if self.server.socket_type == socket.SOCK_DGRAM:
            data, sock = self.request
            if len(data) <= MAX_QUERY:
                reply = self.server.reply(data)
                if reply:
                    sock.sendto(reply, self.client_address)
            return
        self.request.settimeout(1)
        with self.request.makefile("rb") as stream:
            size = stream.read(2)
            if len(size) != 2:
                return
            length = int.from_bytes(size, "big")
            if 12 <= length <= MAX_QUERY:
                data = stream.read(length)
                if len(data) == length:
                    reply = self.server.reply(data)
                    if reply:
                        self.request.sendall(len(reply).to_bytes(2, "big") + reply)


class _Bounded(socketserver.ThreadingMixIn):
    daemon_threads = True
    allow_reuse_address = False
    allow_reuse_port = False
    max_packet_size = MAX_QUERY + 1
    request_queue_size = 32

    def process_request(self, request, client_address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass  # A malformed or interrupted query must not disclose any user data.


class _TCP(_Bounded, socketserver.TCPServer):
    pass


class _UDP(_Bounded, socketserver.UDPServer):
    pass


@contextlib.contextmanager
def supplemental(svc):
    """Only the daemon with a second explicit root-owned opt-in can add this temporary service."""
    if (sys.platform != "darwin" or os.geteuid() != 0 or not continuity.trusted_marker(paths.VENDOR_DNS)
            or not continuity.enabled(svc.cfg) or svc.cfg["tun_v4"] != str(FAKE)
            or svc.cfg["proxy_down"] != "direct"):
        yield
        return
    with contextlib.ExitStack() as stack:
        try:
            _start(stack, svc)
        except Exception:
            stack.close()
            svc._vendor_dns_failed = True
        yield


def _start(stack, svc):
    tcp = stack.enter_context(_TCP((LOOP, 0), _Handler))
    port = tcp.server_address[1]
    udp = stack.enter_context(_UDP((LOOP, port), _Handler))
    for server in (udp, tcp):
        server.slots = threading.BoundedSemaphore(12)
        server.reply = lambda data: respond(svc, data)
        worker = threading.Thread(target=server.serve_forever, args=(.2,), daemon=True)
        worker.start()
        stack.callback(server.shutdown)
    registration = vendor_store.register(vendor_packets.NAMES, port)
    stack.callback(registration.close)
