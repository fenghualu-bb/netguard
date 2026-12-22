"""SOCKS5 and origin-bound request experiment in the isolated hosted guest."""
import contextlib
import errno
import ipaddress
import json
import multiprocessing
import os
from pathlib import Path
import socket
import ssl
import struct
import tempfile
import time

from lab import A, B, CLIENT, LAN, SINK, SITE, SITE6, THIRD, PORT, check_environment, require
from relay_fixture import DESTINATION, LISTEN, REPORTS, Relay
from channel import Denied, Driver, Receiver, fixture_tls

BROKER = 61011
INTERNAL = tuple(ipaddress.ip_network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def inconsistent(binding):
    # BND.ADDR is *never* evidence of the public peer. A conflicting
    # public hint may veto the handshake. An unspecified or RFC1918
    # bind lets only the anonymous origin checks proceed.
    addr = ipaddress.IPv4Address(binding)
    return binding != A and not addr.is_unspecified and not any(addr in net for net in INTERNAL)


def read(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise Denied("short handshake")
        data.extend(part)
    return data


def connect():
    sock = socket.socket()
    try:
        sock.settimeout(1)
        sock.connect(LISTEN)
        sock.sendall(b"\x05\x01\x00")
        require(read(sock, 2) == b"\x05\x00", "unexpected fixture authentication")
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(DESTINATION[0])
                     + struct.pack("!H", DESTINATION[1]))
        reply = read(sock, 10)
        require(reply[:4] == b"\x05\x00\x00\x01" and reply[8:] != bytes(2), "CONNECT failed")
        return sock, socket.inet_ntoa(reply[4:8])
    except BaseException:
        sock.close()
        raise


def receiver(pipe, tls):
    with Receiver(tls, *DESTINATION) as site:
        site.lie = A
        pipe.send(True)
        while True:
            op, arg = pipe.recv()
            if op == "stop":
                return
            if op == "fault":
                site.fault = arg
            else:
                require(op == "events", "invalid observer command")
            pipe.send((site.events[:], site.completed))


def client_worker(pipe, tls):
    os.setgroups([])
    os.setgid(BROKER)
    os.setuid(BROKER)

    def dial():
        sock, reported = connect()
        reports.append(reported)
        if inconsistent(reported):
            sock.close()
            raise Denied("different binding")
        return sock

    def ready():
        nonlocal checkpoints
        checkpoints += 1
        if scenario == "hold":
            return False
        if checkpoints == 5:  # after both responses, just before the POST
            if scenario == "switch":
                return False
            if scenario == "expire":
                time.sleep(.25)
            if scenario in ("cut", "next", "rewrite"):
                pipe.send("barrier")
                require(pipe.recv() == "continue", "missing synchronization")
        return True

    driver = Driver(A, tls, dial, ready=ready, budget=1.5)
    pipe.send(True)
    while True:
        op, scenario = pipe.recv()
        if op == "stop":
            return
        require(op == "submit", "invalid sender command")
        reports, checkpoints = [], 0
        current = driver
        if scenario in ("stall", "expire"):
            current = Driver(A, tls, dial, ready=ready, budget=.2)
        elif scenario == "untrusted":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.set_alpn_protocols(["http/1.1"])
            current = Driver(A, context, dial, ready=ready)
        try:
            result = current.submit(b'{"messages":["fixture"]}')
            require(result == b"OK", "invalid receipt")
            status = "delivered"
        except Denied as error:
            status = ("unknown_ca" if isinstance(error.__cause__, ssl.SSLCertVerificationError)
                      else str(error))
        pipe.send((status, reports, checkpoints))


def worker(handle, pid, function, context):
    require(os.getppid() == 1 and pid.isdigit(), "requires private guest")
    with open("/proc/" + pid + "/ns/net", "rb", buffering=0) as dest:
        require(os.fstat(dest.fileno()).st_ino != os.stat("/proc/self/ns/net").st_ino, "wrong netns")
        os.setns(dest.fileno(), os.CLONE_NEWNET)
    require(not any(name.startswith("eth") for _, name in socket.if_nameindex()), "unexpected uplink")
    function(handle, context)


def take(pipe):
    require(pipe.poll(6), "fixture response missing")
    return pipe.recv()


@contextlib.contextmanager
def helper(node, function, context):
    mp = multiprocessing.get_context("fork")
    pipe, other = mp.Pipe()
    process = mp.Process(target=worker, args=(other, node.pid, function, context))
    process.start()
    other.close()
    try:
        require(take(pipe) is True, "fixture startup error")
        yield pipe
        pipe.send(("stop", None))
        process.join(3)
        require(process.exitcode == 0, "fixture worker failed")
    finally:
        pipe.close()
        if process.is_alive():
            process.kill()
            process.join()


@contextlib.contextmanager
def fence(client):
    # No application-wide OPEN action exists here. Only a dedicated test UID
    # can reach the one fixture listener. Kernel policy also covers IPv6.
    client.cmd("nft add table inet ng_socket")
    try:
        client.cmd("nft add chain inet ng_socket out { type filter hook output priority -15 ; policy drop ; }")
        client.cmd(f"nft add rule inet ng_socket out oifname mac0 meta skuid {BROKER} "
                   f"ip saddr {CLIENT} ip daddr {LAN} tcp dport {LISTEN[1]} counter accept")
        client.cmd("nft add rule inet ng_socket out counter drop")
        yield
    finally:
        client.cmd("nft delete table inet ng_socket")


def ordinary(_, args):
    ip, port, kind = args
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM) as sock:
        sock.settimeout(.1)
        if kind == "tcp":
            require(sock.connect_ex((ip, port)) != 0, "unexpected TCP success")
        else:
            # Linux can report a local OUTPUT drop synchronously. In both
            # cases we still require an incrementing counter and a quiet wire.
            try:
                sock.sendto(b"test", (ip, port))
            except PermissionError as error:
                require(error.errno == errno.EPERM, "unexpected UDP errno")


def blocked(client, sink, relay):
    def drops():
        rows = json.loads(client.cmd("nft -j list chain inet ng_socket out"))["nftables"]
        rules = [r["rule"]["expr"] for r in rows if "rule" in r]
        require(len(rules) == 2 and "drop" in rules[-1][-1], "unexpected test policy")
        return rules[-1][0]["counter"]["packets"]

    start = len(sink.call("packets"))
    before = drops()
    baseline = relay.stats()
    # Each command must hit a real client drop, even with a successful
    # broker request immediately before it. No DNS or QUIC exception.
    for ip, port, kind in ((LAN, LISTEN[1], "tcp"), (SITE, PORT, "tcp"), (SITE, 443, "udp"),
                           (SITE, 53, "udp"), (SITE6, 443, "udp"), (SITE6, 443, "tcp")):
        mp = multiprocessing.get_context("fork")
        test = mp.Process(target=worker, args=(None, client.pid, ordinary, (ip, port, kind)))
        test.start()
        test.join(3)
        require(test.exitcode == 0, "negative control did not run")
        current = drops()
        require(current > before, "ordinary caller bypassed the client gate")
        before = current
    time.sleep(.1)
    after = relay.stats()
    require(len(sink.call("packets")) == start and all(after[k] == baseline[k] for k in ("A", "B", "rejected")),
            "an ordinary caller reached a receiver")
    print("PASS client UID fence: ordinary SOCKS, TCP, DNS, UDP/443 and IPv6 denied with wire control", flush=True)


def cases(sender, observer, relay, client, sink, gw):
    def events(fault=None):
        observer.send(("fault", fault))
        return take(observer)

    def attempt(want, *, fault=None, scenario="", peer=A, bound=A, traces=2, business=False):
        old, completed = events(fault)
        sender.send(("submit", scenario))
        result = take(sender)
        if scenario in ("cut", "next"):
            require(result == "barrier", "missed pre-send cut point")
            require(relay.stats()["active"] == 1, "connection not active before send")
            relay.choose("B")
            if scenario == "cut":
                relay.cut()
            sender.send("continue")
            result = take(sender)
        status, reports, checkpoints = result
        require(status == want and reports == ([] if bound is None else [bound]),
                f"unexpected outcome {status} in {scenario}/{fault}, wanted {want}")
        if traces == 2 and not fault:
            require(checkpoints == 5, "incomplete path check")
        new, complete = events()
        seen = new[len(old):]
        require([v for _, _, v in seen] == ["trace"] * traces + ["business"] * int(business)
                and complete - completed == int(business) and all(ip == peer for _, ip, _ in seen)
                and len({ident for ident, _, _ in seen}) == int(bool(seen)),
                f"wrong peer or socket reuse in {scenario}/{fault}: events={seen!r}")
        if old and seen:
            require(seen[0][0] != old[-1][0], "cross-transaction grant")

    attempt("not ready", scenario="hold", bound=None, traces=0)
    attempt("delivered", business=True)
    blocked(client, sink, relay)
    relay.choose("B")
    attempt("different binding", peer=B, bound=B, traces=0)
    relay.advertise("A")
    attempt("unverified observation", peer=B, traces=1)
    relay.choose("A")
    attempt("delivered", business=True)
    print("PASS actual SOCKS5: B binding refused, false A binding exposed by B trace, A reverified", flush=True)

    for mode in ("zero", "inside"):
        relay.advertise(mode)
        relay.choose("B")
        attempt("unverified observation", peer=B, bound=REPORTS[mode], traces=1)
        relay.choose("A")
        attempt("unverified observation", fault="missing", bound=REPORTS[mode], traces=1)
        attempt("delivered", bound=REPORTS[mode], business=True)
    relay.advertise("A")
    print("PASS unspecified and private binding: wrong and missing echoes denied, checked A only delivered",
          flush=True)

    attempt("delivered", scenario="next", business=True)
    attempt("unverified observation", peer=B, traces=1)
    relay.choose("A")
    attempt("channel lost or invalid", scenario="cut")
    attempt("unverified observation", peer=B, traces=1)
    relay.choose("A")
    attempt("path or local hold", scenario="switch")
    attempt("deadline", scenario="expire")
    attempt("delivered", business=True)
    print("PASS next-flow switch, cut after verification, path change and expiry cannot carry a grant", flush=True)

    for fault in ("wrong_host", "missing"):
        attempt("unverified observation", fault=fault, traces=1)
    attempt("unverified observation", fault="replay")
    attempt("ambiguous fields", fault="duplicate", traces=1)
    for fault in ("close", "framing", "age", "redirect", "too_large", "no_type"):
        attempt("unexpected framing, cache, redirect or status", fault=fault, traces=1)
    attempt("channel lost or invalid", fault="drop", traces=1)
    attempt("channel lost or invalid", fault="stall", scenario="stall", traces=1)
    attempt("unknown_ca", scenario="untrusted", traces=0)
    attempt("channel lost or invalid", fault="lost_ack", business=True)
    attempt("delivered", fault="chunked", business=True)
    attempt("delivered", business=True)
    print("PASS redirect, replay, framing, stale, unknown CA, missing and slow checks denied; lost ACK not retried",
          flush=True)

    history, total = events()
    require(not any(ip != A and tag == "business" for _, ip, tag in history)
            and total > 0 and any(ip == B for _, ip, _ in history), "incorrect receiver summary")
    print("PASS honest origin: business at A=%d, business at B=0, verification at B=%d" %
          (total, sum(ip == B for _, ip, _ in history)), flush=True)

    # Negative control outside the trusted-TCP assumption. After both
    # observations on A, alter the test router's last-hop source *on the
    # existing flow*. The receiver's packet socket can see a ciphertext
    # segment even though its original TCP socket cannot accept that data.
    sender.send(("submit", "rewrite"))
    require(take(sender) == "barrier" and relay.stats()["active"] == 1, "missing live flow")
    baseline, completed = events()
    require([r[1:] for r in baseline[-2:]] == [(A, "trace"), (A, "trace")], "missing A checks")
    start = len(sink.call("packets", THIRD))
    gw.cmd("nft add table ip changed_source")
    try:
        gw.cmd("nft add chain ip changed_source wire { type filter hook postrouting priority 115 ; policy accept ; }")
        gw.cmd(f"nft add rule ip changed_source wire oifname wan0 ip saddr {A} ip daddr {THIRD} "
               f"tcp dport {DESTINATION[1]} counter ip saddr set {B}")
        sender.send("continue")
        require(take(sender) == ("channel lost or invalid", [A], 5), "rewrite survived or retried")
        time.sleep(.1)
        wire = sink.call("packets", THIRD)[start:]
        require(wire and set(wire) == {B} and events() == (baseline, completed),
                "expected B TCP payload on wire only, no HTTP business")
        print("LIMIT live source rewrite after two true A checks: B ciphertext on wire, zero new origin POSTs",
              flush=True)
    finally:
        gw.cmd("nft delete table ip changed_source")

    # Restoring A may release previously transmitted bytes from a kernel
    # retransmission queue, long after the client gave up. Never confuse
    # this with a retry by the application or the next transaction.
    time.sleep(4.3)  # longer than the observer's four-second input timeout
    after, count = events()
    late = after[len(baseline):]
    require(late in ([], [(baseline[-1][0], A, "business")]) and count == completed + len(late),
            "unexpected late receiver traffic")
    print("OBSERVED late completion on the original A connection after client timeout:", len(late), flush=True)
    relay.cut()

    # Explicit negative control: TLS authenticates a reporter, not its honesty.
    # This intentionally sends one synthetic message under a false origin claim.
    relay.choose("B")
    attempt("delivered", peer=B, fault="false_origin", business=True)
    print("LIMIT dishonest origin + false binding: one synthetic body reached B despite two A claims",
          flush=True)
    relay.choose("A")
    relay.advertise(None)
    attempt("delivered", business=True)


def exercise_channel(client, gw, sink):
    check_environment()
    require(os.getpid() == 1 and hasattr(os, "setns") and len({client.pid, gw.pid, sink.pid}) == 3,
            "requires dedicated Python 3.12 Linux VM")
    route = f"{THIRD}/32 via {SINK} dev wan0"
    gw.cmd("ip route add " + route)
    try:
        with tempfile.TemporaryDirectory(dir="/run") as folder:
            server, client_ctx = fixture_tls(Path(folder))
            with fence(client), Relay(gw) as relay, helper(sink, receiver, server) as observer:
                with helper(client, client_worker, client_ctx) as sender:
                    cases(sender, observer, relay, client, sink, gw)
                from broker_lab import exercise
                exercise(client, sink, observer, relay, client_ctx)
                from freeze_lab import exercise as interrupt_before_write
                interrupt_before_write(client, sink, observer, relay, client_ctx)
    finally:
        gw.cmd("ip route del " + route)
