"""Fixture-only DHCPv4 exchange while business traffic is closed.

Only lab.exercise's existing private veth pair is used. The simulated lease is
never applied. The kernel already owns the client address, so even DISCOVER
uses it as the packet source while the BOOTP ciaddr is zero. No claim about
macOS Wi-Fi association, an unaddressed interface or a real DHCP client.
"""
import errno
import json
import os
import select
import socket
import struct
import subprocess
import sys


CLIENT, SERVER, SITE = "192.0.2.2", "192.0.2.1", "203.0.113.1"
BROADCAST = "255.255.255.255"
HELPER, APP = 61001, 61002
TABLE = "ng_dhcp_fixture"
ZERO = bytes(4)
MAC = bytes.fromhex("02005e100001")
# Request type, response type, transaction ID, offered lease, on-wire destination.
EXCHANGES = ((1, 2, 100, 60, BROADCAST), (3, 5, 100, 60, BROADCAST),
             (3, 5, 101, 120, SERVER))


def check(condition, why):
    if not condition:
        raise RuntimeError(why)


def hosted():
    env = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push", RUNNER_ENVIRONMENT="github-hosted",
               RUNNER_OS="Linux", GITHUB_REPOSITORY="fenghualu-bb/netguard",
               GITHUB_REF="refs/heads/codex/single-egress-independent-20261222")
    check(sys.platform == "linux" and os.geteuid() == 0 and os.environ.get("GITHUB_RUN_ID", "").isdigit()
          and all(os.environ.get(k) == v for k, v in env.items()), "only the hosted gateway lab")


def packet(step, reply=False):
    """Deterministic minimal BOOTP fixture with the DHCP cookie and TLV options."""
    request, answer, xid, lease, destination = step
    renewing = destination == SERVER
    address = socket.inet_aton(CLIENT)
    server_id = b"\x36\x04" + socket.inet_aton(SERVER)
    fixed = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2 if reply else 1, 1, 6, 0, xid,
                        0, 0 if renewing else 0x8000, address if renewing else ZERO,
                        address if reply else ZERO, ZERO, ZERO, MAC, b"", b"")
    opts = b"\x63\x82\x53\x63\x35\x01" + bytes([answer if reply else request])
    if reply:
        opts += server_id + b"\x33\x04" + struct.pack("!I", lease)
    elif request == 3 and not renewing:
        opts += server_id + b"\x32\x04" + address
    return (fixed + opts + b"\xff").ljust(300, b"\0")


def service():
    # Check what actually reached the first hop, regardless of any forwarding
    # and return paths. Only the three DHCP requests may appear on this link.
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as raw, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        raw.bind(("lan0", 3))
        server.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lan0\0")
        server.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        server.bind(("", 67))
        server.settimeout(5)
        print("ready", flush=True)
        for step in EXCHANGES:
            data, peer = server.recvfrom(1024)
            check(peer == (CLIENT, 68) and data == packet(step), "invalid lease request")
            server.sendto(packet(step, True), (CLIENT if step[-1] == SERVER else BROADCAST, 68))
        check(sys.stdin.readline() == "done\n", "incomplete negative probes")
        raw.settimeout(.15)
        seen = []
        while True:
            try:
                frame = raw.recv(4096)
            except socket.timeout:
                break
            if frame[12:14] != b"\x08\x00" or frame[26:30] != socket.inet_aton(CLIENT):
                continue
            offset = 14 + 4 * (frame[14] & 15)
            seen.append((frame[23], socket.inet_ntoa(frame[30:34]), *struct.unpack_from("!HH", frame, offset)))
        check(seen == [(17, step[-1], 68, 67) for step in EXCHANGES], "unexpected first-hop packets")
        print("gateway observed only DISCOVER, REQUEST and unicast renewal on UDP 68→67", flush=True)


def denied(sock, dest, data):
    try:
        sock.sendto(data, dest)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EACCES):
            raise
    # Some kernels accept a local write even when the packet is discarded.
    # The per-rule counters and independent packet capture are mandatory.


def client_process(uid):
    # Create the socket as the test UID. Bind both helpers and ordinary apps
    # with the same privilege, so a low-port error cannot pass the denial test.
    os.seteuid(uid)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dhcp:
        os.seteuid(0)
        dhcp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"mac0\0")
        dhcp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        dhcp.bind(("", 68))
        os.setgroups([])
        os.setgid(uid)
        os.setuid(uid)
        check(os.fstat(dhcp.fileno()).st_uid == uid and os.geteuid() == uid, "socket identity changed")
        dhcp.settimeout(2)
        if uid == HELPER:
            for step in EXCHANGES:
                dhcp.sendto(packet(step), (step[-1], 67))
                data, peer = dhcp.recvfrom(1024)
                check(peer == (SERVER, 67) and data == packet(step, True), "invalid lease response")
            denied(dhcp, (SITE, 67), packet(EXCHANGES[-1]))
            return
        denied(dhcp, (SERVER, 67), packet(EXCHANGES[-1]))
        denied(dhcp, (BROADCAST, 67), packet(EXCHANGES[0]))
    for dest in ((SERVER, 53), (SITE, 24443)):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            denied(udp, dest, b"fixture")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.settimeout(.35)
            check(tcp.connect_ex(dest) in (errno.EPERM, errno.EACCES, errno.ETIMEDOUT,
                                           errno.EINPROGRESS, errno.EAGAIN), "unexpected TCP outcome")


def command(node, role):
    return ["nsenter", "--net=/proc/" + node.pid + "/ns/net", "--",
            sys.executable, "-IB", os.path.realpath(__file__), role, node.pid]


def exchange(client, gw):
    with subprocess.Popen(command(gw, "server"), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as server:
        try:
            check(select.select([server.stdout], [], [], 5)[0] and server.stdout.readline() == "ready\n",
                  "DHCP fixture did not start")
            for role in ("helper", "app"):
                subprocess.run(command(client, role), check=True, timeout=8)
            evidence, _ = server.communicate("done\n", timeout=4)
            check(server.returncode == 0, "gateway did not confirm DHCP-only traffic")
            return evidence.strip()
        finally:
            if server.poll() is None:
                server.kill()


def exercise(client, gw):
    """Called only by the isolated PID 1 coordinator after topology setup."""
    hosted()
    check(os.getpid() == 1 and socket.if_nameindex() == [(1, "lo")], "requires the lab coordinator")
    identities = {os.stat("/proc/1/ns/net").st_ino}
    for node, dev, ip in ((client, "mac0", CLIENT), (gw, "lan0", SERVER)):
        check(node.pid.isdigit() and node.child.poll() is None, "missing fixture worker")
        inode = os.stat("/proc/" + node.pid + "/ns/net").st_ino
        check(inode not in identities, "fixture namespaces must be distinct")
        identities.add(inode)
        info = json.loads(node.cmd("ip -j -4 addr show dev " + dev))
        check([a["local"] for d in info for a in d["addr_info"]] == [ip], "unexpected lab address")

    udp = "udp sport 68 udp dport 67"
    rules = (
        (f"meta skuid {HELPER} ip daddr {BROADCAST} {udp}", "accept", 2),
        (f"meta skuid {HELPER} ip daddr {SERVER} {udp}", "accept", 1),
        (f"meta skuid {HELPER} ip daddr {SITE} {udp}", "drop", 1),
        (f"meta skuid {APP} {udp}", "drop", 2),
        (f"ip daddr {SERVER} udp dport 53", "drop", 1),
        (f"ip daddr {SERVER} tcp dport 53", "drop", 1),
        (f"ip daddr {SITE} udp dport 24443", "drop", 1),
        (f"ip daddr {SITE} tcp dport 24443", "drop", 1),
    )
    cmd = client.cmd
    cmd(f"nft create table inet {TABLE}")
    try:
        cmd(f"nft add chain inet {TABLE} send {{ type filter hook output priority -20 ; policy drop ; }}")
        cmd(f"nft add chain inet {TABLE} recv {{ type filter hook input priority -20 ; policy drop ; }}")
        for rule, verdict, _ in rules:
            cmd(f"nft add rule inet {TABLE} send oifname mac0 ip saddr {CLIENT} {rule} counter {verdict}")
        for addr in (BROADCAST, CLIENT):
            cmd(f"nft add rule inet {TABLE} recv iifname mac0 ip saddr {SERVER} ip daddr {addr} "
                "udp sport 67 udp dport 68 counter accept")
        evidence = exchange(client, gw)
        report = json.loads(cmd(f"nft -j list chain inet {TABLE} send"))
        counts = [expr["counter"]["packets"] for item in report["nftables"] if "rule" in item
                  for expr in item["rule"]["expr"] if "counter" in expr]
        check(len(counts) == len(rules) and all(n >= r[2] for n, r in zip(counts, rules)),
              f"missing per-rule packet evidence: {counts}")
        print("PASS DHCPv4 60s lease → 120s renewal,", evidence,
              "| broadcast, renewal, wrong destination, wrong UID, DNS UDP/TCP, business UDP/TCP:", counts,
              flush=True)
    finally:
        cmd(f"nft delete table inet {TABLE}")


if __name__ == "__main__":
    hosted()
    check(len(sys.argv) == 3 and sys.argv[2].isdigit() and os.getppid() == 1, "requires a lab worker")
    here = os.stat("/proc/self/ns/net").st_ino
    check(here == os.stat("/proc/" + sys.argv[2] + "/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino,
          "must run in the supplied private namespace")
    if sys.argv[1] == "server":
        service()
    elif sys.argv[1] in ("helper", "app"):
        client_process(HELPER if sys.argv[1] == "helper" else APP)
    else:
        raise RuntimeError("invalid fixture role")
