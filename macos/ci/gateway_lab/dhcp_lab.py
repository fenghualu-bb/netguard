"""Fixture-only DHCPv4 exchange while business traffic is closed.

exercise() leaves the existing, addressed lab pair unchanged. exercise_cold()
creates a separate client and server, checks the two requests from 0.0.0.0
and applies the fixture lease only after a verified ACK. Both use UDP sockets.
AF_PACKET is receive-only. Neither simulates Wi-Fi association or a macOS client.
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
UNASSIGNED = "0.0.0.0"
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


def steps(cycle):
    # Different transaction IDs after a link flap. Keep the original warm IDs.
    return tuple((req, ans, xid + 100 * cycle, secs, dst)
                 for req, ans, xid, secs, dst in EXCHANGES)


def service(cycle=0):
    def source(step):
        return UNASSIGNED if cycle and step[-1] == BROADCAST else CLIENT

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
        for step in steps(cycle):
            data, peer = server.recvfrom(1024)
            check(peer == (source(step), 68) and data == packet(step), "invalid lease request")
            server.sendto(packet(step, True), (CLIENT if step[-1] == SERVER else BROADCAST, 68))
        check(sys.stdin.readline() == "done\n", "incomplete negative probes")
        raw.settimeout(.15)
        seen = []
        while True:
            try:
                frame = raw.recv(4096)
            except socket.timeout:
                break
            if frame[12:14] != b"\x08\x00":
                continue
            src = socket.inet_ntoa(frame[26:30])
            if (cycle and src == SERVER) or (not cycle and src != CLIENT):
                continue
            offset = 14 + 4 * (frame[14] & 15)
            seen.append((src, frame[23], socket.inet_ntoa(frame[30:34]), *struct.unpack_from("!HH", frame, offset)))
        check(seen == [(source(step), 17, step[-1], 68, 67) for step in steps(cycle)],
              f"unexpected first-hop packets: {seen}")
        print("gateway observed only DISCOVER, REQUEST and unicast renewal on UDP 68→67", flush=True)


def denied(sock, dest, data):
    try:
        sock.sendto(data, dest)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EACCES):
            raise
    # Some kernels accept a local write even when the packet is discarded.
    # The per-rule counters and independent packet capture are mandatory.


def client_process(uid, cycle=0, bootstrap=False):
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
        plan = steps(cycle)
        if uid == HELPER:
            for step in (plan[:2] if bootstrap else plan[2:] if cycle else plan):
                dhcp.sendto(packet(step), (step[-1], 67))
                data, peer = dhcp.recvfrom(1024)
                check(peer == (SERVER, 67) and data == packet(step, True), "invalid lease response")
            if not bootstrap:
                denied(dhcp, (SITE, 67), packet(plan[-1]))
                if cycle:
                    # Even the helper cannot reuse the bootstrap exception after assignment.
                    denied(dhcp, (BROADCAST, 67), packet(plan[0]))
            return
        if not bootstrap:
            denied(dhcp, (SERVER, 67), packet(plan[-1]))
        denied(dhcp, (BROADCAST, 67), packet(plan[0]))
        if bootstrap:
            return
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


def cold_address(client, expected):
    info = json.loads(client.cmd("ip -j -4 addr show dev mac0"))
    check([a["local"] for d in info for a in d["addr_info"]] == expected, "unexpected lease state")


def exchange(client, gw, cycle=0):
    def args(node, role):
        return command(node, role) + [str(cycle)]

    with subprocess.Popen(args(gw, "server"), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as server:
        try:
            check(select.select([server.stdout], [], [], 5)[0] and server.stdout.readline() == "ready\n",
                  "DHCP fixture did not start")
            if cycle:
                cold_address(client, [])
                for role in ("cold-app", "discover"):
                    subprocess.run(args(client, role), check=True, timeout=8)
                # discover exits successfully only after OFFER and ACK match the
                # current transaction, server, client, address and lease duration.
                cold_address(client, [])
                client.cmd(f"ip -4 addr add {CLIENT}/30 dev mac0")
                cold_address(client, [CLIENT])
                client.cmd(f"ip -4 route replace {SITE}/32 via {SERVER} dev mac0")
            for role in ("helper", "app"):
                subprocess.run(args(client, role), check=True, timeout=8)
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

    restricted(client, gw)


def exercise_cold():
    """A new private pair only. Never operate on the main lab's existing interfaces."""
    hosted()
    check(os.getpid() == 1 and socket.if_nameindex() == [(1, "lo")], "requires the lab coordinator")
    from lab import Node, link
    nodes = []
    try:
        for _ in range(2):
            nodes.append(Node())
        client, gw = nodes
        namespaces = {os.stat(f"/proc/{pid}/ns/net").st_ino for pid in ("1", client.pid, gw.pid)}
        check(len(namespaces) == 3, "cold-start workers must be isolated")
        link(client, "mac0", gw, "lan0")
        gw.cmd(f"ip -4 addr add {SERVER}/30 dev lan0")
        cold_address(client, [])
        restricted(client, gw, cold=True)
    finally:
        # EOF retires the two workers and their transient network namespaces.
        for node in nodes:
            node.child.stdin.close()
        for node in nodes:
            node.child.wait(timeout=5)


def restricted(client, gw, cold=False):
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
    if cold:
        rules += ((f"meta skuid {APP} ip daddr {BROADCAST} {udp}", "drop", 1),
                  (f"meta skuid {HELPER} ip daddr {BROADCAST} {udp}", "drop", 1))
    cmd = client.cmd
    cmd(f"nft create table inet {TABLE}")
    try:
        cmd(f"nft add chain inet {TABLE} send {{ type filter hook output priority -20 ; policy drop ; }}")
        cmd(f"nft add chain inet {TABLE} recv {{ type filter hook input priority -20 ; policy drop ; }}")
        for index, (rule, verdict, _) in enumerate(rules):
            # The first and penultimate cold-start tests are pre-lease broadcasts.
            src = UNASSIGNED if cold and index in (0, len(rules) - 2) else CLIENT
            cmd(f"nft add rule inet {TABLE} send oifname mac0 ip saddr {src} {rule} counter {verdict}")
        for addr in (BROADCAST, CLIENT):
            cmd(f"nft add rule inet {TABLE} recv iifname mac0 ip saddr {SERVER} ip daddr {addr} "
                "udp sport 67 udp dport 68 counter accept")
        previous = [0] * len(rules)
        for cycle in ((1, 2) if cold else (0,)):
            if cycle == 2:
                cmd(f"ip -4 addr del {CLIENT}/30 dev mac0")
                cmd("ip link set mac0 down")
                check("UP" not in json.loads(cmd("ip -j link show dev mac0"))[0]["flags"], "link stayed up")
                cmd("ip link set mac0 up")
            if cold:
                # The sole pre-lease peer route permits reverse-path validation
                # of replies. No assigned IPv4, default route or sysctl change.
                cmd(f"ip -4 route replace {SERVER}/32 dev mac0 scope link")
            evidence = exchange(client, gw, cycle)
            report = json.loads(cmd(f"nft -j list chain inet {TABLE} send"))
            counts = [expr["counter"]["packets"] for item in report["nftables"] if "rule" in item
                      for expr in item["rule"]["expr"] if "counter" in expr]
            delta = [n - old for n, old in zip(counts, previous)]
            check(len(counts) == len(rules) and all(n >= r[2] for n, r in zip(delta, rules)),
                  f"missing per-rule packet evidence: {delta}")
            previous = counts
            label = ("cold" if cycle == 1 else "reconnect") + " from 0.0.0.0" if cold else ""
            print("PASS DHCPv4 60s lease → 120s renewal,", label, evidence,
                  "| broadcast, renewal, wrong destination, wrong UID, DNS UDP/TCP, business UDP/TCP"
                  + (", pre-lease wrong UID, post-lease broadcast:" if cold else ":"), delta, flush=True)
    finally:
        cmd(f"nft delete table inet {TABLE}")


if __name__ == "__main__":
    hosted()
    check(len(sys.argv) == 4 and sys.argv[2].isdigit() and sys.argv[3] in ("0", "1", "2")
          and os.getppid() == 1, "requires a lab worker")
    here = os.stat("/proc/self/ns/net").st_ino
    check(here == os.stat("/proc/" + sys.argv[2] + "/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino,
          "must run in the supplied private namespace")
    cycle = int(sys.argv[3])
    if sys.argv[1] == "server":
        service(cycle)
    elif sys.argv[1] in ("helper", "app"):
        client_process(HELPER if sys.argv[1] == "helper" else APP, cycle)
    elif cycle and sys.argv[1] in ("discover", "cold-app"):
        client_process(HELPER if sys.argv[1] == "discover" else APP, cycle, bootstrap=True)
    else:
        raise RuntimeError("invalid fixture role")
