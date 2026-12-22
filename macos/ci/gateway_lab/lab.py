"""Hosted Linux VM only. Every link terminates inside this temporary namespace tree."""
import ipaddress
import json
import os
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time


CLIENT, LAN = "192.0.2.2", "192.0.2.1"
A, B, SINK = "198.51.100.1", "198.51.100.2", "198.51.100.6"
ALT, BACK = "198.51.100.9", "198.51.100.10"
SITE, SECOND, SITES = "203.0.113.1", "203.0.113.2", "203.0.113.0/24"
THIRD = "203.0.113.3"
CLIENT6, LAN6 = "2001:db8:1::2", "2001:db8:1::1"
WAN6, SITE6 = "2001:db8:2::1", "2001:db8:2::2"
PORT = 24443
TCP, UDP = socket.SOCK_STREAM, socket.SOCK_DGRAM


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def check_environment():
    expected = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push",
                    GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222",
                    RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="Linux")
    require(all(os.environ.get(k) == v for k, v in expected.items())
            and os.environ.get("GITHUB_RUN_ID", "").isdigit()
            and sys.platform == "linux" and os.geteuid() == 0
            and not sys.flags.optimize, "requires the dedicated GitHub-hosted job")
    require(socket.if_nameindex() == [(1, "lo")], "refusing a non-empty network namespace")


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        reply = self.client_address[0].encode() + b"\n"
        if isinstance(self.request, tuple):
            data, sock = self.request
            sock.sendto(reply, self.client_address)
        else:
            with self.request.makefile("rb") as incoming:
                for _ in incoming:
                    self.request.sendall(reply)


def serve():
    # Bind each literal address: a wildcard UDP socket would reply from the
    # router-facing address, which a connected client must reject.
    for family, host in [(socket.AF_INET, SITE), (socket.AF_INET, SECOND),
                         (socket.AF_INET, THIRD), (socket.AF_INET6, SITE6)]:
        for cls in (socketserver.ThreadingTCPServer, socketserver.ThreadingUDPServer):
            class Server(cls):
                address_family = family

            server = Server((host, PORT), Echo, bind_and_activate=False)
            if family == socket.AF_INET6:
                server.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            server.socket.bind((host, PORT))
            server.server_activate()
            threading.Thread(target=server.serve_forever, daemon=True).start()


def capture(raw, packets):
    # Independently observe the receiver's wire, including SYN and UDP packets
    # that have no return path. Ignore TCP housekeeping from completed tests.
    while True:
        frame = raw.recv(65535)
        kind = frame[12:14]
        if kind == b"\x08\x00":
            src, dst = frame[26:30], frame[30:34]
            proto, offset = frame[23], 14 + (frame[14] & 15) * 4
            end = 14 + int.from_bytes(frame[16:18], "big")
        elif kind == b"\x86\xdd":
            src, dst = frame[22:38], frame[38:54]
            proto, offset = frame[20], 54
            end = 54 + int.from_bytes(frame[18:20], "big")
        else:
            continue
        if str(ipaddress.ip_address(dst)) not in (SITE, SECOND, THIRD, SITE6):
            continue
        if proto == 6 and not (frame[offset + 13] & 2):
            if offset + (frame[offset + 12] >> 4) * 4 >= end:
                continue
        if proto in (6, 17):
            packets.append((str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst))))


def probe(kind, dst, bind, sessions, keep):
    # Reuse the actual socket on demand. Never silently reconnect a broken flow.
    key = (kind, dst)
    sock = sessions.get(key) if keep else None
    new = sock is None
    if new:
        family = socket.AF_INET6 if ":" in dst else socket.AF_INET
        sock = socket.socket(family, kind)
        sock.settimeout(1.2 if family == socket.AF_INET6 else .8)
    try:
        if new:
            if bind:
                sock.bind((bind, 0))
            sock.connect((dst, PORT))
        sock.sendall(b"probe\n")
        if kind == UDP:
            data = sock.recv(128)
        else:
            with sock.makefile("rb") as reader:
                data = reader.readline(128)
        if keep and new:
            sessions[key] = sock
        return data.decode().strip()
    except OSError as exc:
        print("Probe did not complete:", type(exc).__name__, exc.errno, file=sys.stderr)
        return ""
    finally:
        if not keep or (new and key not in sessions):
            sock.close()


def worker():
    require(os.getppid() == 1 and os.stat("/proc/1/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino,
            "worker must be inside a separate network namespace")
    sessions, packets = {}, []
    print("ready", flush=True)
    for line in sys.stdin:
        op, *args = json.loads(line)
        if op == "serve":
            raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            monitor = threading.Thread(target=capture, args=(raw, packets), daemon=True)
            monitor.start()
            serve()
            result = True
        elif op == "packets":
            require(monitor.is_alive(), "wire monitor stopped")
            result = [src for src, dst in packets[:] if not args or dst == args[0]]
        elif op == "probe":
            kind, dst, bind, keep = args
            require(dst in (SITE, SECOND, THIRD, SITE6) and bind in (None, A), "invalid test endpoint")
            result = probe(kind, dst, bind, sessions, keep)
        elif op == "reset":
            for s in sessions.values():
                if s.type == TCP:
                    # Do not replay a test payload after the later re-arm.
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s.close()
            sessions.clear()
            result = True
        else:
            raise RuntimeError("unknown command")
        print(json.dumps(result), flush=True)


def run(argv):
    return subprocess.run(argv, check=True, stdout=subprocess.PIPE,
                          text=True, timeout=5).stdout


class Node:
    def __init__(self):
        self.child = subprocess.Popen(["unshare", "--net", sys.executable, "-IB", __file__, "worker"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.pid = str(self.child.pid)
        require(self.child.stdout.readline().strip() == "ready", "worker failed")
        self.cmd("ip link set lo up")

    def cmd(self, command):
        return run(["nsenter", "--net=/proc/" + self.pid + "/ns/net", "--"] + command.split())

    def call(self, *args):
        self.child.stdin.write(json.dumps(args) + "\n")
        self.child.stdin.flush()
        return json.loads(self.child.stdout.readline())


def link(left, first, right, second):
    run(["ip", "link", "add", first, "type", "veth", "peer", "name", second])
    for host, dev in ((left, first), (right, second)):
        run(["ip", "link", "set", dev, "netns", host.pid])
        host.cmd("ip link set " + dev + " up")


def topology(client, gateway, sink):
    link(client, "mac0", gateway, "lan0")
    link(gateway, "wan0", sink, "site0")
    link(gateway, "wan1", sink, "site1")
    for node, dev, ip in ((client, "mac0", CLIENT + "/30"), (gateway, "lan0", LAN + "/30"),
                          (gateway, "wan0", B + "/29"), (gateway, "wan0", A + "/32"),
                          (sink, "site0", SINK + "/29"), (gateway, "wan1", ALT + "/30"),
                          (sink, "site1", BACK + "/30"), (sink, "lo", SITE + "/32"),
                          (sink, "lo", SECOND + "/32"), (sink, "lo", THIRD + "/32")):
        node.cmd(f"ip addr add {ip} dev {dev}")
    for node, dev, addr in ((client, "mac0", CLIENT6), (gateway, "lan0", LAN6),
                            (gateway, "wan0", WAN6), (sink, "site0", SITE6)):
        node.cmd(f"ip -6 addr add {addr}/64 dev {dev} nodad")
    # Test forwarding, not the timing of multicast joins on new veth links.
    # Supply exactly the four neighbors in this private point-to-point fixture.
    for local, dev, remote, peerdev, address in (
            (client, "mac0", gateway, "lan0", LAN6), (gateway, "lan0", client, "mac0", CLIENT6),
            (gateway, "wan0", sink, "site0", SITE6), (sink, "site0", gateway, "wan0", WAN6)):
        lladdr = json.loads(remote.cmd("ip -j link show dev " + peerdev))[0]["address"]
        local.cmd(f"ip -6 neigh replace {address} lladdr {lladdr} dev {dev} nud permanent")
    client.cmd(f"ip route add {SITES} via {LAN}")
    client.cmd(f"ip -6 route add {SITE6}/128 via {LAN6}")
    sink.cmd(f"ip -6 route add {CLIENT6}/128 via {WAN6}")
    # A working alternate route is deliberately present in the main table.
    gateway.cmd(f"ip route add {SITES} via {BACK} dev wan1")
    gateway.cmd("sysctl -qw net.ipv4.ip_forward=1")
    for dev in ("all", "lan0", "wan0"):
        gateway.cmd(f"sysctl -qw net.ipv6.conf.{dev}.forwarding=1")
    # Confirm route selection in both directions without any outside access.
    for node, to in ((client, SITE6), (sink, CLIENT6), (gateway, SITE6), (gateway, CLIENT6)):
        node.cmd(f"ip -6 route get {to}")
    # Replies arrive on wan0 even though the main table prefers wan1.
    for dev in ("all", "wan0"):
        gateway.cmd(f"sysctl -qw net.ipv4.conf.{dev}.rp_filter=0")
    sink.call("serve")


class Gateway:
    """Policy prototype for the dedicated lab router. No host commands."""

    def __init__(self, node):
        self.node = node
        self.run = cmd = node.cmd
        cmd("iptables -P FORWARD DROP")
        cmd("ip6tables -P FORWARD DROP")
        # The terminal rule prevents fallback to the main table after A disappears.
        cmd("ip rule add pref 100 iif lan0 lookup 100")
        cmd("ip rule add pref 101 iif lan0 prohibit")
        cmd(f"ip rule add pref 102 from {A}/32 lookup 100")
        cmd(f"ip rule add pref 103 from {A}/32 prohibit")
        cmd(f"iptables -t nat -A POSTROUTING -o wan0 -s {CLIENT} -d {SITES} -j SNAT --to-source {A}")
        self.approved_nat = cmd("iptables -t nat -S POSTROUTING")
        # Validate the source on the wire *after* conntrack and all SNAT rules.
        # Only lab ARP and A may reach the selected uplink. IPv6 is denied too.
        # Explicit SNAT can continue translating a live socket to an address
        # the interface no longer owns. Validate AFTER the srcnat hook, even
        # when conntrack and cached policy routes still point at the old A.
        cmd("nft add table ip ng_guest")
        # Kernel expiry is independent of the UI and of both watchdogs.
        # Re-establishing a dead controller alone must never extend a grant.
        cmd("nft add set ip ng_guest clients { type ipv4_addr ; flags timeout ; }")
        cmd("nft add chain ip ng_guest permits { type filter hook forward priority -10 ; policy drop ; }")
        cmd("nft add rule ip ng_guest permits iifname lan0 ip saddr @clients accept")
        cmd("nft add rule ip ng_guest permits oifname lan0 ip daddr @clients accept")
        # A source violation at ONE destination cancels the entire uplink.
        # The key is the single wire interface rather than the wrong address.
        cmd("nft add set ip ng_guest revoked { type ifname ; flags dynamic ; size 1 ; }")
        cmd("nft add chain ip ng_guest inbound { type filter hook forward priority -20 ; policy accept ; }")
        cmd("nft add rule ip ng_guest inbound iifname @revoked counter drop")
        cmd("nft add chain ip ng_guest wire { type filter hook postrouting priority 110 ; policy accept ; }")
        cmd("nft add rule ip ng_guest wire oifname @revoked counter drop")
        cmd(f"nft add rule ip ng_guest wire oifname wan0 ip saddr {A} fib saddr . oif type local accept")
        # Latch detected loss until the controller runs while forwarding is closed.
        cmd("nft add rule ip ng_guest wire oifname wan0 add @revoked { oifname } counter drop")
        cmd("nft add rule ip ng_guest wire oifname wan0 counter drop")
        cmd("tc qdisc add dev wan0 clsact")
        cmd("tc filter add dev wan0 egress pref 5 protocol arp matchall action pass")
        cmd(f"tc filter add dev wan0 egress pref 10 protocol ip flower skip_hw src_ip {A}/32 action pass")
        cmd("tc filter add dev wan0 egress pref 100 protocol all matchall action drop")
        cmd("iptables -N LAB_FORWARD")
        for proto in ("tcp", "udp"):
            cmd(f"iptables -A LAB_FORWARD -i lan0 -o wan0 -s {CLIENT} -d {SITES} -p {proto} "
                f"--dport {PORT} -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT")
            cmd(f"iptables -A LAB_FORWARD -i wan0 -o lan0 -s {SITES} -d {CLIENT} -p {proto} "
                f"--sport {PORT} -m conntrack --ctstate ESTABLISHED -j ACCEPT")

    def unchanged(self):
        return self.run("iptables -t nat -S POSTROUTING") == self.approved_nat

    def revoked(self):
        return '"wan0"' in self.run("nft list set ip ng_guest revoked")

    def prepare(self):
        # The route and SNAT are not proof of address ownership. Only start a
        # new probe epoch while application traffic is still closed.
        cmd = self.run
        addrs = json.loads(cmd("ip -j -4 address show dev wan0"))
        require(any(i["local"] == A for dev in addrs for i in dev["addr_info"]), "A missing on wan0")
        require("-j LAB_FORWARD" not in cmd("iptables -S FORWARD"), "forwarding during verification")
        require(self.unchanged(), "translation rules changed during verification")
        cmd("nft flush set ip ng_guest clients")
        cmd("nft flush set ip ng_guest revoked")
        cmd(f"ip route replace table 100 {SITES} via {SINK} dev wan0 onlink src {A}")

    def verify_and_open(self, duration=90):
        require(duration in (3, 90), "unrecognized test lifetime")
        self.prepare()
        cmd = self.run
        for dst in (SITE, SECOND):
            for kind in (TCP, UDP):
                require(self.node.call("probe", kind, dst, A, False) == A, "gateway self-check failed")
        cmd(f"nft add element ip ng_guest clients {{ {CLIENT} timeout {duration}s }}")
        cmd("iptables -A FORWARD -j LAB_FORWARD")

    def close(self):
        self.run("iptables -D FORWARD -j LAB_FORWARD")
        self.run("nft flush set ip ng_guest clients")


def exercise(client, gw, sink):
    def both(dst, want, keep=False):
        time.sleep(.05)
        start = len(sink.call("packets"))
        for kind in (TCP, UDP):
            seen = client.call("probe", kind, dst, None, keep)
            require(seen == want, f"probe {kind} to {dst}: expected {want!r}, got {seen!r}")
        time.sleep(.08)
        arrivals = sink.call("packets")[start:]
        if want:
            require(len(arrivals) >= 2 and set(arrivals) == {want}, "missing or incorrect wire source")
        else:
            require(not arrivals, "packet escaped despite missing client reply")

    from opaque_lab import exercise_opaque
    exercise_opaque(client, gw, sink)
    from origin_lab import exercise_channel
    exercise_channel(client, gw, sink)

    # A successful control rules out an unusable IPv6 fixture.
    both(SITE6, CLIENT6)
    for kind in (TCP, UDP):
        require(gw.call("probe", kind, SECOND, None, False) == ALT, "alternate uplink control failed")
    print("PASS IPv6 and alternate uplink reachable before applying the policy", flush=True)
    fence = Gateway(gw)
    fence.verify_and_open()
    both(SITE, A, keep=True)
    both(SITE, A, keep=True)
    both(SECOND, A)
    both(SITE6, "")
    print("PASS new and established TCP/UDP show A, IPv6 blocked", flush=True)

    # Same WAN, different destination policy. This rule actually handles fresh
    # flows, while the final egress classifier must still reject the rewrite.
    for dst in (SECOND, SITES):
        rule = f"POSTROUTING -o wan0 -s {CLIENT} -d {dst} -j SNAT --to-source {B}"
        gw.cmd("iptables -t nat -I " + rule)
        both(SECOND, "")
        counts = gw.cmd("iptables -t nat -nvxL POSTROUTING").splitlines()
        hits = [int(row.split()[0]) for row in counts if row.split() and row.split()[0].isdigit()]
        require(hits and hits[0] >= 2, "the alternate SNAT was not actually exercised")
        require(fence.revoked(), "single-site change did not latch the whole uplink")
        both(SITE, "", keep=True)
        both(THIRD, "")
        client.call("reset")
        gw.cmd("iptables -t nat -D " + rule)
        both(SITE, "")
        fence.close()
        fence.verify_and_open()
        both(SITE, A, keep=True)
    print("PASS split or blanket SNAT to B revokes all destinations including live A sessions", flush=True)

    # Inject a more specific path via the second uplink. It has working L2 and
    # L3 and would bypass the wan0 classifier without the FORWARD restriction.
    split = f"table 100 {SECOND}/32 via {BACK} dev wan1 onlink"
    gw.cmd("ip route add " + split)
    both(SECOND, "")
    gw.cmd("ip route del " + split)
    both(SECOND, A)
    print("PASS alternate uplink route denied, normal route works", flush=True)

    # Never flush conntrack. These are the same sockets used before the fault.
    both(SITE, A, keep=True)
    gw.cmd(f"ip addr del {A}/32 dev wan0")
    both(SITE, "", keep=True)
    both(SECOND, "")
    routes = json.loads(gw.cmd("ip -j -4 route show table all"))
    # Some kernels retain the preferred-source route. In that case only
    # the dedicated source check and its negative latch can prove closure.
    if any(str(r.get("table")) == "100" and r.get("dst") == SITES for r in routes):
        require(fence.revoked(), "loss not latched on surviving route")
    client.call("reset")
    print("PASS removal of A stops live conntrack flows and new TCP/UDP", flush=True)

    gw.cmd(f"ip addr add {A}/32 dev wan0")
    both(SECOND, "")
    fence.close()
    fence.verify_and_open()
    both(SITE, A)
    both(SECOND, A)
    both(SITE6, "")
    print("PASS address restoration alone stays closed, recheck restores A only", flush=True)

    # Grant once, then deliberately do nothing. No controller call or rule
    # replacement between a working flow and attempted data after expiry.
    fence.close()
    fence.verify_and_open(duration=3)
    both(SITE, A, keep=True)
    time.sleep(3.2)
    both(SITE, "", keep=True)
    both(SECOND, "")
    client.call("reset")
    fence.close()
    fence.verify_and_open()
    both(SECOND, A)
    print("PASS kernel expiry stops established and new packets without a watcher, fresh recheck restores service", flush=True)

    exercise_admission(fence, both)
    import dhcp_lab
    dhcp_lab.exercise(client, gw)
    from recovery_lab import exercise_recovery
    exercise_recovery(fence, client, sink)


def exercise_admission(fence, both):
    """Run the shared admission engine against this lab's two address-bound echo sockets."""
    import pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
    from netguard.admission import Admission, MAX_PROOF_NS, Path, Proof, Receipt, Stage, Transport

    now = time.monotonic_ns
    second = 1_000_000_000
    receivers = (("fixture-a", SITE), ("fixture-b", SECOND))
    pins = Transport("mac0", CLIENT, "lan0", "192.0.2.0/30", (LAN,), PORT, 502)
    current = Admission(Path("lab-boot", 1, "link-1", A, pins), confirmed=True, attached=True)

    def measure(previous, missing=False):
        fence.prepare()
        pending = previous.next_round(now())
        start = pending.started_ns
        # Only this local test adapter asserts enforcement and binds the trusted
        # fixture identities. The two observed addresses come from real TCP peers.
        replies = tuple(Receipt(pending.path, pending.round_id, name,
                                fence.node.call("probe", TCP, dst, A, False))
                        for name, dst in (receivers[:1] if missing else receivers))
        require(all(r.address == A for r in replies), "gateway echo failed")
        proof = Proof(pending.path, start, start + min(MAX_PROOF_NS, 7 * second),
                      True, replies, pending.round_id)
        return pending.receive(proof, now()), proof

    def install(decision):
        if decision.stage(now()) is not Stage.OPEN:
            return False
        cmd = fence.run
        require("-j LAB_FORWARD" not in cmd("iptables -S FORWARD"), "lab gate already open")
        deadline = decision.proof.expires_ns
        # Round down and reserve scheduling time. Forwarding stays blocked
        # until we know even a timeout starting at command completion fits.
        seconds = (deadline - now() - second // 4) // second
        if seconds < 1:
            return False
        cmd(f"nft add element ip ng_guest clients {{ {CLIENT} timeout {seconds}s }}")
        done = now()
        if done + seconds * second > deadline or decision.stage(done) is not Stage.OPEN:
            cmd("nft flush set ip ng_guest clients")
            return False
        cmd("iptables -A FORWARD -j LAB_FORWARD")
        return True

    fence.close()
    partial, _ = measure(current, missing=True)
    require(partial.stage(now()) is Stage.VERIFY and not install(partial), "partial proof admitted")
    both(SITE, "")

    admitted, old = measure(partial)
    require(install(admitted), "complete proof rejected")
    both(SITE, A)
    # Simulate a trusted link-change event while the old proof is still fresh.
    fence.close()
    changed = admitted.revoke(now(), identity="link-2", link=True, confirmed=True)
    replay = changed.receive(old, now())
    require(old.matches(admitted.path, now()) and replay.stage(now()) is Stage.VERIFY
            and not install(replay), "old link receipt reused or test missed its live window")
    both(SITE, "")

    fresh, proof = measure(replay)
    require(install(fresh), "fresh proof on replacement link rejected")
    both(SECOND, A)
    # Leave the forwarding chain in place. Only the kernel timer can close it.
    time.sleep(max(0, proof.expires_ns - now()) / second + .1)
    expired = fresh.receive(proof, now())
    require(expired.stage(now()) is Stage.VERIFY and not install(expired), "expired proof reopened")
    both(SECOND, "")
    fence.close()
    recovered, _ = measure(expired)
    require(install(recovered), "new round did not restore service")
    both(SITE, A)
    fence.close()
    print("PASS shared admission: partial, old-link and expired proofs denied, fresh pair restores TCP/UDP",
          flush=True)


def main():
    check_environment()
    if sys.argv[1:] == ["worker"]:
        worker()
        return
    require(os.getpid() == 1 and not sys.argv[1:], "requires a new private PID namespace")
    # Keep xtables locks local as well. unshare has made mount propagation private.
    require(run(["findmnt", "-n", "-o", "PROPAGATION", "--target", "/run"]).strip() == "private",
            "refusing shared mount propagation")
    run(["mount", "-t", "tmpfs", "-o", "nodev,noexec,nosuid", "tmpfs", "/run"])
    from pathlib import Path as LocalPath
    here = LocalPath(__file__).resolve().parent
    sys.path[:0] = [str(here.parents[1]), str(here)]
    import dhcp_lab
    dhcp_lab.exercise_cold()
    client, gw, sink = Node(), Node(), Node()
    topology(client, gw, sink)
    try:
        exercise(client, gw, sink)
    except Exception:
        for node in (client, gw, sink):
            for query in ("ip -6 route", "ip -4 route", "ip -s link show", "ip6tables -nvL FORWARD"):
                print(node.cmd(query), flush=True)
        raise
    # Exiting PID 1 also destroys all remaining child network namespaces.


if __name__ == "__main__":
    main()
