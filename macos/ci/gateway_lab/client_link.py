"""Non-loopback receipt checks inside client_fence's disposable macOS guest.

Only the owner of a fresh utun control socket configures its point-to-point
addresses. No forwarding, packet injection, default route or PF changes.
"""
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time


SOURCE = "192.0.2.41"
PEER = "192.0.2.42"

# Like the loopback controls, run after dropping to the actual child identity.
# Darwin netinet/in.h defines IP_BOUND_IF as 25. Pin both interface and source
# so an interface failure cannot reroute probes over the runner's uplink.
SENDER = """
import socket, sys
name, src, dst, port, mode = sys.argv[1:]
index = socket.if_nametoindex(name)
opt = getattr(socket, 'IP_BOUND_IF', 25)
peer = dst, int(port)
with socket.socket(socket.AF_INET, socket.SOCK_STREAM if mode == 'tcp' else socket.SOCK_DGRAM) as sock:
    sock.setsockopt(socket.IPPROTO_IP, opt, index)
    if index <= 0 or sock.getsockopt(socket.IPPROTO_IP, opt) != index:
        sys.exit(90)
    sock.bind((src, 0))
    sock.settimeout(.5)
    data = ('test-' + mode + '-' + port).encode('ascii')
    try:
        if mode == 'tcp':
            sock.connect(peer)
            sys.exit(92)  # No device answers a SYN on this point-to-point link.
        if mode == 'sendto':
            count = sock.sendto(data, peer)
        else:
            sock.connect(peer)
            count = sock.send(data)
        if count != len(data):
            sys.exit(93)
    except socket.timeout:
        sys.exit(10)
    except OSError:
        sys.exit(11)
"""


def _interface(dest):
    out = subprocess.run(["/sbin/route", "-n", "get", dest], check=True, timeout=3,
                         capture_output=True, text=True).stdout
    names = re.findall(r"^\s*interface:\s*(\w+)\s*$", out, re.M)
    if len(names) != 1:
        raise RuntimeError("ambiguous fixture route")
    return names[0]


def _observe(tun, receipts, duration):
    # The utun reader sees outbound packets independently of connect/send return
    # codes. Count every attempt, including late arrivals from earlier cases.
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        if not select.select([tun], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        packet = tun.recv(65535)
        if packet[:4] != struct.pack("!I", socket.AF_INET):
            continue
        ip = packet[4:]
        if ip[16:20] != socket.inet_aton(PEER):
            continue
        if ip[12:16] != socket.inet_aton(SOURCE) or ip[0] >> 4 != 4:
            raise RuntimeError("unexpected link sender")
        segment = ip[(ip[0] & 15) * 4:]
        port = struct.unpack("!H", segment[2:4])[0]
        if port not in receipts:
            raise RuntimeError("unexpected fixture traffic")
        mode, seen = receipts[port]
        if mode == "tcp":
            if ip[9] != socket.IPPROTO_TCP or len(segment) < 20 or segment[13] & 0x12 != 0x02:
                raise RuntimeError("expected initial SYN")
        elif ip[9] != socket.IPPROTO_UDP or segment[8:] != f"test-{mode}-{port}".encode("ascii"):
            raise RuntimeError("unexpected UDP data")
        receipts[port] = mode, seen + 1


def verify_link(user, pf, identity, command, gid):
    # Repeat all job, empty-home and identity guards before creating a device.
    from client_fence import GID, guest, require
    require(os.getuid() == os.geteuid() == 0 and sys.argv[1:] == ["--fixture"]
            and user == guest() and gid == GID and user.pw_gid != gid
            and pf.enabled() and pf.packet_count("ng_vm_gate") > 0
            and pf.packet_count("ng_vm_udp4") > 0 and pf.packet_count("ng_vm_tcp4") >= 0,
            "missing PF controls")
    default = _interface("default")
    require(_interface(PEER) == default and _interface(SOURCE) == default, "reserved fixture route")
    with socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL) as tun:
        tun.connect("com.apple.net.utun_control")
        name = tun.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).split(b"\0")[0].decode("ascii")
        require(re.fullmatch(r"utun[0-9]+", name) and name != default, "missing private utun")
        subprocess.run(["/sbin/ifconfig", name, "inet", SOURCE, PEER, "up"],
                       capture_output=True, check=True, timeout=3)
        require(_interface(PEER) == name and _interface("default") == default, "wrong test route")
        receipts, denied = {}, set()
        for mode in ("tcp", "udp", "sendto"):
            label = "ng_vm_tcp4" if mode == "tcp" else "ng_vm_udp4"
            for role in ("before", "selected", "after"):
                restricted = role == "selected"
                group = gid if restricted else user.pw_gid
                port = 52000 + len(receipts)
                receipts[port] = mode, 0
                if restricted:
                    denied.add(port)
                before = pf.packet_count(label)
                args = ["/usr/bin/python3", "-IB", "-c", SENDER, name, SOURCE, PEER, str(port), mode]
                rc = subprocess.run(command(user, group, args), env=dict(PATH="/usr/bin:/bin"),
                                    cwd="/tmp", timeout=6, **identity(user, group)).returncode
                _observe(tun, receipts, .25)
                hits = pf.packet_count(label) - before
                count = receipts[port][1]
                print("OBS private utun", mode, role, "rc", rc, "hits", hits, "frames", count, flush=True)
                if restricted:
                    require(rc in (0, 10, 11) and hits > 0 and count == 0, "missing PF denial or wire leak")
                else:
                    require(rc == (10 if mode == "tcp" else 0) and hits == 0 and count > 0,
                            "missing non-loopback positive control")
        _observe(tun, receipts, .5)
        require(all(not receipts[p][1] for p in denied), "late non-loopback delivery")
    # The original control socket was never inherited. Darwin destroys the
    # temporary device and its directly attached route when it is closed.
    deadline = time.monotonic() + 5
    while name in dict(socket.if_nameindex()).values() and time.monotonic() < deadline:
        time.sleep(.1)
    require(name not in dict(socket.if_nameindex()).values() and _interface(PEER) == default
            and _interface("default") == default, "temporary link cleanup")
    print("PASS private utun IPv4 TCP SYN, connected UDP and sendto: ordinary controls received, "
          "selected group denied with PF hits and zero frames, link closed", flush=True)
