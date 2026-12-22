"""GitHub-hosted macOS guest only, called from integration.sh's real PF matrix."""
import os
import re
import signal
import socket
import subprocess
import sys
import time


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def wait_for_payload(tun, payload, expected):
    until = time.monotonic() + (1 if expected else .25)
    got = False
    while time.monotonic() < until:
        tun.settimeout(max(.01, until - time.monotonic()))
        try:
            if tun.recv(8192).endswith(payload):
                got = True
                break
        except socket.timeout:
            break
    require(got == expected, "unexpected utun datagram result")


def check_dhcp(applied, interface, server):
    """Check the kernel's expanded client rules without ever sending a DHCP packet."""
    local = "(" + interface + ")"
    expected = [("0.0.0.0", "255.255.255.255", "ng_link_dhcp"),
                (local, "255.255.255.255", "ng_link_dhcp"),
                (local, server, "ng_link_renew")]
    actual = []
    for row in applied.splitlines():
        if 'label "ng_link_' not in row:
            continue
        # pfctl may print service names instead of port numbers.
        match = re.fullmatch(
            r'pass out on ' + re.escape(interface) + r' inet proto udp '
            r'from (\S+) port = (?:68|bootpc) to (\S+) port = (?:67|bootps) '
            r'no state label "(ng_link_\w+)"', " ".join(row.split()))
        if not match:
            # Only the runner's fixture grammar is useful here. Never log
            # unrelated rules or interface addresses on the public workflow.
            tokens = {"pass", "out", "on", "inet", "proto", "udp", "from", "to", "port", "=",
                      "no", "state", "label", "quick", "68", "67", "bootpc", "bootps", "any",
                      "0.0.0.0", "255.255.255.255", local, interface, server,
                      '"ng_link_dhcp"', '"ng_link_renew"'}
            raise RuntimeError("unexpected DHCP rule scope: " + " ".join(
                token if token in tokens else "?" for token in row.split()))
        actual.append(match.groups())
    require(sorted(actual) == sorted(expected), "wrong DHCP source, destination or rule count")


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("GITHUB_RUN_ID")
            and os.geteuid() == 0 and not os.path.exists("/Library/NetGuard/strict.target"),
            "Only for a disposable macOS runner")
    sys.path.insert(0, "/Library/NetGuard/lib")
    from netguard import config, pfrules, util
    from netguard.admission import Admission, Path, Proof, Receipt, Transport
    from netguard.auto_gate import AutoGate

    runner, gid = os.environ["SUDO_USER"], int(sys.argv[1])
    require(gid > 0 and runner != "root", "missing fixture identity")
    cfg = config.validate({})
    peer, other = cfg["bypass_probe_targets"]
    route = subprocess.check_output(["/sbin/route", "-n", "get", peer], text=True, timeout=3)
    interfaces = re.findall(r"^\s*interface: ((?:en|bridge)[0-9]+)\s*$", route, re.M)
    require(len(interfaces) == 1, "missing guest physical interface")
    interface = interfaces[0]
    source = subprocess.check_output(["/usr/sbin/ipconfig", "getifaddr", interface],
                                     text=True, timeout=3).strip()
    pf = pfrules.PF()
    require(pf.enabled() and 'label "ng_direct"' in pf.anchor_rules(),
            "integration matrix not active")
    require(not pf.foreign_permits(strict=True), "guest inbound or outbound permits conflict")
    # The single-use control socket owns and removes only its own point-to-point
    # test interface, with no changes to the default route, DHCP or DNS.
    with socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL) as tun:
        # CPython resolves a lone name to (numeric_control_id, 0). Tuple
        # form is numeric-only on the guest system Python.
        tun.connect("com.apple.net.utun_control")
        name = tun.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).split(b"\0")[0].decode("ascii")
        require(name.startswith("utun") and name[4:].isdigit(), "missing utun")
        subprocess.run(["/sbin/ifconfig", name, "inet", "198.18.0.1", "198.18.0.2", "up"],
                       check=True, timeout=3)
        active = {"mode": "active", "tun": name, "peer_ips": [peer], "peer_port": 443,
                  "interface": interface, "source_ip": source}
        closed = {"mode": "blocked"}
        # Return control to integration.sh's cleanup on errors, including timeout.
        def deadline(*_):
            raise RuntimeError("strict matrix timeout")

        def install(spec):
            pf.load(pfrules.render(cfg, 0, gid, strict=spec))
            fp = pfrules.fingerprint(pf.anchor_rules())
            require(pf.integrity(fp, strict=spec)["complete"], "strict markers did not survive PF readback")

        def blocked(label, fn):
            before = pf.packet_count("ng_block_all")
            try:
                fn()
            except OSError:
                pass  # UDP/TCP may report success to the sender while blocked.
            require(pf.packet_count("ng_block_all") > before, label + " did not hit the deny rule")

        def assert_refused(identity, addr, port):
            cmd = ["/usr/bin/sudo", "-n", "-u", runner, "/tmp/ngci/prober" + identity,
                   addr, str(port), "1000"]
            r = subprocess.run(cmd, capture_output=True, timeout=3, text=True)
            require(r.returncode == 1 and r.stdout.startswith("FAIL "), "expected a denied connection")

        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(37)
        # Same uid/gid as the fixture's setuid core, only in this child process.
        os.setgid(gid)
        with util.StateLock(timeout=3):
            try:
                pf.load(pfrules.render(cfg, 0, gid))
                with socket.create_connection((peer, 443), timeout=3) as tcp, \
                        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    require(tcp.getsockname()[0] == source, "unexpected guest route source")
                    udp.connect((peer, 53))
                    udp.send(b"ng")
                    raw = pf._pf("-s", "states").stdout
                    for proto, sock in [("tcp", tcp), ("udp", udp)]:
                        src = "%s:%s" % sock.getsockname()
                        require(any(proto in row.split() and src in row and peer in row
                                    for row in raw.splitlines()), "missing baseline " + proto + " PF state")
                    install(closed)
                    require(pf.revoke_strict_states() > 0, "old TCP/UDP states not revoked")
                    blocked("existing UDP", lambda: udp.send(b"ng"))
                    blocked("existing TCP", lambda: tcp.send(b"ng"))
                    print("PASS strict closed: pre-existing TCP and UDP states removed, packets denied")
                # Synthetic proof, real PF/utun, no global route or lease changes.
                # Verify that the independent bootstrap cannot carry ordinary
                # application traffic before admission or after a path switch.
                pins = Transport(interface, source, name, cfg["tun_v4"], (peer,), 443, gid, "192.0.2.1")
                current = Path("guest", 1, "test-link", "203.0.113.8", pins)
                def candidate(a, instant):
                    text = pfrules.candidate_rules(
                        cfg, a, instant, interface=interface, helper_gid=gid,
                        transport=dict(active, path=a.path),
                        lease=dict(path=a.path, server="192.0.2.1", deadline_ns=100))
                    pf.load(text)
                    applied = pf.anchor_rules()
                    require("ng_link_dhcp" in applied and "ng_link_renew" in applied
                            and "ng_block_all" in applied, "missing bootstrap guards")
                    return applied

                link = Admission(current, confirmed=True)
                require("ng_strict_peer" not in candidate(link, 1), "link-only allowed the upstream")
                blocked("ordinary before lease", lambda: assert_refused("", peer, 443))
                checking = link.revoke(2, link=True, confirmed=True)
                require("ng_strict_tun" not in candidate(checking, 2), "probe stage allowed business")
                blocked("ordinary during probe", lambda: assert_refused("", peer, 443))
                with socket.create_connection((peer, 443), timeout=3) as reconnect:
                    require(reconnect.getsockname()[0] == source, "isolated reconnect failed")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as app:
                    app.connect(("198.18.0.2", 51234))
                    def business(data, passes):
                        if passes:
                            app.send(data)
                        else:
                            blocked("lease boundary", lambda: app.send(data))
                        wait_for_payload(tun, data, passes)
                    business(b"before-proof", False)
                    receipts = tuple(Receipt(checking.path, checking.round_id, receiver, current.target)
                                     for receiver in ("fixture-a", "fixture-b"))
                    proof = Proof(checking.path, 3, 8, True, receipts, checking.round_id)
                    admitted = checking.receive(proof, 3)
                    require("ng_strict_tun" in candidate(admitted, 4), "new grant unavailable")
                    business(b"valid-lease", True)
                    # Explicit re-render simulates expiry. PF itself has no lease timer.
                    require("ng_strict_tun" not in candidate(admitted, 8), "expired grant re-used")
                    business(b"expired-lease", False)
                    changed = admitted.revoke(9, identity="new", link=True, confirmed=True)
                    require("ng_strict_tun" not in candidate(changed.receive(proof, 9), 9), "late result")
                    business(b"after-switch", False)

                    # A new synthetic session starts without a grant. Keep the
                    # same connected socket across both faults and recoveries.
                    # Only the receipts and time are synthetic. Each completed
                    # round is explicitly installed in the guest's PF anchor.
                    gate = AutoGate(checking)
                    target = current.target
                    rounds = (("initial-A", target, False), ("confirmed-A", target, True),
                              ("changed-B", "203.0.113.9", False),
                              ("return-A", target, False), ("restored-A", target, True),
                              ("missing", None, False),
                              ("retry-A", target, False), ("recovered-A", target, True))
                    for index, (label, address, passes) in enumerate(rounds):
                        n = 12 + 4 * index
                        gate = gate.begin(n)
                        a = gate.admission
                        result = None
                        if address is not None:
                            receipts = tuple(Receipt(a.path, a.round_id, receiver, address)
                                             for receiver in ("fixture-a", "fixture-b"))
                            result = Proof(a.path, n, n + 100, True, receipts, a.round_id)
                        gate = gate.finish(result, n + 1)
                        require(gate.admission.path.target == target, label + " changed the target")
                        applied = candidate(gate.admission, n + 1)
                        check_dhcp(applied, interface, pins.dhcp_server)
                        require(("ng_strict_tun" in applied) == passes, label + " incorrect business rule")
                        business(("auto-" + label).encode("ascii"), passes)
                        if passes:
                            require(pf.packet_count("ng_strict_tun") > 0, label + " missed utun pass")
                        blocked(label + " ordinary physical", lambda: assert_refused("", peer, 443))
                        before = pf.packet_count("ng_strict_peer")
                        with socket.create_connection((peer, 443), timeout=1) as helper:
                            require(helper.getsockname()[0] == source and pf.packet_count("ng_strict_peer") > before,
                                    label + " lost pinned helper")
                    print("PASS synthetic A/B and missing proof: real utun held socket stops twice, "
                          "two A rounds restore each time; DHCP rules, pinned helper, ordinary deny checked each round")
                print("PASS staged reconnect: link rules loaded, helper only, real utun opened after proof, held socket revoked")
                install(dict(active, source_ip="192.0.2.123"))
                blocked("wrong physical source", lambda: assert_refused("-core", peer, 443))
                install(active)
                before = pf.packet_count("ng_strict_peer")
                with socket.create_connection((peer, 443), timeout=3) as tcp, \
                        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    require(tcp.getsockname()[0] == source, "pinned source changed")
                    require(pf.packet_count("ng_strict_peer") > before, "pinned peer not reached")
                    # A TCP handshake must work without a persistent PF state.
                    src = "%s:%s" % tcp.getsockname()
                    require(not any(src in row and peer in row for row in pf._pf("-s", "states").stdout.splitlines()),
                            "active peer created persistent TCP state")
                    blocked("ordinary user", lambda: assert_refused("", peer, 443))
                    blocked("unapproved peer", lambda: assert_refused("-core", other, 443))
                    blocked("unapproved port", lambda: assert_refused("-core", peer, 80))
                    blocked("core DNS", lambda: udp.sendto(b"ng", (peer, 53)))
                    udp.connect(("198.18.0.2", 51234))
                    udp.send(b"strict-active")
                    wait_for_payload(tun, b"strict-active", True)
                    require(pf.packet_count("ng_strict_tun") > 0, "TUN pass rule did not match")
                    print("PASS strict active: pinned physical core TCP and real utun only; denied source, user, peer, port and DNS")
                    install(closed)
                    # Prove the original open sockets are blocked even before
                    # cleanup, because both strict permit rules are stateless.
                    blocked("held peer", lambda: tcp.send(b"ng"))
                    blocked("held utun", lambda: udp.send(b"strict-closed"))
                    wait_for_payload(tun, b"strict-closed", False)
                    blocked("new peer", lambda: assert_refused("-core", peer, 443))
                    pf.revoke_strict_states()
                    print("PASS strict active to closed: held peer and actual utun socket no longer pass")
            finally:
                signal.alarm(0)
                # The shell test removes its own matrix anchor immediately next.
                # No strict rule or temporary interface survives a failed case.
                pf.flush()


if __name__ == "__main__":
    main()
