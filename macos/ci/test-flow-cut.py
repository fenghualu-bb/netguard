"""Disposable macOS guest only. No accounts, proxy secrets or external peers.

Exercise a held UDP socket on an actual test utun. For established TCP the
receiver and sender are guest-only loopback aliases. The test first proves
production refuses local addresses, then models only the sender's interface
ownership and receiver's remoteness. Every socket,
packet filter rule, state query, pair removal and readback is real.
"""
from contextlib import ExitStack
import os
from pathlib import Path
import pwd
import re
import signal
import select
import struct
import time
import socket
import subprocess
import sys
import tempfile


def main():
    if not (__debug__ and sys.platform == "darwin" and os.geteuid() == 0
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("GITHUB_RUN_ID")
            and not os.path.lexists("/Library/NetGuard")
            and not os.path.lexists("/Library/LaunchDaemons/com.netguard.daemon.plist")
            and not os.path.lexists("/Applications/NetGuard.app")):
        raise SystemExit("Only for an empty disposable macOS integration guest")
    runner = pwd.getpwnam(os.environ["SUDO_USER"])
    assert runner.pw_name == "runner" and runner.pw_uid and runner.pw_gid
    src = Path(__file__).resolve().parents[1]
    assert src == Path(os.environ["GITHUB_WORKSPACE"]).resolve() / "macos"
    sys.path.insert(0, str(src))
    sys.path.insert(0, str(src / "ci"))
    from strict_pf import wait_for_payload
    from netguard import config, flow_cut, paths, pfrules, probes, sealed, util

    pf = pfrules.PF()
    cfg = config.validate({})
    probe = probes.Probes(cfg)
    assert not pf.anchor_rules().strip()

    def baseline():
        return pf.main_rules(), pf.enabled(), Path("/etc/hosts").read_bytes(), Path("/etc/pf.conf").read_bytes()

    def deadline(*_):
        raise RuntimeError("flow cut guest timeout")

    original = baseline()
    source, target, local = "198.18.0.1", "198.18.0.2", "198.18.0.73"
    other_source, other_target = "198.18.1.1", "198.18.1.2"
    tcp_source = "198.18.0.72"
    assigned = {a for row in probe.interfaces().values() for a in row["inet"]}
    assert assigned.isdisjoint({source, target, local, other_source, other_target, tcp_source})
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(util.StateLock(path=str(Path(tmp) / "scope.lock"), timeout=3))
        paths.STATE = str(Path(tmp) / "fixture.json")
        subprocess.run(["/usr/bin/clang", "-x", "c", "-fsyntax-only", "-"],
                       input=b'#include <netinet/in.h>\n_Static_assert(IP_BOUND_IF == 25, "IP_BOUND_IF");',
                       check=True, timeout=10)

        def utun(src_ip, dst_ip):
            sock = stack.enter_context(socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL))
            sock.connect("com.apple.net.utun_control")
            name = sock.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).split(b"\0")[0].decode("ascii")
            assert re.fullmatch(r"utun[0-9]+", name)
            subprocess.run([paths.IFCONFIG, name, "inet", src_ip, dst_ip, "up"], check=True, timeout=3)
            assert probe.route_interface(dst_ip) == name
            return name, sock

        tun, wire = utun(source, target)
        _, unrelated = utun(other_source, other_target)
        binding = probe.tun_binding(tun)
        assert binding
        for address in (local, tcp_source):
            subprocess.run([paths.IFCONFIG, "lo0", "alias", address + "/32"], check=True, timeout=3)
            stack.callback(subprocess.run, [paths.IFCONFIG, "lo0", "-alias", address], check=True, timeout=3)
            assert address in probe.interfaces()["lo0"]["inet"]
            assert probe.route_interface(address) == "lo0"

        def datagram(src_ip, dst_ip):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((src_ip, 0))
            sock.connect((dst_ip, 49542))
            return sock

        def stream(src_ip, dst_ip):
            listener = stack.enter_context(socket.socket())
            listener.settimeout(2)
            listener.bind((dst_ip, 0))
            listener.listen()
            client = stack.enter_context(socket.create_connection(listener.getsockname(), timeout=2,
                                                                   source_address=(src_ip, 0)))
            server = stack.enter_context(listener.accept()[0])
            server.settimeout(.5)
            return client, server

        def states():
            pairs, uncertain = pfrules._state_pairs(pf._pf("-s", "states").stdout)
            assert not uncertain
            return pairs

        def isolate(address):
            pf.load(pfrules.render(cfg, 0, runner.pw_gid, isolate=True))
            pf.set_claude_table([address])
            fp = pfrules.fingerprint(pf.anchor_rules())
            assert pf.integrity(fp, isolate=True, addresses=[address])["complete"]
            return dict(killswitch=True, claude_block=True, direct=False, iso_unverified=False,
                        iso_identity="guest", iso_tun=tun, iso_binding=binding, rules_fp=fp,
                        iso_addresses=[address])

        def blocked(send):
            before = pf.packet_count("ng_claude")
            try:
                send()
            except OSError:
                pass
            assert pf.packet_count("ng_claude") > before

        token = pf.acquire_token(None)
        stack.callback(pf.release_token, token)
        stack.callback(pf.drop_claude_table)
        stack.callback(pf.flush)
        stack.callback(signal.alarm, 0)
        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(50)
        base = pfrules.render(cfg, 0, runner.pw_gid)
        pf.load(base)
        udp = datagram(source, target)
        ordinary = datagram(other_source, other_target)
        loop, relay = stream("127.0.0.1", "127.0.0.1")

        def controls():
            ordinary.send(b"unrelated")
            wait_for_payload(unrelated, b"unrelated", True)
            loop.sendall(b"L")
            assert relay.recv(1) == b"L"

        controls()
        udp.send(b"before")
        wait_for_payload(wire, b"before", True)
        state = isolate(target)
        assert {(source, target), (other_source, other_target)} <= states()
        assert flow_cut.revoke(pf, cfg, state) == 1
        assert (source, target) not in states() and (other_source, other_target) in states()
        blocked(lambda: udp.send(b"blocked"))
        wait_for_payload(wire, b"blocked", False)
        controls()

        # A real root-owned second socket with the same source and destination
        # must fail while only the exact TUN check reaches the test utun.
        state["core_gid"] = runner.pw_gid

        def attempt(stream, expected):
            stream.setblocking(False)
            port = stream.getsockname()[1]
            stream.connect_ex((target, 443))
            until = time.monotonic() + .45
            while time.monotonic() < until and select.select([wire], [], [], max(0, until - time.monotonic()))[0]:
                frame = wire.recv(65536)[4:]
                if len(frame) >= 40 and frame[0] >> 4 == 4 and frame[9] == 6:
                    offset = (frame[0] & 15) * 4
                    if (struct.unpack_from("!HH", frame, offset) == (port, 443)
                            and frame[12:20] == socket.inet_aton(source) + socket.inet_aton(target)):
                        assert expected, "an unapproved TCP connection passed isolation"
                        return
            assert not expected, "the isolated exact-tuple TUN check did not reach the guest wire"

        def blocked_peer():
            with socket.socket() as other:
                other.bind((source, 0))
                attempt(other, False)

        for interrupt in (False, True):
            try:
                with sealed.channel(pf, cfg, state, probe, target, lambda: True) as only:
                    assert 'label "ng_claude"' in pf.anchor_rules() and pf.table_addresses() == [target]
                    blocked_peer()
                    attempt(only, True)
                    assert (source, target) not in states()
                    controls()
                    if interrupt:
                        raise InterruptedError("intentional cancellation")
            except InterruptedError:
                assert interrupt
            assert pf.integrity(state["rules_fp"], isolate=True, addresses=[target])["complete"]
            assert sealed.LABEL not in pf.anchor_rules()
            blocked_peer()
            controls()
        print("PASS sealed check SYN reached utun, independent TCP refused, cancellation restored exact PF")

        pf.load(base)
        pf.drop_claude_table()
        udp.send(b"restored")
        wait_for_payload(wire, b"restored", True)
        print("PASS held UDP revoked on utun, control state and loopback survived, restored after reopen")

        # Seed a real TCP state for the guest-only listener. Production's
        # loopback pass is stateless, so only this single test pair opts in.
        # A utun P2P source owns a route to its peer, not necessarily
        # a loopback route to itself for the listener's SYN/ACK. Complete
        # the ordinary handshake entirely on lo0 before seeding the state.
        tcp, receiver = stream(tcp_source, local)
        assert tcp.getsockname()[0] == tcp_source and receiver.getsockname()[0] == local
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tcp.sendall(b"H")
        assert receiver.recv(1) == b"H"
        fixture = ('pass out quick on lo0 inet proto tcp from %s to %s flags any keep state\n'
                   % (tcp_source, local))
        pf.load(fixture + base)
        tcp.sendall(b"T")
        assert receiver.recv(1) == b"T"
        assert (tcp_source, local) in states()
        state = isolate(local)
        assert (tcp_source, local) in states()
        try:
            flow_cut.revoke(pf, cfg, state)
        except pfrules.PFError:
            assert (tcp_source, local) in states()
        else:
            raise AssertionError("local listener was not spared")
        print("PASS production spared a local address even when the test table included it")

        def remote_alias(args, **kwargs):
            result = util.run(args, **kwargs)
            if args == [paths.IFCONFIG, "-a"]:
                before = result.stdout
                result.stdout = "".join(
                    line.replace("inet " + source + " ", "inet " + tcp_source + " ")
                    for line in before.splitlines(True)
                    if line.split()[:2] not in (["inet", local], ["inet", tcp_source]))
                projected = probes.parse_ifconfig(result.stdout)
                assert projected[tun]["inet"] == [tcp_source]
                assert not set(projected["lo0"]["inet"]) & {local, tcp_source}
            return result

        state["iso_binding"] = probes.Probes(cfg, runner=remote_alias).tun_binding(tun)
        assert state["iso_binding"] and state["iso_binding"] != binding
        assert flow_cut.revoke(pfrules.PF(remote_alias), cfg, state) == 1
        assert (tcp_source, local) not in states()
        assert (source, target) in states()
        udp.send(b"still-unrelated")
        wait_for_payload(wire, b"still-unrelated", True)
        blocked(lambda: tcp.sendall(b"X"))
        try:
            assert receiver.recv(1) == b""
        except (socket.timeout, ConnectionResetError):
            pass
        controls()
        print("PASS established TCP stopped at the receiver, synthetic remote alias, real PF and sockets")
    assert not pf.anchor_rules().strip() and baseline() == original
    print("PASS main rules, enabled state, hosts and PF configuration unchanged")


if __name__ == "__main__":
    main()
