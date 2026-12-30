"""Disposable macOS guest only. No accounts, proxy secrets or external peers.

Exercise a held UDP socket on an actual test utun. For established TCP the
receiver and sender are guest-only loopback aliases. The test first proves
production refuses local addresses, then models only the sender's interface
ownership and receiver's remoteness. Every socket,
packet filter rule, state query, pair removal and readback is real.
"""
from contextlib import ExitStack
import ctypes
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
import ssl
from concurrent.futures import ThreadPoolExecutor
import sys
import tempfile


def local_tls(sealed):
    """Only the test endpoint and its DNS name are mapped. No OS trust,
    credentials, DNS, proxy, public TLS endpoint or browser is involved."""
    with tempfile.TemporaryDirectory() as d, ThreadPoolExecutor(max_workers=1) as pool:
        from tls_fixture import pair
        server, client, FixtureContext = pair(d)
        with socket.socket() as local:
            local.settimeout(7)
            local.bind(("127.0.0.1", 0))
            local.listen(4)

            class LocalSocket(socket.socket):
                def connect(self, address):
                    assert address == ("127.0.0.1", 443)
                    return super().connect(local.getsockname())

                def getpeername(self):
                    assert super().getpeername() == local.getsockname()
                    return ("127.0.0.1", 443)

            def serve(reply):
                with local.accept()[0] as conn:
                    conn.settimeout(6)
                    try:
                        stream = server.wrap_socket(conn, server_side=True)
                    except ssl.SSLError:
                        assert reply is None
                        return
                    with stream:
                        data = b""
                        while b"\r\n\r\n" not in data:
                            part = stream.recv(2048)
                            assert part and len(data) < 2048
                            data += part
                        assert data == (b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: claude.ai\r\n"
                                        b"Accept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
                        stream.sendall(reply)

            body = b"h=fixture.invalid\nip=192.0.2.44\ntls=TLSv1.3\n"
            wire = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
            chunks = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n" % len(body) + body
            for reply, expected in ((wire, True), (chunks + b"\r\n0\r\n\r\n", True),
                                    (wire[:-1], False), (chunks, False), (None, False)):
                task = pool.submit(serve, reply)
                with LocalSocket() as raw:
                    raw.bind(("127.0.0.1", 0))
                    before = raw.getsockname()
                    try:
                        result = sealed._trace(raw, "127.0.0.1", client if reply is None else FixtureContext())
                    except ssl.SSLCertVerificationError:
                        assert reply is None
                    except sealed.Unverified:
                        assert not expected and reply is not None
                    else:
                        assert expected and result == "192.0.2.44"
                    assert raw.getsockname() == before
                task.result(7)
        print("PASS loopback TLS accepted fixed and chunked trace, rejected truncations and wrong name, no cookies")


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
    from netguard import config, flow_cut, held_sockets, paths, pfrules, probes, procs, sealed, util

    local_tls(sealed)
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

        # Reproduce a peer FIN with unread bytes on a stopped process. This
        # tests raw socket classification and the PF barrier separately. A
        # lo0 alias must never qualify as a TUN-owned source in production.
        with ExitStack() as half:
            listener = half.enter_context(socket.socket())
            listener.settimeout(2)
            listener.bind((local, 0))
            listener.listen()

            def connect_pair():
                sender = half.enter_context(socket.create_connection(
                    listener.getsockname(), timeout=2, source_address=(tcp_source, 0)))
                receiver = half.enter_context(listener.accept()[0])
                receiver.settimeout(1)
                return sender, receiver

            old, peer = connect_pair()
            key = (*old.getsockname(), *old.getpeername())
            fd = old.fileno()
            info = procs._libproc().proc_pidfdinfo
            info.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
            info.restype = ctypes.c_int

            def record(pid):
                data = ctypes.create_string_buffer(held_sockets.SOCKET_SIZE)
                assert info(pid, fd, held_sockets.PROC_PIDFDSOCKETINFO, data, len(data)) == len(data)
                return data.raw

            assert held_sockets.half_tuple(record(os.getpid())) is None
            peer.sendall(b"x" * 24)
            peer.shutdown(socket.SHUT_WR)
            until = time.monotonic() + 2
            while held_sockets.half_tuple(record(os.getpid())) != key:
                assert time.monotonic() < until, "libproc did not match the real half-closed endpoints"
                time.sleep(.01)
            old.sendall(b"B")
            assert peer.recv(1) == b"B", "FIN alone must not prevent a write"

            # Keep the child alive after its write so a teardown packet
            # cannot be mistaken for evidence of a rejected data packet.
            command = """
import os, signal, socket, sys
s = socket.socket(fileno=int(sys.argv[1]))
s.settimeout(2)
os.kill(os.getpid(), signal.SIGSTOP)
try:
    s.sendall(b"X")
except OSError:
    pass
os.write(1, b"W")
os.read(0, 1)
"""
            child = subprocess.Popen([sys.executable, "-IS", "-c", command, str(fd)],
                                     user=runner.pw_uid, group=runner.pw_gid, extra_groups=(),
                                     pass_fds=(fd,), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            half.enter_context(child.stdin)
            half.enter_context(child.stdout)

            def reap():
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=3)

            half.callback(reap)
            old.close()
            _, status = os.waitpid(child.pid, os.WUNTRACED)
            assert os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP
            raw = record(child.pid)
            assert struct.unpack_from("=I", raw, 208)[0] == 24
            assert held_sockets._active(raw) and held_sockets.half_tuple(raw) == key
            state = isolate(local)
            assert flow_cut.revoke(pf, cfg, state, read_only=True) == 0
            captured = probe.handoff_tcp(state)
            assert captured == [list(key)], "kernel TCP queue and libproc must identify the same socket"
            pf.load(pfrules.with_retired(base, captured))
            pf.drop_claude_table()
            rules = pf.anchor_rules()
            pfrules.verify_retired(rules, captured)
            assert pf.integrity(pfrules.fingerprint(rules), isolate=False)["complete"]
            assert held_sockets.half_tuple(record(child.pid)) == key
            count = pf.packet_count("ng_retired_0")
            child.send_signal(signal.SIGCONT)
            assert select.select([child.stdout], [], [], 3)[0] and child.stdout.read(1) == b"W"
            assert pf.packet_count("ng_retired_0") > count
            fresh, received = connect_pair()
            assert fresh.getsockname()[1] != key[1] and fresh.getpeername() == key[2:]
            fresh.sendall(b"N")
            assert received.recv(1) == b"N"
            try:
                assert peer.recv(1) == b"", "data reached the retired peer after CONT"
            except (socket.timeout, ConnectionResetError):
                pass
            controls()
            child.stdin.close()
            assert child.wait(timeout=3) == 0
        pf.load(base)
        print("PASS real CLOSE_WAIT write before hold, old write denied after CONT, fresh same-port TCP delivered")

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
