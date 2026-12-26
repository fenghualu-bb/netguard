"""Disposable macOS guest only. No accounts, proxy secrets or external peers.

Exercise a held UDP socket on an actual test utun. For established TCP the
receiver must be a local listener. The test first proves production refuses
that local alias, then models only its ownership as remote. Every socket,
packet filter rule, state query, pair removal and readback is real.
"""
from contextlib import ExitStack
import os
from pathlib import Path
import pwd
import re
import signal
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
    from netguard import config, flow_cut, paths, pfrules, probes, util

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
    assigned = {a for row in probe.interfaces().values() for a in row["inet"]}
    assert assigned.isdisjoint({source, target, local, other_source, other_target})
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(util.StateLock(path=str(Path(tmp) / "scope.lock"), timeout=3))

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
        subprocess.run([paths.IFCONFIG, "lo0", "alias", local + "/32"], check=True, timeout=3)
        stack.callback(subprocess.run, [paths.IFCONFIG, "lo0", "-alias", local], check=True, timeout=3)
        assert local in probe.interfaces()["lo0"]["inet"]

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
        signal.alarm(25)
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
        pf.load(base)
        pf.drop_claude_table()
        udp.send(b"restored")
        wait_for_payload(wire, b"restored", True)
        print("PASS held UDP revoked on utun, control state and loopback survived, restored after reopen")

        # Seed a real TCP state for the guest-only listener. Production's
        # loopback pass is stateless, so only this single test pair opts in.
        fixture = ('pass out quick on lo0 inet proto tcp from %s to %s flags any keep state\n'
                   % (source, local))
        pf.load(fixture + base)
        tcp, receiver = stream(source, local)
        tcp.sendall(b"T")
        assert receiver.recv(1) == b"T"
        state = isolate(local)
        assert (source, local) in states()
        try:
            flow_cut.revoke(pf, cfg, state)
        except pfrules.PFError:
            assert (source, local) in states()
        else:
            raise AssertionError("local listener was not spared")
        print("PASS production spared a local address even when the test table included it")

        def remote_alias(args, **kwargs):
            result = util.run(args, **kwargs)
            if args == [paths.IFCONFIG, "-a"]:
                before = result.stdout
                result.stdout = "".join(line for line in before.splitlines(True)
                                        if line.split()[:2] != ["inet", local])
                assert before != result.stdout
            return result

        assert flow_cut.revoke(pfrules.PF(remote_alias), cfg, state) == 1
        assert (source, local) not in states()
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
