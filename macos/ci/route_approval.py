"""Real Darwin route notifications, kernel lease and loopback TCP in a fresh guest.

The service, exit samples and PF calls use test fixtures. No app, proxy,
external destination, system route command or pre-existing interface is used.
"""
import contextlib
import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time
import unittest
from unittest.mock import patch


ADDRESS = "198.51.100.203"
PEER = "198.51.100.204"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def hosted(observer=False):
    expected = dict(GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="macOS",
                    GITHUB_EVENT_NAME="push", GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222", SUDO_USER="runner")
    runner = pwd.getpwnam("runner").pw_uid if sys.platform == "darwin" else 0
    return (sys.platform == "darwin" and sys.flags.isolated and not sys.flags.optimize
            and runner > 0 and os.geteuid() == os.getuid() == (runner if observer else 0)
            and not Path("/Library/NetGuard").exists()
            and os.environ.get("GITHUB_RUN_ID", "").isdigit()
            and all(os.environ.get(k) == v for k, v in expected.items()))


def ordinary_observer(index):
    # Test whether an ordinary launcher can independently notice a change
    # even if the daemon has not yet returned from a blocking probe.
    os.write(1, b"S")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
    from flow_fixture import fixed_service
    from netguard import paths
    from netguard.launch_gate import Gate, Refused
    from netguard.route_events import RouteEvents, Session
    os.write(1, b"I")

    case = unittest.TestCase()
    with contextlib.ExitStack() as stack:
        stack.callback(case.doCleanups)
        svc, _, probes, now, *_ = fixed_service(case)
        os.write(1, b"F")
        probes.boot = int(now()) - 200_000_000
        probes.flclash_ports = lambda *_: [7890]
        root = Path(paths.STATE).parent
        svc.tick()
        require(svc.write_status()["egress_review"]["code"] == "observed", "no initial grant")
        os.write(1, b"A")

        def launch(code, routes):
            return Gate(code, root=root, owner=os.getuid(), clock=now, factory=lambda _: probes, routes=routes)

        listener = stack.enter_context(contextlib.closing(RouteEvents.open()))
        require(listener.stream and not listener.stream.getblocking(), "no ordinary route listener")
        sessions = [stack.enter_context(contextlib.closing(Session())) for _ in range(2)]
        desktop = launch(False, sessions[0])
        code = launch(True, sessions[1])
        snapshot = launch(True, None)  # Temporary fixture, never an installed root.
        with stream(code) as (relay, sender, sink):
            require(all(not session._listener.stream.get_inheritable() for session in sessions),
                    "route descriptor may be inherited")
            os.write(1, b"R")
            expect_address(listener.stream, index, timeout=12)
            # Neither the fixture's approval nor its two files have changed.
            snapshot.verify()
            require(relay.live(), "test expired while waiting")
            with case.assertRaisesRegex(Refused, "路由通知"):
                relay._forward(sender, b"B")
            require(sink.recv(1) == b"" and not relay.live(), "unprivileged relay forwarded after change")
            for gate in (desktop, code):
                with case.assertRaisesRegex(Refused, "路由通知"):
                    gate.verify()
            snapshot.verify()
        os.write(1, b"Y")


def wait_for_observer(proc):
    # Cold Python imports and the separate fixture writer precede the
    # network test. Never add their budget to a live relay or retry a veto.
    def expect(marker, stage, deadline):
        left = deadline - time.monotonic()
        require(left > 0 and select.select([proc.stdout], [], [], left)[0],
                "observer timeout during " + stage)
        actual = proc.stdout.read(1)
        require(actual == marker and proc.poll() is None, "observer failed during " + stage)
        require(time.monotonic() < deadline, "late observer during " + stage)

    start = time.monotonic()
    for marker, stage in ((b"S", "startup"), (b"I", "imports"), (b"F", "fixture"), (b"A", "initial pair")):
        expect(marker, stage, start + 10)
    ready = time.monotonic()
    expect(b"R", "route listener and TCP control", ready + 5)
    print("OBS ordinary observer setup ms", int(1000 * (ready - start)), flush=True)


@contextlib.contextmanager
def witness(index):
    user = pwd.getpwnam("runner")
    env = {k: os.environ[k] for k in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS", "GITHUB_RUN_ID",
                                      "GITHUB_EVENT_NAME", "GITHUB_REPOSITORY", "GITHUB_REF", "SUDO_USER")}
    env["PATH"] = "/usr/bin:/bin"
    proc = subprocess.Popen([sys.executable, "-ISB", str(Path(__file__).resolve()), "--observe", str(index)],
                            env=env, cwd="/", user=user.pw_uid, group=user.pw_gid, extra_groups=[],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            close_fds=True, bufsize=0)
    try:
        wait_for_observer(proc)
        yield
        require(proc.wait(timeout=4) == 0 and proc.stdout.read(2) == b"Y", "ordinary witness not confirmed")
        print("PASS ordinary Desktop and CLI gates vetoed the same private address event, TCP closed "
              "with no new bytes and unchanged fixture approvals", flush=True)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=3)
        proc.stdout.close()


def notify(observer, name, index):
    # Only the private point-to-point interface owned by this process.
    require(socket.if_nametoindex(name) == index, "fixture interface changed")
    result = subprocess.run(["/sbin/ifconfig", name, "inet", ADDRESS, PEER, "up"],
                            timeout=3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(result.returncode == 0, "private address not assigned")
    expect_address(observer, index, timeout=2)


def expect_address(observer, index, *, timeout):
    # An independent routing socket must see RTM_NEWADDR for this exact
    # interface and address. A background change cannot pass the control.
    deadline = time.monotonic() + timeout
    expected = socket.inet_aton(ADDRESS)
    while time.monotonic() < deadline:
        if not select.select([observer], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        data = observer.recv(65535)
        if len(data) >= 20:
            length, version, kind, link = struct.unpack_from("=HBB8xH", data)
            if (length, version, kind, link) == (len(data), 5, 12, index) and expected in data[20:]:
                return
    raise RuntimeError("missing independent address notification")


@contextlib.contextmanager
def stream(gate):
    from netguard.tunnel import Relay
    with contextlib.closing(Relay(gate)) as relay, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        with socket.create_connection(listener.getsockname(), timeout=2) as sender:
            with listener.accept()[0] as receiver, relay.track(sender):
                receiver.settimeout(2)
                relay.renew()
                sender.setblocking(False)
                relay._forward(sender, b"A")
                require(receiver.recv(1) == b"A", "missing initial TCP control")
                yield relay, sender, receiver


def exercise(case, tun):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
    from flow_fixture import fixed_service
    from netguard import paths, route_events, watch_lease
    from netguard.launch_gate import Gate, Refused

    tun.connect("com.apple.net.utun_control")
    name = tun.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).split(b"\0")[0].decode("ascii")
    require(re.fullmatch(r"utun[0-9]+", name), "missing private interface")
    index = socket.if_nametoindex(name)
    require(index > 0, "missing interface index")
    svc, fake, probe, clock, kills, _ = fixed_service(case, second_entry=True)
    probe.boot = int(clock()) - 200_000_000
    probe.flclash_ports = lambda *_: [7890]
    root = Path(paths.STATE).parent

    def gate(code):
        return Gate(code, root=root, owner=0, clock=clock, factory=lambda _: probe)

    def healthy():
        svc.tick()
        require(svc.write_status()["egress_review"]["code"] == "observed", "missing full pair")

    with contextlib.closing(route_events.RouteEvents.open()) as listener, \
            socket.socket(socket.AF_ROUTE, socket.SOCK_RAW, 0) as observer:
        observer.setblocking(False)
        require(listener.stream and not listener.stream.getblocking(), "route listener missing")
        svc._route_events = listener
        healthy()
        original = svc._watch_stamp
        expected_rules = fake.anchor_text
        earlier = gate(False)
        saved = [Path(path).read_bytes() for path in (paths.STATE, paths.STATUS)]

        def first(*args, **kwargs):
            require(watch_lease.active(root, 0, original), "initial lease not live")
            listener.next_allowed = time.monotonic() + 3
            notify(observer, name, index)
            return probe.egress_ip

        def second(*args, **kwargs):
            require(time.monotonic() < listener.next_allowed, "event missed coalescing interval")
            require(not watch_lease.active(root, 0, original), "event still authorized")
            require(saved == [Path(path).read_bytes() for path in (paths.STATE, paths.STATUS)],
                    "publication changed before veto")
            with case.assertRaises(Refused):
                gate(False)
            return probe.claude_ip

        with witness(index), stream(gate(True)) as (old, source, sink):
            with patch.object(probe, "egress", side_effect=first) as a, \
                    patch.object(probe, "claude_egress", side_effect=second) as b:
                svc.tick()
                a.assert_called_once()
                b.assert_called_once()
            require(svc.write_status()["egress_review"]["code"] == "unavailable", "pair not vetoed")
            require(listener.stream and svc.fixture_writer.poll() is None, "writer or observer exited")
            # Exercise a second, full positive observation. The old relay
            # deliberately received no callback during the invalid period.
            healthy()
            require(original != svc._watch_stamp and old.live(), "wrong lease or incidental timeout")
            with case.assertRaises(Refused):
                earlier.verify()
            with case.assertRaises(Refused):
                old._forward(source, b"B")
            require(sink.recv(1) == b"" and not old.live(), "old socket forwarded after recovery")
        with stream(gate(True)):
            gate(False).verify()
        require(not kills and expected_rules == fake.anchor_text, "unexpected baseline change")
        print("PASS real RTM_NEWADDR during paired samples, stale display refused before second probe, "
              "no late TCP after recovery and fresh TCP accepted. Synthetic exits and firewall.", flush=True)


if __name__ == "__main__":
    passive = len(sys.argv) == 3 and sys.argv[1] == "--observe" and sys.argv[2].isdigit()
    if (len(sys.argv) != 1 and not passive) or not hosted(passive):
        raise SystemExit(2)
    if passive:
        ordinary_observer(int(sys.argv[2]))
        raise SystemExit(0)

    def timeout(*_):
        raise RuntimeError("route fixture deadline")

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(30)
    test = unittest.TestCase()
    try:
        with socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL) as private:
            exercise(test, private)
    finally:
        signal.alarm(0)
        test.doCleanups()
