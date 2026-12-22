"""Pass a real serialized service snapshot to Swift, without loading pf or an extension."""
import hashlib
import ipaddress
import os
from pathlib import Path
import select
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import config, paths, strict, util, watch_lease


WRITER = """
import sys
sys.path.insert(0, sys.argv[1])
from netguard import watch_lease
with watch_lease.owner(sys.argv[2]) as replace:
    while True:
        key = sys.stdin.buffer.read(1)
        if not key:
            break
        if key not in (b'R', b'D'):
            raise SystemExit(91)
        stamp = replace(key == b'R')
        if bool(stamp) != (key == b'R'):
            raise SystemExit(92)
        print(stamp or 'D', flush=True)
"""


def fixture_writer(case, service):
    """A separate file-lock owner. No privileged operation, network or daemon."""
    root = Path(paths.STATE).parent.resolve()
    case.assertNotEqual(root, Path("/Library/NetGuard"))
    case.assertEqual(root, Path(paths.CONFIG).parent.resolve())
    case.assertEqual(root.stat().st_uid, os.getuid())
    case.assertFalse(root.stat().st_mode & 0o077)
    writer = subprocess.Popen([sys.executable, "-ISB", "-c", WRITER,
                               str(Path(__file__).resolve().parents[1]), str(root)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              close_fds=True, env={"PATH": "/usr/bin:/bin"})

    def cleanup():
        writer.stdin.close()
        try:
            writer.wait(timeout=3)
        except subprocess.TimeoutExpired:
            writer.kill()
            writer.wait(timeout=3)
        finally:
            writer.stdout.close()

    case.addCleanup(cleanup)

    def replace(acquire=True):
        if writer.poll() is not None:
            return None
        writer.stdin.write(b"R" if acquire else b"D")
        writer.stdin.flush()
        case.assertTrue(select.select([writer.stdout], [], [], 5)[0])
        stamp = writer.stdout.readline(100).decode("ascii").strip()
        if not acquire:
            case.assertEqual(stamp, "D")
            return None
        case.assertTrue(stamp.startswith(str(writer.pid) + ":"))
        return stamp

    service._approval = watch_lease.Approval(replace, monotonic=service.clock)
    service.fixture_writer = writer
    return writer


def fixed_service(case, *, second_entry=False, supervised=False):
    """A synthetic registration with real file digests, grant and review."""
    address = "203.0.113.10"
    entries = [address, "203.0.113.11"] if second_entry else [address]
    fixtures = make_service(case, whitelist=entries, require_claudeguard=False,
                            exit_check="both", proxy_down="block", claude_cleanup="off")
    svc = fixtures[0]
    root = Path(paths.STATE).parent
    case.assertNotEqual(root.resolve(), Path("/Library/NetGuard"))
    config.save(svc.cfg)
    svc.reload_config()
    svc.enable(out=lambda *_: None)
    digest = hashlib.sha256(address.encode("ascii")).hexdigest()
    for name in ("strict.bound", "strict.target"):
        util.write_text(str(root / name), digest + "\n", mode=0o600)

    class FixtureAddress(ipaddress.IPv4Address):
        @property
        def is_global(self):
            return str(self) == address

    def synthetic_address(operation):
        def run(*args, **kwargs):
            case.assertEqual(Path(paths.STATE).parent, root)
            # Only publication and checked release in this temporary service
            # may classify the documentation IP as global. The files, matching,
            # release gate, grant and readers are real.
            with patch.object(strict, "ipaddress", SimpleNamespace(IPv4Address=FixtureAddress)):
                return operation(*args, **kwargs)
        return run

    svc._publish = synthetic_address(svc._publish)
    svc._release_checked = synthetic_address(svc._release_checked)
    fixture_writer(case, svc)
    if supervised:
        synthetic_address(strict.enroll)(svc, digest)
        svc._approval.monitor_clients()
    return fixtures


def admission_steps(case):
    """One temporary daemon fixture, including replacement across a live session."""
    import struct
    from unittest.mock import Mock
    from netguard.launch_gate import Gate, Refused
    from netguard.route_events import RouteEvents, REOPEN_AFTER

    svc, _, probes, clock, *_ = fixed_service(case, second_entry=True)
    root = Path(paths.STATE).parent
    probes.boot = int(clock()) - 200_000_000
    probes.flclash_ports = lambda *_: [7890]

    def launch():
        return Gate(False, root=root, owner=os.getuid(), clock=clock, factory=lambda _: probes)

    def review(expected):
        status = svc.write_status()
        case.assertTrue(status["flow_authorized"])
        case.assertEqual(status["egress_review"]["code"], expected)

    def denied():
        try:
            launch().verify()
        except Refused:
            allowed = False
        else:
            allowed = True
        case.assertFalse(allowed)
        with case.assertRaises(Refused):
            initial.verify()
        return allowed

    svc.tick()
    review("observed")
    initial = launch()
    yield initial.verify()["egress_ok"]
    files = [Path(paths.STATUS), Path(paths.STATE)]
    green = [p.read_bytes() for p in files]
    sleeper = launch()
    probes.egress_ip = "203.0.113.11"
    case.assertTrue(svc.fast_egress_due())
    case.assertIsNone(svc._fast_finding)
    case.assertTrue(green == [p.read_bytes() for p in files])
    yield denied()
    probes.egress_ip = "203.0.113.10"
    svc.tick()
    review("observed")
    with case.assertRaises(Refused):
        sleeper.verify()
    launch().verify()

    # No real socket or route here. The ordinary receiver must consume
    # a queued interrupt even when its regular wake-up is throttled.
    observer, replacement = Mock(), Mock()
    observer.recv.side_effect = replacement.recv.side_effect = BlockingIOError()
    listener = RouteEvents(observer, clock, connect=lambda: replacement)
    svc._route_events = listener
    listener.next_allowed = clock() + 3
    before_route = launch()

    def first(*args, **kwargs):
        observer.recv.side_effect = [struct.pack("=HBB4xI", 12, 5, 13, 0), BlockingIOError()]
        return probes.egress_ip

    with patch.object(probes, "egress", side_effect=first), \
            patch.object(probes, "claude_egress", return_value=probes.claude_ip):
        svc.tick()
    observer.recv.side_effect = BlockingIOError()
    review("unavailable")
    yield denied()
    svc.tick()
    review("observed")
    with case.assertRaises(Refused):
        before_route.verify()
    before_loss = launch()
    observer.recv.side_effect = OSError("fixture closed")
    svc.tick()
    review("unavailable")
    observer.close.assert_called_once()
    yield denied()
    clock.advance(REOPEN_AFTER)
    case.assertTrue(listener.wait(.001))
    case.assertIs(listener.stream, replacement)
    denied()
    svc.tick()
    review("observed")
    with case.assertRaises(Refused):
        before_loss.verify()
    launch().verify()

    clock.advance(1)
    probes.egress_ip = probes.claude_ip = "203.0.113.11"
    svc.tick()
    review("mismatch")
    yield denied()
    notes = [root / name for name in ("strict.bound", "strict.target")]
    recorded = [p.read_text() for p in notes]
    for file in notes:
        file.unlink()
    probes.egress_ip = probes.claude_ip = "203.0.113.10"
    clock.advance(1)
    svc.tick()
    review("no_target")
    yield denied()
    for file, data in zip(notes, recorded):
        util.write_text(str(file), data, mode=0o600)
    review("unavailable")
    denied()
    clock.advance(1)
    svc.tick()
    review("observed")
    with case.assertRaises(Refused):
        initial.verify()
    previous = launch()
    previous.verify()
    svc.fixture_writer.kill()
    svc.fixture_writer.wait(timeout=3)
    with case.assertRaises(Refused):
        previous.verify()
    yield denied()
    fixture_writer(case, svc)
    denied()
    review("unavailable")
    denied()
    svc.tick()
    review("observed")
    with case.assertRaises(Refused):
        previous.verify()
    yield launch().verify()["egress_ok"]


def enrollment_fixture(case):
    a, b = "203.0.113.10", "203.0.113.11"
    svc, _, _, clock, *_ = make_service(
        case, whitelist=[a, b], require_claudeguard=False, exit_check="both", proxy_down="block")
    config.save(svc.cfg)
    svc.reload_config()
    svc.enable(out=lambda *_: None)
    fixture_writer(case, svc)
    svc.tick()
    root = Path(paths.STATE).parent
    case.assertNotEqual(str(root), "/Library/NetGuard")
    case.assertTrue(svc.write_status()["flow_authorized"])
    (root / "before-marker").write_bytes(Path(paths.STATUS).read_bytes())
    for name in ("strict.bound", "strict.target"):
        util.write_text(str(root / name), "a" * 64 + "\n", mode=0o600)
    # Only fake the public address eligibility. The real daemon publishes
    # the review, file stamp, integrity evidence, status and grant.
    with patch.object(strict, "target", return_value=a):
        case.assertEqual(svc.write_status()["egress_review"]["code"], "unavailable")
    svc.tick()
    with patch.object(strict, "target", return_value=b):
        status = svc.write_status()
        case.assertTrue(status["flow_authorized"])
        case.assertEqual(status["egress_review"]["code"], "mismatch")
        (root / "mismatch").write_bytes(Path(paths.STATUS).read_bytes())
    with patch.object(strict, "target", return_value=a):
        case.assertEqual(svc.write_status()["egress_review"]["code"], "observed")
    return root, clock()

if __name__ == "__main__":
    case = unittest.TestCase()
    try:
        svc, _, probes, clock, *_ = fixed_service(case)
        svc.tick()
        case.assertEqual(svc.write_status()["egress_review"]["code"], "observed")
        root = Path(paths.STATE).parent
        case.assertNotEqual(str(root), "/Library/NetGuard")
        # Preserve a genuine lockdown for Swift, then obtain a fresh
        # positive control. Replaying the old pair cannot revive the lease.
        probes.claude_ip = "192.0.2.73"
        svc.tick()
        case.assertTrue(svc.read_guard()["lockdown"])
        (root / "locked").write_bytes(Path(paths.STATE).read_bytes())
        probes.claude_ip = "203.0.113.10"
        svc.release(out=lambda *_: None)
        svc.tick()
        case.assertEqual(svc.write_status()["egress_review"]["code"], "observed")
        subprocess.run([sys.argv[1], str(root), str(clock()), sys.argv[2]], check=True)
    finally:
        case.doCleanups()
    for scenario in ("enrolled", "witness"):
        case = unittest.TestCase()
        try:
            root, now = enrollment_fixture(case)
            subprocess.run([sys.argv[1], str(root), str(now), sys.argv[2], scenario], check=True)
        finally:
            case.doCleanups()
    case = unittest.TestCase()
    try:
        svc, _, probes, clock, *_ = fixed_service(case, second_entry=True)
        root = Path(paths.STATE).parent

        def check_reader(expected):
            subprocess.run([sys.argv[1], str(root), str(clock()), sys.argv[2], expected], check=True)

        svc.tick()
        case.assertEqual(svc.write_status()["egress_review"]["code"], "observed")
        check_reader("watch-live")
        green = Path(paths.STATUS).read_bytes()
        svc.fixture_writer.kill()
        svc.fixture_writer.wait(timeout=3)
        check_reader("watch-stale")
        fixture_writer(case, svc)
        check_reader("watch-stale")
        case.assertTrue(green == Path(paths.STATUS).read_bytes())
        svc.tick()
        case.assertEqual(svc.write_status()["egress_review"]["code"], "observed")
        check_reader("watch-live")
        files = [Path(paths.STATUS), Path(paths.STATE)]
        old = [f.read_bytes() for f in files]
        writer = svc.fixture_writer
        probes.egress_ip = "203.0.113.11"
        case.assertTrue(svc.fast_egress_due())
        case.assertTrue(old == [f.read_bytes() for f in files])
        check_reader("watch-stale")
        probes.egress_ip = "203.0.113.10"
        svc.tick()
        case.assertEqual(svc.write_status()["egress_review"]["code"], "observed")
        check_reader("watch-live")
        for path, record in zip(files, old):
            path.write_bytes(record)
        check_reader("watch-stale")
        case.assertIsNone(writer.poll())
        print("FlowGuard: quick mismatch and same-process replay verified")
    finally:
        case.doCleanups()
