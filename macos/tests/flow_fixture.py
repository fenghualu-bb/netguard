"""Pass a real serialized service snapshot to Swift, without loading pf or an extension."""
import hashlib
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import config, paths, strict, util


def fixed_service(case, *, second_entry=False):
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

    publish = svc._publish

    def publish_fixture():
        case.assertEqual(Path(paths.STATE).parent, root)
        # Only this service's publication may treat the documentation IP
        # as globally routable. Neither the grant nor its consumer is mocked.
        with patch.object(strict, "ipaddress", SimpleNamespace(IPv4Address=FixtureAddress)):
            return publish()

    svc._publish = publish_fixture
    return fixtures


def admission_steps(case):
    """One temporary daemon fixture, including replacement across a live session."""
    from netguard.launch_gate import Gate, Refused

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
    yield launch().verify()["egress_ok"]


def enrollment_fixture(case):
    a, b = "203.0.113.10", "203.0.113.11"
    svc, _, _, clock, *_ = make_service(
        case, whitelist=[a, b], require_claudeguard=False, exit_check="both", proxy_down="block")
    config.save(svc.cfg)
    svc.reload_config()
    svc.enable(out=lambda *_: None)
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
        # Leave a stale green status next to a real committed lockdown.
        good = Path(paths.STATE).read_bytes()
        probes.claude_ip = "192.0.2.73"
        svc.tick()
        case.assertTrue(svc.read_guard()["lockdown"])
        (root / "locked").write_bytes(Path(paths.STATE).read_bytes())
        Path(paths.STATE).write_bytes(good)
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
