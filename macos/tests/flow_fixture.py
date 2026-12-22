"""Pass a real serialized service snapshot to Swift, without loading pf or an extension."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from fakes import make_service
from test_direct_mode import enabled
from netguard import config, paths, strict, util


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
        svc, _, probes, clock, *_ = enabled(case, require_claudeguard=False, exit_check="claude")
        probes.egress_ip = "192.0.2.31"  # Informational in this mode.
        svc.tick()
        case.assertEqual(svc.write_status()["phase"], "protected")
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
    case = unittest.TestCase()
    try:
        root, now = enrollment_fixture(case)
        subprocess.run([sys.argv[1], str(root), str(now), sys.argv[2], "enrolled"], check=True)
    finally:
        case.doCleanups()
