"""Pass a real serialized service snapshot to Swift, without loading pf or an extension."""
from pathlib import Path
import subprocess
import sys
import unittest

from test_direct_mode import enabled
from netguard import paths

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
