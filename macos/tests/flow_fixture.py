"""Pass a real serialized service snapshot to Swift, without loading pf or an extension."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

from test_direct_mode import enabled
from netguard import continuity, paths, quick, state

if __name__ == "__main__":
    case = unittest.TestCase()
    try:
        svc, _, probes, clock, *_ = enabled(case, require_claudeguard=False, exit_check="claude")
        probes.egress_ip = "192.0.2.31"  # Informational in this mode.
        svc.tick()
        case.assertEqual(svc.write_status()["phase"], "protected")
        root = Path(paths.STATE).parent
        case.assertNotEqual(str(root), "/Library/NetGuard")
        good = Path(paths.STATE).read_bytes()
        green = Path(paths.STATUS).read_bytes()
        initial_time = clock()
        with mock.patch.object(continuity, "enabled", return_value=True):
            # Sample the actual on-disk state while each HTTPS check is in flight.
            # The extension still has the previous green status at this point.
            def probe(*args, **kwargs):
                case.assertIsNone(state.read_with_grant()[2])
                (root / ("pending-%d" % probes.quick_trace.call_count)).write_bytes(Path(paths.STATE).read_bytes())
                return quick.Sample(ip=probes.claude_ip)

            probes.quick_trace = mock.Mock(side_effect=probe)
            probes.egress_ip = "192.0.2.32"
            clock.advance(1)
            svc.tick()
            case.assertEqual(probes.quick_trace.call_count, 2)
            reviewed = svc.write_status()
            case.assertTrue(reviewed["flow_authorized"])
            case.assertEqual(reviewed["observations"]["ordinary_review"], "verified")
            (root / "review-state").write_bytes(Path(paths.STATE).read_bytes())
            (root / "review-status").write_bytes(Path(paths.STATUS).read_bytes())
        # Leave a stale green status next to a real committed lockdown.
        probes.claude_ip = "192.0.2.73"
        svc.tick()
        case.assertTrue(svc.read_guard()["lockdown"])
        (root / "locked").write_bytes(Path(paths.STATE).read_bytes())
        Path(paths.STATUS).write_bytes(green)
        Path(paths.STATE).write_bytes(good)
        subprocess.run([sys.argv[1], str(root), str(initial_time), sys.argv[2]], check=True)
    finally:
        case.doCleanups()
