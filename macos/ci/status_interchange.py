"""Feed actual, synthetic service publications to the workbench decoder."""
import json
import os
from pathlib import Path
import plistlib
import sys
import time
from unittest.mock import patch


def main():
    if not __debug__ or os.geteuid() == 0:
        raise SystemExit("Run unprivileged with assertions enabled")
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    sys.path.insert(0, str(root / "tests"))
    import fakes
    from netguard import recheck, util
    from test_recovery_cycle import Lab, quiet, session_actions, service, ALT

    class Clock(fakes.Clock):
        def __init__(self):
            super().__init__(time.time() - 18)

    cases = {}
    with patch.object(fakes, "Clock", Clock), patch.object(service.Service, "update_summary", return_value=None):
        for risk in (False, True):
            with Lab(10, 11, 12, 13, 14, 15, 16, 21, 22) as lab:
                lab.live.add(12)
                lab.trigger()
                cases["hold"] = lab.status()
                try:
                    lab.release()
                except service.UserError:
                    pass
                else:
                    raise AssertionError("active socket passed release")
                cases["wait"] = lab.controller().write_status()
                item = cases["wait"]["session_choices"][0]
                if risk:
                    lab.p.claude_ip = ALT
                    lab.advance()
                    lab.blocked()
                    cases["new-risk"] = lab.status()
                else:
                    session_actions.close(lab.controller(), item["ticket"], quiet)
                    lab.blocked()
                    cases["after-close"] = lab.controller().write_status()
                    lab.advance()
                    assert lab.grant()
                    cases["ready"] = lab.status()
        with Lab(16) as lab:
            lab.trigger()
            lab.release()
            cases["no-process-pending"] = lab.status()
            with patch.object(util, "elapsed", return_value=util.elapsed() + recheck.WINDOW):
                lab.advance(2)
                lab.blocked()
                cases["no-process-expired"] = lab.status()
    # Use the application's independently packaged version for the comparison.
    info = plistlib.loads((root / "app/Info.plist").read_bytes())
    print(json.dumps({"appBuild": int(info["CFBundleVersion"]), "cases": cases}))


if __name__ == "__main__":
    main()
