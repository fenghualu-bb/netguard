"""Feed actual, synthetic service publications to the workbench decoder."""
import json
import os
from pathlib import Path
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
    print(json.dumps(cases))


if __name__ == "__main__":
    main()
