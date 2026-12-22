"""Guest-only fault attribution for pre-exec. Print only fixed categories,
source lines, and exit statuses. No configuration or application inputs.
"""
from contextlib import closing
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest import mock

from client_fence import ROLE, guest, require
from netguard import launcher, port_keeper, tunnel


# The separate diagnostic process calls the same function with the same
# descriptor layout. Its status identifies the failing line. It never
# commits an exec, and it cannot overturn a failed original invocation.
CHECK = """
import os, runpy, sys
if os.getuid() == 0 or not sys.flags.isolated or not sys.flags.no_site or sys.platform != 'darwin':
    sys.exit(120)
source, role = sys.argv[1:3]
ns = runpy.run_path(source)
try:
    if role == 'keep':
        ns['_keep'](*map(int, sys.argv[3:]))
    elif role == 'wait':
        ns['_wait'](int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5]), sys.argv[6:])
    else:
        sys.exit(121)
except Exception as exc:
    tb = exc.__traceback__
    result = 122
    while tb:
        if tb.tb_frame.f_code.co_name in ('_wait', '_keep'):
            result = tb.tb_lineno
        tb = tb.tb_next
    sys.exit(result)
"""


def attempt(diagnostic):
    original = port_keeper._helper

    def command(role, *args):
        cmd = original(role, *args)
        return cmd[:2] + ["-c", CHECK] + cmd[2:] if diagnostic else cmd

    with closing(tunnel.Relay(mock.Mock())) as relay:
        relay.renew()
        control = port_keeper.Custody()
        target = launcher.sandbox(relay.port) + [sys.executable, "-IB", "-c", "raise SystemExit(97)"]
        stage = "arm"
        try:
            with mock.patch.object(port_keeper, "_helper", command):
                control.arm(relay, target, {"PATH": "/usr/bin:/bin"}, subprocess.Popen,
                            time.time() + tunnel.LIVE_TTL)
            stage = "armed"
            require(control.armed and not control.started, "unexpected launch")
            return True
        except Exception as error:
            line, tb = 0, error.__traceback__
            while tb:
                if Path(tb.tb_frame.f_code.co_filename).name == "port_keeper.py":
                    line = tb.tb_lineno
                tb = tb.tb_next
            print("OBS port setup", "diagnostic" if diagnostic else "original",
                  type(error).__name__, "step", line, "errno", getattr(error, "errno", None), flush=True)
            return False
        finally:
            if control.control is not None:
                control.control.close()
            if control.child is not None:
                try:
                    control.child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    control.child.kill()
                    control.child.wait(timeout=3)
            control.close()
            print("OBS setup status", stage, "waiting", getattr(control.child, "returncode", None),
                  "holder", getattr(control.keeper, "returncode", None), flush=True)
            require(getattr(control.child, "returncode", None) != 97, "target ran without authorization")


def verify(user):
    require(ROLE == "fence-probe" and guest() == user and os.getuid() == user.pw_uid != 0 and
            len(sys.argv) == 1, "disposable ordinary guest only")
    if not attempt(False):
        attempt(True)
        require(False, "keeper setup stopped before exec")
    print("PASS port setup abandoned before commit, no target ran", flush=True)
