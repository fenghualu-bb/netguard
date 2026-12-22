"""Check the lease clock across distinct interpreters without touching live state."""
import json
import subprocess
import sys
import time
import unittest

from fakes import HERE
from netguard import strict


def records():
    return {
        "active": strict._record("active", time.time()),
        "arming": strict._record("blocked", time.time(), arming=True),
        "paused": strict._record("paused", time.time()),
    }


def checks(batch):
    results = {}
    for name, rec in batch.items():
        limit = strict.PAUSE if name == "paused" else strict.TTL
        # Backdate both clocks together to test expiry independently of
        # skew detection. Never change the host clock or wait out a pause.
        expired = dict(rec, since=rec["since"] - limit, mono=rec["mono"] - limit)
        skewed = dict(rec, mono=rec["mono"] - 2.5)
        now = time.time()
        results[name] = [strict.current(item, now) for item in (rec, expired, skewed)]
    return results


CHILD = """
import json, sys
sys.path.insert(0, sys.argv[1])
from test_strict_clock import checks, records
print(json.dumps([checks(json.load(sys.stdin)), records()]))
"""


class StrictClockTests(unittest.TestCase):
    def test_new_command_and_running_watchdog_agree_in_both_directions(self):
        # System Python 3.9 on macOS can start time.monotonic() at a
        # per-process origin. Prime it before deliberately staggering startup.
        start = time.monotonic()
        time.sleep(2.25)
        self.assertGreater(time.monotonic() - start, 2)
        child = subprocess.run([sys.executable, "-I", "-B", "-c", CHILD, HERE],
                               input=json.dumps(records()), capture_output=True,
                               text=True, check=True, timeout=15)
        child_result, child_records = json.loads(child.stdout)
        for direction, result in (("older to newer", child_result),
                                  ("newer to older", checks(child_records))):
            for name in ("active", "arming", "paused"):
                with self.subTest(direction=direction, mode=name):
                    self.assertEqual(result[name], [True, False, False])
