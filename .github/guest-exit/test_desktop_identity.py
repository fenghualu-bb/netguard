"""Process identity checks on synthetic tables. No app launch or live probe."""
import contextlib
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'macos/ci'))
import tun

FIRST = (10, (2000, 0))
NEW = (11, (2001, 0))


class DesktopIdentity(unittest.TestCase):
    def check(self, *tables):
        def poll(predicate, _seconds, failure):
            for _ in range(3):
                if predicate():
                    return
            raise SystemExit(failure)

        with patch.object(tun, 'desktop_instance', side_effect=tables), patch.object(tun.d, 'wait', poll), \
                contextlib.redirect_stdout(io.StringIO()):
            tun.original_desktop([FIRST])

    def test_original_must_survive_at_every_observation(self):
        for table in ([], [NEW], [(10, (2000, 1))]):
            with self.assertRaises(SystemExit):
                self.check(table)
            with self.assertRaises(SystemExit):
                self.check([FIRST, NEW], table, [FIRST])

    def test_persistent_second_executable_fails(self):
        with self.assertRaises(SystemExit):
            self.check(*([[FIRST, NEW]] * 4))

    def test_transient_second_executable_disappears(self):
        self.check([FIRST])
        self.check([FIRST, NEW], [NEW, FIRST], [FIRST])
