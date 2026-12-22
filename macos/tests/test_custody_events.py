"""Offline pipe tests. No launcher, helper, client, or network operations."""
import os
import time
import unittest
from unittest import mock

from ci.cli_custody import Events


class CustodyEvents(unittest.TestCase):
    def pipe(self, data, mode="normal"):
        read, write = os.pipe()
        inp, out = os.fdopen(read, "rb", 0), os.fdopen(write, "wb", 0)
        self.addCleanup(inp.close)
        self.addCleanup(out.close)
        self.assertEqual(out.write(data), len(data))
        return Events(inp, mode), out

    def test_coalesced_and_split_records(self):
        for mode in ("normal", "killed", "holder"):
            event, out = self.pipe(b"imports\nreserve\npreflight\nrelease\nexec 45000\ndone\npar", mode)
            self.assertEqual(event.startup(), [b"exec", b"45000"])
            self.assertEqual(event.read(time.monotonic() + 1), b"done")
            out.write(b"tial\n")
            out.close()
            self.assertEqual(event.read(time.monotonic() + 1), b"partial")
            self.assertEqual(event.read(time.monotonic() + 1), b"")

    def test_setup_does_not_release(self):
        event, _ = self.pipe(b"imports\nreserve\npreflight\narmed 45000\n", "setup")
        self.assertEqual(event.startup(), [b"armed", b"45000"])

    def test_truncated_empty_or_oversize_cannot_look_like_clean_exit(self):
        for record in (b"x", b"\n", b"x" * 32, b"x" * 32 + b"\n"):
            event, out = self.pipe(record)
            out.close()
            with self.assertRaises(AssertionError):
                event.read(time.monotonic() + 1)

    def test_milestones_do_not_reset_deadline(self):
        event, _ = self.pipe(b"imports\nreserve\npreflight\nrelease\nexec 45000\n")
        with mock.patch("ci.cli_custody.time.monotonic", side_effect=[0, 1, 2, 3, 4, 5, 7]):
            with self.assertRaisesRegex(AssertionError, "timeout: normal release"):
                event.startup()

    def test_failure_locates_stalled_stage_without_record_content(self):
        event, _ = self.pipe(b"imports\nreserve\npreflight\nu")
        with self.assertRaisesRegex(AssertionError, "timeout: normal preflight$"):
            with mock.patch("ci.cli_custody.select.select", side_effect=[([event.fd], [], []), ([], [], [])]):
                event.startup()
        event, _ = self.pipe(b"imports\nunexpected record\n")
        with self.assertRaisesRegex(AssertionError, "startup: normal imports$"):
            event.startup()
