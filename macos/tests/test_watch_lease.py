"""Only temporary fixture files and unprivileged child processes. No networking."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from fakes import make_service
from flow_fixture import fixed_service, fixture_writer
from netguard import paths, watch_lease
from netguard.launch_gate import Gate, Refused


class WatchLease(unittest.TestCase):
    def setUp(self):
        self.s, _, self.p, self.now, *_ = fixed_service(self)
        self.p.cores[0]["start"] = (int(self.now()) - 150, 123456)
        self.p.boot = int(self.now()) - 300
        self.p.flclash_ports = lambda *_: [7890]
        self.root = Path(paths.STATE).parent
        self.lease = self.root / watch_lease.NAME
        self.s.tick()
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "observed")
        self.gates = [self.launch(code) for code in (True, False)]

    def launch(self, code):
        return Gate(code, root=self.root, owner=os.getuid(), clock=self.now, factory=lambda _: self.p)

    def denied(self):
        for gate in self.gates:
            with self.assertRaises(Refused):
                gate.verify()
            with self.assertRaises(Refused):
                self.launch(gate.code)

    def test_owner_death_and_restart_within_same_second(self):
        def pair():
            return tuple(Path(name).read_bytes() for name in (paths.STATUS, paths.STATE))

        green = pair()
        old_stamp = self.s._watch_stamp
        self.assertTrue(watch_lease.active(self.root, os.getuid(), old_stamp))
        self.s.fixture_writer.kill()
        self.s.fixture_writer.wait(timeout=3)
        self.assertTrue(self.lease.is_file())
        self.assertIsNone(watch_lease.holder(self.root, os.getuid()))
        self.denied()
        fixture_writer(self, self.s)
        self.assertNotEqual(self.s._watch_stamp, old_stamp)
        self.assertTrue(watch_lease.active(self.root, os.getuid(), self.s._watch_stamp))
        self.assertTrue(green == pair())
        self.denied()
        # The new service cannot repaint the old sample to adopt it.
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "unavailable")
        self.denied()
        self.s.tick()
        self.assertEqual(self.s.write_status()["egress_review"]["code"], "observed")
        for gate in self.gates:
            self.launch(gate.code).verify()
            with self.assertRaises(Refused):
                gate.verify()

    def test_replacement_and_links_fail_even_while_the_writer_is_still_alive(self):
        spare = self.root / "old"
        self.lease.rename(spare)
        self.denied()
        self.lease.symlink_to(spare)
        self.denied()
        self.lease.unlink()
        self.lease.touch(mode=0o644)
        self.denied()
        self.assertIsNone(self.s.fixture_writer.poll())

    def test_untrusted_mode_or_link_count(self):
        self.assertIsNone(watch_lease.holder(self.root, os.getuid() + 1))
        os.link(self.lease, self.root / "extra")
        self.assertIsNone(watch_lease.holder(self.root, os.getuid()))
        self.denied()
        (self.root / "extra").unlink()
        self.lease.chmod(0o666)
        self.assertIsNone(watch_lease.holder(self.root, os.getuid()))
        self.denied()

    def test_change_while_querying_the_kernel(self):
        original = watch_lease._writer

        def swap(fd):
            pid = original(fd)
            self.lease.unlink()
            self.lease.touch()
            return pid

        with mock.patch.object(watch_lease, "_writer", side_effect=swap):
            with self.assertRaises(Refused):
                self.gates[0].verify()

    def test_new_writer_revokes_old_writers_even_without_exit(self):
        first = self.s.fixture_writer
        fixture_writer(self, self.s)
        self.assertIsNone(first.poll())
        self.denied()
        self.assertIsNone(first.poll())


class WatchLoop(unittest.TestCase):
    def test_setup_failure_does_not_skip_ordinary_enforcement(self):
        svc = make_service(self)[0]
        with mock.patch.object(tempfile, "mkstemp", side_effect=OSError), \
                mock.patch.object(svc, "_watch_loop", return_value=42) as loop:
            self.assertEqual(svc.watch(), 42)
            loop.assert_called_once_with(True, None)
        self.assertIsNone(svc._watch_stamp)

    def test_watch_releases_kernel_lock_even_after_failure(self):
        svc = make_service(self)[0]
        root = Path(paths.STATE).parent
        self.assertNotEqual(root.resolve(), Path("/Library/NetGuard"))

        def fail(forever, route_events):
            self.assertTrue(forever and svc._watch_stamp)
            self.assertEqual(svc.inspector().watch_stamp, svc._watch_stamp)
            self.assertTrue((root / watch_lease.NAME).is_file())
            raise RuntimeError("fixture")

        with mock.patch.object(svc, "_watch_loop", side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, "fixture"):
                svc.watch()
        self.assertIsNone(svc._watch_stamp)
        self.assertIsNone(watch_lease.holder(root, os.getuid()))
