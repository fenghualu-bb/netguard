"""Self-driven proxy-down drill: verdicts for pass, leak, TUN that never stops, and rescue."""
import os
import unittest

from fakes import make_service

from netguard import drill as drill_mod
from netguard.drill import Drill, DrillAbort


class FakeDrill(Drill):
    """Simulates FlClash quitting/reopening on a fake clock; the real Service decides lockdown."""

    def __init__(self, svc, pr, clock, tun_stops=True, comes_back=True, leak_ip=None):
        super().__init__(svc, out=lambda *_: None, clock=clock, sleep=self._sleep,
                         log_path=os.devnull)
        self.pr, self.fclock = pr, clock
        self.tun_stops, self.comes_back, self.leak_ip = tun_stops, comes_back, leak_ip
        self.opened = self.recovered = False
        self.next_tick = clock() + 10

    def _sleep(self, s):
        self.fclock.advance(s)
        while self.fclock() >= self.next_tick:  # the daemon keeps ticking every 10 s
            self.svc.tick()
            self.next_tick += 10

    def quit_flclash(self):
        if self.tun_stops:
            self.pr.tun, self.pr.cores = None, []

    def stop_core(self):
        pass

    def open_flclash(self):
        self.opened = True
        if self.comes_back:
            self.pr.tun = "utun5"
            self.pr.cores = [{"pid": 9, "uid": 0, "gid": 20, "start": (1700000001, 123),
                              "comm": "FlClashCore", "privileged": True}]

    def gateway(self):
        return "192.168.1.1"

    def gateway_probe(self, gw):
        return True

    def public_probe(self):
        if self.pr.tun:
            return True, "203.0.113.10"
        if self.leak_ip:
            return True, self.leak_ip
        return False, None

    def recover(self):
        self.recovered = True


def ready(test):
    svc, pf, pr, clock, kills, notes = make_service(test)
    svc.enable(out=lambda *_: None)
    return svc, pr, clock


class EnforcerThreadTests(unittest.TestCase):
    def test_enforcer_runs_independently_of_a_slow_tick(self):
        import threading
        import time as _time
        svc, pr, clock = ready(self)
        kills = []
        svc._killer = lambda: kills.append(_time.monotonic()) or 1
        svc.isolate(out=lambda *_: None)
        kills.clear()
        stop, thread = svc.start_enforcer()
        _time.sleep(1.0)  # meanwhile the main thread is "busy" (a tick probing the exit)
        stop.set()
        thread.join(2)
        self.assertGreaterEqual(len(kills), 3)
        gaps = [b - a for a, b in zip(kills, kills[1:])]
        self.assertLess(max(gaps), 0.6)

    def test_enforcer_idle_when_not_isolated(self):
        svc, pr, clock = ready(self)
        kills = []
        svc._killer = lambda: kills.append(1) or 1
        import threading
        stop = threading.Event()
        calls = {"n": 0}

        def wait(s):
            calls["n"] += 1
            if calls["n"] >= 5:
                stop.set()
        svc.enforcer_loop(stop, wait=wait)
        self.assertEqual(kills, [])


class DrillTests(unittest.TestCase):
    def test_pass(self):
        svc, pr, clock = ready(self)
        r = FakeDrill(svc, pr, clock).run()
        self.assertTrue(r["passed"], r)
        self.assertEqual(r["public_succeeded_while_down"], 0)
        self.assertLessEqual(r["lockdown_after_seconds"], 40)
        self.assertFalse(r["rescued"])
        self.assertTrue(svc.read_guard()["lockdown"])  # left for acceptance item 4 (release)

    def test_leak_fails(self):
        svc, pr, clock = ready(self)
        r = FakeDrill(svc, pr, clock, leak_ip="198.51.100.77").run()
        self.assertFalse(r["passed"])
        self.assertGreater(r["real_ip_leaks"], 0)

    def test_tun_that_never_stops_is_reported_not_passed(self):
        svc, pr, clock = ready(self)
        d = FakeDrill(svc, pr, clock, tun_stops=False)
        with self.assertRaises(DrillAbort):
            d.run()
        self.assertTrue(d.opened)

    def test_rescue_when_proxy_does_not_return(self):
        svc, pr, clock = ready(self)
        d = FakeDrill(svc, pr, clock, comes_back=False)
        r = d.run()
        self.assertTrue(d.recovered)
        self.assertTrue(r["rescued"])
        self.assertFalse(r["passed"])

    def test_refuses_in_grace_or_lockdown(self):
        svc, pr, clock = ready(self)
        pr.boot = int(clock())
        with self.assertRaises(DrillAbort):
            FakeDrill(svc, pr, clock).run()
        pr.boot = 0
        g = svc.read_guard()
        g["lockdown"] = True
        svc.write_guard(g)
        with self.assertRaises(DrillAbort):
            FakeDrill(svc, pr, clock).run()

    def test_refuses_without_killswitch(self):
        svc, pf, pr, clock, kills, notes = make_service(self)
        with self.assertRaises(DrillAbort):
            FakeDrill(svc, pr, clock).run()

    def test_timing_constants_are_safe(self):
        self.assertLessEqual(drill_mod.RECOVER_SECONDS, 300)
        self.assertGreaterEqual(drill_mod.DOWN_SECONDS, 30)


if __name__ == "__main__":
    unittest.main()


class DrillSafetyTests(unittest.TestCase):
    def test_does_not_interrupt_network_in_direct_mode(self):
        svc, _, pr, clock, *_ = make_service(self, proxy_down="direct")
        svc._spawn = lambda fn: fn()
        svc.enable(out=lambda *_: None)
        with self.assertRaisesRegex(DrillAbort, "直连"):
            FakeDrill(svc, pr, clock).run()
        self.assertEqual(pr.tun, "utun5")

    def test_disabled_guard_or_missing_pf_token_prevents_drill(self):
        svc, pr, clock = ready(self)
        svc.set_guard(False, out=lambda *_: None)
        with self.assertRaises(DrillAbort):
            FakeDrill(svc, pr, clock).run()
        svc.set_guard(True, out=lambda *_: None)
        svc.clear_token()
        with self.assertRaises(DrillAbort):
            FakeDrill(svc, pr, clock).run()
        self.assertEqual(pr.tun, "utun5")
