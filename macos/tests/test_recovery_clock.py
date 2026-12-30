"""Independent release processes, dual deadlines and clock-domain boundaries."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

if __name__ == "__main__" and sys.argv[1:] == ["--controller"]:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from fakes import Clock, FakePfctl, FakeProbes, use_temp_root
from test_recovery_cycle import Lab, PIN, quiet
from netguard import claude, config, events, freeze, paths, pfrules, quick, recheck, recovery
from netguard import service, state, util


def submit():
    # The child re-opens only a synthetic empty journal. No real process
    # inventory, signals, sockets, pfctl or user configuration.
    data = json.load(sys.stdin)
    case = unittest.TestCase()
    try:
        use_temp_root(case, data["root"])
        cfg = config.load()
        kernel = FakePfctl()
        kernel.anchor_text, kernel.table, kernel.tokens = data["pf"]
        probes = FakeProbes(cfg)
        probes.egress_ip = probes.claude_ip = probes.cg["ip"] = PIN
        clock = Clock(data["now"])
        engine = claude.Engine(cfg, snapshot=lambda: [], sender=lambda *_: case.fail("unexpected signal"))
        ctl = service.Service(cfg=cfg, probes=probes, pf=pfrules.PF(runner=kernel),
                              clock=clock, sleeper=clock.advance, engine=engine, notifier=quiet)
        with patch.object(freeze, "_boot", return_value="00000000-1111-2222-3333-444444444444"):
            ctl.release(out=quiet, require_enrolled=True)
            assert ctl.write_status()["session_until"]
        assert not state.read_with_grant()[2]
    finally:
        case.doCleanups()


class RecoveryClock(unittest.TestCase):
    def test_fresh_executable_submits_and_sampler_checks_before_empty_journal_release(self):
        with Lab(16) as lab:
            lab.trigger()
            info = dict(root=os.path.dirname(paths.STATE), now=lab.c(),
                        pf=[lab.pf.anchor_text, lab.pf.table, lab.pf.tokens])
            before = time.clock_gettime(time.CLOCK_MONOTONIC)
            first = None
            for attempt in range(2):
                subprocess.run([sys.executable, "-IB", __file__, "--controller"], timeout=15,
                               input=json.dumps(info), text=True, check=True)
                st, g, issued = state.read_with_grant()
                req = g["session_request"]
                self.assertIsNone(issued)
                self.assertLessEqual(before, req["timer"])
                self.assertLessEqual(req["timer"], time.clock_gettime(time.CLOCK_MONOTONIC))
                self.assertTrue(recovery.current(lab.s, st, g, req))
                if attempt:
                    self.assertEqual(req, first)
                first = req
                info["now"] += 1
            lab.blocked()
            self.assertTrue(lab.status()["session_until"])
            with patch.object(lab.p, "held_tun", wraps=lab.p.held_tun) as tunnel:
                lab.advance(3)
                tunnel.assert_called_once()
            self.assertTrue(lab.grant())
            self.assertFalse(lab.signals)

    def test_either_clock_alone_expires_or_rolls_back_without_waking_anyone(self):
        for wall, elapsed, reason in [(2, 2, None), (89.99, 89.99, None), (90, 1, "expired"),
                                      (1, 90, "expired"), (2, 25200, "expired"),
                                      (-1, 1, "clock_invalid"), (1, -1, "clock_invalid")]:
            with self.subTest(wall=wall, elapsed=elapsed), Lab(10, 13, 16) as lab:
                lab.trigger()
                with patch.object(util, "elapsed", return_value=1000.0) as timer:
                    lab.release()
                    st, g = state.read()
                    lab.c.advance(wall)
                    timer.return_value += elapsed
                    req = g["session_request"]
                    self.assertEqual(recovery.rejection(lab.s, st, g, req), reason)
                    if reason:
                        self.assertFalse(recovery.progress(lab.s, st, g, req))
                        self.assertEqual(events.read()[-1]["detail"]["stage"], reason)
                        self.assertNotIn("session_request", lab.s.read_guard())
                        self.assertFalse(lab.marked(signal.SIGCONT))
                        lab.blocked()

    def test_missing_legacy_unknown_and_invalid_clock_fields_fail_closed(self):
        with Lab(10, 13, 16) as lab:
            lab.trigger()
            lab.release()
            st, g = state.read()
            req = g["session_request"]
            old = dict(req)
            del old["clock_source"]
            for bad in (old, dict(req, clock_source="monotonic"), dict(req, timer=True),
                        dict(req, timer=float("nan")), dict(req, start=float("inf")),
                        dict(req, timer=10**400), dict(req, timer=None), dict(req, extra=True)):
                self.assertFalse(recovery.current(lab.s, st, g, bad))
            with patch.object(util, "elapsed", side_effect=OSError):
                self.assertFalse(recovery.current(lab.s, st, g, req))
            g["session_request"] = old
            state.commit(st, g)
            lab.advance()
            lab.blocked()
            self.assertEqual(lab.s.read_guard()["session_stage"], "clock_source")
            self.assertFalse(lab.marked(signal.SIGCONT))
            lab.resume()
            self.assertTrue(lab.grant())

    def test_auto_never_borrows_a_new_timer_and_journal_repair_invalidates_the_original(self):
        with Lab(10, 13, 16) as lab:
            lab.timeout()
            lab.live.add(13)
            retry = lab.s._timeout_recovery
            lab.advance()
            lab.advance()
            st, g = state.read()
            req = g["session_request"]
            self.assertTrue(req["auto"])
            self.assertEqual((req["timer"], req["start"]), (retry.timer, retry.started))
            self.assertTrue(recovery.current(lab.s, st, g, req))
            self.assertFalse(recovery.current(lab.s, st, g, dict(req, timer=retry.timer - .01)))
            lab.s.sessions.repaired_at = req["timer"]
            self.assertEqual(recovery.rejection(lab.s, st, g, req), "journal_changed")
            lab.live.clear()
            lab.advance()
            lab.blocked()
            self.assertFalse(lab.marked(signal.SIGCONT))

    def test_route_policy_and_actual_expiry_have_different_records(self):
        for stage in ("configuration", "path_changed", "isolation_changed"):
            with self.subTest(stage=stage), Lab(16) as lab:
                lab.trigger()
                lab.release()
                st, g = state.read()
                if stage == "configuration":
                    config.save(lab.s.cfg)
                elif stage == "path_changed":
                    lab.s._path_changed = True
                else:
                    st["iso_binding"] = "different"
                self.assertFalse(recovery.progress(lab.s, st, g, g["session_request"]))
                self.assertEqual(events.read()[-1]["detail"]["stage"], stage)
                self.assertNotIn("有效期", lab.s.read_guard()["session_note"])
                lab.blocked()

    def test_review_converts_a_single_remaining_budget_to_process_time(self):
        with Lab(16) as lab:
            origin = 25200.0
            with patch.object(util, "elapsed", return_value=origin) as elapsed:
                st, g, grant = state.read_with_grant()
                obs = g["observations"]
                retry = recheck.TimeoutRecovery.capture(st, g, lab.s.cfg, lab.s._cfg_stamp,
                                                       recheck.revision(), grant, lab.c(), 0)
                self.assertEqual(retry.timer, origin)
                elapsed.return_value += 2
                review = recheck.SessionReview(retry, lab.c(), lab.c, lab.p, lab.s.cfg, lambda: True)
                seen = []

                def probe(url, tun, deadline, stop):
                    seen.append(deadline - time.monotonic())
                    return quick.Sample(ip=PIN)

                with patch.object(lab.p, "quick_trace", side_effect=probe):
                    review.measure(obs)
                self.assertEqual(review.sample.ip, PIN)
                self.assertTrue(0 < seen[0] <= recheck.REVIEW_SECONDS - 2 - .75)
                elapsed.return_value = origin + recheck.REVIEW_SECONDS
                self.assertEqual(review.remaining(), 0)


if __name__ == "__main__":
    if sys.argv[1:] == ["--controller"]:
        submit()
    else:
        unittest.main()
