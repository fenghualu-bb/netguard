"""No live sockets, processes, pf, or configuration on the host."""
import subprocess
import threading
import unittest
from unittest import mock

from netguard import config, continuity, probes, quick, service, state, veto
from test_direct_mode import enabled

GOOD = "203.0.113.10"
SECOND = "198.51.100.6"
BAD = "192.0.2.9"


class DualExitTests(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.p, self.clock, self.kills, _ = enabled(
            self, whitelist=(GOOD, SECOND), exit_check="claude", require_global_mode=True,
            require_claudeguard=False, claude_cleanup="off")
        self.s.tick()
        marker = mock.patch.object(continuity, "enabled", return_value=True)
        marker.start()
        self.addCleanup(marker.stop)
        self.p.quick_trace = mock.Mock(return_value=quick.Sample(ip=SECOND))
        self.p.isolated_proxy = mock.Mock(return_value="127.0.0.1:7890")
        self.assertTrue(self.sample()[2])
        self.p.quick_trace.reset_mock()

    def sample(self):
        self.clock.advance(10)
        self.s.tick()
        return state.read_with_grant()

    def enforce_once(self):
        stop = threading.Event()
        self.s.enforcer_loop(stop, wait=lambda _: stop.set())

    def offlist(self):
        self.p.egress_ip = BAD
        current, guard, grant = self.sample()
        self.assertTrue(current["claude_block"] and guard["lockdown"])
        self.assertTrue(guard["manual_required"])
        self.assertFalse(grant)
        self.assertTrue(self.kills)
        self.p.quick_trace.assert_not_called()

    def test_distinct_whitelisted_exits(self):
        current, guard, grant = self.sample()
        obs = guard["observations"]
        self.assertTrue(obs["global_exit_gate"])
        self.assertEqual((obs["egress"], obs["claude_egress"]), (GOOD, SECOND))
        self.assertTrue(grant)
        self.assertFalse(current["claude_block"] or self.kills)

    def test_nonmember_stops_before_vendor_and_denies_unlock(self):
        self.offlist()
        with mock.patch.object(self.p, "claude_egress") as vendor:
            with self.assertRaises(service.UserError):
                self.s.release(out=lambda *_: None)
            vendor.assert_not_called()
        self.p.egress_ip = GOOD
        current, guard, grant = self.sample()
        self.assertTrue(current["claude_block"] and guard["manual_required"])
        self.assertFalse(grant)

    def test_timeout_does_not_end_original_session_or_grant(self):
        self.p.egress_ip = None
        for _ in range(5):
            current, guard, grant = self.sample()
            self.assertFalse(current["claude_block"] or grant or self.kills)
            self.assertTrue(guard["observations"]["continuity_pending"])
        self.p.quick_trace.assert_not_called()
        with mock.patch.object(self.s.engine, "continuity_step", return_value=0) as enforce:
            self.enforce_once()
            enforce.assert_called_once()
        self.p.egress_ip = GOOD
        self.assertTrue(self.sample()[2])

    def test_explicit_direct_and_stopped_core(self):
        self.p.mode = "direct"
        self.p.cores = []
        with mock.patch.object(self.p, "bound_exit") as ordinary:
            self.assertTrue(self.sample()[0]["claude_block"])
            ordinary.assert_not_called()
        self.p.quick_trace.assert_not_called()

    def test_resampling_cannot_reset_the_original_session(self):
        self.p.egress_ip = None
        self.assertTrue(self.sample()[1]["observations"]["continuity_pending"])
        self.s._path_changed = True
        def resampling(*args, **kwargs):
            self.assertFalse(state.read_with_grant()[2])
            self.enforce_once()
            return None
        with mock.patch.object(self.s.engine, "continuity_step", return_value=0) as enforce:
            with mock.patch.object(self.p, "bound_exit", side_effect=resampling):
                self.assertFalse(self.sample()[2])
            enforce.assert_called_once()
            self.p.egress_ip = GOOD
            self.assertTrue(self.sample()[2])
            self.enforce_once()
            enforce.assert_called_once()

    def test_ambiguous_dns_answer_is_not_an_ordinary_timeout(self):
        self.p.egress_ip = None
        self.p.why["egress_path"] = "unexpected address"
        self.assertTrue(self.sample()[0]["claude_block"])
        self.p.quick_trace.assert_not_called()

    def test_stale_tun_without_listener_stops_even_before_http(self):
        self.p.isolated_proxy.return_value = None
        with mock.patch.object(self.p, "bound_exit") as ordinary:
            current, guard, grant = self.sample()
            ordinary.assert_not_called()
        self.p.quick_trace.assert_not_called()
        self.assertTrue(current["claude_block"] and self.kills)
        self.assertIn("proxy_down", guard["reason_codes"])
        self.assertFalse(grant)

    def test_outage_while_https_waits_then_old_route_returns(self):
        def interrupted(*args, **kwargs):
            self.p.tun = None
            self.enforce_once()
            self.assertTrue(self.kills and veto.exists())
            self.p.tun = "utun5"
            return quick.Sample(ip=GOOD)
        self.p.quick_trace.side_effect = interrupted
        current, _, grant = self.sample()
        self.assertTrue(current["claude_block"])
        self.assertFalse(grant or veto.exists())

    def test_disk_veto_survives_new_watcher_until_committed(self):
        self.s._loss.trip()
        self.s._loss = veto.LocalLoss()
        self.assertTrue(self.s._loss.active())
        with self.assertRaises(ValueError):
            self.s._loss.acknowledge({"claude_block": False})
        self.enforce_once()
        self.assertTrue(self.kills)
        current, _, grant = self.sample()
        self.assertTrue(current["claude_block"])
        self.assertFalse(grant or veto.exists())

    def test_removal_failure_does_not_stop_process_enforcement(self):
        self.s._loss.trip()
        with mock.patch.object(veto.os, "unlink", side_effect=PermissionError):
            self.s._loss.acknowledge({"claude_block": True})
        self.enforce_once()
        self.assertTrue(self.s._loss.active() and self.kills)

    def test_active_process_accelerates_only_when_verified(self):
        with mock.patch.object(self.s.engine, "status", return_value={"count": 1}):
            self.clock.advance(4)
            self.assertTrue(self.s.fast_egress_due())
            self.p.egress_ip = None
            self.sample()
            self.clock.advance(4)
            self.assertFalse(self.s.fast_egress_due())

    def test_process_returns_during_release_rolls_back(self):
        self.offlist()
        self.p.egress_ip = GOOD
        self.sample()
        anchor = self.pf.anchor_text
        self.s.engine.isolation_clear = mock.Mock(side_effect=[True, False])
        with self.assertRaises(service.UserError):
            self.s.release(out=lambda *_: None)
        self.assertEqual(self.s.engine.isolation_clear.call_count, 2)
        current, guard, grant = state.read_with_grant()
        self.assertTrue(current["claude_block"] and guard["lockdown"])
        self.assertFalse(grant)
        self.assertEqual(anchor, self.pf.anchor_text)


class LocalObservations(unittest.TestCase):
    def setUp(self):
        self.runner = mock.Mock()
        self.p = probes.Probes(config.validate({"whitelist": [GOOD]}), runner=self.runner)

    @mock.patch.object(probes.socket, "if_nametoindex", return_value=2)
    def test_route_failure_is_not_confirmed_departure(self, _):
        for rc, value, expected in [(1, "", False), (0, "interface: utun1", False),
                                    (0, "interface: en0", True)]:
            self.runner.return_value = subprocess.CompletedProcess([], rc, value, "")
            self.assertEqual(self.p.local_path_lost("utun1", {}), expected)

    @mock.patch.object(probes.socket, "if_nametoindex", return_value=2)
    @mock.patch.object(probes.os, "kill", side_effect=ProcessLookupError)
    def test_proxy_disappears_even_with_tun(self, check, _):
        self.assertTrue(self.p.local_path_lost("utun1", {"pid": 120}))
        check.assert_called_once_with(120, 0)
        self.runner.assert_not_called()

    def test_partial_offlist_can_only_veto(self):
        self.p.claude_target = mock.Mock(return_value=("utun1", "example.com", "198.18.0.1"))
        self.p.tun_binding = mock.Mock(return_value="binding")
        for ip, expected in [(BAD, BAD), (GOOD, None)]:
            self.runner.return_value = subprocess.CompletedProcess([], 28, "ip=" + ip + "\n\n200", "")
            self.assertEqual(self.p.bound_exit("https://example.com/", "utun1"), expected)

    def test_dns_conflict_then_silent_timeout(self):
        self.p.claude_target = mock.Mock(side_effect=[None, ("utun1", "example.com", None)])
        for expected in (True, False):
            self.assertIsNone(self.p.bound_exit("https://example.com/", "utun1"))
            self.assertEqual("egress_path" in self.p.why, expected)
        self.runner.assert_not_called()

    def test_first_bad_line_survives_transient_errors_and_byte_timeout(self):
        self.p.claude_target = mock.Mock(return_value=("utun1", "example.com", "198.18.0.1"))
        self.p.tun_binding = mock.Mock(return_value="binding")
        for rc, body in [(56, "ip=" + BAD + "\n\n200"), (124, ("ip=" + BAD + "\n").encode())]:
            self.runner.reset_mock()
            self.runner.side_effect = [subprocess.CompletedProcess([], rc, body, ""),
                                       subprocess.CompletedProcess([], 0, "ip=" + GOOD + "\n\n200", "")]
            self.assertEqual(self.p.bound_exit("https://example.com/", "utun1", max_time=5), BAD)
            self.runner.assert_called_once()

    def test_isolated_release_does_not_shop_for_a_better_answer(self):
        self.p.isolated_proxies = mock.Mock(return_value=["127.0.0.1:7801", "127.0.0.1:7802"])
        self.runner.side_effect = [subprocess.CompletedProcess([], 56, "ip=" + BAD + "\n", ""),
                                   subprocess.CompletedProcess([], 0, "ip=" + GOOD + "\n\n200", "")]
        self.assertEqual(self.p.claude_egress("https://example.com/", isolated=True), BAD)
        self.runner.assert_called_once()
