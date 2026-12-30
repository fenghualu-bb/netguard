"""Synthetic interrupted responses, stopped sessions, and exact PF handoff."""
import json
import signal
import socket
import struct
import unittest
from unittest.mock import patch

from netguard import held_sockets as hs, quick, service, state
from test_quick_budget import Schedule
from test_recovery_cycle import Lab, PIN, ALT

KEY = ("198.18.0.1", 54321, "198.18.0.58", 443)
OTHER = (KEY[0], 54322, KEY[2], 443)
CUT = quick.Sample(interrupted=True, changed=True, partial_target=PIN, incomplete="partial_field")


def record():
    raw = bytearray(hs.SOCKET_SIZE)
    struct.pack_into("=iii", raw, 176, 1, 6, 2)
    struct.pack_into("=H", raw, 192, 0x122)
    struct.pack_into("=I", raw, 208, 24)  # unread data need not be discarded
    struct.pack_into("=i", raw, 256, 2)
    struct.pack_into("=II", raw, 264, socket.htons(KEY[3]), socket.htons(KEY[1]))
    raw[288] = 1
    raw[308:312] = socket.inet_aton(KEY[2])
    raw[324:328] = socket.inet_aton(KEY[0])
    struct.pack_into("=i", raw, 344, 5)
    return raw


class RetirementTests(unittest.TestCase):
    def test_parse_only_unambiguous_receive_closed_stream(self):
        self.assertTrue(hs._active(record()))
        self.assertEqual(hs.half_tuple(record()), KEY)
        self.assertIsNone(hs.half_tuple(record()[:-1]))
        for offset, value in ((176, 2), (180, 17), (184, 30), (192, 2), (192, 0x26),
                              (192, 0x8022), (194, 1), (196, 1), (232, 1),
                              (256, 1), (264, 0), (268, 65536), (288, 3), (344, 4)):
            with self.subTest(offset=offset, value=value):
                data = record()
                struct.pack_into("=I", data, offset, value)
                self.assertIsNone(hs.half_tuple(data))

    def setup_hold(self, lab, pid=12, keys=(KEY,), queues=(KEY,), source=KEY[0]):
        lab.trigger()
        lab.drop(10)  # Desktop is gone, its embedded CLI is still stopped
        lab.p.interfaces = lambda: {"utun5": {"flags": ["UP"], "inet": [source]}}
        lab.p.handoff_tcp = lambda _: [list(k) for k in queues] if queues is not None else None
        lab.stack.enter_context(patch.object(hs, "_sockets", side_effect=lambda p:
                                              hs._Half(keys) if p == pid else False))

    def preserved(self, lab):
        self.assertFalse(lab.marked(signal.SIGKILL) or lab.marked(signal.SIGTERM))
        self.assertFalse(lab.marked(signal.SIGCONT))
        lab.blocked()

    def test_orphan_or_independent_code_preserves_other_sessions_and_browser(self):
        for pid in (12, 13):
            with self.subTest(pid=pid), Lab(10, 12, 13, 14, 16) as lab:
                self.setup_hold(lab, pid, (KEY, OTHER), (KEY, OTHER))
                lab.release()
                self.preserved(lab)
                lab.advance()
                self.assertTrue(lab.grant())
                self.assertEqual(set(lab.marked(signal.SIGCONT)), {12, 13, 14})
                self.assertFalse(lab.marked(signal.SIGKILL))
                self.assertEqual(state.read()[0]["retired_tcp"], [list(KEY), list(OTHER)])
                self.assertNotIn("session_half_closed", lab.status())
                self.assertNotIn(str(KEY[1]), json.dumps(lab.status().get("session_choices")))
                # Keep the denies through subsequent ordinary ticks.
                lab.advance()
                self.assertIn("ng_retired_1", lab.pf.anchor_text)

    def test_incomplete_or_foreign_handoff_never_resumes(self):
        for options in (dict(queues=None), dict(queues=()), dict(queues=(OTHER,)),
                        dict(keys=(KEY, OTHER)), dict(source="198.18.0.99")):
            with self.subTest(options=options), Lab(10, 12, 13, 16) as lab:
                self.setup_hold(lab, **options)
                lab.release()
                lab.advance()
                self.preserved(lab)
                display = lab.status()
                if options.get("queues", ()) is None:
                    self.assertEqual(display["session_stage"], "transport_wait")
                    self.assertNotIn("session_half_closed", display)
                else:
                    self.assertTrue(display["session_half_closed"])
                    self.assertNotIn(KEY[2], display["session_wait_reason"])

    def test_unreadable_source_has_no_session_to_blame(self):
        with Lab(10, 12, 13, 16) as lab:
            self.setup_hold(lab)
            lab.p.interfaces = lambda: {}
            lab.release()
            lab.advance()
            self.preserved(lab)
            self.assertEqual(lab.s.read_guard()["session_wait"], "unreadable")
            self.assertFalse(lab.s.read_guard()["session_blockers"])

    def test_no_relaxation_for_other_endpoints_or_another_descriptor(self):
        for key in (("127.0.0.1", 54321, "127.0.0.1", 443), (KEY[0], 443, KEY[2], 443),
                    (KEY[0], KEY[1], KEY[2], 80), (KEY[0], KEY[1], "198.18.0.60", 443),
                    (KEY[0], KEY[1], ALT, 443), ("198.18.0.79", 54321, KEY[2], 443)):
            with self.subTest(key=key), Lab(10, 12, 13, 16) as lab:
                self.setup_hold(lab, keys=(KEY, key))
                with self.assertRaises(service.UserError):
                    lab.release()
                self.preserved(lab)
                self.assertTrue(lab.status()["session_half_closed"])

    def test_late_socket_or_missing_rule_reisolates_without_resume(self):
        for change in ("handler", "owner", "established", "readback"):
            with self.subTest(change=change), Lab(10, 12, 13, 16) as lab:
                self.setup_hold(lab)
                lab.release()
                normal = hs.Retirement.installed

                def installed(retirement, svc, st):
                    if change == "readback":
                        with patch.object(svc.pf, "anchor_rules", return_value=""):
                            return normal(retirement, svc, st)
                    pid = 13 if change == "owner" else 12
                    row = hs._Half([KEY if change == "owner" else OTHER])
                    hs._sockets.side_effect = lambda p: ("tcp" if change == "established" else row) if p == pid else False
                    return normal(retirement, svc, st)

                with patch.object(hs.Retirement, "installed", installed):
                    lab.advance()
                self.preserved(lab)

    def test_missing_denies_at_first_signal_and_rotated_mapping_on_second_hold(self):
        with Lab(10, 12, 13, 16) as lab:
            self.setup_hold(lab)
            lab.release()
            original = lab.s.sessions.manager().resume

            def interrupted(authorized):
                with patch.object(lab.s.pf, "anchor_rules", return_value=""):
                    return original(authorized)

            with patch.object(lab.s.sessions.manager(), "resume", side_effect=interrupted):
                lab.advance()
            lab.blocked()
            self.assertFalse(lab.marked(signal.SIGCONT))
        with Lab(10, 12, 13, 16) as lab:
            self.setup_hold(lab)
            lab.resume()
            lab.signals.clear()
            lab.p.fake_ips = ["198.18.0.79"]
            lab.trigger()
            with self.assertRaises(service.UserError):
                lab.release()
            self.preserved(lab)

    def interrupted(self, lab, cut=CUT, peer=quick.Sample(timed_out=True)):
        lab.c.advance(4)
        trace = Schedule((.25, cut), (.8, peer))

        def check(attempt, whitelist, *, stats, still_valid, **kw):
            with patch.object(quick, "check", original):
                answer = trace.run(whitelist, valid=still_valid(), **kw)
            stats.update(trace.stats)
            return answer

        original = quick.check
        with patch.object(quick, "check", check), patch.object(
                lab.s, "_review_timeout", side_effect=AssertionError("in-session grant")):
            self.assertTrue(lab.s.fast_egress_due())
            lab.s.tick()
        self.preserved(lab)

    def test_cut_isolation_then_two_checks_and_new_tunnel_proof(self):
        with Lab(10, 12, 13, 16) as lab:
            self.interrupted(lab)
            self.assertTrue(lab.s._timeout_recovery.held)
            lab.drop(10)
            lab.p.interfaces = lambda: {"utun5": {"flags": ["UP"], "inet": [KEY[0]]}}
            lab.p.handoff_tcp = lambda _: [list(KEY)]
            with patch.object(hs, "_sockets", side_effect=lambda p: hs._Half([KEY]) if p == 12 else False), \
                    patch.object(lab.p, "held_tun", wraps=lab.p.held_tun) as tunnel:
                for _ in range(2):
                    lab.advance()
                    self.preserved(lab)
                tunnel.assert_not_called()
                lab.advance()
                tunnel.assert_called_once()
                self.assertTrue(lab.grant())
                self.assertEqual(set(lab.marked(signal.SIGCONT)), {12, 13})
                self.assertFalse(lab.marked(signal.SIGKILL))

    def test_mismatch_and_missing_tunnel_proof_veto(self):
        for bad in (None, ALT):
            with self.subTest(bad=bad), Lab(10, 12, 13, 16) as lab:
                self.interrupted(lab)
                with patch.object(lab.p, "held_tun", return_value=bad):
                    for _ in range(3):
                        lab.advance()
                        self.preserved(lab)
                if bad:
                    self.assertTrue(lab.s.read_guard()["manual_required"])

    def test_partial_conflict_or_no_proof_never_starts_recovery(self):
        for cut, peer in ((CUT._replace(partial_target=ALT), quick.Sample(ip=PIN)),
                          (CUT, quick.Sample(ip=ALT)), (CUT, CUT),
                          (CUT._replace(partial_target="", incomplete="partial_other"), quick.Sample(ip=PIN))):
            with self.subTest(cut=cut, peer=peer), Lab(10, 12, 13, 16) as lab:
                self.interrupted(lab, cut, peer)
                self.assertIsNone(lab.s._timeout_recovery)
                for _ in range(3):
                    lab.advance()
                    self.preserved(lab)
