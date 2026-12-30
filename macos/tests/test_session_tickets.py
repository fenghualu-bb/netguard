"""Close confirmations must not follow a changing blocker during authentication."""
import signal
import unittest
from unittest.mock import patch

from netguard import freeze, held_sockets, recheck, service, session_actions, state, util
from test_recovery_cycle import Lab, quiet


def embedded(choices):
    return next(item for item in choices if item["kind"] == "embedded")


class SessionTickets(unittest.TestCase):
    def stale(self, lab, choice):
        with self.assertRaises(service.UserError):
            session_actions.close(lab.controller(), choice["ticket"], quiet)
        self.assertFalse(lab.marked(signal.SIGKILL))
        self.assertFalse(lab.marked(signal.SIGCONT))
        lab.blocked()

    def test_changing_blocker_in_same_group_invalidates_confirmation(self):
        with Lab(10, 12, 15, 23, 13, 16) as lab:
            lab.trigger()
            lab.live.add(15)
            with self.assertRaises(service.UserError):
                lab.release()
            before = lab.controller().write_status()
            old = embedded(before["session_choices"])
            lab.live.clear()
            lab.live.add(23)
            lab.advance()
            after = lab.status()
            new = embedded(after["session_choices"])
            self.assertEqual(before["session_wait_reason"], after["session_wait_reason"])
            self.assertTrue(old["blocked"] and new["blocked"])
            self.assertEqual(old["count"], new["count"])
            self.assertNotEqual(old["ticket"], new["ticket"])
            self.stale(lab, old)
            session_actions.close(lab.controller(), new["ticket"], quiet)
            self.assertEqual(set(lab.marked(signal.SIGKILL)), {12, 15, 23})
            lab.blocked()

    def test_cleared_wait_invalidates_ticket_even_while_still_isolated(self):
        with Lab(10, 12, 13, 16) as lab:
            lab.trigger()
            with patch.object(held_sockets, "_sockets", side_effect=lambda pid: "half" if pid == 12 else False):
                with self.assertRaises(service.UserError):
                    lab.release()
                old = embedded(lab.controller().write_status()["session_choices"])
                self.assertTrue(old["blocked"])
                with patch.object(util, "elapsed", return_value=util.elapsed() + recheck.WINDOW):
                    lab.advance(2)
                    self.assertEqual(old, embedded(lab.status()["session_choices"]))
            lab.advance()
            current = embedded(lab.status()["session_choices"])
            self.assertFalse(current["blocked"])
            self.stale(lab, old)

    def test_binding_ignores_attempt_count_and_order_but_not_half_close_or_risk(self):
        with Lab(10, 12, 13) as lab:
            lab.trigger()
            lab.live.update([12, 13])
            with self.assertRaises(service.UserError):
                lab.release()
            _, guard, _ = state.read_with_grant()

            def option(**changes):
                _, choices, _ = session_actions.describe(lab.s.sessions.manager(), lab.p, dict(guard, **changes))
                return embedded(choices)

            current = option()
            self.assertEqual(current, option(session_blockers=guard["session_blockers"][::-1], session_attempts=7))
            with self.assertRaises(freeze.Error):
                option(session_blockers=guard["session_blockers"] + [None])
            self.stale(lab, option(session_half_closed=True))
            self.stale(lab, option(session_risk=["egress_claude"]))
