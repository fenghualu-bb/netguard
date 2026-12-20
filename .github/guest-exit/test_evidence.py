"""Synthetic PKTAP metadata only. Does not run any network commands."""
import contextlib
import io
import unittest
from unittest.mock import patch

from evidence import Evidence


class PacketTests(unittest.TestCase):
    def setUp(self):
        self.e = Evidence()
        self.e.observe('(en0, proc curl:101, out) IP 192.0.2.2.1234 > 192.0.2.1.443: Flags [S]')
        self.e.observe('(en0, proc dig:102, out) IP 192.0.2.2.2222 > 192.0.2.3.53: 12+ A? www.apple.com.')
        self.e.observe('(utun2, proc Claude Helper:103, out) IP 198.18.0.1.321 > 198.18.0.4.443: Flags [S]')

    def valid(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.e.report()

    def test_controls_required(self):
        self.assertTrue(self.valid())
        self.e.tun_app = 0
        self.assertFalse(self.valid())

    def test_dns(self):
        self.e.observe('(en0, proc dig:102, out) IP 192.0.2.2.123 > 192.0.2.3.53: 1+ AAAA? api.anthropic.com.')
        self.assertEqual(self.e.daemon_dns, 1)
        self.assertFalse(self.valid())

    def test_helper(self):
        self.e.observe('(en1, proc Claude Helper:103, out) IP6 2001:db8::1.2345 > 2001:db8::2.443: UDP')
        self.assertEqual(self.e.physical_app, 1)
        self.assertFalse(self.valid())

    def test_loopback(self):
        self.e.observe('(lo0, proc Claude:103, out) IP 127.0.0.1.2345 > 127.0.0.1.1111: Flags [S]')
        self.assertTrue(self.valid())
        self.assertFalse(self.e.valid(explicit=True))
        self.e.observe('(utun2, proc curl:103, out) IP 198.18.0.1.321 > 198.18.0.4.443: Flags [S]')
        self.assertTrue(self.e.valid(explicit=True))

    def test_physical_app_dns_fails_both_modes(self):
        self.e.loopback = self.e.tun_control = 1
        self.e.observe('(en0, proc Claude Helper:103, out) IP 192.0.2.2.123 > 10.0.0.1.53: 1+ A? claude.ai.')
        self.assertEqual(self.e.counts['baseline', 'app', 'local-v4-udp-53'], 1)
        self.assertFalse(self.e.valid())
        self.assertFalse(self.e.valid(explicit=True))

    def test_system_resolver_during_recovery_also_fails(self):
        self.e.loopback = self.e.tun_control = 1
        self.e.phase = 'continuity-recovery'
        self.e.observe('(en0, proc mDNSResponder:103, out) IP 192.0.2.2.123 > 192.0.2.1.53: 1+ A? api.claude.ai.')
        self.assertEqual(self.e.counts['continuity-recovery', 'dns', 'mDNSResponder'], 1)
        self.assertFalse(self.e.valid())
        self.assertFalse(self.e.valid(explicit=True))

    def test_unknown_interface(self):
        self.e.observe('(other0, proc Claude:103, out) IP 192.0.2.2.123 > 192.0.2.3.443: UDP')
        self.assertFalse(self.valid())

    def test_resolver_details_cannot_disclose_questions_or_exempt_traffic(self):
        self.e.phase = 'ordinary-rotation-stall'
        self.e.first_app = 100
        output = io.StringIO()
        with patch('evidence.os.path.exists', side_effect=lambda p: p == 'stall-entered'), \
                patch('evidence.time.monotonic', return_value=162):
            for question in ('AAAA? desktop-app-updates.anthropic.com.', 'HTTPS? api.claude.ai.',
                             'A? PRIVATE.claude.ai.', 'UNSUPPORTED? PRIVATE.claude.ai.'):
                self.e.observe('(en0, proc mDNSResponder:71236, out) IP 192.0.2.2.123 > 192.0.2.1.53: 1+ ' + question)
        with contextlib.redirect_stdout(output):
            self.assertFalse(self.e.report())
        self.assertEqual(self.e.dns, 4)
        for group in ('updater AAAA', 'api HTTPS', 'other A', 'other unknown'):
            self.assertIn(group + ' stall-entered app+60s 1', output.getvalue())
        for secret in ('PRIVATE', 'claude.ai', 'anthropic.com', '192.0.2', '71236', 'UNSUPPORTED'):
            self.assertNotIn(secret, output.getvalue())

    def test_relaunch_rejects_new_traffic_even_to_loopback_or_tun(self):
        self.e.phase = 'locked-relaunch'
        self.e.observe('(lo0, proc Claude:103, out) IP 127.0.0.1.123 > 127.0.0.1.45: Flags [F.], length 0')
        self.e.observe('(utun1, proc curl:102, out) IP 198.18.0.1.321 > 198.18.0.2.443: Flags [S]')
        self.assertTrue(self.valid())
        for attempt in ('Flags [S]', 'UDP', 'Flags [P.], length 1'):
            self.e.observe('(utun1, proc Claude Helper:104, out) IP 198.18.0.1.321 > 198.18.0.4.443: ' + attempt)
            self.e.observe('(lo0, proc Claude:103, out) IP 127.0.0.1.123 > 127.0.0.1.45: ' + attempt)
        self.assertEqual(self.e.relaunch_traffic, 6)
        self.assertFalse(self.valid())
