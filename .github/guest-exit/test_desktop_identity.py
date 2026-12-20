"""Process identity checks on synthetic tables. No app launch or live probe."""
import contextlib
import io
import subprocess
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'macos/ci'))
import tun

FIRST = (10, (2000, 0))
NEW = (11, (2001, 0))


def response(data=b'', rc=0):
    return subprocess.CompletedProcess([], rc, data, b'')


class VendorDNS(unittest.TestCase):
    entry = b'resolver #4\n  domain : claude.ai\n  nameserver[0] : 127.0.0.1\n'

    def test_scoped_port_requires_exact_domain_and_loopback(self):
        good = self.entry + b'  port : 51723\n'
        for entry, expected in ((good, 51723), (good.replace(b'claude.ai', b'notclaude.ai'), None),
                                (good.replace(b'127.0.0.1', b'192.0.2.4'), None),
                                (good.replace(b'51723', b'53'), None),
                                (good + b'  nameserver[1] : 192.0.2.4\n', None)):
            with patch.object(tun.d, 'private_run', return_value=response(entry)):
                self.assertEqual(tun.vendor_port(), expected)

    def test_lookup_port_only_for_published_local_resolver(self):
        keys = b'subKey [0] = State:/Network/Service/00000000-0000-0000-0000-000000000001/DNS\n'
        data = (b'ServerAddresses : <array> {\n  0 : 127.0.0.1\n}\nServerPort : 57123\n'
                b'SupplementalMatchDomains : <array> {\n  0 : claude.ai\n}\n')
        with patch.object(tun.d, 'private_run', return_value=response(self.entry)), \
                patch.object(tun.subprocess, 'run', side_effect=[response(keys), response(data)]):
            self.assertEqual(tun.vendor_port(), 57123)

    def control(self, active, *results, dns=0):
        with patch.object(tun, 'vendor_port', return_value=57123), patch.object(tun, 'locked', return_value=True), \
                patch.object(tun.PROBE, 'tun_interface', return_value=None), \
                patch.object(tun, 'tunnel_up', return_value=active), \
                patch.object(tun.d, 'private_run', side_effect=results) as run, contextlib.redirect_stdout(io.StringIO()):
            tun.vendor_control(Mock(dns=dns, physical_app=0), active=active)
            name = run.call_args_list[0][0][0][-1]
            self.assertRegex(name, r'^ng-check-[0-9a-f]{20}\.claude\.ai$')
            if not active:
                dig = run.call_args_list[1][0][0]
                self.assertEqual(dig[:4], [tun.paths.DIG, '@127.0.0.1', '-p', '57123'])
                self.assertIn(name + '.', dig)

    def test_tun_up_requires_exclusively_fake_answers(self):
        fake = b'ip_address: 198.18.0.17\n'
        self.control(True, response(fake))
        for data in (b'', b'ip_address: 192.0.2.14\n', fake + b'ipv6_address: 2001:db8::1\n'):
            with self.assertRaises(SystemExit):
                self.control(True, response(data))
        with self.assertRaises(SystemExit):
            self.control(True, response(fake), dns=1)

    def test_tun_down_needs_system_miss_local_nxdomain_and_clean_capture(self):
        negative = response(b';; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n')
        self.control(False, response(), negative)
        for first, second in ((response(), response(b'status: SERVFAIL,')), (response(), response(rc=9)),
                              (response(rc=1), negative), (response(b'ip_address: 198.18.0.4'), negative)):
            with self.assertRaises(SystemExit):
                self.control(False, first, second)
        with self.assertRaises(SystemExit):
            self.control(False, response(), negative, dns=1)


class DesktopIdentity(unittest.TestCase):
    def test_system_resolver_control_needs_only_tun_answers(self):
        for rc, ips, ok in [(0, ["198.18.0.7"], True), (0, [], False),
                            (0, ["192.0.2.1"], False), (1, ["198.18.0.7"], False),
                            (0, ["198.18.0.7", "192.0.2.1"], False)]:
            data = ''.join('ip_address: ' + ip + '\n' for ip in ips).encode()
            call = subprocess.CompletedProcess([], rc, data, b'')
            with patch.object(tun.d, "private_run", return_value=call), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tun.resolver_control('example.test'), ok)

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
