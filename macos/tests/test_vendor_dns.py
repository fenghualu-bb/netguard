"""All sockets, registrations and interfaces are fakes. Never change the host."""
import struct
import unittest
from unittest import mock

from netguard import vendor_dns as dns
from test_direct_mode import enabled
from test_vendor_packets import header, query


class VendorDNS(unittest.TestCase):
    @mock.patch.object(dns.secrets, 'randbits', return_value=1234)
    @mock.patch.object(dns.socket, 'socket')
    def test_query_bound_to_tun_only(self, factory, _):
        sock = factory.return_value.__enter__.return_value
        sock.getsockname.return_value = ('198.18.0.1', 7000)
        good = (struct.pack('!6H', 1234, 0x8180, 1, 1, 0, 0) + query()[12:]
                + struct.pack('!HHHIH4s', 0xc00c, 1, 1, 60, 4, bytes([198, 18, 0, 9])))
        sock.recv.return_value = good
        self.assertEqual(dns._query('claude.ai', 15), '198.18.0.9')
        sock.setsockopt.assert_called_once_with(dns.socket.IPPROTO_IP, dns.IP_BOUND_IF, 15)
        sock.connect.assert_called_once_with((dns.ENDPOINT, 53))
        sock.sendall.assert_called_once_with(query())
        for bad in (good[1:], good + b'x', good.replace(b'claude', b'foobar'),
                    good[:-4] + bytes([192, 0, 2, 1]), good[:1] + b'x' + good[2:]):
            sock.recv.return_value = bad
            self.assertIsNone(dns._query('claude.ai', 15))
        sock.reset_mock()
        sock.getsockname.return_value = ('192.0.2.5', 7000)
        self.assertIsNone(dns._query('claude.ai', 15))
        sock.sendall.assert_not_called()

    @mock.patch.object(dns.veto, 'exists', return_value=False)
    @mock.patch.object(dns.state, 'read_with_grant', return_value=({}, {}, {'verified': 1}))
    @mock.patch.object(dns, '_query', return_value='198.18.1.5')
    @mock.patch.object(dns, '_binding')
    def test_recheck_after_response(self, binding, upstream, read, veto):
        svc = mock.Mock()
        for after, count in (((8,), 1), ((9,), 0), (None, 0), (OSError(), 0)):
            binding.side_effect = [(8,), after]
            self.assertEqual(header(dns.respond(svc, query()))[3], count)
        upstream.reset_mock()
        veto.return_value = True
        self.assertEqual(header(dns.respond(svc, query()))[1] & 15, 3)
        veto.return_value = False
        read.return_value = {}, {}, None
        self.assertEqual(header(dns.respond(svc, query()))[1] & 15, 3)
        upstream.assert_not_called()

    @mock.patch.object(dns.continuity, 'enabled', return_value=True)
    @mock.patch.object(dns.socket, 'if_nametoindex', return_value=8)
    def test_binding_matches_persisted_grant(self, _, __):
        svc = enabled(self, require_claudeguard=False, exit_check='claude',
                      require_global_mode=True, claude_cleanup='off')[0]
        svc.tick()
        self.assertTrue(dns._binding(svc))
        with mock.patch.object(svc.probes, 'tun_binding', return_value='stale'):
            self.assertIsNone(dns._binding(svc))
        svc._vendor_dns_failed = True
        for _ in range(2):
            guard = svc.tick()
            self.assertTrue(guard['lockdown'] and guard['manual_required'])
            self.assertIsNone(dns._binding(svc))

    @mock.patch.object(dns.sys, 'platform', 'darwin')
    @mock.patch.object(dns.os, 'geteuid', return_value=0)
    @mock.patch.object(dns.continuity, 'enabled', return_value=True)
    @mock.patch.object(dns.continuity, 'trusted_marker', return_value=False)
    @mock.patch.object(dns.vendor_store, 'register')
    @mock.patch.object(dns.threading, 'Thread')
    @mock.patch.object(dns, '_UDP')
    @mock.patch.object(dns, '_TCP')
    def test_opt_in_and_close_order(self, tcp, udp, thread, register, marker, *_):
        svc = mock.Mock(cfg={'tun_v4': str(dns.FAKE), 'proxy_down': 'direct'}, _vendor_dns_failed=False)
        with dns.supplemental(svc):
            tcp.assert_not_called()
        marker.return_value = True
        t, u = [factory.return_value.__enter__.return_value for factory in (tcp, udp)]
        t.server_address = dns.LOOP, 12345
        calls = []
        register.return_value.close.side_effect = lambda: calls.append('unregister')
        t.shutdown.side_effect = lambda: calls.append('tcp')
        u.shutdown.side_effect = lambda: calls.append('udp')
        with dns.supplemental(svc):
            udp.assert_called_once_with((dns.LOOP, 12345), dns._Handler)
            register.assert_called_once_with(dns.vendor_packets.NAMES, 12345)
            self.assertFalse(calls)
        self.assertEqual(calls, ['unregister', 'tcp', 'udp'])
        register.side_effect = OSError()
        with dns.supplemental(svc):
            self.assertTrue(svc._vendor_dns_failed)
            self.assertEqual(calls[-2:], ['tcp', 'udp'])
