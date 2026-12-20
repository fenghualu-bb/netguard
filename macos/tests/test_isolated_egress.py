"""Isolation must remain enforced until the same Claude HTTPS exit is verified."""
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from fakes import make_service
from netguard import config, paths
from netguard.probes import Probes
from netguard.service import UserError


class IsolatedProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, 'config.yaml')
        self.calls = []
        self.owner = 'p50\nu0\n'
        self.curl_rc = 0
        self.curl_body = 'ip=203.0.113.10\n'
        self.probe = Probes(config.validate({}), runner=self.run_fake)
        self.probe.flclash_config = lambda: {'source': 'config.yaml', 'path': self.path}
        self.probe.find_core = lambda: [{'pid': 50, 'uid': 0, 'gid': 20, 'privileged': True}]
        self.write('mixed-port: 7890\nsocks-port: 0\n')

    def write(self, text):
        with open(self.path, 'w') as stream:
            stream.write(text)

    def run_fake(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[0] == '/usr/sbin/lsof':
            return subprocess.CompletedProcess(argv, 0, self.owner, '')
        self.assertEqual(argv[0], paths.CURL)
        return subprocess.CompletedProcess(argv, self.curl_rc, self.curl_body + "\n200", '')

    def test_same_https_endpoint_through_verified_loopback_socks(self):
        url = self.probe.cfg['claude_check_url']
        self.assertEqual(self.probe.claude_egress(url, isolated=True), '203.0.113.10')
        self.assertIn('-iTCP:7890', self.calls[0])
        curl = self.calls[1]
        self.assertEqual(curl[-1], url)
        self.assertEqual(curl[curl.index('--socks5-hostname') + 1], '127.0.0.1:7890')
        self.assertEqual(curl[curl.index('--noproxy') + 1], '')
        self.assertEqual(curl[1], '-q')  # .curlrc cannot weaken TLS or redirect this probe
        self.assertNotIn('-k', curl)
        self.assertNotIn('--insecure', curl)

    def test_unisolated_egress_still_uses_direct_tun_probe(self):
        self.probe.tun_interface = lambda: 'utun3'
        self.probe.tun_binding = lambda _: 'instance'
        self.probe.route_interface = lambda *args: 'utun3'
        self.probe.tun_addresses = mock.Mock(return_value=['198.18.0.9'])
        self.assertEqual(self.probe.claude_egress('https://claude.ai/cdn-cgi/trace'), '203.0.113.10')
        self.probe.tun_addresses.assert_called_once_with(['claude.ai'], ipv4_only=True, interface='utun3')
        self.assertIn('claude.ai:443:198.18.0.9', self.calls[0])
        self.assertEqual(len(self.calls), 1)
        self.assertNotIn('--socks5-hostname', self.calls[0])
        self.assertEqual(self.calls[0][self.calls[0].index('--noproxy') + 1], '*')
        self.assertEqual(self.calls[0][self.calls[0].index('--interface') + 1], 'if!utun3')

    def test_full_check_retries_only_the_same_pinned_target(self):
        url = 'https://claude.ai/cdn-cgi/trace'
        self.probe.tun_interface = lambda: 'utun3'
        self.probe.route_interface = lambda *args: 'utun3'
        for binding, addr, attempts in [('original', '198.18.0.9', 2), ('changed', '198.18.0.9', 1),
                                        ('original', '198.18.0.8', 1)]:
            self.calls.clear()
            self.probe.tun_binding = mock.Mock(side_effect=['original', binding])
            self.probe.tun_addresses = mock.Mock(side_effect=[['198.18.0.9'], [addr]])
            self.curl_rc = 35
            self.curl_body = ''
            self.assertIsNone(self.probe.claude_egress(url))
            self.assertEqual(len(self.calls), attempts)
            for args in self.calls:
                self.assertEqual(args[args.index('--interface') + 1], 'if!utun3')
                self.assertEqual(args[args.index('--resolve') + 1], 'claude.ai:443:198.18.0.9')
        self.calls.clear()
        self.probe.tun_addresses = mock.Mock(return_value=['198.18.0.9'])
        self.probe.tun_binding = lambda _: None
        self.assertIsNone(self.probe.claude_egress(url))
        self.assertFalse(self.calls)

    def test_physical_and_short_checks_never_retry(self):
        self.curl_rc = 35
        self.curl_body = ''
        self.probe.tun_binding = lambda _: 'original'
        for iface, timeout, resolve in [('en0', 8, None), ('if!utun3', 8, None),
                                        ('if!utun3', 2, 'claude.ai:443:198.18.0.9')]:
            self.calls.clear()
            self.assertIsNone(self.probe.egress('https://claude.ai/', interface=iface,
                                               max_time=timeout, resolve=resolve))
            self.assertEqual(len(self.calls), 1)

    def test_no_system_fallback_for_missing_or_ambiguous_tun_answer(self):
        self.probe.tun_interface = lambda: 'utun3'
        self.probe.route_interface = lambda *args: 'utun3'
        for answers in ([], ['198.18.0.9', '198.18.0.10']):
            self.probe.tun_addresses = mock.Mock(return_value=answers)
            self.assertIsNone(self.probe.claude_egress('https://claude.ai/'))
        self.assertEqual(self.probe.resolve_public(['claude.ai'], via='system'), {'claude.ai': []})
        self.assertFalse(self.calls)

    def test_bound_query_requires_an_interface_and_route(self):
        self.probe.interfaces = lambda: {'utun3': {'inet': ['198.18.0.1']}}
        self.probe.route_interface = lambda *_: 'en0'
        self.assertEqual(self.probe.tun_addresses(['claude.ai'], interface='utun3'), [])
        self.assertFalse(self.calls)
        self.probe.route_interface = lambda *_: 'utun3'
        self.probe.runner = mock.Mock(return_value=subprocess.CompletedProcess([], 0, '198.18.0.7', ''))
        self.assertEqual(self.probe.tun_addresses(['claude.ai'], interface='utun3', ipv4_only=True), ['198.18.0.7'])
        self.assertIn('198.18.0.1', self.probe.runner.call_args.args[0])

    def test_untrusted_or_ambiguous_listener_never_gets_a_request(self):
        for owner in ('', 'p60\nu501\n', 'p50\nu501\n', 'p50\n',
                      'p50\nu0\np60\nu501\n', 'p60\nu0\n'):
            with self.subTest(owner=owner):
                self.owner = owner
                self.calls.clear()
                self.assertIsNone(self.probe.claude_egress('https://claude.ai/', isolated=True))
                self.assertFalse(any(c[0] == paths.CURL for c in self.calls))

    def test_missing_or_unprivileged_core_fails_closed(self):
        for cores in ([], [{'pid': 50, 'privileged': False}]):
            self.probe.find_core = lambda: cores
            self.assertIsNone(self.probe.claude_egress('https://claude.ai/', isolated=True))
        self.assertEqual(self.calls, [])

    def test_ports_are_validated_and_cannot_supply_remote_proxy(self):
        for yaml in ('mixed-port: -1\n', 'mixed-port: 65536\n', 'mixed-port: example.com:7890\n',
                     'mixed-port: 7890\nmixed-port: 7891\n', 'mixed-port: 0\n',
                     '  mixed-port: 7890\n', 'mixed-port: 7890; echo bad\n'):
            with self.subTest(yaml=yaml):
                self.write(yaml)
                self.calls.clear()
                self.assertIsNone(self.probe.claude_egress('https://claude.ai/', isolated=True))
                # At most a read-only lsof of the core's own listeners; never a request.
                self.assertFalse(any(c[0] == paths.CURL for c in self.calls))
                self.assertTrue(all(c[0] == '/usr/sbin/lsof' for c in self.calls))

    def test_socks_only_config_and_quoted_port(self):
        self.write('mixed-port: 0\nsocks-port: "7891" # local\n')
        self.assertEqual(self.probe.isolated_proxy(), '127.0.0.1:7891')
        self.assertIn('-iTCP:7891', self.calls[0])

    def test_missing_config_or_listener_query_failure_fails_closed(self):
        os.unlink(self.path)
        self.assertIsNone(self.probe.isolated_proxy())
        self.write('mixed-port: 7890\n')
        self.probe.runner = lambda argv, **kw: subprocess.CompletedProcess(argv, 1, 'p50\nu0\n', '')
        self.assertIsNone(self.probe.isolated_proxy())

    def test_failed_tls_timeout_or_unparseable_trace_has_no_fallback(self):
        for code, body in ((28, ''), (60, 'ip=203.0.113.10\n'), (0, '<html>blocked</html>')):
            with self.subTest(code=code, body=body):
                self.curl_rc, self.curl_body = code, body
                self.calls.clear()
                self.assertIsNone(self.probe.claude_egress('https://claude.ai/', isolated=True))
                requests = [call for call in self.calls if call[0] == paths.CURL]
                self.assertEqual(len(requests), 2 if code == 28 else 1)
                self.assertTrue(all("--socks5-hostname" in call for call in requests))

    def test_transient_tls_failure_retries_only_a_reverified_listener(self):
        runner = self.run_fake
        responses = iter([(35, ''), (0, 'ip=203.0.113.10\n')])

        def run(argv, **kwargs):
            if argv[0] == paths.CURL:
                self.curl_rc, self.curl_body = next(responses)
            return runner(argv, **kwargs)

        self.probe.runner = run
        self.assertEqual(self.probe.claude_egress('https://claude.ai/', isolated=True), '203.0.113.10')
        self.assertEqual([call[0] for call in self.calls],
                         ['/usr/sbin/lsof', paths.CURL, '/usr/sbin/lsof', paths.CURL])

    def test_verge_uses_live_port_and_never_reads_flclash_yaml(self):
        self.probe.find_core = lambda: [{'pid': 50, 'uid': 0, 'gid': 20, 'privileged': True,
                                        'proxy_client': 'Clash Verge'}]
        self.probe.flclash_config = mock.Mock(side_effect=AssertionError("stale FlClash config"))
        self.probe.verge_config = lambda _: {'client': 'Clash Verge', 'mode': 'global', 'ports': [7897]}
        self.assertEqual(self.probe.isolated_proxy(), '127.0.0.1:7897')
        self.assertIn('-iTCP:7897', self.calls[0])
        self.probe.verge_config = lambda _: {'client': 'Clash Verge', 'mode': 'rule', 'ports': [7897]}
        self.calls.clear()
        self.assertIsNone(self.probe.isolated_proxy())
        self.assertEqual(self.calls, [])

    def test_known_flclash_direct_mode_never_gets_a_socks_request(self):
        self.probe.flclash_config = lambda: {'source': 'config.yaml', 'path': self.path, 'mode': 'direct'}
        self.assertIsNone(self.probe.isolated_proxy())
        self.assertEqual(self.calls, [])

    def test_verge_controller_rejects_a_socket_with_another_peer(self):
        self.probe.console_user = lambda: ('test', 501)
        core = [{'pid': 50, 'privileged': True}]
        with mock.patch('netguard.probes.socket.socket') as connect, \
                mock.patch('netguard.probes.control.peer_pid', return_value=51):
            connection = connect.return_value.__enter__.return_value
            self.assertIsNone(self.probe.verge_config(core)['mode'])
            connection.sendall.assert_not_called()

    def test_stale_flclash_port_is_replaced_by_a_verified_core_listener(self):
        self.write('mixed-port: 7890\n')

        def run(argv, **kwargs):
            self.calls.append(list(argv))
            if '-iTCP:7890' in argv:
                output = 'p70\nu501\n'
            elif '-p' in argv:
                output = 'p50\nn127.0.0.1:7891\n'
            else:
                self.assertIn('-iTCP:7891', argv)
                output = 'p50\nu0\n'
            return subprocess.CompletedProcess(argv, 0, output, '')

        self.probe.runner = run
        self.assertEqual(self.probe.isolated_proxy(), '127.0.0.1:7891')


class IsolationReleaseRegressionTests(unittest.TestCase):
    def setup_locked(self):
        svc, pf, pr, *_ = make_service(self)
        svc.enable(out=lambda *_: None)
        pr.egress_ip = '192.0.2.50'
        svc.tick()
        self.assertTrue(svc.read_guard()['lockdown'])
        self.assertTrue(pf.table)
        pr.egress_ip = '203.0.113.10'
        ordinary = pr.egress
        def direct(url, max_time=8):
            return None if 'claude' in url and pf.table else ordinary(url, max_time)
        def control(url, isolated=False, max_time=8):
            self.assertTrue(isolated)
            self.assertTrue(svc.read_state()['claude_block'])
            self.assertTrue(pf.table)  # do not clear isolation in order to pass
            return pr.claude_ip
        pr.egress = direct
        pr.claude_egress = control
        return svc, pf, pr

    def test_release_checks_same_endpoint_while_fake_ip_table_is_still_populated(self):
        svc, pf, pr = self.setup_locked()
        svc.release(out=lambda *_: None)
        self.assertFalse(svc.read_guard()['lockdown'])
        self.assertFalse(svc.read_state()['claude_block'])
        self.assertFalse(pf.table)

    def test_release_keeps_isolation_if_claude_probe_fails_or_exit_is_not_allowed(self):
        svc, pf, pr = self.setup_locked()
        for ip in (None, '192.0.2.50'):
            pr.claude_ip = ip
            with self.assertRaises(UserError):
                svc.release(out=lambda *_: None)
            self.assertTrue(svc.read_guard()['lockdown'])
            self.assertTrue(svc.read_state()['claude_block'])
            self.assertTrue(pf.table)

    def test_successful_proxy_trace_does_not_override_claudeguard(self):
        svc, pf, pr = self.setup_locked()
        for info in ({"state": "offline"}, {"state": "allowed", "network_blocked": True}):
            pr.cg.update(info)
            with self.assertRaisesRegex(UserError, "ClaudeGuard"):
                svc.release(out=lambda *_: None)
            self.assertTrue(svc.read_guard()['lockdown'])
            self.assertTrue(pf.table)

    def test_release_refuses_when_tun_moves_during_the_trace(self):
        svc, pf, pr = self.setup_locked()
        check = pr.claude_egress

        def trace(url, isolated=False):
            ip = check(url, isolated=isolated)
            pr.tun = "utun6"
            return ip

        pr.claude_egress = trace
        with self.assertRaisesRegex(UserError, "TUN 或路由发生变化"):
            svc.release(out=lambda *_: None)
        self.assertTrue(svc.read_guard()['lockdown'])
        self.assertTrue(pf.table)

    def test_pauses_target_trace_when_locked_with_pf_off_or_missing_tun_route(self):
        svc, _, pr, *_ = make_service(self)
        pr.claude_egress = mock.Mock(side_effect=AssertionError("unexpected Claude request"))
        state = svc.read_state()
        state["claude_block"] = True
        _, obs = svc.observe(state)
        self.assertIn("断网保护未开启", obs["claude_egress_why"])
        state["claude_block"] = False
        pr.route = "en0"
        _, obs = svc.observe(state)
        self.assertIn("路由经过 TUN", obs["claude_egress_why"])
        pr.claude_egress.assert_not_called()

    def test_proxy_success_does_not_bypass_other_release_checks(self):
        for failure in ('tun', 'ordinary', 'mode', 'helper', 'foreign_rule'):
            with self.subTest(failure=failure):
                svc, pf, pr = self.setup_locked()
                if failure == 'tun':
                    pr.tun = None
                elif failure == 'ordinary':
                    pr.egress_ip = '192.0.2.50'
                elif failure == 'mode':
                    pr.mode = 'rule'
                elif failure == 'helper':
                    pr.cg['helper_loaded'] = False
                else:
                    pf.main_extra = ['pass out all flags any keep state']
                with self.assertRaises(UserError):
                    svc.release(out=lambda *_: None)
                self.assertTrue(svc.read_state()['claude_block'])
                self.assertTrue(pf.table)

    def test_unisolate_also_checks_before_dropping_fake_ip_table(self):
        svc, pf, pr, *_ = make_service(self)
        svc.enable(out=lambda *_: None)
        svc.isolate(out=lambda *_: None)
        def control(url, isolated=False, **kw):
            self.assertTrue(isolated)
            self.assertTrue(pf.table)
            self.assertTrue(svc.read_state()['claude_block'])
            return '203.0.113.10'
        pr.claude_egress = control
        svc.unisolate(out=lambda *_: None)
        self.assertFalse(svc.read_state()['claude_block'])
        self.assertFalse(pf.table)


class CorePortDiscoveryTests(unittest.TestCase):
    """FlClash 0.9.4 may leave mixed-port: 0 in the file and pick the port at run time."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, 'config.yaml')
        with open(self.path, 'w') as stream:
            stream.write('mixed-port: 0\n')
        self.calls = []
        self.probe = Probes(config.validate({}), runner=self.run_fake)
        self.probe.flclash_config = lambda: {'source': 'config.yaml', 'path': self.path}
        self.probe.find_core = lambda: [{'pid': 50, 'uid': 0, 'gid': 20, 'privileged': True}]

    def run_fake(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[0] == '/usr/sbin/lsof' and '-p' in argv:  # the core's own listeners
            return subprocess.CompletedProcess(argv, 0, 'p50\nn127.0.0.1:9090\nn127.0.0.1:7890\nn192.168.1.5:8000\n', '')
        if argv[0] == '/usr/sbin/lsof':  # owner of one port
            return subprocess.CompletedProcess(argv, 0, 'p50\nu0\n', '')
        proxy = argv[argv.index('--socks5-hostname') + 1]
        ok = proxy.endswith(':7890')  # 9090 is the controller API, not SOCKS
        return subprocess.CompletedProcess(argv, 0 if ok else 97, 'ip=203.0.113.10\n\n200' if ok else '', '')

    def test_discovers_the_core_port_and_skips_non_socks_ones(self):
        self.assertEqual(self.probe.claude_egress('https://claude.ai/cdn-cgi/trace', isolated=True), '203.0.113.10')
        tried = [c[c.index('--socks5-hostname') + 1] for c in self.calls if c[0] == paths.CURL]
        self.assertEqual(tried, ['127.0.0.1:7890'])  # sorted: 7890 before 9090; LAN address ignored
        self.assertFalse(any('192.168.1.5' in ' '.join(c) for c in self.calls if c[0] == paths.CURL))



class EgressReasonTests(unittest.TestCase):
    def probes(self, *results):
        queue = list(results)
        p = Probes(config.validate({}), runner=lambda *a, **k: queue.pop(0))
        return p

    def test_full_check_requires_status_200_and_one_address(self):
        for body in ("ip=203.0.113.10\n\n301", "ip=203.0.113.10\n\n503", "ip=203.0.113.10\n",
                     "ip=203.0.113.10\nip=192.0.2.1\n\n200", "ip=203.0.113.10\n" + "a"*8192 + "\n200"):
            p = self.probes(subprocess.CompletedProcess([], 0, body, ""))
            self.assertIsNone(p.egress("https://claude.ai/cdn-cgi/trace"))

    def test_curl_codes_become_plain_reasons_without_curl_text(self):
        from types import SimpleNamespace as R
        p = self.probes(*[R(returncode=56, stdout="", stderr="proxy http://user:secret@host failed")] * 2)
        self.assertIsNone(p.egress("https://www.cloudflare.com/cdn-cgi/trace"))
        self.assertEqual(p.why, {"egress": "连接被中途断开"})
        self.assertNotIn("secret", str(p.why))

    def test_one_quick_retry_for_a_transient_failure(self):
        from types import SimpleNamespace as R
        p = self.probes(R(returncode=35, stdout="", stderr=""), R(returncode=0, stdout="ip=203.0.113.9\n\n200", stderr=""))
        self.assertEqual(p.egress("https://claude.ai/cdn-cgi/trace"), "203.0.113.9")
        self.assertEqual(p.why, {})

    def test_no_retry_for_timeouts_fast_checks_or_bypass_tests(self):
        from types import SimpleNamespace as R
        for kwargs, code in (({}, 28), ({"max_time": 2}, 35), ({"interface": "en0"}, 35)):
            p = self.probes(R(returncode=code, stdout="", stderr=""))  # a second call would fail: empty queue
            self.assertIsNone(p.egress("https://www.cloudflare.com/cdn-cgi/trace", **kwargs))

    def test_blocked_page_and_recovery(self):
        from types import SimpleNamespace as R
        p = self.probes(R(returncode=0, stdout="<html>Access denied</html>", stderr=""),
                        R(returncode=0, stdout="ip=203.0.113.9\n\n200", stderr=""))
        url = "https://claude.ai/cdn-cgi/trace"
        self.assertIsNone(p.egress(url))
        self.assertIn("拦截", p.why["claude"])
        self.assertEqual(p.egress(url), "203.0.113.9")
        self.assertEqual(p.why, {})

    def test_isolated_check_names_the_proxy_failure(self):
        from types import SimpleNamespace as R
        p = self.probes(*[R(returncode=28, stdout="", stderr="")] * 3)
        p.isolated_proxies = lambda: ["127.0.0.1:7890", "127.0.0.1:7891"]
        self.assertIsNone(p.claude_egress("https://claude.ai/cdn-cgi/trace", isolated=True))
        self.assertEqual(p.why["claude"], "经本机代理：超时")
        p.isolated_proxies = lambda: []
        p.claude_egress("https://claude.ai/cdn-cgi/trace", isolated=True)
        self.assertIn("找不到", p.why["claude"])

    def test_release_refusal_carries_the_reason(self):
        from fakes import make_service
        svc, pf, pr, clock, kills, _ = make_service(self)
        pr.claude_ip = None
        pr.why = {"claude": "连接被中途断开"}
        findings, obs = svc.observe(svc.read_state(), require=True)
        self.assertEqual(obs["claude_egress_why"], "连接被中途断开")
        self.assertIn("claude.ai 出口未取得（连接被中途断开），保持锁定", [x["text"] for x in findings])
