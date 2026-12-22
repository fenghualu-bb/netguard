"""Offline-only tests. No resolver, socket, process table or firewall access."""
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from netguard import config, paths, probes, procs, quick, strict_probe as strict, util


TARGET = "203.0.113.10"
OTHER = "203.0.113.11"
PEER = "198.51.100.20"
SECOND = "198.51.100.21"
SYNTHETIC = {TARGET, OTHER, PEER, SECOND}
IFCONFIG = """en0: flags=8863<UP,RUNNING>
    inet 192.0.2.10 netmask 0xffffff00
    status: active
utun5: flags=8051<UP,POINTOPOINT>
    inet 198.18.0.1 netmask 0xfffffffc
"""
HEADER = ("Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes "
          "rhiwat shiwat process:pid state options\n")
PROFILE = """mode: "global"
allow-lan: false
proxies:
  - name: chained
    type: socks5
    port: 4646
    dialer-proxy: front
  - name: front
    type: vless
    port: 4343
  - name: secondary
    type: vless
    port: 4444
dns:
  enable: true
  enhanced-mode: "fake-ip"
tun:
  enable: true
  auto-route: true
  strict-route: true
"""


def row(peer=PEER, port=4343, owner="FlClashCore:100", source="192.0.2.10", rx=30):
    return ("tcp4 0 0 %s.1212 %s.%d ESTABLISHED %d 20 5000 5000 %s 123 000\n"
            % (source, peer, port, rx, owner))


class StrictProbe(unittest.TestCase):
    def setUp(self):
        self.cfg = config.validate({"whitelist": [TARGET, OTHER]})
        self.core = dict(pid=100, uid=0, gid=20, path=strict.CORE, comm=strict.CORE, start=(345, 9))
        self.sockets = HEADER + row()
        self.route = "utun5"
        self.calls = []
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.profile = Path(self.tmp.name) / "Library/Application Support/com.follow.clash/config.yaml"
        self.profile.parent.mkdir(parents=True)
        self.profile.write_text(PROFILE)
        self.replies = {}
        self.dns = "198.18.0.9"
        self.barrier = None
        self.index = 5
        self._patch(strict, "_public", side_effect=SYNTHETIC.__contains__)
        self._patch(probes.Probes, "processes", return_value=[self.core])
        self._patch(procs, "current", return_value=self.core)
        self._patch(probes.Probes, "user_home", return_value=self.tmp.name)
        self._patch(probes.socket, "if_nametoindex", side_effect=lambda _: self.index)
        self._patch(util, "run", side_effect=self.command)

    def _patch(self, module, name, **kwargs):
        p = patch.object(module, name, **kwargs)
        p.start()
        self.addCleanup(p.stop)

    def command(self, args, **kwargs):
        self.calls.append(args)
        rc = 0
        if args[0] == paths.IFCONFIG:
            out = IFCONFIG
        elif args[0] == paths.ROUTE:
            out = "interface: " + self.route
        elif args[0] == strict.NETSTAT:
            out = self.sockets
        elif args[0] == paths.DIG:
            out = self.dns
        elif args[0] == paths.CURL:
            if self.barrier:
                self.barrier.wait(timeout=1)
            rc, out = self.replies.get(args[-1], (0, "ip=" + TARGET + "\n\n200"))
        else:
            raise AssertionError("unexpected subprocess")
        return subprocess.CompletedProcess(args, rc, out, "")

    def test_uses_actual_socket_owner_and_ignores_loopback_and_old_doh(self):
        self.sockets += row(OTHER, 443) + row(OTHER, owner="other:1100")
        self.sockets += row("127.0.0.1", 51234, source="127.0.0.1")
        self.sockets += row(SECOND)
        pin = strict.local(self.cfg)
        self.assertEqual(pin["peer_ips"], [PEER, SECOND])
        self.assertEqual(pin["peer_port"], 4343)
        self.assertEqual(pin["tun"], "utun5")
        self.assertEqual(pin["interface"], "en0")
        self.assertEqual(pin["source_ip"], "192.0.2.10")
        self.assertRegex(pin["identity"], "^[0-9a-f]{64}$")
        self.assertTrue(all(cmd[0] in (paths.ROUTE, paths.IFCONFIG, strict.NETSTAT)
                            for cmd in self.calls))
        self.sockets = HEADER + row()
        self.assertEqual(strict.local(self.cfg, pin), pin)

    def test_declines_shared_physical_address_or_source_pin_drift(self):
        pin = strict.local(self.cfg)
        for iface in ("bridge1", "awdl0"):
            with patch(__name__ + ".IFCONFIG", IFCONFIG.replace("en0", iface)):
                with self.assertRaises(RuntimeError):
                    strict.local(self.cfg, pin)
                if iface == "bridge1":
                    self.assertEqual(strict.local(self.cfg)["interface"], iface)
                else:
                    with self.assertRaises(RuntimeError):
                        strict.local(self.cfg)
        with patch(__name__ + ".IFCONFIG", IFCONFIG + IFCONFIG.split("utun")[0].replace("en0", "en1")):
            with self.assertRaises(RuntimeError):
                strict.local(self.cfg)
        for source in ("0.0.0.0", "224.0.0.1", "169.254.1.1", "198.18.0.2", "255.255.255.255", "10.0.0.2"):
            self.sockets = HEADER + row(source=source)
            with patch(__name__ + ".IFCONFIG", IFCONFIG.replace("192.0.2.10", source)):
                with self.assertRaises(RuntimeError):
                    strict.local(self.cfg, pin)
                if source == "10.0.0.2":
                    self.assertEqual(strict.local(self.cfg)["source_ip"], source)
                else:
                    with self.assertRaises(RuntimeError):
                        strict.local(self.cfg)

    def test_declines_unproven_or_ambiguous_peer(self):
        for rows in ("", row(port=443), row(owner="other:101"), row(port=4646),
                     row(port=9999), row() + row(SECOND, 4444), row(rx=0), row(source="198.18.0.1"),
                     row(peer="192.168.1.1"), row(peer="2001:db8::8").replace("tcp4", "tcp6"),
                     row().replace("ESTABLISHED", "TIME_WAIT")):
            with self.subTest(case=rows):
                self.sockets = HEADER + rows
                with self.assertRaises(RuntimeError):
                    strict.local(self.cfg)

    def test_never_adds_a_peer_even_if_already_pinned_endpoint_remains(self):
        pin = strict.local(self.cfg)
        self.sockets += row(SECOND)
        with self.assertRaises(RuntimeError):
            strict.local(self.cfg, pin)
        with self.assertRaises(RuntimeError):
            strict.local(self.cfg, dict(pin, peer_ips=[PEER, SECOND]))
        self.sockets = HEADER + row(port=4444)
        with self.assertRaises(RuntimeError):
            strict.local(self.cfg, pin)

    def test_rejects_ambiguous_profiles_or_symlinks(self):
        alt = Path(self.tmp.name) / "Library/Containers/com.follow.clash/Data"
        second = alt / self.profile.relative_to(self.tmp.name)
        second.parent.mkdir(parents=True)
        second.write_text(PROFILE)
        with self.assertRaises(RuntimeError):
            strict.local(self.cfg)
        second.unlink()
        second.symlink_to(self.profile)
        with self.assertRaises(RuntimeError):
            strict.local(self.cfg)

    def test_wrong_or_replaced_core_is_denied(self):
        for replacement in (dict(uid=501), dict(gid=0), dict(start=None),
                            dict(path="/tmp/FlClashCore"), dict(path="/tmp/other")):
            with patch.object(probes.Probes, "processes", return_value=[dict(self.core, **replacement)]):
                with self.assertRaises(RuntimeError):
                    strict.local(self.cfg)
        with patch.object(procs, "current", return_value=dict(self.core, start=(345, 10))):
            with self.assertRaises(RuntimeError):
                strict.local(self.cfg)

    def test_profile_replacement_reused_interface_or_changed_policy_invalidates_pin(self):
        pin = strict.local(self.cfg)
        with self.assertRaises(RuntimeError):
            strict.local(dict(self.cfg, whitelist=[TARGET]), pin)
        self.index += 1
        with self.assertRaises(RuntimeError):
            strict.local(self.cfg, pin)
        self.index -= 1
        self.profile.write_text(PROFILE + "# changed\n")
        with self.assertRaises(RuntimeError):
            strict.local(self.cfg, pin)
        for invalid in (PROFILE.replace("global", "rule"), PROFILE.replace("fake-ip", "redir-host"),
                        PROFILE.replace("auto-route: true", "auto-route: false"),
                        PROFILE.replace("allow-lan: false", "allow-lan: true"), PROFILE + "mode: global\n"):
            self.profile.write_text(invalid)
            with self.assertRaises(RuntimeError):
                strict.local(self.cfg)

    def test_parallel_https_is_bound_to_live_tunnel_on_both_checks(self):
        self.barrier = threading.Barrier(2)
        pin = strict.measure(self.cfg, TARGET)
        self.assertEqual(pin["peer_ips"], [PEER])
        requests = [args for args in self.calls if args[0] == paths.CURL]
        self.assertCountEqual([args[-1] for args in requests],
                              [self.cfg["check_url"], self.cfg["claude_check_url"]])
        for args in requests:
            self.assertEqual(args[:2], [paths.CURL, "-q"])
            self.assertEqual(args[args.index("--interface") + 1], "if!utun5")
            self.assertEqual(args[args.index("--resolve") + 1], args[-1].split("/")[2] + ":443:" + self.dns)
            self.assertEqual(args[args.index("--noproxy") + 1], "*")
            for forbidden in ("-k", "-L", "--insecure", "--location", "--retry"):
                self.assertNotIn(forbidden, args)
        queries = [args for args in self.calls if args[0] == paths.DIG]
        self.assertEqual(len(queries), 2)
        for args in queries:
            self.assertEqual(args[1:4], ["@1.1.1.1", "-b", "198.18.0.1"])

    def test_wrong_exit_missing_trace_partial_tls_and_redirect_are_final(self):
        for key in ("check_url", "claude_check_url"):
            for result in ((0, "ip=" + OTHER + "\n\n200"), (0, "no ip\n200"),
                           (18, "ip=" + TARGET + "\n\n200"), (60, ""), (28, ""),
                           (0, "ip=" + TARGET + "\n\n302"),
                           (0, "ip=" + TARGET + "\nip=" + OTHER + "\n\n200")):
                with self.subTest(url=key, reply=result):
                    self.calls.clear()
                    self.replies = {self.cfg[key]: result}
                    with self.assertRaises(RuntimeError) as caught:
                        strict.measure(self.cfg, TARGET)
                    self.assertNotIn(TARGET, str(caught.exception))
                    self.assertNotIn(OTHER, str(caught.exception))
                    self.assertEqual(sum(cmd[-1] == self.cfg[key] for cmd in self.calls), 1)

    def test_unverified_paths_and_redirected_checks_never_send_https(self):
        for bad in (dict(whitelist=[OTHER]), dict(require_global_mode=False), dict(tun_v4="0.0.0.0/0"),
                    dict(claude_check_url=self.cfg["check_url"]), dict(proxy_down="direct")):
            with self.assertRaises(RuntimeError):
                strict.measure(dict(self.cfg, **bad), TARGET)
        self.route = "en0"
        with self.assertRaises(RuntimeError):
            strict.measure(self.cfg, TARGET)
        self.assertFalse(any(a[0] in (paths.CURL, paths.DIG) for a in self.calls))
        self.route = "utun5"
        self.dns += "\n198.18.0.12"
        with self.assertRaises(RuntimeError):
            strict.measure(self.cfg, TARGET)
        self.assertFalse(any(a[0] == paths.CURL for a in self.calls))

    def test_final_path_change_vetoes_a_matching_pair(self):
        def trace(*args, **kwargs):
            self.index = 9
            return quick.Sample(ip=TARGET)
        with patch.object(probes.Probes, "quick_trace", side_effect=trace):
            with self.assertRaises(RuntimeError):
                strict.measure(self.cfg, TARGET)

    def test_worker_never_authorizes_on_late_results_or_exception(self):
        def late(url, tun, deadline, stop, **kwargs):
            stop.wait(1)
            return quick.Sample(ip=TARGET)
        with patch.object(strict, "BUDGET", .1), patch.object(probes.Probes, "quick_trace", side_effect=late):
            with self.assertRaises(RuntimeError):
                strict.measure(self.cfg, TARGET)
        with patch.object(probes.Probes, "quick_trace", side_effect=RuntimeError("private")):
            with self.assertRaises(RuntimeError) as caught:
                strict.measure(self.cfg, TARGET)
            self.assertNotIn("private", str(caught.exception))


class PublicAddress(unittest.TestCase):
    def test_ineligible_first_hop_ranges(self):
        for addr in ("127.0.0.1", "0.0.0.0", "224.0.0.5", "192.0.2.1", "10.0.1.1", "169.254.1.1",
                     "100.64.1.1", "255.255.255.255", "198.18.0.2"):
            self.assertFalse(strict._public(addr))
