"""Anonymous preflight on in-memory streams only, with no network or user state."""
import io
import socket
import unittest
from unittest import mock

from netguard import exit_proof as proof, tunnel
from netguard.launch_gate import Refused


HOST, TARGET = "claude.ai", "203.0.113.12"
PREFIX = "NetGuardDiagnostic/"
ONE, TWO = "a" * 32, "b" * 32


def reply(nonce, extra=b"", mutate=lambda s: s):
    body = mutate(("h=%s\nip=%s\nuag=%s%s\nhttp=http/1.1\nvisit_scheme=https\n"
                   % (HOST, TARGET, PREFIX, nonce)).encode())
    return (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + extra +
            b"Content-Length: %d\r\n\r\n" % len(body) + body)


class Preflight(unittest.TestCase):
    def setUp(self):
        self.gate = mock.Mock(binding=("core", "tun", TARGET))
        self.raw = mock.MagicMock()
        self.raw.__enter__.return_value = self.raw
        self.tls = mock.MagicMock(session_reused=False)
        self.tls.selected_alpn_protocol.return_value = "http/1.1"
        self.context = mock.MagicMock()
        self.context.wrap_socket.return_value.__enter__.return_value = self.tls

    def run_pair(self, *data, nonces=(ONE, TWO)):
        self.tls.reset_mock()
        self.tls.makefile.side_effect = [io.BytesIO(d) for d in data]
        with mock.patch.object(tunnel, "connect", return_value=self.raw) as connect, \
                mock.patch.object(tunnel.ssl, "create_default_context", return_value=self.context), \
                mock.patch.object(proof.secrets, "token_hex", side_effect=nonces):
            final = tunnel.check_exit(self.gate)
            connect.assert_called_once_with(self.gate, HOST, budget=mock.ANY)
            return final

    def test_pair_has_no_cookies_credentials_or_reusable_challenges(self):
        self.run_pair(reply(ONE), reply(TWO))
        self.assertEqual(self.tls.sendall.call_args_list, [
            mock.call(("GET /cdn-cgi/trace HTTP/1.1\r\nHost: claude.ai\r\n"
                       "User-Agent: " + PREFIX + nonce + "\r\nCache-Control: no-store\r\n\r\n").encode())
            for nonce in (ONE, TWO)])
        self.gate.verify.assert_called_once_with()
        self.raw.dup.return_value.__enter__.return_value.shutdown.assert_not_called()

    def test_launch_check_is_single_use_even_on_failure_and_bound_to_one_session(self):
        final = self.run_pair(reply(ONE), reply(TWO))
        final(self.gate)
        with self.assertRaises(Refused):
            final(self.gate)
        final = self.run_pair(reply(ONE), reply(TWO))
        with self.assertRaises(Refused):
            final(mock.Mock(binding=self.gate.binding))
        with self.assertRaises(Refused):
            final(self.gate)
        for field in ("binding", "enrollment", "pid", "port", "code"):
            old = getattr(self.gate, field)
            final = self.run_pair(reply(ONE), reply(TWO))
            setattr(self.gate, field, "different")
            with self.subTest(field=field), self.assertRaises(Refused):
                final(self.gate)
            setattr(self.gate, field, old)
            with self.assertRaises(Refused):
                final(self.gate)

    def test_final_check_bound_to_first_attempt_and_end_of_last_read(self):
        with mock.patch.object(proof, "time") as clock:
            for after, mono, wall in [(False, 105, 1005), (True, 105, 1005), (True, 101, 1003)]:
                clock.monotonic.return_value, clock.time.return_value = 100, 1000
                self.gate.verify.side_effect = None
                final = self.run_pair(reply(ONE), reply(TWO))

                def late():
                    clock.monotonic.return_value, clock.time.return_value = mono, wall

                if after:
                    self.gate.verify.side_effect = late
                else:
                    late()
                with self.subTest(after=after, wall=wall), self.assertRaises(Refused):
                    final(self.gate)

    def test_port_setup_cannot_extend_or_reuse_the_original_proof(self):
        with mock.patch.object(proof, "time") as clock:
            for mode in ("slow", "replacement", "withdrawal", "ok"):
                clock.monotonic.return_value, clock.time.return_value = 100, 1000
                self.gate.verify.side_effect = None
                self.gate.pid = 47
                final = self.run_pair(reply(ONE), reply(TWO))
                image = mock.Mock()
                calls = []

                def arm(deadline):
                    calls.append(deadline)
                    if mode == "slow":
                        clock.monotonic.return_value, clock.time.return_value = 105, 1005
                    if mode == "replacement":
                        self.gate.pid = 48
                    if mode == "withdrawal":
                        self.gate.verify.side_effect = Refused("withdrawn")

                with self.subTest(mode=mode):
                    if mode == "ok":
                        final(self.gate, check_image=image, arm=arm)
                        image.assert_called_once_with()
                    else:
                        with self.assertRaises(Refused):
                            final(self.gate, check_image=image, arm=arm)
                        image.assert_not_called()
                    with self.assertRaisesRegex(Refused, "不可重复"):
                        final(self.gate, arm=arm)
                    self.assertEqual(calls, [1005])

    def test_delayed_local_peer_cannot_receive_connect_name(self):
        with mock.patch.object(proof, "time") as clock, mock.patch.object(tunnel.socket, "socket") as sock, \
                mock.patch.object(tunnel, "confirm_peer") as peer:
            clock.monotonic.return_value, clock.time.return_value = 100, 1000

            def late(*args):
                clock.monotonic.return_value, clock.time.return_value = 105, 1005

            peer.side_effect = late
            with self.assertRaises(Refused):
                tunnel.check_exit(self.gate)
            sock.return_value.sendall.assert_not_called()
            sock.return_value.close.assert_called_once()

    def test_expiry_or_update_in_final_image_check_consumes_the_proof(self):
        with mock.patch.object(proof, "time") as clock:
            for slow in (False, True):
                clock.monotonic.return_value, clock.time.return_value = 100, 1000
                final = self.run_pair(reply(ONE), reply(TWO))

                def verify_image():
                    if not slow:
                        raise Refused("updated")
                    clock.monotonic.return_value, clock.time.return_value = 105, 1005

                with self.assertRaisesRegex(Refused, "已过期" if slow else "updated"):
                    final(self.gate, check_image=verify_image)
                with self.assertRaisesRegex(Refused, "不可重复"):
                    final(self.gate)

    def test_revocation_or_replacement_in_image_scan_cannot_dispatch(self):
        for setup in (None, mock.Mock()):
            for kind in ("revoke", "replace"):
                with self.subTest(armed=setup is not None, kind=kind):
                    self.gate.verify.side_effect = None
                    self.gate.pid = 47
                    final = self.run_pair(reply(ONE), reply(TWO))

                    def image():
                        if kind == "revoke":
                            self.gate.verify.side_effect = Refused("revoked in image scan")
                        else:
                            self.gate.pid = 48

                    with self.assertRaises(Refused):
                        final(self.gate, check_image=image, arm=setup)
                    with self.assertRaisesRegex(Refused, "不可重复"):
                        final(self.gate)

    def test_last_authorization_read_is_within_original_deadline(self):
        with mock.patch.object(proof, "time") as clock:
            clock.monotonic.return_value, clock.time.return_value = 100, 1000
            final = self.run_pair(reply(ONE), reply(TWO))

            def slow():
                clock.monotonic.return_value, clock.time.return_value = 105, 1005

            def image():
                self.gate.verify.side_effect = slow

            with self.assertRaisesRegex(Refused, "已过期"):
                final(self.gate, check_image=image)

    def test_late_final_connect_fragment_cannot_extend_the_deadline(self):
        with mock.patch.object(proof, "time") as clock:
            clock.monotonic.return_value, clock.time.return_value = 100, 1000
            sock = mock.Mock()
            sock.gettimeout.return_value = 6

            def fragment(size):
                if sock.recv.call_count == 1:
                    clock.monotonic.return_value, clock.time.return_value = 104, 1004
                    return b"HTTP/1.1 200 OK\r\n"
                clock.monotonic.return_value, clock.time.return_value = 105, 1005
                return b"\r\n"

            sock.recv.side_effect = fragment
            with self.assertRaises(Refused):
                tunnel.header(sock)
            self.assertEqual(sock.settimeout.call_args_list, [mock.call(5), mock.call(1), mock.call(6)])

    def test_replay_wrong_issuer_missing_duplicate_and_changed_target(self):
        for old, new in ((ONE, TWO), (TWO, ONE)):
            for original, replacement in ((b"h=claude.ai", b"h=example.invalid"),
                                          (TARGET.encode(), b"192.0.2.99"), (b"ip=", b"noip="),
                                          (b"uag=", b"uag=old\nuag="), (b"ip=", b"ip=old\nip="),
                                          (b"http/1.1", b"http/1.0"), (b"https", b"http"),
                                          (b"\n", b"\x0b"), (b"uag=", b"uag=\xff")):
                msg = reply(old, mutate=lambda s: s.replace(original, replacement))
                with self.subTest(key=original, first=old == ONE), self.assertRaises(Refused):
                    self.run_pair(*((msg, reply(new)) if old == ONE else (reply(new), msg)))
        with self.assertRaises(Refused):
            self.run_pair(reply(ONE), reply(ONE))
        with self.assertRaises(Refused):
            self.run_pair(reply(ONE), reply(ONE), nonces=(ONE, ONE))
        self.gate.verify.assert_not_called()

    def test_cache_redirect_truncation_wrong_framing_or_cancelled_grant_denied(self):
        for extra in (b"Age: 0", b"Via: local", b"Content-Length: 5", b"Transfer-Encoding: chunked",
                      b"Set-Cookie: any", b"Location: /", b"Connection: close", b"Content-Encoding: gzip",
                      b"Content-Type: text/plain"):
            with self.subTest(extra=extra), self.assertRaises(Refused):
                self.run_pair(reply(ONE), reply(TWO, extra=extra+b"\r\n"))
        for bad in (b"", reply(TWO)[:-1], reply(TWO).replace(b"200 OK", b"302 Found")):
            with self.assertRaises(Refused):
                self.run_pair(reply(ONE), bad)
        self.gate.verify.side_effect = Refused("withdrawn")
        with self.assertRaisesRegex(Refused, "withdrawn"):
            self.run_pair(reply(ONE), reply(TWO))

    def test_no_fallback_on_reused_or_unrecognized_tls(self):
        for reused, alpn in ((True, "http/1.1"), (False, None), (False, "h2")):
            self.tls.session_reused = reused
            self.tls.selected_alpn_protocol.return_value = alpn
            with self.assertRaises(Refused):
                self.run_pair()
            self.tls.sendall.assert_not_called()

    def test_watch_is_disarmed_before_descriptor_release_and_rejects_late_success(self):
        with mock.patch.object(proof, "time") as clock, mock.patch.object(proof.threading, "Timer") as timer:
            clock.monotonic.return_value = 100
            clock.time.return_value = 1000
            ctl = self.raw.dup.return_value.__enter__.return_value
            with self.assertRaises(proof.Denied):
                with proof.Budget(2).watch(self.raw):
                    timer.call_args.args[1]()
                    ctl.shutdown.assert_called_once_with(socket.SHUT_RDWR)
                    clock.time.return_value += 2
                    clock.monotonic.return_value += 2
            timer.return_value.cancel.assert_called_once()
            timer.return_value.join.assert_called_once()

    def test_no_credit_after_suspend_rollback_or_bad_clock(self):
        for mono, wall in ((100, 1001), (101, 1000), (99.99, 1000), (100, 999.99),
                           (float("nan"), 1000), (101, float("inf"))):
            with mock.patch.object(proof, "time") as clock:
                clock.monotonic.side_effect = [100, mono]
                clock.time.side_effect = [1000, wall]
                with self.assertRaises(proof.Denied):
                    proof.Budget(5).remaining()
