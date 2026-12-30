"""No live sockets. The same reader is exercised over TLS on throwaway guests."""
import io
import socket
import ssl
import time
import unittest
from unittest.mock import patch

from netguard import sealed

IP = "192.0.2.33"
BODY = b"h=claude.ai\nip=192.0.2.33\ntls=TLSv1.3\n"


def framed(data=BODY):
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data) + data


def chunked(data=BODY):
    return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n" % len(data) + data + b"\r\n0\r\n\r\n"


class Transport:
    def __init__(self, payload, step, fail=False):
        self.src, self.step, self.fail = io.BytesIO(payload), step, fail

    def settimeout(self, value):
        assert 0 < value <= 6

    def recv_into(self, buf, length):
        data = self.src.read(min(self.step, length))
        if not data and self.fail:
            raise socket.timeout()
        buf[:len(data)] = data
        return len(data)


class ResponseTests(unittest.TestCase):
    def test_one_complete_trace(self):
        for response in (framed(), chunked(), framed().replace(b"1.1", b"1.0")):
            for n in (1, 4, 8172):
                with self.subTest(step=n):
                    self.assertEqual(sealed._response(Transport(response, n), time.monotonic() + 6), IP)

    def test_partial_and_contradictory_results_are_never_retry_authority(self):
        for value in (
                framed(BODY + b"ip=192.0.2.34\n"), framed(BODY + b"ip=192.0.2.33\n"),
                framed(b"message=ip=192.0.2.33"), framed(b"ip=192.0.2.33\x00"), framed(b"a" * 8250),
                framed().replace(b"200", b"302"), b"HTTP/1.1 200 OK\r\n\r\n" + BODY,
                framed().replace(b"Content-", b"Content-Length: 1\r\nContent-"),
                framed().replace(b"Content-", b"Content-Encoding: gzip\r\nContent-"),
                framed().replace(b"Content-", b"Transfer-Encoding: chunked\r\nContent-"),
                framed().replace(b"Content-", b"Content-Range: bytes 1-9/20\r\nContent-"),
                chunked().replace(b"Transfer-", b"Transfer-Encoding: chunked\r\nTransfer-"),
                framed().replace(b"Content-", b"X-Long: " + b"x" * 24577 + b"\r\nContent-"),
                chunked()[:-2], chunked()[:-4], chunked()[:-7], framed()[:-1],
                framed(b"ip=192.0.2.33\n\xff"), framed(b""), b"HTTP/"):
            with self.subTest(length=len(value)):
                with self.assertRaises(sealed.Unverified):
                    sealed._response(Transport(value, 7), time.monotonic() + 6)
        with self.assertRaises(sealed.Unverified):
            sealed._response(Transport(framed()[:-2], 1, True), time.monotonic() + 6)

    def test_timeout_before_any_byte_is_inconclusive(self):
        for fail in (True, False):
            self.assertIsNone(sealed._response(Transport(b"", 1, fail), time.monotonic() + 6))

    def test_no_permission_from_a_deadline_or_bad_trust(self):
        with patch.object(sealed.time, "monotonic", return_value=100.0):
            self.assertIsNone(sealed._response(Transport(framed(), 1), 99.9))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        with patch.object(sealed.socket, "socket") as raw:
            raw.getpeername.return_value = (IP, 443)
            with self.assertRaises(sealed.Unverified):
                sealed._trace(raw, IP, ctx)
            raw.dup.assert_not_called()
