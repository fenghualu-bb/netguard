"""Read Darwin routing notifications to wake the existing sampler. No route writes."""
import select
import socket
import struct
import sys
import time

from . import util

# Darwin net/route.h: rtm_msglen, version, type; rtm_flags at byte 8.
HEADER = struct.Struct("=HBB")
CHANGE_TYPES = (1, 2, 3)  # ADD, DELETE, CHANGE
LINK_TYPES = (12, 13, 14, 18)  # NEWADDR, DELADDR, IFINFO, IFINFO2
OTHER_CHANGES = (6, 9, 10)  # REDIRECT, OLDADD, OLDDEL
RTF_WASCLONED = 0x20000
REOPEN_AFTER = 10


def relevant(message):
    if len(message) < 12:
        return False
    length, version, kind = HEADER.unpack_from(message)
    if version != 5 or not 12 <= length <= len(message):
        return False
    if kind in LINK_TYPES or kind in OTHER_CHANGES:
        return True
    if kind not in CHANGE_TYPES:
        return False
    flags = struct.unpack_from("=I", message, 8)[0]
    # Ignore per-host cache churn caused by the probes themselves.
    return not (flags & RTF_WASCLONED)


class RouteEvents:
    """Use only from the installed watch command. Tests inject a fake socket."""

    def __init__(self, stream, clock=time.monotonic, *, connect=None):
        self.stream = stream
        self.clock = clock
        self.next_allowed = 0
        self._wake = False
        self._connect = connect
        self._retry_after = 0

    @staticmethod
    def _socket():
        stream = socket.socket(socket.AF_ROUTE, socket.SOCK_RAW, 0)
        try:
            stream.setblocking(False)
            return stream
        except BaseException:
            stream.close()
            raise

    @classmethod
    def open(cls):
        if sys.platform != "darwin" or not hasattr(socket, "AF_ROUTE"):
            return cls(None)
        listener = cls(None, connect=cls._socket)
        listener._reopen()
        return listener

    def _reopen(self):
        if self._connect is None or self.clock() < self._retry_after:
            return False
        self._retry_after = self.clock() + REOPEN_AFTER
        try:
            self.stream = self._connect()
            return self.stream is not None
        except OSError as exc:
            util.log("路由通知不可用，保留定时检查：%s" % exc, "watch")
            return False

    def _lost(self, exc):
        stream, self.stream = self.stream, None
        self._retry_after = self.clock() + REOPEN_AFTER
        self._wake = True
        try:
            stream.close()
        except OSError:
            pass
        util.log("路由通知中断，保留定时检查：%s" % exc, "watch")

    def interrupted(self):
        """Nonblocking veto even during wake coalescing. Preserve the normal wake."""
        if self.stream is None:
            return True
        changed = False
        try:
            for _ in range(64):
                try:
                    packet = self.stream.recv(65535)
                except BlockingIOError:
                    break
                if not packet:
                    raise OSError("route socket closed")
                if len(packet) < 12:
                    changed = True
                    continue
                length, version, _ = HEADER.unpack_from(packet)
                changed |= length != len(packet) or version != 5 or relevant(packet)
            else:
                # Never assume that a full batch exhausted the queue.
                changed = True
        except (OSError, ValueError) as exc:
            self._lost(exc)
            return True
        self._wake |= changed
        return changed

    def wait(self, seconds):
        end = self.clock() + seconds
        if self.stream is None and self._reopen():
            # A fresh socket cannot report changes made while it was down.
            # Request a new full observation, never renew the old result.
            self._wake = False
            self.next_allowed = self.clock() + 3
            return True
        if self._wake and self.clock() >= self.next_allowed:
            self._wake = False
            self.next_allowed = self.clock() + 3
            return True
        if self.stream is None or self.clock() < self.next_allowed:
            time.sleep(seconds)
            return False
        while self.clock() < end:
            try:
                if not select.select([self.stream], [], [], max(0, end - self.clock()))[0]:
                    return False
            except (OSError, ValueError) as exc:
                self._lost(exc)
            else:
                self.interrupted()
            if self._wake:
                self._wake = False
                self.next_allowed = self.clock() + 3
                return True
        return False

    def close(self):
        self._connect = None
        self._wake = False
        if self.stream is not None:
            self.stream.close()
            self.stream = None
