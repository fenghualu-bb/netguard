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
RTF_WASCLONED = 0x20000


def relevant(message):
    if len(message) < 12:
        return False
    length, version, kind = HEADER.unpack_from(message)
    if version != 5 or not 12 <= length <= len(message):
        return False
    if kind in LINK_TYPES:
        return True
    if kind not in CHANGE_TYPES:
        return False
    flags = struct.unpack_from("=I", message, 8)[0]
    # Ignore per-host cache churn caused by the probes themselves.
    return not (flags & RTF_WASCLONED)


class RouteEvents:
    """Use only from the installed watch command. Tests inject a fake socket."""

    def __init__(self, stream, clock=time.monotonic):
        self.stream = stream
        self.clock = clock
        self.next_allowed = 0

    @classmethod
    def open(cls):
        if sys.platform != "darwin" or not hasattr(socket, "AF_ROUTE"):
            return None
        try:
            stream = socket.socket(socket.AF_ROUTE, socket.SOCK_RAW, 0)
            stream.setblocking(False)
            return cls(stream)
        except OSError as exc:
            util.log("路由通知不可用，保留定时检查：%s" % exc, "watch")
            return None

    def wait(self, seconds):
        end = self.clock() + seconds
        if self.stream is None or self.clock() < self.next_allowed:
            time.sleep(seconds)
            return False
        try:
            while self.clock() < end:
                if not select.select([self.stream], [], [], max(0, end - self.clock()))[0]:
                    return False
                changed = False
                for _ in range(64):
                    try:
                        packet = self.stream.recv(65535)
                    except BlockingIOError:
                        break
                    if not packet:
                        raise OSError("route socket closed")
                    changed |= relevant(packet)
                if changed:
                    self.next_allowed = self.clock() + 3
                    return True
        except OSError as exc:
            self.stream.close()
            self.stream = None
            util.log("路由通知中断，保留定时检查：%s" % exc, "watch")
            return True
        return False

    def close(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None
