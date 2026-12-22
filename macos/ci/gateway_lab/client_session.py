"""Disposable client controller. Readiness can never authorize a CONNECT tunnel."""
import threading
import time

from channel import Denied, Driver


class ClientScope:
    """One configured address. No public method to learn new targets or grant raw sockets."""
    def __init__(self, address, context, dial, *, clock=time.monotonic):
        self._target, self._tls, self._dial = address, context, dial
        self._clock = clock
        self._lock = threading.Lock()
        self._writer = threading.Lock()
        self._generation = 0
        self._ready_until = 0.0
        self._hold = False

    def revoke(self, *, hold=False):
        with self._lock:
            self._generation += 1
            self._ready_until = 0.0
            self._hold |= hold

    def _active(self, epoch, checking):
        with self._lock:
            return (epoch == self._generation and not self._hold and
                    (checking or self._clock() < self._ready_until))

    def _enter(self, checking):
        with self._lock:
            if self._hold or (not checking and self._clock() >= self._ready_until):
                raise Denied("paused")
            epoch = self._generation
        return Driver(self._target, self._tls, self._dial,
                      ready=lambda: self._active(epoch, checking)), epoch

    def recover(self):
        """Only test callers decide when to poll. No queued business on re-entry."""
        with self._writer:
            self.revoke()
            start = self._clock()
            check, epoch = self._enter(True)
            for _ in range(2):
                if check.observe() is not True:
                    raise Denied("no observation")
            with self._lock:
                if (self._hold or self._generation != epoch or
                        not 0 <= self._clock() - start < 4):
                    raise Denied("stale recovery")
                self._ready_until = start + 5

    def request(self, body):
        # Concurrent callers cannot queue through an outage. Only this TLS
        # writer can send, and it must repeat both checks on its own socket.
        if not self._writer.acquire(blocking=False):
            raise Denied("busy")
        try:
            driver, epoch = self._enter(False)
            try:
                result = driver.submit(body)
                if not self._active(epoch, False):
                    raise Denied("revoked")
                return result
            except Denied:
                self.revoke()
                raise
        finally:
            self._writer.release()
