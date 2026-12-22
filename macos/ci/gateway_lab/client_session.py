"""Hosted fixtures only. No raw CONNECT grant and no sharing of positive proofs."""
import contextlib
import ipaddress
import math
import re
import socket
import threading
import time

from channel import Denied, Driver


def continuous_clock():
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


class ClientGroup:
    """Share denials across local writers, never an approval or a payload."""
    def __init__(self, address, *, clock=continuous_clock, wall=time.time):
        self._target = str(ipaddress.IPv4Address(address))
        self._clock, self._wall = clock, wall
        self._lock = threading.RLock()
        self._epoch = 0
        self._hold = False
        self._last = None
        self._active = set()
        self._spent = set()

    def _now(self):
        # Some monotonic clocks pause during sleep. Neither a clock jump
        # nor an unavailable source may preserve any writer's previous lease.
        try:
            now, wall = self._clock(), self._wall()
            valid = all(type(t) in (int, float) and math.isfinite(t) and t >= 0 for t in (now, wall))
            if valid and self._last is not None:
                mono_delta, wall_delta = now - self._last[0], wall - self._last[1]
                valid = min(mono_delta, wall_delta) >= 0 and abs(mono_delta - wall_delta) < 1.0
        except Exception:
            valid = False
        if not valid:
            self._last = None
            self.revoke()
            raise Denied("clock")
        self._last = (now, wall)
        return now

    def revoke(self, *, hold=False, expected=None):
        with self._lock:
            if expected is not None and expected != self._epoch and not hold:
                return  # completion of an already cancelled operation
            self._epoch += 1
            self._hold |= hold
            # The duplicated descriptor lives only for this exact operation.
            # shutdown interrupts the wrapped TLS socket too. Previously sent
            # bytes may still arrive, so callers never retry this operation.
            for control in self._active:
                with contextlib.suppress(OSError):
                    control.shutdown(socket.SHUT_RDWR)


class ClientScope:
    """One protected writer. Revalidation is mandatory on every new connection."""
    def __init__(self, group, context, dial):
        self._group, self._tls, self._dial = group, context, dial
        self._writer = threading.Lock()
        self._ready_epoch, self._ready_until = None, 0.0

    def revoke(self, *, hold=False):
        self._group.revoke(hold=hold)

    def _valid(self, epoch, deadline):
        g = self._group
        with g._lock:
            if epoch != g._epoch or g._hold:
                return False
            if g._now() >= deadline:
                g.revoke(expected=epoch)
                return False
            return True

    @contextlib.contextmanager
    def _session(self, checking, transaction=None):
        if not self._writer.acquire(blocking=False):
            raise Denied("busy")
        g = self._group
        controls = []

        def dial():
            raw = self._dial()
            try:
                with g._lock:
                    if not self._valid(epoch, deadline):
                        raise Denied("revoked")
                    control = raw.dup()
                    g._active.add(control)
                    controls.append(control)
                return raw
            except BaseException:
                raw.close()
                raise

        try:
            with g._lock:
                if not checking:
                    # One local operation ID throughout cancellation, channel
                    # failure and recovery. Never recycle IDs or retain bodies.
                    if type(transaction) is not str or not re.fullmatch("[0-9a-f]{32}", transaction):
                        raise Denied("invalid transaction")
                    if transaction in g._spent:
                        raise Denied("duplicate")
                    if len(g._spent) >= 2048:
                        g.revoke(hold=True)
                        raise Denied("capacity")
                    g._spent.add(transaction)
                if g._hold or (not checking and self._ready_epoch != g._epoch):
                    raise Denied("paused")
                epoch = g._epoch
                start = g._now()
                if checking:
                    self._ready_epoch = None
                    deadline = start + 4
                else:
                    deadline = self._ready_until
                    if start >= deadline:
                        g.revoke(expected=epoch)
                        raise Denied("paused")
            try:
                # A message can start near the end of an existing lease.
                # Cap the I/O watchdog too, even when a peer keeps writing.
                driver = Driver(g._target, self._tls, dial, ready=lambda: self._valid(epoch, deadline),
                                budget=min(2.0, deadline - start))
                yield driver
                with g._lock:
                    if not self._valid(epoch, deadline):
                        raise Denied("revoked")
                    if checking:
                        self._ready_epoch, self._ready_until = epoch, start + 5
            except BaseException:
                g.revoke(expected=epoch)
                raise
        finally:
            with g._lock:
                for control in controls:
                    g._active.discard(control)
                    control.close()
            self._writer.release()

    def recover(self):
        with self._session(True) as check:
            for _ in range(2):
                if check.observe() is not True:
                    raise Denied("no observation")

    def messages(self, transaction, path, version, body):
        with self._session(False, transaction) as driver:
            return driver.messages(path, version, body)
