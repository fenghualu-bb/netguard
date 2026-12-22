"""Autonomous single-origin readiness without any grant to other sockets.

One isolated guest process owns both readiness and all writes. The test uses
short timers only on the private veth tree. Never use the cadence on a public
endpoint. No failed submission is queued or replayed.
"""
from dataclasses import dataclass
import os
import time

from channel import Denied, Driver
from lab import A, B, require
from origin_lab import BROKER, blocked, connect, helper, inconsistent, take


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


@dataclass
class Readiness:
    good: int = 0
    checked: float = 0.0
    attempts: int = 0
    vetoes: int = 0
    hold: bool = False
    reason: str = "boot"

    def veto(self, reason):
        self.good, self.checked = 0, 0.0
        self.vetoes += 1
        self.reason = reason

    def candidate(self):
        if self.good and not 0 <= now() - self.checked < .9:
            self.veto("expired")
        return not self.hold and self.good == 2

    def observe(self, driver):
        self.candidate()
        self.attempts += 1
        start = now()
        try:
            if driver.observe() is not True or not 0 <= now() - start < .9:
                self.veto("slow")
                return
        except Denied:
            self.veto("unverified")
            return
        self.candidate()
        self.good, self.checked = min(2, self.good + 1), start
        self.reason = "candidate" if self.good == 2 else "checking"

    def send(self, driver):
        if not self.candidate():
            return "paused"
        try:
            result = driver.submit(b'{"messages":["one synthetic transaction"]}')
            require(result == b"OK", "unexpected business response")
            return "delivered"
        except Denied:
            # No automatic retry even when the writer failed to obtain an
            # acknowledgement. Absence of a receipt is not proof of absence.
            self.veto("unconfirmed transaction")
            return "unconfirmed"

    def snapshot(self):
        return self.candidate(), self.attempts, self.vetoes, self.reason


def run(pipe, tls):
    os.setgroups([])
    os.setgid(BROKER)
    os.setuid(BROKER)

    def dial():
        try:
            sock, address = connect()
        except OSError as exc:
            raise Denied("unreachable") from exc
        if inconsistent(address):
            sock.close()
            raise Denied("inconsistent binding")
        return sock

    state = Readiness()
    probe = Driver(A, tls, dial, budget=.75)
    sender = Driver(A, tls, dial, ready=state.candidate, budget=.75)
    scheduled = now()
    pipe.send(True)
    while True:
        if not state.hold and now() >= scheduled:
            state.observe(probe)
            scheduled = now() + .15
        if not pipe.poll(.05):
            continue
        op, value = pipe.recv()
        if op == "stop":
            return
        if op == "submit":
            pipe.send(state.send(sender))
            continue
        if op == "hold":
            state.hold = True
            state.veto("held")
        elif op == "pause_clock":
            # A queued ticket cannot survive a stalled event loop.
            time.sleep(1)
            pipe.send(state.send(sender))
            continue
        else:
            require(op == "status", "unsupported broker operation")
        pipe.send(state.snapshot())


def exercise(client, sink, observer, relay, tls):
    def operation(op="status"):
        pipe.send((op, None))
        return take(pipe)

    def expect(available, min_attempt=0, min_veto=0):
        until = now() + 6
        while now() < until:
            match, count, veto, _ = operation()
            if match == available and count >= min_attempt and veto >= min_veto:
                return count, veto
            time.sleep(.03)
        raise RuntimeError("automatic readiness did not converge")

    def log():
        observer.send(("events", None))
        return take(observer)

    def fault(value):
        observer.send(("fault", value))
        take(observer)

    offset = len(log()[0])
    relay.advertise("zero")
    relay.choose("B")
    with helper(client, run, tls) as pipe:
        n, v = expect(False, 2, 2)
        require(operation("submit") == "paused", "opened on a false binding")
        for reason in ("drift", "missing", "blackhole", "stall"):
            relay.choose("A")
            n, v = expect(True, n + 2, v)
            before = log()[1]
            require(operation("submit") == "delivered" and log()[1] == before + 1, "recovery did not deliver")
            n, v = expect(True)
            if reason == "drift":
                relay.choose("B")
            elif reason == "missing":
                fault("missing")
            elif reason == "blackhole":
                client.cmd("nft add table inet no_link")
                client.cmd("nft add chain inet no_link out { type filter hook output priority -20 ; policy drop ; }")
            else:
                require(operation("pause_clock") == "paused", "sleep preserved a readiness grant")
            try:
                if reason != "stall":
                    n, v = expect(False, n + 1, v + 1)
                    require(operation("submit") == "paused", "outage passed a request")
                else:
                    # A fresh observation might already be in flight after wake.
                    n, v = n + 1, v + 1
                require(log()[1] == before + 1, "attempted replay during outage")
            finally:
                if reason == "blackhole":
                    client.cmd("nft delete table inet no_link")
                fault(None)
                relay.choose("A")
            n, v = expect(True, n + 2, v)
            require(log()[1] == before + 1, "recovery replayed a payload")
            print("PASS opaque auto-recovery", reason, "two fresh checks, no queued body or manual reopen", flush=True)

        require(operation("submit") == "delivered", "post-recovery transaction failed")
        n, v = expect(True)
        initial = log()[1]
        fault("lost_ack")
        require(operation("submit") == "unconfirmed" and log()[1] == initial + 1,
                "ambiguous completion classified as undelivered")
        fault(None)
        expect(True, n + 2, v + 1)
        require(log()[1] == initial + 1, "unconfirmed transaction replayed on recovery")
        print("PASS lost ACK: one completion, sender reports unconfirmed, no replay after fresh checks",
              flush=True)
        closed, n, v, status = operation("hold")
        time.sleep(.5)
        require(not closed and status == "held" and operation() == (False, n, v, "held")
                and operation("submit") == "paused", "manual hold released itself")
        events, _ = log()
        sample = events[offset:]
        bodies = [(i, cid, addr) for i, (cid, addr, tag) in enumerate(sample) if tag == "business"]
        require(len(bodies) == 6 and any(addr == B for _, addr, _ in sample), "missing test event")
        for i, cid, addr in bodies:
            require(addr == A and sample[i-2:i] == [(cid, A, "trace")] * 2, "business on unchecked stream")
        print("PASS opaque controller: six fresh bodies on A including lost ACK, zero on B, hold preserved",
              flush=True)
    # Deliberate loss of the sole helper leaves the ordinary caller denied.
    blocked(client, sink, relay)
    print("PASS broker exit leaves kernel fence closed", flush=True)
