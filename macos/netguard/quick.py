"""Two fresh TUN traces share the old 2 + 2 second budget. Never issue a grant."""
import queue
import threading
import time
from typing import NamedTuple

from . import config


class Sample(NamedTuple):
    ip: str = ""
    reason: str = ""
    changed: bool = False
    stages: dict = None


def check(attempt, whitelist, *, still_valid=None, stats=None, clock=time.monotonic, interval=2.0, stagger=0.15):
    """Overlap a slow first request with one independent connection.

    A 150 ms head start keeps a single request on the fast path and leaves
    the retry up to 3.85 s within the same 4 s absolute deadline.
    No race-to-first-success: an out-of-policy observation on either connection
    vetoes a good one. Only the caller consumes results, never a late worker.
    """
    replies = queue.Queue()
    stop = threading.Event()
    start = clock()
    end = start + 2 * interval

    def expired():
        reasons = [s.reason for s in results.values() if s.reason]
        return Sample(reason="、".join(reasons + ["核验超时"]))

    def launch(number, deadline):
        if stats is not None:
            stats["attempts"] = number
        def run():
            try:
                sample = attempt(deadline, stop)
            except Exception:
                sample = Sample(reason="核验出错", changed=True)
            replies.put((number, sample))
        threading.Thread(target=run, name="netguard-trace", daemon=True).start()

    results = {}
    second = False
    midpoint = start + interval
    rechecked = False
    try:
        launch(1, midpoint)
        while True:
            now = clock()
            if now >= end:
                return expired()
            # Retain the route check that used to precede the serial retry.
            # A second request in flight cannot defer it to the end of the round.
            if not rechecked and (now >= midpoint or 1 in results):
                rechecked = True
                if still_valid is not None and not still_valid():
                    return Sample(reason="TUN 路由、配置或授权变化", changed=True)
                continue
            if not second and (results or now >= start + stagger):
                second = True
                launch(2, end)
            until = end if second else start + stagger
            if not rechecked:
                until = min(until, midpoint)
            try:
                number, sample = replies.get(timeout=max(0, until - clock()))
            except queue.Empty:
                continue
            if stats is not None and sample.stages and (sample.ip or not any(s.ip for s in results.values())):
                stats["stages"] = dict(sample.stages)
            if stats is not None and not sample.ip:
                stats["missing"] = True
                if "超时" in sample.reason:
                    stats["timeouts"] = stats.get("timeouts", 0) + 1
            if sample.ip and not config.ip_in_whitelist(sample.ip, whitelist):
                return sample
            if sample.changed:
                return Sample(reason=sample.reason, changed=True)
            now = clock()
            if now >= end:
                return expired()
            if number == 1:
                if sample.ip and now > midpoint:
                    sample = Sample(reason="首轮核验超时")
                if not sample.ip:
                    # Even with a retry in flight, never wait longer after a
                    # first failure than a sequential two-second retry.
                    end = min(end, now + interval)
            results[number] = sample
            if not second and sample.ip:
                return sample
            if len(results) == 2:
                first, other = results[1], results[2]
                if first.ip and other.ip and first.ip != other.ip:
                    return Sample(reason="两次出口不一致", changed=True)
                if first.ip or other.ip:
                    return first if first.ip else other
                return Sample(reason="、".join(s.reason or "无有效结果" for s in (first, other)))
    finally:
        stop.set()
