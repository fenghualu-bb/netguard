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


def check(attempt, whitelist, *, clock=time.monotonic, interval=2.0, stagger=1.0):
    """Overlap a slow first request with one independent connection.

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
        def run():
            try:
                sample = attempt(deadline, stop)
            except Exception:
                sample = Sample(reason="核验出错", changed=True)
            replies.put((number, sample))
        threading.Thread(target=run, name="netguard-trace", daemon=True).start()

    results = {}
    second = False
    try:
        launch(1, start + interval)
        while True:
            now = clock()
            if now >= end:
                return expired()
            if not second and (results or now >= start + stagger):
                second = True
                # Two quick failures must not turn into a four-second wait.
                if results:
                    end = min(end, now + interval)
                launch(2, end)
            until = end if second else start + stagger
            try:
                number, sample = replies.get(timeout=max(0, until - clock()))
            except queue.Empty:
                continue
            if sample.ip and not config.ip_in_whitelist(sample.ip, whitelist):
                return sample
            if sample.changed:
                return Sample(reason=sample.reason, changed=True)
            if clock() >= end:
                return expired()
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
