"""Fresh TUN traces share a hard four-second budget. Never issue a grant."""
import queue
import threading
import time
from threading import Lock
from typing import NamedTuple

from . import config


class Round:
    """Cancellation and one shared estimate of local process overhead."""

    def __init__(self, *, http1=False, parent=None):
        self.cancelled = parent.cancelled if parent else threading.Event()
        self._parent = parent
        self.http1 = http1
        self._lock = Lock()
        self._reserve = None

    def set(self):
        self.cancelled.set()

    def is_set(self):
        return self.cancelled.is_set()

    def wait(self, timeout=None):
        return self.cancelled.wait(timeout)

    def reserve(self, preparation):
        if self._parent:
            return self._parent.reserve(preparation)
        # Use the first completed TUN lookup for the whole round. Independent
        # estimates can put the retry's curl timer *after* first failure + 2 s.
        with self._lock:
            if self._reserve is None:
                # Even a 62 ms lookup can precede 185 ms of curl startup,
                # cleanup and final route checks on a busy Mac.
                self._reserve = min(.250, max(.200, preparation))
            return self._reserve


class Sample(NamedTuple):
    ip: str = ""
    reason: str = ""
    changed: bool = False
    stages: dict = None
    timed_out: bool = False     # Transport evidence from one completed curl.
    pure_timeout: bool = False  # All issued requests returned that evidence.
    inconclusive: bool = False  # Transport failure with no contradictory exit evidence.
    interrupted: bool = False  # Classified transfer failure. Never a positive observation.
    reviewable: bool = False  # Empty response with explicit transport evidence. Not a timeout.
    headers_only: bool = False  # Verified HTTP 200 headers with a transport cut and no body.
    partial_target: str = ""  # A complete field from a broken transfer. Never populate ip from this.
    incomplete: str = ""  # Fixed classification only. No response text or address.

    def verified_header_cut(self):
        return (self.headers_only and self.changed and self.interrupted and self.reviewable
                and not (self.ip or self.timed_out or self.inconclusive or self.partial_target))

    def matching_cut(self, original):
        return bool(original and self.partial_target == original and self.changed and self.interrupted
                    and self.incomplete in ("", "partial_field")
                    and not (self.ip or self.reviewable or self.headers_only or self.timed_out
                             or self.pure_timeout or self.inconclusive))


class Transfer:
    """Keep negative evidence from outstanding workers after an immediate veto.

    The sampler may collect other replies within the original deadline
    after a classified transfer failure. A conflict never waits for another reply.
    Workers cannot release a lock or supply a late positive result.
    """
    def __init__(self):
        self._lock = Lock()
        self._replies = {}
        self._completed = {}

    def start(self, number):
        with self._lock:
            self._replies[number] = None

    def finish(self, number, sample, on_time):
        with self._lock:
            self._completed[number] = sample
            if on_time:
                self._replies[number] = sample

    def timeouts_only(self):
        # A late worker can veto a future recovery, never supply an IP or
        # extend a deadline. Require *all* replies, including the late one.
        with self._lock:
            return (len(self._replies) >= 2 and self._replies.keys() == self._completed.keys()
                    and all(s.timed_out and not (s.ip or s.changed or s.interrupted or s.reviewable
                                                 or s.partial_target)
                            for s in self._completed.values()))

    def has_partial(self):
        with self._lock:
            return any(s.partial_target for s in self._completed.values())

    def consistent(self, original, *, session=False):
        """Require a complete set of timely, non-contradictory replies.

        Only the tighter transport classification can preserve a session.
        A failed TLS handshake alone never permits an automatic unlock.
        """
        with self._lock:
            rows = list(self._replies.values())
        if not original or not rows or not all(rows) or any(r.incomplete == "partial_other" for r in rows):
            return False
        partial = [row for row in rows if row.partial_target]
        if partial:
            # A broken body can only prompt a fresh inspection *after*
            # isolation. Require at least one independent timely peer,
            # and refuse mixed errors or a second partial body.
            if session or len(rows) < 2 or len(partial) != 1 or not partial[0].matching_cut(original):
                return False
            return all(not (r.changed or r.interrupted or r.reviewable or r.inconclusive
                            or r.headers_only or r.pure_timeout or r.incomplete)
                       and ((r.ip == original and not r.timed_out) or (not r.ip and r.timed_out))
                       for r in rows if not r.partial_target)
        eligible = False
        for row in rows:
            if session and row.changed and not row.verified_header_cut():
                return False
            if row.ip:
                if row.changed or row.ip != original or row.interrupted or row.timed_out or row.reviewable:
                    return False
            elif row.timed_out and not (row.changed or row.interrupted or row.reviewable):
                continue
            elif (row.reviewable if session else row.interrupted):
                eligible = True
            else:
                return False
        return eligible


def check(attempt, whitelist, *, still_valid=None, stats=None, rescue=False,
          clock=time.monotonic, interval=2.0, stagger=0.15, shared_window=False, enrolled=""):
    """Overlap slow connections. A fresh result cannot overrule a veto.

    With shared_window the midpoint checks the route, not the end of the
    first transfer. A slow TLS handshake must leave time to read the body.
    The optional third connection must fit within the original window.
    Only the caller consumes results, never a late worker.
    """
    replies = queue.Queue()
    stop = Round()
    start = clock()
    midpoint = start + interval
    end = start + 2 * interval
    first_deadline = end - interval / 4 if shared_window else midpoint
    transfer = Transfer() if shared_window else None
    deadlines = {}
    results = {}
    rechecked = False
    verify_midpoint = False
    eligible = False
    late_reply = False

    def failure(expired=False):
        reasons = [s.reason or "无有效结果" for s in results.values()]
        if expired:
            reasons.append("核验超时")
        if any(s.partial_target for s in results.values()):
            # Even a matching independent success cannot turn this round
            # positive. Only complete, timely evidence can leave the sampler.
            eligible_cut = bool(not expired and not late_reply and transfer and len(results) == len(deadlines)
                                and transfer.consistent(enrolled) and still_valid is not None
                                and still_valid() and clock() < end)
            if eligible_cut and stats is not None:
                stats["transfer"] = transfer
            return Sample(reason="、".join(reasons), changed=True, interrupted=eligible_cut)
        # A late success never passes. A small scheduling delay after curl
        # timed out can still identify a pure timeout for post-lock checks.
        pure = (rechecked and len(deadlines) >= 2 and len(results) == len(deadlines)
                and clock() <= end + .05 and all(s.timed_out and not s.ip and not s.changed
                                                for s in results.values()))
        interrupted = bool(transfer and not expired and any(s.interrupted or s.reviewable for s in results.values()))
        if (expired and rechecked and transfer and stats is not None and not pure
                and any(s.timed_out for s in results.values())):
            stats["deadline_evidence"] = transfer
        if interrupted and stats is not None:
            stats["transfer"] = transfer
        return Sample(reason="、".join(reasons), pure_timeout=pure, interrupted=interrupted)

    def launch(number, deadline):
        deadlines[number] = deadline
        if transfer:
            transfer.start(number)
        if stats is not None:
            stats["attempts"] = number

        def run():
            try:
                # Avoid identical HTTP/2 failure modes on both attempts.
                # Keep cancellation and the process overhead budget shared.
                transport = Round(http1=True, parent=stop) if shared_window and number == 2 else stop
                sample = attempt(deadline, transport)
            except Exception:
                sample = Sample(reason="核验出错", changed=True)
            if transfer:
                transfer.finish(number, sample, clock() < deadline)
            replies.put((number, sample))
        threading.Thread(target=run, name="netguard-trace", daemon=True).start()

    try:
        launch(1, first_deadline)
        while True:
            now = clock()
            if now >= end:
                return failure(expired=True)
            # Keep the original path check after a first failure, or at the
            # midpoint if the first worker has yet to return.
            if (not rechecked and (now >= midpoint or 1 in results)) or (verify_midpoint and now >= midpoint):
                rechecked = True
                if now >= midpoint:
                    verify_midpoint = False
                if still_valid is not None and not still_valid():
                    return Sample(reason="TUN 路由、配置或授权变化", changed=True)
                continue
            if 2 not in deadlines and (results or now >= start + stagger):
                launch(2, end)
            until = end if 2 in deadlines else start + stagger
            if not rechecked or verify_midpoint:
                until = min(until, midpoint)
            # Drain a queued second reply before issuing extra work.
            # After the third deadline only its negative evidence can still
            # matter. Let an already timed-out curl finish its route check
            # within the original round if both originals timed out.
            try_rescue = eligible and 2 not in results and 3 not in deadlines
            originals_failed = (1 in results and 2 in results
                                and not results[1].ip and not results[2].ip
                                and not any(s.partial_target for s in results.values()))
            collecting = (originals_failed and 3 in deadlines and now >= deadlines[3]
                          and results[1].timed_out and results[2].timed_out)
            if try_rescue or (originals_failed and not collecting):
                until = now
            try:
                number, sample = replies.get(timeout=max(0, until - clock()))
            except queue.Empty:
                if originals_failed:
                    return failure()
                if try_rescue:
                    eligible = False
                    if clock() < end - (1.4 if shared_window else .45):
                        # The second curl has a larger local dispatch reserve
                        # than the third. Leave a safe gap between their ends.
                        launch(3, end - .400)
                continue
            if stats is not None and sample.stages and (sample.ip or not any(s.ip for s in results.values())):
                stats["stages"] = dict(sample.stages)
            if stats is not None and not sample.ip:
                stats["missing"] = True
                if sample.incomplete in ("headers_only", "partial_field", "partial_other"):
                    stats["incomplete"] = sample.incomplete
                if sample.timed_out or "超时" in sample.reason:
                    stats["timeouts"] = stats.get("timeouts", 0) + 1
            if sample.ip and not config.ip_in_whitelist(sample.ip, whitelist):
                return sample
            if sample.ip and enrolled and sample.ip != enrolled:
                return Sample(reason="出口与登记地址不一致", changed=True)
            if sample.partial_target and not (transfer and len(deadlines) >= 2
                                              and sample.matching_cut(enrolled)
                                              and enrolled in whitelist):
                return Sample(reason="检测页响应不完整", changed=True)
            # A classified cut still vetoes the quick check. Drain
            # any peer already in flight within this round so that a fresh
            # full review can distinguish it from a missing/conflicting peer.
            drain = (bool(sample.partial_target) or
                     (transfer and sample.verified_header_cut() and len(deadlines) > len(results) + 1))
            if sample.changed and not drain:
                if transfer and sample.interrupted and stats is not None:
                    stats["transfer"] = transfer
                return Sample(reason=sample.reason, changed=True, interrupted=sample.interrupted)
            if sample.ip and any(s.ip and s.ip != sample.ip for s in results.values()):
                return Sample(reason="两次出口不一致", changed=True)
            now = clock()
            late_reply |= now >= deadlines[number]
            # A confirmed empty curl timeout may arrive just after the
            # per-connection deadline (route recheck, thread dispatch).
            # Count only failure evidence up to the round's hard cutoff.
            # This never makes a late IP usable or a missing result safe.
            if now > deadlines[number] + .05 and not (rescue and now < end and sample.timed_out
                                                       and not sample.ip and number in (1, 3)):
                sample = sample._replace(timed_out=False)
            if now >= end:
                results[number] = sample
                return failure(expired=True)
            if number == 1:
                if sample.ip and now > first_deadline:
                    sample = Sample(reason="首轮核验超时")
                if not sample.ip:
                    # A staggered second request already has a fixed deadline.
                    # An empty TLS reset on the first must not trim that timer.
                    # An early empty reset must not shorten the second
                    # request on a shared window. Still check the midpoint.
                    if shared_window and sample.reviewable and 2 not in deadlines:
                        verify_midpoint = now < midpoint
                    elif 2 not in deadlines:
                        end = min(end, now + interval)
                    eligible = (rescue and still_valid is not None and sample.timed_out
                                and 2 in deadlines and 2 not in results)
            if number == 3 and sample.ip and now >= deadlines[3]:
                sample = Sample(reason="补充核验超时")
            results[number] = sample
            if len(results) == len(deadlines):
                if 2 not in deadlines and not sample.ip:
                    continue
                if any(s.verified_header_cut() or s.partial_target for s in results.values()):
                    return failure()
                if 3 in results and not results[2].ip and not results[2].timed_out:
                    # A third result can only rescue two actual timeouts.
                    return failure()
                return next((s for s in results.values() if s.ip), None) or failure()
    finally:
        stop.set()
