"""One-shot recovery after an observed transport outage. No persistent permissions."""
from dataclasses import dataclass
import os
import time

from . import direct, paths, policy, util

WINDOW = 90  # seconds spent *isolated*, never extra time to use an old grant


def revision():
    # State writers atomically replace the file under StateLock. Even a second
    # request for the same isolation by the user must cancel auto-recovery.
    try:
        st = os.stat(paths.STATE)
        return st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns
    except OSError:
        return None


@dataclass
class TimeoutRecovery:
    path: str
    exit_ip: str
    stamp: tuple
    version: tuple
    trigger: int
    started: float
    timer: float  # util.elapsed(), from initial capture through the daemon handoff
    failures: int
    first: float = None
    transfer: object = None  # Only the live sampler may evaluate the original transfer evidence.

    held: bool = False
    deadline_evidence: object = None

    @classmethod
    def capture(cls, state, guard, cfg, stamp, version, issued, now, failures):
        """The exact snapshot that was authorized when the quick check began."""
        obs = guard["observations"]
        path = direct.path_key(obs)
        if (not path or not version or not issued or policy.check_ordinary(cfg)
                or issued != policy.flow_grant(state, guard, cfg, stamp, now)
                or (policy.direct_on(state) and not direct.recovered(state["direct_check"], obs))):
            return None
        return cls(path, obs["claude_egress"], stamp, version, guard["triggers"] + 1,
                   now, util.elapsed(), failures)

    def within(self, now, seconds=WINDOW):
        return 0 <= now - self.started < seconds and 0 <= util.elapsed() - self.timer < seconds

    def current(self, stamp, now):
        return bool(self.stamp == stamp and self.version and self.version == revision() and self.within(now))

    def isolated(self, state, guard):
        return (state["killswitch"] and state["claude_block"] and not state["pending"]
                and guard["enabled"] and guard["lockdown"] and not guard["manual_required"]
                and not guard["check_error"] and guard["reason_codes"] == ["unverified"]
                and guard["triggers"] == self.trigger and not state.get("iso_unverified"))

    def same_path(self, obs):
        return (not obs.get("path_changed") and not obs.get("mode_unknown")
                and direct.path_key(obs) == self.path
                and obs.get("claude_egress") in (None, self.exit_ip))

    def clean(self, state, obs, now):
        return (self.within(now) and self.same_path(obs) and policy.verified(obs, now)
                and (self.transfer is None or self.transfer.consistent(self.exit_ip))
                and obs.get("egress") and obs.get("claude_egress") == self.exit_ip
                and obs["checked_at"] >= int(self.started)
                and (not policy.direct_on(state) or direct.recovered(state["direct_check"], obs)))

    def ready(self, state, obs, now, pending):
        if pending or not self.clean(state, obs, now):
            self.first = None
        elif self.first is None or not policy.fresh(self.first, now):
            self.first = now
        else:
            return now - self.first >= 1 and obs["checked_at"] > int(self.first)
        return False


# This is carved out of the last verified sample's lifetime, never added
# to it. A review is only for a lost response on an otherwise intact path.
REVIEW_SECONDS = 8
SECOND_TRACE_AFTER = 2
EMPTY_PAUSE = 1.2  # spread the three empty-reply attempts over the same cap

# Anthropic's own API host. A node may route by domain, so a generic trace page
# would say less about Claude's traffic. It can veto at once. Its agreement only
# lets the sampler keep asking claude.ai until the ORIGINAL proof expires: it
# never renews a grant, starts a client or unlocks anything.
PEER_URL = "https://api.anthropic.com/cdn-cgi/trace"

# Automatic unlock after a lock whose only cause was silence.
QUIET_HOLD = 5            # first short silence: two clean full checks this far apart
QUIET_HOLD_LONG = 60      # anything less clear-cut needs a stable minute
QUIET_SHORT = 90          # a longer lock is no longer a short silence
QUIET_REPEAT = 15 * 60    # locks this close together are not a one-off


@dataclass
class QuietRecovery:
    """Eligibility of ONE lock for an automatic, fully checked unlock.

    It is created only where the sampler has classified the failure as pure
    silence on an unchanged path. It lives in this process only: a restart, an
    admin command, a config edit, a wrong address or a moved path ends it, and
    the lock then waits for the user. It is never evidence by itself. Every
    unlock still goes through the same gate as a manual one.
    """
    trigger: int
    exit_ip: str
    path: tuple  # core identity, tunnel and binding at the moment of the lock
    stamp: tuple
    version: tuple
    started: float
    timer: float
    slow: bool = False
    first: tuple = None

    def unsettle(self):
        """A route notice while locked: count again, and for a full minute."""
        self.first, self.slow = None, True

    def eligible(self, state, guard, stamp):
        return bool(state["killswitch"] and state["claude_block"] and not state["pending"]
                    and guard["enabled"] and guard["lockdown"] and guard["triggers"] == self.trigger
                    and not guard["manual_required"] and not guard.get("session_risk")
                    and not guard["check_error"] and guard["reason_codes"] == ["unverified"]
                    and stamp == self.stamp)

    def moved(self, obs):
        """The isolation follows a replaced core or tunnel. This permission does not."""
        return (obs.get("identity"), obs.get("tun"), obs.get("tun_binding")) != self.path

    def ready(self, obs, now):
        """Clean full checks only, measured on both clocks. One miss starts over."""
        timer = util.elapsed()
        if (obs.get("claude_egress") != self.exit_ip or not obs.get("egress")
                or obs.get("path_changed") or not policy.verified(obs, now)):
            self.first = None
            return False
        if self.first is None or now < self.first[0] or timer < self.first[1]:
            self.first = (now, timer)
            return False
        if not 0 <= now - self.started <= QUIET_SHORT or not 0 <= timer - self.timer <= QUIET_SHORT:
            self.slow = True
        hold = QUIET_HOLD_LONG if self.slow else QUIET_HOLD
        return min(now - self.first[0], timer - self.first[1]) >= hold

    def progress(self, now):
        """For the status file only: seconds of clean checks so far, and how many it takes."""
        need = QUIET_HOLD_LONG if self.slow else QUIET_HOLD
        clean = min(now - self.first[0], util.elapsed() - self.first[1]) if self.first else 0
        return {"clean": int(min(max(0, clean), need)), "need": need}


class SessionReview:
    """One read-only, time-bounded full inspection before ending a session.

    The sampler owns all state changes. Workers only return new measurements.
    An incomplete, cancelled or late result cannot issue permission.
    """

    def __init__(self, candidate, verified, clock, probes, cfg, valid, *, retry_empty=False):
        self.candidate = candidate
        self.clock = clock
        self.probes = probes
        self.cfg = cfg
        self.valid = valid
        self.retry_empty = retry_empty
        self.until = min(verified + policy.EXIT_TTL, candidate.started + REVIEW_SECONDS)
        self.deadline = candidate.timer + (self.until - candidate.started)
        self.sample = None
        self.interrupted = False
        self.peer = None      # second point: its address, "" = no answer, None = still asking
        self.noticed = False  # a route notice arrived, and the path was proved unchanged

    def remaining(self):
        now = self.clock()
        if not self.candidate.within(now, REVIEW_SECONDS):
            return 0
        return min(self.until - now, self.deadline - util.elapsed())

    def measure(self, obs):
        import queue
        import threading
        from . import quick

        self.sample = quick.Sample(changed=True, reason="复核条件已变化")
        if (not self.candidate.same_path(obs) or self.remaining() < .6 or not self.valid()):
            self.interrupted = True
            return None

        results = queue.Queue()
        # Reserve time for final local integrity and identity checks. If
        # the first connection stalls, try a different TLS negotiation in
        # parallel. Every launched request must finish without a veto.
        reserve = .75
        deadline = self.deadline - reserve
        # quick_trace takes a process-local deadline. Convert exactly once
        # for the entire round. Read the local clock first so scheduling can
        # only shorten the window. All results still face the shared deadline.
        local_deadline = time.monotonic() + (deadline - util.elapsed())
        second_at = util.elapsed() + SECOND_TRACE_AFTER
        rounds = []

        def trace(stop):
            try:
                sample = self.probes.quick_trace(self.cfg["claude_check_url"], obs["tun"], local_deadline, stop)
            except Exception:
                sample = quick.Sample(changed=True, reason="复核出错")
            results.put(("claude", sample, util.elapsed()))

        def launch(http1):
            stop = quick.Round(http1=http1)
            rounds.append(stop)
            threading.Thread(target=trace, args=(stop,), name="netguard-review", daemon=True).start()

        def ordinary():
            # Informational only in this mode. Do not race another round's
            # mutable diagnostics or wait on a slow non-Claude website.
            import copy
            try:
                p = copy.copy(self.probes)
                p.why = {}
                ip = p.egress(self.cfg["check_url"], max_time=2)
            except Exception:
                ip = None
            results.put(("ordinary", ip, None))

        def second():
            # Also starts after this inspection, on the same tunnel. Its errors
            # say nothing about Claude's exit. They count as "no answer".
            try:
                sample = self.probes.peer_trace(PEER_URL, obs["tun"], local_deadline, quick.Round())
            except Exception:
                sample = None
            results.put(("peer", sample, util.elapsed()))

        ip = None
        answers = []
        silent = None  # claude.ai is done and did not answer: wait for the second point only
        launch(True)
        threading.Thread(target=second, name="netguard-peer", daemon=True).start()
        threading.Thread(target=ordinary, name="netguard-ordinary", daemon=True).start()
        try:
            while self.remaining() > .15:
                try:
                    kind, result, completed = results.get(timeout=max(0, min(.30, self.remaining() - .15)))
                except queue.Empty:
                    if not self.valid():
                        self.interrupted = True
                        break
                    if silent is None and len(rounds) == 1 and results.empty() and second_at <= util.elapsed() < deadline - 1:
                        launch(False)
                    continue
                if kind == "ordinary":
                    ip = result
                    continue
                if kind == "peer":
                    address = result.ip if result else ""
                    if address and address != self.candidate.exit_ip:
                        # A conflicting address is decisive even when late.
                        self.peer, self.sample = address, result
                        break
                    self.peer = address if completed < deadline else ""
                    if silent is not None:
                        self.sample = silent
                        break
                    continue
                # Only the original, enrolled path can treat a verified 200
                # with no body as a transport interruption here. A partial
                # body, path change, certificate error or unknown result vetoes.
                cut = self.retry_empty and result.verified_header_cut()
                empty = ((self.retry_empty or self.candidate.transfer is not None)
                         and result.reviewable and not result.changed and not result.inconclusive
                         and not result.ip and not result.timed_out)
                if (result.changed and not cut) or (result.ip and result.ip != self.candidate.exit_ip):
                    self.sample = result
                    break
                if ((not result.ip and not (result.timed_out or empty or cut))
                        or completed >= deadline):
                    self.sample = result
                    self.interrupted = True
                    break
                answers.append(result)
                if len(answers) != len(rounds):
                    continue

                # Never turn an interruption into a successful sample or a
                # pure timeout. A positive observation has to be independent.
                match = next((a for a in answers if a.ip), None)
                failure = next((a for a in answers if not a.timed_out), answers[0])
                if match or failure.timed_out or len(rounds) >= (3 if self.retry_empty else 2):
                    if not match and self.peer is None:
                        silent = failure
                        continue
                    self.sample = match or failure
                    break
                # One final fresh transport after two empty attempts. All
                # share the original deadline, grant lifetime and path.
                if not self.valid():
                    self.interrupted = True
                    break
                if self.remaining() <= reserve + 1:
                    if self.peer is None:
                        silent = failure
                        continue
                    self.sample = failure
                    break
                # Connections cut within milliseconds would otherwise spend all
                # three attempts at once. Same cap, same attempts, spread out.
                resume = util.elapsed() + min(EMPTY_PAUSE, max(0, self.remaining() - reserve - 2.6))
                while util.elapsed() < resume and self.valid():
                    time.sleep(.1)
                if not self.valid():
                    self.interrupted = True
                    break
                launch(len(rounds) == 2)
            else:
                # The cap passed with a request still open. Nothing received so
                # far contradicts the exit: that is silence, not a changed path.
                self.sample = (silent or next((a for a in answers if not a.timed_out), None)
                               or quick.Sample(reason="超时", timed_out=True))
        finally:
            for stop in rounds:
                stop.set()
        return ip
