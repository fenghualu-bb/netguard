"""One-shot recovery after an observed transport outage. No persistent permissions."""
from dataclasses import dataclass
import os
import time

from . import direct, paths, policy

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
    timer: float
    failures: int
    first: float = None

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
                   now, time.monotonic(), failures)

    def within(self, now, seconds=WINDOW):
        return 0 <= now - self.started < seconds and 0 <= time.monotonic() - self.timer < seconds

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
