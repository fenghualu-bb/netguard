"""Immediate local refusal while the serialized sampler is waiting for HTTPS.

Only a veto can cross this boundary. The enforcer never writes state, modifies
pf, grants permission, or removes a lock. A daemon restart retains a veto until
the StateLock owner has committed isolation without a grant.
"""
import os
import re
import threading

from . import events, paths, policy, util


def filename():
    return os.path.join(os.path.dirname(paths.STATE), "exit-veto")


def exists():
    try:
        os.lstat(filename())
    except FileNotFoundError:
        return False
    except OSError:
        pass
    return True


class LocalLoss:
    def __init__(self):
        self.pending = threading.Event()
        self.mutex = threading.Lock()

    def active(self):
        return self.pending.is_set() or exists()

    def trip(self):
        with self.mutex:
            self.pending.set()
            if not exists():
                try:
                    util.write_text(filename(), "proxy_down\n", mode=0o600)
                except OSError:
                    util.log("无法记录隧道断开，保留进程限制", "enforcer")

    def acknowledge(self, state):
        # Called under StateLock, only after the restrictive snapshot is durable.
        if not state.get("claude_block"):
            raise ValueError("cannot clear exit veto before isolation")
        with self.mutex:
            try:
                os.unlink(filename())
            except FileNotFoundError:
                pass
            except OSError:
                util.log("无法清除断线记录，保持隔离", "enforcer")
                return
            self.pending.clear()

    def append(self, findings):
        if self.active() and not any(f["key"] == "proxy_down" for f in findings):
            findings.append(events.finding("proxy_down", "本机已检测到代理隧道或公网路由断开，隔离 Claude"))


def watching(state, guard):
    return (policy.direct_on(state) and guard["enabled"] and not state["pending"]
            and not state["claude_block"] and not guard["lockdown"])


def lost(probes, obs):
    """Read local evidence only. Never treat a timeout or unreadable route as a disconnect."""
    tun = obs.get("tun")
    if not re.fullmatch(r"utun[0-9]+", tun or "") or not obs.get("tun_binding"):
        return False
    return probes.local_path_lost(tun, obs.get("core") or {})
