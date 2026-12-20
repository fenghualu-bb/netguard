"""A read-only consumer of the daemon's atomic grant. Never starts a service or changes pf."""
import json
import os
import re
import stat
import threading
import time

from . import config, control, direct, policy, probes, state, util
from .inspection import Inspector


class Refused(RuntimeError):
    pass


class Rechecking(Refused):
    """Still denied. Only an explicit desktop start can wait for a new grant."""


class ReviewPaused(Refused):
    """Only a running sandboxed CLI may wait. No socket may use this decision."""
    def __init__(self, obs):
        super().__init__("普通出口变化，暂停转发并复核 Claude 出口。")
        self.observation = obs


def check(ok, reason):
    if not ok:
        raise Refused(reason)


def stamp(info):
    return (info.st_mtime_ns, info.st_size, info.st_ino)


def read(root, name, owner):
    path = root / name
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022
              and 0 < info.st_size <= 1024 * 1024, "保护文件的权限或大小异常。")
        obj = json.loads(f.read(info.st_size))
        check(isinstance(obj, dict), "保护文件损坏。")
        return obj, stamp(info)


def started(core, expected):
    """Non-root libproc omits a root process's start time. ps can confirm it to the second."""
    if (not isinstance(expected, list) or len(expected) != 2 or
            any(type(n) is not int or n < 0 for n in expected) or expected[0] == 0):
        return False
    if core.get("start"):
        return list(core["start"]) == expected
    row = util.run(["/bin/ps", "-p", str(core["pid"]), "-o", "lstart="], timeout=2, env={"TZ": "UTC"})
    return row.returncode == 0 and row.stdout.split() == time.asctime(time.gmtime(expected[0])).split()


def port_for(probe, profile):
    if profile.get("client") == "FlClash":
        ports = probe.flclash_ports(profile, ("mixed-port",))
        port = ports[0] if ports and len(ports) == 1 else None
    else:
        port = profile.get("mixed_port")
    check(type(port) is int and 1 <= port <= 65535, "未确认代理混合端口，无法安全启动。")
    return port


class Gate:
    def __init__(self, code, *, root=control.ROOT, owner=0, clock=time.time, factory=probes.Probes):
        self.root, self.owner, self.clock, self.code = root, owner, clock, code
        self.lock = threading.Lock()
        self.binding = None
        self.port = None
        self.last_verified = 0
        self.review = None
        self.review_id = None
        self.past_reviews = {}
        self.state_stamp = None
        self.generation = 0
        self.triggers = None
        directory = root.lstat()
        check(stat.S_ISDIR(directory.st_mode) and directory.st_uid == owner and
              not directory.st_mode & 0o022, "NetGuard 目录不可信。")
        raw, self.stamp = read(root, "config.json", owner)
        self.cfg = config.validate(raw)
        self.probe = factory(self.cfg)
        self.boot = self.probe.boot_time()
        check(self.boot > 0, "无法确认本次开机时间。")
        if code:
            check(not self.cfg["require_claudeguard"], "当前策略要求经过 ClaudeGuard，请保留其原有启动入口。")
        self.refresh()

    def verify(self):
        with self.lock:
            return self._verify()

    def check_veto(self):
        """The watch thread can still be blocked in HTTPS when a local veto lands."""
        try:
            (self.root / "exit-veto").lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise Refused("无法确认出口限制状态，拒绝放行。") from exc
        # A broken symlink or unreadable marker is still a veto.
        raise Refused("出口保护已阻止 Claude 联网，等待后台重新核验。")

    def _review_transition(self, snapshot, status, now, review_id):
        """Keep a single CLI alive through the two atomic state/status handoffs.

        Only the state file can begin a pause or supply the new grant. A lagging
        status can delay forwarding, never extend a pause or authorize traffic.
        """
        displayed = (status or {}).get("observations") or {}
        waiting = ((snapshot.get("guard") or {}).get("observations") or {}).get("ordinary_review_active") is True
        stale_view = displayed.get("ordinary_review_active") is True
        displayed_id = ((status or {}).get("guard") or {}).get("ordinary_review_id")
        if not (waiting or stale_view or self.review or review_id != self.review_id):
            check(displayed_id == self.review_id, "复核编号不一致。")
            return
        # A whole pause can pass between two polls. Its persistent id must
        # invalidate the prior generation even if both reads were green.
        check(review_id and review_id != self.review_id and review_id not in self.past_reviews
              and displayed_id in (self.review_id, review_id), "复核编号缺失或已失效。")
        check(status and "guard" in snapshot and (waiting or snapshot.get("flow_grant")), "复核未通过。")
        current, guard = state.decode(dict(snapshot))
        obs = guard["observations"]
        at = obs.get("checked_at")
        info = (self.root / "config.json").lstat()
        check(status.get("status_version") == 2 and status.get("pending") is None
              and status.get("killswitch_complete") and not status.get("claude_block")
              and policy.fresh(status.get("updated_at"), now)
              and status["guard"]["triggers"] == guard["triggers"] == self.triggers
              and status["guard"]["enabled"] and not status["guard"].get("manual_required")
              and not status["guard"].get("bad_streak") and not status["guard"].get("last_findings")
              and not status["guard"].get("check_error") and not status["guard"].get("lockdown")
              and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022 and info.st_uid == self.owner
              and stamp(info) == self.stamp and obs.get("policy_key") == policy.config_key(self.cfg)
              and current["killswitch"] and current["direct"] and not current["claude_block"]
              and snapshot["pending"] is None and "timeout_review_until" not in current
              and guard["enabled"] and not guard["lockdown"] and not guard["manual_required"]
              and not guard["last_findings"] and not guard["check_error"] and not guard["strikes"]
              and not guard["bad_streak"] and not guard.get("session_restricted")
              and obs.get("ordinary_policy") == "confirm_claude" and obs.get("global_exit_gate") is True
              and obs.get("egress_checked") is True and obs.get("egress")
              and obs.get("proxy_up") and obs["flclash"]["mode"] == "global" and obs["route"] == obs["tun"]
              and obs["integrity"]["complete"] and obs["integrity"]["token_live"]
              and (obs["identity"], obs["tun"], obs["tun_binding"]) == self.binding[:2] + self.binding[3:]
              and direct.recovered(current["direct_check"], obs)
              and policy.fresh(self.last_verified, now) and policy.fresh(at, now)
              and self.last_verified <= at <= now < at + 10,
              "复核期间原授权、代理路径或防护已失效。")
        if stale_view:
            check(displayed_id == review_id and status["phase"] == "unverified" and not status["flow_authorized"]
                  and displayed.get("ordinary_review") == "pending" and displayed.get("checked_at") == at,
                  "复核状态不一致。")
        else:
            check(status["phase"] == "protected", "复核未完成。")
        if waiting:
            check(snapshot["flow_grant"] is None and guard["last_verified"] == 0
                  and self.last_verified <= guard["watchdog_verified"] <= guard["last_check"] <= now
                  and obs.get("continuity_pending") is True and obs.get("ordinary_review") == "pending",
                  "原会话已失效。")
        else:
            grant = snapshot.get("flow_grant")
            check(grant and grant == policy.flow_grant(current, guard, self.cfg, self.stamp, now)
                  and obs.get("ordinary_review") == "verified"
                  and obs.get("claude_confirmation") == obs.get("claude_egress") == self.binding[2],
                  "复核未通过或原出口已变化。")
        if not self.review:
            self.generation += 1  # No previously opened connection may resume.
            self.review = (at, obs["egress"], review_id, time.monotonic() + (at + 10 - now))
        check(self.review[:3] == (at, obs["egress"], review_id) and time.monotonic() < self.review[3],
              "出口复核已过期。")
        self.check_veto()
        if waiting or stale_view or displayed_id != review_id:
            raise ReviewPaused(obs)
        check(all(displayed.get(k) == obs[k] for k in ("checked_at", "ordinary_review", "egress",
                  "claude_confirmation", "claude_egress", "identity", "tun", "tun_binding")),
              "等待同一轮复核结果。")

    def _verify(self):
        """Read status before state. A newer restrictive commit wins over a green display."""
        self.check_veto()
        status, _ = read(self.root, "status.json", self.owner)
        snapshot, state_stamp = read(self.root, "state.json", self.owner)
        now = self.clock()
        status = policy.status_view(status, now)
        review_id = (snapshot.get("guard") or {}).get("ordinary_review_id")
        if self.code:
            check(review_id is None or (isinstance(review_id, str) and re.fullmatch("[0-9a-f]{32}", review_id)),
                  "复核编号无效。")
            if self.binding:
                self._review_transition(snapshot, status, now, review_id)
            else:
                check(((status or {}).get("guard") or {}).get("ordinary_review_id") == review_id,
                      "复核交接未完成。")
        check(status and status.get("status_version") == 2 and status.get("phase") == "protected"
              and status.get("pending") is None and status.get("claude_block") is False,
              "保护未就绪或检查已过期。请查看 NetGuard 概览，等待核验通过。")
        grant = snapshot.get("flow_grant")
        if (not self.code and snapshot.get("resampling") is True and "flow_grant" in snapshot
                and grant is None and "guard" in snapshot and "pending" in snapshot):
            current, guard = state.decode(snapshot)
            prior = guard["last_verified"] or guard.get("watchdog_verified", 0)
            if (current["killswitch"] and not current["claude_block"] and current["pending"] is None
                    and guard["enabled"] and not guard["lockdown"] and not guard["manual_required"]
                    and not guard["bad_streak"] and not guard["last_findings"] and not guard["strikes"]
                    and guard["check_error"] is None and guard["triggers"] == status["guard"].get("triggers")
                    and self.boot < prior <= guard["last_check"] <= now and policy.fresh(prior, now)
                    and (not current["direct"] or direct.confirmed(current["direct_check"]))):
                raise Rechecking("后台正在重新核验，暂时无法启动。")
        check(isinstance(grant, dict) and "guard" in snapshot and "pending" in snapshot,
              "后台未授权新连接，可能已锁定或正在切换。")
        current, guard = state.decode(snapshot)
        info = (self.root / "config.json").lstat()
        check(stat.S_ISREG(info.st_mode) and info.st_uid == self.owner and not info.st_mode & 0o022,
              "保护配置权限已变化。")
        stamp_now = stamp(info)
        obs = guard["observations"]
        verified = guard["last_verified"]
        check(stamp_now == self.stamp and grant == policy.flow_grant(current, guard, self.cfg, self.stamp, now)
              and (not current["direct"] or direct.recovered(current["direct_check"], obs))
              and self.boot < verified <= guard["last_check"] and status["updated_at"] > self.boot
              and verified >= self.last_verified and re.fullmatch(r"utun[0-9]+", obs["tun"])
              and obs["integrity"]["complete"] is True and obs["integrity"]["token_live"] is True
              and config.ip_in_whitelist(obs["claude_egress"], self.cfg["whitelist"]),
              "出口、规则或配置的核验结果已失效。")
        if self.cfg["require_claudeguard"]:
            cg = obs.get("claudeguard") or {}
            check(cg.get("state") == "allowed" and cg.get("protection_enabled") is True
                  and cg.get("helper_loaded") is True and cg.get("fresh") is True
                  and not cg.get("network_blocked") and cg.get("network_ok") is not False,
                  "ClaudeGuard 尚未放行。")
        check(obs["flclash"]["mode"] == "global", "安全启动需要确认代理正在全局模式运行。")
        # Old snapshots have no instance proof. Wait for the first new tick.
        check(bool(obs.get("tun_binding")), "等待后台核实当前 TUN 网卡身份。")
        binding = (obs["identity"], obs["tun"], obs["claude_egress"], obs["tun_binding"])
        check(self.binding is None or binding == self.binding, "代理、隧道或出口已变化，请重新核验后启动。")
        self.check_veto()
        if self.code and self.review_id and self.review_id != review_id:
            # Older grants also fail the monotonic verification time check below.
            self.past_reviews = {k: t for k, t in self.past_reviews.items() if policy.fresh(t, now)}
            self.past_reviews[self.review_id] = self.last_verified
        self.review_id = review_id
        self.binding = binding
        self.last_verified = verified
        self.triggers = guard["triggers"]
        self.review = None
        self.state_stamp = state_stamp
        return obs

    def verify_if_changed(self):
        if self.state_stamp != stamp((self.root / "state.json").lstat()):
            self.verify()

    def refresh(self):
        with self.lock:
            obs = self._verify()
            generation = self.generation
        self.check_live(obs)
        self.verify()
        return generation

    def check_live(self, obs):
        p = self.probe
        cores = p.find_core()
        claim = obs["core"]
        check(len(cores) == 1 and cores[0].get("privileged") is True and cores[0]["uid"] == 0
              and cores[0]["pid"] == claim["pid"] and started(cores[0], claim["start"]),
              "代理内核已更换或身份无法确认。")
        core = dict(cores[0], start=claim["start"])
        profile = p.proxy_config(cores)
        check(profile.get("mode") == "global" and profile.get("client") in ("FlClash", "Clash Verge")
              and obs["identity"] == Inspector(self.cfg, p, None, self.clock).identity([core], profile)
              and p.tun_interface() == obs["tun"] == p.route_interface()
              and p.tun_binding(obs["tun"]) == obs["tun_binding"]
              and (p.wake_time() or 0) < self.last_verified, "代理配置或 TUN 路由已变化，等待下一次检查。")
        self.pid = core["pid"]
        port = port_for(p, profile)
        check(self.port in (None, port), "代理端口已变化，请重新启动。")
        self.port = port
