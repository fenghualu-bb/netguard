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

    def _verify(self):
        """Read status before state. A newer restrictive commit wins over a green display."""
        status, _ = read(self.root, "status.json", self.owner)
        snapshot, _ = read(self.root, "state.json", self.owner)
        now = self.clock()
        status = policy.status_view(status, now)
        check(status and status.get("status_version") == 2 and status.get("phase") == "protected"
              and status.get("pending") is None and status.get("claude_block") is False,
              "保护未就绪或检查已过期。请查看 NetGuard 概览，等待核验通过。")
        check("session_hold" not in snapshot and "timeout_review_until" not in snapshot,
              "后台正在隔离或复核，禁止转发。")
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
        self.binding = binding
        self.last_verified = verified
        return obs

    def hold_pending(self, previous):
        """May an existing, disconnected sandbox wait? Never authorizes a connection."""
        check(self.code and self.binding and previous > self.boot
              and self.cfg["proxy_down"] == "block" and self.cfg["exit_check"] == "claude"
              and self.cfg["require_global_mode"] and not self.cfg["require_claudeguard"],
              "当前策略不允许保留离线会话。")
        snapshot, _ = read(self.root, "state.json", self.owner)
        check({"guard", "pending", "flow_grant"} <= snapshot.keys(),
              "缺少后台授权记录。")
        resampling = snapshot.get("resampling") is True
        grant = snapshot["flow_grant"]
        current, guard = state.decode(snapshot)
        check(current["killswitch"] and not current["direct"] and "strict" not in current
              and current["pending"] is None and guard["enabled"], "保护策略已变化。")
        if current.get("session_hold") is True:
            check(grant is None, "隔离与授权状态冲突。")
            return True
        check("session_hold" not in current and not current["claude_block"] and not guard["lockdown"]
              and not guard["manual_required"] and not guard["check_error"], "隔离需要重新启动。")
        if grant is not None and guard["last_verified"] > previous:
            # State is published first. Do not race the later status update or authorize
            # using a green display from before revocation.
            status, _ = read(self.root, "status.json", self.owner)
            visible = status.get("guard") or {}
            if ((policy.status_view(status, self.clock()) or {}).get("phase") != "protected"
                    or visible.get("last_verified") != guard["last_verified"]
                    or visible.get("triggers") != guard["triggers"]):
                check(policy.fresh(guard["last_verified"], self.clock()), "复核结果过期。")
                return True
            return False  # Caller must check the grant, path and actual CONNECT exit anew.
        if grant is not None and guard["last_verified"] == previous and policy.fresh(previous, self.clock()):
            # The private relay may fail just before the sampler publishes
            # a new decision. The sandbox is offline and its port is still
            # reserved. Only an intact prior decision permits *waiting*.
            self.verify()
            return True
        # The independent process watchdog can precede publication of a new lock.
        # Wait *offline* for the next decision. Never renew the old 30-second proof.
        now = self.clock()
        obs = guard["observations"]
        incomplete = (obs.get("proxy_up") is True and not obs.get("claude_egress")
                      and obs.get("egress_checked") is False and not guard["last_findings"])
        expired = now - previous >= policy.EXIT_TTL
        check(0 <= now - previous < 2 * policy.EXIT_TTL and
              (expired or (grant is None and (resampling or "timeout_review_until" in current or incomplete))),
              "未确认会话复核状态。")
        return True

    def refresh(self):
        obs = self.verify()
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
        self.verify()
