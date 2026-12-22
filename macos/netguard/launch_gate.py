"""A read-only consumer of the daemon's atomic grant. Never starts a service or changes pf."""
import json
import os
import re
import stat
import threading
import time

from . import config, control, direct, policy, probes, state, strict, util, watch_lease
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
        check(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1 and not info.st_mode & 0o022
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
    def __init__(self, code, *, root=control.ROOT, owner=0, clock=time.time, factory=probes.Probes, routes=None):
        self.root, self.owner, self.clock, self.code = root, owner, clock, code
        check(root != control.ROOT or routes is not None, "受控启动缺少独立路由监测。")
        self._routes = routes
        self.lock = threading.Lock()
        self.binding = None
        self.enrollment = None
        self.port = None
        self.last_verified = 0
        directory = root.lstat()
        check(stat.S_ISDIR(directory.st_mode) and directory.st_uid == owner and
              not directory.st_mode & 0o022, "NetGuard 目录不可信。")
        self.directory = directory.st_dev, directory.st_ino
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

    def _check_routes(self):
        if self._routes is not None:
            check(self._routes.unchanged(), "路由通知中断或网络路径变化，本次会话已结束。请重新核验后启动。")

    def _check_enrollment(self, status, obs):
        """Only narrow an existing grant. Never infer a target from a probe.

        Only the daemon reads the private digest. Bind its explicit verdict
        to the current root-owned file and the grant's exact sample. This
        check cannot pin an opaque upstream or protect other launch paths.
        """
        layer = status.get("strict") or {}
        live = strict.enrollment_stamp(self.root / "strict.target", self.owner)
        # A clean first install and the loss of both enrollment files look
        # identical. Neither is positive evidence for a controlled launch.
        check(live, "指定出口登记缺失或不完整，无法通过 NetGuard 启动。")
        check(self.enrollment is None or self.enrollment == live,
              "本次会话的指定出口登记已变更，需重新核验。")
        review = status.get("egress_review") or {}
        sample = status.get("observations") or {}
        check(layer.get("enrolled") is True and layer.get("enrollment_stamp") == live
              and sample.get("enrollment_stamp") == obs.get("enrollment_stamp") == live
              and layer.get("mode") in ("off", "active") and layer.get("target")
              and review.get("code") == "observed" and review.get("matched") is True
              and review["valid_until"] <= obs["checked_at"] + (
                  policy.STRICT_TTL if layer["mode"] == "active" else policy.EXIT_TTL)
              and status.get("exit_check") == "both" and status.get("flow_authorized") is True
              and obs.get("egress_checked") is True and obs.get("egress_ok") is True
              and obs.get("egress") == obs.get("claude_egress")
              and all(obs.get(k) == sample.get(k) for k in
                      ("egress", "claude_egress", "checked_at", "policy_key", "identity", "tun_binding")),
              "尚未确认本轮两个出口都匹配登记目标，拒绝通过 NetGuard 启动。")
        return live

    def _still_current(self, status, files, enrollment):
        """Reject a new lock, publication or enrollment during the read itself."""
        flags = ["strict.fault", "strict.maintenance"]
        if (status.get("strict") or {}).get("mode") != "active":
            flags.append("strict.required")
        for name in flags:
            try:
                (self.root / name).lstat()
            except FileNotFoundError:
                continue
            except OSError:
                pass
            raise Refused("后台正在维护、故障或切换中，无法授权。")
        check(strict.enrollment_stamp(self.root / "strict.target", self.owner) == enrollment,
              "核验期间登记已改变。")
        for name, expected in files:
            try:
                info = (self.root / name).lstat()
            except OSError:
                raise Refused("核验期间保护文件不可用。") from None
            check(stat.S_ISREG(info.st_mode) and info.st_uid == self.owner and info.st_nlink == 1
                  and not info.st_mode & 0o022 and stamp(info) == expected, "核验期间保护文件已变化。")
        directory = self.root.lstat()
        check(stat.S_ISDIR(directory.st_mode) and directory.st_uid == self.owner
              and not directory.st_mode & 0o022 and (directory.st_dev, directory.st_ino) == self.directory,
              "核验期间保护目录已变化。")

    def _verify(self):
        """Read status before state. A newer restrictive commit wins over a green display."""
        start, mono = self.clock(), time.monotonic()
        self._check_routes()
        status, published = read(self.root, "status.json", self.owner)
        snapshot, committed = read(self.root, "state.json", self.owner)
        now = self.clock()
        status = policy.status_view(status, now)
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
        watcher = obs.get("watch_stamp")
        binding = (obs["identity"], obs["tun"], obs["claude_egress"], obs["tun_binding"], watcher)
        check(self.binding is None or binding == self.binding, "代理、隧道或出口已变化，请重新核验后启动。")
        enrollment = self._check_enrollment(status, obs)
        self._still_current(status, [("config.json", self.stamp), ("status.json", published),
                                     ("state.json", committed)], enrollment)
        check(status["observations"].get("watch_stamp") == watcher
              and watch_lease.active(self.root, self.owner, watcher),
              "无法确认本轮核验的后台进程仍在运行，拒绝转发。")
        self._check_routes()
        # A slow final stat must not spend an expired grant. The grant, the
        # displayed status and the narrower target review have distinct limits.
        end, elapsed = self.clock(), time.monotonic() - mono
        check(start <= now <= end and elapsed >= 0 and abs((end - start) - elapsed) < .25
              and end < status["egress_review"]["valid_until"]
              and policy.status_view(status, end)["phase"] == "protected"
              and policy.flow_grant(current, guard, self.cfg, self.stamp, end) == grant,
              "读取期间核验已过期或时钟发生变化。")
        self.enrollment = enrollment
        self.binding = binding
        self.last_verified = verified
        return obs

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
