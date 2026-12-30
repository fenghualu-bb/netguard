"""`netguard` command line. Mutating commands need root (sudo or the app's admin prompt)."""
import argparse
import json
import os
import sys
import time

from . import VERSION, config, events, paths, policy, state as snapshots, strict, util
from .service import GRACE_SECONDS, Service, UserError

ROOT_COMMANDS = {"close-held", "strict", "strict-watch", "enable", "disable", "release", "guard-on", "guard-off", "isolate", "unisolate",
                 "recover", "watch", "verify", "refresh", "whitelist", "drill", "proxy-down", "cleanup"}


def _is_root():
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0


def _fmt_time(ts):
    if not ts:
        return "—"
    return time.strftime("%m-%d %H:%M:%S", time.localtime(ts))


def print_status(status, out=print):
    now = time.time()
    # The supported macOS releases all postdate 2020. Advisory only.
    if now < 1_577_836_800:
        out("系统日期异常，请核对“系统设置 → 通用 → 日期与时间”。"
            "代理隧道未就绪时，断网保护可能限制自动校时。"
            "离线时可对照可信设备按本机时区校准，再等待出口复核。请保留断网保护。")
    status = policy.status_view(status, now)
    if not status:
        out("还没有状态文件：NetGuard 后台可能没有运行（sudo launchctl print system/com.netguard.daemon）。")
        return 1
    age = now - status.get("updated_at", 0)
    guard = status.get("guard") or {}
    phase = status.get("phase")
    label = {"initializing": "等待首次核验", "protected": "核验通过", "unverified": "出口待核验",
             "isolated": "隔离已核验", "degraded": "保护未完整核验", "off": "保护未全部开启"}
    out("  防护状态  " + label.get(phase, "未知"))
    info = status.get("egress_review") or policy.expired_review()
    out("  固定出口  " + info["headline"])
    out("  " + info["detail"])
    out("  " + info["next_step"])
    if guard.get("check_error"):
        out("  " + guard["check_error"])
    obs = status.get("observations") or {}
    if phase in ("unverified", "degraded", "initializing"):
        obs = dict(obs, egress_ok=False, claude_egress_ok=False)
    core = obs.get("core") or {}
    cg = obs.get("claudeguard") or {}
    integ = status.get("integrity") or {}
    if status.get("wanted_killswitch"):
        ks = "已开启且完整" if status.get("killswitch_complete") else "已开启但不完整！"
    else:
        ks = "未开启"
    age_text = ("状态时间晚于系统时间，等待重新核验" if age < 0 else
                "状态 %d 秒前更新%s" % (age, "，可能已停止" if age > 60 else ""))
    build = " · 构建 %s" % status["build"] if status.get("build") else ""
    out("NetGuard %s%s（%s）" % (status.get("version"), build, age_text))
    out("  断网保护：%s   pf=%s 锚点引用=%s 规则 %s 条 token=%s" % (
        ks, integ.get("pf_enabled"), integ.get("main_anchor_ref"), integ.get("rule_count"), integ.get("token_live")))
    out("  自动防护：%s   锁定：%s%s" % ("开" if guard.get("enabled") else "关",
                                        "是（%s 起）" % _fmt_time(guard.get("since")) if guard.get("lockdown") else "否",
                                        "   已请求隔离" if status.get("claude_block") else ""))
    if guard.get("lockdown"):
        out("    锁定原因：" + "；".join(guard.get("reasons") or []))
    if status.get("session_hold") and guard.get("lockdown") and phase == "isolated":
        if 0 <= age < 30:
            count = status.get("session_count")
            label = "暂停数量待确认" if count is None else "本程序暂停 %s 个进程" % count
            out("    %s，本轮已核验 %d 次" % (label, status.get("session_attempts", 0)))
            detail = status.get("session_risk") or status.get("session_note") or (
                status.get("session_wait_reason") if count and status.get("session_waiting") else None)
            until = status.get("session_until") or 0
            if detail:
                out("    " + detail)
            if 0 < until - now <= 90 and not status.get("session_risk"):
                out("    仍在隔离中，后台复核至 " + _fmt_time(until))
        else:
            out("    隔离会话的状态已过期，请刷新后查看。")
    out("  普通出口：%s %s   claude.ai 出口：%s %s" % (
        obs.get("egress"), "（只显示，不核对）" if obs.get("egress_checked") is False else "✓" if obs.get("egress_ok") else "✗",
        obs.get("claude_egress"), "✓" if obs.get("claude_egress_ok") else "✗"))
    fl = obs.get("flclash") or {}
    if obs.get("claude_egress_why"):
        out("    claude.ai 核验：" + obs["claude_egress_why"])
    if guard.get("lockdown") and not status.get("wanted_killswitch"):
        out("    无法解除：断网保护未开启")
    out("  %s：界面%s 内核%s   TUN：%s（路由 %s）   模式：%s" % (
        fl.get("client") or ("代理" if fl.get("ambiguous") else "FlClash"),
        "✓" if obs.get("flclash_ui") else "✗",
        ("✓ root 授权" if core.get("privileged") else "✓ 未授权") if core.get("running") else "✗",
        obs.get("tun") or "未连接", obs.get("route") or "?",
        {"global": "全局", "rule": "规则", "direct": "直连"}.get(fl.get("mode"), "待核实")))
    out("  局域网 DNS：%s   真实 IP 模式：%s" % ("拦截" if status.get("dns_block") else "放行",
                                            "是" if status.get("realip") else "否"))
    if status.get("direct"):
        check = status.get("direct_check") or {}
        evidence = "待核验"
        if check.get("moved"):
            evidence = "✗ " + "、".join(check["moved"])
        elif check.get("primary") is True:
            done, total = check.get("main_complete"), check.get("main_total")
            if done and total:
                evidence = "✓" if done == total else "已核对 %s/%s，其他地址待确认" % (done, total)
        out("  代理断开时：允许直连（Claude 立即隔离）   拦截表：%s 个地址   主站网段核对：%s" % (
            status.get("direct_block"), evidence))
    else:
        out("  代理断开时：整机断网（只剩局域网）")
    advanced = status.get("strict")
    if advanced and advanced.get("mode") != "off":
        out("  旧整机策略  %s   目标 %s   %s" % (
            {"off": "关", "active": "运行中，末端未验证", "paused": "暂停，剩余 %d 秒" % advanced.get("remaining", 0),
             "blocked": "已请求整机阻断"}.get(advanced["mode"], "未确认"),
            advanced.get("target") or "未登记", advanced.get("reason", "")))
    cl = status.get("claude") or {}
    last = cl.get("last_cleanup") or {}
    out("  Claude 进程：%s 个（桌面版%s）   退出后清理：%s%s" % (
        cl.get("count", "?"), "运行中" if cl.get("main_running") else "未运行",
        {"full": "残留和单独运行的 Claude Code", "desktop": "仅桌面版残留", "off": "关"}.get(cl.get("policy"), "?"),
        "   上次清理 %s：%d 个" % (_fmt_time(last.get("at")), len(last.get("cleaned") or [])) if last else ""))
    if status.get("require_claudeguard"):
        out("  ClaudeGuard：%s  保护%s  网络助手%s  claude 钩子%s" % (
            ("运行中（%s）" % cg.get("state")) if cg.get("fresh") else "未运行或状态过期",
            "关" if cg.get("protection_enabled") is False else "开",
            "✓" if cg.get("helper_loaded") else "✗", "✓" if cg.get("cli_hooked") else "✗"))
        if cg.get("fresh") and obs.get("egress_ok") and cg.get("ordinary_exit_allowed") is False:
            out("    白名单差异：普通出口 %s 已在 NetGuard 白名单，但未加入 ClaudeGuard" % obs["egress"])
        if cg.get("fresh") and cg.get("observed_exit_allowed") is False and cg.get("ip") != obs.get("egress"):
            out("    ClaudeGuard 单独测到的出口 %s 不在其白名单" % cg["ip"])
    if obs.get("exempt_others"):
        out("  注意：%s 与 FlClash 内核共用放行身份联网" % "、".join(obs["exempt_others"]))
    if guard.get("grace_until") and 0 < guard["grace_until"] - now <= GRACE_SECONDS:
        out("  开机/登录/唤醒宽限期至 %s（期间中危异常不锁定）" % _fmt_time(guard["grace_until"]))
    findings = guard.get("last_findings") or []
    out("  当前异常：" + ("；".join(findings) if findings else "无"))
    out("  白名单：%d 项   上次检查：%s" % (len(status.get("whitelist") or []), _fmt_time(guard.get("last_check"))))
    return 0


def _init_config():
    state, _ = snapshots.read()
    if strict.mode(state) != "off":
        raise UserError("高级防护正在运行或待核实。")
    if os.path.exists(paths.CONFIG):
        raw = util.read_json(paths.CONFIG, None)
        migrated, changes = config.migrate(raw)
        if changes:
            util.write_text(paths.CONFIG + ".bak-v1", json.dumps(raw, ensure_ascii=False, indent=2) + "\n")
            config.save(migrated)
            print("已升级配置（旧文件备份为 config.json.bak-v1）：" + "；".join(changes))
        else:
            config.load()  # validates the kept configuration
            print("保留现有配置 %s" % paths.CONFIG)
        return 0
    cfg = config.validate({})
    user = os.environ.get("NETGUARD_INSTALL_USER") or ""
    cfg["whitelist"] = config.claudeguard_whitelist(user) if user else []
    config.save(cfg)
    print("已写入默认配置，从 ClaudeGuard 导入白名单 %d 项。" % len(cfg["whitelist"]))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="netguard", description="NetGuard for macOS %s" % VERSION)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="显示状态").add_argument("--json", action="store_true")
    sub.add_parser("preflight", help="只读检查固定出口证据，不发起联网或变更防护").add_argument("--json", action="store_true")
    sub.add_parser("strict", help="兼容旧整机策略恢复。新启用已停用，先查看 preflight").add_argument(
        "op", choices=("on", "off", "pause", "enroll"))
    sub.add_parser("strict-watch", help="独立监测固定出口的核验时效")
    launch = sub.add_parser("launch", help="以当前用户核验后启动 Claude 桌面版或受限的原生 Claude Code")
    launch.add_argument("target", choices=("desktop", "code"))
    launch.add_argument("arguments", nargs=argparse.REMAINDER)
    sub.add_parser("enable", help="开启断网保护（先预检，失败自动回滚）")
    sub.add_parser("disable", help="关闭断网保护（同时解除锁定与隔离）")
    sub.add_parser("close-held", help="在隔离内结束本人确认的单组暂停进程").add_argument("ticket")
    sub.add_parser("release", help="解除自动防护锁定（先完整检查）").add_argument(
        "--require-enrolled", action="store_true", help="本次解锁额外要求 Claude 出口与原登记 IP 精确匹配")
    sub.add_parser("guard-on", help="开启自动防护")
    sub.add_parser("guard-off", help="关闭自动防护")
    sub.add_parser("isolate", help="真实 IP 模式：隔离 Claude")
    sub.add_parser("unisolate", help="退出真实 IP 模式（出口需回到白名单）")
    sub.add_parser("verify", help="完整自检，包括直连拦截测试")
    sub.add_parser("refresh", help="立即执行一次检查并写状态")
    sub.add_parser("recover", help="紧急恢复：移除 NetGuard 的全部 pf 规则并关闭断网保护")
    sub.add_parser("drill", help="自动断线演练：退出 FlClash→验证直连被拦与锁定→重新打开；3 分钟未恢复自动急救")
    sub.add_parser("watch", help="（后台）常驻检查循环")
    sub.add_parser("proxy-down", help="代理断开时：block=整机断网，direct=允许直连且立即隔离 Claude"
                   ).add_argument("policy", choices=["block", "direct"])
    sub.add_parser("update", help="自动更新：status=查看，check=按规则检查并安装，now=不等 24 小时（CI 仍须通过），enable/disable"
                   ).add_argument("op", choices=["status", "check", "now", "enable", "disable"])
    sub.add_parser("cleanup", help="Claude 退出后清理残留：full=含单独运行的 Claude Code，desktop=仅桌面版，off=关"
                   ).add_argument("policy", choices=["full", "desktop", "off"])
    ev = sub.add_parser("events", help="显示保护记录")
    ev.add_argument("-n", type=int, default=30)
    wl = sub.add_parser("whitelist", help="白名单")
    wl.add_argument("op", choices=["list", "add", "remove", "import-claudeguard", "sync-claudeguard"])
    wl.add_argument("value", nargs="?")
    sub.add_parser("version")
    sub.add_parser("init-config", help="（安装用）没有配置时写入默认配置，并尝试导入 ClaudeGuard 白名单")
    args = parser.parse_args(argv)
    command = args.command or "status"

    if command == "launch":
        from . import launcher
        return launcher.main(args.target, args.arguments)
    if command == "update":
        from . import updater
        return updater.main([args.op])
    if command == "version":
        print(VERSION)
        return 0
    if command == "init-config":
        if not _is_root():
            print("需要 sudo", file=sys.stderr)
            return 2
        try:
            with util.StateLock():
                return _init_config()
        except (UserError, snapshots.SnapshotError, config.ConfigError, util.CommandError, OSError) as exc:
            print("配置未修改，%s" % exc, file=sys.stderr)
            return 1
    if command == "events":
        for e in events.read(args.n):
            print("%s [%s/%s] %s" % (_fmt_time(e.get("ts")), e.get("type"), e.get("severity"), e.get("summary")))
            for r in e.get("reasons") or []:
                print("      - %s（%s）" % (r.get("text"), r.get("level")))
        return 0
    if command == "preflight":
        saved = policy.status_view(util.read_json(paths.STATUS, None), time.time()) or {}
        info = saved.get("egress_review") or policy.expired_review()
        if args.json:
            print(json.dumps(info, ensure_ascii=False, indent=2))
        else:
            print(info["headline"])
            print(info["detail"])
            print(info["next_step"])
            print("尚未具备末端强制能力，未切换策略。")
        return 1  # An observation is not authorization to deploy.
    if command == "status":
        status = policy.status_view(util.read_json(paths.STATUS, None), time.time())
        if args.json:
            print(json.dumps(status, ensure_ascii=False, indent=2))
            return 0 if status else 1
        return print_status(status)
    if command == "whitelist" and args.op == "list":
        try:
            for entry in config.load()["whitelist"] or ["（白名单为空）"]:
                print(entry)
        except config.ConfigError as exc:
            print("配置错误：%s" % exc, file=sys.stderr)
            return 2
        return 0
    if command in ROOT_COMMANDS and not _is_root():
        print("此操作需要管理员权限：sudo /Library/NetGuard/bin/netguard %s" % " ".join(sys.argv[1:] or [command]),
              file=sys.stderr)
        return 2

    try:
        if command == "strict-watch":
            return strict.watchdog()
        if command == "watch":
            return _dispatch(args)
        # Keep long preflights, physical diagnostics and a disconnection drill
        # mutually exclusive with activation, without starving the sampler.
        with util.StateLock(strict.path("admin.lock"), timeout=0):
            if command == "strict":
                # An update can replace this CLI and its watchdog. Acquire its
                # nonblocking lock before enrollment and all mode transitions.
                from . import updater
                with updater.update_lock() as acquired:
                    if not acquired:
                        raise UserError("更新任务尚未结束，高级防护设置未更改。")
                    return _dispatch(args)
            return _dispatch(args)
    except Exception as exc:
        from .drill import DrillAbort
        if isinstance(exc, (UserError, strict.Refused, config.ConfigError,
                            util.CommandError, snapshots.SnapshotError, DrillAbort)):
            util.log("拒绝/失败：%s" % exc, command)
            print("失败：%s" % exc, file=sys.stderr)
            return 1
        util.log("错误：%r" % exc, command)  # unexpected
        print("错误：%r" % exc, file=sys.stderr)
        return 1


def _dispatch(args):
    command = args.command
    svc = Service()
    if command not in ("watch", "strict", "recover"):
        # Offline recovery also handles corrupt legacy state under its own lock.
        # These preflight checks also apply to the root control socket. The
        # service must repeat them after acquiring the state writer lock.
        svc._require_admin_mode(release=command == "release")
    if command == "strict":
        if args.op == "enroll":
            strict.enroll(svc, sys.stdin.readline(66).strip())
            print("固定目标校验值已登记，原策略保持不变。")
        else:
            try:
                strict.change(svc, args.op)
            except Exception:
                # A failed activation can already have committed a lockdown.
                # Never leave the prior, green view waiting for a normal tick.
                try:
                    svc.write_status()
                except Exception:
                    pass
                raise
            print({"pause": "已暂停旧整机策略 15 分钟，到期阻断",
                   "off": "已退出旧整机策略，保留原断网保护和防护锁"}[args.op])
    elif command == "enable":
        svc.enable()
    elif command == "disable":
        svc.disable()
    elif command in ("release", "close-held"):
        try:
            if command == "close-held":
                from . import session_actions
                session_actions.close(svc, args.ticket)
            elif args.require_enrolled:
                svc.release(require_enrolled=True)
            else:
                svc.release()
        finally:
            # A rejected verification is just as important as a success.
            try:
                svc.write_status()
            except Exception:
                pass
        return 0
    elif command == "guard-on":
        svc.set_guard(True)
    elif command == "guard-off":
        svc.set_guard(False)
    elif command == "isolate":
        svc.isolate()
    elif command == "unisolate":
        svc.unisolate()
    elif command == "recover":
        svc.recover()
    elif command == "verify":
        return 0 if svc.verify() else 1
    elif command == "refresh":
        svc.tick()
        return print_status(svc.write_status())
    elif command == "whitelist":
        if args.op in ("add", "remove", "sync-claudeguard") and not args.value:
            raise UserError("请给出要操作的地址")
        svc.whitelist(args.op, args.value)
    elif command == "proxy-down":
        svc.set_proxy_down(args.policy)
    elif command == "cleanup":
        svc.set_cleanup(args.policy)
    elif command == "drill":
        if svc.read_state().get("direct"):
            raise UserError("断线演练用于“整机断网”模式；直连模式请按 ACCEPTANCE.md 的直连模式验收项手动验证。")
        from .drill import Drill
        result = Drill(svc).run()
        print("—— 断线演练结果 ——")
        print("断开期间采样 %d 次；公网请求成功 %d 次（其中非白名单出口 %d 次）"
              % (result["down_samples"], result["public_succeeded_while_down"], result["real_ip_leaks"]))
        print("断开期间局域网网关可达 %d/%d 次" % (result["gateway_ok_while_down"], result["gateway_samples"]))
        print("TUN 消失后 %s 秒触发锁定" % result["lockdown_after_seconds"])
        print("重新打开 FlClash 后 %s 秒恢复网络%s" % (result["network_back_after_seconds"],
                                                  "；已自动执行紧急恢复（断网保护已关闭，需重新 enable）" if result["rescued"] else ""))
        print("记录文件：%s" % result["log"])
        print("结论：%s" % ("通过" if result["passed"] else "未通过"))
        if not result["rescued"]:
            print("Claude 现在处于锁定（这是演练的预期结果），确认无误后运行 release 解除。")
        return 0 if result["passed"] else 1
    elif command == "watch":
        util.log("watch 启动", "watch")
        from .route_events import RouteEvents
        from . import prefix_guard
        listener = RouteEvents.open(prefix_check=lambda key: prefix_guard.unchanged(svc, key))
        try:
            svc.watch(route_events=listener)
        finally:
            if listener:
                listener.close()
    try:
        if command not in ("watch",):
            svc.write_status()
    except Exception:
        pass
    return 0
