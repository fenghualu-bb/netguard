"""Replay an existing active installation in temporary snapshots, never packaged.

The previous release opened a TUN before finishing verification. Keep that exact
transition exclusively in the regression harness so legacy renew/close tests
remain realistic without retaining a fresh activation path in production.
"""
import os

from netguard import strict, claude, events, paths, policy, state as snapshots, strict_probe, util
from netguard.isolation_dns import inventory
from netguard.strict import (Refused, _base, _close, _digest, _grant, _integrity, _record,
                             current, mode, path)


def activate_fixture(svc):
    if os.path.realpath(paths.STATE).startswith("/Library/NetGuard/"):
        raise RuntimeError("Use a synthetic snapshot")
    with util.StateLock():
        svc.reload_config()
        st, guard, issued = snapshots.read_with_grant()
        previous = mode(st)
        if os.path.lexists(path("maintenance")):
            raise Refused("正在维护，请等待完成。")
        if previous not in ("off", "paused"):
            raise Refused("当前无法直接开启。阻断后请先暂停并通过基础防护核验。")
        _base(svc, st, guard)
        _integrity(svc, st)
        if not issued or issued != policy.flow_grant(st, guard, svc.cfg, svc._cfg_stamp, svc.clock()):
            raise Refused("等待一次完整的基础核验后再开启。")
        address = strict.target(svc.cfg)
        if previous == "off":
            util.write_text(path("required"), "1\n", mode=0o600)
        stage = "创建核验记录"
        try:
            if os.path.lexists(path("maintenance")):
                raise Refused("正在维护，请等待完成。")
            # A command interrupted here cannot silently revert to basic mode.
            cache = st.get("strict", {}).get("deny", [])
            st["strict"] = _record("blocked", svc.clock(), "正在核验，尚未授权", arming=True, deny=cache)
            snapshots.commit(st, guard)
            stage = "核对隔离地址"
            tun = svc.probes.tun_interface()
            deny, missing = inventory(claude.DOMAINS, svc.probes.isolation_records(claude.DOMAINS, tun))
            if not deny or missing:
                raise Refused("隔离地址未准备好")
            rec = _record("active", svc.clock(), target=address, deny=sorted(deny))
            st["strict"]["deny"] = rec["deny"]
            stage = "首次核对双出口"
            pin = strict_probe.measure(svc.cfg, address)
            util.write_json(path("peers"), pin, mode=0o600)
            rec["pin_hash"] = _digest(pin)
            _base(svc, st, guard)
            if (not current(rec, svc.clock()) or os.path.lexists(path("fault"))
                    or not current(st["strict"], svc.clock())):
                raise Refused("核验超时")
            stage = "撤销原有连接"
            st["dns_block"] = True
            st["rules_fp"] = svc.apply_rules(st["core_gid"], st)
            if not current(rec, svc.clock()) or not strict.alive(svc.clock()):
                raise Refused("授权已失效")
            # The initial DNS work predates the first HTTPS checks. After
            # proving the closed rules, bind the next transition to the
            # original measurement start. Do not extend that 7-second lease.
            stage = "应用单一入口规则"
            preflight = _record("blocked", rec["since"], "正在复测", arming=True, deny=rec["deny"])
            preflight["mono"] = rec["mono"]
            st["strict"] = preflight
            snapshots.commit(st, guard)
            st["strict"] = rec
            st["rules_fp"] = svc.apply_rules(st["core_gid"], st)
            # Recheck both observations with the actual narrowed PF policy.
            # An initial success under the base rules cannot prove these work.
            stage = "收紧后核对双出口"
            measured_stamp = strict.current_stamp()
            post = svc.clock()
            post_mono = strict._lease_clock()
            if strict_probe.measure(svc.cfg, address, pin) != pin:
                raise Refused("收紧规则后路径改变")
            rec.update(since=post, mono=post_mono)
            stage = "发布首次核验结果"
            _grant(svc, st, guard, address, post, preflight, measured_stamp)
            events.add("strict_on", "已启用高级防护，普通与 Claude 出口匹配同一固定目标")
        except Exception as exc:
            util.log("开启失败 %s (%s)" % (stage, type(exc).__name__), "strict")
            _close(svc, st, guard, "高级防护未通过：" + stage)
            raise Refused("开启核验未通过，已请求阻断。必要时可单独暂停高级防护。") from exc
