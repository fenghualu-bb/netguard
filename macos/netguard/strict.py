"""Optional one-exit gate. Only the foreground admin command can open it.

The ordinary daemon renews a short lease using fresh measurements. An
independent launchd job, never an opener, checks expiry and path identity.
The durable intent flag is set before the first transition. On restart we
reconstruct only a closed fence, never a saved permission.
"""
import hashlib
import ipaddress
import json
import os
import re
import time
import uuid

from . import claude, config, events, paths, pfrules, policy, state as snapshots, util
from . import strict_probe
from .isolation_dns import inventory

TTL = policy.STRICT_TTL
PAUSE = 900


class Refused(RuntimeError):
    pass


def path(name):
    return os.path.join(os.path.dirname(paths.STATE), "strict." + name)


def required():
    return os.path.lexists(path("required"))


def target(cfg, digest=None):
    """Match only the pre-enrolled literal, never learn a new IP during recovery."""
    if digest is None:
        try:
            with open(path("target"), encoding="ascii") as stream:
                digest = stream.read(66).strip()
        except (OSError, ValueError):
            return None
    if not re.fullmatch("[0-9a-f]{64}", digest):
        return None
    for value in cfg["whitelist"]:
        if hashlib.sha256(value.encode("ascii")).hexdigest() == digest:
            try:
                ip = ipaddress.IPv4Address(value)
                if ip.is_global and not ip.is_multicast and not ip.is_reserved:
                    return value
            except ValueError:
                pass
    return None


def enroll(svc, digest):
    with util.StateLock():
        svc.reload_config()
        if (os.path.lexists(path("maintenance")) or mode(snapshots.read()[0]) != "off"
                or svc._config_error or not target(svc.cfg, digest)):
            raise Refused("请先核对原白名单中的唯一固定目标。")
        if os.path.lexists(path("target")) and target(svc.cfg) != target(svc.cfg, digest):
            raise Refused("原固定目标不能被替换。")
        util.write_text(path("target"), digest + "\n", mode=0o600)


def alive(now):
    try:
        return 0 <= now - os.stat(path("heartbeat")).st_mtime < 3.0
    except OSError:
        return False


def mode(st):
    rec = st.get("strict")
    if not rec and "strict" not in st:
        return "blocked" if required() else "off"
    if not required() or not isinstance(rec, dict) or os.path.lexists(path("fault")):
        return "blocked"
    return rec["mode"] if rec.get("mode") in ("active", "paused", "blocked") else "blocked"


def current(rec, now):
    """Both clocks must agree. Wall time includes sleep on Darwin."""
    try:
        if (not isinstance(rec, dict) or rec.get("mode") not in ("active", "paused", "blocked")
                or any(type(rec.get(k)) not in (int, float) for k in ("since", "mono"))):
            return False
        wall = now - rec["since"]
        mono = time.monotonic() - rec["mono"]
        limit = PAUSE if rec["mode"] == "paused" else TTL
        return 0 <= wall < limit and 0 <= mono < limit and abs(wall - mono) < 2
    except (ValueError, TypeError, KeyError, OverflowError):
        return False


def status(svc, st, guard, now):
    rec = st.get("strict") or {}
    if not isinstance(rec, dict):
        rec = {}
    name = mode(st)
    address = target(svc.cfg)
    available = bool(address and alive(now) and not guard.get("manual_required") and st["killswitch"] and not st["direct"]
                     and guard["enabled"] and not st["pending"] and not guard["lockdown"]
                     and not st["claude_block"] and not svc._config_error)
    reason = rec.get("reason") or ""
    if name == "off" and not available:
        reason = ("尚未登记指定出口" if not address else "等待基础防护、解锁及独立监测就绪")
    remaining = 0
    if name in ("active", "paused") and (not current(rec, now) or not alive(now)):
        name, reason = "blocked", "核验或暂停已过期，等待核实阻断"
    if name == "paused":
        remaining = max(0, int(PAUSE - (now - rec["since"])))
    return dict(mode=name, reason=reason, remaining=remaining, ttl=TTL,
                verified_at=int(rec.get("since", 0)) if name == "active" else 0,
                target=("•••." + address.split(".")[-1]) if address else "", available=available)


def _pin(rec):
    # The public state snapshot must never contain physical peer or LAN data.
    value = util.read_json(path("peers"))
    if not isinstance(value, dict) or _digest(value) != rec.get("pin_hash"):
        raise Refused("固定路径记录丢失或已改变")
    return value


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def rules(st, now=None):
    name = mode(st)
    if name in ("active", "paused") and not current(st["strict"], time.time() if now is None else now):
        return {"mode": "blocked"}
    if name == "active":
        return dict(_pin(st["strict"]), mode="active")
    if name == "blocked":
        return {"mode": "blocked"}
    return None


def pf_lock():
    return util.StateLock(path("pf.lock"), timeout=3)


def emergency(pf):
    """Only tighten. No reads from the potentially broken application snapshot."""
    with pf_lock():
        if not required():
            try:
                if "strict" not in snapshots.read()[0]:
                    return
            except snapshots.SnapshotError:
                if not os.path.lexists(path("target")):
                    return
            util.write_text(path("required"), "1\n", mode=0o600)
        try:
            util.write_text(path("fault"), "closed\n", mode=0o600)
        finally:
            text = pfrules.render(config.DEFAULTS, 0, 20, strict={"mode": "blocked"})
            pf.load(text)
            if not pf.enabled():
                util.write_text(paths.TOKEN, pf.acquire_token(None) + "\n", mode=0o600)
            pf.revoke_strict_states()


def _clear(name):
    try:
        os.unlink(path(name))
    except FileNotFoundError:
        pass


def _record(name, now, reason="", **kw):
    return dict(mode=name, since=now, mono=time.monotonic(), reason=reason,
                generation=uuid.uuid4().hex, **kw)


def _close(svc, st, guard, reason):
    """Caller holds StateLock. Close the network before any process work or DNS."""
    old = st.get("strict") or {}
    if not required():
        util.write_text(path("required"), "1\n", mode=0o600)
    st.update(strict=_record("blocked", svc.clock(), reason), rules_fp=None, dns_block=True)
    if isinstance(old, dict) and old.get("deny"):
        st["iso_addresses"] = sorted(set(st.get("iso_addresses", [])) | set(old["deny"]))
    guard.update(last_verified=0, observations={}, last_check=int(svc.clock()), manual_required=True)
    if not guard["lockdown"]:
        guard.update(lockdown=True, since=int(svc.clock()), triggers=guard["triggers"] + 1,
                     reasons=[reason], reason_codes=["unverified"])
    st["claude_block"] = True
    try:
        snapshots.commit(st, guard)
        st["rules_fp"] = svc.apply_rules(st["core_gid"], st)
        snapshots.commit(st, guard)
        _clear("fault")
        _clear("peers")
    except Exception:
        emergency(svc.pf)
        raise
    events.add("strict_block", "高级防护已请求整机阻断", [events.finding("unverified", reason)])
    svc.kill_claude()
    svc.notify("高级防护已阻断网络", reason + "。可离线暂停高级防护，原防护锁保留。", key="strict-block")


def _integrity(svc, st):
    check = svc.integrity(st)
    check["token_live"] = svc.token_live()
    if (not check["complete"] or not check["token_live"]
            or svc.pf.foreign_permits(strict=True)):
        raise Refused("防火墙、启用令牌或其他放行规则未通过核验")
    return check


def _base(svc, st, guard):
    if (not st["killswitch"] or st["direct"] or st["pending"] or not st.get("core_gid")
            or not guard["enabled"] or svc._config_error or svc.cfg["proxy_down"] != "block"
            or not svc.cfg["require_global_mode"] or svc._config_stamp() != svc._cfg_stamp
            or not alive(svc.clock()) or not target(svc.cfg)):
        raise Refused("需先确认基础断网保护、固定目标、全局模式和独立监测。")
    if st["claude_block"] or guard["lockdown"] or guard["manual_required"]:
        raise Refused("请保留现有隔离，待原防护通过解锁核验后再开启。")


def _grant(svc, st, guard, address, started, previous):
    rec = st["strict"]
    _base(svc, st, guard)
    if (not current(rec, svc.clock()) or mode(st) != "active" or address != target(svc.cfg)
            or rec["target"] != address or svc._path_changed):
        raise Refused("路径、目标或核验期限改变")
    pin = _pin(rec)
    if strict_probe.local(svc.cfg, pin) != pin:
        raise Refused("固定路径在授权前变化")
    check = _integrity(svc, st)
    findings, obs = svc.inspector().observe(st, check, require=True, strict_pair=address)
    obs.update(checked_at=int(started), dns_block=True, egress_checked=True)
    if (findings or obs.get("tun") != pin["tun"] or obs["core"].get("gid") != st["core_gid"]
            or obs.get("flclash", {}).get("mode") != "global" or not current(rec, svc.clock())):
        raise Refused("代理或防火墙复核未通过")
    guard.update(check_error=None, grace_until=0)
    policy.record_sample(st, guard, svc.cfg, obs, findings, started, svc.clock())
    if findings or not svc._publish_decision(st, guard, previous_strict=previous):
        raise Refused("高级防护授权未通过")


def _restore(svc, st, guard, pause):
    if st.get("pending") or not st["killswitch"] or st["direct"] or not guard["enabled"]:
        raise Refused("无法安全恢复原断网保护，保留阻断。")
    old = st.copy()
    # Persist a restrictive intent until base (including any Claude isolation)
    # has been reloaded and verified. Never clear an existing isolation.
    try:
        guard.update(last_verified=0, observations={})
        if not required():
            util.write_text(path("required"), "1\n", mode=0o600)
        # The base sampler retires iso_addresses when not isolated. Keep an
        # independent copy through the transition and every paused tick.
        prior = old.get("strict")
        saved = prior.get("deny", []) if isinstance(prior, dict) else []
        deny = sorted(set(saved) | set(old.get("iso_addresses", [])))
        st.update(strict=_record("blocked", svc.clock(), "正在恢复基础保护", arming=True, deny=deny),
                  dns_block=True)
        snapshots.commit(st, guard)
        initial = st["strict"]
        st["strict"] = _record("paused", svc.clock(), "暂时沿用基础防护", deny=deny)
        _clear("fault")
        st["rules_fp"] = svc.apply_rules(st["core_gid"], st)
        check = svc.integrity(st)
        # Offline switches require a real intact PF and the last known deny set.
        # DNS cannot refresh without a tunnel. Keep the existing manual lock,
        # keep the status degraded and never issue a grant on cached answers.
        offline = (guard["lockdown"] and guard["manual_required"] and st["claude_block"]
                   and not svc.probes.tun_interface() and check.get("resolution_failed")
                   and check.get("table_match") and check["pf_enabled"] and check["main_anchor_ref"]
                   and check["rules_match"] and not check.get("read_error"))
        if ((not check["complete"] and not offline) or not svc.token_live() or mode(st) != "paused"
                or not current(initial, svc.clock()) or (pause and not alive(svc.clock()))):
            raise Refused("恢复基础规则后核验失败")
        if not pause:
            st.pop("strict")
        snapshots.commit(st, guard)
        if not pause:
            _clear("required")
        _clear("peers")
    except Exception as exc:
        _close(svc, old, guard, "恢复基础保护时检查失败")
        raise Refused("基础保护无法确认，已请求整机阻断。") from exc
    events.add("strict_pause" if pause else "strict_off",
               "高级防护已暂停 15 分钟" if pause else "高级防护已关闭，基础断网保护仍开启")


def change(svc, op):
    with util.StateLock():
        svc.reload_config()
        st, guard, issued = snapshots.read_with_grant()
        previous = mode(st)
        if os.path.lexists(path("maintenance")):
            raise Refused("正在维护，请等待完成。")
        if op in ("pause", "off"):
            if previous == "off":
                raise Refused("高级防护尚未开启。")
            if op == "pause" and (previous == "paused" or not alive(svc.clock())):
                raise Refused("无法计时暂停。请检查独立监测，或只关闭高级防护。")
            _restore(svc, st, guard, op == "pause")
            return
        if op != "on" or previous not in ("off", "paused"):
            raise Refused("当前无法直接开启。阻断后请先暂停并通过基础防护核验。")
        _base(svc, st, guard)
        _integrity(svc, st)
        if not issued or issued != policy.flow_grant(st, guard, svc.cfg, svc._cfg_stamp, svc.clock()):
            raise Refused("等待一次完整的基础核验后再开启。")
        address = target(svc.cfg)
        if previous == "off":
            util.write_text(path("required"), "1\n", mode=0o600)
        try:
            if os.path.lexists(path("maintenance")):
                raise Refused("正在维护，请等待完成。")
            # A command interrupted here cannot silently revert to basic mode.
            cache = st.get("strict", {}).get("deny", [])
            st["strict"] = _record("blocked", svc.clock(), "正在核验，尚未授权", arming=True, deny=cache)
            snapshots.commit(st, guard)
            tun = svc.probes.tun_interface()
            deny, missing = inventory(claude.DOMAINS, svc.probes.isolation_records(claude.DOMAINS, tun))
            if not deny or missing:
                raise Refused("隔离地址未准备好")
            rec = _record("active", svc.clock(), target=address, deny=sorted(deny))
            st["strict"]["deny"] = rec["deny"]
            pin = strict_probe.measure(svc.cfg, address)
            util.write_json(path("peers"), pin, mode=0o600)
            rec["pin_hash"] = _digest(pin)
            _base(svc, st, guard)
            if (not current(rec, svc.clock()) or os.path.lexists(path("fault"))
                    or not current(st["strict"], svc.clock())):
                raise Refused("核验超时")
            st["dns_block"] = True
            st["rules_fp"] = svc.apply_rules(st["core_gid"], st)
            if not current(rec, svc.clock()) or not alive(svc.clock()):
                raise Refused("授权已失效")
            preflight = st["strict"]
            st["strict"] = rec
            st["rules_fp"] = svc.apply_rules(st["core_gid"], st)
            # Recheck both observations with the actual narrowed PF policy.
            # An initial success under the base rules cannot prove these work.
            post = svc.clock()
            post_mono = time.monotonic()
            if strict_probe.measure(svc.cfg, address, pin) != pin:
                raise Refused("收紧规则后路径改变")
            rec.update(since=post, mono=post_mono)
            _grant(svc, st, guard, address, post, preflight)
            events.add("strict_on", "已启用高级防护，普通与 Claude 出口匹配同一固定目标")
        except Exception as exc:
            _close(svc, st, guard, "开启高级防护时未能确认唯一出口或规则")
            raise Refused("开启核验未通过，已请求阻断。必要时可单独暂停高级防护。") from exc


def trip(svc, reason, generation=None, timeout=1.0):
    with util.StateLock(timeout=timeout):
        st, guard = snapshots.read()
        rec = st.get("strict") or {}
        if generation and isinstance(rec, dict) and rec.get("generation") != generation:
            return
        if mode(st) != "off":
            _close(svc, st, guard, reason)


def _transition(rec, now):
    return (isinstance(rec, dict) and rec.get("mode") == "blocked" and rec.get("arming") is True
            and required() and current(rec, now) and not os.path.lexists(path("fault")))


def _closed(svc, st, rec):
    if (not required() or not isinstance(rec, dict) or rec.get("mode") != "blocked"
            or rec.get("arming") or not st.get("rules_fp") or os.path.lexists(path("fault"))):
        return False
    check = svc.integrity(st)
    return (check["rules_match"] and check["main_anchor_ref"] and check["pf_enabled"]
            and (not st.get("iso_addresses") or check.get("table_match"))
            and svc.token_live() and not svc.pf.foreign_permits(strict=True))


def sample(svc):
    """No state lock is held while HTTPS is in flight. Late workers never reopen."""
    st, guard = snapshots.read()
    name = mode(st)
    if name == "off":
        return False
    rec = st.get("strict") or {}
    generation = rec.get("generation") if isinstance(rec, dict) else None
    if name == "paused":
        if current(rec, svc.clock()) and alive(svc.clock()):
            return False
        trip(svc, "暂停到期或独立监测离线", generation)
        return True
    if name == "blocked":
        if not _transition(rec, svc.clock()) and not _closed(svc, st, rec):
            trip(svc, "高级防护正在恢复阻断", generation)
        return True
    try:
        svc.reload_config()
        _base(svc, st, guard)
        if svc._path_changed or not current(rec, svc.clock()):
            raise Refused("路径或核验有效期改变")
        address = target(svc.cfg)
        if address != rec["target"]:
            raise Refused("目标改变")
        start = svc.clock()
        mono = time.monotonic()
        pin = strict_probe.measure(svc.cfg, address, _pin(rec))
        with util.StateLock(timeout=.5):
            st, guard = snapshots.read()
            latest = st.get("strict") or {}
            if latest.get("generation") != generation:
                return True
            if (mode(st) != "active" or not current(latest, svc.clock())
                    or _pin(latest) != pin or latest["since"] != rec["since"]):
                raise Refused("核验结果过期")
            latest.update(since=start, mono=mono, generation=uuid.uuid4().hex)
            _grant(svc, st, guard, address, start, rec)
    except Exception:
        trip(svc, "固定出口、隧道或防护状态未通过核验", generation)
    return True


def inspect_deadline(svc):
    """One independent watchdog pass. Its only PF action is a tighter fence."""
    st, guard = snapshots.read()
    rec = st.get("strict") or {}
    name = mode(st)
    if name == "off":
        return
    if name == "blocked":
        # While arming, a healthy base may be used only for bounded preflight.
        if _transition(rec, svc.clock()) or _closed(svc, st, rec):
            return
        reason = "需要恢复阻断规则"
    elif not current(rec, svc.clock()):
        reason = "暂停到期或双出口核验已过期"
    elif name == "paused":
        return
    else:
        try:
            svc.reload_config()
            _base(svc, st, guard)
            _integrity(svc, st)
            pin = _pin(rec)
            if (target(svc.cfg) == rec["target"]
                    and strict_probe.local(svc.cfg, pin) == pin
                    and current(rec, svc.clock())):
                return
        except Exception:
            pass
        reason = "独立监测无法核实隧道、入口或防护规则"
    trip(svc, reason, rec.get("generation"), timeout=.3)


def watchdog():
    from .service import Service
    # Bound a complete inspection, not just each separate pfctl invocation.
    deadline = None

    def run(args, **options):
        left = deadline - time.monotonic() if deadline is not None else 1.0
        if left <= 0:
            raise Refused("独立监测超时")
        options["timeout"] = min(left, 1.0)
        return util.run(args, **options)

    pf = pfrules.PF(runner=run)
    svc = None
    first = True
    while True:
        try:
            if required() or os.path.lexists(path("target")):
                if first and required():
                    emergency(pf)
                if svc is None:
                    svc = Service(pf=pf)
                beat = path("heartbeat")
                if not os.path.exists(beat):
                    util.write_text(beat, "1\n", mode=0o600)
                os.utime(beat, None)
                if required() or "strict" in snapshots.read()[0]:
                    deadline = time.monotonic() + 2.25
                    try:
                        inspect_deadline(svc)
                    finally:
                        deadline = None
            first = False
        except Exception as exc:
            util.log("高级防护独立监测异常 %s" % type(exc).__name__, "strict")
            try:
                emergency(pf)
            except Exception as failure:
                util.log("高级阻断尚未确认 %s" % type(failure).__name__, "strict")
            svc = None
        time.sleep(.35 if required() else 1.0)
