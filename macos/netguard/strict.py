"""Legacy one-exit lifecycle. New activations are rejected without side effects.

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
import stat
import time
import uuid

from . import config, events, paths, pfrules, policy, state as snapshots, util
from . import strict_probe

TTL = policy.STRICT_TTL
PAUSE = 900


class Refused(RuntimeError):
    pass


def path(name):
    return os.path.join(os.path.dirname(paths.STATE), "strict." + name)


def required():
    return os.path.lexists(path("required"))


def _stamp(info, owner):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077
            or info.st_nlink != 1 or info.st_size not in (64, 65)):
        return ""
    return "%d-%d-%d-%d" % (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)


def _file_stamp(filename, owner):
    try:
        return _stamp(os.lstat(filename), owner)
    except FileNotFoundError:
        return None
    except OSError:
        return ""


def enrollment_stamp(filename, owner):
    """Public metadata only. A lone file never means there is no enrollment."""
    primary = _file_stamp(filename, owner)
    witness = _file_stamp(os.path.join(os.path.dirname(filename), "strict.bound"), owner)
    if primary is None and witness is None:
        return None
    return primary + "/" + witness if primary and witness else ""


def current_stamp():
    return enrollment_stamp(path("target"), os.geteuid())


def _read_digest(name):
    """Private daemon read. Refuse unreadable files, aliases and concurrent replacements."""
    filename, owner = path(name), os.geteuid()
    before = _file_stamp(filename, owner)
    if before is None:
        return None
    if not before:
        raise ValueError()
    with os.fdopen(os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if before != _stamp(os.fstat(stream.fileno()), owner):
            raise ValueError()
        raw = stream.read(66).decode("ascii")
        if before != _stamp(os.fstat(stream.fileno()), owner):
            raise ValueError()
    if before != _file_stamp(filename, owner) or not re.fullmatch("[0-9a-f]{64}\n?", raw):
        raise ValueError()
    return raw.rstrip("\n")


def target(cfg, digest=None):
    """Match only the pre-enrolled literal, never learn a new IP during recovery."""
    if digest is None:
        try:
            before = enrollment_stamp(path("target"), os.geteuid())
            if not before:
                return None
            digest = _read_digest("target")
            if (not digest or _read_digest("bound") != digest
                    or before != enrollment_stamp(path("target"), os.geteuid())):
                return None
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


def migrate_enrollment(cfg):
    """Administrative init-config only, while holding StateLock. Never infer a new address."""
    if _file_stamp(path("bound"), os.geteuid()) is not None or not os.path.lexists(path("target")):
        return
    try:
        digest = _read_digest("target")
    except (OSError, ValueError):
        return  # A damaged legacy marker keeps launch denied.
    if digest and target(cfg, digest):
        util.write_text(path("bound"), digest + "\n", mode=0o600)


def enroll(svc, digest):
    with util.StateLock():
        svc.reload_config()
        state, guard = snapshots.read()
        if (os.path.lexists(path("maintenance")) or mode(state) != "off"
                or svc._config_error or not target(svc.cfg, digest)):
            raise Refused("请先核对原白名单中的唯一固定目标。")
        try:
            primary, witness = _read_digest("target"), _read_digest("bound")
        except (OSError, ValueError):
            raise Refused("指定出口登记文件异常，拒绝覆盖。") from None
        if any(old is not None and old != digest for old in (primary, witness)):
            raise Refused("原固定目标不能被替换。")
        # An interruption between writes leaves a veto, never an unbound launch.
        if witness is None:
            util.write_text(path("bound"), digest + "\n", mode=0o600)
        # Remember only the requirement. Even loss of both private files
        # must not silently select legacy release or resurrect a grant.
        state["release_requires_target"] = True
        snapshots.commit(state, guard)
        util.write_text(path("target"), digest + "\n", mode=0o600)
        if target(svc.cfg) != target(svc.cfg, digest):
            raise Refused("未能核实指定出口登记。")
        # Only an administrator-verified pair may extend process enforcement.
        # A torn or unreadable first registration can veto release, nothing more.
        state["target_enrolled"] = True
        snapshots.commit(state, guard)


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


_ANY = object()
_CLOCK_SOURCE = "clock_gettime_monotonic"


def _lease_clock():
    # On macOS system Python 3.9 monotonic() uses a per-interpreter
    # epoch. Only persist a value with the same epoch in all processes.
    return time.clock_gettime(time.CLOCK_MONOTONIC)


def current(rec, now):
    """Both clocks must agree. Wall time includes sleep on Darwin."""
    try:
        if (not isinstance(rec, dict) or rec.get("mode") not in ("active", "paused", "blocked")
                or rec.get("clock_source") != _CLOCK_SOURCE
                or any(type(rec.get(k)) not in (int, float) for k in ("since", "mono"))):
            return False
        wall = now - rec["since"]
        mono = _lease_clock() - rec["mono"]
        limit = PAUSE if rec["mode"] == "paused" else TTL
        return 0 <= wall < limit and 0 <= mono < limit and abs(wall - mono) < 2
    except (ValueError, TypeError, KeyError, OverflowError, OSError, AttributeError):
        return False


def registration(cfg):
    before = enrollment_stamp(path("target"), os.geteuid())
    address = target(cfg)
    if before != enrollment_stamp(path("target"), os.geteuid()):
        return "", None
    return before, address


def remember_registration(cfg, state):
    """Administrative init/enable only, under StateLock. Never infer a target."""
    stamp, address = registration(cfg)
    if stamp is None:
        return False
    changes = {"release_requires_target": True}
    if stamp and address:
        changes["target_enrolled"] = True
    if all(state.get(key) is True for key in changes):
        return False
    state.update(changes)
    return True


def status(svc, st, guard, now, *, registered=None):
    rec = st.get("strict") or {}
    if not isinstance(rec, dict):
        rec = {}
    name = mode(st)
    stamp, address = registered if registered is not None else registration(svc.cfg)
    enrolled = stamp is not None or bool(address)
    available = False
    reason = rec.get("reason") or ""
    if name == "off":
        reason = ("已登记，末端未验证" if address else
                  "登记文件异常，请核对" if enrolled else "尚未登记指定出口")
    remaining = 0
    if name in ("active", "paused") and (not current(rec, now) or not alive(now)):
        name, reason = "blocked", "核验或暂停已过期，等待核实阻断"
    if name == "paused":
        remaining = max(0, int(PAUSE - (now - rec["since"])))
    return dict(mode=name, reason=reason, remaining=remaining, ttl=TTL,
                enrolled=enrolled, enrollment_stamp=stamp,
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


def _base_only(pf):
    """Classify a torn ordinary snapshot without authorizing any traffic.

    Under pf_lock, require durable registration, no legacy intent, and
    both the saved and loaded normal kill switch. Never repair or reload
    from these observations. Ambiguity keeps the old emergency behavior.
    """
    def read(filename):
        with os.fdopen(os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022 or not 0 < info.st_size <= 524288):
                raise ValueError()
            data = f.read(info.st_size + 1)
            if len(data) != info.st_size:
                raise ValueError()
            return data.decode("utf-8")

    try:
        if (not enrollment_stamp(path("target"), os.geteuid())
                or any(_file_stamp(path(name), os.geteuid()) is not None for name in ("required", "fault", "peers"))
                or re.search(r'"strict"\s*:', read(paths.STATE))):
            return False
        for ruleset in (read(paths.ANCHOR_FILE), pf.anchor_rules()):
            labels = set(re.findall(r'label "([^"]+)"', ruleset))
            if ("ng_strict_" in ruleset or "ng_direct" in labels
                    or not {"ng_block_all", "ng_core", "ng_lan", "ng_tun"}.issubset(labels)):
                return False
        return pf.enabled() and bool(pfrules.MAIN_ANCHOR_RE.search(pf.main_rules())) and not required()
    except Exception:
        return False


def emergency(pf):
    """Only tighten. Enrollment alone is not intent to replace a proven base policy."""
    with pf_lock():
        if not required():
            try:
                if "strict" not in snapshots.read()[0]:
                    return
            except snapshots.SnapshotError:
                if not os.path.lexists(path("target")) or _base_only(pf):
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
    return dict(mode=name, since=now, mono=_lease_clock(), clock_source=_CLOCK_SOURCE, reason=reason,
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


def _grant(svc, st, guard, address, started, previous, measured_stamp):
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
    # The legacy pair was measured before Inspector ran. Do not credit a
    # replacement registration with a sample from the previous one.
    if obs.get("enrollment_stamp") != measured_stamp:
        obs.pop("enrollment_stamp", None)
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
    # An ordinary SOCKS endpoint supplies no enforceable proof of final egress.
    # Refuse before a snapshot, marker, rule, DNS lookup or isolation action.
    # An existing installation can still use its original offline recovery.
    if op not in ("pause", "off"):
        raise Refused("末端未验证，不能启用整机固定出口。未更改网络或锁定，请查看 netguard preflight。")
    with util.StateLock():
        svc.reload_config()
        st, guard, _ = snapshots.read_with_grant()
        previous = mode(st)
        if os.path.lexists(path("maintenance")):
            raise Refused("正在维护，请等待完成。")
        if previous == "off":
            raise Refused("没有需要恢复的旧版整机策略。")
        if op == "pause" and (previous == "paused" or not alive(svc.clock())):
            raise Refused("无法确认暂停时限，已保持原策略。")
        _restore(svc, st, guard, op == "pause")


def trip(svc, reason, generation=_ANY, timeout=1.0):
    # A reader can see required immediately before the arming snapshot.
    # Missing generation is a specific observation, not an unconditional trip.
    def replaced(st):
        rec = st.get("strict") or {}
        return (generation is not _ANY and isinstance(rec, dict)
                and rec.get("generation") != generation)

    lock = util.StateLock(timeout=timeout)
    try:
        lock.__enter__()
    except util.CommandError:
        if replaced(snapshots.read()[0]):
            return
        raise
    try:
        st, guard = snapshots.read()
        if not replaced(st) and mode(st) != "off":
            _close(svc, st, guard, reason)
    finally:
        lock.__exit__(None, None, None)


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
        measured_stamp = current_stamp()
        start = svc.clock()
        mono = _lease_clock()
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
            _grant(svc, st, guard, address, start, rec, measured_stamp)
    except Exception:
        trip(svc, "固定出口、隧道或防护状态未通过核验", generation)
    return True


def inspect_deadline(svc):
    """One independent watchdog pass. Its only PF action is a tighter fence."""
    st, guard, issued = snapshots.read_with_grant()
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
            if not issued or issued != policy.flow_grant(st, guard, svc.cfg, svc._cfg_stamp, svc.clock()):
                raise Refused("高级防护缺少当轮授权")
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
