"""Read-only review of one guard snapshot. No probe, grant, or state transition."""
import ipaddress

from . import config, policy


def _result(code, headline, detail, next_step):
    # Only fixed messages leave the reviewer. Raw findings can contain addresses.
    return dict(code=code, headline=headline, detail=detail, next_step=next_step,
                matched=code == "observed", can_activate=False)


def _intact(check):
    return (isinstance(check, dict) and check.get("complete") is True
            and check.get("token_live") is True and not check.get("resolution_failed")
            and not check.get("error") and not check.get("read_error")
            and all(check.get(k, True) is True for k in
                    ("pf_enabled", "main_anchor_ref", "rules_match", "mode_match", "table_match")))


def _address(value):
    if isinstance(value, str) and "%" not in value:
        try:
            return ipaddress.ip_address(value)
        except ValueError:
            pass
    return None


def _sample_issue(obs, cfg, target, now, strict):
    # strict.target() has already checked enrollment and public routability.
    if not isinstance(_address(target), ipaddress.IPv4Address) or target not in cfg.get("whitelist", ()):
        return "no_target", "尚未确认固定出口", "需要单独登记的 IPv4 地址，不能从当前连接推断。"
    at = obs.get("checked_at")
    active = strict.get("mode") == "active"
    if (not policy.fresh(at, now) or (active and now - at >= policy.STRICT_TTL)):
        return "unavailable", "等待本轮出口核验", "缺少有效期内的检测结果。"
    if (obs.get("path_changed") or obs.get("policy_key") != policy.config_key(cfg)
            or obs.get("proxy_up") is not True or not obs.get("tun") or obs.get("route") != obs["tun"]
            or not obs.get("identity") or not obs.get("tun_binding")):
        return "unavailable", "等待路径复核", "代理、隧道或路由发生变化，或尚未确认。"
    # Match the same two HTTPS endpoints used by strict_probe.measure.
    if any(cfg.get(k) != config.DEFAULTS[k] for k in ("check_url", "claude_check_url")):
        return "unavailable", "检测地址待核对", "当前检测地址与固定出口使用的两个 HTTPS 地址不一致。"
    for field, detail in (("claude_egress", "Claude 出口与指定地址不同。"),
                          ("egress", "普通出口与指定地址不同。")):
        value = obs.get(field)
        if not obs.get(field + "_why") and _address(value) and value != target:
            return "mismatch", "检测到不同出口", detail
    if (obs.get("probe_inconclusive") or obs.get("egress_why") or obs.get("claude_egress_why")
            or obs.get("egress") != target or obs.get("claude_egress") != target):
        return "unavailable", "出口响应不完整", "未取得两份有效的 HTTPS 响应，无法判断出口是否改变。"
    if obs.get("egress_checked") is not True or not (active or policy.check_ordinary(cfg)):
        return "unavailable", "普通出口仅供参考", "这轮检查没有核验普通出口，不能确认两个出口都匹配。"
    if obs.get("egress_ok") is not True or not policy.verified(obs, now):
        return "unavailable", "出口核验未通过", "本轮地址、路径或代理状态尚未全部通过检查。"
    return None


def target_sample_matches(obs, cfg, registered, now):
    """A diagnostic sample only. The caller also compares both registrations."""
    stamp, address = registered
    return bool(stamp and obs.get("enrollment_stamp") == stamp and not obs.get("dns_pending")
                and _sample_issue(obs, cfg, address, now, {}) is None)


def evaluate(state, guard, cfg, *, target, now, phase, authorized, integrity):
    """Describe evidence only. The existing lock always takes priority over a sample."""
    obs = guard.get("observations")
    obs = obs if isinstance(obs, dict) else {}
    strict = state.get("strict", {})
    manual = guard.get("manual_required")
    locked = guard.get("lockdown") or state.get("claude_block") or manual or phase == "isolated"
    intact = (state.get("killswitch") is True and state.get("pending") is None
              and not state.get("iso_unverified") and not guard.get("check_error")
              and _intact(integrity) and phase != "degraded")
    if locked and (not intact or phase != "isolated" or state.get("claude_block") is not True
                   or integrity.get("table_match") is not True or authorized is not False):
        return _result("unconfirmed", "隔离尚未确认", "已请求隔离，但尚未确认限制已完整生效。",
                       "保持当前网络，暂勿启动 Claude，先检查防护状态。")
    if not intact or not isinstance(strict, dict) or obs.get("foreign_permits"):
        return _result("unconfirmed", "本机防护未确认", "无法确认断网保护完整生效。",
                       "先检查防火墙和后台状态。")
    issue = _sample_issue(obs, cfg, target, now, strict)
    if locked:
        if issue:
            detail = issue[2]
        elif "unverified" in guard.get("reason_codes", ()):
            detail = "此前未能确认出口。本轮检测结果不会解除原锁。"
        else:
            detail = "隔离期间的检测结果不能授权启动 Claude。"
        return _result("isolated", "Claude 仍被锁定" if guard.get("lockdown") else "Claude 仍在隔离中",
                       detail, "保留锁定，排除异常后需手动核验。" if manual else "保留隔离，查看保护记录和复核结果。")
    if issue:
        step = {"no_target": "核对已登记的固定地址和白名单。",
                "mismatch": "暂勿使用敏感应用，先核对代理线路。",
                "unavailable": "查看检测记录，等待完整核验。"}
        return _result(*issue, step[issue[0]])
    checked = obs["checked_at"]
    if (phase != "protected" or authorized is not True or guard.get("enabled") is not True
            or guard.get("last_findings") or guard.get("strikes") or guard.get("bad_streak")
            or guard.get("last_verified") != checked or not policy.fresh(guard.get("last_check"), now)
            or guard["last_check"] < checked or "timeout_review_until" in state
            or state.get("direct") is not False or cfg.get("proxy_down") != "block"
            or not _intact(obs.get("integrity")) or obs.get("foreign_permits") != []
            or obs.get("dns_pending") or obs.get("proxy_down_direct")
            or ("strict" in state and (strict.get("mode") != "active" or strict.get("target") != target
                                      or not policy.fresh(strict.get("since"), now)
                                      or int(strict["since"]) != checked))):
        return _result("unavailable", "本轮核验尚未完成", "当前保护状态不足以确认两个出口。",
                       "查看保护记录，等待本机复核。")
    return _result("observed", "两次检测均匹配指定地址",
                   "仅代表普通和 Claude 检测页本轮所见，无法证明所有连接都从该地址出网。",
                   "仍需核实上游是否强制使用唯一出口。")


def assess_snapshot(state, guard, cfg, *, target, now, status, watch_stamp=None):
    """Bound the presentation to actual sample time, never to time of repaint."""
    try:
        result = evaluate(state, guard, cfg, target=target, now=now, phase=status["phase"],
                          authorized=status["flow_authorized"], integrity=status["integrity"])
        if result["code"] == "no_target" and status.get("strict", {}).get("enrolled"):
            result = _result("unavailable", "指定出口登记异常", "未能核对两份登记文件与原白名单。",
                             "保持现有保护，核对原始登记，暂勿启动 Claude。")
        if result["matched"]:
            stamp = status["strict"].get("enrollment_stamp")
            if (not stamp or stamp != guard["observations"].get("enrollment_stamp")
                    or stamp != status["observations"].get("enrollment_stamp")):
                result = _result("unavailable", "等待登记后的新核验", "本轮出口检测没有覆盖当前登记。",
                                 "保持网络设置，等待后台重新核验两个出口。")
            elif (not watch_stamp or watch_stamp != guard["observations"].get("watch_stamp")
                  or watch_stamp != status["observations"].get("watch_stamp")):
                result = _result("unavailable", "等待后台重新核验", "缺少本轮后台进程的记录。",
                                 "等待保护后台运行并重新核验两个出口。")
        ttl = status["verification_ttl"]
        origins = [status["updated_at"]]
        if result["matched"]:
            origins.extend((status["observations"]["checked_at"], guard["last_verified"], guard["last_check"]))
            if status["strict"]["mode"] == "active":
                origins.append(status["strict"]["verified_at"])
        if (ttl not in (policy.EXIT_TTL, policy.STRICT_TTL)
                or any(not policy.fresh(t, now) or now - t >= ttl for t in origins)):
            return policy.expired_review()
        return dict(result, valid_until=min(origins) + ttl)
    except (AttributeError, TypeError, KeyError, ValueError, OverflowError):
        return policy.expired_review()
