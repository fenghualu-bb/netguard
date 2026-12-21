"""Direct-mode DNS evidence. Only the StateLock owner may change the deny table."""
import hashlib
import ipaddress
import json
import queue

from . import claude, util

REFRESH = 600
KEEP = 7 * 86400
RETRY = 10
PRIMARY = "claude.ai"


def path_key(obs):
    fields = [obs.get(k) for k in ("identity", "tun", "route", "tun_binding", "policy_key")]
    if not all(fields) or obs["tun"] != obs["route"]:
        return None
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def invalidate(state):
    """Retain every deny, but require a post-outage answer even across daemon restarts."""
    state["direct_check"] = dict(state.get("direct_check") or {}, primary=False, path_key=None,
                                 main_complete=0, at=0)


def recovered(check, obs):
    return bool(confirmed(check) and check.get("path_key") and check["path_key"] == path_key(obs))


class Answers(dict):
    """Keep lookup failure distinct from a successful empty address family."""

    def __init__(self, domains):
        super().__init__((name, []) for name in domains)
        self.confirmed = set()


def assess(answers, cfg, at, via):
    nets = [ipaddress.ip_network(n) for n in cfg["anthropic_v4"] + cfg["anthropic_v6"]]
    outside = {}
    aux = set()
    complete = []
    for name in claude.MAIN_HOSTS + claude.AUX_HOSTS:
        addresses = answers.get(name, ())
        main = name in claude.MAIN_HOSTS
        if main and addresses and all((name, v) in answers.confirmed for v in (4, 6)):
            complete.append(name)
        for value in addresses:
            addr = ipaddress.ip_address(value)
            if not any(addr in net for net in nets):
                if main:
                    outside.setdefault(name, set()).add(str(addr))
                else:
                    aux.add(str(addr))
    return {"at": at, "via": via, "aux": sorted(aux),
            "moved": sorted({ip for values in outside.values() for ip in values}),
            "by_host": {k: sorted(v) for k, v in outside.items()}, "complete": complete,
            # A refresh interrupted by a path change can only extend the deny
            # set. Do not expire previously learned addresses on its behalf.
            "answered": sum(bool(values) and any((name, v) in answers.confirmed for v in (4, 6))
                            for name, values in answers.items())}


def merge(state, result, now):
    """Only a new complete answer for the offending host can retire its finding.

    Old snapshots store only a flat list of violations. Require all primary
    names before clearing such a list. A missing answer never starts a fresh
    proof and an unresolved violation cannot age out of the pf deny table.
    """
    old = state.get("direct_check") or {}
    previous = set(old.get("moved") or [])
    known = dict(old.get("by_host") or {})
    legacy = previous - {ip for values in known.values() for ip in values}
    checked = set(result.get("complete", ()))
    for name in checked:
        known.pop(name, None)
    for name, values in result.get("by_host", {}).items():
        known[name] = sorted(set(known.get(name, ())).union(values))
    if checked.issuperset(claude.MAIN_HOSTS):
        legacy.clear()
    moved = legacy.union(result["moved"], *(set(v) for v in known.values()))
    table = dict(state.get("direct_block") or {})
    before = set(table)
    for ip in result["aux"] + result["moved"]:
        table[ip] = now
    for ip in moved:
        table.setdefault(ip, now)
    if result["answered"]:
        table = {ip: seen for ip, seen in table.items() if ip in moved or now - int(seen) < KEEP}
    state["direct_block"] = table
    state["direct_check"] = dict(at=result["at"], via=result["via"], answered=result["answered"],
                                 moved=sorted(moved), by_host=known, primary=PRIMARY in checked,
                                 main_complete=len(checked), main_total=len(claude.MAIN_HOSTS),
                                 path_key=result.get("path_key"))
    return set(table) != before, sorted(moved - previous)


def confirmed(check):
    return bool(check and check.get("primary") is True and not check.get("moved"))


class Refresh:
    """One resolver at a time. Only a consumer on the watch thread clears pending."""

    def __init__(self):
        self.pending = False
        self.paused = False
        self.at = 0
        self.results = queue.SimpleQueue()

    def schedule(self, check, obs, now, spawn, resolve):
        if not obs.get("proxy_up") or not obs.get("claude_egress_ok") or obs.get("path_changed"):
            self.paused = True
            return
        last = max(float(check.get("at") or 0), self.at)
        wait = REFRESH if confirmed(check) else RETRY
        if self.pending or (not self.paused and 0 <= now - last < wait):
            return
        # Results may arrive after a config/route change, a manual update
        # or a later synchronous enable. Keep the evidence they started with.
        origin = {k: obs.get(k) for k in ("tun", "route", "tun_binding", "identity", "policy_key")}
        self.pending = True
        self.paused = False
        self.at = now

        def job():
            try:
                value = resolve("doh")
            except Exception as exc:
                util.log("Claude 地址解析失败（%s）" % type(exc).__name__, "direct")
                value = {"at": int(now), "via": "doh", "answered": 0, "moved": [], "aux": []}
            self.results.put((origin, check, value))

        try:
            spawn(job)
        except Exception:
            self.pending = False
            raise

    def take(self, current, same_path):
        try:
            origin, baseline, result = self.results.get_nowait()
        except queue.Empty:
            return None
        self.pending = False
        try:
            bound = baseline == current and same_path(origin)
        except Exception:
            bound = False
        if not bound or self.paused:
            # Retain new denies, but a late or unbound answer cannot clear
            # a newer finding, expire anything, or count as a fresh proof.
            self.paused = True
            # The same verified path may still be waiting for a response.
            # Keep only its identity. An empty complete set revokes primary.
            key = path_key(origin) if bound else None
            result = dict(result, complete=[], answered=0,
                          path_key=key if key == current.get("path_key") else None)
        else:
            result = dict(result, path_key=path_key(origin))
        return result

    def ready(self):
        return not self.results.empty()
