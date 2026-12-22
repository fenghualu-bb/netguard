"""pf kill-switch rules and the only pf operations NetGuard performs.

Safety contract (verified by tests):
- Only the anchor com.apple/zz.NetGuard is loaded or flushed. /etc/pf.conf and the
  main ruleset are never written, so other pf users (ClaudeGuard, Internet Sharing,
  VPN apps) keep their anchors.
- pf is enabled with a reference token (`pfctl -E`) and released with `pfctl -X`,
  never with a global `pfctl -d`.
- Global states are never flushed.

Rule semantics mirror the Windows WFP design: block every outbound packet, then let
later (last-match) rules permit the proxy TUN, the proxy core, LAN/link-local and
loopback. Pass rules are not `quick`, so another tool's `block quick` (ClaudeGuard)
still wins; the default block is overridden only by our own permits.
"""
import hashlib
import ipaddress
import re

from . import paths, util


class PFError(RuntimeError):
    pass


# While Claude is isolated, the daemon fills this anchor table with the fake-ip answers
# (inside the TUN range) that FlClash gives for Claude's domains.
CLAUDE_TABLE = "ng_claude"
# Direct mode: real addresses of Claude's other hosts (assets/CDN) outside Anthropic's ranges.
DIRECT_TABLE = "ng_direct"
# The label that proves which rule set is loaded.
MARKER = {False: "ng_block_all", True: "ng_direct"}


def _list(values):
    return "{ " + ", ".join(values) + " }"


def _strict_tail(cfg, strict, gid, *, tunnel=True):
    """Replace *all* normal permits. Single IPv4 tunnel and upstream only.

    No physical LAN, UDP or DNS exceptions. IPv6 stays blocked outside lo0.

    PF states survive a ruleset replacement. Strict outbound permits are stateless
    even for established TCP, so changing this anchor revokes them per packet.
    We add no pass-in exception. A stricter inbound firewall can prevent replies,
    which must be handled as a failed verification, not grounds to widen access.
    """
    if not isinstance(strict, dict) or strict.get("mode") not in ("blocked", "active"):
        raise PFError("高级防护状态无法确认")
    if strict["mode"] == "blocked":
        return [
            'block drop in quick on ! lo0 all label "ng_strict_closed"',
            'block return out quick all label "ng_block_all"',
            "",
        ]
    tun, ips, port = strict.get("tun"), strict.get("peer_ips"), strict.get("peer_port")
    interface, source = strict.get("interface"), strict.get("source_ip")
    if (not isinstance(tun, str) or not re.fullmatch(r"utun[0-9]{1,6}", tun)
            or not isinstance(interface, str) or not re.fullmatch(r"(?:en|bridge)[0-9]{1,6}", interface)
            or not isinstance(source, str)
            or not isinstance(ips, (list, tuple)) or not 1 <= len(ips) <= 8
            or type(port) is not int or not (port == 443 or 1024 < port <= 65535)
            or port in (5353, 5355) or not 0 < gid < 2**31):
        raise PFError("无法限定高级防护的代理入口")
    try:
        src = ipaddress.IPv4Address(source)
        peers = [ipaddress.IPv4Address(ip) for ip in ips if isinstance(ip, str)]
        excluded = [ipaddress.ip_network(net) for net in cfg["anthropic_v4"] + [cfg["tun_v4"], "198.18.0.0/15"]]
    except ValueError:
        raise PFError("高级防护入口地址格式错误") from None
    if (str(src) != source or src.is_multicast or src.is_reserved or src.is_loopback
            or src.is_link_local or src.packed[0] == 0 or any(src in net for net in excluded)
            or len(peers) != len(ips) or len(set(peers)) != len(peers)
            or any(str(ip) != raw or ip == src for ip, raw in zip(peers, ips))
            or any(not ip.is_global or ip.is_multicast or ip.is_reserved
                   or any(ip in net for net in excluded) for ip in peers)):
        raise PFError("高级防护入口地址不符合要求")
    permits = ['pass out on %s inet from %s no state label "ng_strict_tun"' % (tun, cfg["tun_v4"])] if tunnel else []
    return ['block return out all label "ng_block_all"'] + permits + [
        'pass out on %s inet proto tcp from %s to %s port = %d user 0 group %d flags any no state label "ng_strict_peer"'
        % (interface, src, _list([str(ip) for ip in sorted(peers)]), port, gid),
        "",
    ]


def render(cfg, core_uid, core_gid, dns_block=None, isolate=False, direct=False, direct_block=(), strict=None):
    """Anchor text. core_uid/core_gid identify the FlClash core's sockets.

    dns_block: block DNS outside the TUN including the LAN router (None = config value if it
    is a boolean, else False). isolate: Claude is isolated, so Anthropic's ranges are refused
    on every path, the TUN included.

    direct: "proxy down → direct" mode (proxy_down = "direct"). There is no default block:
    when the proxy is off, ordinary programs use the real IP. Anthropic's ranges and the
    addresses in `direct_block` are still refused on every path except the TUN, and the
    daemon isolates Claude as soon as the proxy is gone.

    FlClash authorizes its core for TUN with `chown root:admin; chmod 4750`, so the
    core runs with effective uid 0 and the launching user's group (normally staff=20).
    Root daemons run with group wheel (0) and ordinary apps with uid != 0, so neither
    matches. gid 0 would exempt every root daemon and is refused.
    """
    core_uid = int(core_uid)
    core_gid = int(core_gid)
    if core_uid != 0:
        raise PFError("代理内核必须以 root 身份运行（FlClash 需开启 TUN 并授权内核）")
    if core_gid == 0:
        raise PFError("代理内核的用户组是 wheel(0)，放行它会放行所有 root 后台程序，拒绝生成规则")
    tun4, tun6 = cfg["tun_v4"], cfg["tun_v6"]
    lines = [
        "# NetGuard kill switch for macOS. Generated by NetGuard; do not edit.",
        "# Loaded only into anchor %s. /etc/pf.conf is never modified." % paths.ANCHOR,
        "",
    ]
    if isolate:
        lines += [
            "# Claude is isolated. With FlClash fake-ip DNS, Claude's domains resolve to addresses",
            "# inside the TUN range, so the range rules below never see Anthropic's real IPs.",
            "# The daemon fills this table with those fake-ip answers.",
            "table <%s> persist" % CLAUDE_TABLE,
            'block return out quick to <%s> label "ng_claude"' % CLAUDE_TABLE,
            "",
        ]
    lines += [
        "# Loopback is always allowed.",
        'pass out quick on lo0 all no state label "ng_loopback"',
        "",
        "# Anthropic's published ranges: refused on every path except the proxy TUN, so a",
        "# DIRECT rule or a dropped tunnel cannot reach Claude with the real IP.",
    ]
    src4 = "" if isolate else "from ! %s " % tun4
    src6 = "" if isolate or strict is not None else "from ! %s " % tun6
    if isolate:
        lines.append("# Claude is isolated: Anthropic's ranges are refused through the TUN as well.")
    if cfg["anthropic_v4"]:
        lines.append('block return out quick inet %sto %s label "ng_anthropic"'
                     % (src4, _list(cfg["anthropic_v4"])))
    if cfg["anthropic_v6"]:
        lines.append('block return out quick inet6 %sto %s label "ng_anthropic"'
                     % (src6, _list(cfg["anthropic_v6"])))
    if strict is not None:
        if direct:
            raise PFError("高级防护与直连模式不兼容")
        return "\n".join(lines + _strict_tail(cfg, strict, core_gid))
    if direct:
        addresses = sorted(set(str(a) for a in direct_block))
        lines += [
            "",
            "# Claude's other hosts (assets, CDN) outside Anthropic's ranges: refused like them.",
            "table <%s> persist%s" % (DIRECT_TABLE, (" " + _list(addresses)) if addresses else ""),
            'block return out quick inet %sto <%s> label "ng_direct_block"' % (src4, DIRECT_TABLE),
            'block return out quick inet6 %sto <%s> label "ng_direct_block"' % (src6, DIRECT_TABLE),
            "",
            "# Proxy down → direct: everything else may use the real IP (the user's choice).",
            "# Claude is isolated by the daemon whenever the proxy is not carrying traffic.",
            'pass out all keep state label "ng_direct"',
            "",
        ]
        return "\n".join(lines)
    lines += [
        "",
        "# Default: no outbound traffic. Later permits override this (last match wins).",
        'block return out all label "ng_block_all"',
        "",
        "# LAN, link-local, multicast and broadcast (DHCP, router, printers, AirDrop).",
        'pass out inet to %s keep state label "ng_lan"' % _list(cfg["lan_v4"]),
        'pass out inet proto tcp to %s flags any keep state label "ng_lan"' % _list(cfg["lan_v4"]),
        'pass out inet6 to %s keep state label "ng_lan"' % _list(cfg["lan_v6"]),
        'pass out inet6 proto tcp to %s flags any keep state label "ng_lan"' % _list(cfg["lan_v6"]),
    ]
    if dns_block is None:
        dns_block = cfg["block_lan_dns"] is True
    if dns_block:
        lines += [
            "",
            "# DNS outside the TUN is refused, including the LAN router (opt-in).",
            'block return out proto { tcp, udp } to port 53 label "ng_dns"',
        ]
    lines += [
        "",
        "# Everything routed into the proxy TUN carries the TUN source address.",
        'pass out inet from %s keep state label "ng_tun"' % tun4,
        'pass out inet proto tcp from %s flags any keep state label "ng_tun"' % tun4,
        'pass out inet6 from %s keep state label "ng_tun"' % tun6,
        'pass out inet6 proto tcp from %s flags any keep state label "ng_tun"' % tun6,
        "",
        "# The proxy core itself (FlClash setuid core: uid %d, group %d)." % (core_uid, core_gid),
        'pass out proto udp all user %d group %d keep state label "ng_core"' % (core_uid, core_gid),
        'pass out proto tcp all user %d group %d flags any keep state label "ng_core"' % (core_uid, core_gid),
        "",
    ]
    return "\n".join(lines)


def parse_token(output):
    match = re.search(r"Token\s*:\s*(\d+)", output or "")
    return match.group(1) if match else None


def token_in_references(token, references):
    if not token:
        return False
    for line in (references or "").splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0].isdigit() and token in fields[1:]:
            return True
    return False


def normalize_rules(text):
    return "\n".join(line.rstrip() for line in (text or "").splitlines() if line.strip())


def fingerprint(text):
    return hashlib.sha256(normalize_rules(text).encode("utf-8")).hexdigest()


_IGNORED_IFACES = ("lo0", "awdl0", "llw0")


def _anchor_name(rule):
    match = re.match(r'anchor\s+"([^"]+)"', rule)
    return match.group(1) if match else None


def foreign_permit(rule, after_netguard, tunnel=None, strict=False):
    """True if this pf rule (from `pfctl -sr`) could let outbound traffic past NetGuard.

    `tunnel`: the proxy TUN interface (e.g. utun4). A permit bound to it only lets traffic
    into the proxy tunnel, which NetGuard allows anyway. ClaudeGuard v2 loads exactly such a
    rule while the exit is whitelisted (`pass out quick on utun4 ... to <claude_guard>`).
    `on ! utun4` (every interface except the tunnel) is a real bypass and stays reported.
    """
    words = rule.split()
    if not words or words[0] != "pass":
        return False
    # Labels do not describe packet matches or state policy.
    words = words[:words.index("label")] if "label" in words else words
    direction = words[1] if len(words) > 1 else ""
    exempt = ("lo0",) if strict else _IGNORED_IFACES + ((tunnel,) if tunnel else ())
    for i, word in enumerate(words[:-1]):
        if word == "on" and words[i + 1] in exempt:
            return False
    # Darwin pass defaults to keep state. Strict active filtering has no
    # inbound override, so even an earlier non-quick inbound permit could
    # create a floating state that passes outbound replies without our rules.
    if strict and direction != "out" and not any(
            words[i:i + 2] == ["no", "state"] for i in range(len(words) - 1)):
        return True
    if direction == "in":
        return False
    return after_netguard or "quick" in words


MAIN_ANCHOR_RE = re.compile(r'^anchor "com\.apple/\*"', re.M)


def _state_host(value):
    """Numeric hosts from Darwin pfctl -s states. Never accept names or CIDRs."""
    # pfctl prints IPv4:port and IPv6[port]. Some tools use [IPv6]:port.
    value = value.strip("()")
    if value.startswith("["):
        m = re.fullmatch(r"\[([^\]]+)\](?::[0-9]+)?", value)
        if not m:
            raise ValueError
        value = m.group(1)
    elif value.count(":") == 1 and "." in value:
        value = re.sub(r":[0-9]+$", "", value)
    else:
        value = re.sub(r"\[[0-9]+\]$", "", value)
    value = re.sub(r"%[a-zA-Z0-9_]+$", "", value)
    if "%" in value:
        raise ValueError
    host = ipaddress.ip_address(value)
    if host.is_unspecified:
        raise ValueError
    return host


def _state_pairs(text):
    """Only exact numeric origin/destination pairs. Fail on unfamiliar NAT formats.

    Surviving inbound states can authorize outbound replies as well. Keep
    loopback-only sessions intact, including the local control channel.
    """
    pairs = set()
    uncertain = False
    for row in text.splitlines():
        f = row.split()
        if not f:
            continue
        try:
            if len(f) < 5 or f[3] not in ("->", "<-") or f.count("->") + f.count("<-") != 1:
                raise ValueError
            first, second = _state_host(f[2]), _state_host(f[4])
            if first.version != second.version:
                raise ValueError
            if first.is_loopback and second.is_loopback:
                continue
            source, dest = (first, second) if f[3] == "->" else (second, first)
            pairs.add((str(source), str(dest)))
        except ValueError:
            uncertain = True
    return pairs, uncertain


class PF:
    def __init__(self, runner=util.run):
        self.runner = runner

    def _pf(self, *args, input=None, check=True):
        result = self.runner([paths.PFCTL] + list(args), input=input, timeout=20)
        if check and result.returncode != 0:
            raise PFError("pfctl %s 失败：%s" % (" ".join(args), (result.stderr or "").strip()[:300]))
        return result

    # ---- read-only ----
    def check_syntax(self, text):
        self._pf("-n", "-a", paths.ANCHOR, "-f", "-", input=text)

    def anchor_rules(self):
        return self._pf("-a", paths.ANCHOR, "-sr").stdout

    def main_rules(self):
        return self._pf("-sr").stdout

    def enabled(self):
        out = self._pf("-s", "info").stdout
        return bool(re.search(r"^Status:\s*Enabled", out, re.M))

    def references(self):
        return self._pf("-s", "References").stdout

    def labels(self):
        return self._pf("-a", paths.ANCHOR, "-s", "labels", check=False).stdout

    def packet_count(self, label):
        """Sum packet columns across IPv4 and IPv6 rules with this exact label."""
        return self.packet_counts((label,))[0]

    def packet_counts(self, labels):
        """Read all requested labels in order from the same checked invocation."""
        text = self._pf("-a", paths.ANCHOR, "-s", "labels").stdout
        rows = [line.split() for line in (text or "").splitlines()]
        counts = []
        for label in labels:
            match = [fields for fields in rows if fields and fields[0] == label]
            if not match or any(len(fields) < 3 or not re.fullmatch(r"[0-9]{1,20}", fields[2])
                                for fields in match):
                raise PFError("无法读取防火墙规则包计数")
            counts.append(sum(int(fields[2]) for fields in match))
        return counts

    def direct_denied(self, target):
        """Read Out/Block for the exact canary, never an adjacent address or a total."""
        text = self._pf("-a", paths.ANCHOR, "-t", DIRECT_TABLE, "-vT", "show").stdout
        counts = []
        selected = False
        for line in (text or "").splitlines():
            fields = line.split()
            if len(fields) == 1:
                selected = fields[0] == target
            elif selected and fields and fields[0] == "Out/Block:":
                match = re.fullmatch(r"\s*Out/Block:\s*\[\s*Packets:\s*(\d{1,20})\s+Bytes:\s*\d+\s*\]\s*", line)
                if not match:
                    raise PFError("自检地址计数格式异常")
                counts.append(int(match.group(1)))
                selected = False
        if len(counts) != 1:
            raise PFError("未取得唯一的自检地址拦截计数")
        return counts[0]

    def table_addresses(self):
        out = self._pf("-a", paths.ANCHOR, "-t", CLAUDE_TABLE, "-T", "show").stdout
        return [line.strip() for line in (out or "").splitlines() if line.strip()]

    def child_anchors(self, parent):
        out = self._pf("-a", parent, "-sA").stdout
        names = []
        for line in (out or "").splitlines():
            name = line.strip()
            if not name:
                continue
            names.append(name if name.startswith(parent + "/") else parent + "/" + name)
        return sorted(names)

    def foreign_permits(self, direct=False, tunnel=None, strict=False):
        """Other pf rules that can override NetGuard's block (read-only).

        pf evaluates the main ruleset in order and expands `anchor "com.apple/*"` in name
        order, so zz.NetGuard comes last among Apple's anchors. A rule can defeat it if it
        is a `pass ... quick` evaluated before it, or any `pass` evaluated after it (last
        match wins). Strict mode also checks inbound state creation and other interfaces
        including AirDrop and the TUN. In direct mode every NetGuard block is `quick`, so only
        quick permits before it matter. Returns [(anchor or "main", rule)].
        """
        found = []
        after = [False]

        def judge(where, rule):
            if foreign_permit(rule, after[0] and not direct, tunnel=tunnel, strict=strict):
                found.append((where, rule))

        def walk(name, depth):
            if depth > 4:
                raise PFError("其他防火墙规则层级过深，无法确认完整性")
            for line in self._pf("-a", name, "-sr").stdout.splitlines():
                rule = line.strip()
                if not rule:
                    continue
                if rule.startswith("anchor "):
                    expand(_anchor_name(rule), name, depth + 1)
                else:
                    judge(name, rule)

        def expand(target, parent, depth):
            if not target:
                return
            # Inside an anchor, pfctl may print child names relative to it.
            full = target if parent is None or target.startswith(parent + "/") else parent + "/" + target
            if full.endswith("/*"):
                for child in self.child_anchors(full[:-2]):
                    if child == paths.ANCHOR:
                        after[0] = True
                        continue
                    walk(child, depth)
            elif full == paths.ANCHOR:
                after[0] = True
            else:
                walk(full, depth)

        for line in self.main_rules().splitlines():
            rule = line.strip()
            if not rule:
                continue
            if rule.startswith("anchor "):
                expand(_anchor_name(rule), None, 1)
            else:
                judge("main", rule)
        return found

    # ---- mutations (anchor-scoped) ----
    def set_claude_table(self, addresses):
        """Replace the isolation table's contents (rules unchanged, so the fingerprint stays)."""
        if addresses:
            self._pf("-a", paths.ANCHOR, "-t", CLAUDE_TABLE, "-T", "replace", *addresses)
        else:
            self._pf("-a", paths.ANCHOR, "-t", CLAUDE_TABLE, "-T", "flush", check=False)

    def drop_claude_table(self):
        self._pf("-a", paths.ANCHOR, "-t", CLAUDE_TABLE, "-T", "kill", check=False)

    def direct_table(self):
        out = self._pf("-a", paths.ANCHOR, "-t", DIRECT_TABLE, "-T", "show").stdout
        return sorted(line.strip() for line in (out or "").splitlines() if line.strip())

    def direct_table_add(self, address):
        """Temporarily add one address (the self-test canary); rules and fingerprint unchanged."""
        self._pf("-a", paths.ANCHOR, "-t", DIRECT_TABLE, "-T", "add", address)

    def set_direct_table(self, addresses):
        """Make ng_direct hold exactly `addresses`.

        Reloading the anchor does not reset an existing persist table whose declaration lists
        no addresses (seen on macOS 15 in CI), so contents are always set explicitly.
        """
        if addresses:
            self._pf("-a", paths.ANCHOR, "-t", DIRECT_TABLE, "-T", "replace", *addresses)
        else:
            self._pf("-a", paths.ANCHOR, "-t", DIRECT_TABLE, "-T", "flush", check=False)

    def drop_direct_table(self):
        self._pf("-a", paths.ANCHOR, "-t", DIRECT_TABLE, "-T", "kill", check=False)

    def direct_table_delete(self, address):
        self._pf("-a", paths.ANCHOR, "-t", DIRECT_TABLE, "-T", "delete", address, check=False)

    def load(self, text):
        self.check_syntax(text)
        self._pf("-a", paths.ANCHOR, "-f", "-", input=text)

    def revoke_strict_states(self):
        """Must run under the existing state lock after installing strict rules.

        Darwin's pfctl -k is not anchor-scoped. Never flush states or use a
        network, wildcard or name. Only remove exact host pairs identified by
        the kernel, then require independent state readback before success.
        This can interrupt other applications using the same host pair.
        """
        labels = set(re.findall(r'label "([^"]+)"', self.anchor_rules()))
        if ("ng_block_all" not in labels or "ng_direct" in labels
                or not labels.intersection(("ng_strict_peer", "ng_strict_closed"))):
            raise PFError("未确认高级防护规则，拒绝操作连接状态")
        pairs, uncertain = _state_pairs(self._pf("-s", "states").stdout)
        failed = False
        for src, dst in sorted(pairs):
            # Do not propagate endpoint addresses to logs on failure.
            if self._pf("-k", src, "-k", dst, check=False).returncode:
                failed = True
        remaining, unreadable = _state_pairs(self._pf("-s", "states").stdout)
        if uncertain or unreadable or remaining or failed:
            raise PFError("旧连接状态未能完整撤销，请保持高级防护封锁")
        return len(pairs)

    def flush(self):
        # rules only: never `-F all`, which would also flush every connection state.
        self._pf("-a", paths.ANCHOR, "-F", "rules", check=False)

    def acquire_token(self, token):
        """Keep exactly one live reference. Returns the (possibly new) token."""
        if token and token_in_references(token, self.references()):
            return token
        result = self._pf("-E")
        token = parse_token((result.stdout or "") + "\n" + (result.stderr or ""))
        if not token:
            raise PFError("pfctl -E 未返回 token")
        return token

    def release_token(self, token):
        if token and token_in_references(token, self.references()):
            self._pf("-X", token, check=False)

    def integrity(self, expected_fp, direct=False, direct_block=None, isolate=None, addresses=None,
                  strict=None):
        """direct_block: in direct mode the table contents must match too (pfctl -sr does not
        print table contents, so the fingerprint alone would miss a flushed table)."""
        out = {"pf_enabled": False, "main_anchor_ref": False, "rules_match": False,
               "rule_count": 0, "error": None, "read_error": None}
        try:
            out["pf_enabled"] = self.enabled()
            out["main_anchor_ref"] = bool(MAIN_ANCHOR_RE.search(self.main_rules()))
            rules = self.anchor_rules()
            out["rule_count"] = len(normalize_rules(rules).splitlines())
            labels = set(re.findall(r'label "([^"]+)"', rules))
            out["mode_match"] = (MARKER[bool(direct)] in labels and MARKER[not direct] not in labels
                                 and (isolate is None or ("ng_claude" in labels) == isolate))
            if strict is not None:
                mode = strict.get("mode") if isinstance(strict, dict) else strict
                expected = {"off": set(), "active": {"ng_strict_tun", "ng_strict_peer"},
                            "blocked": {"ng_strict_closed"}}.get(mode) if isinstance(mode, str) else None
                actual = {name for name in labels if name.startswith("ng_strict_")}
                out["mode_match"] &= (actual == expected and (mode == "off" or not direct))
            out["rules_match"] = bool(expected_fp and fingerprint(rules) == expected_fp and out["mode_match"])
            if direct and direct_block is not None and out["rules_match"]:
                out["rules_match"] = self.direct_table() == sorted(set(direct_block))
            if isolate:
                out["table_match"] = False
                if out["rules_match"]:
                    actual = set(self.table_addresses())
                    out["table_match"] = bool(addresses and actual == set(addresses))
        except PFError as exc:
            out["read_error"] = str(exc)
        out["complete"] = bool(not out["read_error"] and out["pf_enabled"] and out["main_anchor_ref"]
                               and out["rules_match"] and out.get("table_match", True))
        return out

def candidate_rules(cfg, admission, now_ns, *, interface, transport=None, helper_gid=None, lease=None):
    """Render only. No daemon or CLI path applies these experimental rules.

    The verification process must own a dedicated identity and have no client
    listener. A general purpose shared SOCKS daemon is NOT a verification agent.
    Only insert the negotiated DHCP server when its lease is bound to this path.
    PF text has no deadline. The external enforcement point must close on
    expiry without waiting for a controller poll or another render.
    """
    from .admission import Stage
    stage = admission.stage(now_ns)
    if stage is Stage.UNKNOWN:
        return render(cfg, 0, 1, strict={"mode": "blocked"})
    pins = admission.path.transport
    if (not isinstance(interface, str) or not re.fullmatch(r"en[0-9]{1,6}", interface)
            or pins.interface != interface):
        raise PFError("Invalid link interface")
    lines = ['pass out quick on lo0 all no state label "ng_loopback"']
    if stage is Stage.CONNECT:
        lines.append('block return out all label "ng_block_all"')
    else:
        if (type(helper_gid) is not int or helper_gid != pins.helper_gid
                or not isinstance(transport, dict) or cfg.get("tun_v4") != pins.tun_v4
                or transport.get("mode") != "active" or transport.get("interface") != interface
                or transport.get("path") != admission.path or transport.get("tun") != pins.tun
                or transport.get("source_ip") != pins.source_ip
                or type(transport.get("peer_port")) is not int or transport["peer_port"] != pins.peer_port
                or not isinstance(transport.get("peer_ips"), (tuple, list))
                or tuple(transport["peer_ips"]) != pins.peer_ips):
            raise PFError("No transport bound to this path")
        # Render immutable approved values, never the caller's mutable peer list.
        bound = dict(mode="active", interface=pins.interface, source_ip=pins.source_ip,
                     tun=pins.tun, peer_port=pins.peer_port, peer_ips=pins.peer_ips)
        lines.extend(_strict_tail(dict(cfg, tun_v4=pins.tun_v4), bound, pins.helper_gid,
                                  tunnel=stage is Stage.OPEN))
    # Keep only DHCP client traffic on the one physical link. No generic DNS,
    # public IPv6, private subnet, forwarding, or arbitrary UDP exceptions.
    lines.append('pass out on %s inet proto udp from { 0.0.0.0, (%s) } port = 68 '
                 'to 255.255.255.255 port = 67 no state label "ng_link_dhcp"' % (interface, interface))
    if lease is not None:
        try:
            server = ipaddress.IPv4Address(lease["server"])
            if (lease["path"] != admission.path or str(server) != lease["server"]
                    or str(server) != pins.dhcp_server
                    or server.is_unspecified or server.is_loopback or server.is_multicast or server.is_reserved
                    or type(lease["deadline_ns"]) is not int or now_ns >= lease["deadline_ns"]):
                raise ValueError
        except (ValueError, TypeError, KeyError):
            raise PFError("Invalid DHCP lease")
        lines.append('pass out on %s inet proto udp from (%s) port = 68 to %s port = 67 '
                     'no state label "ng_link_renew"' % (interface, interface, server))
    return "\n".join(lines) + "\n"
