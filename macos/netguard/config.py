"""Root-owned configuration with validated defaults."""
import copy
import ipaddress
import json
import os

from . import paths, util

# Anthropic's published inbound ranges (platform.claude.com/docs/en/api/ip-addresses,
# checked 2026-11-11). Traffic to them is refused on every path except the TUN, so a
# DIRECT rule in FlClash cannot send Claude traffic out with the real IP.
ANTHROPIC_V4 = ["160.79.104.0/23", "153.61.224.0/22"]
ANTHROPIC_V6 = ["2607:6bc0::/48"]

CONFIG_VERSION = 2

DEFAULTS = {
    "config_version": CONFIG_VERSION,
    "whitelist": [],
    "check_url": "https://www.cloudflare.com/cdn-cgi/trace",
    "claude_check_url": "https://claude.ai/cdn-cgi/trace",
    # FlClash defaults: tun inet4 198.18.0.1/16, inet6 fdfe:dcba:9876::1/126.
    "tun_v4": "198.18.0.0/16",
    "tun_v6": "fdfe:dcba:9876::/48",
    "core_names": ["FlClashCore"],
    "lan_v4": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
               "100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32"],
    "lan_v6": ["fe80::/10", "ff00::/8", "fc00::/7"],
    # Windows blocks DNS to the LAN router too. "auto" does the same whenever the Mac's
    # resolver still works with it (DNS goes through the TUN); if the system resolver is the
    # router itself, blocking it would leave "Wi-Fi connected, nothing opens", so LAN DNS is
    # then kept open and the decision is recorded. true = always block (enable fails if DNS
    # breaks), false = never block.
    "block_lan_dns": "auto",
    # What happens when the proxy is off. "block" = the whole Mac reaches only the LAN (kill
    # switch). "direct" = other programs may use the real IP; Claude is isolated at once and
    # Anthropic's ranges plus Claude's other hosts stay refused outside the TUN.
    "proxy_down": "block",
    # Require FlClash global mode (rule mode can send Claude DIRECT). Windows only displays it.
    "require_global_mode": True,
    "anthropic_v4": ANTHROPIC_V4,
    "anthropic_v6": ANTHROPIC_V6,
    "claude_app_paths": ["/Applications/Claude.app"],
    # After Claude Desktop quits, end what it left behind (from ClaudeExitGuard):
    # "full" = also a stand-alone Claude Code, "desktop" = only Desktop's leftovers, "off".
    "claude_cleanup": "full",
    "claude_risk_action": "pause",
    "require_claudeguard": True,
    # Which exits must be in the whitelist. "both" = the ordinary exit and claude.ai's exit.
    # "claude" = only claude.ai's exit; the ordinary exit is still shown but never locks Claude.
    # Use "claude" when the proxy sends Claude to its own fixed exit (rule mode with a dedicated
    # group) while other traffic uses nodes whose address changes.
    "exit_check": "both",
    # Public addresses used only to prove that a direct physical-interface connection fails.
    "bypass_probe_targets": ["1.1.1.1", "1.0.0.1"],
}


class ConfigError(ValueError):
    pass


def _cidrs(values, version, key):
    if not isinstance(values, list):
        raise ConfigError("%s 必须是列表" % key)
    out = []
    for value in values:
        try:
            net = ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            raise ConfigError("%s 含无效网段：%r" % (key, value))
        if net.version != version:
            raise ConfigError("%s 只能是 IPv%d：%r" % (key, version, value))
        out.append(str(net))
    return out


def validate(data):
    cfg = copy.deepcopy(DEFAULTS)
    if data is not None:
        if not isinstance(data, dict):
            raise ConfigError("config.json 顶层必须是对象")
        for key, value in data.items():
            if key in cfg:
                cfg[key] = value
    if not isinstance(cfg["whitelist"], list):
        raise ConfigError("whitelist 必须是列表")
    cfg["whitelist"] = sorted(set(normalize_whitelist_entry(e) for e in cfg["whitelist"]))
    for key, version in (("lan_v4", 4), ("anthropic_v4", 4), ("lan_v6", 6), ("anthropic_v6", 6)):
        cfg[key] = _cidrs(cfg[key], version, key)
    cfg["tun_v4"] = _cidrs([cfg["tun_v4"]], 4, "tun_v4")[0]
    cfg["tun_v6"] = _cidrs([cfg["tun_v6"]], 6, "tun_v6")[0]
    for key in ("check_url", "claude_check_url"):
        if not isinstance(cfg[key], str) or not cfg[key].startswith("https://"):
            raise ConfigError("%s 必须是 https 地址" % key)
    if (not isinstance(cfg["core_names"], list) or not cfg["core_names"]
            or not all(isinstance(n, str) and n and "/" not in n for n in cfg["core_names"])):
        raise ConfigError("core_names 必须是非空的程序名列表")
    if (not isinstance(cfg["claude_app_paths"], list) or
            not all(isinstance(p, str) and p.startswith("/") and p.endswith(".app") for p in cfg["claude_app_paths"])):
        raise ConfigError("claude_app_paths 必须是 .app 绝对路径")
    for key in ("require_claudeguard", "require_global_mode"):
        if not isinstance(cfg[key], bool):
            raise ConfigError("%s 必须是布尔值" % key)
    try:
        cfg["config_version"] = int(cfg["config_version"])
    except (TypeError, ValueError):
        raise ConfigError("config_version 必须是整数")
    if cfg["block_lan_dns"] not in (True, False, "auto"):
        raise ConfigError('block_lan_dns 只能是 true、false 或 "auto"')
    if cfg["proxy_down"] not in ("block", "direct"):
        raise ConfigError('proxy_down 只能是 "block" 或 "direct"')
    if cfg["exit_check"] not in ("both", "claude"):
        raise ConfigError('exit_check 只能是 "both" 或 "claude"')
    if cfg["claude_cleanup"] not in ("full", "desktop", "off"):
        raise ConfigError('claude_cleanup 只能是 "full"、"desktop" 或 "off"')
    if cfg["claude_risk_action"] not in ("pause", "exit"):
        raise ConfigError('claude_risk_action 只能是 "pause" 或 "exit"')
    if not isinstance(cfg["bypass_probe_targets"], list) or not cfg["bypass_probe_targets"]:
        raise ConfigError("bypass_probe_targets 必须是非空地址列表")
    targets = []
    for value in cfg["bypass_probe_targets"]:
        try:
            addr = ipaddress.ip_address(str(value))
        except ValueError as exc:
            raise ConfigError("bypass_probe_targets 地址无效") from exc
        if addr.is_private or addr.is_loopback:
            raise ConfigError("bypass_probe_targets 必须是公网地址")
        targets.append(str(addr))
    cfg["bypass_probe_targets"] = targets
    return cfg


def normalize_whitelist_entry(entry):
    text = str(entry).strip()
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ConfigError("白名单含无效 IP：%r" % (entry,))


def matching_entry(ip, whitelist):
    if not isinstance(ip, str) or not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    for entry in whitelist:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return entry
            elif addr == ipaddress.ip_address(entry):
                return entry
        except ValueError:
            continue
    return None


def ip_in_whitelist(ip, whitelist):
    return matching_entry(ip, whitelist) is not None


def migrate(data):
    """Upgrade a config written by an older installer. Returns (data, list of changes).

    Version 1 (no config_version) wrote every default into config.json, including the old
    default block_lan_dns=false, so that value says nothing about the user's choice: it moves
    to the new default "auto" (which still never leaves the Mac without DNS).
    """
    changes = []
    if not isinstance(data, dict):
        return data, changes
    data = dict(data)
    if "config_version" not in data:
        if data.get("block_lan_dns") is False:
            data["block_lan_dns"] = "auto"
            changes.append('block_lan_dns: false（旧版默认）→ "auto"')
        data["config_version"] = CONFIG_VERSION
        changes.append("config_version → %d" % CONFIG_VERSION)
    return data, changes


def load(path=None):
    data = util.read_json(path or paths.CONFIG, None)
    if data is None and os.path.exists(path or paths.CONFIG):
        raise ConfigError("config.json 无法解析")
    return validate(data)


def save(cfg, path=None):
    clean = validate(cfg)
    util.write_json(path or paths.CONFIG, clean, mode=0o644)
    return clean


def claudeguard_entries(data):
    """Return None for unreadable lists and [] for an explicitly empty list."""
    entries = data.get("allowed_ips") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return None
    out = []
    for entry in entries:
        try:
            out.append(normalize_whitelist_entry(entry))
        except ConfigError:
            continue
    return sorted(set(out))


def claudeguard_whitelist(user):
    """allowed_ips from the console user's ClaudeGuard config, if any."""
    import pwd
    try:
        home = pwd.getpwnam(user).pw_dir
    except (KeyError, TypeError):
        return []
    data = util.read_json(os.path.join(home, ".config", "claudeguard", "config.json"), None)
    return claudeguard_entries(data) or []


def dumps_redacted(cfg):
    return json.dumps(cfg, ensure_ascii=False, indent=2, sort_keys=True)
