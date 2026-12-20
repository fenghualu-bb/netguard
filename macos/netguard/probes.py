"""Read-only observations of the Mac. Every method is overridable in tests."""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import stat
import time
from urllib.parse import urlsplit

from . import config, control, paths, procs, quick, util


def parse_ps(output):
    """`ps -axww -o pid=,uid=,rgid=,comm=` -> list of dicts (comm may contain spaces)."""
    rows = []
    for line in (output or "").splitlines():
        parts = line.strip().split(None, 3)
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        try:
            rows.append({"pid": int(parts[0]), "uid": int(parts[1]), "gid": int(parts[2]),
                         "comm": parts[3].strip()})
        except ValueError:
            continue
    return rows


def parse_ps_args(output):
    out = {}
    for line in (output or "").splitlines():
        parts = line.strip().split(None, 1)
        if parts and parts[0].isdigit():
            out[int(parts[0])] = parts[1] if len(parts) > 1 else ""
    return out


def parse_ifconfig(output):
    """-> {ifname: {"flags": set, "inet": [..], "inet6": [..], "status": str|None}}"""
    result = {}
    current = None
    for line in (output or "").splitlines():
        head = re.match(r"^([A-Za-z0-9]+): flags=\w+<([^>]*)>", line)
        if head:
            current = head.group(1)
            result[current] = {"flags": set(filter(None, head.group(2).split(","))),
                               "inet": [], "inet6": [], "status": None}
            continue
        if current is None:
            continue
        s = line.strip()
        if s.startswith("inet "):
            result[current]["inet"].append(s.split()[1])
        elif s.startswith("inet6 "):
            result[current]["inet6"].append(s.split()[1].split("%")[0])
        elif s.startswith("status:"):
            result[current]["status"] = s.split(":", 1)[1].strip()
    return result


def parse_trace(text):
    if not isinstance(text, str) or len(text) > 8192 or "\x00" in text or len(re.findall(r"(?m)^ip=", text)) != 1:
        return None
    match = re.search(r"(?m)^ip=(\S+)\s*$", text or "")
    if not match:
        return None
    try:
        return str(ipaddress.ip_address(match.group(1)))
    except ValueError:
        return None


TRACE_OPTIONS = ["--max-filesize", "8192", "--write-out", "\\n%{http_code}"]


def trace_request(runner, args, url, timeout):
    """Require a single successful HTTPS response across all full-check paths."""
    result = runner(args + TRACE_OPTIONS + [url], timeout=timeout)
    if not result.returncode:
        body, _, code = (result.stdout or "").rpartition("\n")
        result.stdout = body if code == "200" else ""
    return result


def trace_stages(line, resolved):
    """Convert curl cumulative times into individual stages. Zero means unfinished."""
    stages = {"resolve_ms": max(0, round(resolved * 1000))}
    parts = line.split(" ")
    if len(parts) == 1:
        return line, stages
    if len(parts) != 4 or any(not re.fullmatch(r"\d{1,3}\.\d{1,9}", x) for x in parts[1:]):
        return "", stages
    previous = 0.0
    for key, raw in zip(("connect_ms", "tls_ms", "first_byte_ms"), parts[1:]):
        cumulative = float(raw)
        if not cumulative or cumulative < previous:
            break
        stages[key] = round((cumulative - previous) * 1000)
        previous = cumulative
    return parts[0], stages


def parse_sysctl_time(text):
    match = re.search(r"sec\s*=\s*(\d+)", text or "")
    return int(match.group(1)) if match else 0


def parse_etime(text):
    """ps etime `[[dd-]hh:]mm:ss` -> seconds."""
    text = (text or "").strip()
    if not text:
        return None
    days = 0
    if "-" in text:
        d, text = text.split("-", 1)
        days = int(d)
    parts = [int(p) for p in text.split(":")]
    while len(parts) < 3:
        parts.insert(0, 0)
    h, m, s = parts[-3:]
    return days * 86400 + h * 3600 + m * 60 + s


# curl exit codes -> why an exit could not be read. Only the code is used: curl's own
# error text can contain a proxy URL with credentials, so it is never shown or logged.
CURL_REASONS = {
    5: "代理地址无法解析", 6: "域名无法解析", 7: "连接被拒绝", 28: "超时", 35: "TLS 握手失败",
    52: "对方没有返回内容", 56: "连接被中途断开", 97: "代理握手失败",
}


# curl exit codes worth one immediate retry: TLS handshake failed, empty reply, connection reset.
QUICK_TRANSIENT = (35, 52, 56)


def curl_reason(result):
    """Plain-language reason a trace request failed (None = it succeeded)."""
    if result.returncode == 0:
        return None if parse_trace(result.stdout) else "返回的不是检测页（可能被网站拦截）"
    return CURL_REASONS.get(result.returncode, "请求失败（curl %s）" % result.returncode)


def _dig_timeout(result):
    """Only a silent runner timeout or dig's explicit timeout diagnostics."""
    out, err = result.stdout or "", result.stderr or ""
    if result.returncode == 124:
        return not out and err in ("", "timeout after 4s")
    if result.returncode != 9 or not isinstance(out, str) or not isinstance(err, str):
        return False
    message = (out + "\n" + err).strip()
    return message in (";; connection timed out; no servers could be reached",
                       ";; communications error to 1.1.1.1#53: timed out",
                       ";; communications error to 1.1.1.1#53: timed out\n;; no servers could be reached")


class Probes:
    def __init__(self, cfg, runner=util.run):
        self.cfg = cfg
        self.runner = runner
        self.why = {}  # "egress" / "claude" -> reason of the last failed read, absent when it worked

    # ---- processes ----
    def processes(self):
        """Kernel process table (libproc, ~3 ms); `ps` only where libproc is unavailable."""
        if procs.available():
            return procs.snapshot()
        return procs.ps_snapshot(self.runner)

    def process_args(self):
        return parse_ps_args(self.runner([paths.PS, "-axww", "-o", "pid=,args="]).stdout)

    FLCLASH_APP = "/Applications/FlClash.app/Contents/"
    VERGE_CORE = "/Library/Application Support/clash-verge-service/cores/verge-mihomo"
    VERGE_SERVICE = ("/Library/PrivilegedHelperTools/"
                     "io.github.clash-verge-rev.clash-verge-rev.service.bundle/Contents/MacOS/clash-verge-service")

    def find_core(self):
        """Recognize FlClash and the service-managed Clash Verge core."""
        names = set(self.cfg["core_names"])
        rows = self.processes()
        verge_parents = {row["pid"] for row in rows
                         if row["uid"] == 0 and (row.get("path") or row["comm"]) == self.VERGE_SERVICE}
        cores = []
        for row in rows:
            path = row.get("path") or row["comm"]
            name = os.path.basename(path)
            privileged = row["uid"] == 0 and row["gid"] != 0
            if name == "verge-mihomo":
                if path == self.VERGE_CORE and row.get("ppid") in verge_parents:
                    cores.append(dict(row, privileged=privileged, proxy_client="Clash Verge"))
            elif name in names:
                cores.append(dict(row, privileged=privileged, proxy_client="FlClash"))
        if not any(c["proxy_client"] == "FlClash" for c in cores):
            for row in rows:
                path = row.get("path") or row["comm"]
                if path.startswith(self.FLCLASH_APP) and os.path.basename(path) not in ("FlClash", "verge-mihomo") and \
                        row["uid"] == 0 and row["gid"] != 0:
                    cores.append(dict(row, privileged=True, renamed=True, proxy_client="FlClash"))
        return cores

    def proxy_config(self, cores):
        """Use the configuration of the running client. An ambiguous client is unsafe."""
        clients = {core.get("proxy_client", "FlClash") for core in cores}
        if len(clients) > 1:
            return {"mode": None, "ambiguous": True}
        if clients == {"Clash Verge"}:
            return self.verge_config(cores)
        return dict(self.flclash_config(), client="FlClash")

    def verge_config(self, cores):
        """Read live settings from the service socket only when its kernel peer is the core."""
        result = {"client": "Clash Verge", "mode": None, "ports": []}
        user = self.console_user()
        if not user:
            return result
        path = "/var/run/clash-verge-service/users/%d/verge-mihomo.sock" % user[1]
        pids = {core["pid"] for core in cores if core["privileged"]}
        if not pids:
            return result
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(2)
                connection.connect(path)
                # Darwin SOL_LOCAL / LOCAL_PEERPID. The socket pathname alone is user-writable.
                if control.peer_pid(connection) not in pids:
                    return result
                connection.sendall(b"GET /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                with http.client.HTTPResponse(connection) as response:
                    response.begin()
                    if response.status != 200:
                        return result
                    body = response.read(65_537)
                    if len(body) > 65_536:
                        return result
                    data = json.loads(body)
        except (OSError, ValueError, http.client.HTTPException, control.ControlError):
            return result
        if not isinstance(data, dict):
            return result
        mode = data.get("mode")
        ports = [data.get(key) for key in ("mixed-port", "socks-port")]
        if type(ports[0]) is int and 1 <= ports[0] <= 65535:
            result["mixed_port"] = ports[0]
        result.update(mode=mode if mode in ("global", "rule", "direct") else None,
                      ports=[port for port in ports if type(port) is int and 1 <= port <= 65535],
                      path=path, source="controller")
        return result

    def flclash_version(self):
        import plistlib
        try:
            with open(self.FLCLASH_APP + "Info.plist", "rb") as stream:
                return str(plistlib.load(stream).get("CFBundleShortVersionString") or "") or None
        except (OSError, ValueError, plistlib.InvalidFileException):
            return None

    def other_tunnels(self):
        """Up utun interfaces with an IPv4 address outside the configured TUN range."""
        net = ipaddress.ip_network(self.cfg["tun_v4"])
        out = []
        for name, info in sorted(self.interfaces().items()):
            if not name.startswith("utun") or "UP" not in info["flags"]:
                continue
            for addr in info["inet"]:
                try:
                    if ipaddress.ip_address(addr) not in net:
                        out.append((name, addr))
                except ValueError:
                    continue
        return out

    # ---- interfaces ----
    def interfaces(self):
        return parse_ifconfig(self.runner([paths.IFCONFIG, "-a"]).stdout)

    def local_path_lost(self, tun, core):
        # Cheap independent checks for the enforcer. Missing/unreadable
        # command output alone is never taken as evidence of a route change.
        if not re.fullmatch(r"utun[0-9]+", tun or ""):
            return False
        try:
            socket.if_nametoindex(tun)
        except OSError:
            if tun not in {name for _, name in socket.if_nameindex()}:
                return True
        pid = core.get("pid")
        if type(pid) is int and pid > 1:
            try:
                os.kill(pid, 0)  # existence check, never signals the proxy
            except ProcessLookupError:
                return True
            except PermissionError:
                pass
        result = self.runner([paths.ROUTE, "-n", "get", "1.1.1.1"], timeout=.4)
        if result.returncode or not isinstance(result.stdout, str):
            return False
        routes = re.findall(r"(?m)^\s*interface:\s*(\S+)\s*$", result.stdout)
        return len(routes) == 1 and routes[0] != tun

    def tun_interface(self):
        net = ipaddress.ip_network(self.cfg["tun_v4"])
        for name, info in sorted(self.interfaces().items()):
            if "UP" not in info["flags"]:
                continue
            for addr in info["inet"]:
                try:
                    if ipaddress.ip_address(addr) in net:
                        return name
                except ValueError:
                    continue
        return None

    def tun_binding(self, tun):
        """Bind a sample to one live utun instance, not just its reusable name."""
        if not tun or not re.fullmatch(r"utun[0-9]+", tun):
            return None
        try:
            index = socket.if_nametoindex(tun)
            info = self.interfaces().get(tun, {})
            if not index or "UP" not in info.get("flags", ()) or index != socket.if_nametoindex(tun):
                return None
            sources = []
            for family, key in (("inet", "tun_v4"), ("inet6", "tun_v6")):
                network = ipaddress.ip_network(self.cfg[key])
                sources.append(sorted(addr for addr in info.get(family, ())
                                      if ipaddress.ip_address(addr) in network))
        except (OSError, ValueError):
            return None
        if len(sources[0]) != 1:
            return None
        return hashlib.sha256(json.dumps([tun, index, sources]).encode()).hexdigest()

    def physical_interfaces(self):
        tun = ipaddress.ip_network(self.cfg["tun_v4"])
        found = []
        for name, info in sorted(self.interfaces().items()):
            if not re.match(r"^(en|bridge)\d+$", name) or "UP" not in info["flags"]:
                continue
            if info["status"] not in (None, "active"):
                continue
            for addr in info["inet"]:
                ip = ipaddress.ip_address(addr)
                if not ip.is_loopback and not ip.is_link_local and ip not in tun:
                    found.append(name)
                    break
        return found

    # ---- network checks ----
    def _exit_veto(self, result):
        """A complete off-list line can veto even a failed request, never grant."""
        whitelist = self.cfg.get("whitelist")
        if not whitelist:
            return None
        body = (result.stdout or "")[:8192]
        if isinstance(body, bytes):
            # TimeoutExpired can supply raw bytes even when run with text=True.
            body = body.decode("ascii", "replace")
        if not result.returncode:
            body += "\n"
        for line in re.findall(r"(?m)^ip=\S+(?=\r?\n)", body):
            ip = parse_trace(line)
            if ip and not config.ip_in_whitelist(ip, whitelist):
                return ip
        return None

    def egress(self, url, max_time=8, interface=None, resolve=None):
        args = [paths.CURL, "-q", "-s", "--noproxy", "*", "--max-time", str(max_time)]
        if interface:
            args += ["--interface", interface, "--proxy", "", "--fail"]
        if resolve:
            args += ["--resolve", resolve]
        pinned = bool(resolve and re.fullmatch(r"if!utun[0-9]+", interface or ""))
        binding = self.tun_binding(interface[3:]) if pinned else None
        if pinned and not binding:
            self._note("claude", "无法确认 TUN 身份")
            return None
        result = trace_request(self.runner, args, url, max_time + 4)
        # A slow node now and then fails one TLS handshake or drops one connection. Try once
        # more so a single hiccup is not reported as "exit not obtained" (and does not refuse
        # enable or release). Not for timeouts (bounded check time), quick re-reads between full
        # checks, or interface-pinned bypass tests.
        if result.returncode in QUICK_TRANSIENT and max_time >= 5 and not self._exit_veto(result):
            retry = not interface and not resolve
            if binding:
                # A pinned Claude retry requires a new, matching fake-IP
                # answer on the very same interface instance and route.
                target = self.claude_target(url)
                retry = (target and "if!" + target[0] == interface and
                         target[1] + ":443:" + target[2] == resolve and self.tun_binding(target[0]) == binding)
            if retry:
                result = trace_request(self.runner, args, url, max_time + 4)
        self._note("claude" if "claude" in url else "egress", curl_reason(result))
        complete = parse_trace(result.stdout) if result.returncode == 0 else None
        if pinned and url == self.cfg["check_url"] and not complete:
            # An off-list line in a truncated response can prompt a review.
            # It cannot count as a complete ordinary reading for a new grant.
            self._note("ordinary_incomplete", "普通出口响应不完整")
        return self._exit_veto(result) or complete

    def _note(self, kind, reason):
        if reason:
            self.why[kind] = reason
        else:
            self.why.pop(kind, None)

    def bound_exit(self, url, tun, max_time=2):
        """A non-Claude HTTPS check bound to the same tunnel as the grant."""
        self._note("egress_path", None)
        self._note("ordinary_incomplete", None)
        target = self.claude_target(url, continuity=True)
        if not target or target[0] != tun or not re.fullmatch(r"utun[0-9]+", tun or ""):
            self._note("egress_path", "普通出口检测的 TUN 地址或路由异常")
            self._note("egress", "未取得唯一的隧道检测地址")
            return None
        if not target[2]:
            self._note("egress", "TUN 解析超时")
            return None
        _, host, addr = target
        return self.egress(url, max_time=max_time, interface="if!" + tun, resolve=host + ":443:" + addr)

    def isolated_proxy(self):
        proxies = self.isolated_proxies()
        return proxies[0] if proxies else None

    def isolated_proxies(self):
        """SOCKS listeners owned by the authorized proxy core ([] = fail closed).

        Treat advertised ports only as candidates; require actual root listener ownership.
        """
        cores = self.find_core()
        pids = {c["pid"] for c in cores if c.get("privileged")}
        if not pids:
            return []
        current = self.proxy_config(cores)
        if current.get("ambiguous"):
            return []
        if self.cfg["require_global_mode"] and current.get("mode") in ("direct", "rule"):
            return []
        if current["client"] == "Clash Verge":
            if self.cfg["require_global_mode"] and current.get("mode") != "global":
                return []
            return self.verified_loopback_ports(current["ports"], pids)
        ports = self.flclash_socks_ports(current)
        if ports is None:
            return []
        verified = self.verified_loopback_ports(ports, pids)
        if verified:
            return verified
        # The configured port may be 0 or stale. Only consider ports actually owned by the core.
        remaining = [port for port in self.core_loopback_ports(pids) if port not in ports]
        return self.verified_loopback_ports(remaining, pids)

    def flclash_socks_ports(self, fl):
        return self.flclash_ports(fl, ("mixed-port", "socks-port"))

    @staticmethod
    def flclash_ports(fl, keys):
        if fl.get("source") != "config.yaml" or not fl.get("path"):
            return None
        try:
            with open(fl["path"], encoding="utf-8-sig") as stream:
                text = stream.read(400_000)
        except (OSError, UnicodeError):
            return None
        ports = []
        for key in keys:
            values = re.findall(r"^" + key + r":([^\n]*)$", text, re.M)
            if len(values) > 1:
                return None
            if not values:
                continue
            value = re.fullmatch(r"\s*(?:([0-9]+)|'([0-9]+)'|\"([0-9]+)\")\s*(?:#.*)?", values[0])
            if value is None:
                return None
            port = int(next(v for v in value.groups() if v is not None))
            if port == 0:
                continue
            if not 1 <= port <= 65535:
                return None
            ports.append(port)
        return ports

    def verified_loopback_ports(self, ports, pids):
        verified = []
        for port in dict.fromkeys(ports):
            result = self.runner(["/usr/sbin/lsof", "-nP", "-a", "-iTCP:%d" % port,
                                  "-sTCP:LISTEN", "-Fpu"], timeout=10)
            if result.returncode != 0:
                continue
            owners, current = {}, None
            for line in (result.stdout or "").splitlines():
                if re.fullmatch(r"p[0-9]+", line):
                    current = int(line[1:])
                    owners[current] = None
                elif re.fullmatch(r"u[0-9]+", line) and current is not None:
                    owners[current] = int(line[1:])
            if owners and all(pid in pids and uid == 0 for pid, uid in owners.items()):
                verified.append("127.0.0.1:%d" % port)
        return verified

    def core_loopback_ports(self, pids):
        """TCP ports the authorized core itself listens on, on loopback or all addresses."""
        result = self.runner(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(str(p) for p in sorted(pids)),
                              "-iTCP", "-sTCP:LISTEN", "-Fpn"], timeout=10)
        ports = set()
        for line in (result.stdout or "").splitlines() if result.returncode == 0 else []:
            match = re.fullmatch(r"n(127\.0\.0\.1|\*|localhost|\[::1\]):([0-9]{1,5})", line)
            if match and 1 <= int(match.group(2)) <= 65535:
                ports.add(int(match.group(2)))
        return sorted(ports)

    def claude_target(self, url, *, continuity=False):
        # Keep the TUN check independent of the mixed-port check. Request an
        # A record only from the tunnel and never fall back to system DNS.
        parsed = urlsplit(url)
        name = parsed.hostname or ""
        tun = self.tun_interface()
        if (parsed.scheme != "https" or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name)
                or parsed.netloc.lower() not in (name, name + ":443")
                or not tun or self.route_interface() != tun):
            self._note("claude", "无法确认 TUN 解析路径")
            return None
        if continuity:
            # Preserve the single raw A answer. Filtering or deduplication
            # would hide a contradictory address alongside a fake IP.
            results = self._tun_queries([name], "1.1.1.1", True, tun, False, recheck=True)
            result = results.get((name, "A")) if len(results) == 1 else None
            if result and _dig_timeout(result):
                return tun, name, None  # No address, never usable for HTTPS.
            answers = []
            if result and result.returncode == 0 and isinstance(result.stdout, str) and not result.stderr:
                try:
                    addr = ipaddress.IPv4Address(result.stdout.strip())
                    if addr in ipaddress.ip_network(self.cfg["tun_v4"]):
                        answers.append(str(addr))
                except ValueError:
                    pass
        else:
            answers = self.tun_addresses([name], ipv4_only=True, interface=tun)
        if (len(answers) != 1 or self.route_interface(answers[0]) != tun
                or self.tun_interface() != tun or self.route_interface() != tun):
            self._note("claude", "没有取得唯一的 TUN 代理地址")
            return None
        return tun, name, answers[0]

    def quick_trace(self, url, tun, deadline, stop, *, continuity=False):
        """One fresh HTTPS connection. Never share diagnostics with another worker."""
        probe = Probes(self.cfg, runner=self.runner)
        started = time.monotonic()
        target = probe.claude_target(url, continuity=continuity)
        resolved = time.monotonic() - started
        stages = {"resolve_ms": max(0, round(resolved * 1000))}
        if not target:
            if probe.tun_interface() != tun or probe.route_interface() != tun:
                return quick.Sample(stages=stages, reason="TUN 路由变化", changed=True, route_changed=True)
            return quick.Sample(stages=stages, reason=probe.why["claude"])
        current, name, addr = target
        if current != tun:
            return quick.Sample(stages=stages, reason="TUN 变化", changed=True, route_changed=True)
        if continuity and addr is None:
            if probe.tun_interface() != tun or probe.route_interface() != tun:
                return quick.Sample(stages=stages, reason="TUN 路由变化", changed=True, route_changed=True)
            return quick.Sample(stages=stages, reason="TUN 解析超时",
                                inconclusive=not stop.is_set() and started < deadline)
        # The overlapping retry has a longer budget. Reserve time for curl
        # startup, the final route lookup and dispatch even on a busy host.
        reserve = stop.reserve(resolved) if isinstance(stop, quick.Round) else .200
        if deadline - started > 2.0:
            reserve += .135
        left = deadline - time.monotonic() - reserve
        if stop.is_set() or left < 0.05:
            return quick.Sample(stages=stages, reason="解析耗时过长",
                                inconclusive=continuity and not stop.is_set() and started < deadline)
        # Use the same unique TUN answer and certificate-verified hostname as
        # full verification. Do not let curl follow redirects or reuse a proxy.
        if not re.fullmatch(r"utun[0-9]+", tun or ""):
            return quick.Sample(stages=stages, reason="无法绑定 TUN", changed=True)
        args = [paths.CURL, "-q", "-s", "--noproxy", "*", "--max-time", "%.3f" % left,
                "--resolve", name + ":443:" + addr, "--max-filesize", "8192",
                "--interface", "if!" + tun,
                "--write-out", "\\n%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer}", url]
        if getattr(stop, "http1", False):
            args.insert(-1, "--http1.1")
        # Do not race curl's own timer while collecting its final status.
        # This bounds worker cleanup only. quick.check owns the independent
        # hard decision deadline and rejects late or incomplete responses.
        result = self.runner(args, timeout=left + 0.500)
        data = result.stdout if isinstance(result.stdout, str) else ""
        body, _, summary = data.rpartition("\n")
        code, stages = trace_stages(summary, resolved)
        if continuity:
            # A failed request can still contain an explicit off-list IP.
            # Never let that result masquerade as "no response". A partial
            # match, on the other hand, can never renew a grant.
            raw = result.stdout or ""
            if isinstance(raw, bytes):
                raw = raw.decode("ascii", "replace")
            addresses = re.findall(r"(?m)^ip=([^\s]+)", raw)
            for value in addresses:
                try:
                    value = str(ipaddress.ip_address(value))
                except ValueError:
                    return quick.Sample(reason="出口地址格式异常", changed=True)
                if not config.ip_in_whitelist(value, self.cfg["whitelist"]):
                    return quick.Sample(ip=value, stages=stages)
            if len(addresses) > 1:
                return quick.Sample(reason="检测页返回多个出口", changed=True)
            if probe.route_interface(addr) != tun:
                return quick.Sample(reason="目标路由变化", changed=True, route_changed=True)
            if result.returncode in (7, 16, 18, 28, 35, 52, 55, 56, 92, 124):
                reason = ("检测页响应不完整" if body or addresses or result.returncode == 18
                          else "超时" if result.returncode in (28, 124) else curl_reason(result))
                return quick.Sample(stages=stages, reason=reason, inconclusive=True)
            if not result.returncode and (code != "200" or not parse_trace(body)):
                return quick.Sample(stages=stages, reason="检测页无有效出口", inconclusive=True)
        if result.returncode:
            # A partial response can contradict a successful peer, even if
            # curl reports a connection reset or Python only captured bytes.
            empty = (data.startswith("\n") and not body and code == "000"
                     and summary.endswith(" 0.000000"))
            if result.stdout and not empty:
                return quick.Sample(stages=stages, reason="检测页响应不完整", changed=True)
            if result.returncode in (28, 124):
                # A subprocess deadline (124) may have truncated curl's
                # output. Only curl itself can confirm a transport timeout
                # with no HTTP status, response body or first byte.
                if result.returncode != 28 or not empty:
                    return quick.Sample(stages=stages, reason="超时")
                if probe.route_interface(addr) != tun:
                    return quick.Sample(stages=stages, reason="目标路由变化", changed=True)
                return quick.Sample(stages=stages, reason="超时", timed_out=True)
            return quick.Sample(stages=stages, reason=curl_reason(result), changed=result.returncode not in (7, 35, 52, 56))
        ip = parse_trace(body)
        if ip and not config.ip_in_whitelist(ip, self.cfg["whitelist"]):
            return quick.Sample(stages=stages, ip=ip)
        if code != "200" or not ip:
            return quick.Sample(stages=stages, reason="检测页响应异常", changed=True)
        if not continuity and probe.route_interface(addr) != tun:
            return quick.Sample(stages=stages, reason="目标路由变化", changed=True)
        return quick.Sample(stages=stages, ip=ip)

    def claude_egress(self, url, isolated=False, max_time=8):
        """Check the same HTTPS endpoint without lifting Claude's isolation first.

        ng_claude blocks the domain's fake-ip while isolated. Use the existing,
        verified SOCKS listener for this control-plane check only. Ordinary
        egress and all TUN/whitelist/guard checks remain independent requirements.
        """
        if not isolated:
            target = self.claude_target(url)
            if target is None:
                return None
            tun, name, addr = target
            if not re.fullmatch(r"utun[0-9]+", tun or ""):
                self._note("claude", "无法绑定 TUN")
                return None
            return self.egress(url, max_time=max_time, interface="if!" + tun, resolve=name + ":443:" + addr)
        proxies = self.isolated_proxies()[:4]
        reasons = []
        retry = None
        for proxy in proxies:
            result = self.socks_trace(proxy, url, max_time)
            ip = self._exit_veto(result) or (parse_trace(result.stdout) if result.returncode == 0 else None)
            if ip:
                self._note("claude", None)
                return ip
            reasons.append(curl_reason(result))
            if retry is None and result.returncode in (28, 35, 52, 56):
                retry = proxy
        if retry is not None and retry in self.isolated_proxies():
            result = self.socks_trace(retry, url, max_time)
            ip = self._exit_veto(result) or (parse_trace(result.stdout) if result.returncode == 0 else None)
            if ip:
                self._note("claude", None)
                return ip
            reasons.append(curl_reason(result))
        self._note("claude", "经本机代理：" + "、".join(dict.fromkeys(reasons)) if reasons
                   else "找不到已授权的本机代理端口")
        return None

    def socks_trace(self, proxy, url, max_time):
        args = [paths.CURL, "-q", "-s", "--socks5-hostname", proxy, "--noproxy", "", "--max-time", str(max_time)]
        return trace_request(self.runner, args, url, max_time + 4)

    def direct_bypass(self, interface, target):
        """True if a connection pinned to a physical interface SUCCEEDS (= kill switch broken).

        The response body (which would contain the real IP) is discarded.
        """
        result = self.direct_probe(interface, target)
        return result.returncode == 0 and (result.stdout or "").strip() not in ("", "000")

    def direct_probe(self, interface, target):
        """Retain the curl result for the full self-check, including bind and timeout errors."""
        return self.runner([paths.CURL, "-q", "-s", "-o", "/dev/null", "--noproxy", "*",
                            "--interface", interface, "--connect-timeout", "4", "--max-time", "6",
                            "-w", "%{http_code}", "https://%s/cdn-cgi/trace" % target], timeout=10)

    def _tun_queries(self, domains, resolver, ipv4_only, interface, detailed, *, recheck=False):
        """Query the TUN resolver only, bound to its unique source address."""
        from concurrent.futures import ThreadPoolExecutor
        net = ipaddress.ip_network(self.cfg["tun_v4"], strict=False)
        interface = interface or self.tun_interface()
        if not interface or not re.fullmatch(r"utun[0-9]+", interface):
            return {}

        def bound_sources():
            return [a for a in self.interfaces().get(interface, {}).get("inet", [])
                    if ipaddress.ip_address(a) in net]

        sources = bound_sources()
        if len(sources) != 1 or self.route_interface(resolver) != interface:
            return {}
        output = ["+nocmd", "+noall", "+comments", "+question", "+answer", "+noedns"] if detailed else ["+short"]
        args = [paths.DIG, "@" + resolver, "-b", sources[0]] + output

        def one(job):
            name, rtype = job
            return self.runner(args + ["+time=1", "+tries=1", rtype, name], timeout=4)

        jobs = [(d, t) for d in domains for t in (("A",) if ipv4_only else ("A", "AAAA"))]
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = dict(zip(jobs, pool.map(one, jobs)))
        if (detailed or recheck) and (bound_sources() != sources or self.route_interface(resolver) != interface):
            return {}
        return results

    def isolation_records(self, domains, interface):
        """Keep DNS error and NODATA separate for each (name, address family)."""
        from .isolation_dns import parse_answer
        networks = {"A": ipaddress.ip_network(self.cfg["tun_v4"]),
                    "AAAA": ipaddress.ip_network(self.cfg["tun_v6"])}
        results = self._tun_queries(domains, "1.1.1.1", False, interface, True)
        return {(d, t): parse_answer(result, d, t, networks[t]) for (d, t), result in results.items()}

    def tun_addresses(self, domains, resolver="1.1.1.1", *, ipv4_only=False, interface=None):
        """Flat fake-IP candidates for the HTTPS trace only. No isolation proof."""
        nets = [ipaddress.ip_network(self.cfg["tun_v4"], strict=False),
                ipaddress.ip_network(self.cfg["tun_v6"], strict=False)]
        results = self._tun_queries(domains, resolver, ipv4_only, interface, False)
        found = set()
        for result in results.values():
            if result.returncode:
                continue
            for line in (result.stdout or "").splitlines():
                try:
                    addr = ipaddress.ip_address(line.strip())
                except ValueError:
                    continue  # CNAME lines
                if (not ipv4_only or addr.version == 4) and any(addr.version == n.version and addr in n for n in nets):
                    found.add(str(addr))
        return sorted(found)

    DOH_URL = "https://cloudflare-dns.com/dns-query?name=%s&type=%s"

    def resolve_public(self, domains, via="doh"):
        """Real public addresses of `domains` -> {domain: [ip, ...]}.

        via="doh": DNS over HTTPS through the proxy, which bypasses FlClash's fake-ip
        answers. Never fall back to plaintext DNS. Private, loopback and TUN-range
        answers are dropped.
        """
        from concurrent.futures import ThreadPoolExecutor
        from .direct import Answers
        result = Answers(domains)
        if via != "doh" or not result:
            return result
        # An interface binding on the HTTPS socket alone does not constrain
        # the system resolver. Pin the resolver's hostname to a single fake
        # address queried through the TUN; retain its TLS name. Use separate
        # probe diagnostics so a refresh cannot change the exit check reason.
        probe = Probes(self.cfg, runner=self.runner)
        iface = probe.tun_interface()
        if not re.fullmatch(r"utun[0-9]+", iface or "") or probe.route_interface() != iface:
            return result
        binding = probe.tun_binding(iface)
        if not binding:
            return result
        target = probe.claude_target(self.DOH_URL, continuity=True)
        if not target or target[0] != iface or not target[2]:
            return result
        _, host, addr = target
        networks = [ipaddress.ip_network(self.cfg[k], strict=False) for k in ("tun_v4", "tun_v6")]
        args = [paths.CURL, "-q", "-fsS", "--max-time", "6", "--noproxy", "*", "--proxy", "",
                "--ipv4", "--interface", "if!" + iface, "--resolve", host + ":443:" + addr,
                "--max-filesize", "65536", "-H", "accept: application/dns-json", "--write-out", "\\n%{http_code}"]

        def current():
            return (probe.tun_interface() == iface and probe.tun_binding(iface) == binding
                    and probe.route_interface() == iface and probe.route_interface(addr) == iface)

        def one(job):
            name, version = job
            code, qtype = (1, "A") if version == 4 else (28, "AAAA")
            response = self.runner(args + [self.DOH_URL % (name, qtype)], timeout=10)
            if response.returncode or not isinstance(response.stdout, str):
                return None
            body, _, status = response.stdout.rpartition("\n")
            if status != "200":
                return None
            try:
                data = json.loads(body)
                question, = data["Question"]
                if (data["Status"] != 0 or data.get("TC") is not False or
                        question["name"].rstrip(".").lower() != name or question["type"] != code):
                    return None
                entries = data.get("Answer", [])
                if not isinstance(entries, list):
                    return None
                found = set()
                for entry in entries:
                    if entry["type"] != code:
                        continue
                    addr = ipaddress.ip_address(entry["data"])
                    if (addr.version != version or not addr.is_global or addr.is_multicast
                            or any(addr in net for net in networks) or "%" in str(addr)):
                        return None
                    found.add(str(addr))
                return found
            except (ValueError, AttributeError, TypeError, KeyError):
                return None

        jobs = [(name, v) for name in result for v in (4, 6)]
        if not current():
            return result
        # Do not queue the next batch until the preceding path is rechecked.
        # A late response may add deny addresses, but cannot refresh proof.
        width = 16
        with ThreadPoolExecutor(max_workers=width) as pool:
            for i in range(0, len(jobs), width):
                batch = jobs[i:i + width]
                for (name, version), records in zip(batch, pool.map(one, batch)):
                    if records is not None:
                        result.confirmed.add((name, version))
                        result[name].extend(sorted(records))
                if not current():
                    result.confirmed.clear()
                    break
        return result

    def dns_ok(self, name="www.apple.com"):
        result = self.runner([paths.DSCACHEUTIL, "-q", "host", "-a", "name", name], timeout=10)
        return result.returncode == 0 and "ip_address" in (result.stdout or "")

    # ---- user session ----
    def console_user(self):
        try:
            import pwd
            uid = os.stat("/dev/console").st_uid
            if uid == 0:
                return None
            return pwd.getpwuid(uid).pw_name, uid
        except (OSError, KeyError, ImportError):
            return None

    def boot_time(self):
        return parse_sysctl_time(self.runner([paths.SYSCTL, "-n", "kern.boottime"]).stdout)

    def wake_time(self):
        return parse_sysctl_time(self.runner([paths.SYSCTL, "-n", "kern.waketime"]).stdout)

    def login_time(self, uid):
        """Start time of the console user's Dock (the macOS analogue of explorer.exe)."""
        for row in self.processes():
            if row["uid"] == uid and os.path.basename(row["comm"]) == "Dock":
                if row.get("start"):
                    return int(row["start"][0])
                out = self.runner([paths.PS, "-o", "etime=", "-p", str(row["pid"])]).stdout
                elapsed = parse_etime(out)
                if elapsed is not None:
                    return int(time.time() - elapsed)
        return None

    def user_home(self, user=None):
        if user is None:
            user = self.console_user()
        if not user:
            return None
        import pwd
        try:
            return pwd.getpwnam(user[0]).pw_dir
        except KeyError:
            return None

    # ---- FlClash ----
    def flclash_ui(self):
        return any(os.path.basename(r["comm"]) == "FlClash" for r in self.processes())

    @staticmethod
    def _profile_stamp(info):
        # Detect atomic replacements and multiple writes in one second. Never
        # include the profile contents (which may contain credentials).
        fields = info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
        return hashlib.sha256(json.dumps(fields).encode()).hexdigest()

    def flclash_config(self):
        """Proxy mode from FlClash's own files. Only the mode is read; never nodes or credentials."""
        home = self.user_home()
        result = {"mode": None, "path": None, "mtime": None, "source": None}
        if not home:
            return result
        bases = [os.path.join(home, "Library", "Application Support", "com.follow.clash"),
                 os.path.join(home, "Library", "Containers", "com.follow.clash", "Data", "Library",
                              "Application Support", "com.follow.clash")]
        found = []
        for base in bases:
            path = os.path.join(base, "config.yaml")
            try:
                info = os.stat(path)
                found.append((info.st_mtime_ns, path, self._profile_stamp(info)))
            except OSError:
                continue
        if found:
            mtime, path, stamp = max(found)
            result.update(path=path, mtime=mtime // 1_000_000_000, source="config.yaml", profile_stamp=stamp)
            try:
                with open(path, "r", encoding="utf-8-sig", errors="replace") as stream:
                    head = stream.read(400_000)
                    if (self._profile_stamp(os.fstat(stream.fileno())) != stamp
                            or self._profile_stamp(os.stat(path)) != stamp):
                        return dict(result, unstable=True)
                mode = re.search(r'^mode:\s*["\']?(global|rule|direct)["\']?\s*(?:#.*)?$', head, re.M | re.I)
                if mode:
                    result["mode"] = mode.group(1).lower()
            except OSError:
                return dict(result, unstable=True)
        if result["mode"] is None:
            for base in bases:
                prefs = util.read_json(os.path.join(base, "shared_preferences.json"), None)
                try:
                    patch = json.loads(prefs["flutter.config"])["patchClashConfig"]
                    if not isinstance(patch, dict):
                        continue
                    mode = str(patch.get("mode", "")).lower()
                except (TypeError, KeyError, ValueError):
                    continue
                if mode in ("global", "rule", "direct"):
                    # Shared preferences also change on unrelated UI actions.
                    # Only bind the proxy patch, never expose its contents.
                    encoded = json.dumps([result.get("profile_stamp"), patch], sort_keys=True).encode()
                    result.update(mode=mode, path=os.path.join(base, "shared_preferences.json"),
                                  source="shared_preferences.json", profile_stamp=hashlib.sha256(encoded).hexdigest())
                    break
        return result

    def route_interface(self, target="1.1.1.1"):
        out = self.runner([paths.ROUTE, "-n", "get", target]).stdout
        match = re.search(r"interface:\s*(\S+)", out or "")
        return match.group(1) if match else None

    # ---- DNS that bypasses every cache: the system resolver's first server, asked directly ----
    def dns_reachable(self, name="www.apple.com"):
        result = self.runner([paths.DIG, "+time=3", "+tries=1", "+short", name], timeout=8)
        return result.returncode == 0 and bool(re.search(r"^\d+\.\d+\.\d+\.\d+$", result.stdout or "", re.M))

    # ---- programs that share the proxy core's pf exemption (uid 0 + user group) ----
    def exemption_users(self, core_gid, core_names):
        verge_pids = {core["pid"] for core in self.find_core()
                      if core.get("proxy_client") == "Clash Verge" and core["privileged"]}
        others = [r for r in self.processes()
                  if r["uid"] == 0 and r["gid"] == core_gid and r["pid"] not in verge_pids
                  and (os.path.basename(r["comm"]) not in core_names or os.path.basename(r["comm"]) == "verge-mihomo")]
        if not others:
            return []
        pids = ",".join(str(r["pid"]) for r in others)
        out = self.runner(["/usr/sbin/lsof", "+c", "0", "-nP", "-a", "-i", "-p", pids, "-Fpc"], timeout=15).stdout
        names, current = set(), None
        for line in (out or "").splitlines():
            if line.startswith("p"):
                current = line[1:]
            elif line.startswith("c") and current:
                names.add(line[1:])
        return sorted(names)

    # ---- ClaudeGuard (upstream macOS version) ----
    @staticmethod
    def claudeguard_enforcement():
        path = "/Library/Application Support/ClaudeGuard/network-status.json"
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                info = os.fstat(stream.fileno())
                if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
                    return {}
                data = json.loads(stream.read(65_537))
        except (OSError, ValueError):
            return {}  # ClaudeGuard v1 does not publish this snapshot.
        if not isinstance(data, dict):
            return {}
        return {"network_" + key: data[key] for key in ("ok", "blocked") if type(data.get(key)) is bool}

    def claudeguard(self, ordinary_exit=None):
        info = {"installed": False, "fresh": False, "age": None, "state": None, "error": None,
                "ip": None, "protection_enabled": None, "helper_loaded": None,
                "cli_hooked": None, "cli_links": [], "app_path": None, "app_path_ok": None,
                "cli_path_ok": None}
        home = self.user_home()
        if not home:
            return info
        info["installed"] = os.path.isdir("/Applications/ClaudeGuard.app") or \
            os.path.isdir(os.path.join(home, ".local", "share", "ClaudeGuard"))
        data = util.read_json(os.path.join(home, ".config", "claudeguard", "state.json"), None)
        if isinstance(data, dict):
            try:
                info["age"] = round(time.time() - float(data.get("updated_at", 0)), 1)
            except (TypeError, ValueError):
                info["age"] = None
            info["fresh"] = info["age"] is not None and -5 <= info["age"] <= 30
            info["state"] = data.get("state")
            info["ip"] = data.get("ip")
            info["protection_enabled"] = data.get("protection_enabled")
            info["error"] = data.get("enforcement_error") or None
        info["helper_loaded"] = self.runner([paths.LAUNCHCTL, "print", "system/com.claudeguard.helper"],
                                            timeout=10).returncode == 0
        cfg = util.read_json(os.path.join(home, ".config", "claudeguard", "config.json"), {}) or {}
        # ClaudeGuard v2 has a second "proxy" mode with its own sing-box tunnel; v1 has no key.
        info["mode"] = cfg.get("connection_mode", "vpn") if isinstance(cfg, dict) else None
        entries = config.claudeguard_entries(cfg)
        if entries is not None:
            if ordinary_exit:
                info["ordinary_exit_allowed"] = config.ip_in_whitelist(ordinary_exit, entries)
            try:
                address = str(ipaddress.ip_address(info["ip"]))
            except ValueError:
                pass  # Offline, disabled or an old daemon may not report an IP.
            else:
                info["observed_exit_allowed"] = config.ip_in_whitelist(address, entries)
        info.update(self.claudeguard_enforcement())
        info.update(judge_claude_paths(cfg if isinstance(cfg, dict) else {}, home))
        return info


def _is_shim(path):
    real = os.path.realpath(path)
    return os.path.basename(real) == "cli_wrapper.py" or "/ClaudeGuard/" in real


def find_claude_apps(home, app_dirs=None):
    """Installed Claude Desktop bundles (bundle id prefix com.anthropic.claude, as ClaudeGuard does)."""
    import plistlib
    found = []
    for base in app_dirs or ("/Applications", os.path.join(home, "Applications")):
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for name in names:
            if not name.endswith(".app") or "claudeguard" in name.lower():
                continue
            app = os.path.join(base, name)
            try:
                with open(os.path.join(app, "Contents", "Info.plist"), "rb") as stream:
                    bundle = str(plistlib.load(stream).get("CFBundleIdentifier", ""))
            except (OSError, ValueError, plistlib.InvalidFileException):
                continue
            if bundle.startswith("com.anthropic.claude"):
                found.append(app)
    return sorted(found)


def find_claude_cli(home, extra_roots=()):
    """Real Claude Code installations (native, Homebrew cask, npm), never ClaudeGuard's shim."""
    found = []
    versions = os.path.join(home, ".local", "share", "claude", "versions")
    try:
        found += [os.path.join(versions, v) for v in os.listdir(versions)
                  if os.path.isfile(os.path.join(versions, v))]
    except OSError:
        pass
    candidates = [os.path.join(home, ".claude", "local", "claude")]
    for prefix in ("/opt/homebrew", "/usr/local", os.path.join(home, ".npm-global")) + tuple(extra_roots):
        candidates.append(os.path.join(prefix, "lib", "node_modules", "@anthropic-ai", "claude-code", "cli.js"))
        candidates.append(os.path.join(prefix, "bin", "claude"))
        cask = os.path.join(prefix, "Caskroom", "claude-code")
        try:
            for v in os.listdir(cask):
                candidates.append(os.path.join(cask, v, "claude"))
        except OSError:
            pass
    for path in candidates:
        if os.path.isfile(path) and not _is_shim(path):
            found.append(path)
    return sorted(set(found))


CG_INTEGRITY_ORIGINAL = "165a1ea4d857e3da7f0e539573396153c2ae962486ea7315de216e5da130f1f9"
CG_INTEGRITY_PATCHED = "75ab8749ea6bf3f1ccd37471da98b6d5b46d9754a2dd6c4f9fd7aeed79cca70c"


def claudeguard_patch_state(home):
    """NetGuard's ClaudeGuard compatibility patch (macos/patches/claudeguard/apply.sh)."""
    import hashlib
    try:
        with open(os.path.join(home, ".local", "share", "ClaudeGuard", "src", "integrity.py"), "rb") as stream:
            digest = hashlib.sha256(stream.read()).hexdigest()
    except OSError:
        return None
    return {CG_INTEGRITY_PATCHED: "patched", CG_INTEGRITY_ORIGINAL: "original"}.get(digest, "unknown")


def judge_claude_paths(cg_config, home, app_dirs=None, extra_roots=()):
    """Separate "not installed" (nothing to protect) from "installed but ClaudeGuard detached".

    True = ok, False = installed but ClaudeGuard's record/hook is stale (claude_path finding),
    None = that Claude program is not installed on this Mac.
    """
    apps = find_claude_apps(home, app_dirs)
    clis = find_claude_cli(home, extra_roots)
    app = cg_config.get("real_claude_app_path")
    cli = cg_config.get("real_claude_cli_path")
    out = {"app_path": app, "app_installed": apps, "cli_installed": clis}
    if not apps:
        out["app_path_ok"] = None
    else:
        out["app_path_ok"] = bool(app) and os.path.realpath(app) in [os.path.realpath(a) for a in apps]
    if not clis:
        out["cli_path_ok"] = None
    else:
        out["cli_path_ok"] = bool(cli) and os.path.isfile(os.path.realpath(cli)) and not _is_shim(cli)
    # Same rule as ClaudeGuard's own `doctor`: every `claude` in these directories must be
    # ClaudeGuard's shim, otherwise typing `claude` bypasses the pre-flight check.
    links = []
    for directory in (os.path.join(home, ".local", "bin"), "/opt/homebrew/bin", "/usr/local/bin"):
        link = os.path.join(directory, "claude")
        if os.path.lexists(link):
            links.append({"path": link, "guarded": _is_shim(link)})
    out["cli_links"] = links
    out["cg_patch"] = claudeguard_patch_state(home)
    if links:
        out["cli_hooked"] = all(l["guarded"] for l in links)
    else:
        out["cli_hooked"] = False if clis else None  # no shim matters only when Claude Code exists
    return out
