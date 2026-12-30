"""A TUN check while the browser and all held clients are still blocked.

Reserve one TCP socket first. On Darwin the only temporary permit is for
the root-owned socket's exact 5-tuple on the pinned utun, with no state.
Never exempt an application, an entire user, a hostname or a proxy port.
No rule from this check is saved on disk.
"""
from contextlib import contextmanager
import http.client
import io
import ipaddress
import os
import re
import socket
import ssl
import time

from . import flow_cut, pfrules, probes, strict

IP_BOUND_IF = 25  # Darwin <netinet/in.h>, checked against the SDK in the guest
URL = "https://claude.ai/cdn-cgi/trace"
LABEL = 'label "ng_check_once"'


class Unverified(RuntimeError):
    pass


def _need(ok):
    if not ok:
        raise Unverified("未确认隔离中的隧道核验路径")


def _source(probe, cfg, state, dst):
    targets, _ = flow_cut._scope(cfg, state)
    tun = state["iso_tun"]
    interfaces = probe.interfaces()
    net = ipaddress.ip_network(cfg["tun_v4"])
    sources = [(i, a) for i, row in interfaces.items() for a in row["inet"]
               if ipaddress.IPv4Address(a) in net and i == tun]
    _need(len(sources) == 1 and "UP" in interfaces[tun]["flags"])
    src = sources[0][1]
    _need(ipaddress.IPv4Address(src) not in targets and ipaddress.IPv4Address(dst) in targets
          and [i for i, row in interfaces.items() if src in row["inet"]] == [tun]
          and not any(dst in row["inet"] for row in interfaces.values())
          and probe.tun_binding(tun) == state["iso_binding"] and probe.route_interface(dst) == tun)
    return src


def _rules(cfg, state, src, port, dst):
    targets, _ = flow_cut._scope(cfg, state)
    net = ipaddress.ip_network(cfg["tun_v4"])
    _need(ipaddress.IPv4Address(src) in net and ipaddress.IPv4Address(src) not in targets
          and ipaddress.IPv4Address(dst) in targets and type(port) is int and 1024 < port <= 65535)
    base = pfrules.render(cfg, 0, state["core_gid"], dns_block=bool(state.get("dns_block")), isolate=True)
    # Include the verified table in both atomic transactions. Do not empty
    # the table and then populate it after changing the rules.
    table = "table <ng_claude> persist"
    _need(base.count(table) == 1)
    table_text = table + " { " + ", ".join(sorted(map(str, targets))) + " }"
    permit = ('pass out quick on %s inet proto tcp from %s port = %d to %s port = 443 '
              'user 0 flags any no state %s') % (state["iso_tun"], src, port, dst, LABEL)
    return base.replace(table, table_text), base.replace(table, table_text + "\n" + permit)


def _readback(pf, state, src, port, dst):
    lines = pf.anchor_rules().splitlines()
    permits = [s for s in lines if LABEL in s]
    _need(len(permits) == 1)
    rule = permits[0]
    # pfctl -sr may print service/user names. Reject a broad or stateful
    # exception, and require every original line in the original order.
    pattern = (r'pass out quick on %s inet proto tcp from %s(?:/32)? port = %d '
               r'to %s(?:/32)? port = (?:443|https) user (?:= )?(?:0|root) '
               r'(?:flags any )?no state %s') % (
                   state["iso_tun"], re.escape(src), port, re.escape(dst), LABEL)
    _need(re.fullmatch(pattern, rule.strip()) and
          lines.index(rule) < next(i for i, s in enumerate(lines) if 'label "ng_claude"' in s))
    _need(pfrules.fingerprint("\n".join(s for s in lines if LABEL not in s)) == state["rules_fp"])
    _need(pf.integrity(pfrules.fingerprint("\n".join(lines)), isolate=True,
                       addresses=state["iso_addresses"], strict="off")["complete"])


@contextmanager
def channel(pf, cfg, state, probe, dst, valid):
    """Caller holds StateLock. The port stays reserved through restoration."""
    _need(os.geteuid() == 0 and cfg["claude_check_url"] == URL and valid())
    tun = state["iso_tun"]
    src = _source(probe, cfg, state, dst)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        index = socket.if_nametoindex(tun)
        raw.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, index)
        raw.bind((src, 0))
        port = raw.getsockname()[1]
        base, check = _rules(cfg, state, src, port, dst)

        def intact():
            return pf.integrity(state["rules_fp"], isolate=True, addresses=state["iso_addresses"],
                                strict="off")["complete"]

        with strict.pf_lock():
            _need(valid() and intact() and not strict.required())
            try:
                pf.load(check)
                _readback(pf, state, src, port, dst)
                _need(valid() and raw.getsockopt(socket.IPPROTO_IP, IP_BOUND_IF) == index
                      and _source(probe, cfg, state, dst) == src)
                yield raw
            finally:
                # A failed pfctl may have applied the change. Always remove
                # the permit, even after cancellation or an invalid TLS reply.
                pf.load(base)
                if not intact():
                    raise pfrules.PFError("未能确认隔离规则已原样恢复")
        _need(valid() and _source(probe, cfg, state, dst) == src)


class _Reader(io.RawIOBase):
    def __init__(self, conn, deadline):
        self.conn = conn
        self.deadline = deadline
        self.left = 24576

    def readable(self):
        return True

    def readinto(self, buf):
        _need(self.left > 0)
        self.conn.settimeout(_remaining(self.deadline))
        n = self.conn.recv_into(buf, min(len(buf), self.left))
        self.left -= n
        return n

    def makefile(self, mode):
        return io.BufferedReader(self)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise Unverified("隔离核验超时")
    return remaining


def _trace(raw, dst, context):
    deadline = time.monotonic() + 6.0
    raw.settimeout(_remaining(deadline))
    raw.connect((dst, 443))
    _need(raw.getpeername() == (dst, 443))
    # Keep the original fd reserved while wrapping and closing the TLS copy.
    raw.settimeout(_remaining(deadline))
    with context.wrap_socket(raw.dup(), server_hostname="claude.ai") as tls:
        tls.settimeout(_remaining(deadline))
        tls.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: claude.ai\r\n"
                    b"Accept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
        with http.client.HTTPResponse(_Reader(tls, deadline)) as response:
            response.begin()
            sizes = response.headers.get_all("Content-Length", [])
            _need(response.status == 200 and not response.getheader("Content-Encoding")
                  and not response.getheader("Upgrade") and len(sizes) <= 1
                  and (not sizes or (not response.chunked and response.length is not None
                                     and 0 < response.length <= 8192))
                  and response.getheader("Transfer-Encoding", "").lower() in ("", "chunked"))
            body = response.read(8193)
            _need(len(body) <= 8192 and response.length in (None, 0))
            _remaining(deadline)
            return probes.parse_trace(body.decode("utf8"))


def measure(svc, state, obs):
    """Only the production probe calls this. No proxy, cookie or OS DNS fallback."""
    p, cfg = svc.probes, svc.cfg
    _need(cfg["claude_check_url"] == URL)
    target = p.claude_target(URL, continuity=True)
    _need(target and target[0] == state["iso_tun"] and target[1] == "claude.ai" and target[2])
    dst = target[2]

    def valid():
        return (not svc._path_changed and svc._cfg_stamp == svc._config_stamp()
                and svc.token_live() and not svc.inspector().confirm_path(obs)
                and not svc.foreign_permits(tunnel=state["iso_tun"])
                and strict.target(cfg) == obs["claude_egress"] and not strict.required())

    # No ambient CA overrides, key logs, cookies, redirects or client identity.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile="/etc/ssl/cert.pem")
    with channel(svc.pf, cfg, state, p, dst, valid) as raw:
        result = _trace(raw, dst, context)
    _need(p.claude_target(URL, continuity=True) == target and valid())
    return result
