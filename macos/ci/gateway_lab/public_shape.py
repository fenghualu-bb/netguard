"""Manual opt-in for a hosted guest. Read-only public CDN diagnostics.

No product request, credential, local proxy, automatic retry or redirect.
Discard the guest address, headers and response. Report only format flags.
"""
import http.client
import ipaddress
import os
import secrets
import socket
import ssl
import sys


def observe(host):
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    previous = None
    with socket.create_connection((host, 443), 5) as raw, \
            context.wrap_socket(raw, server_hostname=host) as sock:
        if sock.selected_alpn_protocol() != "http/1.1":
            return "unsupported_alpn"
        for step in (1, 2):
            nonce = "NetGuardDiagnostic/" + secrets.token_hex(16)
            sock.sendall((f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                          f"User-Agent: {nonce}\r\nCache-Control: no-store\r\n\r\n").encode())
            with http.client.HTTPResponse(sock) as reply:
                reply.begin()
                if reply.status != 200:
                    return "unsupported_status_" + str(reply.status)
                h = reply.headers
                body = reply.read(4097)
                if len(body) > 4096:
                    return "oversize"
                data = {}
                for line in body.decode("ascii").splitlines():
                    key, sep, value = line.partition("=")
                    if not sep or key in data:
                        return "unexpected_schema"
                    data[key] = value
                address = ipaddress.ip_address(data.get("ip", ""))
                flags = dict(v4=address.version == 4, host=data.get("h") == host,
                             nonce=data.get("uag") == nonce, https=data.get("visit_scheme") == "https",
                             h1=data.get("http") == "http/1.1", persistent=not reply.will_close,
                             same=previous is None or previous == address,
                             plain=h.get_content_type() == "text/plain",
                             bounded=reply.chunked or h.get_all("Content-Length") == [str(len(body))],
                             clean=not any(k in h for k in ("Age", "Via", "Set-Cookie", "Upgrade",
                                                           "Location", "Content-Encoding")))
                print(host, "round", step, "chunked", reply.chunked, "format", flags, flush=True)
                if not all(flags.values()):
                    return "incompatible"
                previous = address
    return "two_matching_gets"


if __name__ == "__main__":
    expected = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push", RUNNER_ENVIRONMENT="github-hosted",
                    RUNNER_OS="Linux", GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222")
    if (not sys.flags.isolated or sys.platform != "linux" or os.geteuid() == 0
            or not os.environ.get("GITHUB_RUN_ID", "").isdigit()
            or any(os.getenv(k) != v for k, v in expected.items())):
        raise SystemExit("Hosted guest only")
    for origin in ("api.anthropic.com", "claude.ai"):
        try:
            outcome = observe(origin)
        except (http.client.HTTPException, ValueError, OSError) as failure:
            outcome = "unavailable_" + type(failure).__name__
        print("OBSERVED", origin, outcome, flush=True)
