"""Manual opt-in for a hosted guest. Read-only public CDN diagnostics.

No product request, credential, local proxy, automatic retry or redirect.
Discard the guest address, headers and response. Report only format flags.
"""
import http.client
import ipaddress
import os
from pathlib import Path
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
        for _ in range(2):
            data, nonce = diagnostic(sock, host)
            # Compatibility only. We have no configured target for the
            # throwaway runner, and never give it an application permission.
            if previous is None:
                candidates = [line[3:] for line in data.decode("ascii").splitlines() if line.startswith("ip=")]
                if len(candidates) != 1:
                    return "unavailable_address"
                previous = str(ipaddress.IPv4Address(candidates[0]))
            trace(data, nonce, previous, host)
    return "two_strict_matching_gets"


if __name__ == "__main__":
    expected = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push", RUNNER_ENVIRONMENT="github-hosted",
                    RUNNER_OS="Linux", GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222")
    if (not sys.flags.isolated or sys.platform != "linux" or os.geteuid() == 0
            or not os.environ.get("GITHUB_RUN_ID", "").isdigit()
            or any(os.getenv(k) != v for k, v in expected.items())):
        raise SystemExit("Hosted guest only")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from channel import Denied, diagnostic, trace
    for origin in ("api.anthropic.com", "claude.ai"):
        try:
            outcome = observe(origin)
        except (Denied, http.client.HTTPException, ValueError, OSError) as failure:
            outcome = "unavailable_" + type(failure).__name__
        print("OBSERVED", origin, outcome, flush=True)
