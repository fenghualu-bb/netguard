#!/bin/bash
# No installation. Never use user credentials, a Claude login, or system filters.
set -euo pipefail
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] ||
   [ "${RUNNER_OS:-}" != macOS ] || [ -z "${GITHUB_RUN_ID:-}" ] ||
   [ "$EUID" -eq 0 ] || [ -e /Library/NetGuard ]; then
    echo "Requires a clean GitHub-hosted macOS VM." >&2
    exit 2
fi
cd "$(dirname "$0")/.."
umask 077
tmp=$(mktemp -d "${RUNNER_TEMP:?}/ng-peer.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
# Pinned to the independent per-architecture entries in the upstream release manifest.
case "$(uname -m)" in
    arm64) platform=darwin-arm64; hash=a9d237949db816a0b7afd88a9a8e1df36b3a597a30f5a41d1c0539eb180a3450 ;;
    x86_64) platform=darwin-x64; hash=b513d15117cbf1bb05095dab41963fd394ff40de1fa99dcc6d7d1033bf292e9b ;;
    *) exit 2 ;;
esac
url=https://downloads.claude.ai/claude-code-releases/2.1.322/$platform/claude
curl --proto '=https' --proto-redir '=https' --retry 2 -fsSL --max-time 150 "$url" -o "$tmp/claude"
[ "$(shasum -a 256 "$tmp/claude" | awk '{print $1}')" = "$hash" ] || { echo "Wrong binary"; exit 1; }
chmod 700 "$tmp/claude"
codesign --verify --strict -R='anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Q6L2SF6YDW" and identifier "com.anthropic.claude-code"' "$tmp/claude"
echo "PASS native Claude Code 2.1.322 $platform verified by SHA-256 and Developer ID"
/usr/bin/python3 -IB - "$tmp/claude" <<'PY'
import sys
sys.path.insert(0, "extension")
from signing import read_signature
claims, digest = read_signature(sys.argv[1])
if not claims or len(digest) != 40:
    sys.exit("Failed to read the signed CLI entitlements or leaf certificate")
print("PASS Developer ID signature readback against a real signed executable")
PY
if [ "${1:-}" = --guard-only ]; then
    /usr/bin/python3 -IB ci/gateway_lab/cli_guard.py "$tmp"
    exit 0
fi
xcrun clang -std=c11 -Wall -Wextra -Werror -o "$tmp/socket-state" ci/socket_state.c
xcrun swiftc -swift-version 5 -parse-as-library -DNETGUARD_FILTER_TESTS -target "$(uname -m)-apple-macos13.0" \
    -o "$tmp/decision" ci/ProbeDecision.swift WatchLease.swift extension/FlowPolicy.swift extension/Identity.swift \
    extension/StreamPolicy.swift -framework Security
/usr/bin/python3 -IB ci/cli_peer.py "$tmp"
if [ "${GITHUB_EVENT_NAME:-}" = push ] && [ "${GITHUB_REPOSITORY:-}" = fenghualu-bb/netguard ] &&
   [ "${GITHUB_REF:-}" = refs/heads/codex/single-egress-independent-20261222 ]; then
    /usr/bin/python3 -IB ci/gateway_lab/mac_cli.py "$tmp"
fi
