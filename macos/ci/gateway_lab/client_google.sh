#!/bin/bash
# One temporary official bundle, never replace a preinstalled browser.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] &&
    [ "${GITHUB_REPOSITORY:-}" = fenghualu-bb/netguard ] && [ "${GITHUB_EVENT_NAME:-}" = push ] &&
    [ "${GITHUB_REF:-}" = refs/heads/codex/single-egress-independent-20261222 ] &&
    [ "${NG_SIGNED_GUEST:-}" = fence-chrome ] && [ "${RUNNER_OS:-}" = macOS ] &&
    [ "$(uname -m)" = x86_64 ] && [ "$(id -un)" = runner ] && [ "$EUID" -ne 0 ] || exit 2
umask 077
tmp=$(mktemp -d /private/tmp/ngchrome-XXXXXXXX)
cleanup() {
    if [ -d "$tmp/mount" ]; then
        /usr/bin/hdiutil detach "$tmp/mount" > /dev/null || return
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
/usr/bin/curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 160 --retry 2 \
    'https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg' -o "$tmp/client.dmg"
mkdir "$tmp/mount"
/usr/bin/hdiutil attach -readonly -nobrowse -mountpoint "$tmp/mount" "$tmp/client.dmg" > /dev/null
/usr/bin/ditto "$tmp/mount/Google Chrome.app" "$tmp/Google Chrome.app"
/usr/bin/hdiutil detach "$tmp/mount" > /dev/null
if [ -d "$tmp/mount" ]; then rmdir "$tmp/mount"; fi
export NG_CHROME_DIR="$tmp"
/usr/bin/python3 -IB macos/ci/gateway_lab/client_fence.py
