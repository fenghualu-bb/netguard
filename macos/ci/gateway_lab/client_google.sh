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
# Never run a mutable copy. Verify the official bundle on the read-only
# image before entering the fixture and again at launch.
app="$tmp/mount/Google Chrome.app"
if ! /usr/bin/codesign --verify --strict --verbose=3 "$app" 2>"$tmp/signing"; then
    /usr/bin/sed -e "s|$tmp/mount/Google Chrome.app|<bundle>|g" \
        -e '/^--/d' "$tmp/signing" | /usr/bin/head -c 900 || true
    exit 1
fi
echo 'PASS strict signature on original read-only Chrome volume'
export NG_CHROME_DIR="$tmp"
/usr/bin/python3 -IB macos/ci/gateway_lab/client_fence.py
