#!/bin/bash
# Only the fresh GitHub guest gets applications. No login, user profile, tokens or system proxy.
set -euo pipefail
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] ||
   [ "${RUNNER_OS:-}" != macOS ] || [ -z "${GITHUB_RUN_ID:-}" ] ||
   [ "${GITHUB_EVENT_NAME:-}" != push ] || [ "$EUID" -eq 0 ] ||
   { [ "${GITHUB_REF:-}" != refs/heads/test/macos-pf-ne-20261217 ] &&
     [ "${GITHUB_REF:-}" != refs/heads/codex/clock-acceptance-20261229 ] &&
     [ "${GITHUB_REF:-}" != refs/heads/codex/recovery-20261230 ] &&
     [ "${GITHUB_REF:-}" != refs/heads/codex/session-reliability-20261228 ] &&
     [ "${GITHUB_REF:-}" != refs/heads/codex/single-egress-hold-20261226 ] &&
     [ "${GITHUB_REF:-}" != refs/heads/codex/single-egress-session-20261226 ] &&
     [ "${GITHUB_REF:-}" != refs/heads/codex/single-egress-compatible-20261223 ]; } ||
   [ "$(id -un)" != runner ] || [ "$(uname -m)" != x86_64 ] ||
   [ -e /Library/NetGuard ] || [ -e /Applications/NetGuard.app ] ||
   [ -e /Applications/Claude.app ] || [ -e /Applications/FlClash.app ] ||
   [ -e "$HOME/Library/Application Support/Claude" ] ||
   [ -e "$HOME/Library/Application Support/com.follow.clash" ]; then
    echo 'Requires an empty hosted Intel Mac.' >&2
    exit 2
fi
cd "$(dirname "$0")/.."
umask 077
tmp=$(mktemp -d "${RUNNER_TEMP:?}/ng-desktop.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
download() {
    /usr/bin/curl -q --proto '=https' --proto-redir '=https' --retry 2 -fsSL --max-time 240 "$1" -o "$tmp/$2"
    test "$(shasum -a 256 "$tmp/$2" | awk '{print $1}')" = "$3" || { echo 'FAIL package digest'; exit 1; }
}
echo 'VM checking public release packages'
download 'https://downloads.claude.ai/releases/darwin/universal/19.28495.1/Claude-be6e82c95ab7bafdada597dc61e8c231289b62a4.zip' \
    client.zip 6239450fffb2a35dbaf8fb0980939da09f403fdaf211896263d9da17af4e0721
ditto -x -k "$tmp/client.zip" "$tmp/client"
codesign --verify --strict -R='anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Q6L2SF6YDW" and identifier "com.anthropic.claudefordesktop"' "$tmp/client/Claude.app"
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$tmp/client/Claude.app/Contents/Info.plist")" = 19.28495.1
sudo ditto "$tmp/client/Claude.app" /Applications/Claude.app
echo 'PASS Claude Desktop 19.28495.1 digest, version and Developer ID'
download 'https://github.com/chen08209/FlClash/releases/download/v0.9.5/FlClash-0.9.5-macos-amd64.dmg' \
    core.dmg 69d68de2c4da721e554d03f9529521afb4b75334d87306be8906416e6af6fab8
mkdir "$tmp/disk"
hdiutil attach -readonly -nobrowse -mountpoint "$tmp/disk" "$tmp/core.dmg" > /dev/null
sudo ditto "$tmp/disk/FlClash.app" /Applications/FlClash.app
hdiutil detach "$tmp/disk" >/dev/null
test -x /Applications/FlClash.app/Contents/MacOS/FlClashCore
echo 'PASS FlClash 0.9.5 official disk image digest'
if [ "${1:-}" = --packages-only ]; then exit 0; fi
if [ "${GITHUB_REF:-}" = refs/heads/codex/recovery-20261230 ]; then
    sudo -E /usr/bin/python3 -IB ci/sealed_tun.py
fi
/usr/bin/python3 -IB ci/desktop.py
echo 'Partial test only. Independent proxy egress and protected TUN loss remain untested.' >> "$GITHUB_STEP_SUMMARY"
