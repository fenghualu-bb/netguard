#!/bin/bash
# One temporary official bundle, never replace a preinstalled browser.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] &&
    [ "${GITHUB_REPOSITORY:-}" = fenghualu-bb/netguard ] && [ "${GITHUB_EVENT_NAME:-}" = push ] &&
    [ "${GITHUB_REF:-}" = refs/heads/codex/single-egress-independent-20261222 ] &&
    [ "${NG_SIGNED_GUEST:-}" = fence-chrome ] && [ "${RUNNER_OS:-}" = macOS ] &&
    [ "$(uname -m)" = "${NG_CLIENT_ARCH:-}" ] && [ "$(id -un)" = runner ] && [ "$EUID" -ne 0 ] || exit 2
case "$NG_CLIENT_ARCH" in x86_64|arm64) ;; *) exit 2 ;; esac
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
# The vendor image may carry Finder metadata on its framework directory.
# Verify its publisher first. Never execute from the mounted image.
app="$tmp/mount/Google Chrome.app"
req='anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and identifier "com.google.Chrome"'
/usr/bin/codesign --verify --deep -R="$req" "$app"
echo 'PASS original Chrome image publisher and sealed contents'
copy="$tmp/Google Chrome.app"
/usr/bin/ditto "$app" "$copy"
# Apple QA1940. Only remove FinderInfo from an isolated copy. Keep all
# signatures, executables, quarantine attributes and system policy intact.
/usr/bin/xattr -rd com.apple.FinderInfo "$copy"
/usr/bin/python3 -IB - "$app" "$copy" <<'PY'
import hashlib, os, pathlib, stat, sys
def contents(root):
    base = pathlib.Path(root)
    for item in sorted(base.rglob("*")):
        mode = item.lstat().st_mode
        if stat.S_ISDIR(mode):
            data = None
        elif stat.S_ISLNK(mode):
            data = os.readlink(item)
        elif stat.S_ISREG(mode):
            sha = hashlib.sha256()
            with item.open("rb") as stream:
                for block in iter(lambda: stream.read(1024*1024), b""):
                    sha.update(block)
            data = sha.digest()
        else:
            sys.exit("Unexpected Chrome file")
        yield item.relative_to(base), stat.S_IFMT(mode), data
if list(contents(sys.argv[1])) != list(contents(sys.argv[2])):
    sys.exit("Chrome bundle content differs from original")
PY
/usr/bin/codesign --verify --deep --strict -R="$req" "$copy"
echo 'PASS matching Chrome file contents, links, deep strict signature and identity'
/usr/bin/hdiutil detach "$tmp/mount" > /dev/null
if [ -d "$tmp/mount" ]; then rmdir "$tmp/mount"; fi
export NG_CHROME_DIR="$tmp"
/usr/bin/python3 -IB macos/ci/gateway_lab/client_fence.py
