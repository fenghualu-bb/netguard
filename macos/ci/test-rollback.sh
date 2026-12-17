#!/bin/bash
# Destructive installation drill confined to a pristine GitHub-hosted guest.
set -euo pipefail
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] ||
   [ "${RUNNER_OS:-}" != macOS ] || [ -z "${GITHUB_RUN_ID:-}" ] ||
   [ "${GITHUB_REF:-}" != refs/heads/test/macos-pf-ne-20261217 ] || [ "$EUID" -eq 0 ] ||
   [ "$(id -un)" != runner ] || [ -e /Library/NetGuard ] || [ -e /Applications/NetGuard.app ]; then
    echo 'Requires an empty hosted Mac.' >&2
    exit 2
fi
test "$(git -C previous rev-parse HEAD)" = 3e33c7a97479c50c6145a94030b9a8d1a7fd399d
root=/Library/NetGuard
umask 077
tmp=$(mktemp -d "${RUNNER_TEMP:?}/rollback.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
unchanged() {
    shasum -a 256 /etc/pf.conf /etc/hosts "$root/config.json" "$root/update-policy.json" \
        "$root/uninstall.sh" /Library/LaunchDaemons/com.netguard.*.plist \
        "$HOME/Library/LaunchAgents/com.netguard.menu.plist" '/Applications/NetGuard 紧急恢复.command'
}
online() {
    /usr/bin/curl -q -fsS --max-time 12 --retry 1 https://www.apple.com/library/test/success.html -o "$tmp/body"
    grep -q Success "$tmp/body"
}
status() {
    /usr/bin/python3 -IB - "$@" <<'PY'
import json, pathlib, sys, time
version, sha, since, isolated = sys.argv[1:]
root = pathlib.Path('/Library/NetGuard')
for _ in range(90):
    try:
        s = json.loads((root / 'status.json').read_text())
        if (s['version'] == version and s['source']['commit'] == sha
                and s['updated_at'] >= int(since) and s['guard']['enabled']
                and s['claude_block'] is bool(int(isolated)) and not s.get('pending')):
            sys.exit(0)
    except (FileNotFoundError, KeyError, ValueError):
        pass
    time.sleep(0.5)
sys.exit('FAIL fresh service version, source or isolation state')
PY
    for service in daemon control updater; do
        launchctl print "system/com.netguard.$service" > /dev/null
    done
    codesign --verify --strict /Applications/NetGuard.app
    online
}
before=$(shasum -a 256 /etc/pf.conf /etc/hosts)
online
old=$(git -C previous rev-parse HEAD)
new=$(git rev-parse HEAD)
then=$(date +%s)
echo 'VM installing pinned baseline'
sudo bash previous/macos/install.sh --ci > "$tmp/baseline" 2>&1
status 1.3.8-mac "$old" "$then" 0
test "$before" = "$(shasum -a 256 /etc/pf.conf /etc/hosts)"
unchanged > "$tmp/initial"
echo 'PASS baseline version, source, app signature, ordinary HTTPS'
then=$(date +%s)
sudo bash macos/install.sh --ci > "$tmp/upgrade" 2>&1
version=$(/usr/bin/python3 -IB -c 'import sys; sys.path.insert(0,"macos"); import netguard; print(netguard.VERSION)')
status "$version" "$new" "$then" 0
backup=$(cat "$root/last-backup")
case "$backup" in /Library/NetGuard/backup-*) ;; *) exit 1;; esac
test -d "$backup/NetGuard.app" && test -f "$backup/lib/netguard/__init__.py"
unchanged | cmp "$tmp/initial" -
echo 'PASS upgrade, automatic backup, policies, services, ordinary HTTPS'
# Assert that a restriction imposed AFTER the backup survives the actual rollback.
sudo "$root/bin/netguard" isolate > "$tmp/isolate" 2>&1
status "$version" "$new" "$then" 1
now=$(date +%s)
sudo /usr/bin/python3 -IB - "$then" <<'PY'
import sys
sys.path.insert(0, '/Library/NetGuard/lib')
from netguard import updater
ok, _ = updater.rollback('disposable guest drill', int(sys.argv[1]))
if not ok:
    sys.exit('FAIL rollback rejected')
PY
status 1.3.8-mac "$old" "$now" 1
unchanged | cmp "$tmp/initial" -
for file in lib bin source.json python-path; do
    diff -qr -x __pycache__ "$backup/$file" "$root/$file" >/dev/null
done
diff -qr "$backup/NetGuard.app" /Applications/NetGuard.app >/dev/null
echo 'PASS restored 1.3.8, current isolation retained, program bytes, policies, services and HTTPS'
echo 'Partial only. No protected TUN or independent exit in this rollback drill.'
