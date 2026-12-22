#!/bin/bash
# Destructive installation drill confined to a pristine GitHub-hosted guest.
set -Eeuo pipefail
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] ||
   [ "${RUNNER_OS:-}" != macOS ] || [ -z "${GITHUB_RUN_ID:-}" ] ||
   [ "${GITHUB_EVENT_NAME:-}" != push ] || [ "$EUID" -eq 0 ] ||
   { [ "${GITHUB_REF:-}" != refs/heads/test/macos-pf-ne-20261217 ] &&
     [ "${GITHUB_REF:-}" != refs/heads/codex/single-egress-independent-20261222 ]; } ||
   [ "$(id -un)" != runner ] || [ -e /Library/NetGuard ] || [ -e /Applications/NetGuard.app ]; then
    echo 'Requires an empty hosted Mac.' >&2
    exit 2
fi
test "$(git -C previous rev-parse HEAD)" = 3e33c7a97479c50c6145a94030b9a8d1a7fd399d
root=/Library/NetGuard
umask 077
tmp=$(mktemp -d "${RUNNER_TEMP:?}/rollback.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'echo "FAIL rollback drill line $LINENO"' ERR
unchanged() {
    shasum -a 256 /etc/pf.conf /etc/hosts "$root/config.json" "$root/update-policy.json" \
        "$root/uninstall.sh" /Library/LaunchDaemons/com.netguard.*.plist \
        "$HOME/Library/LaunchAgents/com.netguard.menu.plist" '/Applications/NetGuard 紧急恢复.command'
}
online() {
    # Keep the same independent availability requirement at every stage.
    # Timing only, no addresses, DNS configuration, headers or response body.
    local rc
    echo "OBS ordinary HTTPS stage=$1"
    if /usr/bin/curl -q -fsS --max-time 12 --retry 1 \
        --write-out 'OBS dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} total=%{time_total}\n' \
        https://www.apple.com/library/test/success.html -o "$tmp/$1.body"; then
        grep -q Success "$tmp/$1.body"
    else
        rc=$?
        # Diagnostics only. DNS returning later or another name resolving
        # cannot turn a failed availability check into an accepted upgrade.
        echo "OBS ordinary HTTPS failure stage=$1 curl=$rc"
        /usr/bin/python3 -IB - <<'PY' || echo 'OBS resolver diagnostics unavailable'
import socket, threading, time

def check(role, host):
    start = time.monotonic()
    try:
        found = bool(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
    except OSError:
        found = False
    print("OBS resolver", role, "answer", found, "ms", int((time.monotonic() - start) * 1000), flush=True)

for role, host in (("same", "www.apple.com"), ("independent", "example.com")):
    task = threading.Thread(target=check, args=(role, host), daemon=True)
    task.start()
    task.join(5)
    if task.is_alive():
        print("OBS resolver", role, "timeout", flush=True)
PY
        return "$rc"
    fi
}
status() {
    /usr/bin/python3 -IB - "$1" "$2" "$3" <<'PY'
import json, pathlib, sys, time
version, sha, since = sys.argv[1:]
root = pathlib.Path('/Library/NetGuard')
bad = ['no status']
for _ in range(90):
    try:
        s = json.loads((root / 'status.json').read_text())
        g = s['guard']
        checks = dict(version=s['version'] == version, source=s['source']['commit'] == sha,
                      fresh=s['updated_at'] >= int(since) and g['last_check'] >= int(since),
                      guard=g['enabled'] and not g.get('check_error'), stable=not s.get('pending'),
                      isolation=s['claude_block'] is True,
                      lockdown=g['lockdown'] is True, policy='egress' in g['reason_codes'])
        bad = [name for name, ok in checks.items() if not ok]
        if not bad:
            sys.exit(0)
    except (FileNotFoundError, KeyError, ValueError, TypeError) as error:
        bad = [type(error).__name__]
    time.sleep(0.5)
sys.exit('FAIL service checks: ' + ', '.join(bad))
PY
    for service in daemon control updater; do
        launchctl print "system/com.netguard.$service" > /dev/null
    done
    codesign --verify --strict /Applications/NetGuard.app
    "$root/bin/netguard" status --json > "$tmp/status"
    online "$4"
}
before=$(shasum -a 256 /etc/pf.conf /etc/hosts)
online initial
old=$(git -C previous rev-parse HEAD)
new=$(git rev-parse HEAD)
then=$(date +%s)
echo 'VM installing pinned baseline with a deliberately mismatched test exit'
# This VM has no authenticated exit. Establish a known negative case before
# the first tick, irrespective of when the VM boot grace period expires.
sudo install -d -o root -g wheel -m 755 "$root"
sudo /usr/bin/python3 -IB - <<'PY'
import sys
sys.path.insert(0, 'previous/macos')
from netguard import config
config.save(config.validate({'whitelist': ['203.0.113.10']}))
PY
# Reproduce the normal 1.3.8 install first. Only the upgrade is subjected to
# the inherited private umask that prevents a desktop user reading older signatures.
(umask 022; sudo bash previous/macos/install.sh --ci > "$tmp/baseline" 2>&1)
status 1.3.8-mac "$old" "$then" baseline
test "$before" = "$(shasum -a 256 /etc/pf.conf /etc/hosts)"
unchanged > "$tmp/initial"
echo 'PASS baseline version, source, app signature, automatic egress lockdown, ordinary HTTPS'
pid() {
    launchctl print system/com.netguard.daemon | awk '/^[[:space:]]+pid = / && !seen++ {print $3}'
}
previous_pid=$(pid)
test -n "$previous_pid"
mkdir -p "$tmp/broken/app" "$tmp/broken/launchd"
cp macos/launchd/com.netguard.strict.plist "$tmp/broken/launchd/"
cp macos/install.sh macos/WatchLease.swift "$tmp/broken/"
echo '#error("deliberate guest-only compile failure")' > "$tmp/broken/app/NetGuardApp.swift"
if sudo bash "$tmp/broken/install.sh" --ci > "$tmp/compile" 2>&1; then
    echo 'FAIL installer accepted broken source'
    exit 1
fi
grep -q 'deliberate guest-only compile failure' "$tmp/compile"
test "$(pid)" = "$previous_pid"
test ! -e "$root/last-backup"
unchanged | cmp "$tmp/initial" -
status 1.3.8-mac "$old" "$then" broken-rejected
echo 'PASS invalid build rejected before touching daemon, app, settings or backup pointer'
then=$(date +%s)
if ! sudo bash -c 'umask 077; exec bash macos/install.sh --ci' > "$tmp/upgrade" 2>&1; then
    grep -E '未改动现有安装|invalid resource directory|error:|备份失败' "$tmp/upgrade" | tail -3 || true
    exit 1
fi
test -r /Applications/NetGuard.app/Contents/_CodeSignature/CodeResources
version=$(/usr/bin/python3 -IB -c 'import sys; sys.path.insert(0,"macos"); import netguard; print(netguard.VERSION)')
status "$version" "$new" "$then" upgraded
# The updater reads its backup as root. Do not make its private pointer
# world-readable to accommodate a test. The live app and status are still
# verified without privileges by status() above and below.
backup=$(sudo /bin/cat "$root/last-backup")
case "$backup" in /Library/NetGuard/backup-*) ;; *) exit 1;; esac
sudo /bin/test -d "$backup/NetGuard.app"
sudo /bin/test -f "$backup/lib/netguard/__init__.py"
# The upgrade intentionally replaces both maintenance scripts and introduces
# one watchdog. Verify each against the checked-out release. The full original
# manifest, including those files and the set of jobs, must match after rollback.
cmp macos/uninstall.sh "$root/uninstall.sh"
cmp macos/scripts/recover.command '/Applications/NetGuard 紧急恢复.command'
cmp macos/launchd/com.netguard.strict.plist /Library/LaunchDaemons/com.netguard.strict.plist
launchctl print system/com.netguard.strict > /dev/null
grep -vE '/uninstall[.]sh$|/NetGuard 紧急恢复[.]command$' "$tmp/initial" > "$tmp/stable"
unchanged | grep -vE '/uninstall[.]sh$|/NetGuard 紧急恢复[.]command$|/com[.]netguard[.]strict[.]plist$' | cmp "$tmp/stable" -
echo 'PASS upgrade, automatic backup, lockdown, policies, services, ordinary HTTPS'
# Exercise the installed updater with a stale cache and the previous release as
# the simulated branch head. Never invoke a real update on the guest.
/usr/bin/python3 -IB - "$old" "$new" <<'PY'
import sys, time
sys.path.insert(0, '/Library/NetGuard/lib')
from netguard import updater
old, new = sys.argv[1:]
def fetch(path):
    if path.endswith('/commits/main'):
        return {'sha': old}
    if path.endswith('/compare/' + new + '...' + old):
        return {'status': 'behind', 'behind_by': 1, 'base_commit': {'sha': new},
                'merge_base_commit': {'sha': old}, 'files': []}
    raise AssertionError('unexpected update request')
def never_install(*args):
    raise AssertionError('installer called for an older branch')
policy = updater.load_policy()
for force in (False, True):
    cache = {'installed': old}
    result = updater.update_netguard(policy, cache, time.time(), force=force,
                                     fetch=fetch, installer=never_install)
    if result['action'] != 'hold' or cache['installed'] != new or updater.summary()['installed'] != new:
        sys.exit('FAIL did not keep installed revision')
print('PASS installed updater rejects older simulated main for automatic and manual requests')
PY
# Make a fresh restrictive commit AFTER backup. Neither a stale status nor a
# rollback to the old two-file state may be mistaken for that commit.
change=$(date +%s)
sudo "$root/bin/netguard" isolate > "$tmp/isolate" 2>&1
status "$version" "$new" "$change" policy-changed
check_state() {
    /usr/bin/python3 -IB - <<'PY'
import json, pathlib, sys
r = pathlib.Path('/Library/NetGuard')
snap = json.loads((r / 'state.json').read_text())
g = json.loads((r / 'guard.json').read_text())
if not (snap['claude_block'] and snap['guard']['lockdown'] and g['lockdown']
        and snap['flow_grant'] is None and 'egress' in g['reason_codes']):
    sys.exit('FAIL lockdown or grant')
PY
}
check_state
now=$(date +%s)
sudo /usr/bin/python3 -IB - "$then" <<'PY'
import sys
sys.path.insert(0, '/Library/NetGuard/lib')
from netguard import updater
ok, _ = updater.rollback('disposable guest drill', int(sys.argv[1]))
if not ok:
    sys.exit('FAIL rollback rejected')
PY
status 1.3.8-mac "$old" "$now" restored
check_state
if launchctl print system/com.netguard.strict > /dev/null 2>&1; then
    echo 'FAIL new watchdog administratively present after rollback'
    exit 1
fi
unchanged | cmp "$tmp/initial" -
for file in lib bin source.json python-path; do
    sudo /usr/bin/diff -qr -x __pycache__ "$backup/$file" "$root/$file" >/dev/null
done
sudo /usr/bin/diff -qr "$backup/NetGuard.app" /Applications/NetGuard.app >/dev/null
echo 'PASS restored 1.3.8, current isolation retained, program bytes, policies, services and HTTPS'
echo 'Partial only. No protected TUN or independent exit in this rollback drill.'
