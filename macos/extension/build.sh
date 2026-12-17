#!/bin/bash
# Build inside an isolated output directory. Never register or start a filter.
set -euo pipefail
cd "$(dirname "$0")"
if [ "$EUID" -eq 0 ]; then echo "Use a non-root account." >&2; exit 2; fi
TEAM=UNSIGNED00
case "${1:---unsigned}" in
    --unsigned) signed=no ;;
    --sign)
        signed=yes
        TEAM=${NG_TEAM:?Developer ID team required}
        [[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || exit 2
        : "${NG_IDENTITY:?Developer ID Application certificate required}"
        : "${NG_HOST_PROFILE:?Absolute host profile path required}"
        : "${NG_FILTER_PROFILE:?Absolute filter profile path required}"
        ;;
    *) echo "Usage: bash build.sh [--unsigned|--sign]" >&2; exit 2 ;;
esac
mkdir -p ../../build
OUT=$(mktemp -d "$(cd ../../build && pwd)/flowguard.XXXXXX")
APP="$OUT/NetGuard FlowGuard.app"
EXT="$APP/Contents/Library/SystemExtensions/com.netguard.flowguard.filter.systemextension"
mkdir -p "$APP/Contents/MacOS" "$EXT/Contents/MacOS"
cp Host.plist "$APP/Contents/Info.plist"
sed "s/TEAM_PREFIX/$TEAM/g" Provider.plist >"$EXT/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" "$EXT/Contents/Info.plist" >&2
flags=(-O -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macos13.0")
xcrun swiftc "${flags[@]}" -module-name NetGuardFilter -o "$EXT/Contents/MacOS/NetGuardFilter" \
    Provider.swift FlowPolicy.swift Identity.swift -framework NetworkExtension -framework Security
xcrun swiftc "${flags[@]}" -module-name FlowGuard -o "$APP/Contents/MacOS/FlowGuard" \
    Host.swift FlowPolicy.swift -framework SystemExtensions -framework AppKit -framework NetworkExtension

# Generate minimal entitlements, never copy arbitrary entitlements from a profile.
prepare() {
    local name="$1" bundle="$2" profile="$3"
    local entitlements="$OUT/$name.entitlements"
    local identifier
    identifier=$(plutil -extract CFBundleIdentifier raw "$bundle/Contents/Info.plist")
    /usr/bin/python3 - "$TEAM" "$identifier" "$name" "$entitlements" "$profile" <<'PY'
import datetime
import plistlib
import subprocess
import sys

team, identifier, target, output, profile = sys.argv[1:]
needed = {
    "com.apple.application-identifier": team + "." + identifier,
    "com.apple.developer.team-identifier": team,
    "com.apple.developer.networking.networkextension": ["content-filter-provider-systemextension"],
}
if target == "Host":
    needed["com.apple.developer.system-extension.install"] = True
if profile:
    data = plistlib.loads(subprocess.check_output(["/usr/bin/security", "cms", "-D", "-i", profile]))
    if data["ExpirationDate"] <= datetime.datetime.utcnow() or team not in data["TeamIdentifier"]:
        sys.exit("Expired profile or mismatched team")
    permissions = data["Entitlements"]
    for key, value in needed.items():
        given = permissions.get(key)
        if isinstance(value, list) and isinstance(given, list) and set(value) <= set(given):
            continue
        if value != given:
            sys.exit("Profile missing required entitlement for " + target + ": " + key)
with open(output, "wb") as stream:
    plistlib.dump(needed, stream)
PY
    if [ "$signed" = yes ]; then
        cp "$profile" "$bundle/Contents/embedded.provisionprofile"
        /usr/bin/codesign --options runtime --timestamp --sign "$NG_IDENTITY" \
            --entitlements "$entitlements" --force "$bundle" >&2
        /usr/bin/codesign --verify --strict "$bundle"
    fi
}
if [ "$signed" = no ]; then NG_HOST_PROFILE=; NG_FILTER_PROFILE=; fi
prepare Provider "$EXT" "$NG_FILTER_PROFILE"
prepare Host "$APP" "$NG_HOST_PROFILE"
printf '%s\n' "$APP"
