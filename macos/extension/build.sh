#!/bin/bash
# Build inside an isolated output directory. Never register or start a filter.
set -euo pipefail
cd "$(dirname "$0")"
if [ "$EUID" -eq 0 ]; then echo "Use a non-root account." >&2; exit 2; fi
umask 077
[ "$#" -le 1 ] || exit 2
mode=${1:---unsigned}
TEAM=UNSIGNED00
case "$mode" in
    --unsigned) ;;
    --preflight) exec /usr/bin/python3 -IB signing.py --preflight ;;
    --sign|--notarize)
        /usr/bin/python3 -IB signing.py --preflight >&2
        TEAM=${NG_TEAM:?Developer ID team required}
        [[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || exit 2
        ;;
    *) echo "Usage: bash build.sh [--unsigned|--preflight|--sign|--notarize]" >&2; exit 2 ;;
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
    Provider.swift FlowPolicy.swift ../WatchLease.swift Identity.swift StreamPolicy.swift \
    -framework NetworkExtension -framework Security -lbsm
xcrun swiftc "${flags[@]}" -module-name FlowGuard -o "$APP/Contents/MacOS/FlowGuard" \
    Host.swift FlowPolicy.swift ../WatchLease.swift -framework SystemExtensions -framework AppKit -framework NetworkExtension

/usr/bin/python3 -IB signing.py "$mode" "$APP"
printf '%s\n' "$APP"
