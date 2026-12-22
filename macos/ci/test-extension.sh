#!/bin/bash
# Offline validation only. Do not launch the host or register the provider.
set -euo pipefail
cd "$(dirname "$0")/.."
app=$(bash extension/build.sh --unsigned)
testbin="$(dirname "$app")/FilterTests"
xcrun swiftc -swift-version 5 -parse-as-library -DNETGUARD_FILTER_TESTS -module-name NetGuardFilter \
    -target "$(uname -m)-apple-macos13.0" -o "$testbin" extension/*.swift WatchLease.swift tests/FilterTests.swift \
    -framework NetworkExtension -framework SystemExtensions -framework AppKit -framework Security -lbsm
# Even Intel test hosts need an identifier for the audit-token control case.
/usr/bin/codesign --force --sign - --identifier org.example.NetGuardTest "$testbin"
/usr/bin/python3 -B tests/flow_fixture.py "$testbin" "$app"
