#!/bin/bash
set -euo pipefail
umask 077
if [ "${GUEST_HOSTING:-}" != github-hosted ] || [ "${GITHUB_ACTIONS:-}" != true ] ||
   [ "${GITHUB_REF:-}" != refs/heads/test/macos-pf-ne-20261217 ] ||
   [ "${GITHUB_REPOSITORY:-}" != fenghualu-bb/netguard ] || [ "${GITHUB_EVENT_NAME:-}" != push ] ||
   [ -z "${GITHUB_RUN_ID:-}" ] || [ "$EUID" -eq 0 ] || [ "$(id -un)" != runner ] ||
   { [ "$1" != cleanup ] && [ -e /Library/NetGuard ]; }; then
    echo 'Requires an empty hosted test guest.' >&2
    exit 2
fi
dir="${RUNNER_TEMP:?}/pair"
src="${GITHUB_WORKSPACE:?}/.github/guest-exit"
if [ "$1" = setup ]; then
    mkdir "$dir" "$dir/peer"
    cd "$src"
    python3 -IB -m unittest discover -s .
    go test -mod=readonly ./...
    go build -mod=readonly -trimpath -o "$dir/channel" .
    cd "$dir"
    ./channel init
    exit 0
fi
cd "$dir"
case "$1" in
    peer)
        # Look only inside this run, never read an artifact from a fork or another attempt.
        name="$2-$GITHUB_RUN_ATTEMPT"
        for i in $(seq 1 48); do
            if gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" --name "$name" --dir peer 2>/dev/null; then
                test -s peer/public.der
                exit 0
            fi
            sleep 5
        done
        echo 'FAIL peer unavailable'
        exit 1 ;;
    seal)
        test "$RUNNER_OS" = Linux
        curl -q --proto '=https' --proto-redir '=https' -fsSL --max-time 70 --retry 2 \
          https://github.com/cloudflare/cloudflared/releases/download/2026.12.1/cloudflared-linux-amd64 -o cloudflared
        printf '%s  cloudflared\n' 0b11d07d65a43a66da5f9a883a8defe8aa5da0d69b4cfcf461601cd32cbf7657 | sha256sum -c -
        chmod 700 cloudflared
        python3 -IB - "$GITHUB_WORKSPACE/macos" > hosts <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from netguard import claude
print(*claude.DOMAINS, 'www.cloudflare.com', 'cloudflare-dns.com', 'www.apple.com')
PY
        # Only mTLS-authenticated traffic may create an outbound test socket.
        ./channel exit >server.log 2>&1 </dev/null &
        echo $! > server.pid
        # Retry only an unpublished temporary name, before the Mac starts any
        # checks. Keep the same one-use mTLS identities and destination rules.
        for attempt in 1 2 3; do
            ./cloudflared tunnel --no-autoupdate --protocol http2 --url http://127.0.0.1:18941 >transport.log 2>&1 </dev/null &
            transport=$!
            echo "$transport" > transport.pid
            for i in $(seq 1 50); do
                if grep -Eo 'https://([a-z0-9]+-){2,}[a-z0-9]+\.trycloudflare\.com' transport.log | cut -d/ -f3 | head -1 > route && [ -s route ] && grep -q 'Registered tunnel connection' transport.log; then
                    test "$(curl -q -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18941/)" = 404
                    echo "PASS registered transport and local service (attempt $attempt)"
                    if ./channel seal; then
                        echo 'PASS sealed test rendezvous'
                        exit 0
                    else
                        rc=$?
                        [ "$rc" -eq 75 ] || exit "$rc"
                    fi
                    break
                fi
                sleep 1
            done
            kill "$transport" 2>/dev/null || true
            wait "$transport" || true
            unlink transport.pid
        done
        echo 'FAIL temporary transport startup'
        exit 1 ;;
    finish)
        for i in $(seq 1 112); do
            if grep -q '^PASS authenticated session ended' server.log; then
                grep '^PASS ' server.log
                exit 0
            fi
            if grep -q '^FAIL ' server.log; then break; fi
            sleep 5
        done
        echo 'FAIL no completed test session'
        exit 1 ;;
    guest)
        test "$RUNNER_OS" = macOS
        ./channel guest >client.log 2>&1 </dev/null &
        echo $! > client.pid
        trap 'kill "$(cat client.pid)" 2>/dev/null || true' EXIT
        for i in $(seq 1 100); do
            if [ -s ready ]; then break; fi
            if ! kill -0 "$(cat client.pid)" 2>/dev/null; then
                grep -E '^(FAIL|OBS) ' client.log || true
                exit 1
            fi
            sleep 1
        done
        test -s ready
        /usr/bin/python3 -IB "$src/accept.py" ;;
    cleanup)
        if [ -f transport.log ]; then
            for tag in 'Registered tunnel connection' 'Failed to dial' 'failed to serve' 'Unable to reach' 'connection refused' 'context canceled' 'timeout' 'ERR '; do
                if grep -q "$tag" transport.log; then echo "OBS transport $tag"; fi
            done
            grep -E '^(PASS|FAIL) ' server.log || true
        fi
        for pid in transport.pid server.pid client.pid; do
            if [ -s "$pid" ]; then
                owner=$(ps -p "$(cat "$pid")" -o comm= || true)
                case "$owner" in *cloudflared|*channel) kill "$(cat "$pid")" || true ;; esac
            fi
        done
        for file in private public.der peer/public.der peer/route.bin route route.bin ready transport.log; do
            if [ -f "$file" ]; then unlink "$file"; fi
        done ;;
    *) exit 2 ;;
esac
