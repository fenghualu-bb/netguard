#!/bin/bash
# A dedicated hosted guest. Refuse profile residue before package installation.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] &&
    [ "${GITHUB_REPOSITORY:-}" = fenghualu-bb/netguard ] && [ "${GITHUB_EVENT_NAME:-}" = push ] &&
    [ "${GITHUB_REF:-}" = refs/heads/codex/single-egress-independent-20261222 ] &&
    [ "${RUNNER_OS:-}" = macOS ] && [ "$(id -un)" = runner ] && [ "$EUID" -ne 0 ] || exit 2
case "${1:-}" in
    desktop|cli-peer) script=$1 ;;
    desktop-peer|fence-desktop) script=desktop ;;
    fence-probe|fence-chrome) script=fence ;;
    *) exit 2 ;;
esac
case "$1" in
    fence-*)
        case "${NG_CLIENT_ARCH:-}" in arm64|x86_64) ;; *) exit 2 ;; esac
        test "$(uname -m)" = "$NG_CLIENT_ARCH"
        echo "Hosted isolated client architecture: $NG_CLIENT_ARCH"
        ;;
    *) NG_CLIENT_ARCH=x86_64 ;;
esac
if compgen -e | grep -Ei '^(CLAUDE|ANTHROPIC|BEDROCK_|VERTEX_|GOOGLE_APPLICATION_CREDENTIALS|AWS_ACCESS_KEY|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)' >/dev/null; then
    echo 'Refusing existing provider environment' >&2
    exit 2
fi
for name in .claude .claude.json .anthropic .config/claude 'Library/Application Support/Claude'; do
    if [ -e "$HOME/$name" ] || [ -L "$HOME/$name" ]; then exit 2; fi
done
if [ "$1" = fence-chrome ]; then
    set -- "$1" /bin/bash macos/ci/gateway_lab/client_google.sh
elif [ "$script" = fence ]; then
    set -- "$1" /usr/bin/python3 -IB macos/ci/gateway_lab/client_fence.py
else
    set -- "$1" /bin/bash "macos/ci/test-$script.sh" --guard-only
fi
role=$1
shift
exec /usr/bin/env -i HOME="$HOME" USER=runner LOGNAME=runner PATH=/usr/bin:/bin:/usr/sbin:/sbin \
    LANG=en_US.UTF-8 TMPDIR="$TMPDIR" RUNNER_TEMP="$RUNNER_TEMP" \
    GITHUB_ACTIONS=true GITHUB_EVENT_NAME=push GITHUB_REPOSITORY="$GITHUB_REPOSITORY" \
    GITHUB_REF="$GITHUB_REF" GITHUB_RUN_ID="$GITHUB_RUN_ID" RUNNER_ENVIRONMENT=github-hosted \
    NG_SIGNED_GUEST="$role" NG_CLIENT_ARCH="$NG_CLIENT_ARCH" RUNNER_OS=macOS "$@"
