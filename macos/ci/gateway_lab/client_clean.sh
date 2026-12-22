#!/bin/bash
# A dedicated hosted guest. Refuse profile residue before package installation.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] &&
    [ "${GITHUB_REPOSITORY:-}" = fenghualu-bb/netguard ] && [ "${GITHUB_EVENT_NAME:-}" = push ] &&
    [ "${GITHUB_REF:-}" = refs/heads/codex/single-egress-independent-20261222 ] &&
    [ "${RUNNER_OS:-}" = macOS ] && [ "$(id -un)" = runner ] && [ "$EUID" -ne 0 ] || exit 2
case "${1:-}" in
    desktop|cli-peer) ;;
    *) exit 2 ;;
esac
if compgen -e | grep -Ei '^(CLAUDE|ANTHROPIC|BEDROCK_|VERTEX_|GOOGLE_APPLICATION_CREDENTIALS|AWS_ACCESS_KEY|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)' >/dev/null; then
    echo 'Refusing existing provider environment' >&2
    exit 2
fi
for name in .claude .claude.json .anthropic .config/claude 'Library/Application Support/Claude'; do
    if [ -e "$HOME/$name" ] || [ -L "$HOME/$name" ]; then exit 2; fi
done
exec /usr/bin/env -i HOME="$HOME" USER=runner LOGNAME=runner PATH=/usr/bin:/bin:/usr/sbin:/sbin \
    LANG=en_US.UTF-8 TMPDIR="$TMPDIR" RUNNER_TEMP="$RUNNER_TEMP" \
    GITHUB_ACTIONS=true GITHUB_EVENT_NAME=push GITHUB_REPOSITORY="$GITHUB_REPOSITORY" \
    GITHUB_REF="$GITHUB_REF" GITHUB_RUN_ID="$GITHUB_RUN_ID" RUNNER_ENVIRONMENT=github-hosted \
    RUNNER_OS=macOS /bin/bash "macos/ci/test-$1.sh" --guard-only
