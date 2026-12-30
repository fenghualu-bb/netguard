#!/bin/bash
# NetGuard for macOS uninstaller.
#   sudo bash /Library/NetGuard/uninstall.sh          remove everything, keep config/records copy
#   sudo bash /Library/NetGuard/uninstall.sh --purge  also delete the kept copy
set -uo pipefail
ROOT=/Library/NetGuard
LABEL=com.netguard.daemon
PLIST=/Library/LaunchDaemons/$LABEL.plist
AGENT_LABEL=com.netguard.menu
ANCHOR='com.apple/zz.NetGuard'
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

[ "$(id -u)" -eq 0 ] || { echo "请用 sudo 运行"; exit 2; }
if [ -e "$ROOT/strict.required" ] || [ -L "$ROOT/strict.required" ] ||
        /usr/bin/grep -Eq '"strict"[[:space:]]*:' "$ROOT/state.json" 2>/dev/null; then
    echo "高级防护仍处于开启、阻断或暂停状态，不能卸载。请先手动关闭高级防护。"
    exit 1
fi
USER_NAME="${SUDO_USER:-}"
if [ -z "$USER_NAME" ] || [ "$USER_NAME" = "root" ]; then
    USER_NAME="$(stat -f %Su /dev/console)"
fi

echo "==> 移除断网规则并停止后台"
if [ -x "$ROOT/bin/netguard-recover" ]; then
    # The recovery script rechecks strict.required under the state lock before any bootout.
    "$ROOT/bin/netguard-recover" --stop || { echo "未能确认恢复，已停止卸载。"; exit 1; }
else
    if [ -e "$ROOT/claude-held.json" ] || [ -L "$ROOT/claude-held.json" ] ||
            [ -e "$ROOT/claude-held.json.required" ] || [ -L "$ROOT/claude-held.json.required" ] ||
            [ -s "$ROOT/claude-held.json.lock" ] || [ -L "$ROOT/claude-held.json.lock" ]; then
        echo "发现暂停的 Claude 会话且恢复脚本缺失，保留保护与程序。"
        exit 1
    fi
    if [ -e "$ROOT/strict.target" ] || [ -L "$ROOT/strict.target" ]; then
        echo "已登记高级防护且恢复脚本缺失，请先修复安装。"
        exit 1
    fi
    launchctl bootout system/com.netguard.strict 2>/dev/null || true
    launchctl bootout "system/$LABEL" 2>/dev/null || true
    /sbin/pfctl -a "$ANCHOR" -F rules 2>/dev/null || exit 1
fi
rm -f "$PLIST" /Library/LaunchDaemons/com.netguard.strict.plist

echo "==> 停止受限本地接口"
launchctl bootout system/com.netguard.control 2>/dev/null || true
rm -f /Library/LaunchDaemons/com.netguard.control.plist "$ROOT/control.sock"
launchctl bootout system/com.netguard.updater 2>/dev/null || true
rm -f /Library/LaunchDaemons/com.netguard.updater.plist

echo "==> 移除菜单栏程序"
if [ -n "$USER_NAME" ] && [ "$USER_NAME" != "root" ]; then
    USER_UID="$(id -u "$USER_NAME")"
    USER_HOME="$(dscl . -read "/Users/$USER_NAME" NFSHomeDirectory | awk '{print $2}')"
    launchctl bootout "gui/$USER_UID/$AGENT_LABEL" 2>/dev/null || true
    rm -f "$USER_HOME/Library/LaunchAgents/$AGENT_LABEL.plist"
fi
pkill -x NetGuard 2>/dev/null || true
rm -rf /Applications/NetGuard.app "/Applications/NetGuard 紧急恢复.command"

if [ -d "$ROOT" ]; then
    KEEP="/Library/NetGuard.removed-$(date +%Y%m%d-%H%M%S)"
    if [ "$PURGE" -eq 0 ]; then
        mkdir -p "$KEEP"
        for f in config.json events.jsonl netguard.log strict.target; do
            if [ -f "$ROOT/$f" ]; then cp -p "$ROOT/$f" "$KEEP/"; fi
        done
        echo "==> 配置和保护记录已保留在 $KEEP"
    fi
    rm -rf "$ROOT"
fi

left=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null | wc -l | tr -d ' ')
if [ "$left" = "0" ]; then
    echo "NetGuard 已卸载，pf 中不再有 NetGuard 规则。"
else
    echo "警告：锚点 $ANCHOR 中仍有 $left 条规则。"
    exit 1
fi
