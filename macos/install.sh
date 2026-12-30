#!/bin/bash
# NetGuard for macOS installer.
#   sudo bash macos/install.sh            install or update (keeps config/state)
#   sudo bash macos/install.sh --preserve-local   keep old backups and skip running the ClaudeGuard patch
#   sudo bash macos/install.sh --no-app   skip building the menu bar app
#   sudo bash macos/install.sh --ci       CI only: build the app but do not register it for a GUI session
#
# What it does: copies root-owned files to /Library/NetGuard, registers the
# com.netguard.daemon LaunchDaemon, builds /Applications/NetGuard.app on this Mac
# and puts "NetGuard 紧急恢复.command" into /Applications.
# What it never does: turn on the kill switch, touch /etc/pf.conf, /etc/hosts, DNS,
# routes, network services, system extensions or VPN profiles. Updating never changes
# pf rules; an already enabled kill switch stays enabled.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
# Started through the administrator dialog, root inherits the caller's directory; if that is
# privacy-protected (~/Documents, ~/Desktop) every `python3 -c` fails to import. Work from /.
cd /
ROOT=/Library/NetGuard
LABEL=com.netguard.daemon
PLIST=/Library/LaunchDaemons/$LABEL.plist
STRICT_LABEL=com.netguard.strict
STRICT_PLIST=/Library/LaunchDaemons/$STRICT_LABEL.plist
APP=/Applications/NetGuard.app
AGENT_LABEL=com.netguard.menu
RECOVER_CMD="/Applications/NetGuard 紧急恢复.command"
BUILD_APP=1
CI_MODE=0
PRESERVE_LOCAL=0
for arg in "$@"; do
    case "$arg" in
        --no-app) BUILD_APP=0 ;;
        --preserve-local) PRESERVE_LOCAL=1 ;;
        --ci) CI_MODE=1 ;;
        *) echo "未知参数：$arg"; exit 2 ;;
    esac
done

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33m警告：%s\033[0m\n' "$*"; }
die() { printf '\033[31m失败：%s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "请用 sudo 运行：sudo bash macos/install.sh"
# A timed pause still requires the watchdog. Refuse before building or touching the installation.
refuse_strict() {
    if [ -e "$ROOT/claude-held.json" ] || [ -L "$ROOT/claude-held.json" ] ||
            [ -e "$ROOT/claude-held.json.required" ] || [ -L "$ROOT/claude-held.json.required" ] ||
            [ -s "$ROOT/claude-held.json.lock" ] || [ -L "$ROOT/claude-held.json.lock" ]; then
        die "存在暂停的 Claude 会话。请先完成核验与恢复，再更新程序。"
    fi
    if [ -e "$ROOT/strict.required" ] || [ -L "$ROOT/strict.required" ] ||
            /usr/bin/grep -Eq '"strict"[[:space:]]*:' "$ROOT/state.json" 2>/dev/null; then
        die "高级防护仍处于开启、阻断或暂停状态，不能替换后台。需先手动关闭高级防护。"
    fi
}
refuse_strict
plutil -lint "$SRC/launchd/$STRICT_LABEL.plist" >/dev/null || die "高级防护监测配置无效"
# sudo sets SUDO_USER; the macOS admin dialog (osascript "with administrator privileges")
# does not, so fall back to the user logged in at the console.
USER_NAME="${SUDO_USER:-}"
if [ -z "$USER_NAME" ] || [ "$USER_NAME" = "root" ]; then
    USER_NAME="$(stat -f %Su /dev/console)"
fi
[ -n "$USER_NAME" ] && [ "$USER_NAME" != "root" ] || die "找不到桌面用户：请登录后在自己的账户里运行"
USER_UID="$(id -u "$USER_NAME")"
USER_HOME="$(dscl . -read "/Users/$USER_NAME" NFSHomeDirectory | awk '{print $2}')"
[ -d "$USER_HOME" ] || die "找不到用户目录 $USER_HOME"

say "检查系统"
MAJOR="$(sw_vers -productVersion | cut -d. -f1)"
[ "$MAJOR" -ge 13 ] || die "需要 macOS 13 或更新（当前 $(sw_vers -productVersion)）"
xcode-select -p >/dev/null 2>&1 || die "缺少 Xcode Command Line Tools。先运行：xcode-select --install ，装完再重试。"
PY="$(/usr/bin/python3 -c 'import sys; print(sys.executable)' 2>/dev/null)" || die "/usr/bin/python3 不可用（Command Line Tools 未装好）"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "需要 Python 3.9+（当前 $("$PY" -V 2>&1)）"
[ -x /sbin/pfctl ] || die "找不到 /sbin/pfctl"
grep -q 'anchor "com.apple/\*"' /etc/pf.conf 2>/dev/null || warn "/etc/pf.conf 中没有 anchor \"com.apple/*\"：断网保护将无法生效（NetGuard 不会修改 pf.conf）。"
[ -d /Applications/FlClash.app ] || warn "没有找到 /Applications/FlClash.app。断网保护需要 FlClash 开启 TUN 才能开启。"
if [ ! -d /Applications/ClaudeGuard.app ] && [ ! -d "$USER_HOME/.local/share/ClaudeGuard" ]; then
    warn "没有找到 ClaudeGuard（上游 macOS 版）。NetGuard 默认要求它在运行，否则会报“ClaudeGuard 未运行”并锁定 Claude。见 macos/README.md 第 2 步。"
fi

MAINTENANCE_HELD=0
finish_install() {
    if [ "$MAINTENANCE_HELD" -eq 1 ]; then /bin/rm -f "$ROOT/strict.maintenance"; fi
    if [ -n "${BUILD:-}" ]; then
        # Preserve the previous bundle if a filesystem failure prevents moving it back.
        if [ ! -e "$BUILD/prior.app" ] || [ -d "$APP" ]; then
            rm -rf "$BUILD"
        else
            warn "原界面保留在 $BUILD/prior.app"
        fi
    fi
}
BUILD=
trap finish_install EXIT
trap 'exit 1' HUP INT TERM

# Build and verify before touching the installed application, daemon or backup pointer.
# Only the bundle is public. A restrictive inherited umask must not leave CodeResources
# readable only by root, or the desktop user cannot verify or run the app.
if [ "$BUILD_APP" -eq 1 ]; then
    say "编译菜单栏与工作台，验证本地签名"
    BUILD="$(mktemp -d /tmp/netguard-build.XXXXXX)"
    STAGED="$BUILD/NetGuard.app"
    if ! xcrun swiftc -O -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macos13.0" \
            -o "$BUILD/NetGuard" "$SRC/app/NetGuardApp.swift" \
            -framework AppKit -framework SwiftUI 2>"$BUILD/swiftc.log"; then
        tail -n 20 "$BUILD/swiftc.log" || true
        die "界面编译失败，未改动现有安装"
    fi
    install -d -o root -g wheel -m 755 "$STAGED" "$STAGED/Contents" "$STAGED/Contents/MacOS" "$STAGED/Contents/Resources"
    install -o root -g wheel -m 755 "$BUILD/NetGuard" "$STAGED/Contents/MacOS/NetGuard"
    install -o root -g wheel -m 644 "$SRC/app/Info.plist" "$STAGED/Contents/Info.plist"
    install -o root -g wheel -m 644 "$SRC/app/AppIcon.icns" "$STAGED/Contents/Resources/AppIcon.icns"
    # Preserve the hardened runtime required by netguard-control.
    (umask 022; /usr/bin/codesign --force --options runtime --sign - "$STAGED") || \
        die "界面签名失败，未改动现有安装"
    chmod 600 "$BUILD/swiftc.log" "$BUILD/NetGuard"
    chmod 711 "$BUILD"
    sudo -u "$USER_NAME" /usr/bin/codesign --verify --strict "$STAGED" || \
        die "桌面用户无法验证界面签名，未改动现有安装"
fi

# Serialize replacement with recovery. The StateLock handshake drains any strict command
# that started during the build. Keep the sentinel, not state.lock, while the daemon restarts.
install -d -o root -g wheel -m 755 "$ROOT"
exec 8>>"$ROOT/maintenance.lock"
/usr/bin/lockf -s -t 0 8 || die "另一项维护正在进行，保留当前安装"
MAINTENANCE_HELD=1
exec 7>>"$ROOT/strict.admin.lock"
/usr/bin/lockf -s -t 0 7 || die "管理员操作正在进行，保留当前安装"
exec 9>>"$ROOT/state.lock"
/usr/bin/lockf -s -t 30 9 || die "等待当前防护操作结束超时，保留当前安装"
refuse_strict
(umask 077; : > "$ROOT/strict.maintenance")
# Drain a watchdog stop already in flight. The sentinel prevents new holds.
if [ -f "$ROOT/claude-held.json.lock" ]; then
    exec 6>>"$ROOT/claude-held.json.lock"
    /usr/bin/lockf -s -t 5 6 || die "进程保护尚未完成，保留当前安装"
    refuse_strict
    exec 6>&-
fi
exec 9>&-

STAMP="$(date +%Y%m%d-%H%M%S)"
if [ -d "$ROOT/lib" ]; then
    [ ! -e "$ROOT/backup-$STAMP" ] || die "同名备份已存在，保留当前安装"
    install -d -o root -g wheel -m 755 "$ROOT/backup-$STAMP"
    cp -pR "$ROOT/lib" "$ROOT/bin" "$ROOT/backup-$STAMP/" || die "旧版程序备份不完整，停止更新"
    # Record absence explicitly. A missing file in a damaged backup must never
    # be treated as permission to remove a watchdog during rollback.
    for item in "$STRICT_PLIST" "$ROOT/uninstall.sh" "$RECOVER_CMD"; do
        [ ! -L "$item" ] || die "维护文件是符号链接，停止更新"
        if [ -f "$item" ]; then
            cp -pP "$item" "$ROOT/backup-$STAMP/"
        elif [ "$item" = "$STRICT_PLIST" ] && [ ! -e "$item" ]; then
            printf 'absent-v1\n' > "$ROOT/backup-$STAMP/strict.absent"
        else
            die "无法备份现有维护文件，停止更新"
        fi
    done
    for f in config.json state.json guard.json source.json python-path; do
        if [ -f "$ROOT/$f" ]; then cp -p "$ROOT/$f" "$ROOT/backup-$STAMP/$f"; fi
    done
    # The automatic updater restores this backup (app included) if the new version fails its check.
    if [ -d "$APP" ]; then /usr/bin/ditto "$APP" "$ROOT/backup-$STAMP/NetGuard.app" || die "界面备份失败，停止更新"; fi
    printf '%s\n' "$ROOT/backup-$STAMP" > "$ROOT/last-backup"
    # By default keep the five newest backups.
    if [ "$PRESERVE_LOCAL" -eq 0 ]; then
        ls -1d "$ROOT"/backup-* 2>/dev/null | sort | sed -e :a -e '$d;N;2,5ba' -e 'P;D' | while IFS= read -r old; do rm -rf "$old"; done
    fi
    say "旧版本已备份到 $ROOT/backup-$STAMP"
fi

say "停止旧的 NetGuard 后台（不改动 pf 规则）"
stop_system_job() {
    local job="system/$1" i
    launchctl bootout "$job" 2>/dev/null || true
    for i in $(seq 1 50); do
        launchctl print "$job" >/dev/null 2>&1 || return 0
        sleep 0.1
    done
    die "无法确认 $job 已停止，未替换程序"
}
refuse_strict
stop_system_job "$STRICT_LABEL"
stop_system_job "$LABEL"

say "安装文件到 ${ROOT}（root 所有，普通用户只读）"
install -d -o root -g wheel -m 755 "$ROOT" "$ROOT/lib" "$ROOT/bin"
rm -rf "$ROOT/lib/netguard"
cp -R "$SRC/netguard" "$ROOT/lib/netguard"
cp "$SRC/netguard_main.py" "$ROOT/lib/netguard_main.py"
rm -rf "$ROOT/lib/upstream"
cp -R "$SRC/upstream" "$ROOT/lib/upstream"
find "$ROOT/lib" -name '__pycache__' -type d -prune -exec rm -rf {} +
chown -R root:wheel "$ROOT/lib"
chmod -R u=rwX,go=rX "$ROOT/lib"
for f in netguard netguard-boot netguard-recover netguard-control netguard-updater; do
    install -o root -g wheel -m 755 "$SRC/bin/$f" "$ROOT/bin/$f"
done
# The GUI-only updater was replaced by com.netguard.updater (whole NetGuard, with rollback).
rm -f "$ROOT/bin/netguard-gui-update" "$ROOT/gui-update-policy.json"
install -o root -g wheel -m 755 "$SRC/uninstall.sh" "$ROOT/uninstall.sh"
printf '%s\n' "$PY" > "$ROOT/python-path"
chown root:wheel "$ROOT/python-path"; chmod 644 "$ROOT/python-path"
touch "$ROOT/events.jsonl" "$ROOT/netguard.log"
chown root:wheel "$ROOT/events.jsonl" "$ROOT/netguard.log"; chmod 644 "$ROOT/events.jsonl" "$ROOT/netguard.log"

NETGUARD_INSTALL_USER="$USER_NAME" "$ROOT/bin/netguard" init-config

# Where this copy came from, so the app's "update" button can pull and reinstall it.
REPO="$(cd "$SRC/.." && pwd)"
COMMIT="$(sudo -u "$USER_NAME" git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
if [ -n "${NETGUARD_FROM_UPDATER:-}" ]; then
    REPO="${NETGUARD_UPDATE_REPO:-github}"
    COMMIT="${NETGUARD_UPDATE_COMMIT:-unknown}"
fi
"$PY" -c 'import json, sys; json.dump({"repo": sys.argv[1], "commit": sys.argv[2], "user": sys.argv[3], "installed_at": sys.argv[4]}, open(sys.argv[5], "w"))' \
    "$REPO" "$COMMIT" "$USER_NAME" "$(date '+%Y-%m-%d %H:%M')" "$ROOT/source.json"
chown root:wheel "$ROOT/source.json"; chmod 644 "$ROOT/source.json"

install -o root -g wheel -m 755 "$SRC/patches/claudeguard/apply.sh" "$ROOT/bin/claudeguard-patch"
CG_INTEGRITY="$USER_HOME/.local/share/ClaudeGuard/src/integrity.py"
if [ "$PRESERVE_LOCAL" -eq 0 ] && [ -f "$CG_INTEGRITY" ]; then
    say "ClaudeGuard 兼容补丁（识别新版原生 Claude Code，只改一行搜索路径，校验前后哈希）"
    sudo -u "$USER_NAME" -H bash "$SRC/patches/claudeguard/apply.sh" || \
        warn "ClaudeGuard 补丁未应用（见上方原因）；Claude Code 原生安装可能无法经过 ClaudeGuard 启动。"
fi

say "注册后台 ${LABEL}（开机自启，每 10 秒检查一次）"
install -o root -g wheel -m 644 "$SRC/launchd/$LABEL.plist" "$PLIST"
plutil -lint "$PLIST" >/dev/null
launchctl bootstrap system "$PLIST"

say "注册高级防护独立监测 $STRICT_LABEL"
install -o root -g wheel -m 644 "$SRC/launchd/$STRICT_LABEL.plist" "$STRICT_PLIST"
plutil -lint "$STRICT_PLIST" >/dev/null
launchctl bootstrap system "$STRICT_PLIST"
launchctl print "system/$STRICT_LABEL" >/dev/null || die "无法确认高级防护监测已注册"

say "注册受限本地接口（仅当前桌面用户可请求原有 release，检查不变）"
CONTROL_LABEL=com.netguard.control
CONTROL_PLIST=/Library/LaunchDaemons/$CONTROL_LABEL.plist
launchctl bootout "system/$CONTROL_LABEL" 2>/dev/null || true
install -o root -g wheel -m 644 "$SRC/launchd/$CONTROL_LABEL.plist" "$CONTROL_PLIST"
plutil -lint "$CONTROL_PLIST" >/dev/null
launchctl bootstrap system "$CONTROL_PLIST"

say "注册自动更新 com.netguard.updater（每 6 小时；只装 main 上满 24 小时且 CI 全过的版本，失败自动回滚）"
UPDATER_LABEL=com.netguard.updater
UPDATER_PLIST=/Library/LaunchDaemons/$UPDATER_LABEL.plist
install -o root -g wheel -m 644 "$SRC/launchd/$UPDATER_LABEL.plist" "$UPDATER_PLIST"
plutil -lint "$UPDATER_PLIST" >/dev/null
if [ -n "${NETGUARD_FROM_UPDATER:-}" ] && launchctl print "system/$UPDATER_LABEL" >/dev/null 2>&1; then
    : # started by the updater itself: re-registering would kill it mid-install
else
    launchctl bootout "system/$UPDATER_LABEL" 2>/dev/null || true
    launchctl bootstrap system "$UPDATER_PLIST"
fi
if [ ! -f "$ROOT/update-policy.json" ]; then
    printf '{"enabled": true, "repo": "fenghualu-bb/netguard", "branch": "main", "soak_hours": 24, "claudeguard": true}\n' > "$ROOT/update-policy.json"
    chown root:wheel "$ROOT/update-policy.json"; chmod 644 "$ROOT/update-policy.json"
fi

say "安装紧急恢复入口：$RECOVER_CMD"
install -o root -g wheel -m 755 "$SRC/scripts/recover.command" "$RECOVER_CMD"

# bootout returns before the old agent is gone; a bootstrap issued meanwhile fails ("Input/output
# error"). Wait for it to leave, retry, then confirm the menu app is really running.
start_menu_agent() {
    local target="gui/$USER_UID/$AGENT_LABEL" i
    launchctl bootout "$target" 2>/dev/null || true
    for i in $(seq 1 50); do
        launchctl print "$target" >/dev/null 2>&1 || break
        sleep 0.1
    done
    for i in 1 2 3 4 5; do
        if launchctl bootstrap "gui/$USER_UID" "$AGENT" 2>/dev/null; then break; fi
        if launchctl print "$target" >/dev/null 2>&1; then
            launchctl kickstart -k "$target" 2>/dev/null && break
        fi
        sleep 1
    done
    for i in $(seq 1 30); do
        launchctl print "$target" 2>/dev/null | grep -q "state = running" && return 0
        sleep 0.2
    done
    return 1
}

# Every running copy of the menu app must go before the bundle is replaced: the launchd one, and
# any the user opened from Finder (bootout does not touch those, and they would keep running the
# old binary next to the new one: two menu bar icons). bootout first so launchd does not restart it.
stop_menu_app() {
    local target="gui/$USER_UID/$AGENT_LABEL" i
    launchctl bootout "$target" 2>/dev/null || true
    for i in $(seq 1 50); do
        launchctl print "$target" >/dev/null 2>&1 || break
        sleep 0.1
    done
    pkill -TERM -f "^$APP/Contents/MacOS/NetGuard\$" 2>/dev/null || true
    for i in $(seq 1 30); do
        pgrep -f "^$APP/Contents/MacOS/NetGuard\$" >/dev/null 2>&1 || return 0
        sleep 0.1
    done
    pkill -KILL -f "^$APP/Contents/MacOS/NetGuard\$" 2>/dev/null || true
}

if [ "$BUILD_APP" -eq 1 ]; then
    if [ "$CI_MODE" -eq 0 ]; then stop_menu_app; fi
    if [ -e "$APP" ]; then mv "$APP" "$BUILD/prior.app"; fi
    if ! mv "$STAGED" "$APP"; then
        if [ -d "$BUILD/prior.app" ]; then mv "$BUILD/prior.app" "$APP"; fi
        die "界面安装失败，请核对上次备份"
    fi
    AGENT="$USER_HOME/Library/LaunchAgents/$AGENT_LABEL.plist"
    install -d -o "$USER_NAME" -m 755 "$USER_HOME/Library/LaunchAgents"
    install -o "$USER_NAME" -m 644 "$SRC/launchd/$AGENT_LABEL.plist" "$AGENT"
    if [ "$CI_MODE" -eq 0 ]; then
        start_menu_agent || warn "菜单栏程序未能自动启动；可以在“应用程序”里打开 NetGuard（下次登录也会自动启动）。"
    fi
fi

say "等待后台写出第一份状态"
for _ in $(seq 1 40); do
    if [ -f "$ROOT/status.json" ] && [ "$(( $(date +%s) - $(stat -f %m "$ROOT/status.json") ))" -lt 30 ]; then
        break
    fi
    sleep 1
done
if [ -f "$ROOT/status.json" ]; then
    "$ROOT/bin/netguard" status || true
else
    warn "后台 40 秒内没有写出状态。查看：sudo tail -n 50 $ROOT/daemon.err.log"
fi

if grep -q '"killswitch": true' "$ROOT/state.json" 2>/dev/null; then
    cat <<EOF

安装完成。断网保护保持开启（更新不改动断网规则）。建议运行完整自检：
  sudo $ROOT/bin/netguard verify
断网急救（不需要网络）：双击“应用程序”里的“NetGuard 紧急恢复”，
或运行 sudo $ROOT/bin/netguard-recover
EOF
    exit 0
fi

cat <<EOF

安装完成。断网保护尚未开启（与 Windows 版一致，安装不会自动开启）。
下一步（每条都在“终端”里由你本人运行，会要求输入登录密码）：
  1) 确认白名单：   sudo $ROOT/bin/netguard whitelist list
     为空就导入/添加：sudo $ROOT/bin/netguard whitelist import-claudeguard
                     sudo $ROOT/bin/netguard whitelist add <你的节点出口 IP>
  2) 开启断网保护： sudo $ROOT/bin/netguard enable
     （先预检；加载规则后自检 DNS、代理出口和直连拦截，任何一项失败都会自动恢复）
  3) 完整自检：     sudo $ROOT/bin/netguard verify
断网急救（不需要网络）：双击“应用程序”里的“NetGuard 紧急恢复”，
或运行 sudo $ROOT/bin/netguard-recover
EOF
