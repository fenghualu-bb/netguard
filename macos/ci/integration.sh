#!/bin/bash
# Real-pf integration test. Runs ONLY on disposable GitHub Actions macOS runners:
#   sudo -E bash macos/ci/integration.sh
# It installs NetGuard, loads the kill-switch rules into the real kernel, probes what
# is blocked and what passes, exercises rollback / boot re-apply / recovery / uninstall,
# and proves that /etc/pf.conf, /etc/hosts and the main pf ruleset are unchanged.
set -u
if [ "${GITHUB_ACTIONS:-}" != "true" ] || [ "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ] ||
   [ "${RUNNER_OS:-}" != "macOS" ] || [ -z "${GITHUB_RUN_ID:-}" ] || [ -e /Library/NetGuard ]; then
    echo "integration.sh 只在 GitHub Actions 的一次性 macOS 虚拟机上运行，不要在自己的 Mac 上运行。"
    exit 2
fi
[ "$(id -u)" = "0" ] || { echo "需要 sudo"; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
MACOS="$(dirname "$HERE")"
RUNNER="${SUDO_USER:?run with sudo from the runner account}"
ANCHOR='com.apple/zz.NetGuard'
ROOT=/Library/NetGuard
WORK=/tmp/ngci
PASS=0; FAIL=0; WARN=0; MATRIX_TOKEN=""

ok()   { PASS=$((PASS + 1)); echo "  PASS  $*"; }
bad()  { FAIL=$((FAIL + 1)); echo "  FAIL  $*"; echo "::error::$*"; }
warn() { WARN=$((WARN + 1)); echo "  WARN  $*"; echo "::warning::$*"; }
check() { local desc="$1"; shift; if "$@"; then ok "$desc"; else bad "$desc"; fi; }
section() { echo; echo "=== $* ==="; }

cleanup() {
    /sbin/pfctl -a "$ANCHOR" -F rules >/dev/null 2>&1
    [ -n "$MATRIX_TOKEN" ] && /sbin/pfctl -X "$MATRIX_TOKEN" >/dev/null 2>&1
    local t
    t=$(cat "$ROOT/pf-token" 2>/dev/null) && [ -n "$t" ] && /sbin/pfctl -X "$t" >/dev/null 2>&1
    /sbin/ifconfig lo0 -alias 198.18.0.1 >/dev/null 2>&1
    return 0
}
trap cleanup EXIT

net_ok() { curl -fsS -o /dev/null --retry 1 -m 15 https://www.apple.com/; }
anchor_empty() { [ -z "$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null)" ]; }
anchor_loaded() { /sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q ng_block_all; }
token_live() {
    local t; t=$(cat "$ROOT/pf-token" 2>/dev/null)
    [ -n "$t" ] && /sbin/pfctl -s References 2>/dev/null | awk -v t="$t" '$1 ~ /^[0-9]+$/ { for (i = 2; i <= NF; i++) if ($i == t) f = 1 } END { exit !f }'
}
state_has() { grep -q "$1" "$ROOT/state.json" 2>/dev/null; }
py() { "$(cat "$ROOT/python-path")" -I -B -c "import sys; sys.path.insert(0, '$ROOT/lib'); $1"; }

labels() { /sbin/pfctl -a "$ANCHOR" -s labels 2>/dev/null | awk '{ p[$1] += $3 } END { for (k in p) print k, p[k] }' | sort; }
delta() {  # delta <before> <after> <label>
    local b a
    b=$(printf '%s\n' "$1" | awk -v l="$3" '$1 == l { print $2 }'); a=$(printf '%s\n' "$2" | awk -v l="$3" '$1 == l { print $2 }')
    echo $(( ${a:-0} - ${b:-0} ))
}

# ------------------------------------------------------------------------------
section "0. 基线"
PF_CONF_BEFORE=$(shasum -a 256 /etc/pf.conf | cut -d' ' -f1)
HOSTS_BEFORE=$(shasum -a 256 /etc/hosts | cut -d' ' -f1)
MAIN_BEFORE=$(/sbin/pfctl -sr 2>/dev/null)
PFSTATUS_BEFORE=$(/sbin/pfctl -s info 2>/dev/null | awk '/^Status:/ { print $2 }')
echo "pf 状态：${PFSTATUS_BEFORE}；macOS $(sw_vers -productVersion) $(uname -m)；runner=$RUNNER gid=$(id -g "$RUNNER")"
echo "主规则集："; printf '%s\n' "$MAIN_BEFORE" | sed 's/^/    /'
check "安装前网络可用" net_ok
if [ "${GITHUB_EVENT_NAME:-}" = push ] && [ "${GITHUB_REPOSITORY:-}" = fenghualu-bb/netguard ] &&
   [ "${GITHUB_REF:-}" = refs/heads/codex/single-egress-independent-20261222 ]; then
    check "真实路由通知在双出口检查中撤销旧连接，恢复只接受新连接" /usr/bin/python3 -IB "$HERE/route_approval.py"
    check "测试接口关闭后普通网络仍可用" net_ok
    # Enrolled release, PF cleanup, ordinary HTTPS and file hashes are
    # mandatory in the preceding, independently timed step on this guest.
fi

# ------------------------------------------------------------------------------
section "1. 安装"
if bash "$MACOS/install.sh" --ci; then ok "install.sh 成功"; else bad "install.sh 失败"; fi
check "后台已注册" launchctl print system/com.netguard.daemon
check "独立高级监测已注册" launchctl print system/com.netguard.strict
check "自动更新已注册（不在加载时运行）" launchctl print system/com.netguard.updater
check "自动更新策略已生成" test -f /Library/NetGuard/update-policy.json
check "普通用户能看自动更新状态" sudo -u "$RUNNER" /Library/NetGuard/bin/netguard update status
check "旧的界面更新器已移除" test ! -e /Library/NetGuard/bin/netguard-gui-update
sleep 3
check "status.json 已生成" test -f "$ROOT/status.json"
check "NetGuard.app 已编译" test -x /Applications/NetGuard.app/Contents/MacOS/NetGuard
check "默认安装不部署应用过滤器" test ! -e "/Applications/NetGuard FlowGuard.app"
check "默认菜单栏应用没有内嵌系统扩展" test ! -e "/Applications/NetGuard.app/Contents/Library/SystemExtensions"
check "紧急恢复入口存在" test -x "/Applications/NetGuard 紧急恢复.command"
check "安装没有加载任何断网规则" anchor_empty
check "安装后网络可用" net_ok
check "代码目录 root 所有、他人不可写" bash -c "[ \"\$(stat -f '%Su %Sp' $ROOT/lib/netguard/service.py)\" = 'root -rw-r--r--' ]"
check "普通用户能读 status" sudo -u "$RUNNER" /Library/NetGuard/bin/netguard status
# Read-only preflight works for a non-admin. A negative admission is expected.
preflight_refused() {
    local out rc
    out=$(sudo -u "$RUNNER" "$ROOT/bin/netguard" preflight --json); rc=$?
    [ "$rc" = 1 ] && echo "$out" | /usr/bin/python3 -IB -c '
import json,sys
s=json.load(sys.stdin)
assert s["can_activate"] is False and s["matched"] is False
assert s["code"] in ("unavailable","no_target","unconfirmed","isolated")
assert not any(k in s for k in ("observations","target","whitelist","guard"))'
}
check "无权限只读预检拒绝激活" preflight_refused
check "只读预检不添加规则" anchor_empty
check "只读预检不写入接管标记" test ! -e "$ROOT/strict.required"
for target in desktop code; do
    out=$(sudo -u "$RUNNER" "$ROOT/bin/netguard" launch "$target" 2>&1); rc=$?
    if [ "$rc" -eq 2 ] && [[ "$out" == *"NetGuard 拒绝放行"* ]]; then
        ok "未开启保护时拒绝启动 $target"
    else
        bad "未开启保护时未明确拒绝启动 $target"
    fi
done
check "两次启动被拒后未加载断网规则" anchor_empty
check "拒绝启动未影响其他程序上网" net_ok
echo "  -- 模拟旧版（v1）配置：block_lan_dns=false 且没有 config_version"
py "
import json
d = json.load(open('$ROOT/config.json'))
d.pop('config_version', None); d['block_lan_dns'] = False
json.dump(d, open('$ROOT/config.json', 'w'))"
echo "  -- 以管理员密码框方式（无 SUDO_USER）再次运行安装＝升级路径"
if env -u SUDO_USER bash "$MACOS/install.sh" --ci --preserve-local >/tmp/ngci-reinstall.log 2>&1; then ok "无 SUDO_USER 时安装/升级成功"; else bad "无 SUDO_USER 时安装失败"; tail -n 20 /tmp/ngci-reinstall.log; fi
check "升级后保留备份" bash -c "ls -d $ROOT/backup-* >/dev/null 2>&1"
check "旧版配置已迁移为 block_lan_dns=auto" grep -q '"block_lan_dns": "auto"' "$ROOT/config.json"
check "迁移前的配置已备份" test -f "$ROOT/config.json.bak-v1"
check "开机脚本不再把 pfctl 提示写进日志" bash -c "! grep -q 'could result in flushing' $ROOT/netguard.log"
check "升级没有加载断网规则" anchor_empty
check "菜单栏 LaunchAgent 属于桌面用户" bash -c "[ \"\$(stat -f %Su /Users/$RUNNER/Library/LaunchAgents/com.netguard.menu.plist)\" = '$RUNNER' ]"

# ------------------------------------------------------------------------------
section "2. 没有 FlClash 时必须拒绝开启（防止断网的关键）"
"$ROOT/bin/netguard" whitelist add 203.0.113.10 >/dev/null
out=$("$ROOT/bin/netguard" enable 2>&1); rc=$?
echo "$out" | sed 's/^/    /'
check "enable 被拒绝" [ "$rc" -ne 0 ]
check "拒绝原因指向 FlClash" grep -q "FlClash" <<<"$out"
check "拒绝后没有规则" anchor_empty
check "拒绝后没有 pf token" test ! -s "$ROOT/pf-token"
check "拒绝后网络可用" net_ok

# ------------------------------------------------------------------------------
section "3. 真实 pf 规则矩阵"
mkdir -p "$WORK"
clang -O -o "$WORK/prober" "$HERE/prober.c" || bad "编译 prober 失败"
chmod 755 "$WORK" "$WORK/prober"
cp "$WORK/prober" "$WORK/prober-core"
chown root:admin "$WORK/prober-core"; chmod 4750 "$WORK/prober-core"   # same as FlClash authorizeCore
GID=$(id -g "$RUNNER")
GW=$(route -n get default 2>/dev/null | awk '/gateway:/ { print $2 }')
IFACE=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2 }')
echo "默认网关：$GW 接口：$IFACE"
MATRIX_TOKEN=$(py "
from netguard import config, pfrules
pf = pfrules.PF()
pf.load(pfrules.render(config.validate({}), 0, $GID))
print(pf.acquire_token(None))")
[ -n "$MATRIX_TOKEN" ] || { bad "未取得测试引用"; exit 1; }
/sbin/pfctl -a "$ANCHOR" -sr | sed 's/^/    /'
check "规则已加载" anchor_loaded
check "pf 已启用" bash -c "/sbin/pfctl -s info | grep -q 'Status: Enabled'"
L0=$(labels); [ -n "$L0" ] || bad "pfctl -s labels 无输出，无法核实拦截原因"

probe_case() {  # probe_case <desc> <expect OK|FAIL> <label-that-must-grow> <runner|core|root> <prober args...>
    local desc="$1" expect="$2" label="$3" who="$4"; shift 4
    local before after res d
    before=$(labels)
    case "$who" in
        runner) res=$(sudo -u "$RUNNER" "$WORK/prober" "$@" 2>&1) ;;
        core)   res=$(sudo -u "$RUNNER" "$WORK/prober-core" "$@" 2>&1) ;;
        root)   res=$("$WORK/prober" "$@" 2>&1) ;;
    esac
    after=$(labels)
    d=$(delta "$before" "$after" "$label")
    echo "    [$who] prober $* -> ${res}；$label +$d"
    case "$res" in
        'FAIL bind '*|'FAIL socket '*) bad "${desc}：探针初始化失败"; return ;;
        OK*|'FAIL '*) ;;
        *) bad "${desc}：探针未返回连接结果"; return ;;
    esac
    if [ "$expect" != "-" ]; then
        case "$res" in
            OK*) [ "$expect" = "OK" ] && ok "${desc}：连接结果 OK" || bad "${desc}：应被拦截却连上了" ;;
            *)   [ "$expect" = "FAIL" ] && ok "${desc}：连接被拦截" || bad "${desc}：应放行却失败（${res}）" ;;
        esac
    fi
    if [ -n "$L0" ]; then
        if [ "$d" -gt 0 ]; then ok "${desc}：命中规则 $label"; else
            if [ "$expect" = "-" ]; then warn "${desc}：未命中 $label"; else bad "${desc}：未命中规则 $label"; fi
        fi
    fi
}

probe_case "普通用户直连公网（模拟 Claude 绕过代理）" FAIL ng_block_all runner 1.1.1.1 443 3000
probe_case "root 后台直连公网（wheel 组，不应放行）" FAIL ng_block_all root 1.1.1.1 443 3000
probe_case "代理内核（setuid root + 用户组）TCP" OK ng_core core 1.1.1.1 443 5000
probe_case "代理内核 UDP（已连接套接字）" - ng_core core -c 1.1.1.1 53
probe_case "代理内核 UDP（未连接套接字 sendto，Hysteria/TUIC 类协议）" - ng_core core -u 1.1.1.1 53
probe_case "代理内核直连 Anthropic 网段（DIRECT 规则泄露）" FAIL ng_anthropic core 160.79.104.10 443 3000
probe_case "回环地址" - ng_loopback runner 127.0.0.1 9 1000
if [ -n "$GW" ]; then
    probe_case "局域网网关" - ng_lan runner "$GW" 80 2000
fi
if /sbin/ifconfig lo0 alias 198.18.0.1/32 2>/dev/null; then
    probe_case "TUN 源地址流量放行（模拟进入 TUN 的流量）" - ng_tun runner -b 198.18.0.1 1.1.1.1 443 1500
    probe_case "未隔离时 TUN 源地址去 Anthropic 放行" - ng_tun runner -b 198.18.0.1 160.79.104.10 443 1500
else
    warn "无法添加 198.18.0.1 别名，跳过 TUN 源地址用例"
fi

echo "  -- 变体：隔离 Claude + 拦截局域网 DNS"
py "
from netguard import config, pfrules
pfrules.PF().load(pfrules.render(config.validate({}), 0, $GID, dns_block=True, isolate=True))"
check "变体规则已加载" anchor_loaded
if /sbin/ifconfig lo0 alias 198.18.0.1/32 2>/dev/null; then
    probe_case "隔离时 TUN 源地址去 Anthropic 也被拦" FAIL ng_anthropic runner -b 198.18.0.1 160.79.104.10 443 1500
    # 1.0.0.1 stands in for a FlClash fake-ip answer of a Claude domain.
    py "
from netguard import pfrules
pfrules.PF().set_claude_table(['1.0.0.1'])"
    check "隔离地址表已写入" bash -c "/sbin/pfctl -a 'com.apple/zz.NetGuard' -t ng_claude -T show | grep -q 1.0.0.1"
    probe_case "隔离时经 TUN 去 Claude 域名的代理地址被拦" FAIL ng_claude runner -b 198.18.0.1 1.0.0.1 443 1500
    probe_case "隔离时经 TUN 去其他地址仍放行" - ng_tun runner -b 198.18.0.1 1.1.1.1 443 1500
    /sbin/ifconfig lo0 -alias 198.18.0.1 2>/dev/null
fi
probe_case "代理内核直连 1.1.1.1 仍放行（变体不影响代理）" OK ng_core core 1.1.1.1 443 5000
if [ -n "$GW" ]; then
    probe_case "局域网 DNS 被拦（dns_block）" - ng_dns runner -c "$GW" 53
fi

echo "  -- 变体：代理断开时允许直连（proxy_down=direct）"
# 1.0.0.1 stands in for one of Claude's asset/CDN addresses in the ng_direct table.
py "
from netguard import config, pfrules
pfrules.PF().load(pfrules.render(config.validate({}), 0, $GID, direct=True, direct_block=['1.0.0.1']))"
check "直连模式规则已加载" bash -c "/sbin/pfctl -a '$ANCHOR' -sr | grep -q 'label \"ng_direct\"'"
check "直连模式没有整机拦截规则" bash -c "! /sbin/pfctl -a '$ANCHOR' -sr | grep -q ng_block_all"
check "拦截表已随规则加载" bash -c "/sbin/pfctl -a '$ANCHOR' -t ng_direct -T show | grep -q 1.0.0.1"
probe_case "直连模式：普通用户直连公网放行（代理断开时浏览器可用）" OK ng_direct runner 1.1.1.1 443 5000
probe_case "直连模式：普通用户直连 Anthropic 网段仍被拦" FAIL ng_anthropic runner 160.79.104.10 443 3000
probe_case "直连模式：root 直连 Anthropic 网段也被拦" FAIL ng_anthropic root 160.79.104.10 443 3000
probe_case "直连模式：直连 Claude 其他地址（拦截表）被拦" FAIL ng_direct_block runner 1.0.0.1 443 3000
if /sbin/ifconfig lo0 alias 198.18.0.1/32 2>/dev/null; then
    probe_case "直连模式：经 TUN 去拦截表地址放行" - ng_direct runner -b 198.18.0.1 1.0.0.1 443 1500
    /sbin/ifconfig lo0 -alias 198.18.0.1 2>/dev/null
fi
py "
from netguard import pfrules
pf = pfrules.PF(); pf.direct_table_add('1.1.1.1')"
probe_case "直连模式：临时加入拦截表的自检地址立即被拦" FAIL ng_direct_block runner 1.1.1.1 443 3000
py "
from netguard import pfrules
pf = pfrules.PF(); pf.direct_table_delete('1.1.1.1')"
probe_case "直连模式：自检地址移除后恢复直连" OK ng_direct runner 1.1.1.1 443 5000
echo "  -- 重新加载不会清空已存在的表，所以内容必须显式设置"
py "
from netguard import pfrules
pf = pfrules.PF(); pf.drop_claude_table(); pf.set_direct_table(['1.0.0.3', '1.0.0.4'])"
check "拦截表内容被精确替换" bash -c "[ \"\$(/sbin/pfctl -a '$ANCHOR' -t ng_direct -T show | tr -d ' ' | sort | tr '\n' ,)\" = '1.0.0.3,1.0.0.4,' ]"
py "
from netguard import pfrules
pfrules.PF().set_direct_table([])"
check "拦截表可被清空" bash -c "[ -z \"\$(/sbin/pfctl -a '$ANCHOR' -t ng_direct -T show)\" ]"
py "
from netguard import config, pfrules
pf = pfrules.PF()
pf.load(pfrules.render(config.validate({}), 0, $GID, isolate=True, direct=True, direct_block=['1.0.0.1']))
pf.set_direct_table(['1.0.0.1'])"
echo "  -- 真实内核回读、旧指纹拒绝、地址表漂移与修复"
check "新状态机正确识别隔离规则、模式冲突和地址表漂移" py "
from netguard import pfrules
pf = pfrules.PF()
pf.set_claude_table(['1.0.0.3'])
fp = pfrules.fingerprint(pf.anchor_rules())
def read(isolated=True):
    return pf.integrity(fp, direct=True, direct_block=['1.0.0.1'], isolate=isolated, addresses=['1.0.0.3'])
assert read()['complete'], read()
assert not read(False)['mode_match']
assert not pf.integrity('stale', direct=True, isolate=True)['complete']
pf.set_claude_table(['1.0.0.4'])
assert not read()['complete'] and not read()['table_match']
pf.set_claude_table(['1.0.0.3'])
assert read()['complete'], read()
"
probe_case "直连模式隔离时：普通应用访问无关地址" OK ng_direct runner 1.1.1.1 443 5000
probe_case "直连模式隔离时：修复后的目标表拦截" FAIL ng_claude runner 1.0.0.3 443 3000
check "直连模式隔离时：普通 HTTPS 访问可用" net_ok
if /sbin/ifconfig lo0 alias 198.18.0.1/32 2>/dev/null; then
    probe_case "直连模式隔离时：经 TUN 去拦截表地址也被拦" FAIL ng_direct_block runner -b 198.18.0.1 1.0.0.1 443 1500
    /sbin/ifconfig lo0 -alias 198.18.0.1 2>/dev/null
fi

echo "  -- 放行身份被其他程序使用的检测（lsof）"
sudo -u "$RUNNER" "$WORK/prober-core" 10.255.255.1 9 8000 >/dev/null 2>&1 &
BG=$!
sleep 1.5
SEEN=$(py "
from netguard import config, probes
print(','.join(probes.Probes(config.validate({})).exemption_users($GID, ['FlClashCore'])))")
echo "    检测到：$SEEN"
check "检测到使用放行身份联网的 prober-core" grep -q "prober-core" <<<"$SEEN"
SEEN2=$(py "
from netguard import config, probes
print(','.join(probes.Probes(config.validate({})).exemption_users($GID, ['prober-core'])))")
check "把它当作代理内核时不再报告" [ -z "$SEEN2" ]
kill "$BG" 2>/dev/null; wait "$BG" 2>/dev/null

echo "  -- 其他锚点的放行规则能否被发现"
FOREIGN_SCAN='from netguard import pfrules; print(len(pfrules.PF().foreign_permits()))'
check "没有外来放行规则时扫描为 0" [ "$(py "$FOREIGN_SCAN")" = "0" ]
echo 'pass out quick all' | /sbin/pfctl -a com.apple/100.NGTestBypass -f - 2>/dev/null
check "排在 NetGuard 前的 quick 放行被发现" [ "$(py "$FOREIGN_SCAN")" = "1" ]
/sbin/pfctl -a com.apple/100.NGTestBypass -F rules >/dev/null 2>&1
check "测试锚点清理后扫描回到 0" [ "$(py "$FOREIGN_SCAN")" = "0" ]

echo "  -- 高级防护：真实 utun、物理入口范围、旧连接撤销与失效封锁"
check "单出口高级防护真实 PF 矩阵" "$(cat "$ROOT/python-path")" -IB "$HERE/strict_pf.py" "$GID"

/sbin/pfctl -a "$ANCHOR" -F rules >/dev/null 2>&1
/sbin/pfctl -X "$MATRIX_TOKEN" >/dev/null 2>&1; MATRIX_TOKEN=""
check "矩阵清理后规则为空" anchor_empty
check "矩阵清理后网络可用" net_ok
check "单出口开启、续期、暂停到期与恢复使用真实 PF（模拟出口）" "$(cat "$ROOT/python-path")" -IB "$HERE/strict_lifecycle.py"
check "高级防护测试回收后规则为空" anchor_empty
check "高级防护测试回收后网络可用" net_ok

# ------------------------------------------------------------------------------
section "4. enable 中途死掉：后台自动回滚"
# Exercise the real enable transaction, including its StateLock. Hand-writing a
# pending change without the lock races the daemon's own state commit. Only the
# preflight inputs are fixtures. Crash after the real rules have been read back.
py "
import os
from netguard import service
s = service.Service()
assert not s.read_state()['killswitch'] and not s.read_state()['pending']
s.probes.tun_interface = s.probes.route_interface = lambda: 'utun99'
s.probes.tun_binding = lambda name: 'fixture-tun-99' if name == 'utun99' else None
s.preflight = lambda: ($GID, 'utun99', 'fixture-tun-99', s.inspector().identity(), s.read_state()['claude_block'])
s.probes.tun_addresses = lambda domains: []
def interrupt(*args, **kwargs):
    st = s.read_state()
    assert st['killswitch'] and st['pending']['prev']['killswitch'] is False
    assert 'ng_block_all' in s.pf.anchor_rules() and s.token_live()
    print('已确认开启事务尚未提交，规则和引用已在位，现在中断进程', flush=True)
    os._exit(73)
s.post_check = interrupt
s.enable()
"; rc=$?
check "真实开启事务在规则加载、核验引用后中断" [ "$rc" -eq 73 ]
for _ in $(seq 1 30); do
    anchor_empty && ! state_has '"killswitch": true' && grep -q '"type": "rollback"' "$ROOT/events.jsonl" && break
    sleep 1
done
check "后台已回滚：规则为空" anchor_empty
check "后台已回滚：killswitch=false" bash -c "! grep -q '\"killswitch\": true' $ROOT/state.json"
check "后台已回滚：token 已释放" test ! -s "$ROOT/pf-token"
check "后台已回滚：待处理事务已清除且没有放行授权" py "
import json
st = json.load(open('$ROOT/state.json'))
assert st['pending'] is None and st['killswitch'] is False and st['flow_grant'] is None"
check "保护记录有 rollback" grep -q '"type": "rollback"' "$ROOT/events.jsonl"
check "回滚后网络可用" net_ok

# ------------------------------------------------------------------------------
section "5. 重启后在 Python 之前重新加载规则（netguard-boot）"
check "模拟重启后规则为空" py "
from netguard import service, util
s = service.Service()
with util.StateLock():
    st = s.read_state()
    st.update({'killswitch': True, 'core_gid': $GID, 'pending': None})
    st['rules_fp'] = s.apply_rules($GID, st)
    s.write_state(st)
    s.pf.flush()
    s.pf.release_token(s.read_token())
    assert not s.pf.anchor_rules().strip() and not s.token_live()
    print('已模拟重启，内核中的规则和引用已清除，磁盘状态保留')"
launchctl kickstart -k system/com.netguard.daemon
for _ in $(seq 1 15); do anchor_loaded && break; sleep 1; done
check "后台启动后规则已恢复" anchor_loaded
check "后台启动后 pf 引用有效" token_live
check "规则生效时绑定 $IFACE 直连被拦截" bash -c "! curl -s -o /dev/null -m 5 --interface ${IFACE:-en0} https://1.1.1.1/"
check "规则生效时普通用户直连被拦截" bash -c "! sudo -u $RUNNER curl -s -o /dev/null -m 5 https://1.1.1.1/"

section "5b. 主进程离线时，独立 LaunchDaemon 必须在暂停到期后阻断"
watch_owner() {
    # Query as the ordinary desktop user. Only launchd can supply the
    # expected current service PID. Never print a stamp or a status file.
    local pid
    pid=$(launchctl print system/com.netguard.daemon 2>/dev/null | awk '$1=="pid" && $2=="=" {print $3;exit}')
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
    sudo -u "$RUNNER" "$(cat "$ROOT/python-path")" -IB -c "
import sys
sys.path.insert(0, '$ROOT/lib')
from netguard import watch_lease
stamp = watch_lease.holder('$ROOT', 0)
assert stamp and stamp.split(':')[0] == '$pid'"
}
watch_gone() {
    py "
import os, time
from netguard import watch_lease
for i in range(30):
    if watch_lease.holder('$ROOT', 0) is None:
        break
    time.sleep(0.1)
assert os.path.isfile('$ROOT/watch.lease') and watch_lease.holder('$ROOT', 0) is None"
}
check "普通用户能从内核核对当前主进程持锁" watch_owner
check "仅移除虚拟机内主进程，保留独立监测" launchctl bootout system/com.netguard.daemon
check "主进程退出后旧文件仍在但持锁者消失" watch_gone
check "建立还剩约十二秒的暂停记录（合成时间戳）" py "
import time
from netguard import state, strict, util
with util.StateLock():
    st, gd = state.read()
    assert st['killswitch'] and st['core_gid'] == $GID
    st['strict'] = strict._record('paused', time.time())
    elapsed = strict.PAUSE - 12
    st['strict']['since'] -= elapsed
    st['strict']['mono'] -= elapsed
    state.commit(st, gd)
    util.write_text(strict.path('required'), '1', mode=0o600)"
# Use two actual interpreter launches. A process-relative clock used to make
# the watchdog close immediately, which an eventual-block-only check missed.
# Leave time for the second interpreter and pfctl to start on a busy VM.
# Check again inside the final second without starting another subprocess.
sleep 7
check "相隔七秒的新进程确认监测心跳已更新、暂停未提前结束且基础规则仍在" py "
import os, time
from netguard import pfrules, state, strict
st, _ = state.read()
rec = st['strict']
now = time.time()
assert rec['mode'] == 'paused', 'closed before the cross-process observation'
expires = rec['since'] + strict.PAUSE
assert 0 < expires - now <= 5, 'invalid cross-process sample time'
assert strict.mode(st) == 'paused' and strict.current(rec, now)
beat = os.stat(strict.path('heartbeat')).st_mtime
assert beat > expires - 12 and strict.alive(time.time())
rules = pfrules.PF().anchor_rules()
assert 'ng_block_all' in rules and 'ng_strict_' not in rules
time.sleep(max(0, expires - time.time() - .9))
latest, _ = state.read()
remaining = expires - time.time()
assert 0 < remaining <= 1, 'guest missed the final-second observation'
assert latest['strict'] == rec and strict.mode(latest) == 'paused'
assert strict.current(rec, time.time()) and strict.alive(time.time())
print('PASS independent monitor still paused in final second, %.3fs left' % remaining)
time.sleep(max(0, expires - time.time()))
limit = time.monotonic() + 10
after, _ = state.read()
while strict.mode(after) == 'paused' and time.monotonic() < limit:
    time.sleep(.05)
    after, _ = state.read()
assert strict.mode(after) == after['strict']['mode'] == 'blocked'
assert after['strict']['since'] >= expires, 'early closure before wall deadline'
assert after['strict']['mono'] >= rec['mono'] + strict.PAUSE, 'early closure before monotonic deadline'
print('PASS both deadlines elapsed before lockdown, %.3fs after wall expiry' % (after['strict']['since'] - expires))"
strict_closed() { /sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q ng_strict_closed; }
for _ in $(seq 1 40); do strict_closed && break; sleep 0.25; done
check "主进程不在时独立监测实际加载阻断" strict_closed
check "独立监测留下手动锁和空授权" py "
from netguard import state, strict
st, gd, grant = state.read_with_grant()
assert strict.mode(st) == 'blocked' and gd['manual_required'] and gd['lockdown'] and not grant"
check "重启主进程" launchctl bootstrap system /Library/LaunchDaemons/com.netguard.daemon.plist
sleep 2
check "普通用户核对新主进程持锁" watch_owner
check "早期启动脚本没有恢复旧放行" strict_closed
check "无确认不能使用紧急恢复" bash -c "! $ROOT/bin/netguard-recover </dev/null"
check "拒绝恢复后防护仍然在位" strict_closed

section "6. 紧急恢复脚本（不需要网络、不依赖 Python）"
# Explicit fixture consent inside this disposable guest only.
printf 'RECOVER\n' | /Library/NetGuard/bin/netguard-recover
check "恢复后规则为空" anchor_empty
check "恢复后 killswitch=false" bash -c "grep -q '\"killswitch\": false' $ROOT/state.json"
check "恢复后后台重新运行" launchctl print system/com.netguard.daemon
sleep 12
check "恢复后后台不再加载规则" anchor_empty
check "恢复后网络可用" net_ok

# ------------------------------------------------------------------------------
section "6b. 隔离速度（独立线程 + 强制结束）"
cp /bin/sleep "$WORK/claude"; chmod 755 "$WORK/claude"
"$ROOT/bin/netguard" isolate
sleep 1
# Enter the runner account once. Measure the actual target (including spawn)
# instead of sudo's startup, accounting and teardown. A quick failed exec or
# normal process exit is not a successful isolation.
TIMES=$(sudo -u "$RUNNER" "$(cat "$ROOT/python-path")" -IB - "$WORK/claude" <<'PY'
import os, signal, subprocess, sys, time
assert os.geteuid() != 0
times = []
for _ in range(3):
    t0 = time.monotonic()
    p = subprocess.Popen([sys.argv[1], "30"])
    try:
        result = p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        raise
    elapsed = time.monotonic() - t0
    assert result == -signal.SIGKILL, "expected SIGKILL, got %d" % result
    times.append(elapsed)
    time.sleep(0.5)
print(" ".join(str(t) for t in times))
PY
); rc=$?
check "三个目标均由 SIGKILL 结束" [ "$rc" -eq 0 ]
echo "    三次启动到被结束的时间（秒）：$TIMES"
check "完成三次独立的模拟 Claude 启动" [ "$(echo "$TIMES" | wc -w | tr -d ' ')" = "3" ]
for t in $TIMES; do
    check "伪 Claude 在 1 秒内被结束（${t} 秒）" python3 -c "import sys; sys.exit(0 if float('$t') < 1.0 else 1)"
done
# The CI exit is not whitelisted (203.0.113.10 is a documentation address), so with the
# guard on NetGuard would rightly re-lock at once. Turn it off to test lifting alone.
"$ROOT/bin/netguard" guard-off >/dev/null
"$ROOT/bin/netguard" disable >/dev/null   # clears the isolation (unisolate needs a whitelisted exit)
check "解除隔离后伪 Claude 不再被结束" bash -c "sudo -u $RUNNER $WORK/claude 2 & p=\$!; sleep 1; kill -0 \$p"

# Exit outside the whitelist: locked on the first sighting (fast exit check every 3 s).
"$ROOT/bin/netguard" guard-on >/dev/null
LOCK_T0=$(date +%s)
for _ in $(seq 1 40); do grep -q '"lockdown": true' "$ROOT/guard.json" && break; sleep 0.5; done
LOCK_DT=$(( $(date +%s) - LOCK_T0 ))
echo "    开启自动防护后 ${LOCK_DT} 秒锁定"
check "出口不在白名单时首次发现即锁定（≤15 秒，原来约 20 秒）" bash -c "grep -q '\"lockdown\": true' $ROOT/guard.json && [ $LOCK_DT -le 15 ]"
check "锁定没有经过“等待确认”" bash -c "! tail -n 3 $ROOT/events.jsonl | grep -q '\"type\": \"suspect\"'"
check "真实后台锁定同时撤销扩展放行" py "
import json
state = json.load(open('$ROOT/state.json'))
assert state['claude_block'] and state['guard']['lockdown'] and state['flow_grant'] is None"

section "7. 卸载"
bash "$ROOT/uninstall.sh" --purge
check "卸载后没有规则" anchor_empty
check "卸载后没有文件" test ! -e "$ROOT"
check "卸载后没有 LaunchDaemon" test ! -e /Library/LaunchDaemons/com.netguard.daemon.plist
check "卸载后没有高级监测" test ! -e /Library/LaunchDaemons/com.netguard.strict.plist
check "高级监测进程不再注册" bash -c "! launchctl print system/com.netguard.strict >/dev/null 2>&1"
check "卸载后没有自动更新 LaunchDaemon" test ! -e /Library/LaunchDaemons/com.netguard.updater.plist
check "卸载后没有 App" test ! -e /Applications/NetGuard.app

section "8. 全局不变量"
check "/etc/pf.conf 未改动" [ "$(shasum -a 256 /etc/pf.conf | cut -d' ' -f1)" = "$PF_CONF_BEFORE" ]
check "/etc/hosts 未改动" [ "$(shasum -a 256 /etc/hosts | cut -d' ' -f1)" = "$HOSTS_BEFORE" ]
check "pf 主规则集未改动" [ "$(/sbin/pfctl -sr 2>/dev/null)" = "$MAIN_BEFORE" ]
check "pf 启用状态恢复为安装前（${PFSTATUS_BEFORE}）" \
    [ "$(/sbin/pfctl -s info 2>/dev/null | awk '/^Status:/ { print $2 }')" = "$PFSTATUS_BEFORE" ]
check "结束时网络可用" net_ok

echo
echo "结果：PASS=$PASS FAIL=$FAIL WARN=$WARN"
[ "$FAIL" -eq 0 ]
