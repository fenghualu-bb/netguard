#!/bin/sh
# 双击运行：NetGuard 紧急恢复。不需要网络，不需要 Codex。
# 安装后位于 /Applications/NetGuard 紧急恢复.command
clear
echo "================ NetGuard 紧急恢复 ================"
echo "若系统日期错误，请先取消并在“日期与时间”中核对本机时区、校准时间。紧急恢复无法修复时钟。"
echo "将关闭高级防护与基础断网保护，并解除 NetGuard 的 Claude 锁定。"
echo "真实 IP 可能暴露。请先退出浏览器和 Claude。若只想暂停高级防护，请关闭此窗口并使用菜单栏的「暂停 15 分钟」。"
echo "不会改动 FlClash、ClaudeGuard、DNS、系统防火墙配置文件。"
echo
echo "请按系统提示用 Touch ID 或管理员密码确认。确认前请核对以上风险。"
if [ -x /Library/NetGuard/bin/netguard-recover ]; then
    /usr/bin/sudo -k -- /Library/NetGuard/bin/netguard-recover
    result=$?
elif [ -e /Library/NetGuard/claude-held.json ] || [ -L /Library/NetGuard/claude-held.json ] ||
        [ -e /Library/NetGuard/claude-held.json.required ] || [ -L /Library/NetGuard/claude-held.json.required ] ||
        [ -s /Library/NetGuard/claude-held.json.lock ] || [ -L /Library/NetGuard/claude-held.json.lock ]; then
    echo "发现暂停的 Claude 会话且恢复脚本缺失，未移除任何规则。"
    result=1
elif [ -e /Library/NetGuard/strict.required ] || [ -L /Library/NetGuard/strict.required ]; then
    echo "高级防护仍在运行且恢复脚本缺失，未移除任何规则。"
    result=1
else
    # NetGuard files are gone but rules might remain: remove only NetGuard's anchor.
    /usr/bin/sudo -k -- /sbin/pfctl -a 'com.apple/zz.NetGuard' -F rules
    result=$?
fi
echo
if [ "$result" -eq 0 ]; then echo "已完成紧急恢复。"; else echo "未完成紧急恢复。"; fi
echo "按回车关闭此窗口。"
read -r _
exit "$result"
