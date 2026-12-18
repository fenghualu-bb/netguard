// Compile with NETGUARD_UI_TESTS. Never launches the menu, connects to the daemon, or runs a command.
import Foundation

@main
struct StatusTests {
    static func main() throws {
        let model = Model(monitor: false)
        let now = Date().timeIntervalSince1970
        let check: [String: Any] = ["enabled": true, "lockdown": false, "last_check": now,
                                    "last_verified": now, "last_findings": [String]()]
        let valid: [String: Any] = [
            "version": "test", "phase": "protected", "verification_ttl": 30, "updated_at": now,
            "wanted_killswitch": true, "killswitch_complete": true, "guard": check,
            "claude_block": false, "require_claudeguard": false,
            "observations": ["egress_checked": false, "egress_ok": false, "claude_egress_ok": true]
        ]
        func expect(_ overall: Overall, _ changes: [String: Any] = [:], guardChanges: [String: Any] = [:]) throws {
            var fields = valid.merging(changes) { _, new in new }
            fields["guard"] = check.merging(guardChanges) { _, new in new }
            let data = try JSONSerialization.data(withJSONObject: fields)
            model.status = try JSONDecoder().decode(NGStatus.self, from: data)
            precondition(model.overall == overall, "expected \(overall), saw \(model.overall)")
            precondition(model.canLaunchClaude == (overall == .ok && model.status?.claude?.main_running != true))
            if overall != .ok {
                precondition(!model.headline.contains("当前检查通过"))
                precondition(!model.summaryTitle.contains("当前检查通过"))
            }
        }
        try expect(.ok)
        try expect(.ok, ["claude": ["main_running": true]])
        try expect(.ok, ["claude": ["main_running": false]])
        model.busy = true
        precondition(!model.canLaunchClaude)
        model.busy = false
        precondition(model.status?.verificationFresh(at: now + 29) == true)
        precondition(model.status?.verificationFresh(at: now + 30) == false)
        for field in ["last_check", "last_verified"] {
            try expect(.stale, guardChanges: [field: now - 31])
            try expect(.stale, guardChanges: [field: now + 60])
            try expect(.stale, guardChanges: [field: NSNull()])
        }
        try expect(.stale, ["updated_at": now - 31])
        try expect(.bad, ["phase": "degraded"])
        try expect(.warn, ["phase": "initializing"])
        try expect(.warn, ["phase": "unverified"])
        try expect(.warn, ["phase": NSNull()])
        try expect(.bad, guardChanges: ["check_error": "后台核验失败"])
        try expect(.bad, ["killswitch_complete": false])
        try expect(.off, ["phase": "off", "wanted_killswitch": false])
        try expect(.bad, ["phase": "isolated", "claude_block": true], guardChanges: ["lockdown": true])
        try expect(.stale, ["phase": "isolated", "claude_block": true, "updated_at": now - 31])
        try expect(.warn, guardChanges: ["enabled": NSNull()])
        try expect(.warn, guardChanges: ["lockdown": NSNull()])
        let history: [[String: Any]] = [
            ["at": now - 15, "ms": 720, "attempts": 1, "timeouts": 0, "outcome": "matched"],
            ["at": now - 10, "ms": 2825, "attempts": 2, "timeouts": 1, "outcome": "confirmed"],
            ["at": now - 5, "ms": 3950, "attempts": 2, "timeouts": 2, "outcome": "unverified"]
        ]
        let recovered: [String: Any] = ["proxy_up": true, "egress_checked": false,
                                       "claude_egress": "203.0.113.8", "claude_egress_ok": true]
        let isolated: [String: Any] = ["phase": "isolated", "claude_block": true, "observations": recovered,
                                      "quick_checks": history]
        let timeout: [String: Any] = ["lockdown": true, "reason_codes": ["unverified"],
                                     "reasons": ["快速核验超时"], "last_verified": 0]
        try expect(.bad, isolated, guardChanges: timeout)
        precondition(model.lockCause == .timeout && model.badge == "预防性锁定")
        precondition(model.resolution.contains("仍在隔离") && model.exitVerdict.tone == .neutral)
        precondition(!model.exitVerdict.text.contains("不在白名单"))
        precondition(model.status?.quick_checks?.map(\.label) == ["出口匹配", "波动后确认", "两次超时"])
        try expect(.bad, isolated, guardChanges: ["lockdown": true, "reason_codes": ["unverified"]])
        precondition(model.lockCause == .missing && !model.summaryTitle.contains("超时"))
        try expect(.bad, isolated, guardChanges: ["lockdown": true, "reason_codes": ["unverified","egress_claude"]])
        precondition(model.lockCause == .wrongExit && !model.canLaunchClaude)
        try expect(.bad, ["phase": "degraded", "quick_checks": history], guardChanges: timeout)
        precondition(model.exitVerdict.tone == .neutral && !model.resolution.contains("已匹配"))
        try expect(.stale, ["phase": "isolated", "updated_at": now - 31, "quick_checks": history], guardChanges: timeout)
        precondition(model.lockCause == nil && model.exitVerdict.tone == .neutral)
        try expect(.ok, ["observations": recovered, "quick_checks": [history[1]]])
        precondition(model.lockCause == nil && model.exitVerdict.tone == .ok)
        try expect(.warn, ["phase": "unverified", "quick_checks": [history[1]]])
        precondition(!model.canLaunchClaude)
        let event = NGEvent(type: "trigger", reasons: [NGReason(code: "unverified", text: "超时")])
        precondition(event.category == "出口核验超时")
        precondition(NGEvent(type: "release").category == nil)

        // Installed builds can share a version number while update channels point elsewhere.
        let local = String(repeating: "a", count: 40)
        let previous = String(repeating: "b", count: 40)
        let branch = "test/fixture"
        var update: [String: Any] = ["enabled": false, "branch": branch, "installed": previous,
                                     "last_check": now, "soak_hours": 12,
                                     "last": ["netguard": ["action": "current", "note": "已是最新", "commit": previous]]]
        func showUpdate(_ metadata: [String: Any], commit: String? = local) throws {
            var fields: [String: Any] = ["update": metadata]
            if let commit { fields["source"] = ["commit": commit] }
            try expect(.ok, fields)
        }
        try showUpdate(update)
        precondition(model.status?.versionLabel == "test · aaaaaaa")
        precondition(model.updateText.contains(branch) && !model.updateText.contains("已是最新"))
        precondition(model.updateText.contains("已关闭") && model.manualUpdatePrompt?.contains("手动") == true)
        precondition(model.manualUpdatePrompt?.contains(branch) == true && !model.updateText.contains("main"))
        try showUpdate(update, commit: nil)
        precondition(model.status?.versionLabel == "test · bbbbbbb")
        update["installed"] = local
        update["enabled"] = true
        update["last"] = ["netguard": ["action": "hold", "note": "分支尚未包含当前版本"]]
        try showUpdate(update)
        precondition(model.updateText.contains("暂缓安装") && model.updateText.contains("分支尚未包含当前版本"))
        precondition(model.updateText.contains("12 小时") && model.manualUpdatePrompt?.contains("来源") == true)
        update["last"] = ["netguard": ["action": "error", "note": "无法读取来源"]]
        try showUpdate(update)
        precondition(model.updateText.contains("更新检查出错") && model.updateText.contains("无法读取来源"))
        update["policy_error"] = "无法读取策略"
        try showUpdate(update)
        precondition(model.manualUpdatePrompt == nil && model.updateText.contains("无法读取策略"))
        try showUpdate(["branch": branch])
        precondition(model.manualUpdatePrompt == nil && model.status?.update?.policyKnown == false)
        try showUpdate(["installed": previous, "enabled": true], commit: nil)
        precondition(model.status?.localCommit == nil && model.manualUpdatePrompt == nil)
        try showUpdate([:], commit: "unknown")
        precondition(model.status?.localCommit == nil && !model.updateText.contains("已开启"))
        let failed = NGUpdateLast.parse(#"execution error: {"netguard":{"action":"install","ok":false,"note":"回滚未确认"}} (1)"#)
        precondition(failed?.netguard?.title == "安装失败" && failed?.details().contains("回滚未确认") == true)
        precondition(failed?.warning == true)
        let installed = NGUpdateLast.parse(#"{"netguard":{"action":"install","ok":true}}"#)
        precondition(installed?.netguard?.title == "已安装更新" && installed?.warning == false)
        let mixed = NGUpdateLast.parse(#"{"netguard":{"action":"current"},"claudeguard":{"action":"failed","note":"安装失败"}}"#)
        precondition(mixed?.warning == true && mixed?.details().contains("ClaudeGuard") == true)
        precondition(NGUpdateLast.parse("已取消") == nil)
        print("Swift status checks passed")
    }
}
