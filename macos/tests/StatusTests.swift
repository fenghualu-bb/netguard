// Compile with NETGUARD_UI_TESTS. Never launches the menu, connects to the daemon, or runs a command.
import Foundation

@main
struct StatusTests {
    private static func checkProcessSamples() {
        let now = 1_700_000_000.0
        func sample(_ data: NGClaude?) -> ProcessSample {
            ProcessSample(data, now: now)
        }
        func expectUnknown(_ data: NGClaude?, stale: Bool = false) {
            let view = sample(data)
            precondition(view.isStale == stale && view.count == nil && view.countText == "—")
            precondition(view.mainRunning == nil && view.rows.isEmpty)
            precondition(view.matching(.all, query: "").isEmpty)
        }
        expectUnknown(nil)
        expectUnknown(NGClaude(main_running: false, count: 0))
        expectUnknown(NGClaude(checked_at: now))
        for stamp in [0.0, -1.0] {
            expectUnknown(NGClaude(count: 0, checked_at: stamp))
        }
        for count in [-1.0, 1.5, Double.greatestFiniteMagnitude] {
            expectUnknown(NGClaude(count: count, checked_at: now))
        }
        expectUnknown(NGClaude(main_running: true, count: 0, checked_at: now))
        let empty = sample(NGClaude(main_running: false, count: 0, processes: [], checked_at: now))
        precondition(empty.count == 0 && empty.countText == "0" && empty.mainRunning == false)
        precondition(!empty.isStale && !empty.isPartial && empty.rows.isEmpty)

        let cli = NGClaudeProc(pid: 3821, name: "claude", role: "cli", origin: "cli",
                               path: "/Users/fixture/.local/bin/claude")
        var onlyCode = NGClaude(count: 1, processes: [cli], checked_at: now - 29)
        precondition(sample(onlyCode).count == 1 && sample(onlyCode).mainRunning == nil)
        onlyCode.main_running = false
        let running = sample(onlyCode)
        precondition(!running.isStale && running.mainRunning == false && running.count == 1)
        precondition(running.matching(.desktop, query: "").isEmpty)
        for stamp in [now - 30, now + 1] {
            onlyCode.checked_at = stamp
            expectUnknown(onlyCode, stale: true)
        }
        expectUnknown(NGClaude(count: 0, processes: [cli], checked_at: now))

        let rows = [
            NGClaudeProc(pid: 50, name: "ShipIt", role: "updater", origin: "desktop"),
            NGClaudeProc(pid: 41, name: "Claude Helper", role: "helper", origin: "desktop"),
            NGClaudeProc(pid: 21, name: "node", role: "descendant", origin: "cli"),
            cli,
            NGClaudeProc(pid: 20, name: "node", role: "descendant", origin: "desktop"),
            NGClaudeProc(pid: 40, name: "Claude Helper", role: "helper", origin: "desktop"),
            NGClaudeProc(pid: 9100, name: "Claude", role: "main", origin: "desktop")
        ]
        let view = sample(NGClaude(main_running: true, count: 7, processes: rows, checked_at: now))
        precondition(view.mainRunning == true && view.countText == "7" && !view.isPartial)
        precondition(view.rows.prefix(2).compactMap(\.pid) == [9100, 3821])
        func pids(_ scope: ProcessScope, _ query: String = "") -> [Double] {
            view.matching(scope, query: query).compactMap(\.pid)
        }
        precondition(pids(.all, "  ") == view.rows.compactMap(\.pid))
        precondition(pids(.desktop).sorted() == [20, 40, 41, 9100])
        precondition(pids(.code) == [3821, 21])
        precondition(pids(.updater) == [50])
        precondition(pids(.all, "  HeLpEr  ") == [40, 41])
        precondition(pids(.code, "noDE") == [21] && pids(.desktop, "node") == [20])
        precondition(pids(.all, "82") == [3821] && pids(.desktop, "82").isEmpty)
        precondition(pids(.all, "fixture").isEmpty)

        // The daemon caps its PID-sorted list at 60. A main process can be outside it.
        let helpers = (1...60).map {
            NGClaudeProc(pid: Double(100 + $0), name: "Claude Helper", role: "helper", origin: "desktop")
        }
        let capped = sample(NGClaude(main_running: true, count: 61, processes: helpers, checked_at: now))
        precondition(capped.isPartial && capped.count == 61 && capped.mainRunning == true)
        precondition(capped.rows.count == 60 && capped.matching(.desktop, query: "160").count == 1)
    }

    static func main() throws {
        checkProcessSamples()
        let model = Model(monitor: false)
        let now = Date().timeIntervalSince1970
        let check: [String: Any] = ["enabled": true, "lockdown": false, "last_check": now,
                                    "last_verified": now, "last_findings": [String]()]
        let proxy: [String: Any] = [
            "checked_at": now, "proxy_up": true, "identity": "core", "tun_binding": "test",
            "tun": "utun5", "route": "utun5", "core": ["running": true, "privileged": true],
            "flclash": ["mode": "global", "client": "FlClash"], "egress_checked": false, "egress_ok": false,
            "claude_egress": "203.0.113.8", "claude_egress_ok": true, "claude_whitelist_entry": "203.0.113.0/24"
        ]
        let integrity: [String: Any] = ["token_live": true, "complete": true, "rules_match": true,
                                        "main_anchor_ref": true, "pf_enabled": true, "rule_count": 8]
        let valid: [String: Any] = [
            "status_version": 2, "flow_authorized": true, "integrity": integrity, "direct": false,
            "version": "test", "phase": "protected", "verification_ttl": 30, "updated_at": now,
            "wanted_killswitch": true, "killswitch_complete": true, "guard": check,
            "claude_block": false, "require_claudeguard": false,
            "whitelist": ["203.0.113.0/24", "2001:db8::1"], "observations": proxy
        ]
        func expect(_ overall: Overall, _ changes: [String: Any] = [:], guardChanges: [String: Any] = [:],
                    launchable: Bool? = nil) throws {
            var fields = valid.merging(changes) { _, new in new }
            fields["guard"] = check.merging(guardChanges) { _, new in new }
            let data = try JSONSerialization.data(withJSONObject: fields)
            model.status = try JSONDecoder().decode(NGStatus.self, from: data)
            precondition(model.overall == overall, "expected \(overall), saw \(model.overall)")
            precondition(model.canLaunchClaude == (launchable ?? (overall == .ok && model.status?.claude?.main_running != true)))
            if overall != .ok {
                precondition(chainNodes(model.status, overall: overall).last?.tone != .ok)
                precondition(!model.headline.contains("当前检查通过"))
                precondition(!model.summaryTitle.contains("当前检查通过"))
            }
        }
        try expect(.ok)
        precondition(model.status?.observations?.matchLabel("203.0.113.0/24") == "claude.ai")
        let dual: [String: Any] = ["egress_checked": true, "egress_ok": true, "egress": "2001:db8:0:0:0:0:0:1",
                                   "ordinary_whitelist_entry": "2001:db8::1"]
        try expect(.ok, ["observations": proxy.merging(dual) { _, new in new }])
        precondition(model.status?.observations?.matchLabel("2001:db8::1") == "普通流量")
        try expect(.warn, ["flow_authorized": false])
        precondition(model.summaryTitle.contains("未授权") && model.exitVerdict.tone != .ok)
        try expect(.warn, ["flow_authorized": NSNull()])
        precondition(model.summaryTitle.contains("尚未收到"))
        try expect(.warn, ["status_version": 1])
        try expect(.warn, ["whitelist": ["203.0.113.10"]])
        try expect(.warn, ["observations": proxy.merging(["egress_checked": true]) { _, new in new }])
        try expect(.warn, ["observations": proxy.merging(["checked_at": now - 1]) { _, new in new }])
        try expect(.warn, ["observations": proxy.merging(["route": "en0"]) { _, new in new }])
        precondition(model.summaryTitle.contains("路由"))
        for field in ["core", "proxy_up", "tun_binding", "identity", "claude_egress", "claude_whitelist_entry"] {
            try expect(.warn, ["observations": proxy.merging([field: NSNull()]) { _, new in new }])
        }
        for field in integrity.keys {
            try expect(.bad, ["integrity": integrity.merging([field: NSNull()]) { _, new in new }])
        }
        let complete: [String: Any] = ["primary": true, "main_complete": 10, "main_total": 10,
                                       "moved": [String](), "at": now]
        try expect(.ok, ["direct": true, "direct_check": complete])
        precondition(model.status?.directSummary.tone == .ok)
        try expect(.warn, ["direct": true, "direct_check": complete.merging(["main_complete": 7]) { _, v in v }],
                   launchable: true)
        precondition(model.status?.directSummary.text.contains("7/10") == true)
        try expect(.warn, ["direct": true, "direct_check": complete.merging(["primary": false]) { _, v in v }])
        try expect(.warn, ["direct": true, "direct_check": ["moved": [String]()]])
        try expect(.bad, ["direct": true, "phase": "unverified", "direct_check": ["moved": ["192.0.2.10"]]])
        precondition(model.status?.directSummary.tone == .bad && model.summaryTitle.contains("主站地址异常"))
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
            ["at": now - 10, "ms": 2825, "attempts": 2, "timeouts": 1, "outcome": "confirmed",
             "stages": ["first_byte_ms": 64, "tls_ms": 2143, "resolve_ms": 23, "connect_ms": 0]],
            ["at": now - 5, "ms": 3950, "attempts": 2, "timeouts": 2, "outcome": "unverified",
             "stages": ["resolve_ms": 9, "connect_ms": 15, "unknown": 80, "tls_ms": -1]]
        ]
        let recovered = proxy
        let isolated: [String: Any] = ["phase": "isolated", "claude_block": true, "observations": recovered,
                                      "quick_checks": history]
        let timeout: [String: Any] = ["lockdown": true, "reason_codes": ["unverified"],
                                     "reasons": ["快速核验超时"], "last_verified": 0]
        try expect(.bad, isolated, guardChanges: timeout)
        precondition(model.lockCause == .timeout && model.badge == "预防性锁定")
        precondition(model.resolution.contains("仍在隔离") && model.exitVerdict.tone == .neutral)
        precondition(!model.exitVerdict.text.contains("不在白名单"))
        precondition(model.status?.quick_checks?.map(\.label) == ["出口匹配", "波动后确认", "两次超时"])
        let checks = model.status!.quick_checks!
        precondition(checks[0].stageDetail == nil && checks[0].descriptionText == checks[0].detail)
        precondition(checks[1].stageDetail == "单次请求 · 路由与解析 23 ms · TCP 连接 0 ms · TLS 握手 2143 ms · 等待首字节 64 ms")
        precondition(checks[2].stageDetail == "单次请求 · 路由与解析 9 ms · TCP 连接 15 ms")
        precondition(checks[2].descriptionText.contains("两次超时") && checks[2].descriptionText.contains("15 ms"))
        let third = history[2].merging(["attempts": 3, "timeouts": 3]) { _, new in new }
        let reviewHistory = ["reverified", "reviewing"].map { outcome in
            third.merging(["outcome": outcome]) { _, new in new }
        }
        let review: [String: Any] = ["phase": "unverified", "flow_authorized": false,
                                     "timeout_review_until": now + 20, "quick_checks": reviewHistory]
        try expect(.warn, review)
        precondition(model.reviewingTimeout && model.badge == "出口复核中")
        precondition(model.summaryTitle.contains("暂停启动") && !model.summaryTitle.contains("保留"))
        precondition(model.status?.reviewingTimeout(at: now + 19.9) == true)
        precondition(model.status?.reviewingTimeout(at: now + 20) == false)
        precondition(model.lockCause == nil && model.timeoutProgress == nil)
        precondition(model.status?.quick_checks?.map(\.label) == ["复核通过", "超时转复核"])
        precondition(model.status?.displayedExits == nil && model.exitVerdict.tone != .ok)
        let reviewNodes = chainNodes(model.status, overall: model.overall)
        precondition(reviewNodes.last?.detail == "暂停启动")
        precondition(reviewNodes.contains { $0.title == "Claude 出口" && $0.detail == "复核中" && $0.tone == .warn })
        precondition(!reviewNodes.contains { $0.detail.contains("203.0.113.8") })
        let desktop: [String: Any] = ["main_running": true, "checked_at": now, "count": 1]
        try expect(.warn, review.merging(["claude": desktop]) { _, v in v })
        precondition(model.summaryTitle.contains("保留当前会话") && model.headline.contains("尚未隔离"))
        precondition(model.resolution.contains("自动恢复") && model.resolution.contains("持续异常会隔离"))
        try expect(.warn, review.merging(["timeout_review_until": now - 1]) { _, v in v })
        precondition(!model.reviewingTimeout && model.status?.displayedExits == nil)
        precondition(model.summaryTitle == "等待重新核验" && !model.headline.contains("自动恢复"))
        try expect(.warn, review.merging(["timeout_review_until": now + 31]) { _, v in v })
        precondition(!model.reviewingTimeout)
        try expect(.warn, review.merging(["phase": "protected", "flow_authorized": true]) { _, v in v })
        precondition(!model.reviewingTimeout && !model.canLaunchClaude)
        try expect(.warn, ["phase": "unverified", "flow_authorized": false, "quick_checks": reviewHistory])
        precondition(!model.reviewingTimeout)
        for changes in [["last_verified": now - 31], ["manual_required": true], ["last_findings": ["异常"]]] as [[String: Any]] {
            try expect(.warn, review, guardChanges: changes)
            precondition(!model.reviewingTimeout)
        }
        for changes in [["flow_authorized": true], ["claude_block": true], ["timeout_recovery": 0],
                        ["observations": proxy.merging(["route": "en0"]) { _, v in v }]] as [[String: Any]] {
            try expect(.warn, review.merging(changes) { _, v in v })
            precondition(!model.reviewingTimeout)
        }
        let wrong = proxy.merging(["claude_egress": "192.0.2.1", "claude_egress_ok": false]) { _, v in v }
        try expect(.warn, review.merging(["observations": wrong]) { _, v in v })
        precondition(!model.reviewingTimeout && model.exitVerdict.tone == .bad)
        try expect(.bad, review, guardChanges: ["check_error": "后台核验失败"])
        precondition(!model.reviewingTimeout && model.headline == "后台核验失败")
        try expect(.bad, review.merging(["killswitch_complete": false]) { _, v in v })
        precondition(!model.reviewingTimeout)
        try expect(.bad, review.merging(["direct_check": ["moved": ["192.0.2.1"]]]) { _, v in v })
        precondition(!model.reviewingTimeout && model.summaryTitle.contains("主站地址异常"))
        try expect(.bad, review.merging(["phase": "isolated", "claude_block": true]) { _, v in v },
                   guardChanges: timeout)
        precondition(!model.reviewingTimeout && model.lockCause == .timeout)

        // Desktop continuity keeps checking without an exit proof or a launch grant.
        let both = proxy.merging(dual) { _, v in v }
        let mode: [String: Any] = ["desktop_continuity": true, "continuity_pending": false, "observations": both]
        try expect(.warn, ["desktop_continuity": true])
        precondition(!model.canLaunchClaude && model.exitVerdict.tone != .ok)
        try expect(.ok, mode)
        precondition(model.summaryTitle.contains("桌面会话优先") && model.summaryTitle.contains("两个出口") && !model.checkingContinuity)
        let missing = both.merging(["claude_egress": NSNull(), "claude_egress_ok": false,
                                     "claude_whitelist_entry": NSNull(), "claude_egress_why": "检测页响应不完整"]) { _, v in v }
        let pending: [String: Any] = ["desktop_continuity": true, "continuity_pending": true,
                                      "phase": "unverified", "flow_authorized": false,
                                      "observations": missing, "claude": desktop]
        let noProof = ["last_verified": 0]
        try expect(.warn, pending, guardChanges: noProof)
        precondition(model.checkingContinuity && !model.reviewingTimeout && model.badge == "出口未确认")
        precondition(model.summaryTitle.contains("保留桌面会话") && model.summaryTitle.contains("复测"))
        precondition(model.headline.contains("仍可联网") && model.headline.contains("出口 IP 可能已变化"))
        precondition(model.resolution.contains("独立 Claude Code"))
        precondition(model.resolution.contains("入口暂停") && !model.resolution.contains("持续异常会隔离"))
        precondition(model.lockCause == nil && model.timeoutProgress == nil && model.exitVerdict.tone != .ok)
        precondition(model.status?.checkingContinuity(at: now + 29.9) == true)
        precondition(model.status?.checkingContinuity(at: now + 30) == false)
        precondition(model.status?.displayedExits == nil && model.status?.verificationFresh(at: now) == false)
        let pendingNodes = chainNodes(model.status, overall: model.overall)
        precondition(pendingNodes.last?.detail == "暂停启动")
        precondition(pendingNodes.contains { $0.title == "出口 IP" && $0.detail == "持续复测中" && $0.tone == .warn })
        precondition(OverviewView(model: model).attentionItems(model.status).isEmpty)
        let dnsPending = complete.merging(["primary": false]) { _, v in v }
        try expect(.warn, pending.merging(["direct": true, "direct_check": dnsPending]) { _, v in v }, guardChanges: noProof)
        precondition(model.checkingContinuity && model.status?.directPending == true && !model.canLaunchClaude)
        try expect(.bad, pending.merging(["direct": true, "direct_check": ["moved": ["192.0.2.8"]]]) { _, v in v },
                   guardChanges: noProof)
        precondition(!model.checkingContinuity && model.summaryTitle.contains("主站地址异常"))
        try expect(.warn, pending.merging(["observations": proxy]) { _, v in v })
        precondition(model.status?.displayedExits == nil && !model.canLaunchClaude)
        precondition(!chainNodes(model.status, overall: model.overall).contains { $0.detail.contains("203.0.113.8") })
        try expect(.warn, pending.merging(["claude": ["main_running": false, "count": 0, "checked_at": now]]) { _, v in v },
                   guardChanges: ["last_verified": now - 90])
        precondition(model.checkingContinuity && model.summaryTitle.contains("暂停启动") && !model.summaryTitle.contains("保留"))
        try expect(.stale, pending, guardChanges: ["last_check": now - 30, "last_verified": 0])
        precondition(!model.checkingContinuity && model.badge == "状态未知")
        try expect(.stale, pending.merging(["updated_at": now - 30]) { _, v in v }, guardChanges: noProof)
        precondition(!model.checkingContinuity && !model.summaryTitle.contains("保留"))
        try expect(.warn, ["desktop_continuity": true, "continuity_pending": true])
        precondition(!model.checkingContinuity && !model.canLaunchClaude)
        for changes in [["desktop_continuity": false], ["continuity_pending": false],
                        ["flow_authorized": true], ["claude_block": true],
                        ["observations": missing.merging(["route": "en0"]) { _, v in v }]] as [[String: Any]] {
            try expect(.warn, pending.merging(changes) { _, v in v }, guardChanges: noProof)
            precondition(!model.checkingContinuity && !model.summaryTitle.contains("保留"))
        }
        try expect(.warn, pending.merging(["observations": wrong]) { _, v in v })
        precondition(!model.checkingContinuity && model.exitVerdict.tone == .bad)
        try expect(.bad, pending.merging(["phase": "isolated", "claude_block": true]) { _, v in v },
                   guardChanges: ["lockdown": true, "reason_codes": ["egress_claude"]])
        precondition(!model.checkingContinuity && model.lockCause == .wrongExit && model.badge == "已锁定")
        try expect(.bad, pending, guardChanges: ["check_error": "后台核验失败"])
        precondition(!model.checkingContinuity && model.headline == "后台核验失败")
        try expect(.bad, pending.merging(["killswitch_complete": false]) { _, v in v })
        precondition(!model.checkingContinuity && model.summaryTitle.contains("规则不完整"))
        try expect(.ok, mode)
        precondition(!model.checkingContinuity && model.canLaunchClaude && model.exitVerdict.tone == .ok)

        // Legacy dual enforcement still treats an off-list ordinary exit as a veto.
        // No Claude request is needed and a missing Claude IP is not a mismatch.
        let denied = missing.merging(["egress": "192.0.2.25", "egress_ok": false,
                                      "ordinary_whitelist_entry": NSNull(), "claude_egress_why": "已暂停"]) { _, v in v }
        let deniedLock: [String: Any] = ["lockdown": true, "reason_codes": ["egress"], "manual_required": true]
        let blocked = mode.merging(["observations": denied, "phase": "isolated", "claude_block": true,
                                    "flow_authorized": false]) { _, v in v }
        try expect(.bad, blocked, guardChanges: deniedLock)
        precondition(model.lockCause == .wrongExit && model.badge == "已锁定")
        precondition(model.summaryTitle == "普通出口不在白名单" && model.headline.contains("暂停检测 Claude 出口"))
        precondition(model.exitVerdict.tone == .bad && model.exitVerdict.text.contains("普通出口"))
        precondition(model.status?.displayedExits?.featuredExit == "192.0.2.25")
        precondition(chainNodes(model.status, overall: model.overall).contains {
            $0.title == "普通出口" && $0.detail == "192.0.2.25" && $0.tone == .bad
        })
        try expect(.warn, pending.merging(["observations": denied]) { _, v in v }, guardChanges: noProof)
        precondition(!model.checkingContinuity && model.exitVerdict.tone == .bad)
        try expect(.bad, blocked.merging(["observations": wrong.merging(dual) { _, v in v }]) { _, v in v },
                   guardChanges: ["lockdown": true, "reason_codes": ["egress_claude"]])
        precondition(model.summaryTitle == "Claude 出口不在白名单" && model.exitVerdict.tone == .bad)
        precondition(chainNodes(model.status, overall: model.overall).contains {
            $0.title == "Claude 出口" && $0.detail == "192.0.2.1" && $0.tone == .bad
        })
        try expect(.bad, blocked.merging(["observations": both]) { _, v in v }, guardChanges: deniedLock)
        precondition(model.exitVerdict.tone == .neutral && model.resolution.contains("两个出口已匹配"))

        // Rotating ordinary exits require explicit, matching Claude samples. Neither a
        // previous authorized IP nor a pending first sample should appear as a grant.
        let reviewMode: [String: Any] = ["desktop_continuity": true, "continuity_pending": false,
                                        "direct": true, "direct_check": complete,
                                        "exit_check": "claude", "require_global_mode": true]
        let newPolicy: [String: Any] = ["ordinary_policy": "confirm_claude", "global_exit_gate": true,
                                       "foreign_permits": [String]()]
        let stable = both.merging(newPolicy) { _, v in v }
        let rotated = stable.merging(["egress": "192.0.2.25", "egress_ok": false,
                                      "ordinary_whitelist_entry": NSNull()]) { _, v in v }
        let matched = rotated.merging(["ordinary_review": "verified", "claude_confirmation": "203.0.113.8"]) { _, v in v }
        let awaiting = rotated.merging(["ordinary_review": "pending", "continuity_pending": true]) { _, v in v }
        let rechecking = reviewMode.merging(["phase": "unverified", "flow_authorized": false,
                                            "continuity_pending": true, "claude": desktop,
                                            "observations": awaiting]) { _, v in v }
        try expect(.warn, rechecking, guardChanges: noProof)
        precondition(model.reviewingClaude && model.badge == "出口复核中" && model.lockCause == nil)
        precondition(model.headline.contains("普通出口") && model.summaryTitle.contains("保留桌面会话"))
        precondition(model.status?.displayedExits == nil && model.exitVerdict.tone == .warn)
        precondition(OverviewView(model: model).attentionItems(model.status).isEmpty)
        precondition(chainNodes(model.status, overall: model.overall).contains {
            $0.title == "Claude 出口" && $0.detail == "复核中" && $0.tone == .warn
        })
        try expect(.warn, rechecking.merging(["observations": matched, "direct_check": dnsPending]) { _, v in v },
                   guardChanges: noProof)
        precondition(model.checkingContinuity && !model.reviewingClaude && model.status?.displayedExits == nil)
        try expect(.ok, reviewMode.merging(["observations": stable]) { _, v in v })
        let changedInList = stable.merging(["ordinary_review": "pending"]) { _, v in v }
        try expect(.warn, reviewMode.merging(["observations": changedInList]) { _, v in v })
        precondition(model.status?.displayedExits == nil && model.exitVerdict.tone != .ok)
        try expect(.ok, reviewMode.merging(["observations": matched]) { _, v in v })
        precondition(model.status?.displayedExits?.featuredExit == "203.0.113.8")
        precondition(model.exitVerdict.tone == .ok && model.summaryTitle.contains("Claude 出口复核通过"))
        precondition(model.status?.observations?.ordinaryVerdict == nil && model.headline.contains("当前检查通过"))
        precondition(OverviewView(model: model).attentionItems(model.status).isEmpty)
        precondition(chainNodes(model.status, overall: model.overall).contains {
            $0.title == "Claude 出口" && $0.detail == "203.0.113.8" && $0.tone == .ok
        })
        let incomplete: [[String: Any]] = [
            ["ordinary_review": NSNull()], ["ordinary_review": "failed"], ["ordinary_review": "pending"],
            ["ordinary_policy": NSNull()], ["global_exit_gate": false], ["egress_checked": false],
            ["egress": NSNull()], ["egress_ok": NSNull()], ["ordinary_whitelist_entry": "2001:db8::1"],
            ["egress": "invalid"], ["ordinary_incomplete": true], ["foreign_permits": ["unknown"]],
            ["claude_confirmation": NSNull()], ["claude_confirmation": "203.0.113.9"],
            ["continuity_pending": true], ["probe_inconclusive": true], ["claude_whitelist_entry": NSNull()]
        ]
        for change in incomplete {
            let invalid = matched.merging(change) { _, v in v }
            try expect(.warn, reviewMode.merging(["observations": invalid]) { _, v in v })
            precondition(model.exitVerdict.tone != .ok)
        }
        let strict = reviewMode.merging(["exit_check": "both", "observations": matched]) { _, v in v }
        try expect(.warn, strict)
        let unchanged = reviewMode.merging(["observations": rotated]) { _, v in v }
        try expect(.warn, unchanged)
        let newLock = reviewMode.merging(["observations": matched, "phase": "isolated", "claude_block": true,
                                          "flow_authorized": false]) { _, v in v }
        try expect(.bad, newLock, guardChanges: deniedLock)
        precondition(model.exitVerdict.tone == .neutral && model.resolution.contains("核验并解锁"))
        precondition(!model.resolution.contains("两个出口") && model.summaryTitle.contains("仍需核验解锁"))
        let claudeMismatch = rotated.merging(["claude_egress": "192.0.2.73", "claude_egress_ok": false,
                                              "ordinary_review": "failed", "claude_whitelist_entry": NSNull()]) { _, v in v }
        try expect(.bad, newLock.merging(["observations": claudeMismatch]) { _, v in v },
                   guardChanges: ["lockdown": true, "reason_codes": ["egress_claude"]])
        precondition(model.summaryTitle == "Claude 出口不在白名单" && model.exitVerdict.tone == .bad)
        precondition(model.status?.displayedExits?.featuredExit == "192.0.2.73")
        precondition(model.resolution.contains("Claude 出口") && !model.resolution.contains("普通出口"))
        let deferred = claudeMismatch.merging(["claude_egress": NSNull()]) { _, v in v }
        try expect(.bad, newLock.merging(["observations": deferred]) { _, v in v },
                   guardChanges: ["lockdown": true, "manual_required": true, "reason_codes": ["egress_claude"]])
        precondition(model.resolution.contains("核验并解锁") && model.resolution.contains("重新检测 Claude"))
        let down = newPolicy.merging(["egress_checked": true, "proxy_down_direct": true, "proxy_up": false]) { _, v in v }
        try expect(.warn, newLock.merging(["observations": down]) { _, v in v },
                   guardChanges: ["lockdown": true, "reason_codes": ["proxy_down", "tun"]])
        precondition(model.lockCause == .proxy && model.proxyOffIsolation && model.headline.contains("Claude 已隔离"))
        precondition(!model.reviewingClaude && !model.checkingContinuity && model.exitVerdict.tone != .ok)
        let missingTun = awaiting.merging(["tun": NSNull(), "route": "en0"]) { _, v in v }
        try expect(.warn, rechecking.merging(["observations": missingTun]) { _, v in v }, guardChanges: noProof)
        precondition(!model.reviewingClaude && !model.summaryTitle.contains("保留"))

        var automatic = isolated
        automatic["flow_authorized"] = false
        automatic["quick_checks"] = [third]
        for i in [0, 1] {
            automatic["timeout_recovery"] = i
            try expect(.bad, automatic, guardChanges: timeout)
            precondition(model.timeoutProgress == i && model.summaryTitle.contains("\(i)/2"))
            precondition(!model.canLaunchClaude && model.resolution.contains("仍在隔离"))
            precondition(model.status?.quick_checks?.first?.label == "三次超时")
        }
        try expect(.bad, automatic, guardChanges: timeout.merging(["manual_required": true]) { _, v in v })
        precondition(model.timeoutProgress == nil && !model.resolution.contains("自动解锁"))
        try expect(.stale, automatic.merging(["updated_at": now - 31]) { _, v in v }, guardChanges: timeout)
        precondition(model.timeoutProgress == nil)
        try expect(.bad, automatic, guardChanges: ["lockdown": true, "reason_codes": ["egress_claude"]])
        precondition(model.timeoutProgress == nil)
        let noTimings = [NSNull(), [:], ["unknown": 90]].map { value in
            history[2].merging(["stages": value]) { _, new in new }
        }
        try expect(.ok, ["quick_checks": noTimings])
        precondition(model.status?.quick_checks?.allSatisfy { $0.stageDetail == nil } == true)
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
