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
                    launchable: Bool = false) throws {
            var fields = valid.merging(changes) { _, new in new }
            fields["guard"] = check.merging(guardChanges) { _, new in new }
            let data = try JSONSerialization.data(withJSONObject: fields)
            model.status = try JSONDecoder().decode(NGStatus.self, from: data)
            precondition(model.overall == overall, "expected \(overall), saw \(model.overall)")
            precondition(model.indicator != .ok && model.egressReview.tone != .ok)
            precondition(model.canLaunchClaude == launchable)
            if overall != .ok {
                precondition(chainNodes(model.status, overall: overall).last?.tone != .ok)
                precondition(!model.headline.contains("当前检查通过"))
                precondition(!model.summaryTitle.contains("当前检查通过"))
            }
        }
        try expect(.ok)
        precondition(model.status?.observations?.matchLabel("203.0.113.0/24") == "claude.ai")
        // A missing strict field is an older backend. It has no privileged strict actions.
        precondition(model.strictState == .unavailable && model.status?.strictActions.isEmpty == true)
        precondition(model.egressReview.code == .unavailable && model.summaryTitle == "单一出口未验证")
        precondition(StrictAction(rawValue: "on") == nil)
        let active: [String: Any] = ["mode": "active", "available": true, "target": "•••.8",
                                     "verified_at": now, "ttl": 8, "remaining": 0]
        func strict(_ fields: [String: Any]) -> [String: Any] {
            active.merging(fields) { _, v in v }
        }
        // Preserve visibility of ordinary guard health without authorizing a launch.
        try expect(.ok, ["strict": ["mode": "off", "target": ""]])
        try expect(.ok, ["strict": ["mode": "off", "target": "", "enrolled": false]])
        try expect(.warn, ["strict": strict(["mode": "off"])])
        precondition(model.targetHold && !model.canLaunchClaude)
        precondition(model.strictState == .off && model.status?.strictActions.isEmpty == true)
        try expect(.warn, ["strict": strict(["mode": "off", "available": false])])
        precondition(!model.strictConfigured && model.status?.strictActions.isEmpty == true)
        let pair = proxy.merging(["egress_checked": true, "egress_ok": true, "egress": "203.0.113.8", "enrollment_stamp": "1-2-3-4",
                                  "watch_stamp": "fixture",
                                  "ordinary_whitelist_entry": "203.0.113.0/24"]) { _, new in new }
        let verified: [String: Any] = ["strict": active, "observations": pair, "dns_block": true]
        try expect(.warn, verified)
        precondition(model.strictState == .active && model.summaryTitle.contains("暂停启动"))
        precondition(model.strictState.tone != .ok)
        precondition(model.status?.strictActions == [.pause, .off])
        precondition(model.status?.strictState(at: now + 7.99) == .active)
        precondition(model.status?.strictState(at: now + 8) == .unknown)
        precondition(model.status?.ready(at: now + 8) == false)
        for edit in [["verified_at": now - 8], ["verified_at": now + 1], ["ttl": 0],
                     ["ttl": 31], ["mode": "future"], ["available": false], ["target": ""]] as [[String: Any]] {
            try expect(.stale, verified.merging(["strict": strict(edit)]) { _, new in new })
            let actions: [StrictAction] = edit["mode"] == nil ? [.pause, .off] : []
            precondition(model.strictState == .unknown && model.status?.strictActions == actions)
            precondition(model.exitVerdict.tone != .ok && model.badge == "状态未知")
        }
        let mismatch = pair.merging(["egress": "203.0.113.9"]) { _, new in new }
        for edit in [["observations": proxy], ["observations": mismatch], ["dns_block": false],
                     ["flow_authorized": false]] as [[String: Any]] {
            try expect(.stale, verified.merging(edit) { _, new in new })
            precondition(model.strictState == .unknown)
        }
        let blocked = strict(["mode": "blocked", "reason": "普通出口未匹配", "available": false])
        try expect(.bad, ["strict": blocked])
        precondition(model.badge == "已请求阻断" && model.resolution.contains("暂停或关闭"))
        precondition(model.status?.strictActions == [.pause, .off])
        try expect(.bad, ["strict": blocked, "phase": "isolated", "claude_block": true],
                   guardChanges: ["lockdown": true])
        precondition(model.status?.strictActions == [.pause, .off] && model.resolution.contains("核验并解锁"))
        try expect(.bad, ["strict": blocked, "killswitch_complete": false])
        precondition(model.strictState == .unknown && model.status?.strictActions == [.pause, .off])
        try expect(.stale, ["strict": blocked, "updated_at": now - 65])
        precondition(model.status?.strictActions == [.pause, .off])
        let paused = strict(["mode": "paused", "remaining": 21])
        try expect(.warn, ["strict": paused])
        precondition(model.status?.strictState(at: now + 11).label == "暂停中 · 00:10")
        precondition(model.status?.strictState(at: now + 21) == .unknown)
        precondition(model.status?.strictActions == [.off])
        try expect(.bad, ["strict": paused, "phase": "isolated", "claude_block": true],
                   guardChanges: ["lockdown": true])
        precondition(model.status?.strictActions == [.off])
        for seconds in [-1, 0, 901] {
            try expect(.stale, ["strict": strict(["mode": "paused", "remaining": seconds])])
            precondition(model.status?.strictActions == [.off])
        }
        precondition(StrictAction.pause.warning.contains("15 分钟"))
        for action in [StrictAction.pause, .off] {
            precondition(action.warning.contains("保存工作") && action.warning.contains("退出浏览器"))
            precondition(action.warning.contains("断网保护") && action.warning.contains("现有 Claude 锁定保留"))
            precondition(action.warning.contains("其他代理出口") && action.warning.contains("无法重新开启"))
        }

        // A current matching review is necessary for launch after registration.
        // It never authorizes whole-device enforcement or creates an activation action.
        let observed: [String: Any] = ["code": "observed", "headline": "两次检测均匹配指定地址",
                                       "detail": "仅代表本轮抽查。", "next_step": "核对上游出口。",
                                       "matched": true, "can_activate": false, "valid_until": now + 15]
        let registered = strict(["mode": "off", "enrolled": true, "enrollment_stamp": "1-2-3-4"])
        let preview: [String: Any] = ["strict": registered, "observations": pair, "exit_check": "both",
                                      "whitelist": ["203.0.113.0/24", "203.0.113.8"], "egress_review": observed]
        let supervised = preview.merging(["target_process_policy": true]) { _, v in v }
        try expect(.ok, supervised, launchable: true)
        precondition(!model.runningClientsAtRisk && !model.targetHold)
        model.status?.checkWriter { _ in false }
        precondition(model.runningClientsAtRisk && !model.canLaunchClaude)
        precondition(model.headline.contains("尝试结束") && model.summaryTitle.contains("可能退出"))
        for reason in ["unavailable", "mismatch"] {
            let lost = observed.merging(["matched": false, "code": reason, "headline": "等待出口"]) { _, v in v }
            let change: [String: Any] = ["egress_review": lost, "phase": "unverified",
                                         "flow_authorized": false, "claude": ["main_running": true]]
            try expect(.warn, supervised.merging(change) { _, v in v })
            precondition(model.runningClientsAtRisk && model.targetHold && !model.canLaunchClaude)
            precondition(model.summaryTitle.contains("可能退出") && model.resolution.contains("尝试结束"))
            precondition(model.badge == (reason == "mismatch" ? "出口不符" : "可能退出"))
            precondition(chainNodes(model.status, overall: .warn).last?.detail == "可能退出")
            try expect(.bad, supervised.merging(["phase": "isolated", "claude_block": true,
                                                 "flow_authorized": false]) { _, v in v },
                       guardChanges: ["lockdown": true])
            precondition(!model.runningClientsAtRisk && !model.targetHold)
        }
        try expect(.ok, preview, launchable: true)
        precondition(model.status?.launchReady(at: now + 14) == true)
        precondition(model.status?.launchReady(at: now + 15) == false)
        model.status?.checkWriter { $0 == "fixture" }
        precondition(model.canLaunchClaude)
        model.status?.checkWriter { _ in false }
        precondition(!model.canLaunchClaude && model.egressReview.code == .unavailable)
        model.status?.checkWriter { _ in true }
        precondition(!model.canLaunchClaude)
        try expect(.warn, preview.merging(["observations": pair.filter { $0.key != "enrollment_stamp" }]) { _, v in v })
        try expect(.warn, preview.merging(["observations": pair.filter { $0.key != "watch_stamp" }]) { _, v in v })
        try expect(.warn, preview.merging(["observations": pair.merging(["enrollment_stamp": "old"]) { _, v in v }]) { _, v in v })
        try expect(.ok, preview.merging(["claude": ["main_running": true]]) { _, v in v })
        try expect(.ok, preview, launchable: true)
        precondition(model.egressReview.code == .observed && model.summaryTitle == "出口抽查匹配，末端未验证")
        precondition(model.egressReview.nextStep == "核对上游出口。" && model.indicator == .warn)
        precondition(model.status?.strictActions == [] && model.badge == "出口待验证")
        precondition(model.status?.review(at: now + 14).code == .observed)
        precondition(model.status?.ready(at: now + 14) == true)
        precondition(model.status?.review(at: now + 15).code == .unavailable)
        precondition(model.status?.ready(at: now + 15) == false)
        precondition(model.status?.review(at: now - 1).code == .unavailable)
        let legacy = preview.merging(["strict": strict(["available": false, "ttl": 7, "enrolled": true, "enrollment_stamp": "1-2-3-4"]), "dns_block": true,
                                      "verification_ttl": 7, "egress_review": observed.merging(["matched": true, "valid_until": now + 7]) { _, v in v }]) { _, v in v }
        try expect(.ok, legacy, launchable: true)
        precondition(model.strictState == .active && model.status?.strictActions == [.pause, .off])
        precondition(model.egressReview.code == .observed && model.status?.review(at: now + 7).code == .unavailable)
        precondition(model.badge == "旧规则运行中" && model.status?.ready(at: now + 7) == false)
        try expect(.stale, legacy.merging(["dns_block": false]) { _, v in v })
        precondition(model.egressReview.code == .unavailable && model.status?.strictActions == [.pause, .off])
        model.status = nil
        precondition(model.egressReview.code == .unavailable && model.indicator == .stale)
        for field in observed.keys {
            try expect(.warn, preview.merging(["egress_review": observed.filter { $0.key != field }]) { _, v in v })
            precondition(model.egressReview.code == .unavailable && model.status?.strictActions == [])
        }
        for edit in [["valid_until": now], ["valid_until": now + 600], ["valid_until": "future"],
                     ["can_activate": true], ["matched": false], ["code": "future"]] as [[String: Any]] {
            let report = observed.merging(edit) { _, v in v }
            try expect(.warn, preview.merging(["egress_review": report]) { _, v in v })
            precondition(model.egressReview.code == .unavailable && model.status?.strictActions == [])
        }
        let v6Pair = pair.merging(["egress": "2001:db8::1", "claude_egress": "2001:db8::1",
                                   "ordinary_whitelist_entry": "2001:db8::1", "claude_whitelist_entry": "2001:db8::1"]) { _, v in v }
        for edit in [["observations": mismatch], ["observations": proxy],
                     ["observations": pair.merging(["egress_why": "超时"]) { _, v in v }],
                     ["observations": v6Pair, "whitelist": ["2001:db8::1"]],
                     ["whitelist": ["203.0.113.0/24"]]] as [[String: Any]] {
            try expect(.warn, preview.merging(edit) { _, v in v })
            precondition(model.egressReview.code == .unavailable)
        }
        try expect(.warn, preview.merging(["flow_authorized": false]) { _, v in v })
        precondition(model.egressReview.code == .unavailable)
        try expect(.stale, preview.merging(["updated_at": now - 60]) { _, v in v })
        precondition(model.egressReview.code == .unavailable)
        try expect(.bad, preview.merging(["phase": "isolated", "claude_block": true]) { _, v in v },
                   guardChanges: ["lockdown": true])
        precondition(model.egressReview.code == .unavailable && !model.summaryTitle.contains("匹配"))
        try expect(.bad, ["strict": blocked, "egress_review": "malformed"])
        precondition(model.egressReview.code == .unavailable && model.status?.strictActions == [.pause, .off])
        for code in ["mismatch", "unavailable", "no_target", "isolated", "unconfirmed"] {
            let report = observed.merging(["code": code, "matched": false, "headline": "核验未完成"]) { _, v in v }
            try expect(.warn, preview.merging(["egress_review": report]) { _, v in v })
            precondition(model.status?.strictActions == [] && model.egressReview.code.rawValue == code)
            precondition(model.summaryTitle == "核验未完成 · 暂停启动")
            precondition(!model.badge.contains("已授权") && model.exitVerdict.tone != .ok)
            precondition(chainNodes(model.status, overall: .warn).last?.detail == "暂停启动")
            precondition(model.indicator == (code == "mismatch" ? .bad : .warn))
        }

        let noTarget = observed.merging(["code": "no_target", "matched": false, "headline": "未登记"]) { _, v in v }
        try expect(.ok, ["strict": ["mode": "off", "target": "", "enrolled": false], "egress_review": noTarget])
        precondition(!model.targetHold && !model.canLaunchClaude && model.badge == "暂停启动")
        precondition(chainNodes(model.status, overall: .ok).last?.detail == "暂停启动")
        try expect(.warn, preview.merging(["exit_check": "claude"]) { _, v in v })
        try expect(.warn, preview.merging(["strict": strict(["mode": "off", "enrolled": true])]) { _, v in v })
        for edit in [["enrollment_stamp": ""], ["enrollment_stamp": NSNull()], ["enrollment_stamp": 1],
                     ["enrolled": true, "target": ""], ["enrolled": false, "target": "•••.8"],
                     ["enrolled": NSNull()], ["enrolled": "true"], ["enrolled": true, "target": NSNull()],
                     ["target": "•••.9"]] as [[String: Any]] {
            let registration = registered.merging(edit) { _, v in v }
            try expect(.warn, preview.merging(["strict": registration]) { _, v in v })
            precondition(model.targetHold && model.egressReview.code == .unavailable)
        }
        try expect(.bad, ["strict": blocked.merging(["enrolled": "broken"]) { _, v in v }])
        precondition(model.status?.strictActions == [.pause, .off])

        // Even two identical, individually allowed addresses can be the wrong target.
        let other = pair.merging(["egress": "203.0.113.9", "claude_egress": "203.0.113.9"]) { _, v in v }
        let allowedOther = preview.merging(["observations": other,
            "whitelist": ["203.0.113.0/24", "203.0.113.8", "203.0.113.9"]]) { _, v in v }
        try expect(.warn, allowedOther)
        precondition(model.targetHold && model.egressReview.code == .unavailable)
        let wrongTarget = observed.merging(["code": "mismatch", "matched": false, "headline": "出口不符"]) { _, v in v }
        try expect(.warn, allowedOther.merging(["egress_review": wrongTarget]) { _, v in v })
        precondition(model.badge == "出口不符" && model.indicator == .bad && model.exitVerdict.tone == .bad)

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
                   launchable: false)
        precondition(model.status?.directSummary.text.contains("7/10") == true)
        precondition(model.badge == "暂停启动" && model.summaryTitle.contains("7/10"))
        precondition(model.exitVerdict.text == "白名单匹配" && model.exitVerdict.tone == .ok)
        let partial: [String: Any] = ["direct": true, "direct_check": complete.merging(["main_complete": 3]) { _, v in v }]
        try expect(.warn, partial.merging(["flow_authorized": false]) { _, v in v })
        precondition(model.partialCoverage == nil && model.summaryTitle.contains("未授权"))
        try expect(.stale, partial, guardChanges: ["last_verified": now - 31])
        precondition(model.partialCoverage == nil && model.badge == "状态未知")
        try expect(.warn, ["direct": true, "direct_check": complete.merging(["main_complete": 0]) { _, v in v }],
                   launchable: false)
        precondition(model.partialCoverage == nil && model.exitVerdict.tone != .ok)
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
        try expect(.warn, supervised.merging(review) { _, v in v })
        precondition(model.reviewingTimeout && model.runningClientsAtRisk)
        precondition(!model.summaryTitle.contains("保留") && model.headline.contains("尝试结束"))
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
        let mode: [String: Any] = ["desktop_continuity": true, "continuity_pending": false]
        try expect(.ok, mode)
        precondition(model.summaryTitle.contains("桌面会话优先") && !model.checkingContinuity)
        let missing = proxy.merging(["claude_egress": NSNull(), "claude_egress_ok": false,
                                     "claude_whitelist_entry": NSNull(), "claude_egress_why": "检测页响应不完整"]) { _, v in v }
        let pending: [String: Any] = ["desktop_continuity": true, "continuity_pending": true,
                                      "phase": "unverified", "flow_authorized": false,
                                      "observations": missing, "claude": desktop]
        let noProof = ["last_verified": 0]
        try expect(.warn, pending, guardChanges: noProof)
        precondition(model.checkingContinuity && !model.reviewingTimeout && model.badge == "出口未确认")
        precondition(model.summaryTitle.contains("保留桌面会话") && model.summaryTitle.contains("复测"))
        precondition(model.headline.contains("未隔离") && model.headline.contains("出口 IP 可能已变化"))
        precondition(model.resolution.contains("入口暂停") && !model.resolution.contains("持续异常会隔离"))
        precondition(model.lockCause == nil && model.timeoutProgress == nil && model.exitVerdict.tone != .ok)
        precondition(model.status?.checkingContinuity(at: now + 29.9) == true)
        precondition(model.status?.checkingContinuity(at: now + 30) == false)
        precondition(model.status?.displayedExits == nil && model.status?.verificationFresh(at: now) == false)
        let pendingNodes = chainNodes(model.status, overall: model.overall)
        precondition(pendingNodes.last?.detail == "暂停启动")
        precondition(pendingNodes.contains { $0.title == "Claude 出口" && $0.detail == "持续复测中" && $0.tone == .warn })
        precondition(OverviewView(model: model).attentionItems(model.status).isEmpty)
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
        let dns = pending.merging([
            "direct": true, "observations": proxy,
            "direct_check": complete.merging(["primary": false, "main_complete": 0]) { _, v in v }
        ]) { _, v in v }
        try expect(.warn, dns, guardChanges: noProof)
        precondition(model.reviewingDNS && model.badge == "主站解析待复核")
        precondition(model.summaryTitle.contains("白名单检测匹配") && model.summaryTitle.contains("暂停启动"))
        precondition(model.resolution.contains("暂不授权") && model.resolution.contains("无需重复添加"))
        precondition(model.status?.directSummary.text.contains("0/10") == true)
        precondition(model.status?.displayedExits == nil && model.exitVerdict.tone != .ok)
        let dnsNodes = chainNodes(model.status, overall: model.overall)
        precondition(dnsNodes.last?.detail == "暂停启动" && !dnsNodes.contains { $0.detail.contains("203.0.113.8") })
        let tls = missing.merging(["claude_egress_why": "TLS 握手失败"]) { _, v in v }
        try expect(.warn, dns.merging(["observations": tls]) { _, v in v }, guardChanges: noProof)
        precondition(model.reviewingDNS && model.summaryTitle.contains("TLS 握手失败"))
        precondition(!model.resolution.contains("无需重复添加"))
        try expect(.warn, pending.merging(["observations": tls]) { _, v in v }, guardChanges: noProof)
        precondition(!model.reviewingDNS && model.summaryTitle.contains("TLS 握手失败"))
        let oldProbe = proxy.merging(["checked_at": now - 31]) { _, v in v }
        try expect(.warn, dns.merging(["observations": oldProbe]) { _, v in v }, guardChanges: noProof)
        precondition(!model.summaryTitle.contains("匹配") && !model.resolution.contains("无需重复添加"))
        try expect(.warn, dns.merging(["observations": wrong]) { _, v in v }, guardChanges: noProof)
        precondition(!model.reviewingDNS && model.exitVerdict.tone == .bad)
        try expect(.bad, dns, guardChanges: ["lockdown": true, "reason_codes": ["egress_claude"]])
        precondition(!model.reviewingDNS && model.badge == "已锁定")
        try expect(.bad, dns, guardChanges: ["check_error": "后台核验失败"])
        precondition(!model.reviewingDNS && model.headline == "后台核验失败")
        try expect(.stale, dns, guardChanges: ["last_check": now - 31])
        precondition(!model.reviewingDNS && model.badge == "状态未知")
        try expect(.bad, dns.merging(["direct_check": ["moved": ["192.0.2.1"]]]) { _, v in v })
        precondition(!model.reviewingDNS && model.summaryTitle.contains("主站地址异常"))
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
        precondition(!model.checkingContinuity && !model.canLaunchClaude && model.exitVerdict.tone == .ok)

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
