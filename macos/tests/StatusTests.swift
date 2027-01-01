// Compile with NETGUARD_UI_TESTS. Never launches the menu, connects to the daemon, or runs a command.
import Foundation
import IOKit.ps

@main
struct StatusTests {
    private static func checkHostNotices() {
        for emergency in [true, false] {
            let reset = withdrawalWarning(at: 197_164_800, emergency: emergency)
            let normal = withdrawalWarning(at: 1_800_000_000, emergency: emergency)
            precondition(reset.contains("先取消") && reset.contains("校准"))
            precondition(reset.hasSuffix(normal) && normal.contains("真实 IP") && normal.contains("Claude"))
            precondition(!normal.contains("日期异常"))
        }
        let battery: [String: Any] = [
            kIOPSTypeKey: kIOPSInternalBatteryType, kIOPSIsPresentKey: true,
            kIOPSPowerSourceStateKey: kIOPSBatteryPowerValue, kIOPSIsChargingKey: false,
            kIOPSCurrentCapacityKey: 13, kIOPSMaxCapacityKey: 50
        ]
        precondition(PowerNotice.percentage(battery) == 26)
        for override in [[kIOPSTypeKey: "UPS"], [kIOPSIsPresentKey: false],
                         [kIOPSIsChargingKey: true], [kIOPSPowerSourceStateKey: kIOPSACPowerValue],
                         [kIOPSMaxCapacityKey: 0], [kIOPSCurrentCapacityKey: 51],
                         [kIOPSCurrentCapacityKey: -1]] as [[String: Any]] {
            precondition(PowerNotice.percentage(battery.merging(override) { _, new in new }) == nil)
        }
        precondition(PowerNotice.percentage([:]) == nil)
        var prior: PowerNotice?
        var sequence: [PowerNotice] = []
        for level in [100, 31, 30, 31, 26, 20, 10, 11, 10, 0, nil, 26] as [Int?] {
            let notice = PowerNotice.next(level, previous: prior)
            if let notice, notice != prior { sequence.append(notice) }
            prior = notice
        }
        precondition(sequence == [.low, .critical, .low])
        precondition(PowerNotice.next(nil, previous: .critical) == nil)
        precondition(PowerNotice.next(26, previous: nil) == .low)
        precondition(PowerNotice.next(1, previous: nil) == .critical)
        precondition(!freshCleanup(at: 1_800_000_000, now: 197_164_800))
        precondition(!freshCleanup(at: 40, now: 100))
        precondition(freshCleanup(at: 99, now: 100))
    }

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

    // Only inspect plans and fixture text. No Process, PAM file access or authentication.
    private static func checkAdminInvocations() {
        let rule = "auth sufficient pam_tid.so"
        for text in [rule, "# comment\n\n \(rule)\n", "\t# comment\n\tauth\t  sufficient\tpam_tid.so  \n"] {
            precondition(NGAdminInvocation.configured(text))
        }
        for text in ["", " \n\t", "# \(rule)\n", "auth required pam_tid.so",
                     "auth sufficient pam_tid.so.other", "\(rule) extra",
                     "\(rule)\n\(rule)", "auth optional other.so\n\(rule)", "\(rule)\naccount required other.so"] {
            precondition(!NGAdminInvocation.configured(text))
        }

        let allowed = [
            ["close-held", String(repeating: "af", count: 32)],
            ["verify"], ["enable"], ["disable"], ["guard-on"], ["guard-off"], ["isolate"], ["unisolate"],
            ["drill"], ["strict", "pause"], ["strict", "off"], ["proxy-down", "block"], ["proxy-down", "direct"],
            ["cleanup", "full"], ["cleanup", "desktop"], ["cleanup", "off"],
            ["update", "now"], ["update", "enable"], ["update", "disable"],
            ["whitelist", "import-claudeguard"], ["whitelist", "sync-claudeguard", "192.0.2.1"],
            ["whitelist", "add", "198.51.100.0/24"], ["whitelist", "remove", "2001:db8:ABCD::1"],
            ["uninstall"]
        ]
        let prefix = ["-k", "-S", "-p", "", "--"]
        for args in allowed {
            let command = args == ["uninstall"] ? ["/bin/bash", "/Library/NetGuard/uninstall.sh"] : [ngCLI] + args
            guard let touch = NGAdminInvocation.make(args, fingerprint: true),
                  let prompt = NGAdminInvocation.make(args, fingerprint: false) else {
                preconditionFailure("Missing workbench action \(args)")
            }
            precondition(touch.usesFingerprint && touch.executable == "/usr/bin/sudo")
            precondition(touch.arguments == prefix + command)
            precondition(!prompt.usesFingerprint && prompt.executable == "/usr/bin/osascript")
            precondition(prompt.arguments.count == 2 && prompt.arguments[0] == "-e")
            let script = prompt.arguments[1]
            precondition(script.contains("with administrator privileges") && command.allSatisfy { script.contains($0) })
        }

        let denied: [[String]] = [
            ["close-held", "123"], ["close-held", String(repeating: "a", count: 63) + ";"],
            ["close-held", String(repeating: "a", count: 64), "1"], ["close-held", "all"],
            [], [""], ["release"], ["release", "--require-enrolled"], ["recover"], ["strict", "enroll"],
            ["strict", "on"], ["uninstall", "now"], ["verify", "--extra"], ["proxy-down", "unknown"],
            ["cleanup", "other"], ["whitelist", "add"], ["whitelist", "import-claudeguard", "192.0.2.1"],
            ["whitelist", "add", "192.0.2.1", "extra"], ["update", "now", "extra"],
            ["watch"], ["/bin/bash", "-c", "true"], ["verify\n"], ["verify; true"]
        ]
        for fingerprint in [false, true] {
            for args in denied {
                precondition(NGAdminInvocation.make(args, fingerprint: fingerprint) == nil, "Accepted \(args)")
            }
            for action in ["add", "remove", "sync-claudeguard"] {
                for value in ["", "   ", "example.invalid", "-n", "192.0.2.1 23", "192.0.2.1\n2",
                              "192.0.2.1;true", "192.0.2.1'\"", "$(true)", "１９２.０.２.１"] {
                    let args = ["whitelist", action, value]
                    precondition(NGAdminInvocation.make(args, fingerprint: fingerprint) == nil, "Accepted \(args)")
                }
            }
        }
    }

    @MainActor static func checkInterchange() throws {
        struct Report: Decodable {
            let appBuild: Int
            let cases: [String: NGStatus]
        }
        let data = FileHandle.standardInput.readDataToEndOfFile()
        let report = try JSONDecoder().decode(Report.self, from: data)
        let cases = report.cases
        precondition(report.appBuild > 0 && cases.values.allSatisfy { $0.build == report.appBuild },
                     "The application and daemon must report the same build")
        let model = Model(monitor:false)
        func check(_ name:String, _ test:(NGStatus)->Bool) {
            guard let s = cases[name] else {exit(3)}
            model.status = s
            let valid = test(s)
            print(name, model.badge, model.sessionChoices.count, model.heldCount ?? -1, "ok", valid)
            precondition(valid, "Unexpected recovery status during " + name)
        }
        check("exit-locked") { s in
            s.claudeRiskAction == "exit" && model.exitIsolation &&
            model.exitPolicyText?.contains("网页版仅隔离网络") == true && model.resolution.contains("手动重开") &&
            s.sessionHold != true && model.heldCount == nil && model.sessionChoices.isEmpty &&
            !model.recoveryInFlight && !model.canLaunchClaude
        }
        check("exit-rechecking") { s in
            s.claudeRiskAction == "exit" && s.flow_authorized == false && !model.canLaunchClaude &&
            model.sessionRecovery == nil && model.sessionChoices.isEmpty && !model.exitIsolation
        }
        check("exit-ready") { s in
            s.phase == "protected" && s.flow_authorized == true && model.canLaunchClaude &&
            model.exitPolicyText != nil && !model.exitIsolation && model.sessionChoices.isEmpty
        }
        check("hold") { s in
            s.claudeRiskAction == "pause" && model.exitPolicyText == nil &&
            s.phase == "isolated" && s.sessionCount == 8 && !model.canLaunchClaude &&
            model.sessionChoices.count==4 && model.heldCount==8
        }
        check("no-process-pending") { s in
            s.phase == "isolated" && s.sessionCount == 0 && model.sessionRecovery == .checking &&
            s.sessionStage == "tunnel" && model.recoveryInFlight && !model.canLaunchClaude
        }
        check("no-process-expired") { s in
            s.phase == "isolated" && s.sessionCount == 0 && s.sessionStage == "expired" &&
            s.sessionUntil == nil && model.resolution.contains("90 秒") &&
            !model.recoveryInFlight && !model.canLaunchClaude
        }
        check("wait") { s in
            s.phase == "isolated" && model.sessionRecovery == .waiting &&
            model.sessionChoices.first?.kind=="embedded" && model.sessionChoices.first?.count==2 &&
            model.sessionChoices.first?.blocked==true && model.sessionChoices.first?.title.contains("内置 Code")==true &&
            s.sessionAttempts==1 && model.recoveryInFlight && !model.waitingOnHalfClose && !model.canLaunchClaude
        }
        for name in ["half-wait", "half-expired"] {
            check(name) { s in
                s.sessionCount == 3 && model.waitingOnHalfClose && !model.canLaunchClaude &&
                model.recoveryInFlight == (name == "half-wait") &&
                model.blockedChoices.map(\.kind) == ["embedded", "detached"] &&
                model.blockedChoices.map(\.count) == [1, 2] && model.summaryTitle.contains("半关闭") &&
                model.resolution.contains("处理旧连接") && !model.resolution.contains("重新核验")
            }
        }
        let unit = model.blockedChoices.first!
        let incident = model.status!.guardInfo!
        check("half-after-close") { s in
            model.canOfferVerification(after: unit, incident: incident) && !model.canLaunchClaude &&
            !model.canClose(unit, blockerOnly: true) && !model.waitingOnHalfClose &&
            model.blockedChoices.isEmpty && s.sessionCount == 2 && s.flow_authorized == false &&
            model.sessionChoices.contains { $0.kind == "cli" }
        }
        check("after-close") { s in
            s.phase == "isolated" && s.flow_authorized == false && model.heldCount == 6 &&
            model.sessionChoices.count == 3 && s.sessionWaitReason == nil &&
            model.sessionRecovery == .checking && model.resolution.contains("暂停名单已变化") &&
            !model.canLaunchClaude
        }
        check("ready") { s in
            s.phase == "protected" && s.flow_authorized==true && model.sessionChoices.isEmpty &&
            model.heldCount==nil && !model.recoveryInFlight && model.overall == .ok
        }
        check("new-risk") { s in
            s.phase=="isolated" && s.sessionRisk != nil && model.sessionRecovery == nil &&
            !model.headline.contains("旧连接仍在") && model.headline.contains("不符") && !model.canLaunchClaude
        }
    }

    /// Every record must say what happened and why, in words that match what the log really holds.
    private static func checkRecordStories() {
        func event(_ type: String, _ ts: Double, _ summary: String = "", _ reasons: [(String, String)] = [],
                   killed: Int? = nil) -> NGEvent {
            var line: [String: Any] = ["ts": ts, "type": type, "summary": summary, "reasons": reasons.map { ["code": $0.0, "text": $0.1] }]
            if let killed { line["detail"] = ["killed": killed, "isolated": true] }
            return try! JSONDecoder().decode(NGEvent.self, from: JSONSerialization.data(withJSONObject: line))
        }
        func kind(_ code: String, _ text: String) -> PlainCause.Kind { PlainCause(code: code, text: text).kind }
        // A missing answer is never told as a changed IP.
        precondition(kind("egress_claude", "未取得 claude.ai 出口") != .wrongExit)
        precondition(kind("unverified", "claude.ai 出口请求超时") == .timeout)
        precondition(kind("unverified", "TLS 连接中断") == .broken)
        precondition(kind("unverified", "出口复核期间收到路由通知，需重新验证路径") == .pathChanged)
        precondition(kind("unverified", "出口复核期间线路确有变化，保持隔离") == .pathChanged)
        precondition(kind("unverified", "出口复核期间反复收到网络变动通知，未能完成核验") == .unsettled)
        precondition(kind("unverified", "claude.ai 持续没有回应，上次核验即将过期") == .timeout)
        for (code, text) in [("egress_claude", "第二检测点发现出口不在白名单"), ("exit_changed", "第二检测点发现出口与登记地址不一致")] {
            let cause = PlainCause(code: code, text: text)
            precondition(cause.kind == .wrongExit && cause.why.contains("另一个官方地址") && !cause.why.hasPrefix("claude.ai 看到"))
        }
        let wrong = PlainCause(code: "egress_claude", text: "claude.ai 出口 198.51.100.7 不在白名单")
        precondition(wrong.kind == .wrongExit && wrong.address == "198.51.100.7" && wrong.why.contains("198.51.100.7"))
        precondition(PlainCause.ranked([NGReason(code: "unverified", text: "超时"),
                                        NGReason(code: "egress_claude", text: "claude.ai 出口 198.51.100.7 不在白名单")]).first?.kind == .wrongExit)
        for code in ["egress_claude", "exit_changed", "egress", "killswitch", "pf_bypass", "anthropic_moved", "proxy_down", "core", "tun",
                     "mode", "guard_daemon", "guard_helper", "guard_egress", "guard_off", "guard_mode", "claude_path", "unverified",
                     "user", "error", "something_new", ""] {
            let cause = PlainCause(code: code, text: "")
            precondition(!cause.short.isEmpty && !cause.why.isEmpty && !cause.advice.isEmpty, code)
        }

        // One protection is one record, however many lines it left in the log.
        let base = 1_700_000_000.0
        let day = [event("release", base + 28, "检查全部通过，已解除自动防护锁定"),
                   event("kill", base + 4, "已结束", killed: 2),
                   event("trigger", base, "已触发保护", [("unverified", "TLS 连接中断")], killed: 3)]
        let merged = RecordStory.build(day)
        precondition(merged.count == 1 && merged[0].kind == .blocked && merged[0].raw.count == 3)
        precondition(merged[0].stopped == 5 && merged[0].title.contains("关掉") && merged[0].outcome?.contains("28 秒") == true)
        precondition(merged[0].brief?.contains("。") == false && !merged[0].sawOtherExit)
        let selfLifted = RecordStory.build([event("release", base + 40, "没有回应的情况已恢复，登记出口持续匹配，完整核验通过，自动解锁")] + day.dropFirst())
        precondition(selfLifted[0].outcome?.contains("自动解锁") == true && merged[0].outcome?.contains("自动") == false)
        // The 24-hour line: cut to the window, and never an invented end.
        let line = RecordDigest(merged, oldest: base - 90_000)
        let marks = line.day(now: base + 3_600, live: false)
        precondition(marks.count == 1 && marks[0].from == base && marks[0].to == base + 28)
        precondition(line.daySentence(marks, now: base + 3_600) == "拦住 1 次，共 28 秒")
        let cut = line.day(now: base + 86_410, live: false)
        precondition(cut.count == 1 && cut[0].from == base + 10 && cut[0].to == base + 28)
        precondition(line.day(now: base + 86_400 + 29, live: false).isEmpty && line.daySentence([], now: base) == "没有拦过 Claude")
        // With no process running, the record does not claim that Claude was closed.
        let idle = RecordStory.build([event("trigger", base, "已触发保护", [("unverified", "超时")], killed: 0)])
        precondition(idle.count == 1 && idle[0].stopped == 0 && !idle[0].title.contains("关掉") && idle[0].outcome == nil)
        let unfinished = RecordDigest(idle, oldest: base - 60)
        precondition(unfinished.day(now: base + 50, live: true).first?.to == base + 50)
        let untold = unfinished.day(now: base + 50, live: false)
        precondition(untold.count == 1 && untold[0].to == nil && unfinished.daySentence(untold, now: base + 50).contains("没记下何时解除"))
        // A later trigger is a story of its own.
        precondition(RecordStory.build([event("trigger", base + 5_000, "", [("unverified", "超时")]),
                                        event("trigger", base, "", [("unverified", "超时")])]).count == 2)
        let exits = RecordStory.build([event("trigger", base, "", [("killswitch", "规则缺失"),
                                                                   ("egress_claude", "claude.ai 出口 198.51.100.7 不在白名单")])])
        precondition(exits[0].sawOtherExit && exits[0].matches("198.51.100.7"))
        // Short hiccups of one day are counted together and never look like a stop.
        let waves = RecordStory.build([event("recovered", base + 60, "出口快检超时，原出口和防护复核通过，未触发隔离"),
                                       event("recovered", base, "出口快检连接中断，原出口和防护复核通过，未触发隔离")])
        precondition(waves.count == 1 && waves[0].kind == .blip && waves[0].count == 2)
        // No type may end up without a title or a reason, known or not.
        let types = Array(eventNames.keys) + ["future_type", ""]
        for type in types {
            let stories = RecordStory.build([event(type, base)])
            precondition(!stories.isEmpty && stories.allSatisfy { !$0.title.isEmpty && !$0.why.isEmpty }, type)
        }
        let all = RecordStory.build(types.enumerated().map { event($0.element, base + Double($0.offset) * 4_000) }.reversed())
        precondition(Set(all.map(\.id)).count == all.count)
        precondition(RecordStory.build([]).isEmpty)
        // The sentence starts where the log starts, so its total equals the list and the filter.
        let now = base + 2.4 * 86_400
        let told = RecordDigest(exits + idle, oldest: base)
        precondition(told.sentence(now: now).contains(relativeDay(base) + "以来拦住 Claude \(told.blocked.count) 次"))
        let asked = RecordStory.build([event("isolate", base + 90)])
        let listed = exits + idle + asked
        precondition(RecordDigest(listed, oldest: base).blocked.count == RecordsView.counts(listed)["blocked"])
        precondition(RecordDigest([], oldest: base).sentence(now: now).contains("没有拦过 Claude"))
        precondition(told.sentence(now: base + 3_600).contains("拦住 Claude 2 次") && told.sentence(now: base + 3_600).contains("1 次查到了白名单以外"))
        precondition(RecordDigest(idle, oldest: base - 86_400).sentence(now: base + 60).contains("没有查到过白名单以外"))
    }

    /// The stations answer exactly when the light reaches them.
    private static func checkRouteLight() {
        for share in stride(from: 0.0, through: 1.0, by: 0.05) {
            precondition(abs(RouteLight.Surface.way(RouteLight.Surface.time(share)) - share) < 1e-9)
        }
        precondition(RouteLight.Surface.way(0) == 0 && RouteLight.Surface.way(1) == 1)
    }

    @MainActor private static func checkNavMenu() {
        let menu = NavMenu()
        func wait(_ seconds: Double) { RunLoop.main.run(until: Date().addingTimeInterval(seconds)) }
        // Crossing the bar quickly opens nothing. Resting does.
        menu.enter(.records); menu.leave(.records); wait(NavMenu.grace + 0.1)
        precondition(menu.open == nil)
        menu.enter(.records); wait(NavMenu.settle + 0.08)
        precondition(menu.open == .records)
        // The way from the item into the menu crosses a gap without closing it.
        menu.leave(.records); wait(NavMenu.grace / 3); menu.hold(); wait(NavMenu.grace + 0.1)
        precondition(menu.open == .records)
        menu.enter(.whitelist); wait(NavMenu.switching + 0.08)
        precondition(menu.open == .whitelist)
        // The dashboard has no menu of its own.
        menu.enter(.overview); wait(NavMenu.grace + 0.1)
        precondition(menu.open == nil && !WorkbenchPage.overview.hasMenu)
        // After a click the menu stays away until the pointer has left the item.
        menu.choose(.records); menu.enter(.records); wait(NavMenu.settle + 0.08)
        precondition(menu.open == nil)
        menu.leave(.records); menu.enter(.records); wait(NavMenu.settle + 0.08)
        precondition(menu.open == .records)
        menu.close(); menu.toggle(.maintenance)
        precondition(menu.open == .maintenance)
        menu.toggle(.maintenance)
        precondition(menu.open == nil && !menu.parked)   // still on its way out
        wait(0.5)
        precondition(menu.parked)
    }

    @MainActor static func main() throws {
        if CommandLine.arguments.contains("--interchange") { return try checkInterchange() }
        if CommandLine.arguments.contains("--guest-panels") { AppDelegate.testGuestPanels() }
        checkHostNotices()
        checkAdminInvocations()
        checkProcessSamples()
        checkRecordStories()
        checkRouteLight()
        checkNavMenu()
        precondition(clockWarning(at: 197_164_800)?.contains("日期与时间") == true)
        precondition(clockWarning(at: 1_577_836_800) == nil)
        precondition(clockWarning(at: 1_800_000_000) == nil)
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
                    launchable: Bool? = nil, verifiedTarget: Bool = false) throws {
            var fields = valid.merging(changes) { _, new in new }
            fields["guard"] = check.merging(guardChanges) { _, new in new }
            let data = try JSONSerialization.data(withJSONObject: fields)
            model.status = try JSONDecoder().decode(NGStatus.self, from: data)
            precondition(model.overall == overall, "expected \(overall), saw \(model.overall)")
            precondition((model.indicator == .ok) == verifiedTarget && model.egressReview.tone != .ok)
            precondition(model.canLaunchClaude == (launchable ?? (overall == .ok && model.status?.claude?.main_running != true)))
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
        let active: [String: Any] = ["mode": "active", "available": true, "target": "203.0.113.*",
                                     "verified_at": now, "ttl": 8, "remaining": 0]
        func strict(_ fields: [String: Any]) -> [String: Any] {
            active.merging(fields) { _, v in v }
        }
        try expect(.ok, ["strict": strict(["mode": "off"])])
        precondition(model.strictState == .off && model.status?.strictActions.isEmpty == true)
        try expect(.ok, ["strict": strict(["mode": "off", "available": false])])
        precondition(!model.strictConfigured && model.status?.strictActions.isEmpty == true)
        let pair = proxy.merging(["egress_checked": true, "egress_ok": true, "egress": "203.0.113.8",
                                  "ordinary_whitelist_entry": "203.0.113.0/24"]) { _, new in new }
        let verified: [String: Any] = ["strict": active, "observations": pair, "dns_block": true]
        try expect(.ok, verified)
        precondition(model.strictState == .active && model.summaryTitle == "单一出口未验证")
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

        // The review is informational. It can never create a strict activation action.
        let observed: [String: Any] = ["code": "observed", "headline": "两次检测均匹配指定地址",
                                       "detail": "仅代表本轮抽查。", "next_step": "核对上游出口。",
                                       "can_activate": false, "valid_until": now + 15]
        let preview: [String: Any] = ["strict": strict(["mode": "off"]), "observations": pair,
                                      "whitelist": ["203.0.113.0/24", "203.0.113.8"], "egress_review": observed]
        try expect(.ok, preview)
        precondition(model.egressReview.code == .observed && model.summaryTitle == "出口抽查匹配，末端未验证")
        precondition(model.egressReview.nextStep == "核对上游出口。" && model.indicator == .warn)
        precondition(model.status?.strictActions == [] && model.badge == "出口抽查匹配")
        precondition(model.status?.review(at: now + 14).code == .observed)
        precondition(model.status?.review(at: now + 15).code == .unavailable)
        precondition(model.status?.review(at: now - 1).code == .unavailable)
        model.status = nil
        precondition(model.egressReview.code == .unavailable && model.indicator == .stale)
        for field in observed.keys {
            try expect(.ok, preview.merging(["egress_review": observed.filter { $0.key != field }]) { _, v in v })
            precondition(model.egressReview.code == .unavailable && model.status?.strictActions == [])
        }
        for edit in [["valid_until": now], ["valid_until": "future"], ["can_activate": true],
                     ["code": "future"]] as [[String: Any]] {
            let report = observed.merging(edit) { _, v in v }
            try expect(.ok, preview.merging(["egress_review": report]) { _, v in v })
            precondition(model.egressReview.code == .unavailable && model.status?.strictActions == [])
        }
        for edit in [["observations": mismatch], ["observations": proxy],
                     ["whitelist": ["203.0.113.0/24"]]] as [[String: Any]] {
            try expect(.ok, preview.merging(edit) { _, v in v })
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
            let report = observed.merging(["code": code, "headline": "核验未完成"]) { _, v in v }
            try expect(.ok, preview.merging(["egress_review": report]) { _, v in v })
            precondition(model.status?.strictActions == [] && model.egressReview.code.rawValue == code)
            precondition(model.summaryTitle == "核验未完成")
            precondition(model.indicator == (code == "mismatch" ? .bad : .warn))
        }

        let scoped = observed.merging(["code": "unavailable", "headline": "普通出口仅供参考",
                                      "claude_target_match": true]) { _, new in new }
        let scopedStatus: [String: Any] = ["exit_check": "claude", "proxy_down": "block", "egress_review": scoped,
                                    "strict": strict(["mode": "off", "available": false]),
                                    "whitelist": ["203.0.113.8", "203.0.113.0/24"]]
        try expect(.ok, scopedStatus, verifiedTarget: true)
        precondition(model.badge == "Claude 已核验" && model.headline.contains("未强制整机"))
        precondition(model.status?.claudeTargetMatch(at: now + 15) == nil)
        precondition(model.status?.claudeTargetMatch(at: now - 1) == nil)
        precondition(model.summaryTitle.contains("登记 IP") && model.egressReview.tone == .warn)
        let different = scoped.merging(["code": "mismatch", "claude_target_match": false]) { _, v in v }
        try expect(.ok, scopedStatus.merging(["egress_review": different]) { _, v in v })
        precondition(model.indicator == .bad && model.badge == "出口不符")
        let other = scoped.merging(["code": "mismatch", "headline": "普通出口不同"]) { _, v in v }
        try expect(.ok, scopedStatus.merging(["egress_review": other]) { _, v in v }, verifiedTarget: true)
        precondition(model.egressReview.tone == .bad && model.badge == "Claude 已核验")
        try expect(.bad, scopedStatus.merging(["phase": "isolated", "claude_block": true]) { _, v in v },
                   guardChanges: ["lockdown": true])
        try expect(.warn, scopedStatus.merging(["flow_authorized": false]) { _, v in v })
        try expect(.stale, scopedStatus.merging(["updated_at": now - 61]) { _, v in v })
        for edit in [["valid_until": now - 1], ["valid_until": now + 90], ["can_activate": true],
                     ["claude_target_match": "true"]] as [[String:Any]] {
            let invalid = scoped.merging(edit) { _, v in v }
            try expect(.ok, scopedStatus.merging(["egress_review": invalid]) { _, v in v })
        }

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
        precondition(model.badge == "Claude 已授权" && model.summaryTitle.contains("7/10"))
        precondition(model.exitVerdict.text == "白名单匹配" && model.exitVerdict.tone == .ok)
        let partial: [String: Any] = ["direct": true, "direct_check": complete.merging(["main_complete": 3]) { _, v in v }]
        try expect(.warn, partial.merging(["flow_authorized": false]) { _, v in v })
        precondition(model.partialCoverage == nil && model.summaryTitle.contains("未授权"))
        try expect(.stale, partial, guardChanges: ["last_verified": now - 31])
        precondition(model.partialCoverage == nil && model.badge == "状态未知")
        try expect(.warn, ["direct": true, "direct_check": complete.merging(["main_complete": 0]) { _, v in v }],
                   launchable: true)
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
        let exitLock = isolated.merging(["flow_authorized": false, "claude_risk_action": "exit"]) { _, v in v }
        try expect(.bad, exitLock, guardChanges: timeout)
        precondition(model.exitIsolation && !model.canLaunchClaude && model.sessionRecovery == nil)
        precondition(model.exitPolicyText?.contains("Claude 桌面版和 Claude Code") == true)
        precondition(model.exitPolicyText?.contains("独立浏览器") == true)
        precondition(model.resolution.contains("手动重开") && model.resolution.contains("已退出的进程无法恢复"))
        precondition(!model.resolution.contains("会话仍暂停") && model.sessionChoices.isEmpty)
        try expect(.bad, exitLock.merging(["timeout_recovery": 1]) { _, v in v }, guardChanges: timeout)
        precondition(model.resolution.contains("1/2") && !model.resolution.contains("无需手动操作"))
        try expect(.stale, exitLock.merging(["updated_at": now - 35]) { _, v in v }, guardChanges: timeout)
        precondition(!model.exitIsolation && model.exitPolicyText == nil)
        for action in ["pause", "unknown"] {
            try expect(.bad, exitLock.merging(["claude_risk_action": action]) { _, v in v }, guardChanges: timeout)
            precondition(!model.exitIsolation && model.exitPolicyText == nil && !model.resolution.contains("手动重开"))
        }
        try expect(.bad, isolated, guardChanges: timeout)
        precondition(!model.exitIsolation && model.exitPolicyText == nil)
        precondition(model.lockCause == .timeout && model.badge == "预防性锁定")
        precondition(model.resolution.contains("仍在隔离") && model.exitVerdict.tone == .neutral)
        precondition(!model.exitVerdict.text.contains("不在白名单"))
        precondition(model.status?.quick_checks?.map(\.label) == ["出口匹配", "波动后确认", "两次超时"])
        let checks = model.status!.quick_checks!
        precondition(checks[0].stageDetail == nil && checks[0].descriptionText == checks[0].detail)
        precondition(checks[1].stageDetail == "单次请求 · 路由与解析 23 ms · TCP 连接 0 ms · TLS 握手 2143 ms · 等待首字节 64 ms")
        precondition(checks[2].stageDetail == "单次请求 · 路由与解析 9 ms · TCP 连接 15 ms")
        precondition(checks[2].descriptionText.contains("两次超时") && checks[2].descriptionText.contains("15 ms"))
        // The daemon's own unlock is announced only while every condition for it holds.
        func waiting(_ clean: Int, _ need: Int, _ more: [String: Any] = [:]) -> [String: Any] {
            exitLock.merging(["auto_unlock": ["clean": clean, "need": need]]) { _, v in v }.merging(more) { _, v in v }
        }
        precondition(model.autoUnlock == nil && model.stageTone == .warn && model.stageTitle == "已拦住 Claude")
        try expect(.bad, waiting(0, 5), guardChanges: timeout)
        precondition(model.autoUnlock == NGAutoUnlock(clean: 0, need: 5) && model.resolution.contains("不用你动手") && model.resolution.contains("5 秒"))
        try expect(.bad, waiting(38, 60), guardChanges: timeout)
        precondition(model.resolution.contains("22 秒") && model.resolution.contains("自动解锁"))
        for (fields, extra) in [(waiting(61, 60), [:]), (waiting(0, 0), [:]), (waiting(0, 5, ["claude_block": false]), [:]),
                                (waiting(0, 5), ["manual_required": true]), (waiting(0, 5), ["reason_codes": ["egress_claude"]])]
            as [([String: Any], [String: Any])] {
            try expect(.bad, fields, guardChanges: timeout.merging(extra) { _, v in v })
            precondition(model.autoUnlock == nil && !model.resolution.contains("不用你动手"))
        }
        try expect(.bad, isolated, guardChanges: timeout)
        let second = try JSONDecoder().decode(NGQuick.self, from: JSONSerialization.data(withJSONObject:
            history[0].merging(["outcome": "reverified", "peer": "matched"]) { _, v in v }))
        precondition(second.plainLabel.contains("第二检测点") && checks[1].plainLabel == "卡了一下，出口正确")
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
        precondition(model.status?.quick_checks?.map(\.label) == ["复核通过", "转入出口复核"])
        precondition(model.status?.quick_checks?.last?.detail.contains("3 次超时") == true)
        precondition(model.status?.displayedExits == nil && model.exitVerdict.tone != .ok)
        let reviewNodes = chainNodes(model.status, overall: model.overall)
        precondition(reviewNodes.last?.detail == "暂停启动")
        precondition(reviewNodes.contains { $0.title == "Claude 出口" && $0.detail == "复核中" && $0.tone == .warn })
        precondition(!reviewNodes.contains { $0.detail.contains("203.0.113.8") })
        let desktop: [String: Any] = ["main_running": true, "checked_at": now, "count": 1]
        try expect(.warn, review.merging(["claude": desktop]) { _, v in v })
        precondition(model.summaryTitle.contains("保留当前会话") && model.headline.contains("尚未隔离"))
        precondition(model.resolution.contains("自动恢复") && model.headline.contains("持续异常会隔离"))
        // A review can follow an interrupted response without a single timeout.
        let interrupted = history[0].merging(["outcome": "reviewing"]) { _, v in v }
        for process in [desktop, ["main_running": false, "checked_at": now, "count": 0]] {
            try expect(.warn, review.merging(["claude": process, "quick_checks": [interrupted]]) { _, v in v })
            precondition(model.reviewingTimeout && !model.canLaunchClaude && model.lockCause == nil)
            precondition(model.summaryTitle.contains("出口复核中") && !model.summaryTitle.contains("超时"))
            precondition(model.resolution.contains("已有连接仍可能通信") && model.resolution.contains("NetGuard 启动入口已暂停"))
            precondition(model.status?.quick_checks?.first?.detail.contains("超时") == false)
            precondition(model.exitVerdict.tone == .neutral && model.status?.displayedExits == nil)
        }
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
        precondition(!model.checkingContinuity && model.canLaunchClaude && model.exitVerdict.tone == .ok)

        var held = isolated
        held["session_hold"] = true
        held["session_count"] = 3
        held["flow_authorized"] = false
        try expect(.bad, held, guardChanges: timeout)
        precondition(model.badge == "会话已暂停" && model.resolution.contains("3 个") && !model.canLaunchClaude)
        try expect(.bad, held.merging(["session_count": 0]) { _, v in v }, guardChanges: timeout)
        precondition(model.heldCount == nil)

        // The control helper can return before the sampler grants new flows.
        // A zero count in that CLI snapshot is not a session recovery.
        for phase in ["initializing", "unverified"] {
            let transition: [String: Any] = ["session_hold": true, "session_count": 0, "phase": phase,
                                            "flow_authorized": false, "observations": [:],
                                            "last_event": ["type": "release_pending", "ts": now]]
            try expect(.warn, transition, guardChanges: ["last_check": 0])
            precondition(model.sessionRecovery == .checking && model.badge == "恢复核验中")
            precondition(model.headline.contains("尚未恢复") && !model.headline.contains("解锁"))
            precondition(chainNodes(model.status, overall: .warn).last?.detail == "恢复核验中")
            try expect(.stale, transition.merging(["updated_at": now - 31]) { _, v in v })
            precondition(model.sessionRecovery == nil)
        }
        var waiting = held
        waiting["session_waiting"] = true
        waiting["session_wait_reason"] = "仍有可用的旧连接。"
        waiting["timeout_recovery"] = 1
        for count in [3, 1] {
            waiting["session_count"] = count
            try expect(.bad, waiting, guardChanges: timeout)
            precondition(model.sessionRecovery == .waiting && model.badge == "仍在隔离")
            precondition(model.summaryTitle.contains("旧连接") && model.timeoutProgress == nil)
            precondition(model.resolution.contains("仍有可用的旧连接。会话仍暂停"))
            precondition(model.headline.contains("核验并解锁") && !model.headline.contains("自动解锁"))
            precondition(model.exitVerdict.tone != .ok && !model.canLaunchClaude)
        }
        try expect(.bad, waiting.merging(["session_count": 0]) { _, v in v }, guardChanges: timeout)
        precondition(model.sessionRecovery == nil && !model.headline.contains("旧连接"))
        let choice: [String: Any] = ["ticket": String(repeating: "a", count: 64),
                                      "kind": "embedded", "count": 1, "late": false, "blocked": true,
                                      "started": now - 170]
        // The same socket can be represented by a single embedded unit and
        // a larger detached family. Never infer a blocker from a count alone.
        let parent = choice.merging(["ticket": String(repeating: "b", count: 64),
                                     "kind": "detached", "count": 2]) { _, v in v }
        let unrelated = choice.merging(["ticket": String(repeating: "c", count: 64),
                                        "kind": "cli", "blocked": false]) { _, v in v }
        let incident = timeout.merging(["since": now - 85, "triggers": 7, "manual_required": true]) { _, v in v }
        let halfClosed = waiting.merging(["session_count": 3, "session_choices": [unrelated, parent, choice],
                                          "session_half_closed": true, "session_stage": "expired",
                                          "session_wait_reason": "内置 Code · 半关闭 TCP ×1"]) { _, v in v }
        // A change in policy must never discard an old held journal.
        try expect(.bad, halfClosed.merging(["claude_risk_action": "exit"]) { _, v in v }, guardChanges: incident)
        precondition(!model.exitIsolation && model.exitPolicyText == nil && model.waitingOnHalfClose)
        precondition(model.blockedChoices.count == 2 && !model.resolution.contains("手动重开"))
        let emptyJournal = held.merging(["session_count": 0, "claude_risk_action": "exit"]) { _, v in v }
        try expect(.bad, emptyJournal, guardChanges: incident)
        precondition(!model.exitIsolation && model.exitPolicyText == nil)
        try expect(.bad, halfClosed, guardChanges: incident)
        let original = model.status!.guardInfo!
        precondition(model.blockedChoices.map(\.kind) == ["embedded", "detached"])
        precondition(model.waitingOnHalfClose && !model.recoveryInFlight && !model.canLaunchClaude)
        precondition(model.summaryTitle.contains("半关闭") && model.resolution.contains("处理旧连接"))
        precondition(!model.resolution.contains("重试") && !model.resolution.contains("自动解锁"))
        let unit = model.blockedChoices[0]
        precondition(model.canClose(unit, blockerOnly: true) && !unit.title.contains(unit.ticket))
        precondition(!model.canClose(model.sessionChoices[0], blockerOnly: true))
        precondition(!model.canOfferVerification(after: unit, incident: original))
        let clear = held.merging(["session_stage": "verify", "session_count": 1,
                                  "session_choices": [unrelated]]) { _, v in v }
        try expect(.bad, clear, guardChanges: incident)
        precondition(model.canOfferVerification(after: unit, incident: original))
        precondition(!model.waitingOnHalfClose && !model.canClose(unit, blockerOnly: true))
        for delta in [["triggers": 8], ["since": now - 1]] as [[String: Any]] {
            try expect(.bad, clear, guardChanges: incident.merging(delta) { _, v in v })
            precondition(!model.canOfferVerification(after: unit, incident: original))
        }
        for delta in [["session_until": now + 12], ["session_risk": "出口发生变化"],
                      ["session_choices": [parent]], ["session_stage": "tunnel"]] as [[String: Any]] {
            try expect(.bad, clear.merging(delta) { _, v in v }, guardChanges: incident)
            precondition(!model.canOfferVerification(after: unit, incident: original))
        }
        for delta in [["session_choices": [choice, choice]], ["session_choices": [unrelated]],
                      ["session_choices": [choice.merging(["blocked": false]) { _, v in v }]],
                      ["session_choices": [parent, choice.merging(["ticket": "invalid"]) { _, v in v }]],
                      ["session_risk": "出口发生变化"], ["killswitch_complete": false]] as [[String: Any]] {
            try expect(.bad, halfClosed.merging(delta) { _, v in v }, guardChanges: incident)
            precondition(model.blockedChoices.isEmpty && !model.waitingOnHalfClose)
            precondition(!model.canClose(unit, blockerOnly: true) && !model.resolution.contains("处理旧连接"))
        }
        try expect(.stale, halfClosed.merging(["updated_at": now - 38]) { _, v in v }, guardChanges: incident)
        precondition(!model.canClose(unit, blockerOnly: true) && !model.waitingOnHalfClose)
        let exampleBuild = 123
        let checking = held.merging(["session_stage": "tunnel", "session_until": now + 50,
                                     "build": exampleBuild, "session_choices": [choice]]) { _, v in v }
        try expect(.bad, checking, guardChanges: timeout)
        precondition(model.sessionRecovery == .checking && !model.canLaunchClaude)
        precondition(model.sessionChoices.count == 1 && model.sessionChoices[0].title.contains("内置 Code"))
        precondition(model.sessionChoices[0].title.contains(fmtTime(now - 170)))
        precondition(model.recoveryInFlight)
        precondition(model.status?.versionLabel.contains("构建 \(exampleBuild)") == true)
        try expect(.bad, checking.merging(["session_risk": "出口发生变化", "session_waiting": true]) { _, v in v },
                   guardChanges: timeout)
        precondition(model.sessionRecovery == nil && model.headline.contains("出口发生变化"))
        precondition(!model.recoveryInFlight)
        try expect(.bad, checking.merging(["session_until": now - 1]) { _, v in v }, guardChanges: timeout)
        precondition(model.sessionRecovery == nil)
        try expect(.stale, checking.merging(["updated_at": now - 38]) { _, v in v }, guardChanges: timeout)
        precondition(model.sessionChoices.isEmpty)
        waiting.removeValue(forKey: "session_wait_reason")
        try expect(.bad, waiting, guardChanges: ["lockdown": true, "reason_codes": ["session_waiting"]])
        precondition(model.resolution.contains("旧连接状态未确认"))
        try expect(.bad, waiting, guardChanges: ["lockdown": true, "reason_codes": ["egress_claude"]])
        precondition(model.sessionRecovery == nil && model.summaryTitle == "出口不在白名单")
        try expect(.bad, waiting.merging(["killswitch_complete": false]) { _, v in v }, guardChanges: timeout)
        precondition(model.sessionRecovery == nil && model.headline.contains("断网保护"))
        try expect(.stale, waiting.merging(["updated_at": now - 31]) { _, v in v }, guardChanges: timeout)
        precondition(model.sessionRecovery == nil && model.heldCount == nil)
        for flag in ["session_hold", "session_waiting"] {
            try expect(.warn, [flag: true])
            precondition(!model.canLaunchClaude && model.sessionRecovery == nil)
        }
        // Historical events alone must not drive the action buttons or current status.
        try expect(.ok, ["last_event": ["type": "session_waiting", "ts": now]])
        precondition(model.sessionRecovery == nil && model.canLaunchClaude)

        var automatic = isolated
        automatic["flow_authorized"] = false
        automatic["quick_checks"] = [third]
        for i in [0, 1] {
            automatic["timeout_recovery"] = i
            try expect(.bad, automatic, guardChanges: timeout)
            precondition(model.timeoutProgress == i && model.summaryTitle.contains("\(i)/2"))
            precondition(!model.canLaunchClaude && model.resolution.contains("仍在隔离"))
            precondition(model.status?.quick_checks?.first?.label == "三次超时")
            try expect(.bad, automatic, guardChanges: ["lockdown": true, "reason_codes": ["unverified"],
                                                      "reasons": ["检测页响应不完整"]])
            precondition(model.timeoutProgress == i && model.summaryTitle.contains("检测中断"))
            precondition(!model.canLaunchClaude && !model.summaryTitle.contains("超时"))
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
        precondition(model.summaryTitle == "出口不在白名单" && model.badge == "已锁定")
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
