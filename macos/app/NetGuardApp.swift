// NetGuard for macOS — menu bar icon and workbench window.
// Built on the user's Mac by install.sh:  xcrun swiftc -O -swift-version 5 -parse-as-library NetGuardApp.swift
// The app runs as the normal user and only READS /Library/NetGuard/status.json and events.jsonl.
// Admin actions use system authentication. Checked release uses the narrow local helper.

import AppKit
import SwiftUI
import IOKit.ps

// Keep the property wrapper on SDKs where @State also names a macro
// whose compiler plugin ships with Xcode but not Command Line Tools.
private typealias ViewState<Value> = SwiftUI.State<Value>

let ngRoot = "/Library/NetGuard"
let ngCLI = "/Library/NetGuard/bin/netguard"
let recoverCommand = "/Applications/NetGuard 紧急恢复.command"

// A conservative lower bound for the supported macOS releases. Advisory only.
func clockWarning(at now: TimeInterval) -> String? {
    guard now < 1_577_836_800 else { return nil }  // 2020-01-01 UTC
    return "系统日期异常。请在“系统设置 → 通用 → 日期与时间”核对日期和时区。隧道未就绪时自动校时可能受限。离线时可对照可信设备按本机时区校准，再等待出口复核。请保留断网保护。"
}

func withdrawalWarning(at now: TimeInterval, emergency: Bool) -> String {
    let risk = emergency
        ? "紧急恢复会移除 NetGuard 的全部过滤规则并解除 Claude 锁定。真实 IP 可能暴露，请先退出 Claude 和浏览器。"
        : "关闭断网保护会同时解除 Claude 的锁定与隔离，代理断开时可能暴露真实 IP。"
    guard clockWarning(at: now) != nil else { return risk }
    return "系统日期异常，建议先取消。断网时也能在“日期与时间”中对照可信设备按本机时区校准。关闭保护无法纠正系统日期。\n\n" + risk
}

// A local advisory only. Do not couple battery status to network policy.
enum PowerNotice: Equatable {
    case low, critical

    var title: String {
        self == .critical ? "电量极低，请立即接电" : "正在使用电池，合盖前请接电"
    }
    var detail: String {
        self == .critical ? "请先保存工作。电池接近耗尽，持续运行可能会导致意外关机。"
                          : "熄屏后，保持唤醒的 Mac 仍会耗电。如需长时间运行，请接好电源并确认充电状态。"
    }

    static func percentage(_ source: [String: Any]) -> Int? {
        guard source[kIOPSTypeKey] as? String == kIOPSInternalBatteryType,
              source[kIOPSIsPresentKey] as? Bool == true,
              source[kIOPSPowerSourceStateKey] as? String == kIOPSBatteryPowerValue,
              source[kIOPSIsChargingKey] as? Bool == false,
              let current = source[kIOPSCurrentCapacityKey] as? Int,
              let maximum = source[kIOPSMaxCapacityKey] as? Int,
              maximum > 0, (0...maximum).contains(current) else { return nil }
        return Int(100 * Double(current) / Double(maximum))
    }

    static func readPercentage() -> Int? {
        guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let sources = IOPSCopyPowerSourcesList(info)?.takeRetainedValue() as? [CFTypeRef]
        else { return nil }
        return sources.compactMap { item -> Int? in
            guard let data = IOPSGetPowerSourceDescription(info, item)?.takeUnretainedValue()
                    as? [String: Any] else { return nil }
            return percentage(data)
        }.min()
    }

    // Hysteresis prevents a fluctuating estimate from repeating the alert.
    static func next(_ percent: Int?, previous: PowerNotice?) -> PowerNotice? {
        guard let percent, (0...100).contains(percent) else { return nil }
        if percent <= 10 || (previous == .critical && percent <= 12) { return .critical }
        if percent <= 30 || (previous != nil && percent <= 32) { return .low }
        return nil
    }
}

// Do not replay a future cleanup timestamp as a new incident.
func freshCleanup(at: TimeInterval, now: TimeInterval) -> Bool {
    at > 0 && at <= now && now - at < 60
}

// MARK: - Data (every field optional: an unexpected value must never blank the whole UI)

struct NGIntegrity: Decodable {
    var pf_enabled: Bool?
    var main_anchor_ref: Bool?
    var rules_match: Bool?
    var rule_count: Double?
    var token_live: Bool?
    var complete: Bool?
}

struct NGGuard: Decodable {
    var enabled: Bool?
    var lockdown: Bool?
    var since: Double?
    var reasons: [String]?
    var reason_codes: [String]?
    var last_check: Double?
    var last_findings: [String]?
    var last_verified: Double?
    var check_error: String?
    var manual_required: Bool?
    var triggers: Double?
    var grace_until: Double?
    var duration: Double?
}

struct NGCore: Decodable {
    var running: Bool?
    var privileged: Bool?
}

struct NGFlClash: Decodable {
    var mode: String?
    var path: String?
    var mtime: Double?
    var client: String?
    var ambiguous: Bool?
}

struct NGClaudeGuard: Decodable {
    var installed: Bool?
    var fresh: Bool?
    var age: Double?
    var state: String?
    var ip: String?
    var error: String?
    var protection_enabled: Bool?
    var helper_loaded: Bool?
    var network_ok: Bool?
    var network_blocked: Bool?
    var ordinary_exit_allowed: Bool?
    var observed_exit_allowed: Bool?
    var cli_hooked: Bool?
    var app_path: String?
    var app_path_ok: Bool?
    var cli_path_ok: Bool?
    var app_installed: [String]?
    var cli_installed: [String]?
    var cg_patch: String?
}

struct NGObs: Decodable {
    var checked_at: Double?
    var identity: String?
    var tun_binding: String?
    var path_changed: Bool?
    var dns_pending: Bool?
    var ordinary_whitelist_entry: String?
    var claude_whitelist_entry: String?
    var egress: String?
    var egress_ok: Bool?
    var claude_egress: String?
    var claude_egress_ok: Bool?
    var egress_why: String?
    var claude_egress_why: String?
    /// false when NetGuard only checks Claude's exit (exit_check "claude").
    var egress_checked: Bool?
    var core: NGCore?
    var tun: String?
    var route: String?
    var flclash_ui: Bool?
    var flclash: NGFlClash?
    var claudeguard: NGClaudeGuard?
    var exempt_others: [String]?
    var proxy_up: Bool?
    var proxy_down_direct: Bool?

    /// Whether the ordinary exit decides anything; false = shown for information only.
    var ordinaryChecked: Bool { egress_checked != false }
    /// The daemon parses CIDR and IPv6. Keep a matched probe distinct from an authorized flow.
    func matchLabel(_ entry: String) -> String {
        var routes = [String]()
        if entry == ordinary_whitelist_entry && egress_ok == true && egress?.isEmpty == false {
            routes.append("普通流量")
        }
        if entry == claude_whitelist_entry && claude_egress_ok == true && claude_egress?.isEmpty == false {
            routes.append("claude.ai")
        }
        return routes.joined(separator: " · ")
    }

    var exitMissingFromClaudeGuard: String? {
        guard egress_ok == true, claudeguard?.fresh == true,
              claudeguard?.ordinary_exit_allowed == false else { return nil }
        return egress
    }
}

struct NGClaudeProc: Decodable {
    var pid: Double?
    var name: String?
    var role: String?
    var origin: String?
    var path: String?
}

struct NGCleanup: Decodable {
    var at: Double?
    var cleaned: [NGClaudeProc]?
    var failed: [NGClaudeProc]?
}

struct NGClaude: Decodable {
    var main_running: Bool?
    var count: Double?
    var processes: [NGClaudeProc]?
    var policy: String?
    var cleaning: Double?
    var checked_at: Double?
    var last_cleanup: NGCleanup?
}

// Process data is independent of the network verdict. A CLI write can carry an older sample.
enum ProcessScope: String, CaseIterable {
    case all = "全部", desktop = "桌面版", code = "Claude Code", updater = "更新程序"

    var tint: Color {
        switch self {
        case .all: return .secondary
        case .desktop: return processAccent
        case .code: return adaptive(0x3663BC, 0x84ACFF)
        case .updater: return adaptive(0x8552AE, 0xCEA3FF)
        }
    }
    var icon: String {
        switch self {
        case .all: return "square.stack.3d.up"
        case .desktop: return "macwindow"
        case .code: return "terminal"
        case .updater: return "arrow.triangle.2.circlepath"
        }
    }
}

extension NGClaudeProc {
    var scope: ProcessScope? {
        if role == "updater" { return .updater }
        if origin == "desktop" { return .desktop }
        if origin == "cli" { return .code }
        return nil
    }
    var pidText: String {
        guard let pid, let number = Int32(exactly: pid), number > 0 else { return "—" }
        return String(number)
    }
    var roleLabel: String { roleNames[role ?? ""] ?? "其他进程" }
}

struct ProcessSample {
    let checked: Double?
    let isStale: Bool
    private(set) var count: Int?
    private(set) var mainRunning: Bool?
    private(set) var cleaning = 0
    private(set) var rows = [NGClaudeProc]()

    init(_ data: NGClaude?, now: Double) {
        checked = data?.checked_at.flatMap { $0.isFinite && $0 > 0 ? $0 : nil }
        isStale = checked.map { now < $0 || now - $0 >= 30 } ?? false
        guard let data, checked != nil, !isStale, let total = data.count.flatMap(Int.init(exactly:)),
              total >= 0, total > 0 || data.main_running != true else { return }
        let list = data.processes ?? []
        guard list.count <= total, data.main_running != false || !list.contains(where: { $0.role == "main" }) else { return }
        count = total
        mainRunning = data.main_running
        cleaning = max(0, data.cleaning.flatMap(Int.init(exactly:)) ?? 0)
        let order = ["main": 0, "cli": 1, "helper": 2, "descendant": 3, "updater": 4]
        rows = list.sorted {
            (order[$0.role ?? ""] ?? 5, $0.pid ?? 0) < (order[$1.role ?? ""] ?? 5, $1.pid ?? 0)
        }
    }

    var isPartial: Bool { rows.count < (count ?? 0) }
    var countText: String { count.map(String.init) ?? "—" }
    var stamp: String { String(fmtTime(checked).suffix(8)) }
    var desktopLabel: String {
        guard count != nil else { return isStale ? "采样已过期" : "等待采样" }
        guard let mainRunning else { return "桌面版待确认" }
        return mainRunning ? "桌面版运行中" : "桌面版未运行"
    }
    var caption: String {
        if count == nil { return isStale ? "数据已过期，等待后台更新" : "暂时没有有效的进程数据" }
        if cleaning > 0 { return "正在清理 \(cleaning) 个进程" }
        if isPartial { return "共 \(countText) 个，仅列出 \(rows.count) 个" }
        return desktopLabel
    }
    func matching(_ scope: ProcessScope, query: String = "") -> [NGClaudeProc] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return rows.filter { row in
            (scope == .all || row.scope == scope) && (needle.isEmpty || row.pidText.contains(needle)
                || row.name?.localizedCaseInsensitiveContains(needle) == true)
        }
    }
}

struct NGUpdateStep: Decodable {
    var action: String?
    var note: String?
    var commit: String?
    var version: String?
    var ok: Bool?

    var title: String {
        switch action {
        case "hold": return "暂缓安装"
        case "error": return "更新检查出错"
        case "failed": return "更新失败"
        case "install": return ok == true ? "已安装更新" : (ok == false ? "安装失败" : "安装结果待确认")
        case "current": return "无需更新"
        case "wait": return "等待更新条件"
        case "skip", "record": return "未安装更新"
        case "off": return "自动更新已关闭"
        case "busy": return "已有更新任务"
        default: return "更新结果待确认"
        }
    }

    var summary: String {
        guard let note, !note.isEmpty, note != title else { return title }
        return title + " · " + note
    }
}

struct NGUpdateLast: Decodable {
    var netguard: NGUpdateStep?
    var claudeguard: NGUpdateStep?

    // osascript wraps nonzero exits in a diagnostic. Only trust the structured updater result.
    static func parse(_ output: String) -> NGUpdateLast? {
        guard let first = output.firstIndex(of: "{"), let last = output.lastIndex(of: "}"), first < last else { return nil }
        return try? JSONDecoder().decode(Self.self, from: Data(output[first...last].utf8))
    }

    func details(firstLine: String? = nil) -> String {
        var lines = [firstLine ?? netguard?.summary ?? "更新结果待确认"]
        if let cg = claudeguard, cg.action != "off", let note = cg.note {
            lines.append("ClaudeGuard · " + note)
        }
        return lines.joined(separator: "\n")
    }

    var warning: Bool {
        netguard?.ok == false || ["hold", "error", "failed"].contains(netguard?.action ?? "")
            || ["error", "failed"].contains(claudeguard?.action ?? "")
    }
}

struct NGUpdate: Decodable {
    var enabled: Bool?
    var branch: String?
    var policy_error: String?
    var installed: String?
    var last_check: Double?
    var soak_hours: Double?
    var last: NGUpdateLast?
    var claudeguard_installed: String?

    var policyKnown: Bool {
        policy_error == nil && enabled != nil && branch?.isEmpty == false
    }
}

struct NGDirectCheck: Decodable {
    var at: Double?
    var via: String?
    var moved: [String]?
    var primary: Bool?
    var main_complete: Int?
    var main_total: Int?

    var anomaly: Bool { moved?.isEmpty == false }
    var primaryVerified: Bool { primary == true && moved?.isEmpty == true }

    var coverage: String? {
        guard let done = main_complete, let count = main_total, done >= 0, count > 0, count >= done,
              let at, at > 0, at <= Date().timeIntervalSince1970 else { return nil }
        return "\(done)/\(count)"
    }

    var summary: (text: String, tone: Tone) {
        if let ips = moved, !ips.isEmpty {
            return ("发现官方网段外的主站地址 " + ips.joined(separator: "、"), .bad)
        }
        guard primaryVerified else {
            let suffix = coverage.map { "（主站域名已核验 \($0)）" } ?? ""
            return ("claude.ai 的地址尚未完整核验" + suffix, .warn)
        }
        guard let coverage, let done = main_complete, let count = main_total, done > 0 else {
            return ("主站域名核验记录不完整", .warn)
        }
        let label = "\(coverage) 个主站域名已核验"
        if done < count { return ("\(label)，其余待确认", .warn) }
        return ("\(label)，均在官方网段内（\(fmtTime(at))）", .ok)
    }
}

struct NGSource: Decodable {
    var repo: String?
    var commit: String?
    var user: String?
    var installed_at: String?
}

struct NGReason: Decodable {
    var code: String?
    var text: String?
    var level: String?
    var why: String?
}

struct IncidentDetail: Decodable {
    let incident: Int?
    let attempt: Int?
    enum CodingKeys: String, CodingKey { case incident, attempt }
    init(from decoder: Decoder) throws {
        let values = try? decoder.container(keyedBy: CodingKeys.self)
        incident = try? values?.decode(Int.self, forKey: .incident)
        attempt = try? values?.decode(Int.self, forKey: .attempt)
    }
}

struct NGEvent: Decodable {
    var detail: IncidentDetail?
    var ts: Double?
    var type: String?
    var severity: String?
    var summary: String?
    var reasons: [NGReason]?

    var category: String? {
        guard type == "trigger" else { return nil }
        return LockCause(codes: reasons?.compactMap(\.code) ?? [], details: reasons?.compactMap(\.text) ?? []).title
    }
}

/// Never infer a leak or an authorization from timing data.
enum LockCause {
    case wrongExit, proxy, timeout, missing, rules, other

    init(codes: [String], details: [String]) {
        let keys = Set(codes)
        if !keys.isDisjoint(with: ["egress", "egress_claude"]) { self = .wrongExit }
        else if !keys.isDisjoint(with: ["killswitch", "pf_bypass", "anthropic_moved"]) { self = .rules }
        else if keys.contains("proxy_down") { self = .proxy }
        else if keys == ["unverified"] {
            self = details.contains(where: { $0.contains("超时") }) ? .timeout : .missing
        } else { self = .other }
    }

    var title: String {
        switch self {
        case .wrongExit: return "出口不在白名单"
        case .proxy: return "代理未就绪"
        case .timeout: return "出口核验超时"
        case .missing: return "出口未确认"
        case .rules: return "防护规则异常"
        case .other: return "保护条件未满足"
        }
    }
}

struct NGQuick: Decodable {
    let at: Double
    let ms: Int
    let attempts: Int
    let timeouts: Int
    let outcome: String
    let stages: [String: Int]?

    var label: String {
        switch outcome {
        case "matched": return attempts == 2 ? "两次结果一致" : "出口匹配"
        case "confirmed": return "波动后确认"
        case "reviewing": return "转入出口复核"
        case "reverified": return "复核通过"
        case "full_check": return "等待完整核验"
        case "egress_claude": return "出口不匹配"
        case "proxy_down": return "代理未就绪"
        case "unverified":
            if attempts == 3 && timeouts == 3 { return "三次超时" }
            return attempts == 2 && timeouts == 2 ? "两次超时" : "出口未确认"
        default: return "结果未知"
        }
    }
    var color: Color {
        switch outcome {
        case "matched": return adaptive(0x168568, 0x4AC999)
        case "confirmed", "reverified": return adaptive(0x1866B0, 0x6BB8FF)
        case "egress_claude": return .red
        default: return .orange
        }
    }
    var detail: String {
        let count = timeouts > 0 && !label.hasSuffix("次超时") ? " · \(timeouts) 次超时" : ""
        return "\(fmtTime(at).suffix(8))  \(label) · \(ms) ms · \(attempts) 次请求" + count
    }

    // The round can contain overlapping requests. Stage timings belong to one only.
    var stageDetail: String? {
        guard let stages else { return nil }
        let names = [("resolve_ms", "路由与解析"), ("connect_ms", "TCP 连接"),
                     ("tls_ms", "TLS 握手"), ("first_byte_ms", "等待首字节")]
        let parts = names.compactMap { key, name -> String? in
            guard let value = stages[key], value >= 0 else { return nil }
            return "\(name) \(value) ms"
        }
        return parts.isEmpty ? nil : "单次请求 · " + parts.joined(separator: " · ")
    }

    var descriptionText: String {
        [detail, stageDetail].compactMap { $0 }.joined(separator: "\n")
    }
}

/// This read-only report can never authorize an operation, including on newer daemons.
struct EgressReview: Decodable {
    enum Code: String, Decodable {
        case observed, mismatch, unavailable, noTarget = "no_target", isolated, unconfirmed
    }

    let code: Code
    let headline: String
    let detail: String
    let nextStep: String
    let validUntil: Double?
    let claudeTargetMatch: Bool?

    var tone: Tone { code == .mismatch ? .bad : .warn }

    private enum CodingKeys: String, CodingKey {
        case code, headline, detail, nextStep = "next_step", validUntil = "valid_until", canActivate = "can_activate"
        case claudeTargetMatch = "claude_target_match"
    }

    // A damaged or unfamiliar report must not hide existing isolation or local recovery controls.
    init(from decoder: Decoder) throws {
        guard let fields = try? decoder.container(keyedBy: CodingKeys.self),
              (try? fields.decode(Bool.self, forKey: .canActivate)) == false,
              let code = try? fields.decode(Code.self, forKey: .code),
              let headline = try? fields.decode(String.self, forKey: .headline), !headline.isEmpty,
              let detail = try? fields.decode(String.self, forKey: .detail), !detail.isEmpty,
              let next = try? fields.decode(String.self, forKey: .nextStep), !next.isEmpty else {
            self = .missing
            return
        }
        self.code = code
        self.headline = code == .observed ? "出口抽查匹配，末端未验证" : headline
        self.detail = detail
        self.nextStep = next
        self.validUntil = try? fields.decode(Double.self, forKey: .validUntil)
        self.claudeTargetMatch = try? fields.decode(Bool.self, forKey: .claudeTargetMatch)
    }

    private init(_ headline: String, _ detail: String) {
        code = .unavailable
        self.headline = headline
        self.detail = detail
        nextStep = "请等待后台返回新的预检结果。"
        validUntil = nil
        claudeTargetMatch = nil
    }

    static let missing = EgressReview("单一出口未验证", "后台未提供可用的单一出口预检结果。")
    static let expired = EgressReview("出口抽查待更新", "当前没有有效的出口抽查结果，无法确认整机公网出口。")
}

/// Legacy policy only. The backend owns the target and the timer.
struct NGStrict: Decodable {
    var mode: String?
    var reason: String?
    var remaining: Int?
    var target: String?
    var verified_at: Double?
    var available: Bool?
    var ttl: Double?
}

enum StrictState: Equatable {
    case unavailable, off, active, blocked, paused(Int), unknown

    var label: String {
        switch self {
        case .unavailable: return "后台未提供"
        case .off: return "未开启"
        case .active: return "旧规则运行中"
        case .blocked: return "已请求阻断"
        case .paused(let remaining): return String(format: "暂停中 · %02d:%02d", remaining / 60, remaining % 60)
        case .unknown: return "状态待核实"
        }
    }

    var tone: Tone {
        switch self {
        case .blocked: return .bad
        case .active, .unknown, .paused: return .warn
        case .off, .unavailable: return .neutral
        }
    }

    var message: String {
        switch self {
        case .unavailable, .off: return ""
        case .active: return "旧版出口限制仍在运行。暂停或关闭后，此界面无法重新开启。"
        case .blocked: return "已请求阻断公网。仅在需要恢复网络时暂停或关闭旧版限制。出口可能改变，Claude 锁定仍须核验并解锁。"
        case .paused: return "旧版限制暂停期间出口可能改变。到期将请求阻断公网并锁定 Claude。此界面无法重新开启旧版限制。"
        case .unknown: return "旧版限制状态异常或核验已过期，无法确认公网是否已阻断。"
        }
    }
}

enum StrictAction: String {
    case pause, off

    var label: String {
        switch self {
        case .pause: return "暂停旧版限制 15 分钟"
        case .off: return "关闭旧版限制"
        }
    }

    var warning: String {
        let precaution = "请先保存工作并退出浏览器、Claude 和其他联网应用。"
        switch self {
        case .pause: return precaution + "暂停后可能使用其他代理出口。15 分钟后将请求阻断公网并锁定 Claude。断网保护和现有 Claude 锁定保留。此界面无法重新开启旧版限制。"
        case .off: return precaution + "关闭后可能长期使用其他代理出口。断网保护和现有 Claude 锁定保留。此界面无法重新开启旧版限制。"
        }
    }
}

enum SessionRecovery {
    case checking, waiting
}

struct SessionChoice: Decodable, Identifiable, Equatable {
    let ticket: String
    let kind: String
    let count: Int
    let late: Bool
    let blocked: Bool
    let started: Double?
    var id: String { ticket }
    var name: String? {
        ["desktop": "桌面版及其子进程", "embedded": "内置 Code 及其子进程",
         "cli": "独立 Code 及其子进程", "detached": "桌面残留进程"][kind]
    }
    var valid: Bool {
        count > 0 && name != nil && ticket.utf8.count == 64 &&
        ticket.utf8.allSatisfy { "0123456789abcdef".utf8.contains($0) }
    }
    var title: String {
        let when = late ? "后加入" : "首次暂停"
        let stamp = started.map { " · " + fmtTime($0) + " 启动" } ?? ""
        return "\(name ?? "未确认") · \(count) 个进程 · \(when)" + stamp
    }
}

struct NGStatus: Decodable {
    var strict: NGStrict?
    private var egressReview: EgressReview?
    var exitCheck: String?

    /// Presentation only. This never participates in a launch or a release.
    func claudeTargetMatch(at now: Double) -> Bool? {
        let evidence = review(at: now)
        guard exitCheck == "claude", direct == false, proxyDown == "block",
              strictState(at: now) == .off, strict?.target?.isEmpty == false,
              evidence.code == .unavailable || evidence.code == .mismatch,
              let until = evidence.validUntil, until.isFinite, now < until, until <= now + 30,
              ready(at: now), freshObservation(at: now),
              let o = observations, o.egress_checked == false,
              let address = o.claude_egress, whitelist?.contains(address) == true,
              o.claude_egress_why == nil else { return nil }
        return evidence.claudeTargetMatch
    }

    func review(at now: Double) -> EgressReview {
        guard let review = egressReview else { return .missing }
        guard let stamp = updatedAt, stamp > 0, stamp <= now, now - stamp < 30 else { return .expired }
        if let deadline = review.validUntil, deadline > 0, now >= deadline { return .expired }
        guard review.code == .observed else { return review }
        guard let deadline = review.validUntil, deadline.isFinite, deadline > now,
              ready(at: now), freshObservation(at: now), direct == false,
              let o = observations, o.egress_checked == true,
              let ordinary = o.egress, !ordinary.isEmpty, ordinary == o.claude_egress,
              whitelist?.contains(ordinary) == true
        else { return .expired }
        return review
    }

    var strictConfigured: Bool { strict != nil && strict?.mode != "off" }

    func strictState(at now: Double) -> StrictState {
        guard let policy = strict else { return .unavailable }
        guard let stamp = updatedAt, stamp > 0, stamp <= now, now - stamp < 30 else { return .unknown }
        switch policy.mode {
        case "off": return .off
        case "blocked": return rulesVerified && phase != "degraded" && guardInfo?.check_error == nil ? .blocked : .unknown
        case "paused":
            guard rulesVerified, direct == false, let remaining = policy.remaining, (1...900).contains(remaining) else { return .unknown }
            let left = remaining - Int(now - stamp)
            return left > 0 ? .paused(left) : .unknown
        case "active":
            guard baseReady(at: now), direct == false, dnsBlock == true, observations?.flclash?.mode == "global",
                  observations?.egress_checked == true, observations?.egress == observations?.claude_egress,
                  policy.available == true, policy.target?.isEmpty == false,
                  let proof = policy.verified_at, let ttl = policy.ttl, ttl > 0, ttl <= 30,
                  proof == guardInfo?.last_verified, now - proof < ttl else { return .unknown }
            return .active
        default: return .unknown
        }
    }

    /// Keep local pause/off available even if network checks or the heartbeat fail.
    var strictActions: [StrictAction] {
        switch strict?.mode {
        case "paused": return [.off]
        case "active", "blocked": return [.pause, .off]
        default: return []
        }
    }

    var status_version: Int?
    var flow_authorized: Bool?
    var phase: String?
    var verification_ttl: Double?

    // Legacy updaters reported a cached branch head as "installed". Prefer the local source.
    var localCommit: String? {
        let fallback = update?.branch == nil ? nil : update?.installed
        guard let id = source?.commit ?? fallback, (7...40).contains(id.count),
              id.allSatisfy(\.isHexDigit) else { return nil }
        return id
    }

    var versionLabel: String {
        let suffix = localCommit.map { " · " + $0.prefix(7) } ?? ""
        let number = build.map { " · 构建 " + String($0) } ?? ""
        return (version ?? "版本未知") + number + suffix
    }

    // A live sampler can be retrying for longer than the last successful verification.
    func checksFresh(at now: Double) -> Bool {
        guard let check = guardInfo?.last_check,
              let heartbeat = updatedAt, let ttl = verification_ttl, ttl > 0, ttl <= 30,
              check <= heartbeat else { return false }
        return guardInfo?.check_error == nil && [check, heartbeat].allSatisfy {
            $0 > 0 && now >= $0 && now - $0 < ttl
        }
    }

    func verificationFresh(at now: Double) -> Bool {
        guard checksFresh(at: now), let proof = guardInfo?.last_verified, let check = guardInfo?.last_check,
              let ttl = verification_ttl else { return false }
        return proof > 0 && proof <= check && now - proof < ttl
    }

    var proxyVerified: Bool {
        guard let o = observations, let tun = o.tun, !tun.isEmpty else { return false }
        return o.proxy_up == true && o.proxy_down_direct != true && o.path_changed != true
            && o.core?.running == true && o.core?.privileged == true && o.route == tun
            && o.tun_binding?.isEmpty == false && o.identity?.isEmpty == false
            && o.flclash?.ambiguous != true && (requireGlobalMode == false || o.flclash?.mode == "global")
    }

    var rulesVerified: Bool {
        wantedKillswitch == true && killswitchComplete == true && integrity?.complete == true
            && integrity?.token_live == true && integrity?.pf_enabled == true
            && integrity?.main_anchor_ref == true && integrity?.rules_match == true
            && (integrity?.rule_count ?? 0) > 0
    }

    var exitsVerified: Bool {
        guard let o = observations, let list = whitelist, o.egress_checked != nil,
              let entry = o.claude_whitelist_entry, list.contains(entry),
              o.claude_egress?.isEmpty == false, o.claude_egress_ok == true else { return false }
        if !o.ordinaryChecked { return true }
        guard let ordinary = o.ordinary_whitelist_entry, list.contains(ordinary) else { return false }
        return o.egress?.isEmpty == false && o.egress_ok == true
    }

    var directSummary: (text: String, tone: Tone) {
        directCheck?.summary ?? ("待核对主站地址", .warn)
    }

    var directPending: Bool {
        direct == true && directSummary.tone == .warn
    }

    /// A partial secondary DNS report is a warning, independent of the daemon's launch decision.
    var authorizationIssue: String? {
        if sessionHold == true || sessionWaiting == true { return "暂停的会话尚未恢复" }
        if !proxyVerified { return "代理或 TUN 路由未确认" }
        if direct == true && directCheck?.primaryVerified != true { return directSummary.text }
        if status_version != 2 || flow_authorized == nil { return "尚未收到新连接授权状态" }
        if flow_authorized != true { return "后台未授权 Claude 新连接" }
        if !exitsVerified { return "出口与白名单的匹配记录不完整" }
        if observations?.checked_at != guardInfo?.last_verified { return "出口与授权的核验时间不一致" }
        return nil
    }

    func ready(at now: Double) -> Bool {
        strictConfigured ? strictState(at: now) == .active : baseReady(at: now)
    }

    func pendingRecovery(at now: Double) -> Bool {
        guard let until = sessionUntil, let updated = updatedAt, updated <= now, now - updated < 30,
              now < until, until - now <= 90, sessionRisk == nil,
              sessionHold == true, sessionStage != nil, phase == "isolated",
              guardInfo?.lockdown == true, claudeBlock == true, flow_authorized == false,
              rulesVerified, guardInfo?.check_error == nil else { return false }
        return true
    }

    func sessionRecovery(at now: Double) -> SessionRecovery? {
        guard status_version == 2, sessionHold == true, flow_authorized == false,
              let stamp = updatedAt, stamp > 0, stamp <= now, now - stamp < 30,
              rulesVerified, guardInfo?.enabled == true, guardInfo?.check_error == nil,
              !strictConfigured, direct == false, directCheck?.anomaly != true else { return nil }
        if sessionRisk != nil { return nil }
        if sessionWaiting == true, (sessionCount ?? 0) > 0 {
            guard phase == "isolated", claudeBlock == true, guardInfo?.lockdown == true,
                  pendingRecovery(at: now) ||
                  Set(guardInfo?.reason_codes ?? []).isSubset(of: ["unverified", "session_waiting"]) else { return nil }
            return .waiting
        }
        if pendingRecovery(at: now) { return .checking }
        guard phase == "initializing" || phase == "unverified",
              claudeBlock == false, guardInfo?.lockdown == false else { return nil }
        return .checking
    }

    private func baseReady(at now: Double) -> Bool {
        guard phase == "protected", timeoutReviewUntil == nil, continuityPending != true,
              verificationFresh(at: now), rulesVerified,
              guardInfo?.enabled == true, guardInfo?.lockdown == false,
              guardInfo?.last_findings?.isEmpty == true, guardInfo?.manual_required != true,
              claudeBlock == false, realip != true, directCheck?.anomaly != true,
              authorizationIssue == nil else { return false }
        return requireClaudeguard == false || claudeGuardStatus(self).tone == .ok
    }

    // Never show a previous match as the current IP while rechecking.
    var displayedExits: NGObs? {
        guard timeoutReviewUntil != nil || continuityPending == true, let o = observations else { return observations }
        if o.claude_egress != nil && o.claude_egress_ok == false { return o }
        return o.ordinaryChecked && o.egress != nil && o.egress_ok == false ? o : nil
    }

    // A probe can match while the daemon withholds a grant. Never display its IP
    // during continuity review, or attribute an earlier match to the current check.
    func freshObservation(at now: Double) -> Bool {
        guard checksFresh(at: now), let at = observations?.checked_at, let check = guardInfo?.last_check,
              let ttl = verification_ttl else { return false }
        return at > 0 && at <= check && now - at < ttl
    }

    var dnsPending: Bool {
        direct == true && directCheck?.moved?.isEmpty == true &&
            (directCheck?.primary == false || observations?.dns_pending == true)
    }

    func checkingContinuity(at now: Double) -> Bool {
        guard desktopContinuity == true, continuityPending == true, status_version == 2,
              phase == "unverified", flow_authorized == false, timeoutRecovery == nil,
              claudeBlock == false, realip != true, guardInfo?.enabled == true,
              guardInfo?.lockdown == false, guardInfo?.manual_required != true,
              checksFresh(at: now), rulesVerified, proxyVerified, displayedExits == nil,
              guardInfo?.last_findings?.isEmpty == true, directCheck?.anomaly != true,
              direct != true || directCheck?.primaryVerified == true || dnsPending
        else { return false }
        return requireClaudeguard == false || claudeGuardStatus(self).tone == .ok
    }

    func reviewingTimeout(at now: Double) -> Bool {
        guard continuityPending != true, let until = timeoutReviewUntil, let verified = guardInfo?.last_verified,
              let ttl = verification_ttl, now < until, until <= verified + ttl,
              status_version == 2, phase == "unverified", flow_authorized == false,
              claudeBlock == false, realip != true, timeoutRecovery == nil,
              guardInfo?.enabled == true, guardInfo?.lockdown == false,
              guardInfo?.last_findings?.isEmpty == true, guardInfo?.manual_required != true,
              verificationFresh(at: now), observations?.checked_at == verified,
              rulesVerified, proxyVerified, exitsVerified, directCheck?.anomaly != true,
              direct != true || directCheck?.primaryVerified == true else { return false }
        return requireClaudeguard == false || claudeGuardStatus(self).tone == .ok
    }

    var version: String?
    var build: Int?
    var updatedAt: Double?
    var wantedKillswitch: Bool?
    var killswitchComplete: Bool?
    var integrity: NGIntegrity?
    var claudeBlock: Bool?
    var realip: Bool?
    var dnsBlock: Bool?
    var guardInfo: NGGuard?
    var observations: NGObs?
    var whitelist: [String]?
    var requireClaudeguard: Bool?
    var requireGlobalMode: Bool?
    var interval: Double?
    var lastEvent: NGEvent?
    var source: NGSource?
    var claude: NGClaude?
    var proxyDown: String?
    var direct: Bool?
    var directBlock: Double?
    var directCheck: NGDirectCheck?
    var update: NGUpdate?
    var quick_checks: [NGQuick]?
    var sessionHold: Bool?
    var claudeRiskAction: String?
    var sessionCount: Int?
    var sessionWaiting: Bool?
    var sessionHalfClosed: Bool?
    var sessionWaitReason: String?
    var sessionNote: String?
    var sessionRisk: String?
    var sessionUntil: Double?
    var sessionStage: String?
    var sessionAttempts: Int?
    var sessionChoices: [SessionChoice]?
    var timeoutRecovery: Int?
    var timeoutReviewUntil: Double?
    var desktopContinuity: Bool?
    var continuityPending: Bool?

    enum CodingKeys: String, CodingKey {
        case status_version, flow_authorized, strict
        case exitCheck = "exit_check"
        case egressReview = "egress_review"
        case phase, verification_ttl, version, build, integrity, observations, whitelist, interval, realip, source, claude, direct, update, quick_checks
        case proxyDown = "proxy_down"
        case sessionHold = "session_hold"
        case claudeRiskAction = "claude_risk_action"
        case sessionCount = "session_count"
        case sessionWaiting = "session_waiting"
        case sessionHalfClosed = "session_half_closed"
        case sessionWaitReason = "session_wait_reason"
        case sessionNote = "session_note"
        case sessionRisk = "session_risk"
        case sessionUntil = "session_until"
        case sessionStage = "session_stage"
        case sessionAttempts = "session_attempts"
        case sessionChoices = "session_choices"
        case timeoutRecovery = "timeout_recovery"
        case timeoutReviewUntil = "timeout_review_until"
        case desktopContinuity = "desktop_continuity"
        case continuityPending = "continuity_pending"
        case directBlock = "direct_block"
        case directCheck = "direct_check"
        case updatedAt = "updated_at"
        case wantedKillswitch = "wanted_killswitch"
        case killswitchComplete = "killswitch_complete"
        case claudeBlock = "claude_block"
        case dnsBlock = "dns_block"
        case guardInfo = "guard"
        case requireClaudeguard = "require_claudeguard"
        case requireGlobalMode = "require_global_mode"
        case lastEvent = "last_event"
    }
}

enum Overall {
    case ok, warn, bad, off, stale

    var color: NSColor {
        switch self {
        case .ok: return .systemGreen
        case .warn: return .systemOrange
        case .bad: return .systemRed
        case .off: return .systemYellow
        case .stale: return .systemGray
        }
    }
    var swiftColor: Color { Color(nsColor: color) }
    var symbol: String {
        switch self {
        case .ok: return "checkmark.shield.fill"
        case .warn: return "exclamationmark.shield.fill"
        case .bad: return "xmark.shield.fill"
        case .off: return "shield.slash"
        case .stale: return "questionmark.circle"
        }
    }
}

func fmtTime(_ ts: Double?) -> String {
    guard let ts = ts, ts > 0 else { return "—" }
    let f = DateFormatter()
    f.dateFormat = "MM-dd HH:mm:ss"
    return f.string(from: Date(timeIntervalSince1970: ts))
}

func modeName(_ m: String?) -> String {
    switch m {
    case "global": return "全局"
    case "rule": return "规则"
    case "direct": return "直连"
    default: return "待核实"
    }
}

let eventNames: [String: String] = [
    "strict_block": "请求整机阻断", "strict_on": "开启旧版出口限制",
    "strict_off": "关闭旧版出口限制", "strict_pause": "暂停旧版出口限制",
    "trigger": "触发保护", "suspect": "发现异常", "recovered": "已恢复", "release": "解除锁定",
    "release_refused": "解除被拒", "grace": "宽限暂缓", "config": "设置", "isolate": "隔离 Claude",
    "unisolate": "解除隔离", "rules_restored": "规则恢复", "rollback": "自动回滚", "recover": "紧急恢复",
    "release_check": "开始核验", "recheck_cancelled": "复核已取消", "isolation_risk": "隔离期间风险",
    "tun_probe_failed": "隧道未确认", "tunnel_waiting": "等待隧道", "flow_rechecked": "连接表复查",
    "transport_waiting": "确认连接队列", "tcp_retired": "旧连接单独拦截",
    "journal_restored": "暂停记录已复原", "reference_waiting": "普通出口待复查",
    "session_close": "主动结束", "session_close_refused": "结束未确认", "session_drained": "旧连接已消失",
    "release_pending": "等待会话恢复", "session_waiting": "旧连接待确认",
    "session_resumed": "会话已恢复", "session_network": "回收网络辅助进程", "hold_failed": "暂停未确认",
    "kill": "结束 Claude", "guard_error": "检查出错", "info": "信息", "dns_relaxed": "放行局域网 DNS",
    "exempt": "放行身份被占用", "cleanup": "清理 Claude 残留", "anthropic_moved": "主站地址变化",
]

let roleNames: [String: String] = [
    "main": "主进程", "helper": "辅助进程", "updater": "更新服务", "cli": "命令行", "descendant": "子进程",
]

let cleanupNames: [String: String] = [
    "full": "清理残留，并结束单独运行的 Claude Code", "desktop": "只清理桌面版的残留", "off": "不清理",
]

/// "Claude Helper ×3、zsh ×2"
func summarizeNames(_ procs: [NGClaudeProc]) -> String {
    var counts: [String: Int] = [:]
    var order: [String] = []
    for p in procs {
        let n = p.name ?? "?"
        if counts[n] == nil { order.append(n) }
        counts[n, default: 0] += 1
    }
    return order.sorted { counts[$0]! > counts[$1]! }
        .map { counts[$0]! > 1 ? "\($0) ×\(counts[$0]!)" : $0 }.joined(separator: "、")
}

/// Quote for /bin/sh inside an AppleScript string literal.
func shellQuote(_ s: String) -> String {
    let sh = "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    return sh.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
}

/// Keep admin authentication separate from the existing restricted release helper.
/// The system verifies the calling user. No app-supplied authorization result,
/// saved password, cached sudo ticket, third-party executable or automatic retry.
struct NGAdminInvocation: Equatable {
    let executable: String
    let arguments: [String]
    let usesFingerprint: Bool

    static let preference = "NetGuardPreferTouchID"

    static func configured(_ text: String) -> Bool {
        let rows = text.split(whereSeparator: { $0.isNewline }).map {
            $0.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        }.filter { !$0.isEmpty && !$0[0].hasPrefix("#") }
        return rows == [["auth", "sufficient", "pam_tid.so"]]
    }

    static var supported: Bool {
        let local = "/private/etc/pam.d/sudo_local"
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: local),
              attrs[.type] as? FileAttributeType == .typeRegular,
              (attrs[.ownerAccountID] as? NSNumber)?.intValue == 0,
              let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue,
              mode & 0o022 == 0, let value = try? String(contentsOfFile: local, encoding: .utf8)
        else { return false }
        return configured(value)
    }

    static var preferFingerprint: Bool {
        UserDefaults.standard.object(forKey: preference) as? Bool ?? true
    }

    /// No free-form program or command string is accepted. The CLI performs
    /// the authoritative IP, configuration and state checks after authorization.
    static func make(_ args: [String], fingerprint: Bool) -> NGAdminInvocation? {
        let command: [String]
        switch args {
        case ["verify"], ["enable"], ["disable"], ["isolate"], ["unisolate"],
             ["guard-on"], ["guard-off"], ["drill"], ["strict", "off"], ["strict", "pause"],
             ["cleanup", "desktop"], ["cleanup", "full"], ["cleanup", "off"],
             ["update", "now"], ["update", "enable"], ["update", "disable"],
             ["proxy-down", "block"], ["proxy-down", "direct"], ["whitelist", "import-claudeguard"]:
            command = [ngCLI] + args
        case ["uninstall"]:
            command = ["/bin/bash", "/Library/NetGuard/uninstall.sh"]
        case _ where args.count == 2 && args[0] == "close-held":
            guard args[1].utf8.count == 64,
                  args[1].utf8.allSatisfy({ "0123456789abcdef".utf8.contains($0) }) else { return nil }
            command = [ngCLI] + args
        default:
            guard args.count == 3, args[0] == "whitelist",
                  ["add", "remove", "sync-claudeguard"].contains(args[1]) else { return nil }
            let ip = args[2].trimmingCharacters(in: .whitespaces)
            guard !ip.isEmpty, ip.utf8.count <= 64, ip.contains(".") || ip.contains(":"),
                  ip.utf8.allSatisfy({ "0123456789abcdefABCDEF.:/".utf8.contains($0) }) else { return nil }
            command = [ngCLI, "whitelist", args[1], ip]
        }
        if fingerprint {
            return NGAdminInvocation(executable: "/usr/bin/sudo",
                                     arguments: ["-k", "-S", "-p", "", "--"] + command,
                                     usesFingerprint: true)
        }
        let script = command.map(shellQuote).joined(separator: " ")
        return NGAdminInvocation(executable: "/usr/bin/osascript",
                                 arguments: ["-e", "do shell script \"\(script) 2>&1\" with administrator privileges"],
                                 usesFingerprint: false)
    }
}


enum WorkbenchPage: String, CaseIterable, Identifiable {
    case overview = "监控台"
    case processes = "进程明细"
    case records = "保护记录"
    case whitelist = "出口白名单"
    case maintenance = "维护设置"

    var id: Self { self }
    var subtitle: String {
        switch self {
        case .overview: return "Claude 进程与网络保护"
        case .processes: return "Claude 桌面版、Claude Code 与关联进程"
        case .records: return "每次触发、解除和设置变更"
        case .whitelist: return "用于核对 Claude 出口的 IP 地址"
        case .maintenance: return "保护策略、检查与维护工具"
        }
    }
    var icon: String {
        switch self {
        case .overview: return "square.grid.2x2"
        case .processes: return "waveform.path.ecg"
        case .records: return "list.bullet.rectangle"
        case .whitelist: return "list.bullet"
        case .maintenance: return "gearshape"
        }
    }
}

struct VerificationResult: Identifiable {
    let id = UUID()
    let passed: Bool
    let output: String
}

final class Model: ObservableObject {
    @Published var powerNotice: PowerNotice?
    @Published var status: NGStatus?
    @Published var decodeError: String?
    @Published var events: [NGEvent] = []
    @Published var busy = false
    @Published var page: WorkbenchPage = .overview
    @Published var processScope: ProcessScope = .all
    @Published var processQuery = ""
    var openMonitor: () -> Void = {}
    var didReload: () -> Void = {}
    @Published var dockVisible = false
    var changeDock: (Bool) -> Void = { _ in }

    var sample: ProcessSample { ProcessSample(status?.claude, now: Date().timeIntervalSince1970) }

    func showProcesses(_ scope: ProcessScope = .all) {
        processScope = scope
        processQuery = ""
        page = .processes
    }

    @Published var verification: VerificationResult?
    private var timer: Timer?
    private var eventsModified: Date?
    /// Last cleanup already shown, so a restart of the menu app never replays an old alert.
    private var lastCleanupSeen = 0.0

    init(monitor: Bool = true) {
        guard monitor else { return }
        lastCleanupSeen = UserDefaults.standard.double(forKey: "lastCleanupSeen")
        reload()
        // Refresh the legacy countdown once a second. Local expiry also applies
        // between daemon polls while the menu is tracking.
        var ticks = 0
        let poll = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
            ticks = (ticks + 1) % 3
            if ticks == 0 || self?.strictConfigured == true {
                self?.reload()
            } else {
                self?.objectWillChange.send()
                self?.didReload()
            }
        }
        RunLoop.main.add(poll, forMode: .common)
        timer = poll
    }

    func reload() {
        defer { didReload() }
        let decoder = JSONDecoder()
        if let data = FileManager.default.contents(atPath: ngRoot + "/status.json") {
            do {
                status = try decoder.decode(NGStatus.self, from: data)
                decodeError = nil
                announceCleanup()
            } catch {
                status = nil
                decodeError = "status.json 无法解析：\(error)"
            }
        } else {
            status = nil
            decodeError = nil
        }
        let log = ngRoot + "/events.jsonl"
        if let changed = (try? FileManager.default.attributesOfItem(atPath: log))?[.modificationDate] as? Date,
           changed != eventsModified,
           let data = FileManager.default.contents(atPath: log),
           let text = String(data: data, encoding: .utf8) {
            eventsModified = changed
            let lines = text.split(separator: "\n").suffix(500)
            events = Array(lines.compactMap { try? decoder.decode(NGEvent.self, from: Data($0.utf8)) }.reversed())
        }
    }

    /// On-screen alert after a cleanup (from ClaudeExitGuard): no notification permission needed.
    private func announceCleanup() {
        let now = Date().timeIntervalSince1970
        guard let c = status?.claude?.last_cleanup, let at = c.at, at > 0, at <= now,
              at > lastCleanupSeen || lastCleanupSeen > now else { return }
        lastCleanupSeen = at
        UserDefaults.standard.set(at, forKey: "lastCleanupSeen")
        if freshCleanup(at: at, now: now) { showCleanupPanel(c) }
    }

    /// Direct mode with the proxy off: Claude is isolated on purpose and lifts itself later.
    var proxyOffIsolation: Bool {
        guard let g = status?.guardInfo, g.lockdown == true else { return false }
        guard status?.observations?.proxy_down_direct == true, g.manual_required != true else { return false }
        let codes = Set(g.reason_codes ?? [])
        return codes.contains("proxy_down") && codes.isSubset(of: ["proxy_down", "core", "tun"])
    }

    var lockCause: LockCause? {
        guard let g = status?.guardInfo, g.lockdown == true, overall != .stale else { return nil }
        return LockCause(codes: g.reason_codes ?? [], details: g.reasons ?? [])
    }

    // Only the live daemon can signal a pending recheck. Old timeout records
    // and historical probe counts are never instructions to wait for release.
    var heldCount: Int? {
        guard let s = status, s.sessionHold == true, s.flow_authorized == false,
              s.rulesVerified, s.guardInfo?.check_error == nil, overall != .stale,
              s.phase == "isolated" || s.phase == "unverified",
              let count = s.sessionCount, count > 0 else { return nil }
        return count
    }

    var sessionRecovery: SessionRecovery? {
        status?.sessionRecovery(at: Date().timeIntervalSince1970)
    }

    // A policy describes future incidents. An existing hold, even an
    // empty one pending final verification, always keeps its own UI.
    var exitPolicyText: String? {
        guard let s = status, s.status_version == 2, s.claudeRiskAction == "exit",
              overall != .stale, s.phase != "degraded", s.guardInfo?.check_error == nil,
              s.sessionHold != true, s.sessionWaiting != true, s.sessionRisk == nil else { return nil }
        return "触发保护时会结束受保护的 Claude 桌面版和 Claude Code 进程，未保存内容可能丢失。" +
            "独立浏览器中的网页版仅隔离网络。由 Claude 直接启动的子进程也会结束。"
    }

    var exitIsolation: Bool {
        guard let s = status, exitPolicyText != nil else { return false }
        return s.phase == "isolated" && s.guardInfo?.lockdown == true && s.claudeBlock == true &&
            s.flow_authorized == false && s.rulesVerified && strictState != .blocked
    }

    var reopenGuidance: String {
        "完整核验通过并解除隔离后，请手动重开桌面版或 Code。已退出的进程无法恢复。"
    }

    var sessionChoices: [SessionChoice] {
        guard let s = status, s.phase == "isolated", s.claudeBlock == true, s.guardInfo?.lockdown == true,
              s.direct == false, !s.strictConfigured, let n = heldCount else { return [] }
        let choices = s.sessionChoices ?? []
        guard Set(choices.map(\.ticket)).count == choices.count,
              choices.allSatisfy({ $0.valid && $0.count <= n }) else { return [] }
        return choices
    }

    // A Code unit and its enclosing desktop family can describe the same socket.
    // Order by the actual scope of the close, never by number of sockets.
    var blockedChoices: [SessionChoice] {
        guard sessionRecovery == .waiting else { return [] }
        return sessionChoices.filter(\.blocked).sorted {
            if $0.count != $1.count { return $0.count < $1.count }
            if $0.started != $1.started { return ($0.started ?? .infinity) < ($1.started ?? .infinity) }
            return $0.ticket < $1.ticket
        }
    }

    var waitingOnHalfClose: Bool {
        status?.sessionHalfClosed == true && !blockedChoices.isEmpty
    }

    func canClose(_ choice: SessionChoice, blockerOnly: Bool) -> Bool {
        !busy && (blockerOnly ? blockedChoices : sessionChoices).contains(choice)
    }

    func canOfferVerification(after choice: SessionChoice, incident: NGGuard) -> Bool {
        guard !busy, let s = status, s.status_version == 2, overall != .stale,
              s.phase == "isolated", s.guardInfo?.lockdown == true, s.guardInfo?.enabled == true,
              let since = incident.since, since > 0, s.guardInfo?.since == since,
              let triggers = incident.triggers, triggers > 0, s.guardInfo?.triggers == triggers,
              s.claudeBlock == true, s.sessionHold == true, s.flow_authorized == false,
              s.rulesVerified, s.guardInfo?.check_error == nil, !s.strictConfigured, s.direct == false,
              s.directCheck?.anomaly != true, s.sessionRisk == nil, s.sessionUntil == nil,
              s.sessionStage == "verify", s.sessionWaiting != true, (s.sessionCount ?? -1) >= 0,
              let choices = s.sessionChoices, choices == sessionChoices else { return false }
        return !choices.contains { $0.blocked || $0.ticket == choice.ticket }
    }

    var timeoutProgress: Int? {
        guard let s = status, s.sessionWaiting != true, s.phase == "isolated", lockCause == .timeout || lockCause == .missing,
              s.claudeBlock == true, s.flow_authorized == false, s.rulesVerified,
              s.directCheck?.anomaly != true, s.guardInfo?.check_error == nil,
              s.guardInfo?.manual_required != true, let step = s.timeoutRecovery,
              (0...1).contains(step) else { return nil }
        return step
    }

    var reviewingTimeout: Bool { status?.reviewingTimeout(at: Date().timeIntervalSince1970) == true }
    var checkingContinuity: Bool { status?.checkingContinuity(at: Date().timeIntervalSince1970) == true }

    var reviewingDNS: Bool { checkingContinuity && status?.dnsPending == true }

    var partialCoverage: String? {
        guard let s = status, s.directPending, s.ready(at: Date().timeIntervalSince1970),
              let check = s.directCheck, let count = check.main_complete, let total = check.main_total,
              count > 0, count < total else { return nil }
        return check.coverage
    }

    var exitMatchConfirmed: Bool { overall == .ok || partialCoverage != nil }

    private var reviewDetail: String? {
        guard let s = status, checkingContinuity, s.freshObservation(at: Date().timeIntervalSince1970) else {
            return nil
        }
        if s.exitsVerified && s.dnsPending { return "白名单检测匹配" }
        if let o = s.observations, o.claude_egress == nil, let why = o.claude_egress_why, !why.isEmpty {
            return why
        }
        return nil
    }

    var strictState: StrictState { status?.strictState(at: Date().timeIntervalSince1970) ?? .unavailable }
    var strictConfigured: Bool { status?.strictConfigured == true }
    var egressReview: EgressReview { status?.review(at: Date().timeIntervalSince1970) ?? .missing }

    private var claudeMatch: Bool? {
        guard overall == .ok else { return nil }
        return status?.claudeTargetMatch(at: Date().timeIntervalSince1970)
    }

    var indicator: Overall {
        guard overall == .ok else { return overall }
        if let match = claudeMatch { return match ? .ok : .bad }
        return egressReview.code == .mismatch ? .bad : .warn
    }

    var badge: String {
        guard overall != .stale else { return overall.word }
        if status?.phase == "degraded" || status?.guardInfo?.check_error != nil { return "需要检查" }
        if strictState == .blocked { return "已请求阻断" }
        if status?.sessionRisk != nil { return "需要复核" }
        if sessionRecovery == .waiting { return "仍在隔离" }
        if sessionRecovery == .checking { return "恢复核验中" }
        if heldCount != nil { return "会话已暂停" }
        if timeoutProgress != nil { return "隔离复核中" }
        if reviewingDNS { return "主站解析待复核" }
        if checkingContinuity { return "出口未确认" }
        if reviewingTimeout { return "出口复核中" }
        if let cause = lockCause {
            return cause == .timeout || cause == .missing ? "预防性锁定" : "已锁定"
        }
        if overall == .bad { return "需要检查" }
        if case .paused = strictState { return "旧版限制暂停" }
        if partialCoverage != nil { return "Claude 已授权" }
        if let match = claudeMatch { return match ? "Claude 已核验" : "出口不符" }
        if overall == .ok {
            if egressReview.code == .mismatch { return "出口不符" }
            return egressReview.code == .observed ? "出口抽查匹配" : "白名单已匹配"
        }
        return overall.word
    }

    var displayColor: Color {
        if strictState == .blocked { return Tone.bad.color }
        if status?.phase == "isolated" && status?.rulesVerified == true && status?.directCheck?.anomaly != true &&
            status?.guardInfo?.check_error == nil && (lockCause == .timeout || lockCause == .missing) {
            return adaptive(0xA85A07, 0xFFAB51)
        }
        return indicator.swiftColor
    }

    /// The control probe may return an allowed IP even while Claude remains isolated.
    var exitVerdict: (text: String, tone: Tone) {
        guard let s = status, overall != .stale, s.phase != "degraded", s.guardInfo?.check_error == nil,
              let o = s.displayedExits, o.claude_egress != nil,
              let ok = o.claude_egress_ok else { return ("等待核验", .neutral) }
        if !ok { return ("不在白名单", .bad) }
        if strictState == .blocked { return ("阻断待确认", .neutral) }
        if s.claudeBlock == true || s.guardInfo?.lockdown == true { return ("检测匹配 · 仍隔离", .neutral) }
        return exitMatchConfirmed ? ("白名单匹配", .ok) : ("匹配 · 待完整核验", .neutral)
    }

    var resolution: String {
        guard exitIsolation else { return recoveryAction }
        return recoveryAction + reopenGuidance
    }

    private var recoveryAction: String {
        guard let s = status, let g = s.guardInfo else { return "等待后台返回状态。" }
        if strictState == .blocked || strictState == .unknown { return strictState.message }
        if reviewingDNS {
            let session = sample.mainRunning == true ? "当前会话未隔离。" : ""
            let note = s.exitsVerified && s.freshObservation(at: Date().timeIntervalSince1970)
                ? "无需重复添加出口。" : ""
            return session + "主站域名核验中，暂不授权新连接。" + note
        }
        if checkingContinuity {
            let warning = sample.mainRunning == true ? "桌面版未隔离，出口 IP 可能已变化。" : "本轮未确认 Claude 出口，无法判断 IP 是否变化。"
            return warning + "NetGuard 启动入口暂停，核验通过后恢复。"
        }
        if reviewingTimeout {
            return "已有连接仍可能通信。NetGuard 启动入口已暂停，复核通过后自动恢复。"
        }
        if !s.rulesVerified || g.check_error != nil || s.phase == "degraded" {
            return "保持隔离，先完成自检并确认保护规则完整。"
        }
        if let risk = s.sessionRisk { return risk }
        if sessionRecovery == .waiting {
            let reason = s.sessionWaitReason?.trimmingCharacters(in: .whitespacesAndNewlines.union(.punctuationCharacters)) ?? ""
            if !blockedChoices.isEmpty {
                let state = waitingOnHalfClose ? "半关闭时对端已停止发送，本机仍可能写入，暂时无法安全清除旧连接。" : ""
                return (reason.isEmpty ? "旧连接仍在" : reason) + "。会话仍暂停。" + state +
                    "可保留会话等待，或在“处理旧连接”中选择要结束的会话。"
            }
            let action = recoveryInFlight ? "后台正在复核，无需重复点击。" : "旧连接状态更新后再点“核验并解锁”。"
            return (reason.isEmpty ? "旧连接状态未确认" : reason) + "。会话仍暂停，" + action
        }
        if sessionRecovery == .checking {
            if s.claudeBlock == true {
                return s.sessionNote ?? "登记出口已匹配，正在核验隧道和旧连接。网页仍受限。"
            }
            return "正在复核隧道和旧连接。会话尚未恢复，请等待。"
        }
        if let note = s.sessionNote { return note }
        if let n = heldCount {
            let text = "已暂停 \(n) 个 Claude 相关进程。"
            if let step = timeoutProgress { return text + "仍在隔离，原出口复核 \(step)/2。核验通过并取得新授权后恢复。" }
            if s.claudeBlock == true { return text + "确认登记 IP 和代理恢复后，点击“核验并解锁”。" }
            return text + "等待隧道核验通过后恢复。"
        }
        if proxyOffIsolation { return "其他程序可能直连。代理恢复后会重新核验，全部检查通过才会解除隔离。" }
        if let step = timeoutProgress {
            if exitIsolation {
                return "仍在隔离，原出口复核 \(step)/2。连续两轮匹配并通过最终检查后自动解除隔离。"
            }
            return "仍在隔离，原出口复核 \(step)/2。连续两轮匹配并通过最终检查后自动解锁，无需手动操作。"
        }
        if !s.proxyVerified { return "等待代理隧道和出口恢复，再重新核验。" }
        if s.directCheck?.anomaly == true || (s.direct == true && s.directCheck?.primaryVerified != true) {
            return "保持隔离，等待 Claude 主站地址核验通过。"
        }
        if s.observations?.claude_egress_ok == false, s.observations?.claude_egress != nil {
            return "请先恢复已加入白名单的代理出口。"
        }
        if s.exitsVerified && g.last_findings?.isEmpty == true {
            return "最近检测的 Claude 出口在白名单内。仍在隔离，请确认登记 IP 后点击“核验并解锁”。"
        }
        return "保持隔离，等异常消失后点击“核验并解锁”。"
    }

    var age: Double {
        guard let u = status?.updatedAt else { return .infinity }
        return Date().timeIntervalSince1970 - u
    }

    var overall: Overall {
        guard let s = status, age >= 0, age < 60 else { return .stale }
        if s.phase == "degraded" || s.guardInfo?.check_error != nil { return .bad }
        if s.wantedKillswitch == true && !s.rulesVerified { return .bad }
        if strictState == .blocked { return .bad }
        if strictState == .unknown { return .stale }
        if s.phase == "protected" && !s.verificationFresh(at: Date().timeIntervalSince1970) { return .stale }
        if (s.phase == "isolated" || s.sessionHold == true || s.sessionWaiting == true) && age >= 30 { return .stale }
        if s.phase == "unverified" && s.continuityPending == true && s.guardInfo?.lockdown != true &&
            s.claudeBlock != true && !s.checksFresh(at: Date().timeIntervalSince1970) { return .stale }
        if s.directCheck?.anomaly == true { return .bad }
        if proxyOffIsolation { return .warn }
        if s.guardInfo?.lockdown == true { return .bad }
        if s.wantedKillswitch == false { return .off }
        return s.ready(at: Date().timeIntervalSince1970) && !s.directPending ? .ok : .warn
    }

    var headline: String {
        if let e = decodeError { return e }
        guard let s = status else { return "暂时读不到 NetGuard 的后台状态" }
        if age < 0 || age >= 60 { return "后台状态已过期，等待新的检查结果" }
        if let error = s.guardInfo?.check_error { return error }
        if s.phase == "degraded" { return "无法确认保护完整性，请保持当前网络设置并检查防护记录" }
        if strictState == .blocked || strictState == .unknown { return strictState.message }
        if overall == .stale { return "上次验证已过期，正在等待可信出口" }
        if s.directCheck?.anomaly == true { return s.directSummary.text }
        if s.wantedKillswitch == true && !s.rulesVerified { return "断网保护未完整核验" }
        if sessionRecovery != nil || s.sessionRisk != nil || s.sessionNote != nil { return resolution }
        if s.phase == "initializing" { return "等待首次完整核验" }
        if proxyOffIsolation { return "代理已断开：Claude 已隔离，其他程序可直连" }
        if heldCount != nil || timeoutProgress != nil { return resolution }
        if s.guardInfo?.lockdown == true, let reasons = s.guardInfo?.reasons, let first = reasons.first {
            return "已锁定 Claude：" + first + (reasons.count > 1 ? "（等 \(reasons.count) 项）" : "")
        }
        if s.guardInfo?.lockdown == true { return "已锁定 Claude：" + (s.guardInfo?.reasons ?? []).joined(separator: "；") }
        if s.wantedKillswitch != true { return "断网保护未开启" }
        if s.realip == true { return "真实 IP 模式：Claude 已隔离" }
        if s.claudeBlock == true { return "Claude 已隔离" }
        if s.guardInfo?.enabled == false { return "自动防护已关闭" }
        if reviewingTimeout { return "Claude 尚未隔离。" + resolution + "持续异常会隔离。" }
        if checkingContinuity { return resolution }
        if s.phase == "unverified" { return s.guardInfo?.last_findings?.first ?? "当前出口尚未通过核验" }
        let f = s.guardInfo?.last_findings ?? []
        if !f.isEmpty { return "有异常：" + f.joined(separator: "；") }
        if case .paused = strictState { return strictState.message }
        if let issue = s.authorizationIssue { return issue }
        if s.directPending { return s.directSummary.text }
        if let issue = exitIssues(s.observations).first { return issue }
        let guardStatus = claudeGuardStatus(s)
        if guardStatus.tone != .ok && guardStatus.tone != .neutral { return "ClaudeGuard · " + guardStatus.text }
        if overall != .ok { return "缺少完整的保护核验结果" }
        if let match = claudeMatch {
            return match ? "Claude 本轮出口与登记 IP 一致。普通流量仅供参考，未强制整机使用该 IP。"
                         : "Claude 出口在白名单内，但与登记 IP 不同。请先核对代理线路。"
        }
        return egressReview.headline
    }

    var summaryTitle: String {
        if strictState == .unknown { return "旧版出口限制待核实" }
        if overall == .stale { return "验证结果已过期或不可用" }
        if status?.directCheck?.anomaly == true { return "Claude 主站地址异常" }
        if status?.phase == "degraded" { return "保护未完整核验" }
        if strictState == .blocked { return "已请求阻断整机公网" }
        if status?.sessionRisk != nil { return "隔离期间发现新风险" }
        if waitingOnHalfClose { return "会话暂停 · 旧连接半关闭" }
        if sessionRecovery == .waiting { return "会话暂停 · 旧连接待确认" }
        if sessionRecovery == .checking { return "正在检查会话恢复条件" }
        if status?.phase == "initializing" { return "正在核验保护" }
        if status?.guardInfo?.check_error != nil { return "后台核验异常" }
        if reviewingDNS { return (reviewDetail ?? "出口未确认") + " · 暂停启动" }
        if checkingContinuity {
            let session = sample.mainRunning == true ? "保留桌面会话" : "暂停启动 Claude"
            return session + " · " + (reviewDetail.map { $0 + "，复测中" } ?? "持续复测中")
        }
        if reviewingTimeout {
            return sample.mainRunning == true ? "出口复核中 · 暂时保留当前会话" : "出口复核中 · 暂停启动 Claude"
        }
        if let step = timeoutProgress {
            return (lockCause == .timeout ? "出口超时" : "检测中断") + " · 自动复核 \(step)/2"
        }
        if let cause = lockCause { return cause.title }
        if case .paused = strictState { return "旧版限制" + strictState.label }
        if overall == .warn {
            if status?.realip == true { return "真实 IP 模式" }
            if status?.claudeBlock == true { return "Claude 已隔离" }
            if status?.guardInfo?.enabled == false { return "自动防护已关闭" }
            if status?.phase == "unverified" { return "等待重新核验" }
            if let issue = status?.authorizationIssue { return issue }
            if let coverage = partialCoverage { return "主站域名已核验 \(coverage) · 其余待复查" }
            if status?.directPending == true { return status?.directSummary.text ?? "主站地址待核验" }
        }
        switch overall {
        case .ok:
            if let match = claudeMatch {
                return match ? "Claude 出口匹配登记 IP" : "Claude 出口与登记 IP 不同"
            }
            let review = egressReview
            if status?.desktopContinuity == true && review.code == .unavailable {
                return review.headline + " · 桌面会话优先"
            }
            return review.headline
        case .warn: return "保护需要关注"
        case .bad: return "断网保护规则不完整"
        case .off: return "断网保护未开启"
        case .stale: return "状态暂不可用"
        }
    }

    func verify() {
        guard !strictConfigured else { return }
        admin(["verify"]) { passed, output in
            self.verification = VerificationResult(passed: passed, output: output)
        }
    }

    var launchAvailable: Bool {
        status?.ready(at: Date().timeIntervalSince1970) == true
            && status?.observations?.flclash?.mode == "global" && status?.claude?.main_running != true
    }

    var canLaunchClaude: Bool { !busy && launchAvailable }

    func launchClaude() {
        guard canLaunchClaude else { return }
        runProcess(ngCLI, ["launch", "desktop"]) { ok, text in
            if !ok { showResult(false, text) }
        }
    }

    var recoveryInFlight: Bool {
        status?.pendingRecovery(at: Date().timeIntervalSince1970) == true
    }

    // NETGUARD_LOCAL_RELEASE_V1
    /// The local root helper accepts only release and retains all original checks.
    func releaseWithoutPassword() {
        guard !busy, !recoveryInFlight, status?.guardInfo?.lockdown == true, strictState != .blocked && strictState != .unknown else { return }
        runProcess("/Library/NetGuard/bin/netguard-control", ["release"]) { ok, text in
            // A zero exit status only acknowledges the release request.
            // Show progress in the live workbench instead of a modal success.
            if !ok && self.status?.pendingRecovery(at: Date().timeIntervalSince1970) != true {
                let message = text.contains("未能确认操作结果") || text.contains("未确认解除结果")
                    ? "没有收到完整答复，后台可能仍在处理。请先刷新查看，工作台不会自动重发。"
                    : text
                showResult(false, message)
            }
        }
    }

    func closeHeld(_ choice: SessionChoice, blockerOnly: Bool = false) {
        guard !busy else { return }
        reload()
        let changed = "暂停名单或连接状态已变化。请查看最新状态，重新选择。"
        guard canClose(choice, blockerOnly: blockerOnly), let incident = status?.guardInfo else {
            showResult(false, changed)
            return
        }
        let dialog = NSAlert()
        dialog.messageText = "强制结束所选会话？"
        dialog.informativeText = choice.title + "\n将强制结束这组中的全部进程，未保存的内容可能丢失。" +
            "此操作不会唤醒进程或解除隔离。恢复仍需通过核验，之后沿用已有的退出清理设置。"
        dialog.alertStyle = .warning
        dialog.addButton(withTitle: "取消")
        dialog.addButton(withTitle: "强制结束")
        NSApp.activate(ignoringOtherApps: true)
        guard dialog.runModal() == .alertSecondButtonReturn else { return }
        reload()
        guard canClose(choice, blockerOnly: blockerOnly) else {
            showResult(false, changed)
            return
        }
        admin(["close-held", choice.ticket]) { ok, text in
            guard ok else { showResult(false, text); return }
            guard blockerOnly, self.canOfferVerification(after: choice, incident: incident) else {
                let next = self.recoveryInFlight ? "后台仍在复核，无需重复点击。" :
                    "请查看最新状态。若仍在隔离且旧连接已清除，请点击“核验并解锁”。"
                showResult(true, "所选会话已结束。" + next)
                return
            }
            let verify = NSAlert()
            verify.messageText = "所选会话已结束，仍在隔离"
            verify.informativeText = "现在核验出口和保护条件吗？全部通过后才会解除隔离。"
            verify.addButton(withTitle: "稍后")
            verify.addButton(withTitle: "核验并解锁")
            NSApp.activate(ignoringOtherApps: true)
            guard verify.runModal() == .alertSecondButtonReturn else { return }
            self.reload()
            guard self.canOfferVerification(after: choice, incident: incident) else {
                showResult(false, "状态已变化，未发起新的核验。请查看最新状态。")
                return
            }
            self.releaseWithoutPassword()
        }
    }

    /// Refresh reads the latest state; the background continues checking every 10 s.
    func refreshStatus() { reload() }

    func admin(_ args: [String], done: ((Bool, String) -> Void)? = nil) {
        guard !busy else { return }
        let fingerprint = NGAdminInvocation.preferFingerprint && NGAdminInvocation.supported
        guard let call = NGAdminInvocation.make(args, fingerprint: fingerprint) else {
            finish(false, "不支持的管理操作或地址格式。", done)
            return
        }
        runProcess(call.executable, call.arguments, fingerprint: call.usesFingerprint, done: done)
    }

    /// Runs a program as the logged-in user (no administrator rights).
    func runProcess(_ exe: String, _ args: [String], fingerprint: Bool = false, done: ((Bool, String) -> Void)? = nil) {
        guard !busy else { return }
        busy = true
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: exe)
            p.arguments = args
            if fingerprint {
                // -S can only read EOF. Never supply a password, a terminal
                // or an askpass program if Touch ID is cancelled/unavailable.
                p.standardInput = FileHandle.nullDevice
                p.currentDirectoryURL = URL(fileURLWithPath: "/")
                p.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"]
            }
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            var ok = false
            var text = ""
            do {
                try p.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                text = String(data: data, encoding: .utf8) ?? ""
                ok = p.terminationStatus == 0
            } catch {
                text = "无法启动 \(exe)：\(error)"
            }
            if fingerprint && !ok {
                let hint = "没有自动重试。请先查看当前状态。指纹不可用时，可在维护设置中关闭 Touch ID 后使用系统授权。"
                text = text.isEmpty ? hint : text + "\n" + hint
            }
            if text.contains("User canceled") || text.contains("(-128)") { text = "已取消（未输入密码）。" }
            DispatchQueue.main.async { self.finish(ok, text.trimmingCharacters(in: .whitespacesAndNewlines), done) }
        }
    }

    private func finish(_ ok: Bool, _ text: String, _ done: ((Bool, String) -> Void)?) {
        busy = false
        reload()
        if let done = done { done(ok, text) } else { showResult(ok, text) }
    }

    var claudeguardCLI: String? {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        for p in [home + "/.local/bin/claudeguard", "/usr/local/bin/claudeguard"] where FileManager.default.isExecutableFile(atPath: p) {
            return p
        }
        return nil
    }

    /// Applies NetGuard's hash-checked ClaudeGuard compatibility patch, then `claudeguard doctor`.
    func repairClaudeGuard() {
        guard claudeguardCLI != nil else {
            showResult(false, "没有找到 claudeguard 命令（~/.local/bin/claudeguard）。请按 README 第 2 步安装 ClaudeGuard。")
            return
        }
        runProcess("/bin/bash", ["/Library/NetGuard/bin/claudeguard-patch"])
    }

    var manualUpdatePrompt: String? {
        guard let u = status?.update, u.policyKnown, let branch = u.branch else { return nil }
        let policy = u.enabled == false ? "自动更新已关闭。本次仅手动更新，不会重新开启自动更新。\n\n" : ""
        return policy + "将检查 \(branch) 分支，符合条件时立即安装。仅跳过等待期，仍会核验来源、版本和自动化测试结果。安装后会自检，失败时尝试回滚。"
    }

    func update() {
        guard let prompt = manualUpdatePrompt, confirm("检查并更新 NetGuard？", prompt) else { return }
        admin(["update", "now"]) { success, output in
            guard let result = NGUpdateLast.parse(output), result.netguard != nil else {
                showResult(false, output.isEmpty ? "无法确认更新结果，请查看维护设置。" : output)
                return
            }
            let alert = NSAlert()
            let warning = !success || result.warning
            alert.messageText = warning ? "请核对更新结果" : "NetGuard 更新检查"
            alert.informativeText = result.details()
            alert.alertStyle = warning ? .warning : .informational
            NSApp.activate(ignoringOtherApps: true)
            alert.runModal()
        }
    }

    func changeStrict(_ action: StrictAction) {
        guard !busy, status?.strictActions.contains(action) == true else { return }
        let alert = NSAlert()
        alert.messageText = action.label + "？"
        alert.informativeText = action.warning
        alert.alertStyle = .warning
        alert.addButton(withTitle: "取消").keyEquivalent = "\r"
        alert.addButton(withTitle: action.label)
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertSecondButtonReturn, !busy,
              status?.strictActions.contains(action) == true else { return }
        admin(["strict", action.rawValue])
    }

    func changeKillswitch(_ enabled: Bool) {
        guard !strictConfigured else { return }
        if enabled {
            if confirm("开启断网保护？", "会先预检代理和出口，加载规则后再次自检。任一项失败会自动恢复。请先关闭浏览器和 Claude。") {
                admin(["enable"])
            }
        } else if confirm("关闭断网保护？", withdrawalWarning(at: Date().timeIntervalSince1970, emergency: false)) {
            admin(["disable"])
        }
    }

    var updateText: String {
        if let error = status?.update?.policy_error {
            return "更新策略异常 · " + error
        }
        guard let u = status?.update, u.policyKnown, let branch = u.branch else {
            return "无法确认更新设置，请等待后台刷新。"
        }
        var parts = ["更新分支 · " + branch]
        if u.enabled == true {
            let wait = u.soak_hours.map { "，发现新版本后至少等待 \($0.formatted()) 小时" } ?? ""
            parts.append("每 6 小时自动检查一次" + wait + "。")
        } else {
            parts.append("已关闭自动更新，仍可手动检查并安装。")
        }
        if let last = u.last, let n = last.netguard {
            let outdated = n.action == "current" && (n.commit == nil || n.commit != status?.localCommit)
            let detail = last.details(firstLine: outdated ? "上次检查与本机版本无法对应。" : nil)
            parts.append("上次检查 \(fmtTime(u.last_check)) · " + detail)
        }
        return parts.joined(separator: "\n")
    }

    func uninstall() {
        if !confirm("卸载 NetGuard？", "会移除断网规则、后台、菜单栏程序和紧急恢复入口，配置与保护记录保留一份副本。卸载后代理断开时可能经真实 IP 联网。") { return }
        admin(["uninstall"]) { ok, text in
            showResult(ok, text)
            if ok { NSApp.terminate(nil) }
        }
    }
}

var cleanupPanel: NSPanel?

/// A floating panel for about 12 seconds with a sound, like ClaudeExitGuard's alert.
func showCleanupPanel(_ c: NGCleanup) {
    let cleaned = c.cleaned ?? []
    let failed = c.failed ?? []
    let title = failed.isEmpty ? "Claude 已退出：结束了 \(cleaned.count) 个残留进程"
                               : "有 \(failed.count) 个 Claude 残留进程未能结束"
    var detail = cleaned.isEmpty ? "" : summarizeNames(cleaned)
    if !failed.isEmpty { detail += (detail.isEmpty ? "" : "\n") + "未能结束：" + summarizeNames(failed) }
    cleanupPanel?.close()
    let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 400, height: 96),
                        styleMask: [.titled, .closable, .nonactivatingPanel, .utilityWindow],
                        backing: .buffered, defer: false)
    panel.title = "NetGuard"
    panel.level = .floating
    panel.isReleasedWhenClosed = false
    panel.hidesOnDeactivate = false
    panel.contentView = NSHostingView(rootView:
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: failed.isEmpty ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 26)).foregroundColor(failed.isEmpty ? .green : .orange)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.headline)
                Text(detail).font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }.padding(12).frame(width: 400))
    if let screen = NSScreen.main?.visibleFrame {
        panel.setFrameTopLeftPoint(NSPoint(x: screen.maxX - 420, y: screen.maxY - 12))
    }
    panel.orderFrontRegardless()
    NSSound(named: failed.isEmpty ? "Glass" : "Basso")?.play()
    cleanupPanel = panel
    DispatchQueue.main.asyncAfter(deadline: .now() + 12) { [weak panel] in
        if cleanupPanel === panel { panel?.close() }
    }
}

func showResult(_ ok: Bool, _ text: String) {
    let alert = NSAlert()
    alert.messageText = ok ? "完成" : "未完成"
    alert.informativeText = text.isEmpty ? (ok ? "操作已完成。" : "操作失败。") : String(text.suffix(3000))
    alert.alertStyle = ok ? .informational : .warning
    NSApp.activate(ignoringOtherApps: true)
    alert.runModal()
}

func confirm(_ title: String, _ text: String) -> Bool {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = text
    alert.addButton(withTitle: "继续")
    alert.addButton(withTitle: "取消")
    NSApp.activate(ignoringOtherApps: true)
    return alert.runModal() == .alertFirstButtonReturn
}

// MARK: - Views

/// One meaning per color everywhere: green = fine, orange = needs a look, red = act, gray = not applicable.
enum Tone {
    case ok, warn, bad, neutral

    var color: Color {
        switch self {
        case .ok: return adaptive(0x0F7A4F, 0x54D6AD)
        case .warn: return adaptive(0xB45309, 0xFFB761)
        case .bad: return adaptive(0xC0352B, 0xFF7177)
        case .neutral: return .secondary
        }
    }
    var symbol: String {
        switch self {
        case .ok: return "checkmark.circle.fill"
        case .warn: return "exclamationmark.circle.fill"
        case .bad: return "xmark.circle.fill"
        case .neutral: return "minus.circle"
        }
    }
}

func tone(_ ok: Bool?) -> Tone { ok == nil ? .neutral : (ok! ? .ok : .bad) }

/// Numbers without thousands separators (a pid is not "15,926").
func plain(_ v: Double?) -> String { String(Int(v ?? 0)) }

/// ClaudeGuard's verdict in words: "blocked" is ClaudeGuard doing its job, not a failure.
func cgStateName(_ state: String?) -> String {
    switch state {
    case "allowed": return "放行 Claude"
    case "blocked": return "已拦截 Claude"
    case "offline": return "出口未验证"
    case "disabled": return "保护已关闭"
    default: return "出口判定未知"
    }
}

func claudeGuardStatus(_ s: NGStatus?) -> (text: String, tone: Tone) {
    if s?.requireClaudeguard == false { return ("未要求", .neutral) }
    guard let cg = s?.observations?.claudeguard, cg.fresh == true else {
        return ("状态未更新", .warn)
    }
    if cg.protection_enabled == false || cg.state == "disabled" { return ("保护已关闭", .bad) }
    if cg.protection_enabled != true { return ("保护状态待核实", .warn) }
    if cg.helper_loaded != true || cg.error?.isEmpty == false
        || cg.cli_hooked == false || cg.app_path_ok == false || cg.cli_path_ok == false {
        return ("防护链路有异常", .bad)
    }
    if cg.network_ok == false { return ("网络助手无法确认放行", .bad) }
    if cg.observed_exit_allowed == false, let ip = cg.ip { return ("实测出口 \(ip) 不在白名单", .warn) }
    if s?.observations?.exitMissingFromClaudeGuard != nil { return ("普通出口白名单不一致", .warn) }
    if cg.network_blocked == true && cg.state == "allowed" { return ("网络助手正在拦截", .warn) }
    return (cgStateName(cg.state), cg.state == "allowed" ? .ok : .warn)
}

func exitIssues(_ o: NGObs?) -> [String] {
    var checks = [("claude.ai", o?.claude_egress, o?.claude_egress_ok, o?.claude_egress_why)]
    if o?.ordinaryChecked != false {
        checks.insert(("普通流量", o?.egress, o?.egress_ok, o?.egress_why), at: 0)
    }
    return checks.compactMap { name, ip, ok, reason in
        if ok == true && ip != nil { return nil }
        if let ip = ip, ok == false { return "\(name) 出口 \(ip) 不在白名单。" }
        if let reason = reason, !reason.isEmpty { return "\(name) 出口未核验（\(reason)）。" }
        return "\(name) 出口待核验。"
    }
}

/// NetGuard's own appearance: "system" follows macOS, "light" / "dark" override it for this app only.
/// Stored in the user's defaults (no administrator rights involved).
let appearanceKey = "appearance"
let appearanceChoices: [(String, String, String)] = [
    ("system", "跟随系统", "circle.lefthalf.filled"), ("light", "浅色", "sun.max"), ("dark", "深色", "moon"),
]

func applyAppearance(_ choice: String) {
    switch choice {
    case "light": NSApp.appearance = NSAppearance(named: .aqua)
    case "dark": NSApp.appearance = NSAppearance(named: .darkAqua)
    default: NSApp.appearance = nil
    }
}

/// A colour with its own light and dark value (the 枫叶AI site's palette).
func adaptive(_ light: UInt32, _ dark: UInt32) -> Color {
    func ns(_ hex: UInt32) -> NSColor {
        NSColor(srgbRed: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255,
                blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
    return Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? ns(dark) : ns(light)
    })
}

// Light first: warm paper behind white sheets, ink for the one primary action, maple for Claude.
let processAccent = adaptive(0xC2410C, 0xFF9866)
let panelFill = adaptive(0xFFFFFF, 0x1C1E23)     // cards
let pageFill = adaptive(0xF4F2EE, 0x101115)      // behind the cards
let sidebarFill = adaptive(0xFAF9F6, 0x16171B)
let inkFill = adaptive(0x17181B, 0xF4F4F5)       // the site's black buttons
let inkText = adaptive(0xFFFFFF, 0x111113)
let hairline = adaptive(0xEAE6DF, 0x303239)
let panelStroke = hairline
let quietText = adaptive(0x6B6F78, 0x9A9FAA)     // labels; 4.9:1 on white and on paper
let okWash = adaptive(0xF0F8F3, 0x15241D)        // the protected card's paper

// MARK: Design system
// One card style, one brand gradient and one icon badge, shared by every page.

enum NGStyle {
    static let radius: CGFloat = 14
    // 枫叶AI: maple, orange, amber and the trunk.
    static let maple = Color(red: 226 / 255, green: 69 / 255, blue: 47 / 255)
    static let orange = Color(red: 240 / 255, green: 138 / 255, blue: 46 / 255)
    static let amber = Color(red: 247 / 255, green: 197 / 255, blue: 72 / 255)
    static let gold = Color(red: 214 / 255, green: 158 / 255, blue: 28 / 255)  // amber dark enough for symbols
    static let trunk = adaptive(0x5B4031, 0xA9846C)
    static let brand = LinearGradient(colors: [maple, orange], startPoint: .top, endPoint: .bottom)
}

/// The 枫叶AI leaf (leaf.svg): five petals, a centre and the stem, in a 100 × 100 box.
struct MapleLeaf: Shape {
    func path(in rect: CGRect) -> Path {
        let k = min(rect.width, rect.height) / 100
        let place = CGAffineTransform(translationX: rect.midX - 50 * k, y: rect.midY - 50 * k).scaledBy(x: k, y: k)
        // rotation, then the two control points and the length of each petal
        let petals: [(CGFloat, CGFloat, CGFloat, CGFloat, CGFloat, CGFloat)] = [
            (-80, 12.3, 10.0, 11.1, 28.8, 40), (-38, 13.0, 12.5, 11.7, 36.0, 50), (-8, 13.7, 14.0, 12.3, 40.3, 56),
            (22, 13.0, 12.8, 11.7, 36.7, 51), (52, 11.7, 10.2, 10.5, 29.5, 41),
        ]
        var path = Path()
        for (angle, a, b, c, d, length) in petals {
            var petal = Path()
            petal.move(to: .zero)
            petal.addCurve(to: CGPoint(x: 0, y: -length), control1: CGPoint(x: a, y: -b), control2: CGPoint(x: c, y: -d))
            petal.addCurve(to: .zero, control1: CGPoint(x: -c, y: -d), control2: CGPoint(x: -a, y: -b))
            petal.closeSubpath()
            let t = CGAffineTransform(rotationAngle: angle * .pi / 180)
                .concatenating(CGAffineTransform(translationX: 50, y: 62)).concatenating(place)
            path.addPath(petal.applying(t))
        }
        // The centre and the stem are drawn in the petals' direction: with the default non-zero
        // fill, a sub-path wound the other way would punch holes where the pieces overlap.
        var centre = Path()
        centre.addArc(center: CGPoint(x: 50, y: 62), radius: 16, startAngle: .degrees(90), endAngle: .degrees(-270),
                      clockwise: true)
        path.addPath(centre.applying(place))
        var stem = Path()
        stem.move(to: CGPoint(x: 47.5, y: 70))
        stem.addLine(to: CGPoint(x: 47.5, y: 96))
        stem.addArc(center: CGPoint(x: 50, y: 96), radius: 2.5, startAngle: .degrees(180), endAngle: .degrees(0), clockwise: true)
        stem.addLine(to: CGPoint(x: 52.5, y: 70))
        stem.closeSubpath()
        path.addPath(stem.applying(place))
        return path
    }
}

/// Black capsule, like the buttons on the 枫叶AI site.
struct InkButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.callout.weight(.semibold))
            .foregroundStyle(inkText)
            .padding(.horizontal, 15).padding(.vertical, 7)
            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(inkFill))
            .shadow(color: .black.opacity(configuration.isPressed ? 0 : 0.12), radius: 2, y: 1)
            .opacity(enabled ? (configuration.isPressed ? 0.8 : 1) : 0.4)
    }
}

/// Quiet capsule for secondary actions.
struct PillButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.callout.weight(.medium))
            .padding(.horizontal, 13).padding(.vertical, 7)
            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(configuration.isPressed ? hairline : panelFill))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.primary.opacity(0.10), lineWidth: 1))
            .shadow(color: .black.opacity(0.04), radius: 1, y: 1)
            .opacity(enabled ? 1 : 0.4)
    }
}

struct CardStyle: ViewModifier {
    var radius: CGFloat = NGStyle.radius
    var tint: Color? = nil
    @Environment(\.colorScheme) private var scheme
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        content
            .background(shape.fill(panelFill))
            .background(shape.fill(tint?.opacity(scheme == .dark ? 0.16 : 0.08) ?? .clear).allowsHitTesting(false), alignment: .center)
            .overlay(shape.fill(tint?.opacity(scheme == .dark ? 0.10 : 0.06) ?? .clear).allowsHitTesting(false))
            .overlay(shape.strokeBorder(tint?.opacity(0.35) ?? (scheme == .dark ? hairline : Color.black.opacity(0.06)), lineWidth: 1))
            .shadow(color: .black.opacity(scheme == .dark ? 0 : 0.035), radius: 1, x: 0, y: 1)
            .shadow(color: Color(red: 0.24, green: 0.16, blue: 0.08).opacity(scheme == .dark ? 0 : 0.05), radius: 12, x: 0, y: 6)
    }
}

extension View {
    func card(radius: CGFloat = NGStyle.radius, tint: Color? = nil) -> some View {
        modifier(CardStyle(radius: radius, tint: tint))
    }
}

/// An SF Symbol on a tinted rounded square.
struct IconBadge: View {
    let symbol: String
    var color: Color = NGStyle.orange
    var size: CGFloat = 28
    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.46, weight: .semibold))
            .foregroundStyle(color)
            .frame(width: size, height: size)
            .background(color.opacity(0.11), in: RoundedRectangle(cornerRadius: size * 0.3, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// The NetGuard mark: the 枫叶AI maple leaf.
struct BrandMark: View {
    var size: CGFloat = 34
    var body: some View {
        MapleLeaf()
            .fill(NGStyle.brand)
            .frame(width: size, height: size)
            .shadow(color: NGStyle.maple.opacity(0.25), radius: 5, y: 2)
            .accessibilityHidden(true)
    }
}

/// Three small leaves in the brand colours.
struct LeafTrio: View {
    var size: CGFloat = 12
    var body: some View {
        HStack(spacing: -2) {
            MapleLeaf().fill(NGStyle.maple).frame(width: size, height: size).rotationEffect(.degrees(-14))
            MapleLeaf().fill(NGStyle.orange).frame(width: size, height: size)
            MapleLeaf().fill(NGStyle.amber).frame(width: size, height: size).rotationEffect(.degrees(14))
        }
        .accessibilityHidden(true)
    }
}

/// A small coloured capsule: "白名单内", "已放行".
struct Chip: View {
    let text: String
    let tone: Tone
    var body: some View {
        Label { Text(text) } icon: { Image(systemName: tone.symbol) }
            .font(.caption.weight(.semibold))
            .foregroundStyle(tone.color)
            .padding(.horizontal, 9).padding(.vertical, 4)
            .background(Capsule().fill(tone.color.opacity(0.10)))
            .overlay(Capsule().strokeBorder(tone.color.opacity(0.18)))
    }
}

/// The small spaced label above a card's content: "CLAUDE 进程", "网络保护".
struct Kicker: View {
    let text: String
    var color: Color = quietText
    init(_ text: String, color: Color = quietText) { self.text = text; self.color = color }
    var body: some View {
        Text(text.uppercased()).font(.system(size: 11, weight: .semibold)).kerning(0.8)
            .foregroundStyle(color).lineLimit(1)
            .accessibilityAddTraits(.isHeader)
    }
}

/// How the sample splits between desktop, Claude Code and the updater, as one segmented bar.
struct ScopeBar: View {
    let sample: ProcessSample
    var height: CGFloat = 8
    var body: some View {
        let scopes = Array(ProcessScope.allCases.dropFirst())
        let counts = scopes.map { sample.matching($0).count }
        let total = counts.reduce(0, +)
        GeometryReader { geo in
            HStack(spacing: total > 0 ? 3 : 0) {
                if total == 0 {
                    Capsule().fill(Color.primary.opacity(0.08))
                } else {
                    ForEach(Array(scopes.enumerated()), id: \.offset) { index, scope in
                        if counts[index] > 0 {
                            Capsule().fill(scope.tint)
                                .frame(width: max(height, (geo.size.width - CGFloat(counts.filter { $0 > 0 }.count - 1) * 3)
                                                  * CGFloat(counts[index]) / CGFloat(total)))
                        }
                    }
                }
            }
        }
        .frame(height: height)
        .accessibilityHidden(true)
    }
}

struct Panel<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 8) { content }
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .card()
    }
}

/// Kept for older call sites (the real-IP wizard).
struct Card<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        Panel {
            Text(title).font(.headline)
            content
        }
    }
}

/// A label / value row; labels share one column width so values line up.
struct Line: View {
    let label: String
    let value: String
    var ok: Bool? = nil
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label).foregroundStyle(quietText).frame(width: 92, alignment: .leading)
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                if let ok = ok {
                    Image(systemName: tone(ok).symbol).foregroundStyle(tone(ok).color).font(.callout)
                }
                Text(value).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .font(.callout)
    }
}

// MARK: Overview

func copyText(_ text: String) {
    let pasteboard = NSPasteboard.general
    pasteboard.clearContents()
    pasteboard.setString(text, forType: .string)
}

struct SectionHeading: View {
    let title: String
    let icon: String

    var body: some View {
        Label(title, systemImage: icon)
            .font(.headline)
            .labelStyle(.titleAndIcon)
    }
}

extension Overall {
    /// Short protection verdict used across the workbench, menu and mini monitor.
    var word: String {
        switch self {
        case .ok: return "本机检查通过"
        case .warn: return "需要关注"
        case .bad: return "已拦截"
        case .off: return "未开启"
        case .stale: return "状态未知"
        }
    }
}

// The ring is a breakdown of the published rows, never a health score or a guessed capacity.
struct ProcessDial: View {
    let sample: ProcessSample
    var body: some View {
        ZStack {
            Canvas { context, size in
                let d = min(size.width, size.height)
                let center = CGPoint(x: size.width / 2, y: size.height / 2)
                let radius = d * 0.425
                let width = d * 0.068
                func arc(_ start: Double, _ end: Double, _ color: Color, r: CGFloat, w: CGFloat) {
                    var path = Path()
                    path.addArc(center: center, radius: r, startAngle: .degrees(start - 90),
                                endAngle: .degrees(end - 90), clockwise: false)
                    context.stroke(path, with: .color(color), style: StrokeStyle(lineWidth: w, lineCap: .round))
                }
                for tick in 0..<60 {
                    let angle = Double(tick) * 6
                    arc(angle, angle + 0.25, Color.secondary.opacity(tick % 5 == 0 ? 0.6 : 0.25),
                        r: d * 0.489, w: tick % 5 == 0 ? 2 : 1)
                }
                arc(0, 360, sample.count == 0 ? processAccent.opacity(0.22) : Color.secondary.opacity(0.14), r: radius, w: width)
                guard let total = sample.count, total > 0 else { return }
                var start = 0.0
                for scope in ProcessScope.allCases.dropFirst() {
                    let n = sample.matching(scope).count
                    guard n > 0 else { continue }
                    let end = start + 360 * Double(n) / Double(total)
                    let gap = n == total ? 0 : min(6.5, (end - start) / 3)
                    arc(start + gap, end - gap, scope.tint, r: radius, w: min(width, radius * (end - start) * 0.012))
                    start = end
                }
            }
            VStack(spacing: -1) {
                Text(sample.countText)
                    .font(.system(size: 42, weight: .semibold, design: .rounded)).monospacedDigit()
                    .foregroundStyle(sample.count == nil ? Color.secondary : Color.primary)
                    .lineLimit(1).minimumScaleFactor(0.45).frame(width: 80)
                Text(sample.count == nil ? "待更新" : "相关进程").font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(width: 130, height: 130)
        .accessibilityElement(children: .combine)
    }
}

struct ProcessCard: View {
    @ObservedObject var model: Model
    let sample: ProcessSample

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 9) {
                Kicker("Claude 进程")
                Spacer(minLength: 0)
                Button { model.showProcesses() } label: {
                    HStack(spacing: 4) {
                        Text("进程明细")
                        Image(systemName: "chevron.right").font(.caption2.bold())
                    }
                    .font(.caption.weight(.semibold)).foregroundStyle(processAccent)
                }.buttonStyle(.plain)
            }
            Button { model.showProcesses() } label: {
                HStack(alignment: .lastTextBaseline, spacing: 14) {
                    Text(sample.countText)
                        .font(.system(size: 56, weight: .bold)).kerning(-2).monospacedDigit()
                        .foregroundStyle(sample.count == nil ? Color.secondary : processAccent)
                        .lineLimit(1).minimumScaleFactor(0.45)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(sample.desktopLabel).font(.system(size: 15, weight: .semibold)).lineLimit(1)
                        Text(sample.count == nil ? "进程数待确认" : (sample.isStale ? "上次 \(sample.stamp)" : "采样 \(sample.stamp)"))
                            .font(.system(.caption, design: .monospaced)).foregroundStyle(quietText)
                            .help("后台定期写入进程快照，采样和显示之间可能有延迟。")
                    }
                    .padding(.bottom, 6)
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain).help("查看全部进程")
            .accessibilityLabel("Claude 相关进程 \(sample.countText)，查看全部")
            ScopeBar(sample: sample)
            HStack(spacing: 6) {
                ForEach(ProcessScope.allCases.dropFirst(), id: \.self) { scope in
                    category(scope)
                }
            }
            Rectangle().fill(hairline).frame(height: 1)
            HStack(spacing: 6) {
                if sample.cleaning > 0 || sample.isPartial {
                    Text(sample.caption).foregroundStyle(processAccent)
                } else {
                    Button { model.page = .maintenance } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "arrow.turn.down.right")
                            Text(cleanupSummary(model.status?.claude?.policy))
                            Image(systemName: "chevron.right").font(.caption2)
                        }
                    }
                    .buttonStyle(.plain).help("前往维护设置查看退出后清理")
                }
                Spacer(minLength: 0)
            }
            .font(.caption).foregroundStyle(quietText)
        }
        .padding(.horizontal, 20).padding(.vertical, 16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .card()
    }

    private func category(_ scope: ProcessScope) -> some View {
        let amount = sample.matching(scope).count
        let count = sample.count == nil || (sample.isPartial && amount == 0) ? "—" : (sample.isPartial ? "≥\(amount)" : String(amount))
        return Button { model.showProcesses(scope) } label: {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Circle().fill(scope.tint).frame(width: 7, height: 7)
                    Text(scope.rawValue).font(.caption).foregroundStyle(quietText).lineLimit(1).minimumScaleFactor(0.8)
                }
                Text(count).font(.system(size: 19, weight: .semibold)).monospacedDigit()
            }
            .padding(.horizontal, 9).padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Color.primary.opacity(0.035)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).help("查看\(scope.rawValue)相关进程")
    }
}

func cleanupSummary(_ policy: String?) -> String {
    switch policy {
    case "full": return "退出后清理全部"
    case "desktop": return "退出后仅清理桌面版"
    case "off": return "退出后清理已关闭"
    default: return "清理策略待确认"
    }
}

struct ProtectionCard: View {
    @ObservedObject var model: Model
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let color = model.displayColor
        let g = model.status?.guardInfo
        let shape = RoundedRectangle(cornerRadius: NGStyle.radius, style: .continuous)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Kicker("网络保护")
                Spacer()
                if model.overall != .stale {
                    Text(g?.enabled == true ? "自动防护开启" : (g?.enabled == false ? "自动防护关闭" : "防护待确认"))
                        .font(.caption).foregroundStyle(quietText)
                }
            }
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 9) {
                    Image(systemName: model.lockCause != nil ? "lock.shield.fill" : model.indicator.symbol)
                        .font(.system(size: 26, weight: .semibold)).foregroundStyle(color)
                    Text(model.badge).font(.system(size: 32, weight: .bold)).kerning(-0.6).foregroundStyle(color)
                        .lineLimit(1).minimumScaleFactor(0.6)
                }
                Text(model.summaryTitle).font(.callout).foregroundStyle(Color.primary.opacity(0.8))
                    .lineLimit(2).help(model.summaryTitle)
            }
            if model.overall == .stale || model.reviewingTimeout || model.checkingContinuity {
                Text(model.headline).font(.callout).foregroundStyle(quietText)
                    .lineLimit(3).help(model.headline)
            } else {
                exitBlock.padding(.top, 2)
            }
            Spacer(minLength: 0)
            Rectangle().fill(color.opacity(0.18)).frame(height: 1)
            HStack(spacing: 5) {
                Button { model.page = .records } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "clock.arrow.circlepath")
                        Text("保护记录")
                        Image(systemName: "chevron.right").font(.caption2)
                    }
                }.buttonStyle(.plain)
                Spacer(minLength: 0)
                Text("检查 \(fmtTime(g?.last_check).suffix(8))").font(.system(.caption, design: .monospaced))
            }
            .font(.caption).foregroundStyle(quietText)
        }
        .padding(.horizontal, 20).padding(.vertical, 16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background {
            ZStack(alignment: .topTrailing) {
                panelFill
                LinearGradient(colors: [color.opacity(scheme == .dark ? 0.14 : 0.09), color.opacity(0)],
                               startPoint: .top, endPoint: .bottom)
                MapleLeaf().fill(color.opacity(scheme == .dark ? 0.08 : 0.06)).frame(width: 128, height: 128)
                    .rotationEffect(.degrees(-18)).offset(x: 30, y: -22)
            }
            .clipShape(shape)
        }
        .overlay(shape.strokeBorder(color.opacity(0.22)))
        .shadow(color: color.opacity(scheme == .dark ? 0 : 0.08), radius: 12, y: 6)
    }

    private var exitBlock: some View {
        let o = model.status?.displayedExits
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Text(model.exitMatchConfirmed ? "Claude 出口" : "最近检测出口").foregroundStyle(quietText)
                if o?.proxy_down_direct != true {
                    let verdict = model.exitVerdict
                    Text(verdict.text).foregroundStyle(verdict.tone.color)
                }
            }.font(.caption.weight(.medium))
            if o?.proxy_down_direct == true {
                Text("代理已断开").font(.headline)
            } else if let ip = o?.claude_egress {
                HStack(spacing: 8) {
                    Text(ip).font(.system(size: 18, weight: .semibold, design: .monospaced))
                        .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(ip)
                    Button { copyText(ip) } label: { Image(systemName: "doc.on.doc") }
                        .buttonStyle(.borderless).foregroundStyle(.secondary)
                        .help("复制出口 IP").accessibilityLabel("复制出口 IP")
                }
            } else {
                Text("未取得").font(.headline)
            }
        }
    }
}

/// The protection chain shown in the workbench and in the menu; same rules as the overview's details.
func chainNodes(_ s: NGStatus?, overall: Overall) -> [ChainNode] {
    let o = s?.observations
    let cgStatus = claudeGuardStatus(s)
    let proxyOff = o?.proxy_down_direct == true
    let profile = o?.flclash
    let proxyName = profile?.client ?? (profile?.ambiguous == true ? "代理" : "FlClash")
    let proxyOK = s?.proxyVerified == true
    let rulesOK = s?.rulesVerified == true
    let now = Date().timeIntervalSince1970
    let reviewing = s?.reviewingTimeout(at: now) == true
    let retrying = s?.checkingContinuity(at: now) == true
    let exits = s?.displayedExits
    let strict = s?.strictState(at: now) ?? .unavailable
    let exitOK = overall != .stale && strict != .blocked && strict != .unknown
        && s?.phase != "degraded" && exits != nil && s?.exitsVerified == true
    let claudeOnly = o?.ordinaryChecked == false
    let shownExit = claudeOnly ? exits?.claude_egress : exits?.egress
    let shownWhy = claudeOnly ? exits?.claude_egress_why : exits?.egress_why
    let exitMissing = exits?.claude_egress == nil || (!claudeOnly && exits?.egress == nil)
    let claude: (text: String, tone: Tone)
    if overall == .stale {
        claude = ("状态待核实", .neutral)
    } else if strict == .blocked {
        claude = ("已请求阻断", .bad)
    } else if s?.sessionRecovery(at: now) == .waiting {
        claude = ("暂停 · 仍隔离", .warn)
    } else if s?.sessionRecovery(at: now) == .checking {
        claude = ("恢复核验中", .warn)
    } else if s?.guardInfo?.lockdown == true {
        claude = ("已锁定", .bad)
    } else if s?.claudeBlock == true {
        claude = (rulesOK ? "已隔离" : "隔离待核实", .warn)
    } else if s?.requireClaudeguard != false && o?.claudeguard?.fresh == true
                && o?.claudeguard?.state == "blocked" {
        claude = ("已受限", .warn)
    } else if s?.directCheck?.anomaly == true {
        claude = ("主站地址异常", .bad)
    } else if !proxyOK {
        claude = ("代理待核实", .warn)
    } else if reviewing || retrying {
        claude = ("暂停启动", .warn)
    } else if s?.phase == "protected" && s?.flow_authorized != true {
        claude = (s?.flow_authorized == false ? "新连接未授权" : "授权状态未知", .warn)
    } else if !exitOK || cgStatus.tone == .warn {
        claude = ("出口待核验", .warn)
    } else if s?.ready(at: Date().timeIntervalSince1970) == true {
        claude = s?.directPending == true ? ("已授权 · 部分待核", .warn) : ("新连接已授权", .ok)
    } else {
        claude = ("待确认", .warn)
    }
    let exitDetail = retrying ? "持续复测中" : (reviewing ? "复核中" : (shownExit ?? shownWhy ?? "未取得"))
    return [
        ChainNode(symbol: "laptopcomputer", title: "本机", detail: "本机检查", tone: .ok),
        ChainNode(symbol: "point.3.connected.trianglepath.dotted", title: proxyName,
                  detail: proxyOff ? "代理已断开" : (proxyOK ? "TUN \(o?.tun ?? "") · \(modeName(o?.flclash?.mode))" : "链路未就绪"),
                  tone: proxyOff ? .warn : (proxyOK ? .ok : .bad)),
        ChainNode(symbol: "lock.shield", title: "断网保护",
                  detail: rulesOK ? "\(plain(s?.integrity?.rule_count)) 条规则完整" : (s?.wantedKillswitch == true ? "规则不完整" : "未开启"),
                  tone: rulesOK ? .ok : (s?.wantedKillswitch == true ? .bad : .warn)),
        ChainNode(symbol: "globe", title: claudeOnly ? "Claude 出口" : "出口 IP",
                  detail: proxyOff ? "暂停检测" : exitDetail,
                  tone: proxyOff ? .neutral : (exitMissing || !proxyOK ? .warn : (exitOK ? .ok : .bad))),
    ] + (s?.requireClaudeguard == false ? [] : [
        ChainNode(symbol: "checkmark.seal", title: "ClaudeGuard",
                  detail: cgStatus.text, tone: cgStatus.tone),
    ]) + [
        ChainNode(symbol: "sparkle", title: "Claude",
                  detail: claude.text, tone: claude.tone),
    ]
}

struct ChainNode {
    let symbol: String
    let title: String
    let detail: String
    let tone: Tone
}

/// The protection chain as a row of segments; a link that is not fine changes colour and breaks into dashes.
struct ChainView: View {
    let nodes: [ChainNode]

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            ForEach(Array(nodes.enumerated()), id: \.offset) { _, node in
                let color = node.tone == .neutral ? Color.secondary.opacity(0.5) : node.tone.color
                VStack(alignment: .leading, spacing: 7) {
                    Group {
                        if node.tone == .ok {
                            Capsule().fill(color)
                        } else {
                            Capsule().strokeBorder(color, style: StrokeStyle(lineWidth: 1.5, dash: [3, 3]))
                                .background(Capsule().fill(color.opacity(0.18)))
                        }
                    }
                    .frame(height: 5)
                    HStack(spacing: 5) {
                        Image(systemName: node.symbol).font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(node.tone == .ok ? quietText : color)
                        Text(node.title).font(.callout.weight(.semibold)).lineLimit(1).minimumScaleFactor(0.8)
                    }
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        if node.tone != .ok && node.tone != .neutral {
                            Image(systemName: node.tone.symbol).font(.caption2).foregroundStyle(color)
                        }
                        Text(node.detail).font(.caption).foregroundStyle(node.tone == .ok ? quietText : color)
                            .lineLimit(2).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .combine)
            }
        }
        .padding(.top, 2)
    }
}

struct DetailSection<Content: View>: View {
    let icon: String
    let title: String
    let summary: String
    var summaryTone: Tone = .neutral
    @Binding var expanded: Bool
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.15)) { expanded.toggle() }
            } label: {
                HStack(spacing: 8) {
                    IconBadge(symbol: icon, color: quietText, size: 26)
                    Text(title).font(.system(size: 14, weight: .semibold))
                    Spacer(minLength: 12)
                    if summaryTone != .neutral {
                        Image(systemName: summaryTone.symbol).foregroundStyle(summaryTone.color).font(.callout)
                    }
                    Text(summary).font(.callout).foregroundStyle(quietText).lineLimit(1)
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(quietText)
                        .rotationEffect(.degrees(expanded ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .padding(.horizontal, 16).padding(.vertical, 11)
            if expanded {
                Rectangle().fill(hairline).frame(height: 1).padding(.horizontal, 16)
                VStack(alignment: .leading, spacing: 8) { content }
                    .padding(.horizontal, 16).padding(.top, 12).padding(.bottom, 16)
            }
        }
        .card()
    }
}

struct ProcessLine: View {
    let row: NGClaudeProc

    private func label(_ name: String) -> some View {
        Text(name).font(.system(size: 13, weight: .medium)).foregroundStyle(Color.primary)
            .lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
    }
    @ViewState private var expanded = false
    @ViewState private var copied = false

    var body: some View {
        let pid = row.pidText
        let name = row.name ?? "未知程序"
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Button { expanded.toggle() } label: {
                    HStack(spacing: 9) {
                        Image(systemName: "chevron.right").font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary).rotationEffect(.degrees(expanded ? 90 : 0))
                            .frame(width: 11)
                        Image(systemName: row.scope?.icon ?? "square.stack")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(row.scope?.tint ?? .secondary).frame(width: 19)
                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 8) {
                                label(name).frame(minWidth: 206)
                                Text(row.roleLabel).frame(width: 84, alignment: .leading)
                                Text(row.scope?.rawValue ?? "来源未知").frame(width: 104, alignment: .leading)
                            }.font(.callout).foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                label(name)
                                Text([row.roleLabel, row.scope?.rawValue].compactMap { $0 }.joined(separator: " · "))
                                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }.padding(.vertical, 5)
                        }
                    }
                    .frame(minHeight: 36).contentShape(Rectangle())
                }
                .buttonStyle(.plain).help("\(name) · 点击\(expanded ? "收起" : "查看")路径")
                .accessibilityLabel("\(name)，\(row.roleLabel)，\(expanded ? "收起" : "显示")路径")
                Button {
                    copyText(pid)
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) { copied = false }
                } label: {
                    HStack(spacing: 8) {
                        Text("PID " + pid).font(.system(size: 12, design: .monospaced))
                        Image(systemName: copied ? "checkmark" : "doc.on.doc")
                            .font(.caption).foregroundStyle(copied ? processAccent : Color.secondary)
                    }.frame(width: 104, height: 32, alignment: .trailing).contentShape(Rectangle())
                }
                .buttonStyle(.plain).disabled(pid == "—").help("复制 PID")
                .accessibilityLabel("复制 PID \(pid)")
            }
            if expanded {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text(row.path ?? "路径未提供")
                        .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    if let path = row.path, !path.isEmpty {
                        Button("复制路径") { copyText(path) }.font(.caption).buttonStyle(.link)
                    }
                }.foregroundStyle(.secondary).padding(.bottom, 10).padding(.leading, 48)
            }
        }
    }
}

struct ProcessList: View {
    let sample: ProcessSample
    let rows: [NGClaudeProc]
    var filtered = false

    var body: some View {
        if rows.isEmpty {
            HStack(spacing: 12) {
                Image(systemName: emptyIcon).font(.title3).foregroundStyle(.secondary).frame(width: 28)
                VStack(alignment: .leading, spacing: 4) {
                    Text(emptyTitle).font(.callout.weight(.semibold))
                    Text(emptyDetail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 16)
        } else {
            ForEach(Array(rows.enumerated()), id: \.offset) { i, row in
                if i != 0 { Rectangle().fill(hairline).frame(height: 1) }
                ProcessLine(row: row).id([row.pidText, row.name, row.path])
            }
        }
    }

    private var emptyIcon: String {
        if sample.count == nil { return "clock.arrow.circlepath" }
        return filtered ? "magnifyingglass" : "moon.zzz"
    }
    private var emptyTitle: String {
        if sample.count == nil { return sample.caption }
        if sample.count == 0 { return "未检测到 Claude 相关进程" }
        return filtered ? "已列进程中没有匹配项" : "暂时没有进程明细"
    }
    private var emptyDetail: String {
        if sample.count == nil { return "当前进程数量未知，更新后会自动显示。" }
        if sample.count == 0 { return "新的进程会在下一次后台快照中显示。" }
        return filtered ? "试试其他名称、PID 或分类。" : "后台只返回了进程总数。"
    }
}

struct ProcessPreview: View {
    @ObservedObject var model: Model
    let sample: ProcessSample
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Kicker("进程速览")
                Spacer()
                Button { model.showProcesses() } label: {
                    HStack(spacing: 5) {
                        Text(sample.isPartial ? "查看已列 \(sample.rows.count) 个" : "查看全部")
                        Image(systemName: "arrow.up.right").font(.caption)
                    }
                }.buttonStyle(.plain).foregroundStyle(.secondary).font(.callout)
            }.padding(.bottom, 10)
            Rectangle().fill(hairline).frame(height: 1)
            ProcessList(sample: sample, rows: Array(sample.rows.prefix(3)))
        }
        .padding(.horizontal, 18).padding(.top, 14).padding(.bottom, 7)
        .card()
    }
}

struct ProcessesView: View {
    @ObservedObject var model: Model
    @FocusState private var searching: Bool

    var body: some View {
        let sample = model.sample
        let rows = sample.matching(model.processScope, query: model.processQuery)
        let filtered = model.processScope != .all || !model.processQuery.isEmpty
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 14) {
                Text(sample.countText)
                    .font(.system(size: 36, weight: .semibold, design: .rounded)).monospacedDigit()
                    .foregroundStyle(processAccent)
                VStack(alignment: .leading, spacing: 3) {
                    Text(sample.desktopLabel).font(.headline)
                    Text(sample.count == nil ? "暂无有效进程快照" : "采样于 \(sample.stamp) · \(cleanupSummary(model.status?.claude?.policy))")
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                Button { model.page = .overview } label: {
                    Label(model.badge, systemImage: model.indicator.symbol)
                        .foregroundStyle(model.displayColor).font(.callout.weight(.semibold))
                }.buttonStyle(.plain).help("查看网络保护")
            }
            .padding(.horizontal, 16).padding(.vertical, 12).card()
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 14) { scopePicker; Spacer(minLength: 4); search.frame(width: 200) }
                VStack(alignment: .leading, spacing: 9) { scopePicker; search }
            }
            HStack(spacing: 8) {
                Text(sample.count == nil ? "明细待更新" : "显示 \(rows.count) 项").fontWeight(.medium)
                if sample.isPartial || sample.cleaning > 0 { Text(sample.caption).foregroundStyle(processAccent) }
                Spacer()
                if filtered { Button("清空筛选") { model.showProcesses() }.buttonStyle(.link) }
            }
            .font(.callout).foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading, spacing: 0) {
                        ProcessList(sample: sample, rows: rows, filtered: filtered)
                    }
                    .padding(.horizontal, 14).padding(.vertical, 5).card()
                    if let last = model.status?.claude?.last_cleanup {
                        let failed = last.failed ?? []
                        Panel {
                            HStack {
                                Text("上次清理").font(.headline)
                                Text(fmtTime(last.at)).monospacedDigit().foregroundStyle(.secondary)
                                Spacer()
                                Button("保护记录") { model.page = .records }.buttonStyle(.link)
                            }
                            Text("已结束 \((last.cleaned ?? []).count) 个" + (failed.isEmpty ? "" : "，\(failed.count) 个未能结束 · " + summarizeNames(failed)))
                                .foregroundStyle(failed.isEmpty ? Color.secondary : Tone.warn.color)
                                .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                        }
                    }
                }.padding(.bottom, 18)
            }
        }
        .padding(.horizontal, 24).padding(.top, 6)
        .frame(maxWidth: 1080, maxHeight: .infinity, alignment: .topLeading)
        .frame(maxWidth: .infinity)
    }
    private var scopePicker: some View {
        Picker("进程来源", selection: $model.processScope) {
            ForEach(ProcessScope.allCases, id: \.self) { scope in Text(scope.rawValue).tag(scope) }
        }
        .labelsHidden().pickerStyle(.segmented).fixedSize()
    }
    private var search: some View {
        HStack(spacing: 7) {
            Button { searching = true } label: { Image(systemName: "magnifyingglass") }
                .buttonStyle(.plain).keyboardShortcut("f").accessibilityLabel("搜索进程")
            TextField("搜索名称或 PID", text: $model.processQuery).textFieldStyle(.plain).focused($searching)
            if !model.processQuery.isEmpty {
                Button { model.processQuery = "" } label: { Image(systemName: "xmark.circle.fill") }
                    .buttonStyle(.plain).accessibilityLabel("清除搜索")
            }
        }
        .padding(.horizontal, 9).padding(.vertical, 6)
        .background(RoundedRectangle(cornerRadius: 8).fill(panelFill))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(searching ? processAccent : hairline))
    }
}

/// Completed observations only. Nothing here can authorize Claude or clear a lock.
struct QuickHistory: View {
    let checks: [NGQuick]
    @ViewState private var selected: Double?

    private var current: NGQuick? {
        checks.first { $0.at == selected } ?? checks.last
    }

    var body: some View {
        let confirmed = checks.filter { $0.outcome == "confirmed" || $0.outcome == "reverified" }.count
        let lastDay = checks.last.map { !Calendar.current.isDateInToday(Date(timeIntervalSince1970: $0.at)) } ?? false
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Kicker("出口快检")
                Text(lastDay ? "\(fmtTime(checks.last?.at).prefix(5)) · \(checks.count) 轮" : "最近 \(checks.count) 轮")
                    .font(.caption).foregroundStyle(quietText)
                Spacer(minLength: 0)
                if confirmed > 0 {
                    Text("\(confirmed) 次波动后确认").font(.caption.weight(.semibold))
                        .foregroundStyle(adaptive(0x1866B0, 0x6BB8FF))
                }
            }
            HStack(alignment: .bottom, spacing: 5) {
                ForEach(0..<12, id: \.self) { index in
                    if index < checks.count {
                        let check = checks[index]
                        Button { selected = selected == check.at ? nil : check.at } label: {
                            VStack(spacing: 2) {
                                Spacer(minLength: 0)
                                RoundedRectangle(cornerRadius: 4)
                                    .fill(check.color.opacity(current?.at == check.at ? 1 : 0.68))
                                    .frame(height: 6 + min(1, max(0, CGFloat(check.ms) / 4000)) * 24)
                            }
                            .padding(3)
                            .frame(maxWidth: .infinity, minHeight: 38, maxHeight: 38, alignment: .bottom)
                            .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(check.color.opacity(0.07)))
                            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(current?.at == check.at ? check.color : .clear))
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain).help(check.descriptionText)
                        .accessibilityLabel(check.descriptionText)
                    } else {
                        RoundedRectangle(cornerRadius: 4).fill(hairline).frame(height: 6).padding(.horizontal, 3)
                    }
                }
            }
            if let check = current {
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    Image(systemName: "clock").foregroundStyle(check.color)
                    Text(check.detail).font(.caption).monospacedDigit().fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    if selected != nil {
                        Button("回到最新") { selected = nil }.font(.caption).buttonStyle(.link)
                    }
                }
                if let stages = check.stageDetail {
                    Text(stages).font(.caption).monospacedDigit().foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .help("仅显示取得结果的那次请求的分段耗时。全部失败时，显示最后返回的请求中已测得的阶段。等待首字节从 TLS 握手完成时算起。")
                }
            }
        }
        .padding(.horizontal, 20).padding(.vertical, 16).card()
        .help("选择一轮查看结果。柱高表示这一轮的用时，蓝色表示网络波动后重新确认了出口。")
    }
}

struct LockPanel: View {
    @ObservedObject var model: Model
    let cause: LockCause
    var body: some View {
        let color = model.displayColor
        let g = model.status?.guardInfo
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Claude 已锁定", systemImage: "lock.fill").font(.headline).foregroundStyle(color)
                Text(fmtTime(g?.since)).font(.caption).monospacedDigit().foregroundStyle(.secondary)
                Spacer(minLength: 0)
                Button("查看记录") { model.page = .records }.buttonStyle(.link)
            }
            if let first = g?.reasons?.first, !first.isEmpty {
                Text(first).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
            if model.sessionRecovery != .waiting && (cause == .timeout || cause == .missing) {
                Text(cause == .timeout ? "出口核验超时，已预防性锁定。仅凭超时无法判断出口 IP 是否变化。"
                                       : "未能确认出口，已预防性锁定。仅凭这次检查无法判断出口 IP 是否变化。")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else if cause == .wrongExit {
                Text("检测到白名单外的出口，可能是其他代理节点。仅凭这个结果无法确认是真实 IP。")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            Label(model.resolution, systemImage: "arrow.right.circle")
                .font(.callout.weight(.medium)).fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16).card(tint: color)
    }
}

struct EgressReviewCard: View {
    @ObservedObject var model: Model

    var body: some View {
        let review = model.egressReview
        let state = model.strictState
        let policy = model.status?.strict
        let actions = model.status?.strictActions ?? []
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 8) {
                SectionHeading(title: "整机出口预检", icon: "globe")
                Spacer(minLength: 0)
                Text("仅供查看").font(.caption).foregroundStyle(quietText)
            }
            Label(review.headline, systemImage: review.tone.symbol)
                .font(.callout.weight(.semibold)).foregroundStyle(review.tone.color)
                .fixedSize(horizontal: false, vertical: true)
            Text(review.detail).font(.callout).fixedSize(horizontal: false, vertical: true)
            Text(review.nextStep).font(.callout).foregroundStyle(quietText)
                .fixedSize(horizontal: false, vertical: true)
            if let target = policy?.target, !target.isEmpty {
                HStack(spacing: 8) {
                    Text("指定出口").foregroundStyle(quietText)
                    Text(target).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
                    if review.code == .observed {
                        Spacer(minLength: 0)
                        Text("抽查于 " + fmtTime(model.status?.observations?.checked_at).suffix(8)).foregroundStyle(quietText)
                    }
                }.font(.system(.caption, design: .monospaced))
            }
            if model.strictConfigured {
                Divider()
                HStack {
                    Text("旧版出口限制").font(.callout.weight(.semibold))
                    Spacer()
                    Chip(text: state.label, tone: state.tone).monospacedDigit()
                }
                if state == .blocked, let reason = policy?.reason, !reason.isEmpty {
                    Text(reason).font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                Text(state.message).font(.callout).foregroundStyle(quietText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !actions.isEmpty {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 9) { controls(actions) }.fixedSize()
                    VStack(alignment: .leading, spacing: 8) { controls(actions) }
                }
            }
        }
        .padding(16).frame(maxWidth: .infinity, alignment: .leading)
        .card(tint: state == .blocked ? state.tone.color : review.tone.color)
    }

    private func controls(_ actions: [StrictAction]) -> some View {
        ForEach(actions, id: \.rawValue) { action in
            Button(action.label + "…") { model.changeStrict(action) }
                .buttonStyle(PillButtonStyle())
                .disabled(model.busy)
                .help(action.warning)
        }
    }
}

struct BlockedSessionsMenu: View {
    @ObservedObject var model: Model

    var body: some View {
        Menu("处理旧连接…") {
            ForEach(Array(model.blockedChoices.enumerated()), id: \.element.id) { index, choice in
                Button("\(index + 1) · " + choice.title + "…") {
                    model.closeHeld(choice, blockerOnly: true)
                }
            }
        }
        .fixedSize().disabled(model.busy)
        .help("只列出涉及旧连接的会话，按进程数从少到多排列。结束前会再次确认。")
    }
}

struct RecoveryCard: View {
    @ObservedObject var model: Model

    var body: some View {
        if model.exitIsolation, let policy = model.exitPolicyText {
            VStack(alignment: .leading, spacing: 9) {
                Label("隔离期间请勿重开 Claude", systemImage: "lock.shield").font(.headline)
                Text(policy).font(.callout).fixedSize(horizontal: false, vertical: true)
                Text(model.reopenGuidance).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            .padding(14).frame(maxWidth: .infinity, alignment: .leading).card(tint: .orange)
        } else if let s = model.status, s.sessionHold == true, s.phase == "isolated", model.overall != .stale {
            VStack(alignment: .leading, spacing: 9) {
                Label("隔离中的会话", systemImage: "pause.circle").font(.headline)
                Text(model.resolution).font(.callout).fixedSize(horizontal: false, vertical: true)
                let attempts = s.sessionAttempts ?? 0
                let count = s.sessionCount.map { "NetGuard 暂停了 \($0) 个进程" } ?? "暂停数量待确认"
                Text(count + (attempts > 0 ? " · 已检查 \(attempts) 轮（含后台复查）" : ""))
                    .font(.caption).foregroundStyle(.secondary)
                if let until = s.sessionUntil, s.pendingRecovery(at: Date().timeIntervalSince1970) {
                    Text("后台最晚复核到 " + fmtTime(until) + "。到时仍未通过会保持隔离。")
                        .font(.caption).foregroundStyle(.secondary)
                }
                let blocked = model.blockedChoices
                if let first = blocked.first {
                    BlockedSessionsMenu(model: model)
                    Text("进程数最少的一组 · " + first.title)
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    Text("暂停期间旧连接可能一直保留。各组选项可能包含相同进程，确认前请核对范围和启动时间。强制结束可能丢失未保存内容。")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                let others = blocked.isEmpty ? model.sessionChoices : model.sessionChoices.filter { !$0.blocked }
                if !others.isEmpty {
                    Menu(blocked.isEmpty ? "在隔离中结束指定会话…" : "结束其他暂停会话…") {
                        ForEach(Array(others.enumerated()), id: \.element.id) { index, choice in
                            Button("\(index + 1) · " + choice.title + "…") { model.closeHeld(choice) }
                        }
                    }
                    .fixedSize().disabled(model.busy)
                    Text(blocked.isEmpty ? "强制结束可能丢失未保存内容，请核对会话和启动时间。" :
                         "其他会话未列为旧连接的来源。结束它们可能丢失未保存内容。")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(14).frame(maxWidth: .infinity, alignment: .leading).card(tint: .orange)
        }
    }
}

struct OverviewView: View {
    @ObservedObject var model: Model
    @AppStorage("ov.exit") private var openExit = false
    @AppStorage("ov.rules") private var openRules = false
    @AppStorage("ov.cg") private var openCG = false

    var body: some View {
        let s = model.status
        let g = s?.guardInfo
        let o = s?.observations
        let i = s?.integrity
        let cg = o?.claudeguard
        let sample = model.sample
        let proxyName = o?.flclash?.client ?? (o?.flclash?.ambiguous == true ? "代理" : "FlClash")
        let direct = s?.proxyDown == "direct"
        let proxyOff = o?.proxy_down_direct == true
        let proxyOK = s?.proxyVerified == true
        let rulesOK = s?.rulesVerified == true
        let cgStatus = claudeGuardStatus(s)
        let isolated = s?.claudeBlock == true
        let attention = attentionItems(s)

        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if let warning = clockWarning(at: Date().timeIntervalSince1970) {
                    Label(warning, systemImage: "clock.badge.exclamationmark")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                        .padding(14).frame(maxWidth: .infinity, alignment: .leading)
                        .card(tint: .orange)
                }
                if let power = model.powerNotice {
                    Label(power.title + "。" + power.detail, systemImage: "battery.25")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                        .padding(14).frame(maxWidth: .infinity, alignment: .leading)
                        .card(tint: power == .critical ? .red : .orange)
                }
                RecoveryCard(model: model)
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: 14) {
                        ProcessCard(model: model, sample: sample).frame(minWidth: 345)
                        ProtectionCard(model: model).frame(minWidth: 275)
                    }.fixedSize(horizontal: false, vertical: true)
                    VStack(spacing: 12) {
                        ProcessCard(model: model, sample: sample)
                        ProtectionCard(model: model)
                    }
                }
                EgressReviewCard(model: model)
                if model.overall == .stale {
                    VStack(alignment: .leading, spacing: 9) {
                        Label("等待后台更新", systemImage: "clock.arrow.circlepath").font(.headline)
                        Text("当前无法确认 Claude 的出口和保护状态。请等待后台返回新的结果。")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        if let last = s?.updatedAt {
                            Text("上次收到状态  \(fmtTime(last))").font(.caption).monospacedDigit()
                        }
                        Button("查看保护记录") { model.page = .records }.buttonStyle(.link)
                    }
                    .padding(16).frame(maxWidth: .infinity, alignment: .leading).card()
                } else {
                    if let cause = model.lockCause {
                        LockPanel(model: model, cause: cause)
                    }
                    if !attention.isEmpty {
                        let tint = model.overall == .bad ? Color.red : Color.orange
                        HStack(alignment: .top, spacing: 12) {
                            IconBadge(symbol: "exclamationmark.triangle.fill", color: tint, size: 30)
                            VStack(alignment: .leading, spacing: 6) {
                                let onlyDNS = attention == [s?.directSummary.text ?? ""] &&
                                    (model.partialCoverage != nil || model.reviewingDNS)
                                Text(onlyDNS ? "主站域名复查" : (model.lockCause == nil ? "需要处理" : "当前检查详情"))
                                    .font(.headline)
                                ForEach(attention, id: \.self) { item in
                                    Text(item).font(.callout).fixedSize(horizontal: false, vertical: true)
                                        .textSelection(.enabled)
                                }
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(16)
                        .card(tint: tint)
                    }

                    if sample.count != 0 {
                        ProcessPreview(model: model, sample: sample)
                    }
                    if let checks = s?.quick_checks, !checks.isEmpty {
                        QuickHistory(checks: Array(checks.suffix(12)))
                    }
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            Kicker("防护链路")
                            Spacer()
                            Text("累计触发 \(plain(g?.triggers)) 次").font(.caption).foregroundStyle(quietText)
                        }
                        let nodes = chainNodes(s, overall: model.overall)
                        ViewThatFits(in: .horizontal) {
                            ChainView(nodes: nodes).frame(minWidth: CGFloat(nodes.count) * 94)
                            VStack(spacing: 8) {
                                ForEach(nodes, id: \.title) { node in
                                    HStack(alignment: .firstTextBaseline) {
                                        Image(systemName: node.tone.symbol).foregroundStyle(node.tone.color)
                                        Text(node.title).font(.callout.weight(.semibold))
                                        Spacer()
                                        Text(node.detail).font(.caption).foregroundStyle(.secondary)
                                            .multilineTextAlignment(.trailing).fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                            }
                        }
                    }
                    .padding(.horizontal, 20).padding(.vertical, 16)
                    .card()

                    Kicker("运行详情").padding(.top, 6).padding(.leading, 4)
                    DetailSection(icon: "arrow.left.arrow.right", title: "\(proxyName) 连接",
                                  summary: proxyOff ? "代理已断开" : modeName(o?.flclash?.mode),
                                  summaryTone: proxyOff ? .warn : (proxyOK ? .ok : .bad), expanded: $openExit) {
                        Line(label: "代理内核", value: o?.flclash?.ambiguous == true ? "检测到多个代理" :
                             (o?.core?.running == true ? (o?.core?.privileged == true ? "已授权（root）" : "未授权") : "未运行"),
                             ok: o?.core?.privileged == true)
                        Line(label: "TUN 网卡", value: o?.tun ?? "未连接", ok: proxyOff ? nil : o?.tun != nil)
                        Line(label: "流量路由", value: o?.route == nil ? "未知" : (o?.route == o?.tun ? "经过 TUN（\(o?.route ?? "")）" : "未经过 TUN（\(o?.route ?? "")）"),
                             ok: proxyOff ? nil : o?.tun != nil && o?.route == o?.tun)
                        Line(label: "代理模式", value: modeName(o?.flclash?.mode),
                             ok: s?.requireGlobalMode == true && o?.flclash?.mode != nil ? o?.flclash?.mode == "global" : nil)
                        if proxyName != "Clash Verge" {
                            Line(label: "配置文件", value: "\(o?.flclash?.path ?? "未找到")（\(fmtTime(o?.flclash?.mtime))）")
                        }
                    }

                    DetailSection(icon: "lock.shield", title: "断网保护",
                                  summary: s?.wantedKillswitch == true ? "\(plain(i?.rule_count)) 条规则 · \(direct ? "代理断开时允许直连" : "代理断开时整机断网")" : "未开启",
                                  summaryTone: s?.wantedKillswitch == true ? (rulesOK ? .ok : .bad) : .warn, expanded: $openRules) {
                        Line(label: "规则", value: s?.wantedKillswitch == true ? (rulesOK ? "已开启，\(plain(i?.rule_count)) 条规则完整" : "已开启但不完整") : "未开启",
                             ok: s?.wantedKillswitch == true ? rulesOK : nil)
                        Line(label: "pf", value: "\(i?.pf_enabled == true ? "已启用" : "未启用") · 锚点引用\(i?.main_anchor_ref == true ? "存在" : "缺失") · token \(i?.token_live == true ? "有效" : "无")")
                        Line(label: "代理断开时", value: direct ? "允许直连：浏览器等用真实 IP，Claude 立即隔离，恢复后自动解除" : "整机断网：只剩局域网")
                        if direct {
                            let check = s?.directSummary
                            Line(label: "拦截表", value: "Claude 的其他地址 \(plain(s?.directBlock)) 个（只能经代理访问）")
                            Line(label: "主站网段", value: check?.text ?? "尚未核对",
                                 ok: check?.tone == .ok ? true : (check?.tone == .bad ? false : nil))
                        } else {
                            Line(label: "局域网 DNS", value: s?.dnsBlock == true ? "拦截" : "放行（系统 DNS 是路由器时自动放行）")
                        }
                        Line(label: "Claude 隔离", value: isolated ? (rulesOK ? "隔离规则已核验" : "已请求隔离，规则待核验") : "未隔离")
                        if let policy = model.exitPolicyText {
                            Line(label: "触发保护时", value: policy + model.reopenGuidance)
                        }
                        if s?.desktopContinuity == true {
                            Line(label: "桌面会话优先", value: "查不到出口时保留桌面会话并持续复测。期间出口可能变化。确认出口异常或代理断开时仍会隔离。")
                        }
                        Line(label: "真实 IP 模式", value: s?.realip == true ? "已启用" : "未启用")
                        Line(label: "累计触发", value: "\(plain(g?.triggers)) 次")
                        Line(label: "最近操作", value: "\(fmtTime(s?.lastEvent?.ts)) \(eventNames[s?.lastEvent?.type ?? ""] ?? (s?.lastEvent?.type ?? "—"))：\(s?.lastEvent?.summary ?? "")")
                    }

                    if s?.requireClaudeguard != false {
                    DetailSection(icon: "checkmark.seal", title: "ClaudeGuard",
                                  summary: cgStatus.text, summaryTone: cgStatus.tone, expanded: $openCG) {
                        Line(label: "守护进程", value: cg?.fresh == true ? "运行中，保护\(cg?.protection_enabled == false ? "关闭" : "开启")" : "未运行或状态过期",
                             ok: cg?.fresh == true && cg?.protection_enabled != false)
                        Line(label: "出口判定", value: "\(cgStateName(cg?.state))（看到的出口 \(cg?.ip ?? "?")）", ok: cg?.state == "allowed")
                        Line(label: "网络助手", value: cg?.helper_loaded == true ? "运行中" : "未运行", ok: cg?.helper_loaded == true)
                        Line(label: "claude 命令", value: cg?.cli_hooked == nil ? "未安装 Claude Code" : (cg?.cli_hooked == true ? "经过 ClaudeGuard" : "未经过 ClaudeGuard"),
                             ok: cg?.cli_hooked)
                        Line(label: "桌面版", value: cg?.app_path_ok == nil ? "未安装" : (cg?.app_path_ok == true ? "ClaudeGuard 已跟上" : "ClaudeGuard 记录过期"), ok: cg?.app_path_ok)
                        Line(label: "Claude Code", value: cg?.cli_path_ok == nil ? "未安装" : (cg?.cli_path_ok == true ? "ClaudeGuard 已跟上" : "记录过期（维护页“修复 ClaudeGuard”）"), ok: cg?.cli_path_ok)
                        Line(label: "兼容补丁", value: cg?.cg_patch == "patched" ? "已应用" : (cg?.cg_patch == "original" ? "未应用" : (cg?.cg_patch == nil ? "—" : "未知版本")),
                             ok: cg?.cg_patch == nil ? nil : cg?.cg_patch == "patched")
                    }
                    }

                }
            }
            .padding(.horizontal, 24).padding(.top, 6).padding(.bottom, 24)
            .frame(maxWidth: 1080)
            .frame(maxWidth: .infinity)
        }
    }

    /// Only what needs the user's eyes; empty when everything is fine.
    func attentionItems(_ s: NGStatus?) -> [String] {
        guard let s = s else { return [] }
        var out: [String] = []
        if let error = s.guardInfo?.check_error { out.append(error) }
        if s.guardInfo?.lockdown == true {
            let locked = s.guardInfo?.reasons ?? []
            let findings = (s.guardInfo?.last_findings ?? []).filter { !locked.contains($0) }
            out += findings
            out += locked.dropFirst()
            if s.guardInfo?.manual_required == true && s.sessionHold != true {
                out.append("当前隔离需要手动核验。")
            }
            if s.wantedKillswitch != true { out.append("断网保护已关闭，解锁前需要先恢复保护。") }
        } else {
            out += s.guardInfo?.last_findings ?? []
        }
        if !model.proxyOffIsolation && s.observations?.proxy_up != nil {
            if !model.checkingContinuity { out += exitIssues(s.observations) }
            let cg = claudeGuardStatus(s)
            if cg.tone != .ok && cg.tone != .neutral { out.append("ClaudeGuard · " + cg.text + "。") }
            if let ip = s.observations?.exitMissingFromClaudeGuard {
                out.append("普通出口 \(ip) 已在 NetGuard 白名单，但未加入 ClaudeGuard。")
            }
        }
        if s.wantedKillswitch == true && !s.rulesVerified { out.append("断网保护未完整核验。") }
        if s.phase == "protected", let issue = s.authorizationIssue { out.append(issue) }
        if let others = s.observations?.exempt_others, !others.isEmpty {
            out.append(others.joined(separator: "、") + " 与代理内核共用放行身份联网。")
        }
        if s.directCheck?.anomaly == true || s.directPending {
            out.append(s.directSummary.text)
        }
        if let failed = s.claude?.last_cleanup?.failed, !failed.isEmpty {
            out.append("上次清理有 \(failed.count) 个 Claude 残留进程未能结束：" + summarizeNames(failed))
        }
        var seen = Set<String>()
        return out.filter { seen.insert($0).inserted }
    }
}

// MARK: Real IP wizard

struct RealIpWizard: View {
    @ObservedObject var model: Model
    @Binding var isPresented: Bool
    var body: some View {
        let s = model.status
        let o = s?.displayedExits
        let inMode = s?.claudeBlock == true
        VStack(alignment: .leading, spacing: 14) {
            Text("真实 IP 模式").font(.title2.weight(.semibold))
            Text("需要暂时更换白名单外的节点时，先隔离 Claude 再改代理。出口回到白名单后再退出。锁定期间请用“核验并解锁”。")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            WizardStep(number: 1, title: "隔离 Claude", done: inMode && s?.phase == "isolated" && model.overall != .stale) {
                HStack {
                    Text(inMode ? (s?.phase == "isolated" && model.overall != .stale ? "隔离规则已核验。" : "隔离尚未核验，请勿切换网络。") : "结束 Claude 桌面版、Claude Code 和它们启动的进程，之后打开也会被结束。")
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("隔离 Claude") { model.admin(["isolate"]) }.disabled(inMode)
                }
            }
            WizardStep(number: 2, title: "处理你的事情", done: false) {
                Text(s?.phase == "isolated" && model.overall != .stale ? "完成后请将代理恢复为已授权配置并重新核验。" : "未确认隔离生效，请保持当前网络设置。")
                    .fixedSize(horizontal: false, vertical: true)
            }
            WizardStep(number: 3, title: "核对出口并退出", done: false) {
                Line(label: "普通出口", value: o?.egress ?? "未取得", ok: o?.ordinaryChecked == false ? nil : o?.egress_ok)
                Line(label: "claude.ai", value: o?.claude_egress ?? "未取得", ok: o?.claude_egress_ok)
                HStack {
                    Spacer()
                    Button("核对并退出真实 IP 模式") { model.admin(["unisolate"]) }
                        .disabled(!inMode || s?.guardInfo?.lockdown == true)
                }
            }
            HStack {
                if model.busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("关闭") { isPresented = false }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(22)
        .frame(width: 540)
    }
}

struct WizardStep<Content: View>: View {
    let number: Int
    let title: String
    let done: Bool
    @ViewBuilder var content: Content
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                Circle().fill(done ? Color.green : Color.accentColor).frame(width: 24, height: 24)
                if done {
                    Image(systemName: "checkmark").font(.caption.weight(.bold)).foregroundStyle(.white)
                } else {
                    Text(String(number)).font(.callout.weight(.semibold)).foregroundStyle(.white)
                }
            }
            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.headline)
                content
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(panelFill))
    }
}

// MARK: Records

struct RecordsView: View {
    @ObservedObject var model: Model
    @AppStorage("records.filter") private var filter = "important"
    @ViewState private var query = ""
    var body: some View {
        let events = filtered
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Picker("记录筛选", selection: $filter) {
                    Text("重要").tag("important")
                    Text("锁定").tag("trigger")
                    Text("进程").tag("process")
                    Text("全部").tag("all")
                }
                .labelsHidden().pickerStyle(.segmented).frame(width: 194)
                Text("\(events.count) 条").font(.caption).foregroundStyle(.secondary)
                    .fixedSize()
                Spacer(minLength: 0)
                TextField("搜索记录", text: $query)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 230)
                Button { NSWorkspace.shared.open(URL(fileURLWithPath: ngRoot + "/netguard.log")) } label: {
                    Label("完整日志", systemImage: "doc.text").labelStyle(.iconOnly)
                }
                .help("打开完整日志")
            }
            .padding(.horizontal, 24).padding(.bottom, 6)
            if events.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: query.isEmpty ? "list.bullet.rectangle" : "magnifyingglass")
                        .font(.title2).foregroundStyle(.secondary).accessibilityHidden(true)
                    Text(query.isEmpty ? "暂无保护记录" : "没有匹配的记录").font(.headline)
                    if !query.isEmpty { Button("清除搜索") { query = "" } }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(events.enumerated()), id: \.offset) { index, e in
                            timelineRow(e, first: index == 0, last: index == events.count - 1)
                        }
                    }
                    .padding(.horizontal, 24).padding(.vertical, 14)
                    .frame(maxWidth: 1080, alignment: .leading)
                    .frame(maxWidth: .infinity)
                }
            }
        }
    }

    private func timelineRow(_ e: NGEvent, first: Bool, last: Bool) -> some View {
        let cause = LockCause(codes: e.reasons?.compactMap(\.code) ?? [], details: e.reasons?.compactMap(\.text) ?? [])
        let tint = e.type == "trigger" && (cause == .timeout || cause == .missing) ?
            adaptive(0xA85A07, 0xFFAB51) : color(e.severity)
        let stamp = fmtTime(e.ts).split(separator: " ")
        return HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .trailing, spacing: 2) {
                Text(stamp.last.map(String.init) ?? "").font(.system(.callout, design: .monospaced).weight(.medium))
                Text(stamp.first.map(String.init) ?? "").font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
            }
            .frame(width: 76, alignment: .trailing)
            .padding(.top, 14)
            VStack(spacing: 0) {
                Rectangle().fill(first ? Color.clear : Color.secondary.opacity(0.25)).frame(width: 2, height: 18)
                Circle().fill(tint).frame(width: 11, height: 11)
                    .overlay(Circle().stroke(tint.opacity(0.25), lineWidth: 4))
                Rectangle().fill(last ? Color.clear : Color.secondary.opacity(0.25)).frame(width: 2)
                    .frame(maxHeight: .infinity)
            }
            .frame(width: 16)
            VStack(alignment: .leading, spacing: 6) {
                Text(e.category ?? eventNames[e.type ?? ""] ?? (e.type ?? "?"))
                    .font(.caption.weight(.bold))
                    .foregroundStyle(tint)
                    .padding(.horizontal, 7).padding(.vertical, 2)
                    .background(Capsule().fill(tint.opacity(0.14)))
                if let id = e.detail?.incident {
                    let attempt = e.detail?.attempt ?? 0
                    Text("保护 #\(id)" + (attempt > 0 ? " · 第 \(attempt) 次核验" : ""))
                        .font(.caption).foregroundStyle(.secondary)
                }
                Text(e.summary ?? "").font(.callout.weight(.medium)).fixedSize(horizontal: false, vertical: true)
                ForEach(Array((e.reasons ?? []).enumerated()), id: \.offset) { _, r in
                    VStack(alignment: .leading, spacing: 1) {
                        Text([r.text, r.level.map { $0 + "风险" }].compactMap { $0 }.joined(separator: " · ")).font(.caption.weight(.semibold))
                        if let why = r.why, !why.isEmpty, why != r.text {
                            Text(why).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .card(radius: 12)
            .padding(.vertical, 5)
            .textSelection(.enabled)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    var filtered: [NGEvent] {
        let keep: Set<String> = ["trigger", "release", "release_refused", "rollback", "recover", "rules_restored",
                                 "journal_restored", "reference_waiting", "transport_waiting", "tcp_retired", "release_check", "recheck_cancelled", "isolation_risk", "session_drained",
                                 "tun_probe_failed", "tunnel_waiting", "flow_rechecked", "session_close", "session_close_refused",
                                 "release_pending", "session_waiting", "session_resumed", "session_network", "hold_failed",
                                 "config", "dns_relaxed", "exempt", "isolate", "unisolate", "cleanup", "anthropic_moved"]
        let selected = filter == "all" ? model.events : model.events.filter {
            if filter == "process" { return ["cleanup", "kill", "session_close", "session_resumed", "session_network"].contains($0.type ?? "") }
            return filter == "trigger" ? $0.type == "trigger" : keep.contains($0.type ?? "")
        }
        let word = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !word.isEmpty else { return selected }
        return selected.filter { event in
            let fields = [event.category, event.summary, event.type, eventNames[event.type ?? ""], event.severity, fmtTime(event.ts)]
            let reasons = (event.reasons ?? []).flatMap { [$0.text, $0.why] }
            return (fields + reasons).contains { $0?.localizedCaseInsensitiveContains(word) == true }
        }
    }

    func color(_ s: String?) -> Color {
        switch s {
        case "高": return .red
        case "中": return .orange
        case "低": return .blue
        default: return .gray
        }
    }
}

// MARK: Maintenance

struct SettingsGroup<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary).padding(.leading, 4)
            VStack(alignment: .leading, spacing: 0) { content }
                .padding(.horizontal, 16).padding(.vertical, 4)
                .card()
        }
    }
}

/// Description on the left, the control on the right, like System Settings.
struct SettingRow<Control: View>: View {
    let title: String
    let detail: String
    var last = false
    @ViewBuilder var control: Control
    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 16) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.body.weight(.medium))
                    if !detail.isEmpty {
                        Text(detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 12)
                control
            }
            .padding(.vertical, 10)
            if !last { Divider() }
        }
    }
}

struct WhitelistView: View {
    @ObservedObject var model: Model
    @ViewState private var newIP = ""

    private var entry: String { newIP.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        let status = model.status
        let current = model.overall == .stale ? nil : status?.displayedExits
        let list = status?.whitelist ?? []
        let common = current?.ordinaryChecked == false ? current?.claude_egress
            : (current?.egress == current?.claude_egress ? current?.egress : nil)
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Panel {
                    SectionHeading(title: "添加节点出口", icon: "plus.circle")
                    if model.reviewingDNS {
                        Label(model.summaryTitle + "。主站解析待复核。", systemImage: "clock")
                            .font(.callout).foregroundStyle(.orange)
                    } else if let coverage = model.partialCoverage {
                        Label("出口已匹配白名单，主站域名已核验 \(coverage)，无需重复添加。", systemImage: "clock")
                            .font(.callout).foregroundStyle(.orange)
                    }
                    Text(model.strictConfigured ? "旧版出口限制仍有效或待核实，暂不能修改白名单。" : "仅填入已确认的代理出口 IP 或 CIDR 网段。白名单不会更改单一出口的预检目标。")
                        .font(.callout).foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        TextField("节点出口 IP 或网段", text: $newIP)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit(add)
                        Button("添加", action: add)
                            .buttonStyle(InkButtonStyle())
                            .disabled(entry.isEmpty)
                    }.padding(.top, 5)
                    HStack {
                        if let common {
                            Button("填入当前出口") { newIP = common }
                                .help(current?.ordinaryChecked == false ? "claude.ai 检测到 \(common)" : "普通流量和 claude.ai 均检测到 \(common)")
                        }
                        Spacer(minLength: 0)
                        if status?.requireClaudeguard != false {
                            Button("从 ClaudeGuard 导入") { model.admin(["whitelist", "import-claudeguard"]) }
                        }
                    }.padding(.top, 3)
                }

                if let candidate = current?.exitMissingFromClaudeGuard {
                    Panel {
                        SectionHeading(title: "两端白名单不一致", icon: "exclamationmark.shield")
                        Text("普通出口 \(candidate) 已在 NetGuard 白名单，ClaudeGuard 仍未添加这个地址。")
                            .font(.callout)
                        if list.contains(candidate) {
                            Button("核验并同步此 IP…") {
                                if confirm("将 \(candidate) 同步到 ClaudeGuard？",
                                           "只有 TUN 和本机代理各两次检测都返回这个地址，才会同步这一个 IP。") {
                                    model.admin(["whitelist", "sync-claudeguard", candidate])
                                }
                            }
                        }
                    }
                }

                Panel {
                    HStack {
                        SectionHeading(title: "已保存的出口", icon: "list.bullet")
                        Spacer()
                        Text("\(list.count) 项").font(.caption).foregroundStyle(.secondary)
                    }
                    if list.isEmpty {
                        Text(status == nil ? "暂时无法读取白名单。" : "白名单为空。开启断网保护和解除锁定前，需要至少一个出口。")
                            .font(.callout).foregroundStyle(.secondary)
                            .padding(.vertical, 10)
                    }
                    ForEach(list, id: \.self) { address in
                        Divider()
                        let matches = current?.matchLabel(address) ?? ""
                        let inUse = !matches.isEmpty && model.exitMatchConfirmed
                        HStack(alignment: .center, spacing: 12) {
                            IconBadge(symbol: address.contains("/") ? "square.grid.3x3" : "globe",
                                      color: inUse ? .green : NGStyle.orange, size: 30)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(address).font(.system(.body, design: .monospaced).weight(.medium)).textSelection(.enabled)
                                Text(!matches.isEmpty ? "检测匹配 · " + matches : (address.contains("/") ? "网段" : "单个出口"))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            if inUse { Chip(text: "当前出口", tone: .ok) }
                            Spacer(minLength: 0)
                            Button { copyText(address) } label: { Image(systemName: "doc.on.doc") }
                                .buttonStyle(.borderless).help("复制 \(address)")
                                .accessibilityLabel("复制 \(address)")
                            Button("删除…") {
                                if confirm("从白名单删除 \(address)？", "如果当前使用这个出口，删除后 NetGuard 会触发保护。断网保护开启时不能删除最后一项。") {
                                    model.admin(["whitelist", "remove", address])
                                }
                            }
                        }.padding(.vertical, 4)
                    }
                }
            }
            .padding(.horizontal, 24).padding(.top, 6).padding(.bottom, 24)
            .frame(maxWidth: 1080)
            .frame(maxWidth: .infinity)
        }
        .disabled(model.busy || model.strictConfigured)
    }

    private func add() {
        guard !entry.isEmpty, !model.busy else { return }
        model.admin(["whitelist", "add", entry]) { ok, text in
            if ok { newIP = "" }
            showResult(ok, text)
        }
    }
}

struct MaintenanceView: View {
    @AppStorage(NGAdminInvocation.preference) private var preferFingerprint = true
    @ObservedObject var model: Model
    @Binding var showWizard: Bool
    @AppStorage(appearanceKey) private var appearance = "system"

    var body: some View {
        let s = model.status
        let direct = s?.proxyDown == "direct"
        let policy = s?.claude?.policy ?? "full"
        let check = s?.directSummary
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if model.strictConfigured { EgressReviewCard(model: model) }
                SettingsGroup(title: "外观") {
                    SettingRow(title: "界面外观", detail: "仅应用于 NetGuard") {
                        Picker("", selection: $appearance) {
                            ForEach(appearanceChoices, id: \.0) { choice in
                                Text(choice.1).tag(choice.0)
                            }
                        }
                        .labelsHidden().pickerStyle(.segmented).frame(width: 230)
                        .onChange(of: appearance) { applyAppearance($0) }
                    }
                    SettingRow(title: "在 Dock 显示 NetGuard", detail: "角标显示 Claude 进程数。右键可打开明细和置顶窗。", last: true) {
                        Toggle("在 Dock 显示 NetGuard", isOn: Binding(get: { model.dockVisible }, set: model.changeDock))
                            .labelsHidden().toggleStyle(.switch)
                    }
                }
                if NGAdminInvocation.supported {
                    SettingsGroup(title: "管理操作授权") {
                        SettingRow(title: "优先使用 Touch ID",
                                   detail: "每次管理操作单独确认。取消后不会重试。关闭后使用系统管理员授权，核验并解锁仍免密。",
                                   last: true) {
                            Toggle("优先使用 Touch ID", isOn: $preferFingerprint)
                                .labelsHidden().toggleStyle(.switch).disabled(model.busy)
                        }
                    }
                }
                SettingsGroup(title: "保护设置") {
                    let enabled = s?.wantedKillswitch == true
                    SettingRow(title: "断网保护", detail: enabled ? (s?.rulesVerified == true ? "规则完整" : "规则待核验") : "未开启") {
                        Button(enabled ? "关闭…" : "开启…") { model.changeKillswitch(!enabled) }
                    }
                    SettingRow(title: "真实 IP 模式", detail: s?.realip == true ? "Claude 已隔离" : "临时用真实 IP 联网前，先隔离 Claude。") {
                        Button(s?.realip == true ? "退出…" : "打开向导…") { showWizard = true }
                    }
                    SettingRow(title: "代理断开时",
                               detail: direct ? "浏览器等程序用真实 IP 上网；Claude 立即隔离，Anthropic 网段和 Claude 的其他 \(plain(s?.directBlock)) 个地址只能经代理访问；代理恢复且检查通过后自动解除。" : "整台电脑只剩局域网可用，任何程序都不会用真实 IP 联网。") {
                        Picker("", selection: Binding(get: { direct ? "direct" : "block" }, set: { setProxyDown($0) })) {
                            Text("整机断网").tag("block")
                            Text("允许直连").tag("direct")
                        }
                        .labelsHidden().pickerStyle(.segmented).frame(width: 190)
                    }
                    if direct {
                        SettingRow(title: "Claude 主站网段",
                                   detail: check?.text ?? "待核对主站地址") {
                            let t = check?.tone ?? Tone.neutral
                            Image(systemName: t.symbol).foregroundStyle(t.color).font(.title3)
                        }
                    }
                    SettingRow(title: "Claude 退出后清理", detail: (cleanupNames[policy] ?? policy) + "。仅用于桌面版正常退出后的残留清理。触发保护时按隔离策略处理。") {
                        Picker("", selection: Binding(get: { policy }, set: { p in if p != policy { model.admin(["cleanup", p]) } })) {
                            Text("全部").tag("full")
                            Text("仅桌面版").tag("desktop")
                            Text("关闭").tag("off")
                        }
                        .labelsHidden().pickerStyle(.segmented).frame(width: 220)
                    }
                    SettingRow(title: "自动防护", detail: "每 10 秒检查出口、规则和代理（要求 ClaudeGuard 时也检查它），异常时隔离 Claude。关闭不影响断网规则和现有锁定。", last: true) {
                        Toggle("", isOn: Binding(get: { s?.guardInfo?.enabled == true }, set: { on in
                            if on { model.admin(["guard-on"]) }
                            else if confirm("关闭自动防护？", "不影响断网保护规则和现有锁定，但不再自动锁定 Claude。") { model.admin(["guard-off"]) }
                        }))
                        .labelsHidden().toggleStyle(.switch)
                    }
                }
                .disabled(model.strictConfigured)

                SettingsGroup(title: "检查") {
                    SettingRow(title: "断线演练", detail: direct ? "只用于“整机断网”模式；直连模式请按验收清单手动验证。" : "自动退出 FlClash 约 45 秒，验证直连被拦并锁定 Claude，再自动恢复（约 1–4 分钟）。", last: true) {
                        Button("运行…") {
                            if confirm("运行断线演练？", "NetGuard 会自己退出 FlClash，断开约 45 秒，验证直连被拦截、锁定 Claude，然后重新打开 FlClash。期间整机只能访问局域网；3 分钟内网络未恢复会自动紧急恢复。请先保存工作、关闭浏览器和 Claude。") {
                                model.admin(["drill"])
                            }
                        }
                        .disabled(direct || model.strictConfigured)
                    }
                }

                SettingsGroup(title: "维护工具") {
                    if s?.requireClaudeguard != false {
                        SettingRow(title: "修复 ClaudeGuard", detail: "Claude 更新后显示“记录过期”时使用：应用兼容补丁，再运行 claudeguard doctor。") {
                            Button("修复") { model.repairClaudeGuard() }
                        }
                    }
                    SettingRow(title: "自动更新", detail: model.updateText) {
                        HStack(spacing: 8) {
                            Button("检查并更新…") { model.update() }
                                .disabled(model.manualUpdatePrompt == nil)
                            if s?.update?.policyKnown == true {
                                Toggle("自动更新", isOn: Binding(get: { s?.update?.enabled == true }, set: { on in
                                    if on { model.admin(["update", "enable"]) }
                                    else if confirm("关闭自动更新？", "关闭后 NetGuard 和 ClaudeGuard 都不再自动更新。仍可手动检查并安装。") { model.admin(["update", "disable"]) }
                                })).labelsHidden().toggleStyle(.switch)
                            } else {
                                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                                    .accessibilityLabel("更新设置待确认")
                            }
                        }
                        .fixedSize()
                    }
                    SettingRow(title: "本机安装版本", detail: "\(s?.versionLabel ?? "版本未知") · \(s?.source?.installed_at ?? "安装时间未知")\n\(s?.source?.repo ?? "来源未记录") @ \(s?.localCommit ?? "提交未知")") {
                        Button("打开目录") { NSWorkspace.shared.open(URL(fileURLWithPath: ngRoot)) }
                    }
                    SettingRow(title: "紧急恢复", detail: "移除 NetGuard 的全部规则并关闭断网保护。没有网络时也可以双击“应用程序”里的“NetGuard 紧急恢复”。") {
                        Button("紧急恢复…") {
                            if confirm("执行紧急恢复？", withdrawalWarning(at: Date().timeIntervalSince1970, emergency: true)) {
                                NSWorkspace.shared.open(URL(fileURLWithPath: recoverCommand))
                            }
                        }
                    }
                    SettingRow(title: "卸载 NetGuard", detail: "移除规则、后台、菜单栏程序和急救入口，配置与记录保留一份副本。", last: true) {
                        Button("卸载…") { model.uninstall() }
                    }
                }
            }
            .padding(.horizontal, 24).padding(.top, 6).padding(.bottom, 24)
            .frame(maxWidth: 1080)
            .frame(maxWidth: .infinity)
        }
        .disabled(model.busy)
    }

    func setProxyDown(_ value: String) {
        let current = model.status?.proxyDown == "direct" ? "direct" : "block"
        guard value != current else { return }
        if value == "direct" {
            if confirm("代理断开时允许直连？", "代理断开后，浏览器等程序会用真实 IP 上网；Claude 会被立即隔离，Anthropic 网段和 Claude 的其他已知地址仍只能经代理访问。建议关代理前先退出 Claude、关闭 claude.ai 网页。切换会重新开启断网保护并自检（需要代理此刻正常）。") {
                model.admin(["proxy-down", "direct"])
            }
        } else if confirm("代理断开时整机断网？", "代理一断，整台电脑只剩局域网可用。切换会重新开启断网保护并自检（需要代理此刻正常）。") {
            model.admin(["proxy-down", "block"])
        }
    }
}

struct VerificationView: View {
    let result: VerificationResult
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let lines = result.output.split(whereSeparator: \.isNewline).map(String.init)
        let passed = lines.filter { $0.hasPrefix("✅") }.count
        let failed = lines.filter { $0.hasPrefix("❌") }.count
        let title = result.passed ? "完整自检通过" : (failed > 0 ? "有 \(failed) 项需要处理" : "自检未完成")
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: result.passed ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                    .font(.title2).foregroundStyle(result.passed ? Color.green : Color.orange)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.title2.weight(.semibold))
                    if passed > 0 { Text("\(passed) 项通过").foregroundStyle(.secondary) }
                }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 9) {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        Text(line).font(.callout).textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: .infinity)
            .background(panelFill, in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(panelStroke))
            HStack {
                Button("复制结果") { copyText(result.output) }
                    .disabled(result.output.isEmpty)
                Spacer()
                Button("关闭") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 530, height: 430)
    }
}

struct WorkbenchView: View {
    @ObservedObject var model: Model
    @ViewState private var showWizard = false
    @AppStorage(appearanceKey) private var appearance = "system"

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            Rectangle().fill(hairline).frame(width: 1)
            VStack(spacing: 0) {
                header
                switch model.page {
                case .overview:
                    OverviewView(model: model)
                case .processes:
                    ProcessesView(model: model)
                case .records:
                    RecordsView(model: model)
                case .whitelist:
                    WhitelistView(model: model)
                case .maintenance:
                    MaintenanceView(model: model, showWizard: $showWizard)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(pageFill)
        }
        .frame(minWidth: 660, minHeight: 480)
        .sheet(isPresented: $showWizard) { RealIpWizard(model: model, isPresented: $showWizard) }
        .sheet(item: $model.verification) { VerificationView(result: $0) }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                BrandMark(size: 36)
                VStack(alignment: .leading, spacing: 1) {
                    Text("NetGuard").font(.system(size: 16, weight: .bold)).kerning(-0.2)
                    Text("枫叶AI · 出口守护")
                        .font(.caption).foregroundStyle(quietText)
                }
            }
            .padding(.horizontal, 8).padding(.bottom, 20)

            ForEach(Array(WorkbenchPage.allCases.enumerated()), id: \.element) { index, page in
                let selected = model.page == page
                Button { model.page = page } label: {
                    HStack(spacing: 10) {
                        Image(systemName: page.icon)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(selected ? processAccent : quietText)
                            .frame(width: 18).accessibilityHidden(true)
                        Text(page.rawValue)
                        Spacer(minLength: 0)
                        if page == .processes {
                            Text(model.sample.countText)
                                .font(.system(size: 12, weight: .bold)).monospacedDigit()
                                .padding(.horizontal, 7).frame(minWidth: 24, minHeight: 20)
                                .foregroundStyle(processAccent)
                                .background(processAccent.opacity(0.12), in: Capsule())
                                .help(model.sample.desktopLabel)
                        } else if page == .whitelist, let count = model.status?.whitelist?.count {
                            Text("\(count)").font(.caption.monospacedDigit())
                                .foregroundStyle(quietText)
                                .frame(minWidth: 24)
                        } else if page == .records, model.status?.guardInfo?.lockdown == true {
                            Circle().fill(Color.red).frame(width: 7, height: 7)
                        }
                    }
                    .font(.system(size: 13, weight: selected ? .semibold : .medium))
                    .padding(.horizontal, 11).frame(height: 34)
                    .background {
                        if selected {
                            RoundedRectangle(cornerRadius: 8, style: .continuous).fill(panelFill)
                                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(Color.primary.opacity(0.07)))
                                .shadow(color: .black.opacity(0.06), radius: 3, y: 1)
                        }
                    }
                    .contentShape(Rectangle())
                    .foregroundStyle(selected ? Color.primary : Color.primary.opacity(0.72))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(KeyEquivalent(Character(String(index + 1))))
                .help("\(page.rawValue)  ⌘\(index + 1)")
                .accessibilityAddTraits(selected ? .isSelected : [])
            }

            Spacer(minLength: 4)
            Button(action: model.openMonitor) {
                HStack(spacing: 9) {
                    Image(systemName: "pip.enter").frame(width: 18)
                    Text("置顶监视窗")
                    Spacer(minLength: 0)
                    Text("⇧⌘P").font(.caption).foregroundStyle(quietText)
                }
                .font(.system(size: 13)).foregroundStyle(Color.primary.opacity(0.75))
                .padding(.horizontal, 11).frame(height: 32).contentShape(Rectangle())
            }
            .buttonStyle(.plain).keyboardShortcut("p", modifiers: [.command, .shift])
            .help("在其他窗口上方显示进程数和保护状态")
            Button { model.page = .overview } label: { statusPill }
                .buttonStyle(.plain).help(model.summaryTitle)
            HStack(spacing: 6) {
                LeafTrio(size: 11)
                Text("枫叶AI 出品").font(.caption2.weight(.medium)).foregroundStyle(quietText)
                Spacer(minLength: 0)
                appearanceMenu
            }
            .padding(.horizontal, 10).padding(.top, 6)
            if let status = model.status {
                Text(status.versionLabel).font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(quietText).padding(.leading, 10)
                    .fixedSize(horizontal: false, vertical: true)
                    .help("后台版本 " + status.versionLabel)
            }
        }
        .padding(.horizontal, 10).padding(.top, 40).padding(.bottom, 14)
        .frame(width: 192)
        .frame(maxHeight: .infinity, alignment: .topLeading)
        .background(sidebarFill)
    }

    /// One-click light / dark switch, the same setting as 维护设置 → 外观.
    private var appearanceMenu: some View {
        let current = appearanceChoices.first { $0.0 == appearance } ?? appearanceChoices[0]
        return Menu {
            ForEach(appearanceChoices, id: \.0) { choice in
                Button {
                    appearance = choice.0
                    applyAppearance(choice.0)
                } label: {
                    Label(choice.1, systemImage: appearance == choice.0 ? "checkmark" : choice.2)
                }
            }
        } label: {
            Image(systemName: current.2).font(.system(size: 12, weight: .semibold)).foregroundStyle(.secondary)
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .help("界面外观：" + current.1)
        .accessibilityLabel("界面外观")
    }

    /// The overall state, always visible whichever page is open.
    private var statusPill: some View {
        let color = model.displayColor
        return HStack(spacing: 8) {
            ZStack {
                Circle().fill(color.opacity(0.22)).frame(width: 14, height: 14)
                Circle().fill(color).frame(width: 7, height: 7)
            }
            Text(model.badge).font(.caption.weight(.semibold)).foregroundStyle(color)
            Spacer(minLength: 0)
            Image(systemName: model.indicator.symbol).font(.caption).foregroundStyle(color)
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(panelFill))
        .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(color.opacity(0.22)))
        .accessibilityElement(children: .combine)
    }

    private var header: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                pageTitle
                Spacer(minLength: 8)
                actions
            }
            VStack(alignment: .leading, spacing: 10) {
                pageTitle
                actions
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 24).padding(.top, 30).padding(.bottom, 14)
    }

    private var pageTitle: some View {
        VStack(alignment: .leading, spacing: 3) {
            Kicker(model.page.subtitle)
            Text(model.page.rawValue)
                .font(.system(size: 27, weight: .bold)).kerning(-0.5)
                .accessibilityAddTraits(.isHeader)
        }
        .fixedSize()
    }

    private var actions: some View {
        HStack(spacing: 8) {
            if model.busy {
                ProgressView().controlSize(.small).accessibilityLabel("操作进行中")
            }
            Button { model.refreshStatus() } label: {
                Label("刷新状态", systemImage: "arrow.clockwise").labelStyle(.iconOnly)
            }
            .buttonStyle(PillButtonStyle())
            .help("重新读取后台状态和进程快照  ⌘R")
            .keyboardShortcut("r")

            Button("完整自检…") { model.verify() }
                .buttonStyle(PillButtonStyle())
                .disabled(model.busy || model.strictConfigured)
                .help(model.strictConfigured ? "旧版出口限制期间不执行物理网卡探测" : "运行完整自检")
            if model.status?.guardInfo?.lockdown == true {
                if !model.blockedChoices.isEmpty { BlockedSessionsMenu(model: model) }
                Button(model.recoveryInFlight ? "正在复核…" : "核验并解锁") { model.releaseWithoutPassword() }
                    .buttonStyle(InkButtonStyle())
                    .disabled(model.busy || model.recoveryInFlight || model.strictState == .blocked || model.strictState == .unknown)
                    .help(model.strictState == .blocked ? "已请求阻断整机公网。请先在监控台查看旧版出口限制。" : "重新检查出口、代理和保护规则后解除锁定")
            } else if model.overall == .off {
                Button("开启保护…") { model.changeKillswitch(true) }
                    .buttonStyle(InkButtonStyle())
                    .disabled(model.busy || model.strictConfigured)
            } else if (model.page == .overview || model.page == .processes) && model.launchAvailable {
                Button("核验并启动 Claude") { model.launchClaude() }
                    .buttonStyle(InkButtonStyle())
                    .disabled(!model.canLaunchClaude)
                    .help("启动前复核签名、代理与出口。运行期间沿用现有防护，直接从 Dock 打开会跳过本次预检。")
            }
        }
        .fixedSize()
    }
}

// MARK: Menu bar

// Keep a stable height while NSMenu is tracking, including when a sample expires.
let compactMenuKey = "compactStatusItem"
let showDockKey = "showDockIcon"

struct MenuHeader: View {
    @ObservedObject var model: Model

    var body: some View {
        let sample = model.sample
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 10) {
                Kicker("Claude 进程")
                Spacer()
                Label(model.badge, systemImage: model.indicator.symbol)
                    .font(.caption.weight(.semibold)).foregroundStyle(model.displayColor)
            }
            HStack(alignment: .lastTextBaseline, spacing: 12) {
                Text(sample.countText).font(.system(size: 44, weight: .bold)).kerning(-1.5)
                    .monospacedDigit().foregroundStyle(sample.count == nil ? Color.secondary : processAccent)
                    .lineLimit(1).minimumScaleFactor(0.55).frame(minWidth: 32, alignment: .leading)
                VStack(alignment: .leading, spacing: 2) {
                    Text(sample.desktopLabel).font(.system(size: 13, weight: .semibold))
                    Text(sample.count == nil ? "进程数待确认" : "采样 \(sample.stamp)")
                        .font(.system(.caption, design: .monospaced)).foregroundStyle(quietText)
                }
                .padding(.bottom, 4)
                Spacer(minLength: 0)
                BrandMark(size: 24)
            }.frame(height: 48)
            Group {
                if sample.count == nil || sample.isPartial || sample.cleaning > 0 {
                    Text(sample.caption).foregroundStyle(.secondary)
                } else {
                    VStack(spacing: 5) {
                        ScopeBar(sample: sample, height: 5)
                        HStack(spacing: 0) {
                            ForEach(ProcessScope.allCases.dropFirst(), id: \.self) { scope in
                                if scope != .desktop { Spacer(minLength: 2) }
                                Circle().fill(scope.tint).frame(width: 6, height: 6)
                                Text(scope.rawValue).foregroundStyle(quietText).padding(.leading, 5)
                                Text("\(sample.matching(scope).count)").monospacedDigit().fontWeight(.semibold)
                                    .padding(.leading, 4)
                            }
                        }
                    }
                }
            }.font(.caption).frame(height: 30)
            Rectangle().fill(hairline).frame(height: 1)
            VStack(alignment: .leading, spacing: 5) {
                Text(model.summaryTitle).font(.callout.weight(.semibold)).lineLimit(1)
                detail
            }.frame(height: 52, alignment: .top)
            if model.strictConfigured {
                HStack {
                    Text("旧版出口限制").font(.caption).foregroundStyle(quietText)
                    Spacer()
                    Chip(text: model.strictState.label, tone: model.strictState.tone).monospacedDigit()
                }.frame(height: 28)
            } else if model.overall != .stale { chainBar.frame(height: 28) }
            else {
                Text("等待最新保护检查").font(.caption).foregroundStyle(.secondary).frame(height: 28)
            }
        }
        .padding(15)
        .frame(width: 308, alignment: .leading)
        .background(shape.fill(panelFill))
        .overlay(shape.strokeBorder(Color.primary.opacity(0.07)))
        .shadow(color: .black.opacity(0.05), radius: 3, y: 1)
        .padding(.horizontal, 9).padding(.vertical, 4)
    }

    @ViewBuilder private var detail: some View {
        let o = model.status?.displayedExits
        if model.strictState == .blocked || model.strictState == .unknown {
            Text(model.strictState == .blocked ? "请查看监控台的旧版出口限制。恢复网络可能改变出口，现有 Claude 锁定保留。" : model.strictState.message)
                .font(.caption).foregroundStyle(.secondary).lineLimit(2)
        } else if model.exitIsolation {
            Text("桌面版和 Code 将退出，网页版仅隔离网络。\n核验通过并解除隔离后请手动重开。")
                .font(.caption).foregroundStyle(.secondary).lineLimit(2)
        } else if model.overall == .stale || model.lockCause != nil || model.reviewingTimeout || model.checkingContinuity || model.sessionRecovery != nil {
            Text(model.overall == .stale ? model.headline : model.resolution)
                .font(.caption).foregroundStyle(.secondary).lineLimit(2)
        } else {
            VStack(spacing: 4) {
                if o?.ordinaryChecked != false {
                    exitLine("普通流量", o?.egress, o?.egress_ok, o?.egress_why)
                }
                exitLine("claude.ai", o?.claude_egress, o?.claude_egress_ok, o?.claude_egress_why)
            }
        }
    }

    private var nodes: [ChainNode] { chainNodes(model.status, overall: model.overall) }

    private var chainSummary: String {
        let all = nodes
        let bad = all.filter { $0.tone != .ok }.map { $0.title }
        let head = "本机检查 \(all.count - bad.count)/\(all.count) 正常"
        return bad.isEmpty ? head : head + " · " + bad.joined(separator: "、") + " 需关注"
    }

    private var chainBar: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 3) {
                ForEach(Array(nodes.enumerated()), id: \.offset) { _, n in
                    Capsule().fill(n.tone.color).frame(height: 5).help(n.title + "：" + n.detail)
                }
            }
            Text(chainSummary).font(.caption2).foregroundStyle(quietText).lineLimit(1).help(chainSummary)
        }
    }

    private func exitLine(_ title: String, _ ip: String?, _ ok: Bool?, _ why: String?) -> some View {
        let t: Tone = ip == nil ? .warn : tone(ok)
        return HStack(spacing: 6) {
            Text(title).font(.caption).foregroundStyle(quietText)
            Spacer(minLength: 6)
            Text(ip ?? (why ?? "未取得")).font(.system(.caption, design: ip == nil ? .default : .monospaced).weight(.semibold))
                .lineLimit(1)
            Image(systemName: t.symbol).font(.caption).foregroundStyle(t.color)
        }
    }
}

// MARK: - Floating process monitor

/// A drag target confined to the title. The rest of the panel uses normal button hit testing.
private struct MonitorGrip: NSViewRepresentable {
    final class DragView: NSView {
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
        override func mouseDown(with event: NSEvent) { window?.performDrag(with: event) }
    }
    func makeNSView(context: Context) -> DragView { DragView() }
    func updateNSView(_ nsView: DragView, context: Context) {}
}

struct MiniMonitor: View {
    @ObservedObject var model: Model
    let showProcesses: () -> Void
    let close: () -> Void

    var body: some View {
        let sample = model.sample
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                HStack(spacing: 7) {
                    BrandMark(size: 16)
                    Kicker("Claude 进程")
                    Spacer()
                }
                .frame(height: 30)
                .overlay(MonitorGrip().accessibilityHidden(true))
                .help("拖动以移动监视窗")
                Button(action: close) {
                    Image(systemName: "xmark").font(.system(size: 10, weight: .bold))
                        .foregroundStyle(.secondary).frame(width: 24, height: 24)
                        .background(Color.secondary.opacity(0.10), in: Circle())
                }
                .buttonStyle(.plain).accessibilityLabel("关闭监视窗").help("关闭监视窗")
            }
            Button(action: showProcesses) {
                HStack(spacing: 14) {
                    Text(sample.countText)
                        .font(.system(size: 48, weight: .bold)).kerning(-1.5).monospacedDigit()
                        .foregroundStyle(sample.count == nil ? Color.secondary : processAccent)
                        .lineLimit(1).minimumScaleFactor(0.45).frame(minWidth: 40, alignment: .leading)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(sample.desktopLabel).font(.system(size: 14, weight: .semibold))
                        Text(sample.cleaning > 0 ? "正在清理 \(sample.cleaning) 个进程" : "查看进程明细")
                            .font(.caption).foregroundStyle(quietText)
                    }
                    .fixedSize()
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.right").font(.caption.bold()).foregroundStyle(quietText)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain).accessibilityLabel("查看 Claude 进程")
            .accessibilityValue(sample.count == nil ? sample.desktopLabel : "\(sample.countText) 个进程，\(sample.desktopLabel)")
            Rectangle().fill(hairline).frame(height: 1)
            HStack(spacing: 6) {
                Label(model.badge, systemImage: model.indicator.symbol)
                    .font(.caption.weight(.semibold)).foregroundStyle(model.displayColor)
                Spacer()
                Text(sample.isStale ? "上次采样" : "采样")
                Text(sample.stamp).font(.system(.caption, design: .monospaced))
            }
            .font(.caption).foregroundStyle(quietText).frame(height: 36)
            .accessibilityElement(children: .combine)
        }
        .padding(.horizontal, 15).padding(.top, 10)
        .frame(width: 300, height: 142)
        .background(panelFill, in: shape)
        .overlay(shape.strokeBorder(Color.primary.opacity(0.09)))
    }
}

private final class MonitorHost: NSHostingView<MiniMonitor> {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}

@MainActor
func makeMonitorPanel(model: Model, showProcesses: @escaping () -> Void) -> NSPanel {
    let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel],
                        backing: .buffered, defer: false)
    panel.title = "NetGuard · Claude 进程"
    panel.isReleasedWhenClosed = false
    panel.isFloatingPanel = true
    panel.level = .floating
    panel.hidesOnDeactivate = false
    panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    panel.isOpaque = false
    panel.backgroundColor = .clear
    panel.hasShadow = true
    let host = MonitorHost(rootView: MiniMonitor(model: model, showProcesses: showProcesses, close: { [weak panel] in
        panel?.close()
    }))
    panel.setContentSize(host.fittingSize)
    panel.contentView = host
    if let frame = (NSScreen.screens.first { $0.frame.contains(NSEvent.mouseLocation) } ?? NSScreen.main)?.visibleFrame {
        panel.setFrameTopLeftPoint(NSPoint(x: frame.maxX - panel.frame.width - 18, y: frame.maxY - 18))
    }
    return panel
}

// MARK: - App

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let model = Model()
    var item: NSStatusItem!
    var window: NSWindow?
    var monitorPanel: NSPanel?
    private var powerSource: CFRunLoopSource?
    private var noticePanel: NSPanel?
    private var activeNotice: String?
    var compactMenu: Bool { UserDefaults.standard.bool(forKey: compactMenuKey) }

    func applicationDidFinishLaunching(_ notification: Notification) {
        applyAppearance(UserDefaults.standard.string(forKey: appearanceKey) ?? "system")
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        model.openMonitor = { [weak self] in self?.openMonitor() }
        model.didReload = { [weak self] in self?.updateIcon() }
        model.changeDock = { [weak self] enabled in self?.setDockVisible(enabled) }
        if UserDefaults.standard.bool(forKey: showDockKey) { setDockVisible(true) }
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(wokeUp(_:)),
                                                           name: NSWorkspace.didWakeNotification, object: nil)
        powerSource = IOPSNotificationCreateRunLoopSource({ _ in
            DispatchQueue.main.async { (NSApp.delegate as? AppDelegate)?.readPower() }
        }, nil)?.takeRetainedValue()
        if let powerSource { CFRunLoopAddSource(CFRunLoopGetMain(), powerSource, .commonModes) }
        readPower()
        updateIcon()
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let powerSource { CFRunLoopSourceInvalidate(powerSource) }
    }

    private func readPower() {
        let next = PowerNotice.next(PowerNotice.readPercentage(), previous: model.powerNotice)
        guard model.powerNotice != next else { return }
        model.powerNotice = next
        updateIcon()
    }

    @objc func wokeUp(_ note: Notification) {
        readPower()
        model.reload()
    }

    // One non-activating panel per change. The menu remains available after
    // dismissal; closing it never affects a lockdown or authorization.
    private func presentNotice(_ text: String?) {
        guard text != activeNotice else { return }
        activeNotice = text
        noticePanel?.close()
        noticePanel = nil
        guard let text, let frame = NSScreen.main?.visibleFrame else { return }
        let content = NSHostingView(rootView: Label(text, systemImage: "exclamationmark.triangle")
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            .padding(14).frame(width: min(380, frame.width - 24), alignment: .leading))
        let panel = NSPanel(contentRect: NSRect(origin: .zero, size: content.fittingSize),
                            styleMask: [.titled, .closable, .nonactivatingPanel, .utilityWindow],
                            backing: .buffered, defer: false)
        panel.title = "NetGuard"
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.level = .floating
        panel.contentView = content
        panel.setFrameTopLeftPoint(NSPoint(x: frame.maxX - panel.frame.width - 12, y: frame.maxY - 12))
        panel.orderFrontRegardless()
        noticePanel = panel
        DispatchQueue.main.asyncAfter(deadline: .now() + 18) { [weak self, weak panel] in
            if self?.noticePanel === panel { panel?.close(); self?.noticePanel = nil }
        }
    }

    func setDockVisible(_ enabled: Bool) {
        guard NSApp.setActivationPolicy(enabled ? .regular : .accessory) else { return }
        model.dockVisible = enabled
        UserDefaults.standard.set(enabled, forKey: showDockKey)
        updateIcon()
    }

    func applicationDockMenu(_ sender: NSApplication) -> NSMenu? {
        let menu = NSMenu()
        let sample = model.sample
        let count = sample.count == nil ? "数量未知" : sample.countText + " 个"
        menu.addItem(withTitle: "Claude 进程 " + count + " · " + sample.desktopLabel, action: nil, keyEquivalent: "")
        menu.addItem(.separator())
        addMenuItem("打开监控台", symbol: "square.grid.2x2", action: #selector(openOverview), to: menu)
        addMenuItem("查看进程明细", symbol: "waveform.path.ecg", action: #selector(openProcesses), to: menu)
        addMenuItem("显示置顶监视窗", symbol: "pip.enter", action: #selector(openMonitor), to: menu)
        return menu
    }

    func updateIcon() {
        guard let button = item.button else { return }
        let notice = clockWarning(at: Date().timeIntervalSince1970)
            ?? model.powerNotice.map { $0.title + "。" + $0.detail }
        presentNotice(notice)
        let o = model.indicator
        let symbol = model.lockCause == nil ? o.symbol : "lock.shield.fill"
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: "NetGuard")
        image?.isTemplate = true
        let sample = model.sample
        button.image = image
        button.font = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .semibold)
        button.title = compactMenu ? "" : " " + sample.countText
        // AppKit can change imagePosition when the title becomes empty.
        button.imagePosition = compactMenu ? .imageOnly : .imageLeading
        button.contentTintColor = o == .ok ? nil : NSColor(model.displayColor)
        let count = sample.count == nil ? "进程数未知" : "\(sample.countText) 个进程"
        let description = "NetGuard · Claude \(count) · \(sample.desktopLabel)\n\(model.badge) · \(model.summaryTitle)"
            + (notice.map { "\n" + $0 } ?? "")
        button.toolTip = description + (sample.checked == nil ? "" : "\n进程采样 \(fmtTime(sample.checked))")
        button.setAccessibilityLabel(description)
        let badge: String? = model.dockVisible ? sample.countText : nil
        if NSApp.dockTile.badgeLabel != badge { NSApp.dockTile.badgeLabel = badge }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        model.reload()
        menu.removeAllItems()
        let s = model.status
        let header = NSMenuItem()
        let host = NSHostingView(rootView: MenuHeader(model: model))
        host.frame = NSRect(origin: .zero, size: host.fittingSize)
        header.view = host
        menu.addItem(header)
        if clockWarning(at: Date().timeIntervalSince1970) != nil {
            menu.addItem(withTitle: "系统日期异常，请检查“日期与时间”", action: nil, keyEquivalent: "")
        }
        if let power = model.powerNotice {
            menu.addItem(withTitle: power.title, action: nil, keyEquivalent: "")
        }
        menu.addItem(.separator())
        addMenuItem("打开监控台", symbol: "square.grid.2x2", action: #selector(openOverview), key: "1", to: menu)
        addMenuItem("查看进程明细", symbol: "waveform.path.ecg", action: #selector(openProcesses), key: "2", to: menu)
        let visible = monitorPanel?.isVisible == true
        addMenuItem(visible ? "隐藏置顶监视窗" : "显示置顶监视窗", symbol: visible ? "pip.exit" : "pip.enter",
                    action: #selector(toggleMonitor), to: menu)
        menu.addItem(.separator())
        addStrictMenu(to: menu)
        if model.canLaunchClaude {
            addMenuItem("核验并启动 Claude", symbol: "play.shield", action: #selector(launchClaude), to: menu)
        }
        let blocked = model.blockedChoices
        if !model.busy && !blocked.isEmpty {
            let choices = NSMenu()
            for (index, choice) in blocked.enumerated() {
                let item = choices.addItem(withTitle: "\(index + 1) · " + choice.title + "…",
                                           action: #selector(confirmBlocked(_:)), keyEquivalent: "")
                item.target = self
                item.representedObject = choice
            }
            let group = NSMenuItem(title: "处理旧连接…", action: nil, keyEquivalent: "")
            group.image = NSImage(systemSymbolName: "pause.circle", accessibilityDescription: nil)
            group.submenu = choices
            menu.addItem(group)
        }
        if !model.busy && !model.recoveryInFlight && s?.guardInfo?.lockdown == true && model.strictState != .blocked && model.strictState != .unknown {
            addMenuItem("核验并解锁…", symbol: "lock.open", action: #selector(releaseLockdown), to: menu, tint: .systemRed)
        }
        addMenuItem("保护记录", symbol: "list.bullet.rectangle", action: #selector(openRecords), key: "3", to: menu)
        if !model.strictConfigured {
            addMenuItem("完整自检…", symbol: "checklist", action: #selector(verifyNow), to: menu)
        }
        addMenuItem("刷新状态", symbol: "arrow.clockwise", action: #selector(refreshNow), key: "r", to: menu)
        menu.addItem(.separator())
        addMenuItem("在菜单栏显示进程数", symbol: "number", action: #selector(toggleCount), to: menu)
        menu.items.last?.state = compactMenu ? .off : .on
        addMenuItem("维护设置", symbol: "gearshape", action: #selector(openSettings), key: "5", to: menu)
        let operations = NSMenu()
        addMenuItem("出口白名单", symbol: "list.bullet", action: #selector(openWhitelist), key: "4", to: operations)
        operations.addItem(.separator())
        if model.strictConfigured {
            operations.addItem(withTitle: "旧版出口限制期间保留断网保护", action: nil, keyEquivalent: "")
        } else if s?.wantedKillswitch == true {
            addMenuItem("关闭断网保护…", symbol: "shield.slash", action: #selector(disableKillswitch), to: operations)
        } else {
            addMenuItem("开启断网保护…", symbol: "lock.shield", action: #selector(enableKillswitch), to: operations)
        }
        addMenuItem("紧急恢复（移除断网规则）…", symbol: "cross.case", action: #selector(recoverNow), to: operations)
        let group = NSMenuItem(title: "保护操作", action: nil, keyEquivalent: "")
        group.image = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: nil)
        group.submenu = operations
        menu.addItem(group)
        addMenuItem("退出界面（后台继续运行）", symbol: "power", action: #selector(quitApp), key: "q", to: menu)
    }

    private func addStrictMenu(to menu: NSMenu) {
        guard model.strictConfigured else { return }
        let submenu = NSMenu()
        addMenuItem("查看出口限制", symbol: "square.grid.2x2", action: #selector(openOverview), to: submenu)
        for action in model.status?.strictActions ?? [] {
            let selector: Selector
            let symbol: String
            switch action {
            case .pause: selector = #selector(strictPause); symbol = "pause.circle"
            case .off: selector = #selector(strictOff); symbol = "power"
            }
            addMenuItem(action.label + "…", symbol: symbol, action: selector, to: submenu)
        }
        // Status lives in the observed menu header, not a snapshot frozen while the menu is open.
        let item = NSMenuItem(title: "旧版出口限制", action: nil, keyEquivalent: "")
        item.image = NSImage(systemSymbolName: "lock.shield", accessibilityDescription: nil)
        item.submenu = submenu
        menu.addItem(item)
    }

    @objc func strictPause() { model.changeStrict(.pause) }
    @objc func strictOff() { model.changeStrict(.off) }

    private func addMenuItem(_ title: String, symbol: String, action: Selector, key: String = "", to menu: NSMenu,
                             tint: NSColor? = nil) {
        let item = menu.addItem(withTitle: title, action: action, keyEquivalent: key)
        item.target = self
        if var image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil) {
            if let tint {
                image = image.withSymbolConfiguration(.init(paletteColors: [tint])) ?? image
            }
            item.image = image
        }
    }

    @objc func openMonitor() {
        if monitorPanel == nil {
            monitorPanel = makeMonitorPanel(model: model) { [weak self] in self?.openProcesses() }
        }
        monitorPanel?.orderFrontRegardless()
    }

    @objc func toggleMonitor() {
        if monitorPanel?.isVisible == true { monitorPanel?.close() }
        else { openMonitor() }
    }

    @objc func toggleCount() {
        UserDefaults.standard.set(!compactMenu, forKey: compactMenuKey)
        updateIcon()
    }

    @objc func openOverview() { show(.overview) }
    @objc func openSettings() { show(.maintenance) }
    @objc func openProcesses() {
        model.showProcesses()
        openWorkbench()
    }
    @objc func openWhitelist() { show(.whitelist) }
    @objc func openRecords() { show(.records) }

    private func show(_ page: WorkbenchPage) {
        model.page = page
        openWorkbench()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        openWorkbench()
        return true
    }

    func openWorkbench() {
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1040, height: 780),
                             styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                             backing: .buffered, defer: false)
            w.title = "NetGuard 工作台"
            w.titleVisibility = .hidden
            w.titlebarAppearsTransparent = true
            w.isMovableByWindowBackground = true
            w.isReleasedWhenClosed = false
            w.contentMinSize = NSSize(width: 660, height: 480)
            w.contentView = NSHostingView(rootView: WorkbenchView(model: model))
            w.center()
            window = w
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    @objc func verifyNow() {
        openWorkbench()
        model.verify()
    }
    @objc func launchClaude() { model.launchClaude() }
    @objc func enableKillswitch() { model.changeKillswitch(true) }
    @objc func disableKillswitch() { model.changeKillswitch(false) }
    @objc func confirmBlocked(_ sender: NSMenuItem) {
        if let choice = sender.representedObject as? SessionChoice {
            model.closeHeld(choice, blockerOnly: true)
        }
    }
    @objc func releaseLockdown() { model.releaseWithoutPassword() }
    @objc func refreshNow() { model.refreshStatus() }
    @objc func recoverNow() {
        if confirm("执行紧急恢复？", withdrawalWarning(at: Date().timeIntervalSince1970, emergency: true)) {
            NSWorkspace.shared.open(URL(fileURLWithPath: recoverCommand))
        }
    }
    @objc func quitApp() { NSApp.terminate(nil) }
}

#if NETGUARD_UI_TESTS
extension AppDelegate {
    @MainActor static func testGuestPanels() {
        let env = ProcessInfo.processInfo.environment
        precondition(env["GITHUB_ACTIONS"] == "true" && env["RUNNER_ENVIRONMENT"] == "github-hosted")
        precondition(env["RUNNER_OS"] == "macOS" && !FileManager.default.fileExists(atPath: ngRoot))
        _ = NSApplication.shared
        let app = AppDelegate()
        precondition(NSScreen.main != nil)
        let power = PowerNotice.next(26, previous: nil)!
        let warning = clockWarning(at: 197_164_800)!
        for text in [power.title + "。" + power.detail, PowerNotice.critical.title, warning] {
            let prior = app.noticePanel
            app.presentNotice(text)
            guard let panel = app.noticePanel, let content = panel.contentView else {
                preconditionFailure("missing notice")
            }
            precondition(panel.isVisible && !panel.isKeyWindow && panel !== prior)
            precondition(prior?.isVisible != true && content.frame.width > 100 && content.frame.height > 20)
            precondition(content.fittingSize.height <= content.frame.height + 1)
            app.presentNotice(text)
            precondition(app.noticePanel === panel)
        }
        let old = app.noticePanel
        app.presentNotice(nil)
        precondition(app.noticePanel == nil && old?.isVisible == false)
        print("PASS guest panels: battery, clock reset, layout, deduplication and dismissal")
    }
}
#endif

#if !NETGUARD_UI_TESTS
@main
struct NetGuardMain {
    @MainActor static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }
}
#endif
