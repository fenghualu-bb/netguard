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
    let killed: Int?
    let sent: Int?
    let paused: Int?
    let isolated: Bool?
    enum CodingKeys: String, CodingKey { case incident, attempt, killed, sent, paused, isolated }
    init(from decoder: Decoder) throws {
        let values = try? decoder.container(keyedBy: CodingKeys.self)
        incident = try? values?.decode(Int.self, forKey: .incident)
        attempt = try? values?.decode(Int.self, forKey: .attempt)
        killed = try? values?.decode(Int.self, forKey: .killed)
        sent = try? values?.decode(Int.self, forKey: .sent)
        paused = try? values?.decode(Int.self, forKey: .paused)
        isolated = try? values?.decode(Bool.self, forKey: .isolated)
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
            self = details.contains(where: { $0.contains("超时") || $0.contains("持续没有回应") }) ? .timeout : .missing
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

// MARK: - Plain-language records

/// Why Claude was stopped, in words that need no networking background.
/// Derived only from the recorded reason. A missing answer is never described as a changed address.
struct PlainCause: Equatable {
    enum Kind: Int {
        case wrongExit, moved, rules, bypass, proxyDown, proxyOff, twoProxies, tun, proxyChanged, ordinaryExit
        case guardian, claudePath, mode, emptyList, pathChanged, stalled, broken, timeout, noAnswer, dns, resume
        case unsettled, fault, user, unknown
    }

    let kind: Kind
    let source: String
    let address: String?

    init(code: String?, text: String?) {
        let text = text ?? ""
        func has(_ words: String...) -> Bool { words.contains { text.contains($0) } }
        source = text
        address = PlainCause.address(in: text)
        let unanswered: Kind = has("超时", "持续没有回应") ? .timeout : (has("TLS", "中断", "不完整", "请求失败", "curl") ? .broken : .noAnswer)
        switch code ?? "" {
        case "egress_claude", "exit_changed":
            kind = has("未取得", "未能确认", "未确认", "登记无效") ? unanswered : .wrongExit
        case "egress":
            kind = has("白名单为空") ? .emptyList : (has("未取得") ? unanswered : .ordinaryExit)
        case "killswitch": kind = .rules
        case "pf_bypass": kind = .bypass
        case "anthropic_moved": kind = .moved
        case "proxy_down": kind = .proxyDown
        case "core":
            kind = has("同时检测到") ? .twoProxies : (has("未运行", "未检测到") ? .proxyOff : .proxyChanged)
        case "tun": kind = has("变化") ? .pathChanged : .tun
        case "mode": kind = .mode
        case "guard_daemon", "guard_helper", "guard_egress", "guard_off", "guard_mode": kind = .guardian
        case "claude_path": kind = .claudePath
        case "user": kind = .user
        case "error": kind = .fault
        case "unverified":
            if has("恢复会话", "旧连接") { kind = .resume }
            else if has("不满足保留条件") { kind = .noAnswer }
            else if has("持续没有回应") { kind = .timeout }
            else if has("反复收到网络变动通知") { kind = .unsettled }
            else if has("线路确有变化", "路由", "路径", "配置变化", "模式或身份", "隧道发生变化", "设置变化") { kind = .pathChanged }
            else if has("未按时完成", "过期", "复核超过时限", "没有有效核验") { kind = .stalled }
            else if has("主站解析") { kind = .dns }
            else { kind = unanswered }
        default: kind = .unknown
        }
    }

    static func address(in text: String) -> String? {
        guard let start = text.range(of: "出口 ") else { return nil }
        let word = text[start.upperBound...].prefix { $0.isHexDigit || $0 == "." || $0 == ":" }
        return word.count > 6 && (word.contains(".") || word.contains(":")) ? String(word) : nil
    }

    /// The most telling cause first, and the others without repeats.
    static func ranked(_ reasons: [NGReason]) -> [PlainCause] {
        var seen = Set<Kind>()
        return reasons.map { PlainCause(code: $0.code, text: $0.text) }
            .sorted { $0.kind.rawValue < $1.kind.rawValue }
            .filter { seen.insert($0.kind).inserted }
    }

    /// The live guard publishes its codes as a set, so a text is matched to the code it can belong to.
    static func live(codes: [String], texts: [String]) -> [PlainCause] {
        ranked(texts.map { text in
            let code: String?
            if codes.count <= 1 { code = codes.first }
            else {
                let hints = [("claude.ai 出口", "egress_claude"), ("普通出口", "egress"), ("TUN", "tun"), ("ClaudeGuard", "guard_daemon"),
                             ("断网保护", "killswitch"), ("代理已断开", "proxy_down"), ("内核", "core"), ("代理", "core")]
                code = hints.first { text.contains($0.0) && codes.contains($0.1) }?.1
                    ?? (codes.contains("unverified") ? "unverified" : codes.first)
            }
            return NGReason(code: code, text: text, level: nil, why: nil)
        })
    }

    var icon: String {
        switch kind {
        case .wrongExit, .ordinaryExit, .emptyList: return "mappin.and.ellipse"
        case .timeout, .noAnswer, .dns: return "hourglass"
        case .broken: return "bolt.horizontal"
        case .pathChanged, .proxyChanged: return "arrow.triangle.branch"
        case .stalled, .unsettled: return "clock.badge.exclamationmark"
        case .proxyDown, .proxyOff, .twoProxies, .tun, .mode: return "network"
        case .rules, .bypass: return "shield.slash"
        case .moved: return "globe"
        case .guardian, .claudePath: return "checkmark.seal"
        case .resume: return "pause.circle"
        case .user: return "person"
        case .fault, .unknown: return "questionmark.circle"
        }
    }

    /// A few words: "查不到出口 IP".
    var short: String {
        switch kind {
        case .wrongExit: return "出口变成了陌生 IP"
        case .ordinaryExit: return "电脑的上网出口不在白名单"
        case .emptyList: return "白名单是空的"
        case .timeout: return "查出口 IP 一直没回音"
        case .noAnswer: return "没查到出口 IP"
        case .broken: return "查出口 IP 时连接断了"
        case .dns: return "没查到 Claude 官网的地址"
        case .pathChanged: return "网络线路刚变过"
        case .proxyChanged: return "代理刚重启或换了配置"
        case .stalled: return "检查没有按时完成"
        case .unsettled: return "网络一直在变动，没法查完"
        case .proxyDown: return "代理断开了"
        case .proxyOff: return "代理没有运行"
        case .twoProxies: return "同时开着两个代理"
        case .tun: return "代理没有接管全部流量"
        case .mode: return "代理不是全局模式"
        case .rules: return "断网保护的规则不完整"
        case .bypass: return "有别的规则能绕过断网保护"
        case .moved: return "Claude 官网换了陌生地址"
        case .guardian: return "ClaudeGuard 没有正常工作"
        case .claudePath: return "ClaudeGuard 没跟上 Claude 的更新"
        case .resume: return "暂停的会话没能安全恢复"
        case .fault: return "检查过程出错"
        case .user: return "你手动操作的"
        case .unknown: return "保护条件没有满足"
        }
    }

    /// One or two sentences that explain the reason from scratch.
    var why: String {
        let unsure = "IP 有没有变，没法判断，所以先拦住 Claude。"
        switch kind {
        case .wrongExit:
            let site = source.contains("第二检测点") ? "claude.ai 没回应时，NetGuard 换了 Claude 的另一个官方地址去问，它看到的 IP" : "claude.ai 看到的 IP"
            return (address.map { site + "是 \($0)，不是你登记过的那个。" } ?? site + "和你登记的不一样。")
                + "继续联网，Claude 就会用这个 IP 访问，账号有风控风险。"
        case .ordinaryExit:
            return (address.map { "浏览器等程序的出口 IP 变成了 \($0)，不在白名单里。" } ?? "浏览器等程序的出口 IP 不在白名单里。")
                + "说明代理的节点或模式可能变了，Claude 也可能跟着用错 IP。"
        case .emptyList: return "白名单里一个 IP 都没有，NetGuard 没法判断当前出口是不是安全的。"
        case .timeout: return "问了几遍“现在的出口 IP 是多少”，都没等到回答。" + unsure
        case .noAnswer: return "问“现在的出口 IP 是多少”，没有拿到可用的回答。" + unsure
        case .broken: return "问“现在的出口 IP 是多少”，问到一半连接断了。" + unsure
        case .dns: return "没能确认 Claude 官网现在的网络地址，也就没法保证流量走对了路。"
        case .pathChanged: return "检查途中，电脑的上网线路变了。之前查到的出口不再算数，在新线路上重新查清之前，先拦住 Claude。"
        case .proxyChanged: return "代理程序重启过，或者换了配置。之前查到的出口结果不再算数，重新查清之前先拦住 Claude。"
        case .stalled: return "上一次查到的出口已经过期，新的还没查完，相当于暂时没人看着出口，所以先拦住 Claude。"
        case .unsettled: return "检查途中，系统一再提示网络有变动，每次都要从头再问，在限定时间里没能查完。" + unsure
        case .proxyDown: return "代理一断，其他程序会改用真实 IP 上网。为了不让 Claude 也暴露真实 IP，立刻把它隔离了。"
        case .proxyOff: return "没有找到正在运行的代理。没有代理，Claude 就可能用你的真实 IP 联网。"
        case .twoProxies: return "FlClash 和 Clash Verge 同时在运行，分不清流量走的是哪一个，也就没法确认出口。"
        case .tun: return "代理靠一块虚拟网卡（TUN）接管整台电脑的流量。它没连上，或者流量没经过它，Claude 就可能绕过代理直接联网。"
        case .mode: return "代理不在全局模式时，部分流量可能不走代理，Claude 就可能用到真实 IP。"
        case .rules: return "断网保护负责在代理断开时拦住所有直连流量。它的规则缺了或没生效，代理一断就可能露出真实 IP。"
        case .bypass: return "别的程序在系统防火墙里加了放行规则，能越过断网保护。代理断开时，这些流量可能用真实 IP 发出去。"
        case .moved: return "Claude 官网解析到了一个不属于 Anthropic 的地址，可能绕开代理，所以先拦住它。"
        case .guardian: return "ClaudeGuard 是另一道保险。它没在运行、报错或没有放行时，不能确认 Claude 可以安全联网。"
        case .claudePath: return "Claude 更新或重装后换了位置，ClaudeGuard 还盯着旧位置，直接打开 Claude 可能绕过它的检查。"
        case .resume: return "恢复暂停的 Claude 之前要先确认旧连接已断开、出口没变。这次没能确认，所以继续拦着。"
        case .fault: return source.isEmpty ? "检查时出了错，没法确认当前是否安全。" : "检查时出了错，没法确认当前是否安全：" + source
        case .user: return "这是你自己的操作，不是异常。"
        case .unknown: return source.isEmpty ? "后台没有写明具体原因。" : source
        }
    }

    /// How this check works, for a reader who wants to know more. Shared by many records, so lists leave it out.
    var background: String? {
        switch kind {
        case .timeout, .noAnswer, .broken:
            return "Claude 只能从白名单里的 IP 联网。为了盯住这一点，NetGuard 每隔几秒就问一次 claude.ai“你看到的 IP 是多少”。"
                + "一旦问不到，就分不清只是网络卡了一下，还是代理已经换了 IP。宁可先停一会儿，也不让 Claude 用错 IP。"
        case .pathChanged:
            return "切换 Wi‑Fi、电脑睡眠后唤醒、代理重新连接，都会让上网线路变化。线路一变，出口 IP 也可能跟着变，所以要从头查一遍。"
        case .proxyChanged: return "代理重启或换节点后，出口 IP 可能跟着变，所以要从头查一遍。"
        case .stalled: return "每次查到的出口只在很短的时间内算数，过期就要重新查。电脑刚唤醒、网络很慢或系统很忙时，可能来不及查完。"
        case .wrongExit, .ordinaryExit: return "白名单之外的 IP 不一定就是你的真实 IP，也可能是代理的另一个节点。只看这个结果分不清，所以先拦下来。"
        default: return nil
        }
    }

    /// What the user can do about it. Never suggests weakening a protection.
    var advice: String {
        switch kind {
        case .wrongExit, .ordinaryExit: return "看看代理是不是换了节点。不认识这个 IP，就切回原来的节点；确定是你的新节点，再把它加进白名单。"
        case .emptyList: return "在“出口白名单”里加上你的代理节点 IP。"
        case .timeout, .noAnswer, .broken, .dns: return "偶尔一次不用管，代理线路短暂卡顿就会这样。一天出现好几次，可以换个更稳的节点。"
        case .unsettled: return "正在切换 Wi‑Fi 或代理的话，等网络稳定就好。经常这样，看看代理是不是在反复重连。"
        case .pathChanged, .proxyChanged: return "刚切过网络或代理的话，这是正常现象，等它查完就好。"
        case .stalled: return "电脑刚唤醒或很忙时会这样。经常出现的话，运行一次“完整自检”。"
        case .proxyDown, .proxyOff: return "打开代理并连上节点，NetGuard 会重新检查。"
        case .twoProxies: return "退出其中一个代理，只留一个。"
        case .tun: return "在代理里确认 TUN（虚拟网卡）已经打开。"
        case .mode: return "在代理里切换到“全局”模式。"
        case .rules, .bypass, .fault, .unknown: return "运行一次“完整自检”，看看哪一项没通过。"
        case .moved: return "先别打开 Claude，等复查通过。一直不恢复时运行“完整自检”。"
        case .guardian: return "打开 ClaudeGuard 看看它的状态。"
        case .claudePath: return "到“维护设置”里点一次“修复 ClaudeGuard”。"
        case .resume: return "等它查完。需要马上用，可以结束旧会话再重新打开 Claude。"
        case .user: return "不用处理。"
        }
    }
}

func plainDuration(_ seconds: Double) -> String {
    let s = max(0, Int(seconds.rounded()))
    if s < 60 { return "\(max(1, s)) 秒" }
    if s < 3600 { return s % 60 == 0 || s >= 600 ? "\(s / 60) 分钟" : "\(s / 60) 分 \(s % 60) 秒" }
    let hours = s / 3600, minutes = s % 3600 / 60
    return minutes == 0 || hours >= 24 ? "\(hours) 小时" : "\(hours) 小时 \(minutes) 分"
}

/// One thing that happened, told once: the trigger, what NetGuard did and how it ended.
struct RecordStory: Identifiable {
    enum Kind: String { case blocked, blip, change, notice }

    var id = ""
    let kind: Kind
    var start: Double
    var end: Double?
    var title: String
    var why: String
    var tone: Tone
    var icon: String
    var cause: PlainCause?
    var sawOtherExit = false
    var also: [String] = []
    var did: [String] = []
    var outcome: String?
    var advice: String?
    var count = 1
    var stopped = 0
    var raw: [NGEvent]

    /// The outcome without its second sentence, for one line.
    var brief: String? { outcome?.split(separator: "。").first.map(String.init) }

    /// Everything the search field looks at, including the original wording.
    func matches(_ word: String) -> Bool {
        let own = [title, why, outcome, advice, cause?.short, fmtTime(start)].compactMap { $0 } + did + also
        let original = raw.flatMap { [$0.summary, $0.type, $0.category, eventNames[$0.type ?? ""], fmtTime($0.ts)].compactMap { $0 }
            + ($0.reasons ?? []).flatMap { [$0.text, $0.why].compactMap { $0 } } }
        return (own + original).contains { $0.localizedCaseInsensitiveContains(word) }
    }

    // Steps that only make sense as part of the protection they belong to.
    private static let steps: Set<String> = [
        "kill", "hold_failed", "release_check", "release_refused", "release_pending", "recheck_cancelled", "isolation_risk",
        "session_waiting", "session_close", "session_close_refused", "session_resumed", "session_network", "session_drained",
        "tcp_retired", "transport_waiting", "flow_rechecked", "tunnel_waiting", "tun_probe_failed", "journal_restored",
        "reference_waiting", "guard_error", "strict_block",
    ]

    /// `events` is newest first, as the model keeps it. The result is newest first too.
    static func build(_ events: [NGEvent]) -> [RecordStory] {
        var done = [RecordStory]()
        var open: RecordStory?
        var lead = [NGEvent]()                 // suspicions and early stops that may belong to the next trigger
        var blips = [String: RecordStory]()

        func stamp(_ e: NGEvent) -> Double { e.ts ?? 0 }
        func finish() {
            guard var story = open else { return }
            story.summarize()
            done.append(story)
            open = nil
        }
        func single(_ e: NGEvent) {
            if ["suspect", "grace", "recovered"].contains(e.type ?? "") {
                let group = blipGroup(e)
                let day = Int(Calendar.current.startOfDay(for: Date(timeIntervalSince1970: stamp(e))).timeIntervalSince1970)
                let key = "\(day)-\(group)"
                var story = blips[key] ?? RecordStory(kind: .blip, start: stamp(e), title: "", why: "", tone: .neutral,
                                                      icon: "waveform.path", raw: [])
                story.id = key
                story.end = story.raw.isEmpty ? nil : stamp(e)
                story.raw.append(e)
                blips[key] = story
            } else {
                done.append(standalone(e))
            }
        }
        func flushLead(before time: Double = .infinity) {
            for e in lead where time - stamp(e) > 90 || time == .infinity { single(e) }
            lead.removeAll { time - stamp($0) > 90 || time == .infinity }
        }

        for e in events.reversed() {
            let type = e.type ?? ""
            if type == "trigger" || type == "guard_stalled" || type == "isolate" {
                // A new trigger long after the last step is a new story, even without a recorded release.
                if let current = open, let last = current.raw.last, stamp(e) - stamp(last) < 600 {
                    open?.raw.append(e)
                    continue
                }
                finish()
                flushLead(before: stamp(e))
                open = RecordStory(kind: .blocked, start: stamp(e), title: "", why: "", tone: .warn, icon: "lock.shield",
                                   raw: lead + [e])
                lead = []
            } else if open != nil, type == "release" || type == "unisolate" || type == "recover" {
                open?.raw.append(e)
                open?.end = stamp(e)
                finish()
                if type == "recover" { done.append(standalone(e)) }
            } else if open != nil, steps.contains(type) {
                open?.raw.append(e)
            } else if open == nil, type == "suspect" || type == "kill" {
                flushLead(before: stamp(e))
                lead.append(e)
            } else {
                if type == "recovered" { flushLead() }
                single(e)
            }
        }
        finish()
        flushLead()
        for var story in blips.values {
            story.summarizeBlips()
            done.append(story)
        }
        var used = [String: Int]()
        return done.sorted { ($0.kind == .blip ? $0.end ?? $0.start : $0.start) > ($1.kind == .blip ? $1.end ?? $1.start : $1.start) }
            .map { story in
                var story = story
                if story.id.isEmpty { story.id = "\(Int(story.start))-\(story.raw.first?.type ?? "")" }
                let repeats = used[story.id, default: 0]
                used[story.id] = repeats + 1
                if repeats > 0 { story.id += "-\(repeats)" }
                return story
            }
    }

    private mutating func summarize() {
        let reasons = raw.filter { ["trigger", "guard_stalled", "isolate"].contains($0.type ?? "") }.flatMap { $0.reasons ?? [] }
        let causes = PlainCause.ranked(reasons)
        let isolatedByUser = raw.contains { $0.type == "isolate" }
        let first = isolatedByUser ? PlainCause(code: "user", text: "") : (causes.first ?? PlainCause(code: nil, text: nil))
        let paused = raw.compactMap { $0.detail?.paused }.max() ?? 0
        stopped = raw.reduce(0) { $0 + ($1.detail?.killed ?? 0) + ($1.detail?.sent ?? 0) }
        cause = first
        sawOtherExit = causes.contains { $0.kind == .wrongExit || $0.kind == .ordinaryExit }
        icon = first.icon
        also = causes.dropFirst().filter { $0.kind != .user }.map(\.short)
        tone = first.kind == .wrongExit || first.kind == .rules || first.kind == .bypass || first.kind == .moved ? .bad : .warn
        if isolatedByUser {
            tone = .neutral
            title = "你打开了真实 IP 模式，Claude 已隔离"
            why = "你要临时用真实 IP 上网，所以先把 Claude 隔离起来，免得它也用真实 IP 联网。"
        } else {
            // Say what really happened to Claude: closed, paused, or only kept off the network.
            title = first.short + (paused > 0 ? "，先暂停了 Claude" : stopped > 0 ? "，先关掉了 Claude" : "，先拦住了 Claude")
            why = first.why
        }

        let triggers = raw.filter { ["trigger", "isolate"].contains($0.type ?? "") }
        if let last = triggers.last {
            did.append(last.detail?.isolated == false
                       ? "尝试切断 Claude 的网络，但没能完全确认，所以继续限制 Claude 的进程"
                       : "切断了 Claude 的网络")
        } else {
            did.append("暂时不让 Claude 的进程运行")
        }
        if paused > 0 { did.append("暂停了 \(paused) 个 Claude 进程") }
        if stopped > 0 && paused == 0 { did.append("让 \(stopped) 个 Claude 进程退出") }
        if stopped == 0 && paused == 0 && !triggers.isEmpty && triggers.allSatisfy({ $0.detail?.killed != nil }) {
            did.append("当时没有需要关闭的 Claude 进程")
        }
        func times(_ type: String) -> Int { raw.filter { $0.type == type }.count }
        if times("hold_failed") > 0 { did.append("没能稳定地暂停会话，改成直接结束") }
        let refused = times("release_refused")
        if refused > 0 { did.append("期间有 \(refused) 次解除没通过检查，所以继续隔离") }
        if times("session_waiting") > 0 { did.append("等旧连接断开，反复查了 \(times("session_waiting")) 轮") }
        if times("session_resumed") > 0 { did.append("检查通过后，恢复了暂停的会话") }

        let closing = raw.last
        if let end {
            let took = plainDuration(end - start)
            if closing?.type == "recover" {
                outcome = "\(took)后，随紧急恢复一起解除"
            } else if closing?.summary?.contains("未做检查") == true {
                outcome = "\(took)后，你关闭断网保护时一起解除，没有重新检查"
            } else if closing?.type == "unisolate" {
                outcome = "\(took)后出口核对无误，已退出真实 IP 模式"
            } else if closing?.summary?.contains("自动解") == true {
                outcome = "\(took)后网络恢复，检查全部通过，自动解锁了"
            } else {
                outcome = "\(took)后检查全部通过，已解除"
            }
            if stopped > 0 && paused == 0 { outcome? += "。关掉了 \(stopped) 个 Claude 进程" }
        }
        let reopen = end != nil && stopped > 0 && times("session_resumed") == 0 ? "Claude 是被关掉的，需要你重新打开。" : ""
        advice = isolatedByUser ? (reopen.isEmpty ? nil : reopen) : reopen + first.advice
    }

    private static func blipGroup(_ e: NGEvent) -> String {
        let text = e.summary ?? ""
        if e.type == "grace" { return "grace" }
        if e.type == "recovered", text.contains("超时") || text.contains("中断") { return "quick" }
        return text.contains("确认前") || (e.type == "suspect" && text.contains("等待")) ? "brief" : "held"
    }

    private mutating func summarizeBlips() {
        let group = raw.first.map(RecordStory.blipGroup) ?? ""
        let solved = raw.filter { $0.type == "recovered" }.count
        switch group {
        case "quick":
            count = solved
            let slow = raw.filter { $0.summary?.contains("超时") == true }.count
            let cut = count - slow
            title = count == 1 ? "查出口时卡了一下，马上就好了" : "查出口时卡了 \(count) 次，每次都马上好了"
            let what = slow == 0 ? "问出口 IP 时连接断了" : (cut == 0 ? "问出口 IP 时没及时等到回答" : "有 \(slow) 次没及时等到回答，\(cut) 次连接断了")
            why = what + "。NetGuard 立刻复查，确认出口还是原来那个、保护也完整，所以没有打断 Claude。"
        case "grace":
            count = raw.count
            title = "刚开机或刚唤醒，先等了一会儿"
            let codes = PlainCause.ranked(raw.flatMap { $0.reasons ?? [] }).map(\.short)
            why = "电脑刚启动时，代理和保护程序还没全部就绪" + (codes.isEmpty ? "" : "（\(codes.joined(separator: "、"))）")
                + "。这段时间里的小问题先不算异常，严重问题照样会拦。"
        case "brief":
            count = max(solved, raw.count - solved)
            title = "发现一点异常，还没确认就恢复了"
            let codes = PlainCause.ranked(raw.flatMap { $0.reasons ?? [] }).map(\.short)
            why = (codes.isEmpty ? "有一次检查结果不对" : codes.joined(separator: "、")) + "。同样的异常要连续出现才会拦住 Claude，再查时已经正常。"
        default:
            count = max(1, raw.count - solved)
            title = count == 1 ? "有一阵子没查到出口，没有打断 Claude" : "有 \(count) 次暂时没查到出口，没有打断 Claude"
            why = "没能确认出口 IP，但代理和保护都还完整，所以保留了正在用的桌面版，只暂停从 NetGuard 启动 Claude"
                + (solved > 0 ? "。之后重新查到出口，恢复正常。" : "。")
        }
        icon = group == "grace" ? "sunrise" : "waveform.path"
        outcome = group == "held" && solved == 0 ? nil : "Claude 没有受影响"
        if group == "held" { outcome = "没有关闭 Claude" }
        if group == "quick" && count >= 10 { advice = "一天卡这么多次，说明当前节点不太稳，可以换一个试试。" }
    }

    private static func standalone(_ e: NGEvent) -> RecordStory {
        let type = e.type ?? ""
        let text = e.summary ?? ""
        let reason = (e.reasons ?? []).compactMap(\.text).first { !$0.isEmpty && $0 != text }
        func story(_ kind: Kind, _ title: String, _ why: String, _ tone: Tone = .neutral, _ icon: String = "slider.horizontal.3",
                   advice: String? = nil) -> RecordStory {
            var s = RecordStory(kind: kind, start: e.ts ?? 0, title: title, why: why, tone: tone, icon: icon, raw: [e])
            s.advice = advice
            return s
        }
        switch type {
        case "config":
            let (title, why, tone) = plainConfig(text)
            return story(.change, title, why, tone)
        case "release":
            return story(.notice, "检查全部通过，Claude 可以用了", "之前的隔离已经解除：" + text + "。", .ok, "lock.open")
        case "unisolate":
            return story(.change, "退出真实 IP 模式，Claude 恢复使用", "出口 IP 已经核对过，在白名单里。", .ok, "lock.open")
        case "recover":
            return story(.change, "执行了紧急恢复", "NetGuard 的断网规则已全部移除。现在代理一断，电脑会直接用真实 IP 上网。", .warn,
                         "cross.case", advice: "网络恢复正常后，记得重新开启断网保护。")
        case "cleanup":
            return story(.notice, "Claude 退出后，清理了残留进程", "Claude 关掉后还有没退干净的后台进程，NetGuard 按你的设置结束了它们：" + text + "。",
                         .neutral, "sparkles")
        case "kill":
            return story(.notice, "让隔离期间的 Claude 进程退出", "隔离还没解除时，又发现 Claude 的进程在运行。放着不管，它可能用错 IP 联网。" + text + "。",
                         .warn, "xmark.circle")
        case "rules_restored":
            return story(.notice, "断网保护的规则补全了", "发现规则不完整，NetGuard 重新写入并核对过，现在是完整的。", .ok, "shield")
        case "rollback":
            return story(.notice, "设置没有生效，已恢复原样", "开启后的自检没通过，为了不让电脑断网，已恢复到操作之前的状态：" + (reason ?? text) + "。",
                         .warn, "arrow.uturn.backward", advice: "确认代理能正常上网后，再试一次。")
        case "dns_relaxed":
            return story(.notice, "放行了路由器的域名查询", "系统靠路由器查网址，拦住它会打不开网站，所以改成放行。路由器只能看到你查了哪些域名，不会暴露真实 IP。",
                         .neutral, "wifi.router")
        case "exempt":
            return story(.notice, "有别的程序能绕过断网保护", text + "。", .warn, "exclamationmark.shield",
                         advice: "确认这个程序是你自己装的。不认识就先退出它，再运行“完整自检”。")
        case "anthropic_moved":
            let cause = PlainCause(code: type, text: text)
            return story(.notice, cause.short, cause.why, .bad, "globe", advice: cause.advice)
        case "guard_error":
            let cause = PlainCause(code: "error", text: reason ?? text)
            return story(.notice, cause.short, cause.why, .warn, "exclamationmark.triangle", advice: cause.advice)
        default:
            let name = eventNames[type] ?? (type.isEmpty ? "其他记录" : type)
            let detail = [text, reason].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: "。")
            return story(.notice, name, detail.isEmpty ? "后台没有写明更多内容。" : detail, .neutral, "info.circle")
        }
    }

    private static func plainConfig(_ text: String) -> (String, String, Tone) {
        let total = text.range(of: "共 ").map { String(text[$0.upperBound...].prefix { $0.isNumber }) } ?? ""
        let now = total.isEmpty ? "" : "，现在共有 \(total) 个"
        if text.hasPrefix("白名单已更新") {
            if text.contains("remove") { return ("你从白名单删掉了一个出口", "以后 Claude 再从这个 IP 出去会被拦住" + now + "。", .neutral) }
            if text.contains("add") { return ("你往白名单加了一个出口", "以后 Claude 从这个 IP 出去会被认为是安全的" + now + "。", .neutral) }
            return ("你更新了白名单", "白名单决定 Claude 可以从哪些 IP 出去" + now + "。", .neutral)
        }
        if text.hasPrefix("断网保护已关闭") { return ("你关闭了断网保护", "关闭期间，代理一断，电脑会直接用真实 IP 上网。", .warn) }
        if text.hasPrefix("断网保护已开启") {
            return ("你开启了断网保护", text.contains("直连模式") ? "代理断开时，其他程序可以用真实 IP 上网，Claude 会立刻被隔离。"
                                                    : "代理断开时整台电脑都会断网，不会露出真实 IP。", .ok)
        }
        if text.hasPrefix("代理断开时") {
            return text.contains("直连") ? ("代理断开时，改为允许其他程序直连", "其他程序会用真实 IP 上网，Claude 会立刻被隔离。", .neutral)
                                        : ("代理断开时，改为整机断网", "代理一断，所有程序都上不了网，也就不会露出真实 IP。", .neutral)
        }
        if text.hasPrefix("自动防护已关闭") { return ("你关闭了自动防护", "NetGuard 不再自动检查出口，也不会自动拦住 Claude。断网保护和已有的隔离不受影响。", .warn) }
        if text.hasPrefix("自动防护已开启") { return ("你开启了自动防护", "NetGuard 会持续检查出口，发现异常就拦住 Claude。", .ok) }
        if text.hasPrefix("切换未完成") { return ("设置没有切换成功", "已恢复成原来的设置：" + text + "。", .warn) }
        if text.contains("同步单个 IP") { return ("你把一个出口同步给了 ClaudeGuard", "两边的白名单都有了这个 IP，不会再互相拦截。", .neutral) }
        return ("你改了一项设置", text.isEmpty ? "后台没有写明改了什么。" : text + "。", .neutral)
    }
}

/// Plain totals for the records header, the dashboard and the menu. Counts only what was loaded.
struct RecordDigest {
    let blocked: [RecordStory]
    let blips: Int
    let since: Double?

    init(_ stories: [RecordStory], oldest: Double?) {
        blocked = stories.filter { $0.kind == .blocked && $0.cause?.kind != .user }
        blips = stories.filter { $0.kind == .blip }.reduce(0) { $0 + $1.count }
        since = oldest
    }

    private static let silent: Set<PlainCause.Kind> = [.timeout, .noAnswer, .broken, .stalled, .unsettled, .pathChanged, .proxyChanged, .dns]

    /// "12月21日以来拦住 Claude 38 次。其中 30 次是没能及时确认出口，1 次查到了白名单以外的 IP。"
    /// Starts where the log starts, so the total always equals the list and its filter below.
    func sentence(now: Double) -> String {
        guard let since else { return "还没有记录。" }
        let counted = blocked
        let period = now - since < 86_400 ? "从\(relativeDay(since)) \(clockText(since)) 起，" : relativeDay(since) + "以来"
        guard !counted.isEmpty else { return period + "没有拦过 Claude。" }
        let unanswered = counted.filter { $0.cause.map { RecordDigest.silent.contains($0.kind) } == true }.count
        let others = counted.filter(\.sawOtherExit).count
        var text = period + "拦住 Claude \(counted.count) 次。"
        if unanswered > 0 { text += unanswered == counted.count ? "都是没能及时确认出口，" : "其中 \(unanswered) 次是没能及时确认出口，" }
        text += others == 0 ? "没有查到过白名单以外的 IP。" : "\(others) 次查到了白名单以外的 IP。"
        return text
    }

    /// Protections per day for the last week, oldest first. nil: the log does not reach back that far.
    func week(now: Double) -> [(day: Date, count: Int?)] {
        let calendar = Calendar.current
        let today = calendar.startOfDay(for: Date(timeIntervalSince1970: now))
        return (0..<7).reversed().compactMap { back in
            guard let day = calendar.date(byAdding: .day, value: -back, to: today),
                  let next = calendar.date(byAdding: .day, value: 1, to: day) else { return nil }
            guard let since, since < next.timeIntervalSince1970 else { return (day, nil) }
            return (day, blocked.filter { $0.start >= day.timeIntervalSince1970 && $0.start < next.timeIntervalSince1970 }.count)
        }
    }
}

/// One protection on the 24-hour line, cut to the part that is inside it.
struct DaySpan: Identifiable {
    let story: RecordStory
    let from: Double
    let to: Double?     // nil: nobody recorded when it ended
    var id: String { story.id }
}

extension RecordDigest {
    /// Protections that touch the last 24 hours, oldest first. `live`: the newest one is still in force.
    func day(now: Double, live: Bool) -> [DaySpan] {
        let since = now - 86_400
        return blocked.enumerated().compactMap { index, story in
            let end = story.end ?? (live && index == 0 ? now : nil)
            guard story.start <= now, (end ?? story.start) > since else { return nil }
            return DaySpan(story: story, from: max(story.start, since), to: end.map { min(max($0, story.start, since), now) })
        }.reversed()
    }

    func daySentence(_ spans: [DaySpan], now: Double) -> String {
        guard let since else { return "还没有记录" }
        guard !spans.isEmpty else {
            return since > now - 86_400 ? "从 \(clockText(since)) 起，没有拦过 Claude" : "没有拦过 Claude"
        }
        let known = spans.compactMap { span in span.to.map { $0 - span.from } }
        var text = "拦住 \(spans.count) 次"
        if !known.isEmpty { text += "，共 " + plainDuration(known.reduce(0, +)) }
        if known.count < spans.count { text += "，有 \(spans.count - known.count) 次没记下何时解除" }
        return text
    }
}

func dayTitle(_ day: Date) -> String {
    let calendar = Calendar.current
    let f = DateFormatter()
    f.locale = Locale(identifier: "zh_CN")
    f.dateFormat = "M月d日 EEEE"
    let date = f.string(from: day)
    if calendar.isDateInToday(day) { return "今天 · " + date }
    if calendar.isDateInYesterday(day) { return "昨天 · " + date }
    return date
}

func clockText(_ ts: Double?) -> String { String(fmtTime(ts).suffix(8).prefix(5)) }

/// How far the daemon is with unlocking by itself: clean seconds so far, and how many it takes.
struct NGAutoUnlock: Decodable, Equatable {
    let clean: Int
    let need: Int
}

struct NGQuick: Decodable {
    let at: Double
    let ms: Int
    let attempts: Int
    let timeouts: Int
    let outcome: String
    let stages: [String: Int]?
    var peer: String? = nil     // what Anthropic's second address said when claude.ai stayed silent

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
        case "egress_claude": return Tone.bad.color
        default: return Tone.warn.color
        }
    }
    /// The light this check sends along the dashboard's route.
    var glow: Color {
        switch outcome {
        case "matched": return Color(red: 0.72, green: 1, blue: 0.87)
        case "confirmed", "reverified": return Color(red: 0.68, green: 0.86, blue: 1)
        default: return .white
        }
    }
    /// The same outcome for the dashboard, without probe vocabulary.
    var plainLabel: String {
        switch outcome {
        case "matched": return "出口正确"
        case "confirmed", "reverified": return peer == "matched" ? "claude.ai 没回应，第二检测点确认出口正确" : "卡了一下，出口正确"
        case "reviewing": return "正在复查"
        case "full_check": return "等完整检查"
        case "egress_claude": return "出口不对"
        case "proxy_down": return "代理没就绪"
        case "unverified": return "没查到出口"
        default: return "结果未知"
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
    var autoUnlock: NGAutoUnlock?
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
        case autoUnlock = "auto_unlock"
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
    /// Readable as text on both papers, unlike the system palette.
    var swiftColor: Color {
        switch self {
        case .ok: return Tone.ok.color
        case .warn, .off: return Tone.warn.color
        case .bad: return Tone.bad.color
        case .stale: return quietText
        }
    }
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
    @Published var events: [NGEvent] = [] {
        didSet {
            stories = RecordStory.build(events)
            digest = RecordDigest(stories, oldest: events.last?.ts)
        }
    }
    private(set) var stories: [RecordStory] = []
    private(set) var digest = RecordDigest([], oldest: nil)
    /// A record another view asked to show. The records page opens it once.
    @Published var focusedStory: String?
    /// A settings group a menu asked to show.
    @Published var settingsGroup: String?
    /// Nothing animates while the workbench is covered, minimized or closed.
    @Published var windowVisible = true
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

    func openStory(_ story: RecordStory) {
        focusedStory = story.id
        page = .records
    }

    func openSettings(_ group: String) {
        settingsGroup = group
        page = .maintenance
    }

    /// Only the live state can say that an unfinished protection is still in force.
    func outcome(of story: RecordStory) -> String? {
        guard story.kind == .blocked, story.end == nil else { return story.outcome }
        if story.id == stories.first(where: { $0.kind == .blocked })?.id {
            if overall != .stale, status?.guardInfo?.lockdown == true || status?.claudeBlock == true { return "还在隔离中" }
            return overall == .stale ? "现在的状态还不确定" : "现在已经不在隔离中，日志里没有写明何时解除"
        }
        return "之后又拦过一次，看上面那条"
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
            let lines = text.split(separator: "\n").suffix(1200)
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

    /// Only while the live daemon says that this lock will lift by itself once the exit is back.
    var autoUnlock: NGAutoUnlock? {
        guard let s = status, let wait = s.autoUnlock, s.status_version == 2, overall != .stale,
              s.phase == "isolated", s.guardInfo?.lockdown == true, s.claudeBlock == true, s.flow_authorized == false,
              s.guardInfo?.manual_required != true, s.guardInfo?.check_error == nil, s.rulesVerified,
              s.sessionRisk == nil, s.directCheck?.anomaly != true, s.guardInfo?.reason_codes == ["unverified"],
              wait.need > 0, (0...wait.need).contains(wait.clean) else { return nil }
        return wait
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

    /// Locked because nobody answered, with the isolation itself in order. Amber, not red.
    private var lockedOnSilence: Bool {
        status?.phase == "isolated" && status?.rulesVerified == true && status?.directCheck?.anomaly != true &&
            status?.guardInfo?.check_error == nil && (lockCause == .timeout || lockCause == .missing)
    }

    var displayColor: Color {
        if strictState == .blocked { return Tone.bad.color }
        return lockedOnSilence ? adaptive(0xA85A07, 0xFFAB51) : indicator.swiftColor
    }

    var stageTone: StageTone {
        if strictState == .blocked { return .bad }
        if lockedOnSilence { return .warn }
        switch indicator {
        case .ok: return .ok
        case .warn, .off: return .warn
        case .bad: return .bad
        case .stale: return .unknown
        }
    }

    /// The dashboard's headline. A lock is told as what happened to Claude.
    var stageTitle: String {
        lockCause != nil && (badge == "预防性锁定" || badge == "已锁定") ? "已拦住 Claude" : badge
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
        if let wait = autoUnlock {
            if wait.clean > 0 { return "登记的出口已经查到，正在确认它是否稳定，还要约 \(wait.need - wait.clean) 秒。完整检查通过后自动解锁。" }
            return "不用你动手。重新查到登记的出口，并稳定 \(wait.need) 秒，就会自动解锁。查到别的 IP，或线路真的变了，就要你来核验。"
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

    /// The lock reason in plain words where the short status would only name a category.
    var plainSummary: String {
        if overall == .ok, claudeMatch == true, summaryTitle == "Claude 出口匹配登记 IP" { return "Claude 正从你登记的 IP 联网" }
        guard let cause = lockCause, summaryTitle == cause.title,
              let first = PlainCause.live(codes: status?.guardInfo?.reason_codes ?? [], texts: status?.guardInfo?.reasons ?? []).first
        else { return summaryTitle }
        return first.short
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

// A quiet page under one strongly coloured stage. Maple belongs to Claude and to what is clickable.
let processAccent = adaptive(0xC2410C, 0xFF9866)
let panelFill = adaptive(0xFFFFFF, 0x1C1E22)     // cards
let pageFill = adaptive(0xF7F7F5, 0x131417)      // behind the cards
let inkFill = adaptive(0x17181B, 0xF4F4F5)       // the site's black buttons
let inkText = adaptive(0xFFFFFF, 0x111113)
let hairline = adaptive(0xE3E4E0, 0x2F3237)
let panelStroke = hairline
let quietText = adaptive(0x63676F, 0x9EA3AD)     // labels; above 4.5:1 on white and on paper
let navFill = adaptive(0xFCFCFB, 0x191B1E)

// MARK: Design system
// One card style, one brand gradient and one icon badge, shared by every page.

enum NGStyle {
    static let radius: CGFloat = 12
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

/// The one primary action: ink on paper, white on the stage.
struct InkButtonStyle: ButtonStyle {
    var compact = false
    @Environment(\.isEnabled) private var enabled
    @Environment(\.stage) private var stage
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: compact ? 12 : 13, weight: .semibold)).lineLimit(1)
            .foregroundStyle(stage?.bottom ?? inkText)
            .padding(.horizontal, compact ? 12 : 17).frame(height: compact ? 26 : 32)
            .background(Capsule().fill(stage == nil ? inkFill : Color.white))
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .opacity(enabled ? (configuration.isPressed ? 0.85 : 1) : 0.5)
            .contentShape(Capsule())
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Quiet capsule for secondary actions.
struct PillButtonStyle: ButtonStyle {
    var compact = false
    func makeBody(configuration: Configuration) -> some View { Face(configuration: configuration, compact: compact) }

    private struct Face: View {
        let configuration: Configuration
        let compact: Bool
        @ViewState private var hovering = false
        @Environment(\.isEnabled) private var enabled
        @Environment(\.stage) private var stage
        var body: some View {
            let lit = configuration.isPressed || (hovering && enabled)
            configuration.label
                .font(.system(size: compact ? 12 : 13, weight: .medium)).lineLimit(1)
                .foregroundStyle(stage == nil ? Color.primary : Color.white)
                .padding(.horizontal, compact ? 12 : 16).frame(height: compact ? 26 : 32)
                .background(Capsule().fill(stage == nil ? (lit ? hairline : panelFill) : Color.white.opacity(lit ? 0.26 : 0.15)))
                .overlay(Capsule().strokeBorder(Color.primary.opacity(stage == nil ? 0.14 : 0), lineWidth: 1))
                .scaleEffect(configuration.isPressed ? 0.97 : 1)
                .opacity(enabled ? 1 : 0.45)
                .contentShape(Capsule())
                .onHover { hovering = $0 }
                .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
                .animation(.ngQuick, value: hovering)
        }
    }
}

/// A flat sheet with a hairline edge. Only menus and floating panels cast a shadow.
struct CardStyle: ViewModifier {
    var radius: CGFloat = NGStyle.radius
    var tint: Color? = nil
    @Environment(\.colorScheme) private var scheme
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        content
            .background(shape.fill(tint?.opacity(scheme == .dark ? 0.18 : 0.08) ?? .clear))
            .background(shape.fill(panelFill))
            .overlay(shape.strokeBorder(tint?.opacity(0.32) ?? hairline, lineWidth: 1))
    }
}

extension View {
    func card(radius: CGFloat = NGStyle.radius, tint: Color? = nil) -> some View {
        modifier(CardStyle(radius: radius, tint: tint))
    }
    /// The one column every page and the stage share.
    func pageColumn() -> some View {
        padding(.horizontal, 32).frame(maxWidth: 940, alignment: .leading).frame(maxWidth: .infinity)
    }
    func sectionTitle() -> some View {
        font(.system(size: 15, weight: .semibold)).accessibilityAddTraits(.isHeader)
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

// MARK: Motion
// Movement always reports something: a finished check, a changed state or where a panel came from.

extension Animation {
    static let ngArrive = Animation.timingCurve(0.16, 1, 0.3, 1, duration: 0.44)
    static let ngLeave = Animation.timingCurve(0.4, 0, 0.7, 1, duration: 0.2)
    static let ngQuick = Animation.easeOut(duration: 0.16)
}

/// A short staggered arrival for the links of a menu that has just opened.
struct Arrive: ViewModifier {
    let index: Int
    @ViewState private var shown = false
    @Environment(\.accessibilityReduceMotion) private var still
    func body(content: Content) -> some View {
        content
            .opacity(shown ? 1 : 0)
            .offset(y: shown || still ? 0 : -8)
            .onAppear {
                withAnimation(.ngArrive.delay(still ? 0 : 0.05 + 0.022 * Double(min(index, 9)))) { shown = true }
            }
    }
}

extension View {
    func arrive(_ index: Int) -> some View { modifier(Arrive(index: index)) }
}

private struct TileHoverKey: EnvironmentKey { static let defaultValue = false }
extension EnvironmentValues {
    var tileHover: Bool {
        get { self[TileHoverKey.self] }
        set { self[TileHoverKey.self] = newValue }
    }
}

/// The arrow in a tile's corner; it slides forward while the pointer is over the tile.
struct TileArrow: View {
    @Environment(\.tileHover) private var hovering
    var body: some View {
        Image(systemName: "arrow.right").font(.system(size: 11, weight: .semibold))
            .foregroundStyle(hovering ? processAccent : quietText.opacity(0.7))
            .offset(x: hovering ? 2 : -2)
            .animation(.ngArrive, value: hovering)
            .accessibilityHidden(true)
    }
}

/// Filter pills whose selection slides between choices.
struct SlidingPills: View {
    let choices: [(tag: String, title: String, count: Int?)]
    @Binding var selection: String
    @Namespace private var space
    var body: some View {
        HStack(spacing: 2) {
            ForEach(choices, id: \.tag) { choice in
                let selected = choice.tag == selection
                Button { withAnimation(.ngArrive) { selection = choice.tag } } label: {
                    HStack(spacing: 5) {
                        Text(choice.title).fontWeight(selected ? .semibold : .medium)
                        if let count = choice.count {
                            Text("\(count)").monospacedDigit().foregroundStyle(selected ? inkText.opacity(0.7) : quietText)
                        }
                    }
                    .font(.system(size: 12)).lineLimit(1)
                    .foregroundStyle(selected ? inkText : Color.primary.opacity(0.78))
                    .padding(.horizontal, 11).frame(height: 26)
                    .background {
                        if selected { Capsule().fill(inkFill).matchedGeometryEffect(id: "pill", in: space) }
                    }
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain).accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(3)
        .background(Capsule().fill(Color.primary.opacity(0.05)))
        .fixedSize()
    }
}

struct PageHeader<Trailing: View>: View {
    let title: String
    let detail: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 5) {
                Text(title).font(.system(size: 32, weight: .bold)).kerning(-0.7).accessibilityAddTraits(.isHeader)
                Text(detail).font(.system(size: 14)).foregroundStyle(quietText).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            trailing
        }
        .padding(.bottom, 10)
    }
}

/// Every page scrolls under the navigation bar and shares one column width.
struct PageScroll<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) { content }
                .pageColumn().padding(.top, 30).padding(.bottom, 34)
        }
        .safeAreaInset(edge: .top, spacing: 0) { Color.clear.frame(height: NavBar.height) }
    }
}

// MARK: Navigation

extension WorkbenchPage {
    var navTitle: String {
        switch self {
        case .overview: return "监控台"
        case .processes: return "进程"
        case .records: return "保护记录"
        case .whitelist: return "白名单"
        case .maintenance: return "设置"
        }
    }
    var hasMenu: Bool { self != .overview }
}

/// Which menu hangs from the navigation bar. Hovering waits for the pointer to settle, so passing
/// over the bar opens nothing and a diagonal move into an open menu does not switch it.
final class NavMenu: ObservableObject {
    @Published private(set) var open: WorkbenchPage? { didSet { if open == nil && oldValue != nil { park() } } }
    /// True once a closed menu has finished leaving, so the next one starts from an empty surface.
    @Published private(set) var parked = true
    /// Stays on the last menu while the curtain closes over it.
    @Published private(set) var shown: WorkbenchPage = .processes
    /// Counts openings, so the links arrive again each time.
    private(set) var turn = 0
    private var muted: WorkbenchPage?
    private var pending: DispatchWorkItem?

    static let settle = 0.11, switching = 0.09, grace = 0.26

    private func schedule(_ delay: Double, _ change: @escaping () -> Void) {
        pending?.cancel()
        let work = DispatchWorkItem(block: change)
        pending = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func show(_ page: WorkbenchPage) {
        turn += 1
        parked = false
        shown = page
        open = page
    }

    private func park() {
        let last = turn
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
            guard let self, self.open == nil, self.turn == last else { return }
            self.parked = true
        }
    }

    func enter(_ page: WorkbenchPage) {
        guard page != muted else { return }
        guard page.hasMenu else { return leave(page) }
        if open == page { pending?.cancel(); return }
        schedule(open == nil ? Self.settle : Self.switching) { [weak self] in self?.show(page) }
    }

    func leave(_ page: WorkbenchPage?) {
        if page == muted { muted = nil }
        schedule(Self.grace) { [weak self] in self?.open = nil }
    }

    /// The pointer is inside the open menu.
    func hold() { pending?.cancel() }

    func close() {
        pending?.cancel()
        open = nil
    }

    /// A click opens the page itself. The menu stays away until the pointer has left that item.
    func choose(_ page: WorkbenchPage) {
        muted = page
        close()
    }

    /// Keyboard and VoiceOver path to the same menu.
    func toggle(_ page: WorkbenchPage) {
        pending?.cancel()
        if open == page || !page.hasMenu { open = nil } else { show(page) }
    }
}

struct NavBar: View {
    static let height: CGFloat = 42
    @ObservedObject var model: Model
    @ObservedObject var menu: NavMenu
    /// The bar stands on the coloured stage of the dashboard and no menu covers it.
    var onStage = false
    @ViewState private var pointed: WorkbenchPage?
    @Namespace private var space
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 0) {
                Color.clear.frame(width: 80, height: 1)   // window buttons
                Button { go(.overview) } label: {
                    HStack(spacing: 7) {
                        MapleLeaf().fill(onStage ? AnyShapeStyle(Color.white) : AnyShapeStyle(NGStyle.brand)).frame(width: 20, height: 20)
                        // A narrow window keeps the leaf and drops the name, never half of it.
                        ViewThatFits(in: .horizontal) {
                            Text("NetGuard").font(.system(size: 13, weight: .semibold)).fixedSize()
                                .foregroundStyle(onStage ? Color.white : Color.primary)
                            Color.clear.frame(width: 0, height: 1)
                        }
                    }
                    .padding(.horizontal, 6).frame(height: Self.height - 2).contentShape(Rectangle())
                }
                .buttonStyle(.plain).help("回到监控台 · " + model.badge)
                .accessibilityLabel("NetGuard，回到监控台，当前状态：" + model.badge)
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(.bottom, 2)   // the window buttons sit a little above the middle
            HStack(spacing: 0) {
                ForEach(Array(WorkbenchPage.allCases.enumerated()), id: \.element) { index, page in item(page, index) }
            }
            .fixedSize()
            HStack(spacing: 2) {
                if model.busy { ProgressView().controlSize(.small).padding(.trailing, 6).accessibilityLabel("操作进行中") }
                if model.page != .overview { StatusPill(model: model) { go(.overview) } }
                RefreshButton(model: model)
                tool("pip.enter", "置顶监视窗，在其他窗口上方显示进程数和保护状态  ⇧⌘P") { model.openMonitor() }
                    .keyboardShortcut("p", modifiers: [.command, .shift])
            }
            .frame(maxWidth: .infinity, alignment: .trailing).padding(.bottom, 2)
        }
        .padding(.trailing, 14)
        .frame(height: Self.height)
        .environment(\.colorScheme, onStage ? .dark : scheme)
    }

    @Environment(\.colorScheme) private var scheme

    private func go(_ page: WorkbenchPage) {
        menu.choose(page)
        if page == .processes { model.showProcesses() } else { model.page = page }
    }

    private func item(_ page: WorkbenchPage, _ index: Int) -> some View {
        let selected = model.page == page
        // One highlight for the whole bar: it follows the pointer and goes home to the open page.
        let marked = (menu.open ?? pointed ?? model.page) == page
        let ink = onStage ? Color.white : Color.primary
        return Button { go(page) } label: {
            HStack(spacing: 5) {
                Text(page.navTitle)
                if page == .records, model.status?.guardInfo?.lockdown == true, model.overall != .stale {
                    Circle().fill(onStage ? Color.white : Tone.bad.color).frame(width: 6, height: 6)
                }
            }
            .font(.system(size: 13, weight: selected ? .semibold : .medium))
            .foregroundStyle(ink.opacity(selected || marked ? 1 : 0.72))
            .padding(.horizontal, 14).frame(height: 28)
            .background {
                if marked {
                    Capsule().fill(ink.opacity(onStage ? 0.16 : 0.075)).matchedGeometryEffect(id: "mark", in: space)
                }
            }
            // Reaches down to the menu, so a slow pointer never falls into a gap between the two.
            .frame(height: Self.height - 2).padding(.bottom, 2).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { inside in
            withAnimation(still ? nil : .ngArrive) {
                if inside { pointed = page } else if pointed == page { pointed = nil }
            }
            if inside { menu.enter(page) } else { menu.leave(page) }
        }
        .onMoveCommand { if $0 == .down { menu.toggle(page) } }
        .keyboardShortcut(KeyEquivalent(Character(String(index + 1))))
        .accessibilityLabel(page.rawValue)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityAction(named: "展开或收起菜单") { menu.toggle(page) }
        .animation(still ? nil : .ngArrive, value: marked)
    }

    private func tool(_ symbol: String, _ help: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Image(systemName: symbol) }.buttonStyle(ToolButtonStyle()).help(help)
            .accessibilityLabel(help)
    }
}

/// On every other page, the state stays in sight and one click leads back to the dashboard.
struct StatusPill: View {
    @ObservedObject var model: Model
    let action: () -> Void
    @ViewState private var hovering = false
    var body: some View {
        Button(action: action) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 6) {
                    Circle().fill(model.displayColor).frame(width: 7, height: 7)
                    Text(model.stageTitle).font(.system(size: 12, weight: .semibold)).foregroundStyle(model.displayColor).fixedSize()
                }
                .padding(.horizontal, 11).frame(height: 26)
                Image(systemName: model.indicator.symbol).font(.system(size: 13, weight: .semibold)).foregroundStyle(model.displayColor)
                    .frame(width: 34, height: 26)
            }
            .background(Capsule().fill(model.displayColor.opacity(hovering ? 0.17 : 0.10)))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain).onHover { hovering = $0 }.animation(.ngQuick, value: hovering)
        .padding(.trailing, 4).layoutPriority(-1)
        .help(model.plainSummary + "。点击回到监控台").accessibilityLabel("当前状态：" + model.stageTitle + "，回到监控台")
    }
}

struct ToolButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { Face(configuration: configuration) }
    private struct Face: View {
        let configuration: Configuration
        @ViewState private var hovering = false
        var body: some View {
            configuration.label.font(.system(size: 13, weight: .medium))
                .foregroundStyle(Color.primary.opacity(hovering ? 1 : 0.66))
                .frame(width: 30, height: 28)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(Color.primary.opacity(configuration.isPressed ? 0.12 : (hovering ? 0.07 : 0))))
                .contentShape(Rectangle())
                .onHover { hovering = $0 }
                .animation(.ngQuick, value: hovering)
        }
    }
}

struct RefreshButton: View {
    @ObservedObject var model: Model
    @ViewState private var turns = 0.0
    @Environment(\.accessibilityReduceMotion) private var still
    var body: some View {
        Button {
            model.refreshStatus()
            if !still { withAnimation(.easeInOut(duration: 0.6)) { turns += 360 } }
        } label: {
            Image(systemName: "arrow.clockwise").rotationEffect(.degrees(turns))
        }
        .buttonStyle(ToolButtonStyle()).keyboardShortcut("r")
        .help("重新读取后台状态和进程快照  ⌘R").accessibilityLabel("刷新状态")
    }
}

/// The one action the current state calls for: unlock, turn protection on, or start Claude.
struct PrimaryAction: View {
    @ObservedObject var model: Model
    var compact = false
    var body: some View {
        if model.status?.guardInfo?.lockdown == true {
            if !compact && !model.blockedChoices.isEmpty { BlockedSessionsMenu(model: model) }
            Button(model.recoveryInFlight ? "正在复核…" : "核验并解锁") { model.releaseWithoutPassword() }
                .buttonStyle(InkButtonStyle(compact: compact))
                .disabled(model.busy || model.recoveryInFlight || model.strictState == .blocked || model.strictState == .unknown)
                .help(model.strictState == .blocked ? "已请求阻断整机公网。请先在监控台查看旧版出口限制。" : "重新检查出口、代理和保护规则后解除锁定")
        } else if model.overall == .off {
            Button("开启保护…") { model.changeKillswitch(true) }
                .buttonStyle(InkButtonStyle(compact: compact))
                .disabled(model.busy || model.strictConfigured)
        } else if (model.page == .overview || model.page == .processes) && model.launchAvailable {
            Button("核验并启动 Claude") { model.launchClaude() }
                .buttonStyle(InkButtonStyle(compact: compact))
                .disabled(!model.canLaunchClaude)
                .help("启动前复核签名、代理与出口。运行期间沿用现有防护，直接从 Dock 打开会跳过本次预检。")
        }
    }
}

private struct CurtainHeight: PreferenceKey {
    static let defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        let next = nextValue()
        if next > 0 { value = next }
    }
}

/// The menu that unrolls below the navigation bar, one layout per page.
struct NavCurtain: View {
    @ObservedObject var model: Model
    @ObservedObject var menu: NavMenu
    @Binding var showWizard: Bool
    @AppStorage(appearanceKey) private var appearance = "system"
    @AppStorage(RecordsView.filterKey) private var filter = "important"
    @ViewState private var height: CGFloat = 0
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        let isOpen = menu.open != nil
        ZStack(alignment: .top) {
            if !menu.parked {
                HStack(alignment: .top, spacing: 28) { columns }
                    .pageColumn().padding(.top, 26).padding(.bottom, 36)
                    .fixedSize(horizontal: false, vertical: true)
                    .background(GeometryReader { Color.clear.preference(key: CurtainHeight.self, value: $0.size.height) })
                    .id(menu.turn)
                    .transition(.asymmetric(insertion: .identity, removal: .opacity.animation(.easeOut(duration: 0.12))))
            }
        }
        .frame(minWidth: 0, maxWidth: .infinity)   // never widens the window's own layout
        // One transaction, so the surface behind the menu moves together with its clipping edge.
        .onPreferenceChange(CurtainHeight.self) { value in withAnimation(still ? .ngQuick : .ngArrive) { height = value } }
        .frame(height: isOpen ? height : 0, alignment: .top)
        .clipped()
        .contentShape(Rectangle())
        .onHover { $0 ? menu.hold() : menu.leave(nil) }
        .allowsHitTesting(isOpen)
        .accessibilityHidden(!isOpen)
        .animation(still ? .ngQuick : (isOpen ? .ngArrive : .ngLeave), value: isOpen)
        .animation(.ngQuick, value: menu.shown)
        .background {
            if isOpen { Button("") { menu.close() }.keyboardShortcut(.cancelAction).opacity(0).accessibilityHidden(true) }
        }
    }

    private func go(_ action: @escaping () -> Void) -> () -> Void {
        { menu.close(); action() }
    }
    private func settings(_ group: String) -> () -> Void {
        go { model.openSettings(group) }
    }

    @ViewBuilder private var columns: some View {
        switch menu.shown {
        case .overview: EmptyView()
        case .processes: processes
        case .records: records
        case .whitelist: whitelist
        case .maintenance: maintenance
        }
    }

    @ViewBuilder private var processes: some View {
        let sample = model.sample
        FlyColumn(title: "查看进程", index: 0) {
            ForEach(Array(ProcessScope.allCases.enumerated()), id: \.element) { index, scope in
                let count = sample.matching(scope).count
                FlyLink(title: scope == .all ? "全部进程" : scope.rawValue, large: true, index: index + 1,
                        note: sample.count == nil ? "—" : (scope == .all ? sample.countText : "\(count)"),
                        action: go { model.showProcesses(scope) })
            }
        }
        FlyColumn(title: "快捷操作", index: 4) {
            FlyLink(title: "打开置顶监视窗", index: 5, action: go { model.openMonitor() })
            if model.launchAvailable {
                FlyLink(title: "核验并启动 Claude", index: 6, action: go { model.launchClaude() })
            }
            FlyLink(title: "退出后清理：" + cleanupShort(model.status?.claude?.policy), index: 7, action: settings("保护"))
        }
        FlyColumn(title: "现在", index: 5) {
            VStack(alignment: .leading, spacing: 10) {
                Text(sample.desktopLabel).font(.system(size: 17, weight: .semibold))
                ScopeBar(sample: sample, height: 5).frame(maxWidth: 190)
            }
            .arrive(6)
        }
    }

    @ViewBuilder private var records: some View {
        let recent = model.stories.filter { $0.kind != .blip }.prefix(3)
        let counts = RecordsView.counts(model.stories)
        FlyColumn(title: "最近发生的事", index: 0) {
            if recent.isEmpty { Text("暂时没有记录").font(.system(size: 13)).foregroundStyle(quietText).arrive(1) }
            ForEach(Array(recent.enumerated()), id: \.element.id) { index, story in
                FlyStory(story: story, index: index + 1, action: go { model.openStory(story) })
            }
        }
        .frame(minWidth: 220, idealWidth: 380, maxWidth: 380, alignment: .leading)
        .layoutPriority(1)
        FlyColumn(title: "按类型看", index: 4) {
            ForEach(Array(RecordsView.filters.enumerated()), id: \.element.tag) { index, item in
                FlyLink(title: item.title, index: index + 5, note: "\(counts[item.tag] ?? 0)", action: go {
                    filter = item.tag
                    model.page = .records
                })
            }
        }
        VStack(alignment: .leading, spacing: 10) {
            Text("近 7 天拦住 Claude").font(.system(size: 12)).foregroundStyle(quietText)
            WeekStrip(week: model.digest.week(now: Date().timeIntervalSince1970)).frame(width: 176, height: 84)
        }
        .arrive(7)
    }

    @ViewBuilder private var whitelist: some View {
        let exits = model.overall == .stale ? nil : model.status?.displayedExits
        let list = model.status?.whitelist ?? []
        FlyColumn(title: "Claude 现在的出口", index: 0) {
            VStack(alignment: .leading, spacing: 8) {
                Text(exits?.claude_egress ?? "还没查到").font(.system(size: 24, weight: .semibold)).monospacedDigit()
                    .lineLimit(1).minimumScaleFactor(0.5).textSelection(.enabled)
                Text(model.exitVerdict.text).font(.system(size: 13, weight: .medium)).foregroundStyle(model.exitVerdict.tone.color)
            }
            .arrive(1)
            if let ip = exits?.claude_egress {
                FlyLink(title: "复制这个 IP", index: 2, action: go { copyText(ip) })
            }
        }
        FlyColumn(title: "已保存 \(list.count) 个", index: 3) {
            ForEach(Array(list.prefix(5).enumerated()), id: \.element) { index, address in
                FlyLink(title: address, index: index + 4, action: go { model.page = .whitelist })
            }
            if list.count > 5 { FlyLink(title: "还有 \(list.count - 5) 个", index: 9, action: go { model.page = .whitelist }) }
        }
        FlyColumn(title: "管理", index: 5) {
            FlyLink(title: "添加或删除出口", index: 6, action: go { model.page = .whitelist })
            if model.status?.requireClaudeguard != false {
                FlyLink(title: "从 ClaudeGuard 导入", index: 7, action: go { model.page = .whitelist })
            }
        }
    }

    @ViewBuilder private var maintenance: some View {
        let s = model.status
        FlyColumn(title: "保护", index: 0) {
            FlyLink(title: "断网保护", large: true, index: 1, note: s?.wantedKillswitch == true ? "已开启" : "未开启", action: settings("保护"))
            FlyLink(title: "自动防护", large: true, index: 2, note: s?.guardInfo?.enabled == true ? "已开启" : "未开启", action: settings("保护"))
            FlyLink(title: "代理断开时", large: true, index: 3, note: s?.proxyDown == "direct" ? "允许直连" : "整机断网", action: settings("保护"))
            FlyLink(title: "真实 IP 模式", large: true, index: 4, note: s?.realip == true ? "使用中" : nil,
                    action: go { model.openSettings("保护"); showWizard = true })
        }
        FlyColumn(title: "检查与维护", index: 3) {
            FlyLink(title: "完整自检…", index: 4, action: go { model.verify() })
                .disabled(model.busy || model.strictConfigured)
            FlyLink(title: "断线演练", index: 5, action: settings("检查"))
            FlyLink(title: "更新", index: 6, action: settings("维护工具"))
            FlyLink(title: "紧急恢复", index: 7, action: settings("维护工具"))
        }
        FlyColumn(title: "外观", index: 5) {
            ForEach(Array(appearanceChoices.enumerated()), id: \.element.0) { index, choice in
                FlyLink(title: choice.1, index: index + 6, note: appearance == choice.0 ? "✓" : nil) {
                    appearance = choice.0
                    applyAppearance(choice.0)
                }
            }
        }
    }
}

func cleanupShort(_ policy: String?) -> String {
    switch policy {
    case "full": return "全部"
    case "desktop": return "仅桌面版"
    case "off": return "关闭"
    default: return "待确认"
    }
}

struct FlyColumn<Content: View>: View {
    let title: String
    let index: Int
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.system(size: 12, weight: .medium)).foregroundStyle(quietText).padding(.bottom, 4).arrive(index)
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct FlyLink: View {
    let title: String
    var large = false
    let index: Int
    var note: String? = nil
    let action: () -> Void
    @ViewState private var hovering = false
    @Environment(\.isEnabled) private var enabled
    var body: some View {
        Button(action: action) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(title).font(.system(size: large ? 24 : 14, weight: large ? .semibold : .medium)).kerning(large ? -0.4 : 0).monospacedDigit()
                    .foregroundStyle(hovering ? processAccent : Color.primary.opacity(large ? 0.92 : 0.84))
                if let note {
                    if note == "✓" {
                        Image(systemName: "checkmark").font(.system(size: 10, weight: .bold)).foregroundStyle(processAccent)
                    } else {
                        Text(note).font(.system(size: large ? 14 : 13)).monospacedDigit().foregroundStyle(quietText)
                    }
                }
            }
            .lineLimit(1).fixedSize().contentShape(Rectangle())
        }
        .buttonStyle(.plain).opacity(enabled ? 1 : 0.4)
        .onHover { hovering = $0 }
        .animation(.ngQuick, value: hovering)
        .arrive(index)
    }
}

/// A recent record inside the menu: what happened and when.
struct FlyStory: View {
    let story: RecordStory
    let index: Int
    let action: () -> Void
    @ViewState private var hovering = false
    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 3) {
                Text(story.title).font(.system(size: 17, weight: .semibold)).lineLimit(1)
                    .foregroundStyle(hovering ? processAccent : Color.primary.opacity(0.92))
                Text([relativeDay(story.start) + " " + clockText(story.start), story.brief].compactMap { $0 }.joined(separator: " · "))
                    .font(.system(size: 12)).monospacedDigit().foregroundStyle(quietText).lineLimit(1)
            }
            .padding(.bottom, 4).contentShape(Rectangle())
        }
        .buttonStyle(.plain).onHover { hovering = $0 }
        .animation(.ngQuick, value: hovering)
        .arrive(index)
    }
}

func relativeDay(_ ts: Double) -> String {
    let date = Date(timeIntervalSince1970: ts)
    if Calendar.current.isDateInToday(date) { return "今天" }
    if Calendar.current.isDateInYesterday(date) { return "昨天" }
    let f = DateFormatter()
    f.dateFormat = "M月d日"
    return f.string(from: date)
}

/// How often Claude was stopped on each of the last seven days. A day outside the log stays empty.
struct WeekStrip: View {
    let week: [(day: Date, count: Int?)]
    private var top: Int { max(1, week.compactMap { $0.count }.max() ?? 1) }

    var body: some View {
        HStack(alignment: .bottom, spacing: 6) {
            ForEach(week, id: \.day) { item in column(item.day, item.count) }
        }
    }

    // Small typed steps: the older compiler on the build server gives up on one large expression.
    private func column(_ day: Date, _ count: Int?) -> some View {
        let today: Bool = Calendar.current.isDateInToday(day)
        let number: String = (count ?? 0) > 0 ? String(count ?? 0) : ""
        let title: String = dayTitle(day)
        return VStack(spacing: 4) {
            Spacer(minLength: 0)
            Text(number).font(.system(size: 10, weight: .semibold)).monospacedDigit()
                .foregroundStyle(today ? processAccent : quietText)
            RoundedRectangle(cornerRadius: 3, style: .continuous)
                .fill(tint(count, today: today))
                .frame(height: height(count))
            Text(weekday(day)).font(.system(size: 10, weight: today ? .semibold : .regular))
                .foregroundStyle(today ? Color.primary : quietText)
        }
        .frame(maxWidth: .infinity)
        .help(title + "：" + told(count))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title + "，" + told(count))
    }

    private func height(_ count: Int?) -> CGFloat {
        guard let count, count > 0 else { return 3 }
        return 5 + 29 * CGFloat(count) / CGFloat(top)
    }

    private func tint(_ count: Int?, today: Bool) -> Color {
        guard let count else { return hairline }
        if count == 0 { return Tone.ok.color.opacity(0.35) }
        return processAccent.opacity(today ? 1 : 0.5)
    }

    private func told(_ count: Int?) -> String {
        guard let count else { return "没有这天的记录" }
        return count == 0 ? "没有拦过 Claude" : "拦住 \(count) 次"
    }

    private func weekday(_ day: Date) -> String {
        ["日", "一", "二", "三", "四", "五", "六"][Calendar.current.component(.weekday, from: day) - 1]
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

// MARK: - Dashboard

/// The colour of the whole top of the dashboard, so one look from across the room is enough.
enum StageTone: Equatable {
    case ok, warn, bad, unknown

    var top: Color {
        switch self {
        case .ok: return adaptive(0x0F5B42, 0x0D4634)
        case .warn: return adaptive(0x8B4A08, 0x66380A)
        case .bad: return adaptive(0x982A20, 0x71221B)
        case .unknown: return adaptive(0x474C55, 0x2E3238)
        }
    }
    var bottom: Color {
        switch self {
        case .ok: return adaptive(0x0A4431, 0x093326)
        case .warn: return adaptive(0x6C3805, 0x4B2906)
        case .bad: return adaptive(0x741D15, 0x531812)
        case .unknown: return adaptive(0x363A41, 0x22252A)
        }
    }
}

private struct StageKey: EnvironmentKey { static let defaultValue: StageTone? = nil }
extension EnvironmentValues {
    /// Set for everything that stands on the coloured stage, where controls turn white.
    var stage: StageTone? {
        get { self[StageKey.self] }
        set { self[StageKey.self] = newValue }
    }
}

/// The stage's surface. A new state washes over the old one from the headline outwards.
struct StageFill: View {
    let tone: StageTone
    @ViewState private var shown: StageTone?
    @ViewState private var incoming: StageTone?
    @ViewState private var reach: CGFloat = 0
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        GeometryReader { geo in
            let full = 2 * hypot(geo.size.width, geo.size.height)
            ZStack {
                paint(shown ?? tone)
                if let incoming {
                    paint(incoming).mask {
                        Circle().frame(width: full * reach, height: full * reach).position(x: 60, y: 40)
                    }
                }
            }
        }
        .onChange(of: tone) { next in
            guard !still else { withAnimation(.easeInOut(duration: 0.4)) { shown = next }; return }
            if let incoming { shown = incoming }
            incoming = next
            reach = 0
            withAnimation(.easeOut(duration: 0.8)) { reach = 1 }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.85) {
                guard incoming == next else { return }
                shown = next
                incoming = nil
            }
        }
        .onAppear { shown = tone }
        .accessibilityHidden(true)
    }

    private func paint(_ tone: StageTone) -> some View {
        LinearGradient(colors: [tone.top, tone.bottom], startPoint: .top, endPoint: .bottom)
    }
}

/// The road Claude's traffic takes. Each finished check sends one light along it; the light stops at
/// the first place that is not in order, and that stretch of the road is drawn broken.
struct RouteView: View {
    let nodes: [ChainNode]
    let beat: Double?
    let beatColor: Color
    let visible: Bool
    @Environment(\.stage) private var stage
    @Environment(\.accessibilityReduceMotion) private var still
    static let size: CGFloat = 36, margin: CGFloat = 12

    /// Stations stand at the left of equal columns, in line with the headline above them.
    static func x(_ index: Int, of count: Int, in width: CGFloat) -> CGFloat {
        width / CGFloat(max(1, count)) * CGFloat(index) + size / 2
    }

    private var fault: Int? { nodes.firstIndex { $0.tone == .bad || $0.tone == .warn } }

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            ForEach(Array(nodes.enumerated()), id: \.offset) { _, node in
                station(node).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(alignment: .top) {
            ZStack {
                Canvas { context, size in draw(context, size) }
                RouteLight(count: nodes.count, stop: fault ?? max(0, nodes.count - 1), beat: beat, color: beatColor,
                           stopColor: .white, active: visible && !still)
            }
            .frame(height: Self.size + 2 * Self.margin).padding(.top, -Self.margin).accessibilityHidden(true)
        }
        .accessibilityElement(children: .contain)
    }

    private func draw(_ context: GraphicsContext, _ size: CGSize) {
        let y = size.height / 2, radius = Self.size / 2
        func x(_ index: Int) -> CGFloat { Self.x(index, of: nodes.count, in: size.width) }
        for index in 1..<max(1, nodes.count) {
            var path = Path()
            path.move(to: CGPoint(x: x(index - 1) + radius + 6, y: y))
            path.addLine(to: CGPoint(x: x(index) - radius - 6, y: y))
            let sound = fault.map { index < $0 } ?? true
            context.stroke(path, with: .color(.white.opacity(sound ? 0.42 : 0.5)),
                           style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: sound ? [] : [1, 6]))
        }
    }

    private func station(_ node: ChainNode) -> some View {
        // A place that is not in order is the only solid one, so the eye goes there first.
        let wrong = node.tone == .bad || node.tone == .warn
        return VStack(alignment: .leading, spacing: 10) {
            Image(systemName: node.symbol).font(.system(size: 14, weight: .semibold))
                .foregroundStyle(wrong ? (stage ?? .unknown).bottom : Color.white)
                .frame(width: Self.size, height: Self.size)
                .background(Circle().fill(Color.white.opacity(wrong ? 1 : 0.15)))
            VStack(alignment: .leading, spacing: 2) {
                Text(node.title).font(.system(size: 13, weight: .semibold)).lineLimit(1).minimumScaleFactor(0.8)
                Text(node.detail).font(.system(size: 12, weight: wrong ? .semibold : .regular)).monospacedDigit()
                    .foregroundStyle(Color.white.opacity(wrong ? 1 : 0.76))
                    .lineLimit(2).minimumScaleFactor(0.85)
            }
            .padding(.trailing, 10)
        }
        .accessibilityElement(children: .combine)
    }
}

/// The light that runs along the route. Core Animation moves it, because a SwiftUI timeline
/// lays out the whole window again for every frame, several times a minute.
struct RouteLight: NSViewRepresentable {
    let count: Int
    let stop: Int
    let beat: Double?
    let color: Color
    let stopColor: Color
    let active: Bool

    func makeNSView(context: Context) -> Surface { Surface() }

    func updateNSView(_ view: Surface, context: Context) {
        guard view.beat != beat else { return }
        view.beat = beat
        guard active, count > 1, stop > 0 else { return }
        // After the layout pass, so the stations have their final places.
        DispatchQueue.main.async { view.run(self) }
    }

    final class Surface: NSView {
        static let travel = 1.5, settle = 0.7
        var beat: Double?

        override init(frame: NSRect) {
            super.init(frame: frame)
            wantsLayer = true
        }
        required init?(coder: NSCoder) { nil }
        override var isFlipped: Bool { true }
        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        /// Share of the way at a share of the time, with a soft start and a soft landing; and its inverse.
        static func way(_ t: Double) -> Double { t < 0.5 ? 2 * t * t : 1 - pow(2 - 2 * t, 2) / 2 }
        static func time(_ way: Double) -> Double { way < 0.5 ? (way / 2).squareRoot() : 1 - (2 * (1 - way)).squareRoot() / 2 }

        func run(_ route: RouteLight) {
            guard let root = layer, bounds.width > 0 else { return }
            root.sublayers?.forEach { $0.removeFromSuperlayer() }
            let y = bounds.height / 2, radius = RouteView.size / 2, width = bounds.width
            func x(_ index: Int) -> CGFloat { RouteView.x(index, of: route.count, in: width) }
            let step = x(1) - x(0), first = x(0), last = x(route.stop)
            var light = NSColor.clear.cgColor, answer = light
            effectiveAppearance.performAsCurrentDrawingAppearance {
                light = NSColor(route.color).cgColor
                answer = NSColor(route.stopColor).cgColor
            }
            func clear(_ alpha: CGFloat) -> CGColor { light.copy(alpha: light.alpha * alpha) ?? light }
            let now = CACurrentMediaTime()
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            CATransaction.setCompletionBlock { [weak self, beat] in
                if self?.beat == beat { self?.layer?.sublayers?.forEach { $0.removeFromSuperlayer() } }
            }

            // The light passes behind the stations: the mask leaves their discs out.
            let track = CALayer(), mask = CAShapeLayer(), gaps = CGMutablePath()
            track.frame = bounds
            gaps.addRect(CGRect(x: first - radius, y: 0, width: last - first + 2 * radius, height: bounds.height))
            for index in 0...route.stop {
                gaps.addEllipse(in: CGRect(x: x(index) - radius, y: y - radius, width: 2 * radius, height: 2 * radius))
            }
            mask.path = gaps
            mask.fillRule = .evenOdd
            track.mask = mask
            let head = CALayer(), tail = CAGradientLayer(), glow = CAGradientLayer()
            head.position = CGPoint(x: first, y: y)
            head.opacity = 0
            tail.frame = CGRect(x: -step * 0.75, y: -1.75, width: step * 0.75, height: 3.5)
            tail.cornerRadius = 1.75
            tail.startPoint = CGPoint(x: 0, y: 0.5)
            tail.endPoint = CGPoint(x: 1, y: 0.5)
            tail.colors = [clear(0), light]
            glow.type = .radial
            glow.frame = CGRect(x: -14, y: -14, width: 28, height: 28)
            glow.startPoint = CGPoint(x: 0.5, y: 0.5)
            glow.endPoint = CGPoint(x: 1, y: 1)
            glow.colors = [clear(0.85), clear(0.35), clear(0)]
            head.addSublayer(tail)
            head.addSublayer(glow)
            track.addSublayer(head)
            root.addSublayer(track)
            let move = CAKeyframeAnimation(keyPath: "position.x")
            move.values = (0...40).map { first + (last - first) * CGFloat(Self.way(Double($0) / 40)) }
            move.calculationMode = .linear
            let show = CABasicAnimation(keyPath: "opacity")
            show.fromValue = 1
            show.toValue = 1
            for animation in [move, show] as [CAAnimation] {
                animation.duration = Self.travel
                head.add(animation, forKey: nil)
            }

            // Each station answers as the light reaches it, the last one in the colour of what it found.
            for index in 0...route.stop {
                let final = index == route.stop
                let color = final ? answer : light
                let circle = CGPath(ellipseIn: CGRect(x: -radius, y: -radius, width: 2 * radius, height: 2 * radius), transform: nil)
                let begin = now + Self.time(Double(index) / Double(route.stop)) * Self.travel
                let length = final ? Self.settle : 0.5
                func pulse(_ shape: CAShapeLayer, from alpha: Float, grow: Bool) {
                    shape.path = circle
                    shape.position = CGPoint(x: x(index), y: y)
                    shape.opacity = 0
                    let fade = CABasicAnimation(keyPath: "opacity")
                    fade.fromValue = alpha
                    fade.toValue = 0
                    let scale = CABasicAnimation(keyPath: "transform.scale")
                    scale.fromValue = 1
                    scale.toValue = grow ? 1.42 : 1
                    for animation in [fade, scale] {
                        animation.beginTime = begin
                        animation.duration = length
                        animation.timingFunction = CAMediaTimingFunction(name: .easeOut)
                        shape.add(animation, forKey: nil)
                    }
                    root.addSublayer(shape)
                }
                let ring = CAShapeLayer(), flash = CAShapeLayer()
                ring.fillColor = nil
                ring.strokeColor = color
                ring.lineWidth = 2
                flash.fillColor = color
                pulse(flash, from: 0.15, grow: false)
                pulse(ring, from: 0.55, grow: true)
            }
            CATransaction.commit()
        }
    }
}

/// The top of the dashboard: what state Claude is in, where it leaves from and every step between.
struct StageView: View {
    @ObservedObject var model: Model

    var body: some View {
        let tone = model.stageTone
        let quick = model.status?.quick_checks?.last
        VStack(alignment: .leading, spacing: 34) {
            HStack(alignment: .top, spacing: 20) {
                VStack(alignment: .leading, spacing: 8) {
                    Text(model.stageTitle).font(.system(size: 40, weight: .bold)).kerning(-1)
                        .lineLimit(1).minimumScaleFactor(0.6).id(model.stageTitle).transition(.opacity)
                        .accessibilityAddTraits(.isHeader)
                    Text(model.plainSummary).font(.system(size: 17, weight: .medium)).foregroundStyle(Color.white.opacity(0.88))
                        .fixedSize(horizontal: false, vertical: true)
                    note.font(.system(size: 13)).foregroundStyle(Color.white.opacity(0.78)).padding(.top, 2)
                }
                .animation(.ngArrive, value: model.stageTitle)
                Spacer(minLength: 0)
                HStack(spacing: 8) {
                    Button("完整自检…") { model.verify() }
                        .buttonStyle(PillButtonStyle())
                        .disabled(model.busy || model.strictConfigured)
                        .help(model.strictConfigured ? "旧版出口限制期间不执行物理网卡探测" : "运行完整自检")
                    PrimaryAction(model: model)
                }
                .fixedSize().padding(.top, 8)
            }
            if model.overall != .stale {
                RouteView(nodes: nodes, beat: quick?.at ?? model.status?.guardInfo?.last_check,
                          beatColor: tone == .ok ? quick?.glow ?? .white : .white, visible: model.windowVisible)
            }
        }
        .foregroundStyle(Color.white)
        .pageColumn().padding(.top, 30).padding(.bottom, 30)
        .environment(\.stage, tone)
        .environment(\.colorScheme, .dark)
        .background(alignment: .topTrailing) {
            MapleLeaf().fill(Color.white.opacity(0.05)).frame(width: 400, height: 400).rotationEffect(.degrees(14))
                .offset(x: 96, y: 6).accessibilityHidden(true)
        }
        .background { StageFill(tone: tone) }
        .clipped()
        // Pulling the page down shows more of the stage, never the paper behind it.
        .background(alignment: .top) { tone.top.frame(height: 700).offset(y: -700) }
    }

    /// The exit address already stands below the headline, so its station says what it means.
    private var nodes: [ChainNode] {
        chainNodes(model.status, overall: model.overall).map { node in
            guard node.symbol == "globe", node.tone == .ok else { return node }
            return ChainNode(symbol: node.symbol, title: node.title, detail: "在白名单里", tone: .ok)
        }
    }

    @ViewBuilder private var note: some View {
        let o = model.status?.displayedExits
        if let wait = model.autoUnlock {
            HStack(spacing: 8) {
                ProgressView(value: Double(wait.clean), total: Double(wait.need)).progressViewStyle(ThinProgress()).frame(width: 90)
                Text(wait.clean > 0 ? "出口查到了，再稳定 \(wait.need - wait.clean) 秒就自动解锁" : "网络恢复后自动解锁，不用你动手").monospacedDigit()
            }
        } else if model.overall == .stale || model.reviewingTimeout || model.checkingContinuity {
            Text(model.headline).fixedSize(horizontal: false, vertical: true)
        } else {
            HStack(spacing: 8) {
                if o?.proxy_down_direct == true {
                    Text("代理已断开")
                } else if let ip = o?.claude_egress {
                    Text(ip).font(.system(size: 15, weight: .semibold)).monospacedDigit().foregroundStyle(Color.white)
                        .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help("Claude 现在的出口 IP：" + ip)
                    CopyButton(text: ip, label: "复制出口 IP")
                    Text(model.exitVerdict.text)
                } else {
                    Text("出口还没查到")
                }
                if let checked = model.status?.guardInfo?.last_check {
                    Text("\(fmtTime(checked).suffix(8)) 检查").monospacedDigit().foregroundStyle(Color.white.opacity(0.7)).padding(.leading, 4)
                }
            }
        }
    }
}

struct ThinProgress: ProgressViewStyle {
    func makeBody(configuration: Configuration) -> some View {
        GeometryReader { geo in
            Capsule().fill(Color.primary.opacity(0.2)).overlay(alignment: .leading) {
                Capsule().fill(Color.primary).frame(width: geo.size.width * (configuration.fractionCompleted ?? 0))
            }
        }
        .frame(height: 4).animation(.linear(duration: 0.9), value: configuration.fractionCompleted)
    }
}

/// The last 24 hours as one line of time. Every stretch where Claude was held off is a mark on it.
struct DayLine: View {
    @ObservedObject var model: Model
    @ViewState private var hovered: String?

    var body: some View {
        let now = Date().timeIntervalSince1970
        let live = model.overall != .stale && model.status?.guardInfo?.lockdown == true
        let spans = model.digest.day(now: now, live: live)
        let shown = spans.first { $0.id == hovered }
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text("最近 24 小时").sectionTitle()
                Group {
                    if let shown { Text(Self.words(shown)).foregroundStyle(Color.primary) }
                    else { Text(model.digest.daySentence(spans, now: now)).foregroundStyle(quietText) }
                }
                .font(.system(size: 13)).monospacedDigit().lineLimit(1)
                Spacer(minLength: 0)
                Button("全部记录") { model.page = .records }.buttonStyle(QuietLinkStyle())
            }
            GeometryReader { geo in
                let width = geo.size.width
                let x = { (at: Double) -> CGFloat in width * CGFloat((at - now + 86_400) / 86_400) }
                ZStack(alignment: .topLeading) {
                    RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.primary.opacity(0.055))
                        .frame(width: width - known(now, x), height: 30).offset(x: known(now, x))
                    ForEach(Self.hours(now), id: \.at) { hour in
                        Rectangle().fill(hour.day ? Color.primary.opacity(0.22) : hairline).frame(width: 1, height: hour.day ? 36 : 30)
                            .offset(x: x(hour.at))
                        if width - x(hour.at) > (hour.day ? 86 : 64) {
                            Text(hour.label).font(.system(size: 11, weight: hour.day ? .semibold : .regular)).monospacedDigit()
                                .foregroundStyle(quietText).fixedSize().offset(x: x(hour.at), y: 38)
                        }
                    }
                    Text("现在").font(.system(size: 11, weight: .semibold)).foregroundStyle(quietText).fixedSize()
                        .frame(width: width, alignment: .trailing).offset(y: 38)
                    ForEach(spans) { span in
                        let long = max(4, x(span.to ?? span.from) - x(span.from))
                        let lit = hovered == span.id
                        Button { model.openStory(span.story) } label: {
                            RoundedRectangle(cornerRadius: min(long / 2, 5), style: .continuous)
                                .fill((span.story.tone == .bad ? Tone.bad.color : Self.held).opacity(hovered == nil || lit ? 1 : 0.4))
                                .frame(width: long, height: 30)
                                .padding(.horizontal, max(0, (14 - long) / 2)).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .offset(x: min(x(span.from), width - long) - max(0, (14 - long) / 2))
                        .onHover { inside in
                            if inside { hovered = span.id } else if hovered == span.id { hovered = nil }
                        }
                        .help("点击查看这条记录").accessibilityLabel(Self.words(span))
                    }
                }
            }
            .frame(height: 54)
            .animation(.ngQuick, value: hovered)
        }
    }

    private static let held = adaptive(0xD27B30, 0xE0934A)

    /// The part before the first record stays empty: nothing is known about it.
    private func known(_ now: Double, _ x: (Double) -> CGFloat) -> CGFloat {
        guard let since = model.digest.since else { return 0 }
        return max(0, x(min(since, now)))
    }

    static func words(_ span: DaySpan) -> String {
        let story = span.story
        let when = clockText(story.start) + (story.end.map { " – " + clockText($0) } ?? (span.to == nil ? "" : " 到现在"))
        return when + "  " + story.title + (span.to.map { " · " + plainDuration($0 - story.start) } ?? "")
    }

    static func hours(_ now: Double) -> [(at: Double, label: String, day: Bool)] {
        let calendar = Calendar.current
        var out = [(at: Double, label: String, day: Bool)]()
        guard var at = calendar.nextDate(after: Date(timeIntervalSince1970: now - 86_400), matching: DateComponents(minute: 0),
                                         matchingPolicy: .nextTime) else { return out }
        while at.timeIntervalSince1970 < now {
            let hour = calendar.component(.hour, from: at)
            if hour % 4 == 0 { out.append((at.timeIntervalSince1970, hour == 0 ? "今天 0:00" : "\(hour):00", hour == 0)) }
            at = at.addingTimeInterval(3600)
        }
        return out
    }
}

struct CopyButton: View {
    let text: String
    let label: String
    @ViewState private var copied = false
    var body: some View {
        Button {
            copyText(text)
            withAnimation(.ngQuick) { copied = true }
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) { withAnimation(.ngQuick) { copied = false } }
        } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc").font(.system(size: 11, weight: .medium))
                .foregroundStyle(copied ? Tone.ok.color : quietText).frame(width: 18, height: 18).contentShape(Rectangle())
        }
        .buttonStyle(.plain).help(copied ? "已复制" : label).accessibilityLabel(copied ? "已复制" : label)
    }
}

/// How many Claude processes run, as the first line of the dashboard's list.
struct ProcessRow: View {
    @ObservedObject var model: Model
    @ViewState private var hovering = false
    var body: some View {
        let sample = model.sample
        Button { model.showProcesses() } label: {
            HStack(spacing: 12) {
                Text(sample.countText).font(.system(size: 26, weight: .bold)).kerning(-0.6).monospacedDigit()
                    .foregroundStyle(sample.count == nil ? quietText : processAccent)
                    .contentTransition(.numericText()).animation(.ngArrive, value: sample.countText)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Claude 进程").font(.system(size: 14, weight: .semibold))
                    Text(sample.cleaning > 0 || sample.isPartial ? sample.caption : sample.desktopLabel)
                        .font(.system(size: 12)).foregroundStyle(quietText).lineLimit(1)
                }
                Spacer(minLength: 12)
                HStack(spacing: 14) {
                    ForEach(ProcessScope.allCases.dropFirst(), id: \.self) { scope in
                        HStack(spacing: 5) {
                            Circle().fill(scope.tint).frame(width: 7, height: 7)
                            Text(scope == .code ? "Code" : (scope == .updater ? "更新" : "桌面")).foregroundStyle(quietText)
                            Text(sample.count == nil ? "—" : "\(sample.matching(scope).count)").fontWeight(.semibold).monospacedDigit()
                        }
                    }
                }
                .font(.system(size: 12)).lineLimit(1).fixedSize()
                TileArrow()
            }
            .padding(.vertical, 14).contentShape(Rectangle()).environment(\.tileHover, hovering)
        }
        .buttonStyle(.plain).onHover { hovering = $0 }
        .help(sample.count == nil ? "暂时没有有效的进程数据" : "采样于 \(sample.stamp)，点击查看全部进程")
        .accessibilityLabel("Claude 相关进程 \(sample.countText)，\(sample.desktopLabel)，查看全部")
    }
}

/// Completed observations only. Nothing here can authorize Claude or clear a lock.
struct QuickHistory: View {
    let checks: [NGQuick]
    @ViewState private var hovered: Double?
    @ViewState private var pinned: Double?
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        let current = checks.first { $0.at == (hovered ?? pinned) } ?? checks.last
        let waves = checks.filter { $0.outcome == "confirmed" || $0.outcome == "reverified" }.count
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text("出口检查").sectionTitle()
                Text(waves > 0 ? "卡了 \(waves) 次，复查都正确" : "最近 \(checks.count) 次").font(.system(size: 13)).monospacedDigit().foregroundStyle(quietText)
                Spacer(minLength: 0)
                if pinned != nil { Button("回到最新") { pinned = nil }.buttonStyle(QuietLinkStyle()) }
            }
            HStack(alignment: .bottom, spacing: 0) {
                ForEach(checks, id: \.at) { check in
                    let lit = current?.at == check.at
                    Button { pinned = pinned == check.at ? nil : check.at } label: {
                        VStack(spacing: 0) {
                            Spacer(minLength: 0)
                            RoundedRectangle(cornerRadius: 3, style: .continuous).fill(check.color.opacity(lit ? 1 : 0.34))
                                .frame(height: 10 + min(1, max(0, CGFloat(check.ms) / 4000)) * 46)
                        }
                        .padding(.trailing, 5).frame(maxWidth: .infinity).frame(height: 58).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).help(check.descriptionText).accessibilityLabel(check.descriptionText)
                    .onHover { inside in
                        if inside { hovered = check.at } else if hovered == check.at { hovered = nil }
                    }
                    .transition(still ? .opacity : .asymmetric(insertion: .scale(scale: 0.05, anchor: .bottom).combined(with: .opacity),
                                                               removal: .opacity))
                }
            }
            .animation(.easeOut(duration: 0.2), value: checks.last?.at)   // short: it plays at every check
            .animation(.ngQuick, value: hovered)
            if let current {
                VStack(alignment: .leading, spacing: 3) {
                    Text(current.plainLabel).font(.system(size: 14, weight: .semibold)).foregroundStyle(current.color)
                    Text("\(String(fmtTime(current.at).suffix(8)))，用了 \(String(format: "%.1f", Double(current.ms) / 1000)) 秒")
                        .font(.system(size: 12)).monospacedDigit().foregroundStyle(quietText)
                }
                .lineLimit(1).help(current.stageDetail ?? current.detail)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }
}

/// The newest protection, told in plain words.
struct LastProtection: View {
    @ObservedObject var model: Model
    @ViewState private var hovering = false
    var body: some View {
        let story = model.digest.blocked.first
        Button {
            if let story { model.openStory(story) } else { model.page = .records }
        } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("上次拦住 Claude").sectionTitle()
                    if let story {
                        Text(relativeDay(story.start) + " " + clockText(story.start)).font(.system(size: 13)).monospacedDigit().foregroundStyle(quietText)
                    }
                    TileArrow()
                }
                if let story {
                    Text(story.title).font(.system(size: 17, weight: .semibold)).padding(.top, 4).fixedSize(horizontal: false, vertical: true)
                    Text(story.why).font(.system(size: 13)).lineSpacing(3).foregroundStyle(quietText).fixedSize(horizontal: false, vertical: true)
                    if let outcome = model.outcome(of: story) {
                        Label(outcome, systemImage: story.end == nil ? "lock" : "checkmark")
                            .font(.system(size: 13, weight: .medium)).monospacedDigit().padding(.top, 2)
                            .foregroundStyle(story.end == nil ? Tone.warn.color : Tone.ok.color)
                    }
                } else {
                    Text(model.digest.since == nil ? "还没有保护记录。" : model.digest.sentence(now: Date().timeIntervalSince1970))
                        .font(.system(size: 13)).foregroundStyle(quietText)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).multilineTextAlignment(.leading)
            .contentShape(Rectangle()).environment(\.tileHover, hovering)
        }
        .buttonStyle(.plain).onHover { hovering = $0 }.help("查看保护记录")
    }
}

/// A plain text button for "see more" places.
struct QuietLinkStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { Face(configuration: configuration) }
    private struct Face: View {
        let configuration: Configuration
        @ViewState private var hovering = false
        var body: some View {
            configuration.label.font(.system(size: 13, weight: .medium))
                .foregroundStyle(hovering ? processAccent : Color.primary.opacity(0.75))
                .underline(hovering, pattern: .solid).contentShape(Rectangle())
                .onHover { hovering = $0 }.opacity(configuration.isPressed ? 0.6 : 1)
                .animation(.ngQuick, value: hovering)
        }
    }
}

struct DetailRow<Content: View>: View {
    let icon: String
    let title: String
    let summary: String
    var summaryTone: Tone = .neutral
    var last = false
    @Binding var expanded: Bool
    @ViewBuilder var content: Content
    @ViewState private var hovering = false
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button { withAnimation(.ngArrive) { expanded.toggle() } } label: {
                HStack(spacing: 12) {
                    Image(systemName: icon).font(.system(size: 14, weight: .medium)).foregroundStyle(hovering ? processAccent : quietText).frame(width: 22)
                    Text(title).font(.system(size: 14, weight: .medium)).lineLimit(1).fixedSize()
                    Spacer(minLength: 12)
                    if summaryTone != .neutral {
                        Image(systemName: summaryTone.symbol).foregroundStyle(summaryTone.color).font(.system(size: 12))
                    }
                    Text(summary).font(.system(size: 13)).foregroundStyle(quietText).lineLimit(1)
                    Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold)).foregroundStyle(quietText)
                        .rotationEffect(.degrees(expanded ? 90 : 0)).frame(width: 12)
                }
                .frame(height: 48).contentShape(Rectangle())
            }
            .buttonStyle(.plain).onHover { hovering = $0 }.animation(.ngQuick, value: hovering)
            .accessibilityValue(expanded ? "已展开" : "已收起")
            if expanded {
                VStack(alignment: .leading, spacing: 8) { content }
                    .padding(.leading, 34).padding(.top, 2).padding(.bottom, 18)
                    .transition(.opacity)
            }
            if !last { Rectangle().fill(hairline).frame(height: 1) }
        }
        .clipped()
    }
}

/// Under the red or amber stage: why Claude was stopped, and what happens next.
struct LockPanel: View {
    @ObservedObject var model: Model
    let cause: LockCause
    var body: some View {
        let g = model.status?.guardInfo
        let causes = PlainCause.live(codes: g?.reason_codes ?? [], texts: g?.reasons ?? [])
        let first = causes.first ?? PlainCause(code: nil, text: nil)
        let also = causes.dropFirst().map(\.short)
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 40) {
                why(first, also, g).frame(minWidth: 300, idealWidth: 300, maxWidth: .infinity, alignment: .leading)
                next(first).frame(minWidth: 300, idealWidth: 300, maxWidth: .infinity, alignment: .leading)
            }
            VStack(alignment: .leading, spacing: 22) { why(first, also, g); next(first) }
        }
        .font(.system(size: 13)).lineSpacing(3)
        .help("后台原文：" + (g?.reasons ?? []).joined(separator: "；"))
    }

    private func why(_ first: PlainCause, _ also: [String], _ g: NGGuard?) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text("为什么拦住 Claude").sectionTitle()
                Text("从 \(fmtTime(g?.since).suffix(8)) 起").monospacedDigit().foregroundStyle(quietText)
            }
            Text(first.why).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            if !also.isEmpty {
                Text("同时还发现：" + also.joined(separator: "、") + "。").fixedSize(horizontal: false, vertical: true)
            }
            if let background = first.background {
                Text(background).foregroundStyle(quietText).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func next(_ first: PlainCause) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text("接下来会怎样").sectionTitle()
                Spacer(minLength: 0)
                Button("查看记录") { model.page = .records }.buttonStyle(QuietLinkStyle())
            }
            Text(model.resolution).fixedSize(horizontal: false, vertical: true)
            if model.exitIsolation {
                Text("隔离期间先别打开 Claude，打开了也会被关掉。").fixedSize(horizontal: false, vertical: true)
            }
            Text(first.advice).foregroundStyle(quietText).fixedSize(horizontal: false, vertical: true)
        }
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
        ChainNode(symbol: "laptopcomputer", title: "本机", detail: "这台 Mac", tone: .ok),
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

struct ProcessesView: View {
    @ObservedObject var model: Model

    var body: some View {
        let sample = model.sample
        let rows = sample.matching(model.processScope, query: model.processQuery)
        let filtered = model.processScope != .all || !model.processQuery.isEmpty
        PageScroll {
            PageHeader(title: "进程明细", detail: sample.count == nil ? sample.caption
                       : "\(sample.desktopLabel) · \(sample.stamp) 采样 · \(cleanupSummary(model.status?.claude?.policy))") {
                Text(sample.countText).font(.system(size: 40, weight: .bold)).kerning(-1.2).monospacedDigit()
                    .foregroundStyle(sample.count == nil ? quietText : processAccent)
                    .contentTransition(.numericText()).animation(.ngArrive, value: sample.countText)
                    .accessibilityLabel("共 \(sample.countText) 个进程")
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) { scopes(sample); Spacer(minLength: 8); search.frame(width: 200) }
                VStack(alignment: .leading, spacing: 10) { scopes(sample); search }
            }
            if sample.isPartial || sample.cleaning > 0 {
                Text(sample.caption).font(.system(size: 13)).foregroundStyle(processAccent)
            }
            VStack(alignment: .leading, spacing: 0) {
                ProcessList(sample: sample, rows: rows, filtered: filtered)
            }
            .padding(.horizontal, 14).padding(.vertical, 5).card()
            .animation(.ngArrive, value: rows.map(\.pidText))
            if let last = model.status?.claude?.last_cleanup {
                let failed = last.failed ?? []
                Panel {
                    HStack {
                        Text("上次清理").font(.system(size: 14, weight: .semibold))
                        Text(fmtTime(last.at)).font(.system(size: 12)).monospacedDigit().foregroundStyle(quietText)
                        Spacer()
                        Button("保护记录") { model.page = .records }.buttonStyle(.link)
                    }
                    Text("已结束 \((last.cleaned ?? []).count) 个" + (failed.isEmpty ? "" : "，\(failed.count) 个未能结束 · " + summarizeNames(failed)))
                        .font(.system(size: 13)).foregroundStyle(failed.isEmpty ? quietText : Tone.warn.color)
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                }
            }
        }
    }

    private func scopes(_ sample: ProcessSample) -> some View {
        SlidingPills(choices: ProcessScope.allCases.map { scope in
            (scope.rawValue, scope.rawValue, sample.count == nil ? nil : sample.matching(scope).count)
        }, selection: Binding(get: { model.processScope.rawValue }, set: { model.processScope = ProcessScope(rawValue: $0) ?? .all }))
    }

    private var search: some View { SearchField(prompt: "搜索名称或 PID", text: $model.processQuery) }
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
        if let s = model.status, s.sessionHold == true, s.phase == "isolated", model.overall != .stale {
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
            .padding(14).frame(maxWidth: .infinity, alignment: .leading).card(tint: Tone.warn.color)
        }
    }
}

struct OverviewView: View {
    @ObservedObject var model: Model
    @AppStorage("ov.review") private var openReview = false
    @AppStorage("ov.exit") private var openExit = false
    @AppStorage("ov.rules") private var openRules = false
    @AppStorage("ov.cg") private var openCG = false

    var body: some View {
        let s = model.status
        let attention = model.overall == .stale ? [] : attentionItems(s)
        // A mismatch or a legacy restriction needs the full card. A reference-only result is one quiet row.
        let reviewFirst = model.strictConfigured || model.egressReview.code == .mismatch

        ScrollView {
            VStack(spacing: 0) {
                StageView(model: model)
                VStack(alignment: .leading, spacing: 0) {
                    if model.overall != .stale, let cause = model.lockCause {
                        LockPanel(model: model, cause: cause).padding(.vertical, 24)
                        rule
                    }
                    notices(attention, reviewFirst)
                    DayLine(model: model).padding(.top, 24).padding(.bottom, 22)
                    rule
                    if model.overall == .stale {
                        HStack(spacing: 12) {
                            Text("现在没法确认 Claude 的出口和保护状态，正在等后台返回新结果。").fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 0)
                            if let last = s?.updatedAt { Text("上次收到 \(fmtTime(last))").monospacedDigit().foregroundStyle(quietText).fixedSize() }
                        }
                        .font(.system(size: 13)).padding(.vertical, 22)
                    } else {
                        checksAndLast
                        rule
                        ProcessRow(model: model)
                        rule
                        details(reviewFirst)
                    }
                    footer
                }
                .pageColumn()
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) { Color.clear.frame(height: NavBar.height) }
    }

    private var rule: some View { Rectangle().fill(hairline).frame(height: 1) }

    @ViewBuilder private var checksAndLast: some View {
        let checks = Array((model.status?.quick_checks ?? []).suffix(12))
        if checks.isEmpty {
            LastProtection(model: model).padding(.vertical, 24)
        } else {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 32) {
                    LastProtection(model: model).frame(minWidth: 320, idealWidth: 320, maxWidth: .infinity)
                    Rectangle().fill(hairline).frame(width: 1)
                    QuickHistory(checks: checks).frame(width: 300)
                }
                .fixedSize(horizontal: false, vertical: true).padding(.vertical, 24)
                VStack(alignment: .leading, spacing: 0) {
                    LastProtection(model: model).padding(.vertical, 22)
                    rule
                    QuickHistory(checks: checks).padding(.vertical, 22)
                }
            }
        }
    }

    /// What needs the user's eyes stands right under the stage.
    @ViewBuilder private func notices(_ attention: [String], _ reviewFirst: Bool) -> some View {
        let clock = clockWarning(at: Date().timeIntervalSince1970)
        let held = model.overall != .stale && model.status?.sessionHold == true && model.status?.phase == "isolated"
        if clock != nil || model.powerNotice != nil || held || !attention.isEmpty || reviewFirst {
            VStack(spacing: 12) {
                if let clock { notice(clock, "clock.badge.exclamationmark", Tone.warn.color) }
                if let power = model.powerNotice {
                    notice(power.title + "。" + power.detail, "battery.25", power == .critical ? Tone.bad.color : Tone.warn.color)
                }
                RecoveryCard(model: model)
                if !attention.isEmpty { attentionCard(attention) }
                if reviewFirst { EgressReviewCard(model: model) }
            }
            .padding(.top, 20)
        }
    }

    private func notice(_ text: String, _ symbol: String, _ color: Color) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: symbol).foregroundStyle(color).accessibilityHidden(true)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.system(size: 13)).padding(14).frame(maxWidth: .infinity, alignment: .leading).card(tint: color)
    }

    private func attentionCard(_ attention: [String]) -> some View {
        let s = model.status
        let tint = model.overall == .bad ? Tone.bad.color : Tone.warn.color
        let onlyDNS = attention == [s?.directSummary.text ?? ""] && (model.partialCoverage != nil || model.reviewingDNS)
        return HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 15)).foregroundStyle(tint).frame(width: 22)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text(onlyDNS ? "主站域名复查" : (model.lockCause == nil ? "需要处理" : "当前检查详情")).font(.system(size: 14, weight: .semibold))
                ForEach(attention, id: \.self) { item in
                    Text(item).font(.system(size: 13)).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(16).card(tint: tint)
    }

    private var footer: some View {
        HStack(spacing: 6) {
            LeafTrio(size: 11)
            Text("枫叶AI 出品")
            Spacer(minLength: 0)
            if let status = model.status { Text(status.versionLabel).help("后台版本 " + status.versionLabel) }
        }
        .font(.system(size: 12)).foregroundStyle(quietText).padding(.top, 20).padding(.bottom, 26)
    }

    private func details(_ reviewShown: Bool) -> some View {
        let s = model.status
        let g = s?.guardInfo
        let o = s?.observations
        let i = s?.integrity
        let cg = o?.claudeguard
        let proxyName = o?.flclash?.client ?? (o?.flclash?.ambiguous == true ? "代理" : "FlClash")
        let direct = s?.proxyDown == "direct"
        let proxyOff = o?.proxy_down_direct == true
        let proxyOK = s?.proxyVerified == true
        let rulesOK = s?.rulesVerified == true
        let cgStatus = claudeGuardStatus(s)
        let isolated = s?.claudeBlock == true
        let usesGuard = s?.requireClaudeguard != false
        let review = model.egressReview
        return VStack(alignment: .leading, spacing: 0) {
            DetailRow(icon: "arrow.left.arrow.right", title: "\(proxyName) 连接",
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
            DetailRow(icon: "lock.shield", title: "断网保护",
                      summary: s?.wantedKillswitch == true ? "\(plain(i?.rule_count)) 条规则 · \(direct ? "代理断开时允许直连" : "代理断开时整机断网")" : "未开启",
                      summaryTone: s?.wantedKillswitch == true ? (rulesOK ? .ok : .bad) : .warn,
                      last: reviewShown && !usesGuard, expanded: $openRules) {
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
            if usesGuard {
                DetailRow(icon: "checkmark.seal", title: "ClaudeGuard", summary: cgStatus.text, summaryTone: cgStatus.tone,
                          last: reviewShown, expanded: $openCG) {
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
            if !reviewShown {
                // Reference only: it never authorizes Claude, and it says so in its own words.
                DetailRow(icon: "globe", title: "整机出口预检", summary: "仅供查看 · " + review.headline,
                          summaryTone: review.code == .unconfirmed || review.code == .isolated ? review.tone : .neutral,
                          last: true, expanded: $openReview) {
                    Text(review.detail).fixedSize(horizontal: false, vertical: true)
                    Text(review.nextStep).foregroundStyle(quietText).fixedSize(horizontal: false, vertical: true)
                    if let target = s?.strict?.target, !target.isEmpty { Line(label: "指定出口", value: target) }
                    if review.code == .observed { Line(label: "抽查时间", value: String(fmtTime(o?.checked_at).suffix(8))) }
                }
            }
        }
        .font(.system(size: 13))
    }

    /// Only what needs the user's eyes; empty when everything is fine. The lock explanation already names its reasons.
    func attentionItems(_ s: NGStatus?) -> [String] {
        guard let s = s else { return [] }
        var out: [String] = []
        if let error = s.guardInfo?.check_error { out.append(error) }
        if s.guardInfo?.lockdown == true {
            let locked = s.guardInfo?.reasons ?? []
            let findings = (s.guardInfo?.last_findings ?? []).filter { !locked.contains($0) }
            out += findings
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
    static let filterKey = "records.view"
    static let filters: [(tag: String, title: String)] = [
        ("important", "重要"), ("blocked", "拦住 Claude"), ("blip", "小卡顿"), ("change", "你的操作"), ("all", "全部"),
    ]
    static func keep(_ story: RecordStory, _ filter: String) -> Bool {
        switch filter {
        case "important": return story.kind != .blip
        case "blocked": return story.kind == .blocked && story.cause?.kind != .user   // those are under 你的操作
        case "blip": return story.kind == .blip
        case "change": return story.kind == .change || story.cause?.kind == .user
        default: return true
        }
    }
    static func counts(_ stories: [RecordStory]) -> [String: Int] {
        Dictionary(uniqueKeysWithValues: filters.map { item in (item.tag, stories.filter { keep($0, item.tag) }.count) })
    }

    @ObservedObject var model: Model
    @AppStorage(RecordsView.filterKey) private var filter = "important"
    @ViewState private var query = ""
    @ViewState private var expanded = Set<String>()

    private struct Day: Identifiable { let day: Date; var stories: [RecordStory]; var id: Date { day } }

    var body: some View {
        let word = query.trimmingCharacters(in: .whitespacesAndNewlines)
        // A search covers every kind of record, whichever filter is selected.
        let stories = model.stories.filter { word.isEmpty ? Self.keep($0, filter) : $0.matches(word) }
        let counts = Self.counts(model.stories)
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0, pinnedViews: [.sectionHeaders]) {
                    PageHeader(title: "保护记录", detail: model.digest.sentence(now: Date().timeIntervalSince1970)) {
                        WeekStrip(week: model.digest.week(now: Date().timeIntervalSince1970)).frame(width: 220, height: 70)
                    }
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 10) { pills(counts); Spacer(minLength: 8); tools }
                        VStack(alignment: .leading, spacing: 10) { pills(counts); tools }
                    }
                    .padding(.top, 10).padding(.bottom, 6)
                    if stories.isEmpty {
                        VStack(spacing: 8) {
                            Text(word.isEmpty ? "这一类还没有记录" : "没有找到“\(word)”").font(.system(size: 15, weight: .semibold))
                            Text(word.isEmpty ? "有新的情况会自动出现在这里。" : "换个说法试试，也可以搜原始日志里的词或 IP。")
                                .font(.system(size: 13)).foregroundStyle(quietText)
                            if !word.isEmpty { Button("清除搜索") { query = "" }.buttonStyle(PillButtonStyle()).padding(.top, 4) }
                        }
                        .frame(maxWidth: .infinity).padding(.vertical, 70)
                    }
                    ForEach(days(stories)) { group in
                        Section {
                            ForEach(group.stories) { story in
                                StoryRow(story: story, outcome: model.outcome(of: story), expanded: expanded.contains(story.id),
                                         last: story.id == group.stories.last?.id) {
                                    withAnimation(.ngArrive) {
                                        if expanded.remove(story.id) == nil { expanded.insert(story.id) }
                                    }
                                }
                                .id(story.id)
                            }
                        } header: {
                            let times = group.stories.filter { $0.kind == .blocked && $0.cause?.kind != .user }.count
                            HStack(alignment: .firstTextBaseline, spacing: 10) {
                                Text(dayTitle(group.day)).font(.system(size: 17, weight: .bold))
                                if times > 0 { Text("拦住 Claude \(times) 次").font(.system(size: 13)).foregroundStyle(quietText) }
                            }
                            .padding(.top, 18).padding(.bottom, 12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(pageFill)
                            .accessibilityElement(children: .combine).accessibilityAddTraits(.isHeader)
                        }
                    }
                }
                .pageColumn().padding(.top, 30).padding(.bottom, 34)
            }
            .safeAreaInset(edge: .top, spacing: 0) { Color.clear.frame(height: NavBar.height) }
            .onAppear { focus(proxy) }
            .onChange(of: model.focusedStory) { _ in focus(proxy) }
        }
    }

    private func focus(_ proxy: ScrollViewProxy) {
        guard let id = model.focusedStory, let story = model.stories.first(where: { $0.id == id }) else { return }
        query = ""
        if !Self.keep(story, filter) { filter = "important" }
        expanded.insert(id)
        DispatchQueue.main.async {
            withAnimation(.ngArrive) { proxy.scrollTo(id, anchor: .center) }
            model.focusedStory = nil
        }
    }

    private func pills(_ counts: [String: Int]) -> some View {
        SlidingPills(choices: Self.filters.map { ($0.tag, $0.title, counts[$0.tag]) }, selection: $filter)
            .opacity(query.isEmpty ? 1 : 0.45)
    }

    private var tools: some View {
        HStack(spacing: 6) {
            SearchField(prompt: "搜索", text: $query).frame(minWidth: 120, maxWidth: 190)
            Button { NSWorkspace.shared.open(URL(fileURLWithPath: ngRoot + "/netguard.log")) } label: { Image(systemName: "doc.text") }
                .buttonStyle(ToolButtonStyle()).help("打开原始日志").accessibilityLabel("打开原始日志")
        }
    }

    private func days(_ stories: [RecordStory]) -> [Day] {
        var out = [Day]()
        for story in stories {
            let day = Calendar.current.startOfDay(for: Date(timeIntervalSince1970: story.kind == .blip ? story.end ?? story.start : story.start))
            if out.last?.day == day { out[out.count - 1].stories.append(story) } else { out.append(Day(day: day, stories: [story])) }
        }
        return out
    }
}

struct SearchField: View {
    let prompt: String
    @Binding var text: String
    @FocusState private var focused: Bool
    var body: some View {
        HStack(spacing: 6) {
            Button { focused = true } label: { Image(systemName: "magnifyingglass").font(.system(size: 11, weight: .medium)) }
                .buttonStyle(.plain).foregroundStyle(quietText).keyboardShortcut("f").accessibilityLabel(prompt)
            TextField(prompt, text: $text).textFieldStyle(.plain).font(.system(size: 12)).focused($focused)
            if !text.isEmpty {
                Button { text = "" } label: { Image(systemName: "xmark.circle.fill").font(.system(size: 11)) }
                    .buttonStyle(.plain).foregroundStyle(quietText).accessibilityLabel("清除搜索")
            }
        }
        .padding(.horizontal, 10).frame(height: 30)
        .background(Capsule().fill(panelFill))
        .overlay(Capsule().strokeBorder(focused ? processAccent : Color.primary.opacity(0.09), lineWidth: focused ? 1.5 : 1))
        .animation(.ngQuick, value: focused)
    }
}

/// One event on the day's line: when, what happened and why at first sight; the rest on request.
struct StoryRow: View {
    let story: RecordStory
    let outcome: String?
    let expanded: Bool
    let last: Bool
    let toggle: () -> Void
    @ViewState private var hovering = false
    @ViewState private var showRaw = false

    var body: some View {
        let tint = story.tone == .neutral ? quietText : story.tone.color
        HStack(alignment: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 1) {
                Text(clockText(story.start)).font(.system(size: 13, weight: .semibold)).foregroundStyle(Color.primary.opacity(0.85))
                if story.kind == .blip, let end = story.end { Text("到 " + clockText(end)).font(.system(size: 11)).foregroundStyle(quietText) }
            }
            .monospacedDigit().fixedSize().frame(width: 46, alignment: .leading).padding(.top, 5)
            VStack(spacing: 5) {
                Image(systemName: story.icon).font(.system(size: 12, weight: .semibold)).foregroundStyle(tint)
                    .frame(width: 28, height: 28).background(Circle().fill(tint.opacity(hovering || expanded ? 0.2 : 0.11)))
                Rectangle().fill(hairline).frame(width: 1).frame(maxHeight: .infinity).opacity(last ? 0 : 1)
            }
            .frame(width: 52).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Button(action: toggle) {
                    HStack(alignment: .top, spacing: 12) {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(story.title).font(.system(size: 15, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
                            Text(story.why).font(.system(size: 13)).lineSpacing(3).foregroundStyle(Color.primary.opacity(0.72))
                                .fixedSize(horizontal: false, vertical: true)
                            if !story.also.isEmpty {
                                Text("同时还发现：" + story.also.joined(separator: "、") + "。").font(.system(size: 13))
                                    .foregroundStyle(Color.primary.opacity(0.72)).fixedSize(horizontal: false, vertical: true)
                            }
                            if let outcome {
                                Label(outcome, systemImage: story.kind == .blocked && story.end == nil ? "lock" : "checkmark")
                                    .font(.system(size: 12, weight: .medium)).monospacedDigit().padding(.top, 1)
                                    .foregroundStyle(story.kind == .blocked && story.end == nil ? Tone.warn.color : Tone.ok.color)
                            }
                        }
                        .multilineTextAlignment(.leading).frame(maxWidth: 620, alignment: .leading)
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.down").font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(hovering ? processAccent : quietText).rotationEffect(.degrees(expanded ? 180 : 0)).padding(.top, 5)
                    }
                    .padding(.top, 4).contentShape(Rectangle())
                }
                .buttonStyle(.plain).onHover { hovering = $0 }
                .accessibilityValue(expanded ? "已展开" : "已收起")
                if expanded {
                    VStack(alignment: .leading, spacing: 14) {
                        if let background = story.cause?.background { block("为什么要这么谨慎", [background]) }
                        if !story.did.isEmpty { block("NetGuard 做了什么", story.did) }
                        if let advice = story.advice, !advice.isEmpty { block("你要做什么", [advice]) }
                        raw
                    }
                    .frame(maxWidth: 620, alignment: .leading).padding(.top, 14)
                    .transition(.opacity)
                }
            }
            .padding(.bottom, 24)
        }
        .fixedSize(horizontal: false, vertical: true)
        .clipped()
        .animation(.ngQuick, value: hovering)
    }

    private func block(_ title: String, _ lines: [String]) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.system(size: 12, weight: .semibold))
            ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                Text(line).font(.system(size: 13)).lineSpacing(2).foregroundStyle(Color.primary.opacity(0.72))
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
        }
    }

    // The original wording stays available for troubleshooting.
    private var raw: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button { withAnimation(.ngArrive) { showRaw.toggle() } } label: {
                HStack(spacing: 5) {
                    Text("原始日志 · \(story.raw.count) 条")
                    Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold)).rotationEffect(.degrees(showRaw ? 90 : 0))
                }
                .font(.system(size: 12)).foregroundStyle(quietText).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if showRaw {
                VStack(alignment: .leading, spacing: 7) {
                    ForEach(Array(story.raw.prefix(60).enumerated()), id: \.offset) { _, event in
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Text(fmtTime(event.ts).suffix(8)).monospacedDigit().foregroundStyle(quietText)
                            VStack(alignment: .leading, spacing: 2) {
                                Text([eventNames[event.type ?? ""] ?? event.type, event.detail?.incident.map { "保护 #\($0)" }, event.summary]
                                    .compactMap { $0 }.joined(separator: " · "))
                                ForEach(Array((event.reasons ?? []).enumerated()), id: \.offset) { _, reason in
                                    Text([reason.code, reason.text, reason.level.map { $0 + "风险" }].compactMap { $0 }.joined(separator: " · "))
                                        .foregroundStyle(quietText)
                                }
                            }
                            .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if story.raw.count > 60 { Text("其余 \(story.raw.count - 60) 条请在原始日志里查看。").foregroundStyle(quietText) }
                }
                .font(.system(size: 11)).textSelection(.enabled)
                .padding(12).frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.035)))
                .transition(.opacity)
            }
        }
    }
}

// MARK: Maintenance

struct SettingsGroup<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.system(size: 17, weight: .bold)).accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 0) { content }
                .buttonStyle(PillButtonStyle(compact: true))
                .padding(.horizontal, 16).padding(.vertical, 4)
                .card()
        }
        .padding(.top, 6)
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
                    Text(title).font(.system(size: 13, weight: .medium))
                    if !detail.isEmpty {
                        Text(detail).font(.system(size: 12)).lineSpacing(1.5).foregroundStyle(quietText).fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 12)
                control
            }
            .padding(.vertical, 10)
            if !last { Rectangle().fill(hairline).frame(height: 1) }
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
        PageScroll {
                PageHeader(title: "出口白名单", detail: "Claude 只应该从这些 IP 联网。查到别的 IP，NetGuard 会立刻把它拦下来。") { EmptyView() }
                Panel(padding: 18) {
                    Text("Claude 现在的出口").sectionTitle()
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text(current?.claude_egress ?? "还没查到").font(.system(size: 28, weight: .bold)).kerning(-0.5).monospacedDigit()
                            .lineLimit(1).minimumScaleFactor(0.5).textSelection(.enabled)
                        if let ip = current?.claude_egress { CopyButton(text: ip, label: "复制出口 IP") }
                        Spacer(minLength: 0)
                        Text(model.exitVerdict.text).font(.system(size: 13, weight: .semibold)).foregroundStyle(model.exitVerdict.tone.color)
                    }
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

                Panel(padding: 18) {
                    HStack {
                        Text("已保存的出口").sectionTitle()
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
                                      color: inUse ? Tone.ok.color : quietText, size: 30)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(address).font(.system(size: 14, weight: .semibold)).monospacedDigit().textSelection(.enabled)
                                Text(!matches.isEmpty ? "检测匹配 · " + matches : (address.contains("/") ? "网段" : "单个出口"))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            if inUse { Chip(text: "当前出口", tone: .ok) }
                            Spacer(minLength: 0)
                            CopyButton(text: address, label: "复制 \(address)")
                            Button("删除…") {
                                if confirm("从白名单删除 \(address)？", "如果当前使用这个出口，删除后 NetGuard 会触发保护。断网保护开启时不能删除最后一项。") {
                                    model.admin(["whitelist", "remove", address])
                                }
                            }
                        }.padding(.vertical, 4)
                    }
                }

                Panel(padding: 18) {
                    Text("添加新的出口").sectionTitle()
                    if model.reviewingDNS {
                        Label(model.summaryTitle + "。主站解析待复核。", systemImage: "clock")
                            .font(.callout).foregroundStyle(Tone.warn.color)
                    } else if let coverage = model.partialCoverage {
                        Label("出口已匹配白名单，主站域名已核验 \(coverage)，无需重复添加。", systemImage: "clock")
                            .font(.callout).foregroundStyle(Tone.warn.color)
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
        }
        .buttonStyle(PillButtonStyle(compact: true))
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
        ScrollViewReader { proxy in
            PageScroll {
                PageHeader(title: "维护设置", detail: "保护策略、检查工具和 NetGuard 自己的更新。") { EmptyView() }
                if model.strictConfigured { EgressReviewCard(model: model) }
                SettingsGroup(title: "保护") {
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
                        .labelsHidden().pickerStyle(.segmented).fixedSize()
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
                        .labelsHidden().pickerStyle(.segmented).fixedSize()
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
                .id("保护")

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
                .id("检查")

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
                                Image(systemName: "exclamationmark.triangle").foregroundStyle(Tone.warn.color)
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
                .id("维护工具")

                SettingsGroup(title: "外观") {
                    SettingRow(title: "界面外观", detail: "仅应用于 NetGuard") {
                        Picker("", selection: $appearance) {
                            ForEach(appearanceChoices, id: \.0) { choice in
                                Text(choice.1).tag(choice.0)
                            }
                        }
                        .labelsHidden().pickerStyle(.segmented).fixedSize()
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
            }
            .onAppear { reveal(proxy) }
            .onChange(of: model.settingsGroup) { _ in reveal(proxy) }
        }
        .disabled(model.busy)
    }

    private func reveal(_ proxy: ScrollViewProxy) {
        guard let group = model.settingsGroup else { return }
        DispatchQueue.main.async {
            withAnimation(.ngArrive) { proxy.scrollTo(group, anchor: .top) }
            model.settingsGroup = nil
        }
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
    @StateObject private var menu: NavMenu
    @ViewState private var showWizard = false
    @Environment(\.accessibilityReduceMotion) private var still

    init(model: Model, menu: NavMenu = NavMenu()) {
        self.model = model
        _menu = StateObject(wrappedValue: menu)
    }

    var body: some View {
        let covered = menu.open != nil
        let onStage = model.page == .overview && !covered
        ZStack(alignment: .top) {
            pageFill
            page.id(model.page)
                .transition(.asymmetric(insertion: .opacity.combined(with: .offset(y: still ? 0 : 10)), removal: .opacity))
                .blur(radius: covered ? 12 : 0)
                .allowsHitTesting(!covered).accessibilityHidden(covered)
            Color.black.opacity(covered ? 0.14 : 0).allowsHitTesting(covered).onTapGesture { menu.close() }
                .accessibilityHidden(true)
            VStack(spacing: 0) {
                NavBar(model: model, menu: menu, onStage: onStage)
                NavCurtain(model: model, menu: menu, showWizard: $showWizard)
                Rectangle().fill(Color.primary.opacity(onStage ? 0 : 0.07)).frame(height: 1)
            }
            .background {
                // On the dashboard the bar is the top of the stage, so the state stays in sight while scrolling.
                ZStack {
                    navFill
                    model.stageTone.top.opacity(onStage ? 1 : 0)
                }
                .animation(.easeOut(duration: 0.35), value: model.stageTone)
            }
            .shadow(color: .black.opacity(covered ? 0.10 : 0), radius: 24, y: 12)
        }
        .animation(.ngArrive, value: model.page)
        .animation(.ngQuick, value: onStage)
        .animation(covered ? .ngArrive : .ngLeave, value: covered)
        // Nobody sees a covered or minimised window, so it only takes the new values.
        .transaction { if !model.windowVisible { $0.animation = nil; $0.disablesAnimations = true } }
        .tint(processAccent)
        .ignoresSafeArea(.container, edges: .top)
        .frame(minWidth: 660, minHeight: 460)
        .sheet(isPresented: $showWizard) { RealIpWizard(model: model, isPresented: $showWizard) }
        .sheet(item: $model.verification) { VerificationView(result: $0) }
    }

    @ViewBuilder private var page: some View {
        switch model.page {
        case .overview: OverviewView(model: model)
        case .processes: ProcessesView(model: model)
        case .records: RecordsView(model: model)
        case .whitelist: WhitelistView(model: model)
        case .maintenance: MaintenanceView(model: model, showWizard: $showWizard)
        }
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
                Text("Claude 进程").font(.system(size: 12, weight: .semibold))
                Spacer()
                Label(model.badge, systemImage: model.indicator.symbol)
                    .font(.caption.weight(.semibold)).foregroundStyle(model.displayColor)
            }
            HStack(alignment: .lastTextBaseline, spacing: 12) {
                Text(sample.countText).font(.system(size: 36, weight: .bold)).kerning(-1)
                    .monospacedDigit().foregroundStyle(sample.count == nil ? Color.secondary : processAccent)
                    .lineLimit(1).minimumScaleFactor(0.55).frame(minWidth: 32, alignment: .leading)
                VStack(alignment: .leading, spacing: 2) {
                    Text(sample.desktopLabel).font(.system(size: 13, weight: .semibold))
                    Text(sample.count == nil ? "进程数待确认" : "采样 \(sample.stamp)")
                        .font(.system(.caption, design: .monospaced)).foregroundStyle(quietText)
                }
                .padding(.bottom, 2)
                Spacer(minLength: 0)
                BrandMark(size: 22)
            }.frame(height: 38)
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
                Text(model.plainSummary).font(.callout.weight(.semibold)).lineLimit(1)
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
            Text(model.autoUnlock != nil ? "网络恢复后会自动解锁，不用你动手。\n解锁后请手动重开 Claude。"
                 : "桌面版和 Code 将退出，网页版仅隔离网络。\n核验通过并解除隔离后请手动重开。")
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
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        HStack(spacing: 0) {
            reading(model.sample)
            grip
        }
        .frame(width: 232, height: 70)
        .background(panelFill, in: shape)
        .overlay(shape.strokeBorder(Color.primary.opacity(0.09)))
    }

    private func reading(_ sample: ProcessSample) -> some View {
        let spoken = sample.count == nil ? sample.desktopLabel : "\(sample.countText) 个进程，\(sample.desktopLabel)"
        return Button(action: showProcesses) {
            HStack(spacing: 11) {
                Text(sample.countText)
                    .font(.system(size: 34, weight: .bold)).kerning(-1).monospacedDigit()
                    .foregroundStyle(sample.count == nil ? quietText : processAccent)
                    .contentTransition(.numericText()).animation(.ngArrive, value: sample.countText)
                    .lineLimit(1).minimumScaleFactor(0.45).frame(minWidth: 24, maxWidth: 58, alignment: .leading)
                VStack(alignment: .leading, spacing: 3) {
                    Text(sample.cleaning > 0 ? "正在清理 \(sample.cleaning) 个" : sample.desktopLabel)
                        .font(.system(size: 13, weight: .semibold))
                    HStack(spacing: 5) {
                        Circle().fill(model.displayColor).frame(width: 7, height: 7)
                        Text(model.badge).font(.system(size: 11, weight: .medium)).foregroundStyle(model.displayColor)
                    }
                }
                .lineLimit(1).minimumScaleFactor(0.8)
                Spacer(minLength: 0)
            }
            .padding(.leading, 15).frame(maxWidth: .infinity, maxHeight: .infinity)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).accessibilityLabel("查看 Claude 进程")
        .accessibilityValue(spoken + "，" + model.badge)
        .help((sample.isStale ? "上次采样 " : "采样 ") + sample.stamp + "，点击查看进程明细")
    }

    private var grip: some View {
        VStack(spacing: 0) {
            Button(action: close) {
                Image(systemName: "xmark").font(.system(size: 9, weight: .bold)).foregroundStyle(quietText)
                    .frame(width: 30, height: 26).contentShape(Rectangle())
            }
            .buttonStyle(.plain).accessibilityLabel("关闭监视窗").help("关闭监视窗")
            // Six dots are the usual sign for "drag here"; the rest of the panel is a button.
            VStack(spacing: 3) {
                ForEach(0..<3, id: \.self) { _ in
                    HStack(spacing: 3) { ForEach(0..<2, id: \.self) { _ in Circle().frame(width: 2.5, height: 2.5) } }
                }
            }
            .foregroundStyle(quietText.opacity(0.6)).frame(width: 30).frame(maxHeight: .infinity)
            .overlay(MonitorGrip().accessibilityHidden(true)).help("拖动以移动监视窗")
        }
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
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate, NSWindowDelegate {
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
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 940, height: 700),
                             styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                             backing: .buffered, defer: false)
            w.title = "NetGuard 工作台"
            w.titleVisibility = .hidden
            w.titlebarAppearsTransparent = true
            w.isMovableByWindowBackground = true
            w.isReleasedWhenClosed = false
            w.contentMinSize = NSSize(width: 660, height: 460)
            // An empty compact toolbar centres the window buttons in the navigation bar.
            let bar = NSToolbar()
            bar.showsBaselineSeparator = false
            w.toolbar = bar
            w.toolbarStyle = .unifiedCompact
            w.delegate = self
            w.contentView = NSHostingView(rootView: WorkbenchView(model: model))
            w.center()
            window = w
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    func windowDidChangeOcclusionState(_ notification: Notification) {
        let visible = window?.occlusionState.contains(.visible) == true
        if model.windowVisible != visible { model.windowVisible = visible }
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
