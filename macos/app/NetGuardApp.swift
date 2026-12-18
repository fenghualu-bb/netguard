// NetGuard for macOS — menu bar icon and workbench window.
// Built on the user's Mac by install.sh:  xcrun swiftc -O -swift-version 5 -parse-as-library NetGuardApp.swift
// The app runs as the normal user and only READS /Library/NetGuard/status.json and events.jsonl.
// Every change goes through /Library/NetGuard/bin/netguard behind the macOS administrator prompt
// (the equivalent of UAC on Windows).

import AppKit
import SwiftUI

// Keep the property wrapper on SDKs where @State also names a macro
// whose compiler plugin ships with Xcode but not Command Line Tools.
private typealias ViewState<Value> = SwiftUI.State<Value>

let ngRoot = "/Library/NetGuard"
let ngCLI = "/Library/NetGuard/bin/netguard"
let recoverCommand = "/Applications/NetGuard 紧急恢复.command"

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

    var summary: (text: String, tone: Tone) {
        if let ips = moved, !ips.isEmpty {
            return ("发现官方网段外的主站地址 " + ips.joined(separator: "、"), .bad)
        }
        guard primaryVerified else { return ("claude.ai 的地址尚未完整核验", .warn) }
        guard let done = main_complete, let count = main_total, done > 0, count >= done,
              let at, at > 0, at <= Date().timeIntervalSince1970 else {
            return ("主站域名核验记录不完整", .warn)
        }
        let label = "\(done)/\(count) 个主站域名已核验"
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

struct NGEvent: Decodable {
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
        case "full_check": return "等待完整核验"
        case "egress_claude": return "出口不匹配"
        case "proxy_down": return "代理未就绪"
        case "unverified": return timeouts == 2 ? "两次超时" : "出口未确认"
        default: return "结果未知"
        }
    }
    var color: Color {
        switch outcome {
        case "matched": return adaptive(0x168568, 0x4AC999)
        case "confirmed": return adaptive(0x1866B0, 0x6BB8FF)
        case "egress_claude": return .red
        default: return .orange
        }
    }
    var detail: String {
        let count = timeouts > 0 && label != "两次超时" ? " · \(timeouts) 次超时" : ""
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

struct NGStatus: Decodable {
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
        return (version ?? "版本未知") + suffix
    }

    func verificationFresh(at now: Double) -> Bool {
        guard let proof = guardInfo?.last_verified, let check = guardInfo?.last_check,
              let heartbeat = updatedAt, let ttl = verification_ttl, ttl > 0, ttl <= 30,
              proof <= check, check <= heartbeat else { return false }
        return guardInfo?.check_error == nil && [proof, check, heartbeat].allSatisfy {
            $0 > 0 && now >= $0 && now - $0 < ttl
        }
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
        if !proxyVerified { return "代理或 TUN 路由未确认" }
        if direct == true && directCheck?.primaryVerified != true { return directSummary.text }
        if status_version != 2 || flow_authorized == nil { return "尚未收到新连接授权状态" }
        if flow_authorized != true { return "后台未授权 Claude 新连接" }
        if !exitsVerified { return "出口与白名单的匹配记录不完整" }
        if observations?.checked_at != guardInfo?.last_verified { return "出口与授权的核验时间不一致" }
        return nil
    }

    func ready(at now: Double) -> Bool {
        guard phase == "protected", verificationFresh(at: now), rulesVerified,
              guardInfo?.enabled == true, guardInfo?.lockdown == false,
              guardInfo?.last_findings?.isEmpty == true, guardInfo?.manual_required != true,
              claudeBlock == false, realip != true, directCheck?.anomaly != true,
              authorizationIssue == nil else { return false }
        return requireClaudeguard == false || claudeGuardStatus(self).tone == .ok
    }

    var version: String?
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

    enum CodingKeys: String, CodingKey {
        case status_version, flow_authorized
        case phase, verification_ttl, version, integrity, observations, whitelist, interval, realip, source, claude, direct, update, quick_checks
        case proxyDown = "proxy_down"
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
    "trigger": "触发保护", "suspect": "发现异常", "recovered": "已恢复", "release": "解除锁定",
    "release_refused": "解除被拒", "grace": "宽限暂缓", "config": "设置", "isolate": "隔离 Claude",
    "unisolate": "解除隔离", "rules_restored": "规则恢复", "rollback": "自动回滚", "recover": "紧急恢复",
    "kill": "结束 Claude", "guard_error": "检查出错", "info": "信息", "dns_relaxed": "放行局域网 DNS",
    "exempt": "放行身份被占用", "cleanup": "清理 Claude 残留", "anthropic_moved": "主站地址变化",
]

let roleNames: [String: String] = [
    "main": "桌面版", "helper": "辅助进程", "updater": "更新程序", "cli": "Claude Code", "descendant": "子进程",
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

enum WorkbenchPage: String, CaseIterable, Identifiable {
    case overview = "概览"
    case records = "保护记录"
    case whitelist = "出口白名单"
    case maintenance = "维护设置"

    var id: Self { self }
    var subtitle: String {
        switch self {
        case .overview: return "Claude 网络保护"
        case .records: return "每次触发、解除和设置变更"
        case .whitelist: return "用于核对 Claude 出口的 IP 地址"
        case .maintenance: return "保护策略、检查与维护工具"
        }
    }
    var icon: String {
        switch self {
        case .overview: return "shield"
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
    @Published var status: NGStatus?
    @Published var decodeError: String?
    @Published var events: [NGEvent] = []
    @Published var busy = false
    @Published var page: WorkbenchPage = .overview
    @Published var verification: VerificationResult?
    private var timer: Timer?
    private var eventsModified: Date?
    /// Last cleanup already shown, so a restart of the menu app never replays an old alert.
    private var lastCleanupSeen = UserDefaults.standard.double(forKey: "lastCleanupSeen")

    init(monitor: Bool = true) {
        guard monitor else { return }
        reload()
        timer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            self?.reload()
        }
    }

    func reload() {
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
        guard let c = status?.claude?.last_cleanup, let at = c.at, at > lastCleanupSeen else { return }
        let fresh = Date().timeIntervalSince1970 - at < 60
        lastCleanupSeen = at
        UserDefaults.standard.set(at, forKey: "lastCleanupSeen")
        if fresh { showCleanupPanel(c) }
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

    var badge: String {
        guard overall != .stale else { return overall.word }
        if status?.phase == "degraded" || status?.guardInfo?.check_error != nil { return "需要检查" }
        if let cause = lockCause {
            return cause == .timeout || cause == .missing ? "预防性锁定" : "已锁定"
        }
        if overall == .bad { return "需要检查" }
        return overall.word
    }

    var displayColor: Color {
        if status?.phase == "isolated" && status?.rulesVerified == true && status?.directCheck?.anomaly != true &&
            status?.guardInfo?.check_error == nil && (lockCause == .timeout || lockCause == .missing) {
            return adaptive(0xA85A07, 0xFFAB51)
        }
        return overall == .ok ? adaptive(0x097954, 0x43CF9B) : overall.swiftColor
    }

    /// The control probe may return an allowed IP even while Claude remains isolated.
    var exitVerdict: (text: String, tone: Tone) {
        guard let s = status, overall != .stale, s.phase != "degraded", s.guardInfo?.check_error == nil,
              let o = s.observations, o.claude_egress != nil,
              let ok = o.claude_egress_ok else { return ("等待核验", .neutral) }
        if !ok { return ("不在白名单", .bad) }
        if s.claudeBlock == true || s.guardInfo?.lockdown == true { return ("检测匹配 · 仍隔离", .neutral) }
        return overall == .ok ? ("白名单匹配", .ok) : ("匹配 · 待完整核验", .neutral)
    }

    var resolution: String {
        guard let s = status, let g = s.guardInfo else { return "等待后台返回状态。" }
        if !s.rulesVerified || g.check_error != nil || s.phase == "degraded" {
            return "保持隔离，先完成自检并确认保护规则完整。"
        }
        if proxyOffIsolation { return "其他程序可能直连。代理恢复后会重新核验，全部检查通过才会解除隔离。" }
        if !s.proxyVerified { return "等待代理隧道和出口恢复，再重新核验。" }
        if s.directCheck?.anomaly == true || (s.direct == true && s.directCheck?.primaryVerified != true) {
            return "保持隔离，等待 Claude 主站地址核验通过。"
        }
        if s.observations?.claude_egress_ok == false, s.observations?.claude_egress != nil {
            return "请先恢复已加入白名单的代理出口。"
        }
        if s.exitsVerified && g.last_findings?.isEmpty == true {
            return "最近检测的 Claude 出口已匹配。仍在隔离，点击“核验并解锁”完成全部检查。"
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
        if s.phase == "protected" && !s.verificationFresh(at: Date().timeIntervalSince1970) { return .stale }
        if s.phase == "isolated" && age >= 30 { return .stale }
        if s.directCheck?.anomaly == true { return .bad }
        if s.wantedKillswitch == true && !s.rulesVerified { return .bad }
        if proxyOffIsolation { return .warn }
        if s.guardInfo?.lockdown == true { return .bad }
        if s.wantedKillswitch == false { return .off }
        return s.ready(at: Date().timeIntervalSince1970) && !s.directPending ? .ok : .warn
    }

    var headline: String {
        if let e = decodeError { return e }
        guard let s = status else { return "NetGuard 后台未运行（没有状态文件）" }
        if age < 0 || age >= 60 { return "后台状态已过期，等待新的检查结果" }
        if let error = s.guardInfo?.check_error { return error }
        if s.phase == "degraded" { return "无法确认保护完整性，请保持当前网络设置并检查防护记录" }
        if overall == .stale { return "上次验证已过期，正在等待可信出口" }
        if s.directCheck?.anomaly == true { return s.directSummary.text }
        if s.wantedKillswitch == true && !s.rulesVerified { return "断网保护未完整核验" }
        if s.phase == "initializing" { return "等待首次完整核验" }
        if s.phase == "unverified" { return s.guardInfo?.last_findings?.first ?? "当前出口尚未通过核验" }
        if proxyOffIsolation { return "代理已断开：Claude 已隔离，其他程序可直连" }
        if s.guardInfo?.lockdown == true, let reasons = s.guardInfo?.reasons, let first = reasons.first {
            return "已锁定 Claude：" + first + (reasons.count > 1 ? "（等 \(reasons.count) 项）" : "")
        }
        if s.guardInfo?.lockdown == true { return "已锁定 Claude：" + (s.guardInfo?.reasons ?? []).joined(separator: "；") }
        if s.wantedKillswitch != true { return "断网保护未开启" }
        if s.realip == true { return "真实 IP 模式：Claude 已隔离" }
        if s.claudeBlock == true { return "Claude 已隔离" }
        if s.guardInfo?.enabled == false { return "自动防护已关闭" }
        let f = s.guardInfo?.last_findings ?? []
        if !f.isEmpty { return "有异常：" + f.joined(separator: "；") }
        if let issue = s.authorizationIssue { return issue }
        if s.directPending { return s.directSummary.text }
        if let issue = exitIssues(s.observations).first { return issue }
        let guardStatus = claudeGuardStatus(s)
        if guardStatus.tone != .ok && guardStatus.tone != .neutral { return "ClaudeGuard · " + guardStatus.text }
        if overall != .ok { return "缺少完整的保护核验结果" }
        return "当前检查通过（未做断线测试）"
    }

    var summaryTitle: String {
        if overall == .stale { return "验证结果已过期或不可用" }
        if status?.directCheck?.anomaly == true { return "Claude 主站地址异常" }
        if status?.phase == "degraded" { return "保护未完整核验" }
        if status?.phase == "initializing" { return "正在核验保护" }
        if status?.guardInfo?.check_error != nil { return "后台核验异常" }
        if let cause = lockCause { return cause.title }
        if overall == .warn {
            if status?.realip == true { return "真实 IP 模式" }
            if status?.claudeBlock == true { return "Claude 已隔离" }
            if status?.guardInfo?.enabled == false { return "自动防护已关闭" }
            if status?.phase == "unverified" { return "等待重新核验" }
            if let issue = status?.authorizationIssue { return issue }
            if status?.directPending == true { return "部分主站地址待核验" }
        }
        switch overall {
        case .ok: return status?.claude?.main_running == true ? "Claude 正在运行" : "Claude 出口已确认"
        case .warn: return "保护需要关注"
        case .bad: return "断网保护规则不完整"
        case .off: return "断网保护未开启"
        case .stale: return "状态暂不可用"
        }
    }

    func verify() {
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

    // NETGUARD_LOCAL_RELEASE_V1
    /// The local root helper accepts only release and retains all original checks.
    func releaseWithoutPassword() {
        runProcess("/Library/NetGuard/bin/netguard-control", ["release"])
    }

    /// Refresh reads the latest state; the background continues checking every 10 s.
    func refreshStatus() { reload() }

    /// Runs the root CLI through the macOS administrator prompt.
    func admin(_ args: [String], done: ((Bool, String) -> Void)? = nil) {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:/-")
        for a in args where a.unicodeScalars.contains(where: { !allowed.contains($0) }) {
            finish(false, "参数含不允许的字符：\(a)", done)
            return
        }
        adminShell(([ngCLI] + args).map { shellQuote($0) }.joined(separator: " "), done: done)
    }

    func adminShell(_ command: String, done: ((Bool, String) -> Void)? = nil) {
        runProcess("/usr/bin/osascript",
                   ["-e", "do shell script \"\(command) 2>&1\" with administrator privileges"], done: done)
    }

    /// Runs a program as the logged-in user (no administrator rights).
    func runProcess(_ exe: String, _ args: [String], done: ((Bool, String) -> Void)? = nil) {
        guard !busy else { return }
        busy = true
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: exe)
            p.arguments = args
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

    func changeKillswitch(_ enabled: Bool) {
        if enabled {
            if confirm("开启断网保护？", "会先预检代理和出口，加载规则后再次自检。任一项失败会自动恢复。请先关闭浏览器和 Claude。") {
                admin(["enable"])
            }
        } else if confirm("关闭断网保护？", "关闭后代理一旦断开，流量可能经真实 IP 发出；同时会解除 Claude 的锁定与隔离（不做检查）。") {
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
        adminShell("/bin/bash /Library/NetGuard/uninstall.sh") { ok, text in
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
        case .ok: return .green
        case .warn: return .orange
        case .bad: return .red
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

let panelFill = adaptive(0xFFFFFF, 0x1F1F23)     // cards
let pageFill = adaptive(0xF4F4F2, 0x0E0E10)      // behind the cards
let sidebarFill = adaptive(0xFFFFFF, 0x18181B)
let inkFill = adaptive(0x1A1A1A, 0xF4F4F5)       // the site's black buttons
let inkText = adaptive(0xFFFFFF, 0x111113)
let hairline = adaptive(0xE9E9E6, 0x2C2C31)
let panelStroke = hairline

// MARK: Design system
// One card style, one brand gradient and one icon badge, shared by every page.

enum NGStyle {
    static let radius: CGFloat = 20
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
            .padding(.horizontal, 14).padding(.vertical, 7)
            .background(Capsule().fill(inkFill))
            .opacity(enabled ? (configuration.isPressed ? 0.75 : 1) : 0.4)
    }
}

/// Quiet capsule for secondary actions.
struct PillButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.callout.weight(.medium))
            .padding(.horizontal, 13).padding(.vertical, 7)
            .background(Capsule().fill(configuration.isPressed ? hairline : panelFill))
            .overlay(Capsule().strokeBorder(hairline, lineWidth: 1))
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
            .overlay(shape.strokeBorder(tint?.opacity(0.35) ?? hairline, lineWidth: 1))
            .shadow(color: .black.opacity(scheme == .dark ? 0 : 0.04), radius: 8, x: 0, y: 4)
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
            .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: size * 0.3, style: .continuous))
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
            .background(Capsule().fill(tone.color.opacity(0.13)))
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
            Text(label).foregroundStyle(.secondary).frame(width: 92, alignment: .leading)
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
    /// The one-word state above the hero title.
    var word: String {
        switch self {
        case .ok: return "受保护"
        case .warn: return "需要关注"
        case .bad: return "已拦截"
        case .off: return "未开启"
        case .stale: return "状态未知"
        }
    }
}

/// The top of the overview: one glance says whether Claude is safe to use.
struct HeroCard: View {
    @ObservedObject var model: Model
    @ViewState private var pulse = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let color = model.displayColor
        let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: 14) {
                orb(color)
                titles(color)
                Spacer(minLength: 6)
                if model.overall != .stale {
                    Rectangle().fill(color.opacity(0.24)).frame(width: 1, height: 62)
                    exitBlock.fixedSize()
                }
            }
            HStack(alignment: .center, spacing: 18) {
                orb(color)
                VStack(alignment: .leading, spacing: 14) {
                    titles(color)
                    exitBlock
                }
                Spacer(minLength: 0)
            }
        }
        .padding(.horizontal, 19).padding(.vertical, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            ZStack {
                panelFill
                LinearGradient(colors: [color.opacity(scheme == .dark ? 0.15 : 0.09), color.opacity(0.02)],
                               startPoint: .topLeading, endPoint: .bottomTrailing)
                RadialGradient(colors: [color.opacity(scheme == .dark ? 0.17 : 0.09), .clear],
                               center: UnitPoint(x: 0.08, y: 0.5), startRadius: 0, endRadius: 260)
                // The 枫叶AI leaf as a watermark, tinted by the state.
                GeometryReader { geo in
                    MapleLeaf()
                        .fill(color.opacity(0.045))
                        .frame(width: 172, height: 172)
                        .rotationEffect(.degrees(-16))
                        .position(x: geo.size.width * 0.66, y: geo.size.height * 0.62)
                }
            }
        )
        .clipShape(shape)
        .overlay(shape.strokeBorder(color.opacity(0.28), lineWidth: 1))
        .shadow(color: color.opacity(0.07), radius: 12, x: 0, y: 5)
        .onAppear {
            guard !reduceMotion, model.overall == .ok else { return }
            withAnimation(.easeInOut(duration: 2.4).repeatForever(autoreverses: true)) { pulse = true }
        }
        .accessibilityElement(children: .contain)
    }

    private func orb(_ color: Color) -> some View {
        ZStack {
            ForEach(0..<3) { i in
                Circle()
                    .strokeBorder(color.opacity(0.30 - Double(i) * 0.09), lineWidth: 1.2)
                    .frame(width: 54 + CGFloat(i) * 12, height: 54 + CGFloat(i) * 12)
                    .scaleEffect(pulse ? 1.05 : 0.97)
            }
            Circle()
                .fill(LinearGradient(colors: [color.opacity(0.95), color.opacity(0.72)], startPoint: .top, endPoint: .bottom))
                .frame(width: 46, height: 46)
                .shadow(color: color.opacity(0.55), radius: 12, y: 4)
            Image(systemName: model.lockCause != nil ? "lock.fill" : model.overall.symbol)
                .font(.system(size: 21, weight: .bold))
                .foregroundStyle(.white)
        }
        .frame(width: 80, height: 80)
        .accessibilityHidden(true)
    }

    private func titles(_ color: Color) -> some View {
        let g = model.status?.guardInfo
        return VStack(alignment: .leading, spacing: 7) {
            Text(model.badge)
                .font(.caption.weight(.heavy)).tracking(2)
                .foregroundStyle(color)
            Text(model.summaryTitle)
                .font(.system(size: 24, weight: .bold))
                .fixedSize(horizontal: false, vertical: true)
            if model.overall == .stale {
                Text(model.headline).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                HStack(spacing: 6) {
                    Image(systemName: g?.enabled == true ? "bolt.shield" : "pause.circle")
                    Text(g?.enabled == true ? "自动防护开启" : (g?.enabled == false ? "自动防护关闭" : "防护待确认"))
                    if let t = g?.last_check, t > 0 {
                        Text("·")
                        Text("检查于 \(fmtTime(t).suffix(8))").monospacedDigit()
                    }
                }
                .font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var exitBlock: some View {
        let o = model.status?.observations
        if model.overall != .stale {
            VStack(alignment: .leading, spacing: 6) {
                Text(model.overall == .ok ? "Claude 出口" : "Claude 最近检测出口").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                if o?.proxy_down_direct == true {
                    Text("代理已断开").font(.system(size: 21, weight: .semibold, design: .rounded))
                    Chip(text: model.status?.phase == "isolated" ? "已隔离" : "隔离待核实", tone: .warn)
                } else if let ip = o?.claude_egress {
                    HStack(spacing: 6) {
                        Text(ip).font(.system(size: 18, weight: .semibold, design: .monospaced))
                            .lineLimit(1).truncationMode(.middle).frame(maxWidth: 206, alignment: .leading)
                            .textSelection(.enabled).help(ip)
                        Button { copyText(ip) } label: { Image(systemName: "doc.on.doc") }
                            .buttonStyle(.borderless).foregroundStyle(.secondary)
                            .help("复制出口 IP").accessibilityLabel("复制出口 IP")
                    }
                    Chip(text: model.exitVerdict.text, tone: model.exitVerdict.tone)
                } else {
                    Text("未取得").font(.system(size: 21, weight: .semibold, design: .rounded))
                    Chip(text: "等待核验", tone: .warn)
                }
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
    let exitOK = overall != .stale && s?.phase != "degraded" && s?.exitsVerified == true
    let claudeOnly = o?.ordinaryChecked == false
    let shownExit = claudeOnly ? o?.claude_egress : o?.egress
    let shownWhy = claudeOnly ? o?.claude_egress_why : o?.egress_why
    let exitMissing = o?.claude_egress == nil || (!claudeOnly && o?.egress == nil)
    let claude: (text: String, tone: Tone)
    if overall == .stale {
        claude = ("状态待核实", .neutral)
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
    } else if s?.phase == "protected" && s?.flow_authorized != true {
        claude = (s?.flow_authorized == false ? "新连接未授权" : "授权状态未知", .warn)
    } else if !exitOK || cgStatus.tone == .warn {
        claude = ("出口待核验", .warn)
    } else if s?.ready(at: Date().timeIntervalSince1970) == true {
        claude = s?.directPending == true ? ("已授权 · 主站待核", .warn) : ("新连接已授权", .ok)
    } else {
        claude = ("待确认", .warn)
    }
    return [
        ChainNode(symbol: "laptopcomputer", title: "本机", detail: "所有流量", tone: .ok),
        ChainNode(symbol: "point.3.connected.trianglepath.dotted", title: proxyName,
                  detail: proxyOff ? "代理已断开" : (proxyOK ? "TUN \(o?.tun ?? "") · \(modeName(o?.flclash?.mode))" : "链路未就绪"),
                  tone: proxyOff ? .warn : (proxyOK ? .ok : .bad)),
        ChainNode(symbol: "lock.shield", title: "断网保护",
                  detail: rulesOK ? "\(plain(s?.integrity?.rule_count)) 条规则完整" : (s?.wantedKillswitch == true ? "规则不完整" : "未开启"),
                  tone: rulesOK ? .ok : (s?.wantedKillswitch == true ? .bad : .warn)),
        ChainNode(symbol: "globe", title: claudeOnly ? "Claude 出口" : "出口 IP",
                  detail: proxyOff ? "暂停检测" : (shownExit ?? (shownWhy ?? "未取得")),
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

/// The protection chain as connected nodes; the broken link changes colour.
struct ChainView: View {
    let nodes: [ChainNode]
    private let dot: CGFloat = 46

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            ForEach(Array(nodes.enumerated()), id: \.offset) { index, node in
                VStack(spacing: 7) {
                    ZStack {
                        Circle().fill(node.tone.color.opacity(0.13))
                        Circle().strokeBorder(node.tone.color.opacity(0.5), lineWidth: 1.5)
                        Image(systemName: node.symbol)
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(node.tone.color)
                    }
                    .frame(width: dot, height: dot)
                    .overlay(alignment: .bottomTrailing) {
                        Image(systemName: node.tone.symbol)
                            .font(.system(size: 14, weight: .bold))
                            .symbolRenderingMode(.palette)
                            .foregroundStyle(.white, node.tone.color)
                            .background(Circle().fill(panelFill).padding(-2))
                            .offset(x: 3, y: 3)
                    }
                    Text(node.title).font(.callout.weight(.semibold)).lineLimit(1)
                    Text(node.detail).font(.caption).foregroundStyle(.secondary)
                        .multilineTextAlignment(.center).lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 4)
                .overlay(alignment: .topLeading) {
                    if index < nodes.count - 1 {
                        let ok = node.tone == .ok && nodes[index + 1].tone == .ok
                        GeometryReader { geo in
                            Path { path in
                                path.move(to: CGPoint(x: geo.size.width / 2 + dot / 2 + 6, y: dot / 2))
                                path.addLine(to: CGPoint(x: geo.size.width * 1.5 - dot / 2 - 6, y: dot / 2))
                            }
                            .stroke(ok ? Color.green.opacity(0.65) : Color.secondary.opacity(0.35),
                                    style: StrokeStyle(lineWidth: 2, lineCap: .round, dash: ok ? [] : [4, 4]))
                        }
                    }
                }
                .accessibilityElement(children: .combine)
            }
        }
        .padding(.top, 2)
    }
}

/// A number with a label, for the row under the chain.
struct StatTile: View {
    let symbol: String
    let label: String
    let value: String
    var note: String = ""
    var color: Color = NGStyle.orange
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            IconBadge(symbol: symbol, color: color, size: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(value).font(.system(size: 24, weight: .semibold, design: .rounded)).monospacedDigit()
                    .lineLimit(1).minimumScaleFactor(0.6)
                Text(label).font(.caption.weight(.medium)).foregroundStyle(.secondary)
                if !note.isEmpty {
                    Text(note).font(.caption2).foregroundStyle(.tertiary).lineLimit(1)
                }
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
        .accessibilityElement(children: .combine)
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
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        .rotationEffect(.degrees(expanded ? 90 : 0))
                    IconBadge(symbol: icon, size: 26)
                    Text(title).font(.headline)
                    Spacer(minLength: 12)
                    if summaryTone != .neutral {
                        Image(systemName: summaryTone.symbol).foregroundStyle(summaryTone.color).font(.callout)
                    }
                    Text(summary).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .padding(.horizontal, 14).padding(.vertical, 10)
            if expanded {
                Divider().padding(.horizontal, 14)
                VStack(alignment: .leading, spacing: 7) { content }
                    .padding(.horizontal, 14).padding(.top, 10).padding(.bottom, 14)
            }
        }
        .card()
    }
}

let roleOrder: [String: Int] = ["main": 0, "helper": 1, "updater": 2, "cli": 3, "descendant": 4]

struct ProcessTable: View {
    let procs: [NGClaudeProc]
    var body: some View {
        let rows = procs.sorted {
            let a = roleOrder[$0.role ?? ""] ?? 9, b = roleOrder[$1.role ?? ""] ?? 9
            return a != b ? a < b : ($0.pid ?? 0) < ($1.pid ?? 0)
        }
        Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 5) {
            GridRow {
                Text("PID").gridColumnAlignment(.trailing)
                Text("类型")
                Text("程序")
                Text("路径")
            }
            .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Divider().gridCellUnsizedAxes(.horizontal)
            ForEach(Array(rows.enumerated()), id: \.offset) { _, p in
                GridRow(alignment: .firstTextBaseline) {
                    Text(plain(p.pid)).font(.system(.caption, design: .monospaced))
                    Text(roleNames[p.role ?? ""] ?? (p.role ?? ""))
                        .font(.caption2.weight(.medium))
                        .padding(.horizontal, 6).padding(.vertical, 1)
                        .background(Capsule().fill(Color.secondary.opacity(0.15)))
                    Text(p.name ?? "?").font(.caption).lineLimit(1)
                    Text(p.path ?? "").font(.caption).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle).help(p.path ?? "")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .textSelection(.enabled)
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
        let confirmed = checks.filter { $0.outcome == "confirmed" }.count
        let lastDay = checks.last.map { !Calendar.current.isDateInToday(Date(timeIntervalSince1970: $0.at)) } ?? false
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "waveform.path.ecg").foregroundStyle(.secondary)
                Text("出口快检").font(.headline)
                Text(lastDay ? "\(fmtTime(checks.last?.at).prefix(5)) · \(checks.count) 轮" : "最近 \(checks.count) 轮")
                    .font(.caption).foregroundStyle(.secondary)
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
                            .background(RoundedRectangle(cornerRadius: 6).fill(check.color.opacity(0.08)))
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
        .padding(16).card()
        .help("选择一轮查看结果。柱高表示这一轮的用时，蓝色表示有请求未成功，另一条请求确认了出口。")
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
            if let first = g?.reasons?.first, first.contains("超时、超时") {
                Text("两次请求都超时，未能在时限内确认 Claude 出口。").font(.callout)
            } else if let first = g?.reasons?.first {
                Text(first).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
            if cause == .timeout || cause == .missing {
                Text("这次检查缺少有效结果，无法据此判断真实 IP 是否暴露。")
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

struct OverviewView: View {
    @ObservedObject var model: Model
    @AppStorage("ov.exit") private var openExit = false
    @AppStorage("ov.rules") private var openRules = false
    @AppStorage("ov.cg") private var openCG = false
    @AppStorage("ov.claude") private var openClaude = false

    var body: some View {
        let s = model.status
        let g = s?.guardInfo
        let o = s?.observations
        let i = s?.integrity
        let cg = o?.claudeguard
        let c = s?.claude
        let proxyName = o?.flclash?.client ?? (o?.flclash?.ambiguous == true ? "代理" : "FlClash")
        let direct = s?.proxyDown == "direct"
        let proxyOff = o?.proxy_down_direct == true
        let proxyOK = s?.proxyVerified == true
        let rulesOK = s?.rulesVerified == true
        let cgStatus = claudeGuardStatus(s)
        let isolated = s?.claudeBlock == true
        let attention = attentionItems(s)

        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HeroCard(model: model)
                if model.overall == .stale {
                    VStack(alignment: .leading, spacing: 9) {
                        Label("等待后台更新", systemImage: "clock.arrow.circlepath").font(.headline)
                        Text("当前无法确认 Claude 的出口和保护状态。请等待新结果，或运行完整自检。")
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
                                Text(model.lockCause == nil ? "需要处理" : "当前检查详情").font(.headline)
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

                    if let checks = s?.quick_checks, !checks.isEmpty {
                        QuickHistory(checks: Array(checks.suffix(12)))
                    }
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            Text("防护链路").font(.headline)
                            Spacer()
                            Text("最近一次检查").font(.caption).foregroundStyle(.secondary)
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
                    .padding(18)
                    .card()

                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 150), spacing: 14)], spacing: 14) {
                        StatTile(symbol: "list.bullet.rectangle", label: "白名单出口", value: "\((s?.whitelist ?? []).count)",
                                 note: (s?.whitelist ?? []).isEmpty ? "未设置" : "用于核对出口", color: NGStyle.orange)
                        StatTile(symbol: "sparkle", label: "Claude 相关进程", value: plain(c?.count),
                                 note: c?.main_running == true ? "桌面版运行中" : "桌面版未运行", color: NGStyle.maple)
                        StatTile(symbol: "lock.shield", label: "断网规则", value: s?.wantedKillswitch == true ? plain(i?.rule_count) : "—",
                                 note: s?.wantedKillswitch == true ? (direct ? "断代理时隔离 Claude" : "断代理时整机断网") : "未开启",
                                 color: NGStyle.trunk)
                        StatTile(symbol: "bolt.shield", label: "累计触发保护", value: plain(g?.triggers),
                                 note: "最近 \(fmtTime(model.events.first(where: { $0.type == "trigger" })?.ts))", color: NGStyle.gold)
                    }

                    Text("运行详情").font(.headline).padding(.top, 4)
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

                    DetailSection(icon: "sparkle", title: "Claude 进程",
                                  summary: "\(c?.main_running == true ? "桌面版运行中" : "桌面版未运行") · \(plain(c?.count)) 个相关进程",
                                  expanded: $openClaude) {
                        Line(label: "退出后清理", value: cleanupNames[c?.policy ?? ""] ?? "—")
                        if let last = c?.last_cleanup {
                            Line(label: "上次清理", value: "\(fmtTime(last.at))，结束 \((last.cleaned ?? []).count) 个" + ((last.failed ?? []).isEmpty ? "" : "，\((last.failed ?? []).count) 个未能结束"),
                                 ok: (last.failed ?? []).isEmpty)
                        }
                        if let procs = c?.processes, !procs.isEmpty {
                            Divider().padding(.vertical, 2)
                            ProcessTable(procs: procs)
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
            if s.guardInfo?.manual_required == true { out.append("隔离期间出现新的高风险异常，需手动重新核验。") }
            if s.wantedKillswitch != true { out.append("断网保护已关闭，解锁前需要先恢复保护。") }
        } else {
            out += s.guardInfo?.last_findings ?? []
        }
        if !model.proxyOffIsolation && s.observations?.proxy_up != nil {
            out += exitIssues(s.observations)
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
        let o = s?.observations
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
                    Text("全部").tag("all")
                }
                .labelsHidden().pickerStyle(.segmented).frame(width: 156)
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
                                 "config", "dns_relaxed", "exempt", "isolate", "unisolate", "cleanup", "anthropic_moved"]
        let selected = filter == "all" ? model.events : model.events.filter {
            filter == "trigger" ? $0.type == "trigger" : keep.contains($0.type ?? "")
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
        let current = model.overall == .stale ? nil : status?.observations
        let list = status?.whitelist ?? []
        let common = current?.ordinaryChecked == false ? current?.claude_egress
            : (current?.egress == current?.claude_egress ? current?.egress : nil)
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Panel {
                    SectionHeading(title: "添加节点出口", icon: "plus.circle")
                    Text("填入已确认属于代理节点的出口 IP 或 CIDR 网段。")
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
                        let inUse = !matches.isEmpty && model.overall == .ok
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
        .disabled(model.busy)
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
                SettingsGroup(title: "外观") {
                    SettingRow(title: "界面外观", detail: "只改变 NetGuard 自己，不影响系统和其他程序。", last: true) {
                        Picker("", selection: $appearance) {
                            ForEach(appearanceChoices, id: \.0) { choice in
                                Text(choice.1).tag(choice.0)
                            }
                        }
                        .labelsHidden().pickerStyle(.segmented).frame(width: 230)
                        .onChange(of: appearance) { applyAppearance($0) }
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
                    SettingRow(title: "Claude 退出后清理", detail: (cleanupNames[policy] ?? policy) + "。桌面版运行时一律放行；更新程序不会被打断。") {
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

                SettingsGroup(title: "检查") {
                    SettingRow(title: "断线演练", detail: direct ? "只用于“整机断网”模式；直连模式请按验收清单手动验证。" : "自动退出 FlClash 约 45 秒，验证直连被拦并锁定 Claude，再自动恢复（约 1–4 分钟）。", last: true) {
                        Button("运行…") {
                            if confirm("运行断线演练？", "NetGuard 会自己退出 FlClash，断开约 45 秒，验证直连被拦截、锁定 Claude，然后重新打开 FlClash。期间整机只能访问局域网；3 分钟内网络未恢复会自动紧急恢复。请先保存工作、关闭浏览器和 Claude。") {
                                model.admin(["drill"])
                            }
                        }
                        .disabled(direct)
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
                            if confirm("执行紧急恢复？", "会移除 NetGuard 的全部 pf 规则并关闭断网保护。只在断网且无法恢复时使用。") {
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
                    Text("NetGuard").font(.system(size: 17, weight: .bold))
                    (Text("枫叶") + Text("AI").fontWeight(.heavy) + Text(" · 出口守护"))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 8).padding(.bottom, 18)

            ForEach(WorkbenchPage.allCases) { page in
                let selected = model.page == page
                Button { model.page = page } label: {
                    HStack(spacing: 10) {
                        Image(systemName: page.icon)
                            .font(.system(size: 13, weight: .semibold))
                            .frame(width: 18).accessibilityHidden(true)
                        Text(page.rawValue)
                        Spacer(minLength: 0)
                        if page == .records, model.status?.guardInfo?.lockdown == true {
                            Circle().fill(Color.red).frame(width: 7, height: 7)
                        }
                    }
                    .font(.system(size: 13, weight: selected ? .semibold : .medium))
                    .padding(.horizontal, 12).padding(.vertical, 9)
                    .background {
                        if selected { Capsule().fill(inkFill) }
                    }
                    .contentShape(Rectangle())
                    .foregroundStyle(selected ? inkText : Color.primary)
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }

            Spacer(minLength: 0)
            statusPill
            HStack(spacing: 6) {
                LeafTrio(size: 11)
                Text("枫叶AI 出品").font(.caption2.weight(.medium)).foregroundStyle(.secondary)
                Spacer(minLength: 0)
                appearanceMenu
            }
            .padding(.horizontal, 10).padding(.top, 10)
            if let status = model.status {
                Text(status.versionLabel).font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary).padding(.leading, 10)
                    .fixedSize(horizontal: false, vertical: true)
                    .help("后台版本 " + status.versionLabel)
            }
        }
        .padding(.horizontal, 10).padding(.top, 44).padding(.bottom, 16)
        .frame(width: 196)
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
            Circle().fill(color).frame(width: 8, height: 8)
                .shadow(color: color.opacity(0.7), radius: 3)
            Text(model.badge).font(.caption.weight(.semibold))
            Spacer(minLength: 0)
            Image(systemName: model.overall.symbol).font(.caption).foregroundStyle(color)
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .background(Capsule().fill(color.opacity(0.12)))
        .overlay(Capsule().strokeBorder(color.opacity(0.25)))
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
            Text(model.page.rawValue)
                .font(.system(size: 26, weight: .bold))
                .accessibilityAddTraits(.isHeader)
            Text(model.page.subtitle).font(.callout).foregroundStyle(.secondary)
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
            .help("刷新状态")
            .keyboardShortcut("r")

            Button("完整自检…") { model.verify() }
                .buttonStyle(PillButtonStyle())
                .disabled(model.busy)
            if model.status?.guardInfo?.lockdown == true {
                Button("核验并解锁") { model.releaseWithoutPassword() }
                    .buttonStyle(InkButtonStyle())
                    .disabled(model.busy)
                    .help("重新检查出口、代理和保护规则后解除锁定")
            } else if model.overall == .off {
                Button("开启保护…") { model.changeKillswitch(true) }
                    .buttonStyle(InkButtonStyle())
                    .disabled(model.busy)
            } else if model.launchAvailable {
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

/// The card at the top of the menu bar dropdown.
struct MenuHeader: View {
    @ObservedObject var model: Model

    var body: some View {
        let color = model.displayColor
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        VStack(alignment: .leading, spacing: 11) {
            titleRow(color)
            detail
            if model.overall != .stale { chainBar }
        }
        .padding(14)
        .frame(width: 292, alignment: .leading)
        .background(shape.fill(color.opacity(0.10)))
        .overlay(shape.strokeBorder(color.opacity(0.22)))
        .padding(.horizontal, 10).padding(.top, 6).padding(.bottom, 4)
    }

    private func titleRow(_ color: Color) -> some View {
        HStack(spacing: 11) {
            ZStack {
                Circle().fill(LinearGradient(colors: [color, color.opacity(0.75)], startPoint: .top, endPoint: .bottom))
                Image(systemName: model.overall.symbol).font(.system(size: 17, weight: .bold)).foregroundStyle(.white)
            }
            .frame(width: 38, height: 38)
            .shadow(color: color.opacity(0.4), radius: 5, y: 2)
            VStack(alignment: .leading, spacing: 2) {
                Text(model.badge).font(.caption2.weight(.heavy)).tracking(1.5).foregroundStyle(color)
                Text(model.summaryTitle).font(.system(size: 14, weight: .bold)).lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 6)
            BrandMark(size: 22)
        }
    }

    @ViewBuilder private var detail: some View {
        let o = model.status?.observations
        if model.overall == .stale {
            Text(model.headline).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        } else if model.lockCause != nil {
            Text(model.resolution).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        } else {
            VStack(spacing: 5) {
                exitLine("普通流量", o?.egress, o?.ordinaryChecked == false ? nil : o?.egress_ok, o?.egress_why)
                exitLine("claude.ai", o?.claude_egress, o?.claude_egress_ok, o?.claude_egress_why)
            }
        }
    }

    private var nodes: [ChainNode] { chainNodes(model.status, overall: model.overall) }

    private var chainSummary: String {
        let all = nodes
        let bad = all.filter { $0.tone != .ok }.map { $0.title }
        let head = "防护链路 \(all.count - bad.count)/\(all.count) 正常"
        return bad.isEmpty ? head : head + " · " + bad.joined(separator: "、") + " 需关注"
    }

    private var chainBar: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 3) {
                ForEach(Array(nodes.enumerated()), id: \.offset) { _, n in
                    Capsule().fill(n.tone.color).frame(height: 5).help(n.title + "：" + n.detail)
                }
            }
            Text(chainSummary).font(.caption2).foregroundStyle(.secondary)
        }
    }

    private func exitLine(_ title: String, _ ip: String?, _ ok: Bool?, _ why: String?) -> some View {
        let t: Tone = ip == nil ? .warn : tone(ok)
        return HStack(spacing: 6) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Spacer(minLength: 6)
            Text(ip ?? (why ?? "未取得")).font(.system(.caption, design: ip == nil ? .default : .monospaced).weight(.semibold))
                .lineLimit(1)
            Image(systemName: t.symbol).font(.caption).foregroundStyle(t.color)
        }
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let model = Model()
    var item: NSStatusItem!
    var window: NSWindow?
    var refresh: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        applyAppearance(UserDefaults.standard.string(forKey: appearanceKey) ?? "system")
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        updateIcon()
        refresh = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in self?.updateIcon() }
    }

    func updateIcon() {
        guard let button = item.button else { return }
        let o = model.overall
        let image = NSImage(systemSymbolName: o.symbol, accessibilityDescription: "NetGuard")
        image?.isTemplate = true
        button.image = image
        button.contentTintColor = o == .ok ? nil : o.color
        button.toolTip = "NetGuard：" + model.headline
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
        menu.addItem(.separator())
        addMenuItem("打开工作台…", symbol: "macwindow", action: #selector(openOverview), key: "w", to: menu)
        if model.canLaunchClaude {
            addMenuItem("核验并启动 Claude", symbol: "play.shield", action: #selector(launchClaude), to: menu)
        }
        if s?.guardInfo?.lockdown == true {
            addMenuItem("核验并解锁…", symbol: "lock.open", action: #selector(releaseLockdown), to: menu, tint: .systemRed)
        }
        addMenuItem("完整自检…", symbol: "checklist", action: #selector(verifyNow), to: menu)
        addMenuItem("出口白名单…", symbol: "list.bullet", action: #selector(openWhitelist), to: menu)
        addMenuItem("保护记录…", symbol: "list.bullet.rectangle", action: #selector(openRecords), to: menu)
        addMenuItem("刷新状态", symbol: "arrow.clockwise", action: #selector(refreshNow), key: "r", to: menu)
        menu.addItem(.separator())

        let operations = NSMenu()
        if s?.wantedKillswitch == true {
            addMenuItem("关闭断网保护…", symbol: "shield.slash", action: #selector(disableKillswitch), to: operations)
        } else {
            addMenuItem("开启断网保护…", symbol: "lock.shield", action: #selector(enableKillswitch), to: operations)
        }
        addMenuItem("紧急恢复（移除断网规则）…", symbol: "cross.case", action: #selector(recoverNow), to: operations)
        let group = NSMenuItem(title: "保护操作", action: nil, keyEquivalent: "")
        group.image = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: nil)
        group.submenu = operations
        menu.addItem(group)
        addMenuItem("退出菜单栏图标", symbol: "power", action: #selector(quitApp), key: "q", to: menu)
        menu.addItem(.separator())
        let sign = NSMenuItem(title: "枫叶AI · NetGuard \(s?.versionLabel ?? "版本未知")", action: nil, keyEquivalent: "")
        sign.isEnabled = false
        menu.addItem(sign)
    }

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

    @objc func openOverview() { show(.overview) }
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
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1000, height: 720),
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
    @objc func releaseLockdown() { model.releaseWithoutPassword() }
    @objc func refreshNow() { model.refreshStatus() }
    @objc func recoverNow() {
        if confirm("执行紧急恢复？", "会移除 NetGuard 的全部 pf 规则并关闭断网保护。") {
            NSWorkspace.shared.open(URL(fileURLWithPath: recoverCommand))
        }
    }
    @objc func quitApp() { NSApp.terminate(nil) }
}

#if !NETGUARD_UI_TESTS
@main
struct NetGuardMain {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }
}
#endif

