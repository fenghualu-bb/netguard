import Foundation
import Darwin

// This preview can only request activation inside a guest. There is deliberately
// no environment override. Refuse activation on unrecognized hardware.
enum GuestEnvironment {
    static let testKey = "denyOnlyVMTest"

    static func recognized(hypervisor: Int32?, model: String) -> Bool {
        hypervisor == 1 || model.hasPrefix("VirtualMac")
    }

    static let isGuest: Bool = {
        var flag: Int32 = 0
        var size = MemoryLayout<Int32>.size
        let ok = sysctlbyname("kern.hv_vmm_present", &flag, &size, nil, 0) == 0
        var model = [CChar](repeating: 0, count: 256)
        size = model.count
        let hasModel = sysctlbyname("hw.model", &model, &size, nil, 0) == 0
        return recognized(hypervisor: ok ? flag : nil, model: hasModel ? String(cString: model) : "")
    }()
}

// The daemon publishes this as part of the same atomic write that commits a lock.
// A fresh status heartbeat alone can never turn an old observation into permission.
struct FlowSnapshot: Decodable {
    struct Grant: Decodable {
        let version, ttl: Int
        let verified: Double
        let config: String
    }
    struct Guard: Decodable {
        let enabled, lockdown, manual_required: Bool
        let last_findings: [String]
        let last_check, last_verified: Double
        let observations: Observation
        let check_error: String?
    }
    struct Observation: Decodable {
        struct Proxy: Decodable {
            let mode: String?
        }
        let proxy_up, claude_egress_ok, egress_checked, egress_ok: Bool
        let tun, route: String
        let checked_at: Double
        let global_exit_gate, continuity_pending, probe_inconclusive, ordinary_incomplete, ordinary_review_active: Bool?
        let flclash: Proxy?
        let foreign_permits: [[String]]?
        let ordinary_policy, ordinary_review: String?
        let egress, claude_egress, claude_confirmation: String?
        let ordinary_whitelist_entry, claude_whitelist_entry: String?

        // Check only the specific whitelist entry selected by the daemon. Never
        // accept a stale entry left over from a different exit in either file.
        private func matches(_ ip: String, _ entry: String) -> Bool {
            let family = ip.contains(":") ? AF_INET6 : AF_INET
            let size = family == AF_INET6 ? 16 : 4
            let parts = entry.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 1 || parts.count == 2, !ip.utf8.contains(0), !entry.utf8.contains(0),
                  let bits = parts.count == 1 ? size * 8 : Int(parts[1]), (0...size * 8).contains(bits)
            else { return false }
            var host = [UInt8](repeating: 0, count: size)
            var network = host
            guard inet_pton(family, ip, &host) == 1, inet_pton(family, String(parts[0]), &network) == 1
            else { return false }
            let bytes = bits / 8, tail = bits % 8
            guard host.prefix(bytes) == network.prefix(bytes) else { return false }
            return tail == 0 || (host[bytes] ^ network[bytes]) >> (8 - tail) == 0
        }

        func permitsExit(_ status: Status) -> Bool {
            guard claude_egress_ok, continuity_pending != true, probe_inconclusive != true,
                  ordinary_incomplete != true, ordinary_review_active != true else { return false }
            if ordinary_policy == nil {
                // Legacy strict grants still require the ordinary exit whenever checked.
                return ordinary_review == nil && claude_confirmation == nil
                    && status.observations?.ordinary_policy == nil
                    && status.observations?.ordinary_review == nil
                    && status.observations?.claude_confirmation == nil
                    && (status.desktop_continuity != true || global_exit_gate == true)
                    && (global_exit_gate != true || egress_checked) && (!egress_checked || egress_ok)
            }
            // Only accept the daemon's CIDR/IPv6 whitelist projection for this exact sample.
            guard ordinary_policy == "confirm_claude", global_exit_gate == true, egress_checked,
                  flclash?.mode == "global", foreign_permits?.isEmpty == true,
                  status.direct == true, status.desktop_continuity == true, status.exit_check == "claude",
                  status.require_global_mode == true, status.require_claudeguard == false,
                  status.flow_authorized == true, let published = status.observations,
                  published.checked_at == checked_at, published.tun == tun, published.route == route, published.proxy_up,
                  published.continuity_pending != true, published.probe_inconclusive != true,
                  published.ordinary_incomplete != true, published.ordinary_review_active != true,
                  published.flclash?.mode == "global",
                  published.foreign_permits?.isEmpty == true,
                  published.ordinary_policy == ordinary_policy, published.ordinary_review == ordinary_review,
                  published.global_exit_gate == true, published.egress_checked, published.egress_ok == egress_ok,
                  let ordinary = egress, !ordinary.isEmpty, published.egress == ordinary,
                  let ip = claude_egress, !ip.isEmpty, published.claude_egress == ip, published.claude_egress_ok,
                  let list = status.whitelist, let entry = published.claude_whitelist_entry,
                  list.contains(entry), matches(ip, entry),
                  published.claude_confirmation == claude_confirmation else { return false }
            if egress_ok {
                guard let ordinaryEntry = published.ordinary_whitelist_entry,
                      list.contains(ordinaryEntry), matches(ordinary, ordinaryEntry)
                else { return false }
            } else if published.ordinary_whitelist_entry != nil || !matches(ordinary, ordinary) { return false }
            if ordinary_review == nil { return egress_ok && claude_confirmation == nil }
            return ordinary_review == "verified" && claude_confirmation == ip
        }
    }
    let flow_grant: Grant?
    let killswitch, claude_block: Bool
    let direct: Bool?
    let `guard`: Guard
    // Non-null pending transactions are objects and fail decoding.
    let pending: NeverPending?
    struct NeverPending: Decodable {
        init(from decoder: Decoder) throws { throw CocoaError(.fileReadCorruptFile) }
    }

    struct Status: Decodable {
        let status_version: Int
        let phase: String
        let updated_at: Double
        let killswitch_complete, wanted_killswitch, claude_block: Bool
        let flow_authorized, direct, desktop_continuity, require_global_mode, require_claudeguard: Bool?
        let exit_check: String?
        let observations: Observation?
        let whitelist: [String]?
    }

    func permits(_ status: Status, config: String, now: Double, uptime: Double,
                 interfaceExists: (String) -> Bool) -> Bool {
        let g = self.guard
        let obs = g.observations
        guard let proof = flow_grant, proof.version == 1, proof.config == config,
              proof.ttl == 30, killswitch, !claude_block, g.enabled, !g.lockdown,
              !g.manual_required, g.check_error == nil, g.last_findings.isEmpty,
              status.status_version == 2, status.phase == "protected",
              status.killswitch_complete, status.wanted_killswitch, !status.claude_block,
              obs.proxy_up, obs.permitsExit(status), obs.ordinary_policy == nil || direct == true,
              obs.checked_at == proof.verified, g.last_verified == proof.verified,
              proof.verified <= g.last_check, obs.tun == obs.route,
              obs.tun.range(of: #"^utun[0-9]+$"#, options: .regularExpression) != nil
        else { return false }
        for timestamp in [proof.verified, g.last_check, status.updated_at] {
            let age = now - timestamp
            guard timestamp > 0, age >= 0, age < Double(proof.ttl), age < uptime else { return false }
        }
        return interfaceExists(obs.tun)
    }
}

struct FlowStore {
    private let root: String
    private let owner: uid_t

    init() { root = "/Library/NetGuard"; owner = 0 }
    #if NETGUARD_FILTER_TESTS
    init(testRoot: String, owner: uid_t) { root = testRoot; self.owner = owner }
    #endif

    private func trusted(_ fd: Int32, type: mode_t) -> stat? {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == owner,
              (info.st_mode & S_IFMT) == type, (info.st_mode & 0o022) == 0 else { return nil }
        return info
    }

    func permits(now: Double = Date().timeIntervalSince1970,
                 uptime: Double = ProcessInfo.processInfo.systemUptime,
                 interfaceExists: (String) -> Bool = { if_nametoindex($0) != 0 }) -> Bool {
        let flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
        let dir = open(root, flags | O_DIRECTORY)
        guard dir >= 0 else { return false }
        defer { close(dir) }
        guard trusted(dir, type: S_IFDIR) != nil else { return false }

        // A local veto can predate the state commit while an exit check is
        // in flight. Only a missing entry allows evaluation to continue.
        func noVeto() -> Bool {
            var info = stat()
            return fstatat(dir, "exit-veto", &info, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT
        }
        guard noVeto() else { return false }

        func decode<T: Decodable>(_ name: String) -> T? {
            let fd = openat(dir, name, flags)
            guard fd >= 0 else { return nil }
            defer { close(fd) }
            guard let file = trusted(fd, type: S_IFREG), file.st_size > 0,
                  file.st_size <= 512 * 1024 else { return nil }
            let size = Int(file.st_size)
            var data = Data(count: size)
            let count = data.withUnsafeMutableBytes { read(fd, $0.baseAddress, size) }
            guard count == size else { return nil }
            return try? JSONDecoder().decode(T.self, from: data)
        }

        // Read state last: a newly committed lockdown vetoes an older green status.
        guard let status: FlowSnapshot.Status = decode("status.json"),
              let snapshot: FlowSnapshot = decode("state.json") else { return false }
        let fd = openat(dir, "config.json", flags)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        guard let cfg = trusted(fd, type: S_IFREG), cfg.st_size > 0 else { return false }
        let ns = String(format: "%lld%09ld", Int64(cfg.st_mtimespec.tv_sec), cfg.st_mtimespec.tv_nsec)
        let stamp = "\(ns):\(cfg.st_size):\(cfg.st_ino)"
        return snapshot.permits(status, config: stamp, now: now, uptime: uptime,
                                interfaceExists: interfaceExists) && noVeto()
    }
}
