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
        let proxy_up, claude_egress_ok, egress_checked, egress_ok: Bool
        let tun, route: String
        let checked_at: Double
    }
    let flow_grant: Grant?
    let killswitch, claude_block: Bool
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
              obs.proxy_up, obs.claude_egress_ok, !obs.egress_checked || obs.egress_ok,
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
