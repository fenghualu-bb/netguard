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
    struct Observation: Decodable, Equatable {
        let proxy_up, claude_egress_ok, egress_checked, egress_ok: Bool
        let tun, route, tun_binding, identity, policy_key, claude_egress: String
        let egress: String?
        let enrollment_stamp: String?
        let watch_stamp: String?
        let checked_at: Double
        let path_changed, continuity_pending, probe_inconclusive, direct_unverified: Bool?
    }
    struct Enrollment: Decodable {
        let mode, target: String
        let enrolled: Bool
        let enrollment_stamp: String?
    }
    struct Review: Decodable {
        let code: String
        let matched, can_activate: Bool
        let valid_until: Double
    }
    let flow_grant: Grant?
    let killswitch, claude_block: Bool
    let `guard`: Guard
    // This preview does not support the legacy system-wide active or paused modes.
    let pending, strict: NeverPending?
    struct NeverPending: Decodable {
        init(from decoder: Decoder) throws { throw CocoaError(.fileReadCorruptFile) }
    }

    struct Status: Decodable {
        let status_version: Int
        let phase, exit_check: String
        let verification_ttl: Int
        let updated_at: Double
        let killswitch_complete, wanted_killswitch, claude_block, flow_authorized: Bool
        let strict: Enrollment
        let egress_review: Review
        let observations: Observation
        let pending: NeverPending?

        func matches(_ marker: String, now: Double) -> Bool {
            guard strict.mode == "off", !egress_review.can_activate else { return false }
            // Only the daemon evaluates the private target. An allow-list grant
            // or a previous observation cannot replace that exact verdict.
            return strict.enrolled && !strict.target.isEmpty && strict.enrollment_stamp == marker
                && observations.enrollment_stamp == marker
                && exit_check == "both" && observations.egress_checked && observations.egress_ok
                && observations.egress == observations.claude_egress
                && egress_review.code == "observed" && egress_review.matched
                && now < egress_review.valid_until
                && egress_review.valid_until <= observations.checked_at + Double(verification_ttl)
        }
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
              status.flow_authorized, status.verification_ttl == proof.ttl,
              status.observations == obs, status.updated_at >= g.last_check,
              status.exit_check == "both", obs.egress_checked, obs.egress_ok,
              obs.egress == obs.claude_egress,
              !obs.identity.isEmpty, !obs.tun_binding.isEmpty, !obs.policy_key.isEmpty,
              !obs.claude_egress.isEmpty, obs.path_changed != true, obs.continuity_pending != true,
              obs.probe_inconclusive != true, obs.direct_unverified != true,
              obs.proxy_up, obs.claude_egress_ok,
              obs.checked_at == proof.verified, g.last_verified == proof.verified,
              proof.verified <= g.last_check, obs.tun == obs.route,
              obs.tun.range(of: #"^utun[0-9]+$"#, options: .regularExpression) != nil
        else { return false }
        return current(status, now: now, uptime: uptime) && interfaceExists(obs.tun)
    }

    func current(_ status: Status, now: Double, uptime: Double) -> Bool {
        guard now.isFinite, uptime.isFinite, let proof = flow_grant,
              now < status.egress_review.valid_until else { return false }
        for timestamp in [proof.verified, self.guard.last_check, status.updated_at] {
            let age = now - timestamp
            guard timestamp > 0, age >= 0, age < Double(proof.ttl), age < uptime else { return false }
        }
        return true
    }
}

// Continuity is only a veto. A binding has no permission of its own and is
// never reconstructed from a client, URL, data buffer or previous verdict.
struct FlowBinding {
    let watcher, enrollment, config, identity, tunnel, policy: String
    let verified, checked, updated: Double

    func follows(_ prior: FlowBinding) -> Bool {
        watcher == prior.watcher && enrollment == prior.enrollment && config == prior.config &&
            identity == prior.identity && tunnel == prior.tunnel && policy == prior.policy &&
            verified >= prior.verified && checked >= prior.checked && updated >= prior.updated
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
              (info.st_mode & S_IFMT) == type, (info.st_mode & 0o022) == 0,
              type != S_IFREG || info.st_nlink == 1 else { return nil }
        return info
    }

    // Compare metadata only. No target digest, private configuration, or IP is logged.
    private func matchesEnrollment(_ status: FlowSnapshot.Status, in dir: Int32, now: Double) -> Bool {
        var info = stat()
        for flag in ["strict.required", "strict.fault", "strict.maintenance"] {
            guard fstatat(dir, flag, &info, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT else { return false }
        }
        func ns(_ t: timespec) -> String {
            String(format: "%lld%09ld", Int64(t.tv_sec), t.tv_nsec)
        }
        var stamps = [String]()
        for name in ["strict.target", "strict.bound"] {
            guard fstatat(dir, name, &info, AT_SYMLINK_NOFOLLOW) == 0,
                  info.st_uid == owner, (info.st_mode & S_IFMT) == S_IFREG, info.st_nlink == 1,
                  (info.st_mode & 0o077) == 0, info.st_size == 64 || info.st_size == 65 else { return false }
            stamps.append("\(info.st_dev)-\(info.st_ino)-\(ns(info.st_mtimespec))-\(ns(info.st_ctimespec))")
        }
        return stamps.count == 2 && status.matches(stamps.joined(separator: "/"), now: now)
    }

    func permits() -> Bool { binding() != nil }

    func binding() -> FlowBinding? {
        func sample() -> (Double, Double) {
            (Date().timeIntervalSince1970, ProcessInfo.processInfo.systemUptime)
        }
        return evaluate(start: sample(), finish: sample, interfaceExists: { if_nametoindex($0) != 0 })
    }

    #if NETGUARD_FILTER_TESTS
    func permits(now: Double, uptime: Double = 600, interfaceExists: (String) -> Bool,
                 finish: (() -> (Double, Double))? = nil) -> Bool {
        binding(now: now, uptime: uptime, interfaceExists: interfaceExists, finish: finish) != nil
    }

    func binding(now: Double, uptime: Double = 600, interfaceExists: (String) -> Bool,
                 finish: (() -> (Double, Double))? = nil) -> FlowBinding? {
        evaluate(start: (now, uptime), finish: finish ?? { (now, uptime) }, interfaceExists: interfaceExists)
    }
    #endif

    private func evaluate(start: (Double, Double), finish: () -> (Double, Double),
                          interfaceExists: (String) -> Bool) -> FlowBinding? {
        let (now, uptime) = start
        let flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
        let dir = open(root, flags | O_DIRECTORY)
        guard dir >= 0 else { return nil }
        defer { close(dir) }
        guard let opened = trusted(dir, type: S_IFDIR) else { return nil }

        var files: [(String, stat)] = []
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
            files.append((name, file))
            return try? JSONDecoder().decode(T.self, from: data)
        }

        // Read state last: a newly committed lockdown vetoes an older green status.
        guard let status: FlowSnapshot.Status = decode("status.json"),
              matchesEnrollment(status, in: dir, now: now),
              let snapshot: FlowSnapshot = decode("state.json") else { return nil }
        let fd = openat(dir, "config.json", flags)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        guard let cfg = trusted(fd, type: S_IFREG), cfg.st_size > 0 else { return nil }
        let ns = String(format: "%lld%09ld", Int64(cfg.st_mtimespec.tv_sec), cfg.st_mtimespec.tv_nsec)
        let stamp = "\(ns):\(cfg.st_size):\(cfg.st_ino)"
        guard snapshot.permits(status, config: stamp, now: now, uptime: uptime, interfaceExists: interfaceExists),
              matchesEnrollment(status, in: dir, now: now) else { return nil }
        files.insert(("config.json", cfg), at: 0)
        for (name, old) in files {
            var live = stat()
            guard fstatat(dir, name, &live, AT_SYMLINK_NOFOLLOW) == 0,
                  live.st_dev == old.st_dev, live.st_ino == old.st_ino,
                  live.st_size == old.st_size, live.st_nlink == 1,
                  live.st_ctimespec.tv_sec == old.st_ctimespec.tv_sec,
                  live.st_ctimespec.tv_nsec == old.st_ctimespec.tv_nsec else { return nil }
        }
        // An open directory descriptor can still refer to an old installation
        // after a rename. File comparisons within that directory cannot see it.
        let obs = status.observations
        var live = stat()
        guard lstat(root, &live) == 0, (live.st_mode & S_IFMT) == S_IFDIR,
              live.st_uid == owner, (live.st_mode & 0o022) == 0,
              live.st_dev == opened.st_dev, live.st_ino == opened.st_ino,
              let watcher = obs.watch_stamp, let marker = obs.enrollment_stamp,
              WatchLease.active(watcher, in: dir, owner: owner) else { return nil }
        let (end, finalUptime) = finish()
        let elapsed = finalUptime - uptime
        guard end >= now, elapsed >= 0, abs((end - now) - elapsed) < 0.25,
              snapshot.current(status, now: end, uptime: finalUptime) else { return nil }
        return FlowBinding(watcher: watcher, enrollment: marker, config: stamp, identity: obs.identity,
                           tunnel: obs.tun_binding, policy: obs.policy_key, verified: obs.checked_at,
                           checked: snapshot.guard.last_check, updated: status.updated_at)
    }
}
