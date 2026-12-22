import Foundation
import NetworkExtension

@main
enum FilterTests {
    static var checks = 0
    static func check(_ result: @autoclosure () -> Bool, line: Int = #line) {
        precondition(result(), "Failed at line \(line)")
        checks += 1
    }

    static func enrolled(root: String, time: Double, witness: Bool) throws {
        let dir = URL(fileURLWithPath: root)
        let marker = dir.appendingPathComponent(witness ? "strict.bound" : "strict.target")
        let other = dir.appendingPathComponent(witness ? "strict.target" : "strict.bound")
        let status = dir.appendingPathComponent("status.json")
        let state = dir.appendingPathComponent("state.json")
        let green = try Data(contentsOf: status)
        let snapshot = try Data(contentsOf: state)
        let store = FlowStore(testRoot: root, owner: getuid())
        func allows(_ age: Double = 0, hook: () -> Void = {}) -> Bool {
            store.permits(now: time + age, uptime: 600, interfaceExists: { _ in hook(); return true })
        }
        check(allows())
        check(allows(29.99))
        check(!allows(30))
        var brief = try JSONSerialization.jsonObject(with: green) as! [String: Any]
        var proof = brief["egress_review"] as! [String: Any]
        proof["valid_until"] = time + 1
        brief["egress_review"] = proof
        try JSONSerialization.data(withJSONObject: brief).write(to: status)
        check(allows())
        check(!store.permits(now: time, uptime: 600, interfaceExists: { _ in true },
                             finish: { (time + 1, 601) }))
        try green.write(to: status)
        for name in ["before-marker", "mismatch"] {
            try Data(contentsOf: dir.appendingPathComponent(name)).write(to: status)
            check(!allows())
        }
        for (parent, key, value): (String, String, Any) in [
            ("strict", "mode", "paused"), ("strict", "enrolled", false),
            ("strict", "enrollment_stamp", "replaced"), ("strict", "target", ""),
            ("egress_review", "valid_until", time), ("egress_review", "valid_until", time + 90),
            ("egress_review", "matched", false), ("egress_review", "can_activate", true),
            ("observations", "identity", "different"), ("observations", "tun_binding", "other"),
            ("observations", "egress_checked", false), ("observations", "policy_key", "old"),
            ("observations", "enrollment_stamp", "old"),
            ("observations", "watch_stamp", "old"),
            ("observations", "egress", "203.0.113.11"), ("observations", "checked_at", time - 1)
        ] {
            var data = try JSONSerialization.jsonObject(with: green) as! [String: Any]
            var nested = data[parent] as! [String: Any]
            nested[key] = value
            data[parent] = nested
            try JSONSerialization.data(withJSONObject: data).write(to: status)
            check(!allows())
        }
        try green.write(to: status)
        for flag in ["strict.maintenance", "strict.required", "strict.fault"] {
            let file = dir.appendingPathComponent(flag)
            try Data().write(to: file)
            check(!allows())
            try FileManager.default.removeItem(at: file)
        }
        check(allows())
        for (file, bytes) in [(state, snapshot), (status, green)] {
            check(!allows(hook: { try! bytes.write(to: file, options: .atomic) }))
            check(allows())
        }
        let mark = try Data(contentsOf: marker)
        check(!allows(hook: {
            try! mark.write(to: marker, options: .atomic)
            check(chmod(marker.path, 0o600) == 0)
        }))
        check(!allows())
        try Data("invalid".utf8).write(to: marker)
        check(!allows())
        try Data(repeating: 97, count: 64).write(to: marker)
        check(chmod(marker.path, 0o600) == 0 && !allows())
        try FileManager.default.removeItem(at: marker)
        check(!allows())
        let prior = try Data(contentsOf: dir.appendingPathComponent("before-marker"))
        try prior.write(to: status)
        check(!allows())  // Either file alone, even with a replayed ordinary status.
        try green.write(to: status)
        try FileManager.default.createSymbolicLink(at: marker, withDestinationURL: state)
        check(!allows())
        try FileManager.default.removeItem(at: marker)
        try FileManager.default.removeItem(at: other)
        check(!allows())  // Both missing, last matching review.
        try prior.write(to: status)
        check(!allows())  // Both missing, ordinary allow-list grant.
        print("FlowGuard: \(checks) enrollment checks passed (\(marker.lastPathComponent), no live filter)")
    }

    static func attributionChanges() {
        for identifier in ClaudeIdentity.identifiers {
            func result(_ signer: String?, _ valid: Bool) -> ClaudeIdentity.Claim {
                ClaudeIdentity.claim(identifier: identifier, signer: signer, valid: valid)
            }
            check(result(ClaudeIdentity.team, true) == .target)
            check(result(ClaudeIdentity.team, false) == .disputed)
            check(result(nil, true) == .disputed)
            check(result("OTHER", true) == .disputed)
            check(ClaudeIdentity.claim(identifier: identifier + ".other", signer: nil, valid: false) == .other)
        }
        check(ClaudeIdentity.inspect(Data([7])) == .unknown)

        // Full tokens with identical PID bytes must remain independent.
        let subject = Data(repeating: 50, count: 32)
        var peer = subject
        peer[31] = 51
        var user: ClaudeIdentity.Claim = .disputed
        var helper: ClaudeIdentity.Claim = .other
        var reads = 0
        let classifier = FlowClassifier { $0 == subject ? user : helper }
        func drop(_ p: Data?, _ a: Data?, green: Bool = true) -> Bool {
            classifier.shouldDrop(outbound: true, process: p, app: a) { reads += 1; return green }
        }
        check(drop(subject, nil))
        check(drop(peer, subject))
        user = .unknown
        check(drop(subject, nil))
        check(!drop(peer, nil))
        user = .other
        check(drop(nil, subject))
        check(reads == 0)
        user = .target
        check(!drop(peer, subject))
        check(!drop(subject, subject))
        check(drop(subject, nil, green: false))
        check(reads == 3)
        helper = .unknown
        check(drop(subject, peer))
        check(drop(peer, subject))
        check(drop(Data([0]), subject))
        check(!drop(nil, peer))
        helper = .disputed
        check(drop(subject, peer))
        helper = .other
        check(drop(subject, peer))
        check(reads == 3)
        helper = .target
        check(!drop(subject, peer))

        // Re-enter while reading a green grant. The conflict invalidates the
        // outer flow even after a later flow has independently revalidated.
        check(classifier.shouldDrop(outbound: true, process: subject, app: nil) {
            user = .unknown
            check(drop(subject, nil))
            user = .target
            check(!drop(subject, nil))
            return true
        })
        check(!drop(subject, nil))
        helper = .other
        // Heavy unrelated traffic never fills the veto history.
        for n in 0..<600 {
            var unrelated = Data(repeating: 0, count: 32)
            unrelated[30] = UInt8(n >> 8)
            unrelated[31] = UInt8(n & 255)
            precondition(!drop(unrelated, nil))
        }
        user = .unknown
        check(drop(subject, nil))

        // Simulate capacity pressure from *protected* tokens while a check
        // is in flight. An evicted and re-added entry cannot revive the old flow.
        helper = .target
        user = .target
        check(classifier.shouldDrop(outbound: true, process: subject, app: nil) {
            for n in 0..<512 {
                var protected = Data(repeating: 4, count: 32)
                protected[30] = UInt8(n >> 8)
                protected[31] = UInt8(n & 255)
                precondition(drop(protected, nil, green: false))
            }
            check(!drop(subject, nil))
            return true
        })
        check(!drop(subject, nil))
    }

    static func streamChecks(root: String, time: Double) {
        let start = checks
        let store = FlowStore(testRoot: root, owner: getuid())
        func fresh() -> FlowBinding? {
            store.binding(now: time, interfaceExists: { $0 == "utun5" })
        }
        let green = fresh()!
        let token = Data(repeating: 1, count: MemoryLayout<audit_token_t>.size)
        let process = FlowOrigin(process: token, app: nil)
        let other = FlowOrigin(process: Data(repeating: 2, count: token.count), app: nil)
        var claim = ClaudeIdentity.Claim.target
        var now = 600.0
        let identities = FlowClassifier(resolve: { $0 == token ? claim : .other })
        let model = StreamPolicy(identities: identities, clock: { now })
        func admit(_ id: UUID, _ source: FlowOrigin = process, out: Bool = true, tcp: Bool = true,
                   deny: Bool = false, read: () -> FlowBinding? = { green }) -> StreamPolicy.Decision {
            model.open(id, origin: source, outbound: out, supported: tcp, denyOnly: deny, read: read)
        }
        func send(_ id: UUID, _ offset: Int, _ length: Int, _ source: FlowOrigin = process,
                  read: () -> FlowBinding? = { green }) -> Bool {
            model.chunk(id, origin: source, offset: offset, length: length, read: read)
        }
        func unused() -> FlowBinding? { preconditionFailure("unexpected grant read") }
        check(UInt(bitPattern: FilterDataProvider.peek) == UInt.max)
        for family in [AF_INET, AF_INET6] {
            check(FilterDataProvider.supports(family: family, type: SOCK_STREAM, proto: IPPROTO_TCP))
            check(!FilterDataProvider.supports(family: family, type: SOCK_STREAM, proto: 0))
            check(!FilterDataProvider.supports(family: family, type: SOCK_DGRAM, proto: IPPROTO_UDP))
        }
        check(!FilterDataProvider.supports(family: AF_UNIX, type: SOCK_STREAM, proto: IPPROTO_TCP))
        check(admit(UUID(), other, read: unused) == .bypass)
        check(admit(UUID(), other, tcp: false, deny: true, read: unused) == .bypass)
        check(admit(UUID(), out: false, read: unused) == .bypass)
        check(admit(UUID(), tcp: false, read: unused) == .drop)
        check(admit(UUID(), deny: true, read: unused) == .drop)
        check(admit(UUID(), read: { nil }) == .drop)
        let live = UUID()
        check(admit(live, read: fresh) == .inspect)
        for n in 0..<128 { check(send(live, n * 1024, 1024, read: fresh)) }
        check(model.finish(live, origin: process, read: fresh))
        check(!send(live, 128 * 1024, 1, read: unused))
        check(!model.finish(live, origin: process, read: unused))

        let fields = [green.watcher, green.enrollment, green.config, green.identity, green.tunnel, green.policy]
        for index in fields.indices {
            var f = fields
            f[index] += "-replaced"
            let changed = FlowBinding(watcher: f[0], enrollment: f[1], config: f[2], identity: f[3],
                                      tunnel: f[4], policy: f[5], verified: green.verified,
                                      checked: green.checked, updated: green.updated)
            let id = UUID()
            check(admit(id) == .inspect)
            check(send(id, 0, 8))
            check(!send(id, 8, 1, read: { changed }))
            check(!send(id, 8, 1, read: unused))
        }
        func renewed(_ v: Double, _ c: Double, _ u: Double) -> FlowBinding {
            FlowBinding(watcher: green.watcher, enrollment: green.enrollment, config: green.config,
                        identity: green.identity, tunnel: green.tunnel, policy: green.policy,
                        verified: time + v, checked: time + c, updated: time + u)
        }
        for old in [green, renewed(1, 4, 6), renewed(2, 3, 6), renewed(2, 4, 5)] {
            let id = UUID()
            check(admit(id) == .inspect)
            check(send(id, 0, 1, read: { renewed(2, 4, 6) }))
            check(!send(id, 1, 1, read: { old }))
            check(!send(id, 1, 1, read: unused))
        }
        for (offset, length) in [(-1, 2), (0, 1), (4, 5), (9, 1), (8, 0), (8, -1), (8, Int.max)] {
            let id = UUID()
            check(admit(id) == .inspect && send(id, 0, 8))
            check(!send(id, offset, length, read: unused))
            check(!send(id, 8, 1, read: unused))
        }
        let id = UUID()
        check(admit(id) == .inspect && !send(id, 0, 1, read: { nil }))
        check(!send(id, 0, 1, read: unused))
        check(admit(id) == .inspect && !model.finish(id, origin: process, read: { nil }))
        check(admit(id) == .inspect && !send(id, 0, 1, other, read: unused))
        check(admit(id) == .inspect && admit(id, read: unused) == .drop)
        check(!send(id, 0, 1, read: unused))
        for ref in [ClaudeIdentity.Claim.unknown, .other, .disputed] {
            check(admit(id) == .inspect)
            claim = ref
            check(!send(id, 0, 1, read: unused))
            claim = .target
            check(!send(id, 0, 1, read: unused))
        }
        check(admit(id, read: { model.reset(); return green }) == .drop)
        check(admit(id, read: { model.cancel(id); return green }) == .drop)
        check(admit(id, read: { check(!send(id, 0, 1, read: unused)); return green }) == .drop)
        check(admit(id) == .inspect)
        check(!send(id, 0, 1, read: { model.cancel(id); return green }))
        check(admit(id) == .inspect)
        check(!send(id, 0, 1, read: { check(!send(id, 0, 1, read: unused)); return green }))
        check(admit(id) == .inspect)
        now -= 1
        check(!send(id, 0, 1))
        now = .nan
        check(admit(id) == .drop)
        now = 600
        let full = (0..<512).map { _ in UUID() }
        check(full.allSatisfy { admit($0) == .inspect })
        check(admit(id) == .drop)
        check(admit(id, other, read: unused) == .bypass)
        now += 299
        check(send(full[0], 0, 1) && admit(id) == .drop)
        now += 1
        check(admit(id) == .inspect)
        check(send(full[0], 1, 1))
        check(!send(full[1], 0, 1, read: unused))
        model.reset()
        check(!send(id, 0, 1, read: unused))
        print("FlowGuard: \(checks - start) outbound checks included (synthetic callbacks, no live filter)")
    }

    static func main() throws {
        let args = CommandLine.arguments
        let root = args[1]
        let time = Double(args[2])!
        if args.count == 5, ["watch-live", "watch-stale"].contains(args[4]) {
            let store = FlowStore(testRoot: root, owner: getuid())
            let allowed = store.permits(now: time, interfaceExists: { _ in true })
            check(allowed == (args[4] == "watch-live"))
            print("FlowGuard: process lock \(args[4]) verified")
            return
        }
        if args.count == 5, ["enrolled", "witness"].contains(args[4]) {
            try enrolled(root: root, time: time, witness: args[4] == "witness")
            return
        }
        streamChecks(root: root, time: time)
        let app = URL(fileURLWithPath: args[3])
        let nested = app.appendingPathComponent("Contents/Library/SystemExtensions/" +
                                                FilterControl.providerID + ".systemextension")
        let host = Bundle(url: app)!
        let provider = Bundle(url: nested)!
        check(host.bundleIdentifier == "com.netguard.flowguard")
        check(provider.bundleIdentifier == FilterControl.providerID)
        let network = provider.infoDictionary!["NetworkExtension"] as! [String: Any]
        let classes = network["NEProviderClasses"] as! [String: String]
        let name = classes["com.apple.networkextension.filter-data"]!
        check(NSClassFromString(name) === FilterDataProvider.self)
        check(name == NSStringFromClass(FilterDataProvider.self))
        check(provider.executableURL != nil && host.executableURL != nil)
        for bundle in [host, provider] {
            check(FileManager.default.isExecutableFile(atPath: bundle.executableURL!.path))
            check(!FileManager.default.fileExists(atPath: bundle.bundlePath + "/Contents/embedded.provisionprofile"))
        }
        let settings = FilterDataProvider.settings()
        check(settings.defaultAction == .allow)
        check(settings.rules.count == 3)
        for rule in settings.rules {
            check(rule.action == .filterData && rule.networkRule.matchDirection == .outbound)
        }
        let config = FilterControl.makeConfig()
        check(!GuestEnvironment.recognized(hypervisor: 0, model: "Mac14,2"))
        check(!GuestEnvironment.recognized(hypervisor: nil, model: ""))
        check(GuestEnvironment.recognized(hypervisor: 1, model: ""))
        check(GuestEnvironment.recognized(hypervisor: nil, model: "VirtualMac2,1"))
        check(config.vendorConfiguration == nil)
        let testConfig = FilterControl.makeConfig(denyOnly: true)
        check(testConfig.vendorConfiguration?[GuestEnvironment.testKey] as? Bool == true)
        check(FilterControl.canManage(testConfig, enabled: true))
        check(FilterControl.canManage(config, enabled: true))
        check(FilterControl.canManage(nil, enabled: false))
        check(!FilterControl.canManage(nil, enabled: true))
        config.filterPackets = true
        check(!FilterControl.canManage(config, enabled: false))
        config.filterPackets = false
        config.filterDataProviderBundleIdentifier = "org.example.other"
        check(!FilterControl.canManage(config, enabled: true))

        check(ClaudeIdentity.requirement != nil)
        // Use the Darwin kernel's own token for this test process. No Claude launch.
        var audit = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &audit) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        check(result == KERN_SUCCESS)
        let selfToken = withUnsafeBytes(of: audit) { Data($0) }
        check(ClaudeIdentity.lookup(selfToken) == false)
        for id in ClaudeIdentity.identifiers {
            check(ClaudeIdentity.matches(team: ClaudeIdentity.team, identifier: id))
            check(!ClaudeIdentity.matches(team: "OTHER", identifier: id))
            check(!ClaudeIdentity.matches(team: ClaudeIdentity.team, identifier: id + ".fake"))
        }
        check(!ClaudeIdentity.matches(team: ClaudeIdentity.team, identifier: "com.apple.Safari"))
        let token = Data(repeating: 1, count: 32)
        var other = token
        other[31] = 2 // different audit token, same PID bytes
        let unknown = Data(repeating: 3, count: 32)
        attributionChanges()
        var lookups = 0, reads = 0
        let classifier = FlowClassifier(resolve: { value in
            lookups += 1
            return value == unknown ? .unknown : value == token ? .target : .other
        })
        func drop(_ p: Data?, _ a: Data?, good: Bool = false, out: Bool = true) -> Bool {
            classifier.shouldDrop(outbound: out, process: p, app: a) { reads += 1; return good }
        }
        check(!drop(token, token, out: false))
        check(!drop(Data([1]), nil))
        check(!drop(nil, nil))
        check(lookups == 0 && reads == 0)
        check(!drop(other, other))
        check(!drop(unknown, other))
        check(!drop(unknown, nil))
        check(lookups == 4 && reads == 0)
        check(drop(token, nil))
        check(drop(other, token))
        check(!drop(token, other, good: true))
        check(drop(token, other))
        check(reads == 4 && lookups == 11)
        check(drop(nil, token))
        check(lookups == 12)

        let dir = URL(fileURLWithPath: root)
        let state = dir.appendingPathComponent("state.json")
        let status = dir.appendingPathComponent("status.json")
        let cfg = dir.appendingPathComponent("config.json")
        let good = try Data(contentsOf: state)
        let green = try Data(contentsOf: status)
        let snapshot = try JSONSerialization.jsonObject(with: good) as! [String: Any]
        let store = FlowStore(testRoot: root, owner: getuid())
        func permits(_ age: Double = 0, uptime: Double = 100, tun: String = "utun5") -> Bool {
            store.permits(now: time + age, uptime: uptime, interfaceExists: { $0 == tun })
        }
        check(permits())
        check(permits(29.99))
        check(!permits(30))
        check(!permits(-1))
        check(!permits(4, uptime: 3))
        check(!permits(tun: "utun6"))
        func delayed(_ wall: Double, _ elapsed: Double) -> Bool {
            store.permits(now: time + 29, uptime: 600, interfaceExists: { _ in true },
                          finish: { (time + 29 + wall, 600 + elapsed) })
        }
        check(delayed(0.5, 0.5))
        check(!delayed(1, 1))
        check(!delayed(-0.1, 0))
        check(!delayed(0.5, 0))
        check(!delayed(0, 0.5))
        check(!delayed(.nan, 0))
        check(!delayed(0, .infinity))
        // The harness supplies a temporary fixture directory. Moving it
        // leaves every file under the original dirfd unchanged.
        let sibling = dir.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        precondition(root != "/Library/NetGuard" && FileManager.default.fileExists(atPath: dir.appendingPathComponent("locked").path))
        let moved = store.permits(now: time, uptime: 600, interfaceExists: { _ in
            try! FileManager.default.moveItem(at: dir, to: sibling)
            return true
        })
        try FileManager.default.moveItem(at: sibling, to: dir)
        check(!moved)
        check(permits())
        check(!FlowStore(testRoot: root, owner: 0).permits(now: time, interfaceExists: { _ in true }))
        try Data(contentsOf: dir.appendingPathComponent("locked")).write(to: state)
        check(!permits())
        func patch(_ parent: String?, _ key: String, _ value: Any) throws {
            var data = snapshot
            if let parent {
                var obj = snapshot[parent] as! [String: Any]
                obj[key] = value
                data[parent] = obj
            } else {
                data[key] = value
            }
            try JSONSerialization.data(withJSONObject: data).write(to: state)
            check(!permits())
        }
        try patch(nil, "pending", ["prev": [:]])
        try patch(nil, "strict", ["mode": "paused"])
        try patch(nil, "flow_grant", NSNull())
        try patch(nil, "claude_block", true)
        try patch(nil, "killswitch", false)
        try patch("flow_grant", "version", 2)
        try patch("flow_grant", "ttl", 3000)
        try patch("guard", "enabled", false)
        try patch("guard", "lockdown", true)
        try patch("guard", "manual_required", true)
        try patch("guard", "last_findings", ["bad"])
        try patch("guard", "check_error", "error")
        try patch("guard", "last_verified", time - 1)
        try good.write(to: state)
        var stale = try JSONSerialization.jsonObject(with: green) as! [String: Any]
        stale["phase"] = "degraded"
        try JSONSerialization.data(withJSONObject: stale).write(to: status)
        check(!permits())
        try green.write(to: status)
        check(permits())
        try Data("broken".utf8).write(to: state)
        check(!permits())
        try Data(repeating: 32, count: 524289).write(to: state)
        check(!permits())
        try good.write(to: state)
        check(chmod(state.path, 0o666) == 0 && !permits())
        check(chmod(state.path, 0o644) == 0 && permits())
        try FileManager.default.removeItem(at: state)
        check(!permits())
        let copy = dir.appendingPathComponent("copy")
        try good.write(to: copy)
        try FileManager.default.createSymbolicLink(at: state, withDestinationURL: copy)
        check(!permits())
        try FileManager.default.removeItem(at: state)
        try good.write(to: state)
        check(permits())
        try Data(contentsOf: cfg).write(to: cfg, options: .atomic)
        check(!permits())
        print("FlowGuard: \(checks) checks passed (synthetic registration, no live filter)")
    }
}
