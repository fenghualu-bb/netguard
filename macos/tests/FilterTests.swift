import Foundation
import NetworkExtension

@main
enum FilterTests {
    static var checks = 0
    static func check(_ result: @autoclosure () -> Bool, line: Int = #line) {
        precondition(result(), "Failed at line \(line)")
        checks += 1
    }

    static func main() throws {
        let args = CommandLine.arguments
        let root = args[1]
        let time = Double(args[2])!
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
        var now = 0.0, lookups = 0, reads = 0
        let classifier = FlowClassifier(resolve: { value in
            lookups += 1
            return value == unknown ? nil : value == token
        }, clock: { now })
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
        check(lookups == 3 && reads == 0)
        check(drop(token, nil))
        check(drop(other, token))
        check(!drop(token, other, good: true))
        check(drop(token, other))
        check(reads == 4 && lookups == 4)
        now += 5
        check(drop(nil, token))
        check(lookups == 5)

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
        check(!FlowStore(testRoot: root, owner: 0).permits(now: time, interfaceExists: { _ in true }))
        let veto = dir.appendingPathComponent("exit-veto")
        try Data().write(to: veto)
        check(chmod(veto.path, 0) == 0)
        check(!store.permits(now: time, uptime: 100, interfaceExists: { _ in
            preconditionFailure("Existing veto must reject before evaluating the interface")
        }))
        try FileManager.default.removeItem(at: veto)
        try FileManager.default.createSymbolicLink(at: veto, withDestinationURL: dir.appendingPathComponent("missing"))
        check(!permits())
        try FileManager.default.removeItem(at: veto)
        var vetoWritten = false
        check(!store.permits(now: time, uptime: 100, interfaceExists: { _ in
            vetoWritten = FileManager.default.createFile(atPath: veto.path, contents: Data())
            return true
        }))
        check(vetoWritten)
        try FileManager.default.removeItem(at: veto)
        check(permits())
        for name in ["pending-1", "pending-2", "review-state"] {
            try Data(contentsOf: dir.appendingPathComponent(name)).write(to: state)
            check(!permits(1)) // Even the new grant cannot use a stale green status.
        }
        try Data(contentsOf: dir.appendingPathComponent("review-status")).write(to: status)
        check(permits(1))
        check(!permits(31))
        try good.write(to: state)
        check(!permits(1))
        try green.write(to: status)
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

        // Pair both files with the same fake clock. A green heartbeat alone must
        // not let an unresolved ordinary exit through the old strict policy.
        let baseline = try JSONSerialization.jsonObject(with: green) as! [String: Any]
        func review(_ changes: [String: Any] = [:], published: [String: Any] = [:],
                    fields: [String: Any] = [:], allowed: Bool = false, line: Int = #line) throws {
            var row = snapshot
            var guardInfo = row["guard"] as! [String: Any]
            var obs = guardInfo["observations"] as! [String: Any]
            let evidence: [String: Any] = [
                "global_exit_gate": true, "egress_checked": true, "egress_ok": false,
                "ordinary_policy": "confirm_claude", "ordinary_review": "verified",
                "claude_confirmation": obs["claude_egress"]!
            ]
            obs.merge(evidence) { _, new in new }
            obs.merge(changes) { _, new in new }
            guardInfo["observations"] = obs
            row["guard"] = guardInfo
            var view = baseline
            view["desktop_continuity"] = true
            var result = view["observations"] as! [String: Any]
            result.merge(obs) { _, new in new }
            result.merge(published) { _, new in new }
            view["observations"] = result
            view.merge(fields) { _, new in new }
            try JSONSerialization.data(withJSONObject: row).write(to: state)
            try JSONSerialization.data(withJSONObject: view).write(to: status)
            check(permits() == allowed, line: line)
        }
        try review(allowed: true)
        try review(["ordinary_policy": NSNull(), "ordinary_review": NSNull(), "claude_confirmation": NSNull()])
        try review(["ordinary_policy": "unknown"])
        try review(["global_exit_gate": false])
        try review(["egress_checked": false])
        try review(["egress": NSNull()])
        try review(["egress": "not-an-address"])
        try review(["ordinary_review": "pending"])
        try review(["ordinary_review": "failed"])
        try review(["ordinary_review": NSNull(), "claude_confirmation": NSNull()])
        try review(["claude_confirmation": NSNull()])
        try review(["claude_confirmation": "192.0.2.71"])
        try review(["claude_egress": "192.0.2.71", "claude_confirmation": "192.0.2.71"])
        try review(["claude_egress_ok": false])
        try review(["continuity_pending": true])
        try review(["probe_inconclusive": true])
        try review(["ordinary_incomplete": true])
        try review(["ordinary_review_active": true])
        try review(["flclash": ["mode": "rule"]])
        try review(["foreign_permits": [["other", "unexpected"]]])
        try review(published: ["checked_at": time - 1])
        try review(published: ["proxy_up": false])
        try review(published: ["claude_egress": "192.0.2.71"])
        try review(published: ["claude_whitelist_entry": NSNull()])
        try review(fields: ["whitelist": []])
        try review(fields: ["desktop_continuity": false])
        try review(fields: ["direct": false])
        try review(fields: ["flow_authorized": false])
        try review(fields: ["exit_check": "both"])
        for (ip, cidr, allowed) in [
            ("203.0.113.127", "203.0.113.0/25", true),
            ("203.0.113.128", "203.0.113.0/25", false),
            ("2001:db8::1", "2001:db8::/64", true),
            ("2001:db8::1", "2001:db8:0:0::1", true),
            ("2001:db8::1", "2001:db8::/129", false),
            ("2001:db8::1", "203.0.113.0/24", false),
            ("203.0.113.10\0invalid", "203.0.113.10", false)
        ] {
            try review(["claude_egress": ip, "claude_confirmation": ip],
                       published: ["claude_whitelist_entry": cidr], fields: ["whitelist": [cidr]],
                       allowed: allowed)
        }
        let stable: [String: Any] = [
            "egress": "203.0.113.10", "egress_ok": true,
            "ordinary_review": NSNull(), "claude_confirmation": NSNull()
        ]
        let entry = ["ordinary_whitelist_entry": "203.0.113.10"]
        try review(stable, published: entry, allowed: true)
        try review(stable.merging(["ordinary_review": "pending"]) { _, new in new }, published: entry)
        try review(stable.merging(["ordinary_review": "failed"]) { _, new in new }, published: entry)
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
        print("FlowGuard: \(checks) checks passed (no registration, no live filter)")
    }
}
