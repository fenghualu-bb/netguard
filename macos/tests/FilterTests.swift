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
