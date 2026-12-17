import Foundation
import NetworkExtension
import os

final class FilterDataProvider: NEFilterDataProvider {
    private let identities = FlowClassifier()
    private let store = FlowStore()
    private let evidence = Logger(subsystem: "com.netguard.flowguard.filter", category: "VMTest")

    static func settings() -> NEFilterSettings {
        // A wildcard excludes loopback on macOS. Include explicit connections to
        // local proxies so a locked Claude cannot reconnect via localhost.
        func rule(_ host: String?, _ prefix: Int) -> NEFilterRule {
            let endpoint = host.map { NWHostEndpoint(hostname: $0, port: "0") }
            let network = NENetworkRule(remoteNetwork: endpoint, remotePrefix: prefix,
                                        localNetwork: nil, localPrefix: 0,
                                        protocol: .any, direction: .outbound)
            return NEFilterRule(networkRule: network, action: .filterData)
        }
        return NEFilterSettings(rules: [rule("127.0.0.1", 8), rule("::1", 128), rule(nil, 0)],
                                defaultAction: .allow)
    }

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        guard GuestEnvironment.isGuest, ClaudeIdentity.requirement != nil else {
            completionHandler(CocoaError(.coderInvalidValue))
            return
        }
        apply(Self.settings(), completionHandler: completionHandler)
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        let test = filterConfiguration.vendorConfiguration?[GuestEnvironment.testKey] as? Bool == true
        let blocked = identities.shouldDrop(outbound: flow.direction == .outbound,
                                             process: flow.sourceProcessAuditToken,
                                             app: flow.sourceAppAuditToken) { !test && store.permits() }
        // An independent receiver must also see no connection. No content, URL,
        // remote address or audit token is logged. Only this guest test emits evidence.
        if test, blocked, let socket = flow as? NEFilterSocketFlow,
           let endpoint = socket.remoteEndpoint as? NWHostEndpoint,
           ["127.0.0.1", "::1", "::ffff:127.0.0.1"].contains(endpoint.hostname),
           let port = UInt16(endpoint.port), let token = flow.sourceProcessAuditToken,
           token.count == MemoryLayout<audit_token_t>.size {
            let audit = token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
            let pid = audit_token_to_pid(audit)
            evidence.notice("NG_VM_DROP pid=\(pid, privacy: .public) port=\(port, privacy: .public)")
        }
        return blocked ? .drop() : .allow()
    }
}

#if !NETGUARD_FILTER_TESTS
@main
enum FilterMain {
    static func main() {
        autoreleasepool { NEProvider.startSystemExtensionMode() }
        dispatchMain()
    }
}
#endif
