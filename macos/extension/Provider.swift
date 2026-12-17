import Foundation
import NetworkExtension

final class FilterDataProvider: NEFilterDataProvider {
    private let identities = FlowClassifier()
    private let store = FlowStore()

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
        guard ClaudeIdentity.requirement != nil else {
            completionHandler(CocoaError(.coderInvalidValue))
            return
        }
        apply(Self.settings(), completionHandler: completionHandler)
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        let blocked = identities.shouldDrop(outbound: flow.direction == .outbound,
                                             process: flow.sourceProcessAuditToken,
                                             app: flow.sourceAppAuditToken) { store.permits() }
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
