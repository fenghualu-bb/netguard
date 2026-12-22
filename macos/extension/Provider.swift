import Foundation
import NetworkExtension
import os

final class FilterDataProvider: NEFilterDataProvider {
    private let streams = StreamPolicy()
    private let store = FlowStore()
    private let evidence = Logger(subsystem: "com.netguard.flowguard.filter", category: "VMTest")
    // Preserve the SDK's NSUInteger bit pattern through the Swift Int API.
    static let peek = Int(truncatingIfNeeded: NEFilterFlowBytesMax)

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
        streams.reset()
        guard GuestEnvironment.isGuest, ClaudeIdentity.requirement != nil else {
            completionHandler(CocoaError(.coderInvalidValue))
            return
        }
        apply(Self.settings(), completionHandler: completionHandler)
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        streams.reset()
        completionHandler()
    }

    private func origin(_ flow: NEFilterFlow) -> FlowOrigin {
        FlowOrigin(process: flow.sourceProcessAuditToken, app: flow.sourceAppAuditToken)
    }

    static func supports(family: Int32, type: Int32, proto: Int32) -> Bool {
        (family == AF_INET || family == AF_INET6) && type == SOCK_STREAM && proto == IPPROTO_TCP
    }

    private func supports(_ flow: NEFilterFlow) -> Bool {
        guard let socket = flow as? NEFilterSocketFlow, flow.direction == .outbound else { return false }
        return Self.supports(family: socket.socketFamily, type: socket.socketType, proto: socket.socketProtocol)
    }

    private var denyOnly: Bool {
        filterConfiguration.vendorConfiguration?[GuestEnvironment.testKey] as? Bool == true
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        let test = denyOnly
        let decision = streams.open(flow.identifier, origin: origin(flow), outbound: flow.direction == .outbound,
                                    supported: supports(flow), denyOnly: test) { store.binding() }
        // An independent receiver must also see no connection. No content, URL,
        // remote address or audit token is logged. Only this guest test emits evidence.
        if test, decision == .drop, let socket = flow as? NEFilterSocketFlow,
           let endpoint = socket.remoteEndpoint as? NWHostEndpoint,
           ["127.0.0.1", "::1", "::ffff:127.0.0.1"].contains(endpoint.hostname),
           let port = UInt16(endpoint.port), let token = flow.sourceProcessAuditToken,
           token.count == MemoryLayout<audit_token_t>.size {
            let audit = token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
            let pid = audit_token_to_pid(audit)
            evidence.notice("NG_VM_DROP pid=\(pid, privacy: .public) port=\(port, privacy: .public)")
        }
        switch decision {
        case .bypass: return .allow()
        case .drop: return .drop()
        case .inspect:
            return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0,
                                      filterOutbound: true, peekOutboundBytes: Self.peek)
        }
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int,
                                     readBytes: Data) -> NEFilterDataVerdict {
        let length = readBytes.count
        guard !denyOnly, supports(flow) else {
            streams.cancel(flow.identifier)
            return .drop()
        }
        let allowed = streams.chunk(flow.identifier, origin: origin(flow), offset: offset,
                                    length: length) { store.binding() }
        guard allowed else { return .drop() }
        // Permit just this chunk. Never allow all subsequent bytes.
        return NEFilterDataVerdict(passBytes: length, peekBytes: Self.peek)
    }

    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        guard !denyOnly, supports(flow) else {
            streams.cancel(flow.identifier)
            return .drop()
        }
        let complete = streams.finish(flow.identifier, origin: origin(flow)) { store.binding() }
        return complete ? .allow() : .drop()
    }

    // Inbound inspection is never requested. Unexpected delivery is not
    // evidence of a fresh outbound grant.
    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int,
                                    readBytes: Data) -> NEFilterDataVerdict {
        streams.cancel(flow.identifier)
        return .drop()
    }

    override func handleInboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        streams.cancel(flow.identifier)
        return .drop()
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
