import Foundation
import Security

struct ClaudeIdentity {
    static let team = "Q6L2SF6YDW"
    static let identifiers: Set<String> = [
        "com.anthropic.claudefordesktop",
        "com.anthropic.claudefordesktop.helper",
        "com.anthropic.claude-code"
    ]

    static func matches(team: String, identifier: String) -> Bool {
        team == self.team && identifiers.contains(identifier)
    }

    // Require Apple's Developer ID chain as well as the signed Team ID and identifier.
    static let requirement: SecRequirement? = {
        let ids = identifiers.sorted().map { "identifier \"\($0)\"" }.joined(separator: " or ")
        let rule = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists" +
            " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" +
            " and certificate leaf[subject.OU] = \"\(team)\" and (\(ids))"
        var result: SecRequirement?
        guard SecRequirementCreateWithString(rule as CFString, [], &result) == errSecSuccess else { return nil }
        return result
    }()

    enum Claim { case target, other, unknown, disputed }

    // A protected identifier with missing or contradictory signing evidence
    // must not become an ordinary application, even with a fresh network grant.
    static func claim(identifier: String, signer: String?, valid: @autoclosure () -> Bool) -> Claim {
        guard identifiers.contains(identifier) else { return .other }
        guard let signer, matches(team: signer, identifier: identifier), valid() else { return .disputed }
        return .target
    }

    static func inspect(_ token: Data) -> Claim {
        guard token.count == MemoryLayout<audit_token_t>.size else { return .unknown }
        let attributes = [kSecGuestAttributeAudit as String: token] as CFDictionary
        var code: SecCode?
        var signed: SecStaticCode?
        var raw: CFDictionary?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &signed) == errSecSuccess, let signed,
              SecCodeCopySigningInformation(signed, SecCSFlags(rawValue: kSecCSSigningInformation), &raw) == errSecSuccess,
              let info = raw as? [String: Any], let identifier = info[kSecCodeInfoIdentifier as String] as? String
        else { return .unknown }
        return claim(identifier: identifier, signer: info[kSecCodeInfoTeamIdentifier as String] as? String,
                     valid: requirement.map { SecCodeCheckValidity(code, [], $0) == errSecSuccess } ?? false)
    }

    // Diagnostic receiver only. Inconclusive evidence cannot pass either control.
    static func lookup(_ token: Data) -> Bool? {
        switch inspect(token) {
        case .target: return true
        case .other: return false
        case .disputed, .unknown: return nil
        }
    }
}

final class FlowClassifier {
    typealias Claim = ClaudeIdentity.Claim
    private let resolve: (Data) -> Claim
    private let lock = NSLock()
    // Vetoes only. A previous signature is never a reason to allow a new flow.
    private var history = [Data: (created: UInt64, lastSeen: UInt64, conflict: UInt64)]()
    private var serial: UInt64 = 0

    init(resolve: @escaping (Data) -> Claim = ClaudeIdentity.inspect) {
        self.resolve = resolve
    }

    // Called with the lock held. Unrelated traffic cannot evict a protected token.
    private func observe(_ token: Data, _ claim: Claim, previous: UInt64?) -> Claim {
        let old = history[token]
        guard old != nil || previous != nil || claim == .target || claim == .disputed else { return claim }
        if old == nil, history.count >= 512,
           let oldest = history.min(by: { $0.value.lastSeen < $1.value.lastSeen }) {
            history.removeValue(forKey: oldest.key)
        }
        serial += 1
        let trusted = claim == .target && (previous == nil || old?.created == previous)
        history[token] = (old?.created ?? serial, serial, trusted ? old?.conflict ?? 0 : serial)
        return trusted ? .target : .disputed
    }

    func shouldDrop(outbound: Bool, process: Data?, app: Data?, permits: () -> Bool) -> Bool {
        guard outbound else { return false }
        let tokens = [process, app == process ? nil : app].compactMap { $0 }
        guard !tokens.isEmpty else { return false }
        let (start, previous) = lock.withLock { (serial, tokens.map { history[$0]?.created }) }
        // Do not hold the history lock across Security.framework or file I/O.
        let claims = tokens.map { $0.count == MemoryLayout<audit_token_t>.size ? resolve($0) : .unknown }
        let (evidence, observed) = lock.withLock {
            let decisions = tokens.indices.map { observe(tokens[$0], claims[$0], previous: previous[$0]) }
            return (decisions, serial)
        }
        if evidence.contains(.disputed) { return true }
        guard evidence.contains(.target) else { return false }
        guard !evidence.contains(.unknown), permits() else { return true }
        // Reject a grant that overlapped a conflicting observation, even if a
        // second resolver has already confirmed that token again.
        return lock.withLock {
            zip(tokens, evidence).contains { token, claim in
                if let entry = history[token] {
                    return entry.created > observed || entry.conflict > start || claim != .target
                }
                return claim == .target
            }
        }
    }
}
