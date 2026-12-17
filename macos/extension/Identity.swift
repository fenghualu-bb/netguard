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

    // nil means attribution failed. Never cache a failed lookup or fall back to a PID.
    static func lookup(_ token: Data) -> Bool? {
        let attributes = [kSecGuestAttributeAudit as String: token] as CFDictionary
        var code: SecCode?
        var signed: SecStaticCode?
        var raw: CFDictionary?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &signed) == errSecSuccess, let signed,
              SecCodeCopySigningInformation(signed, SecCSFlags(rawValue: kSecCSSigningInformation), &raw) == errSecSuccess,
              let info = raw as? [String: Any], let identifier = info[kSecCodeInfoIdentifier as String] as? String
        else { return nil }
        guard identifiers.contains(identifier) else { return false }
        guard let signer = info[kSecCodeInfoTeamIdentifier as String] as? String,
              matches(team: signer, identifier: identifier), let requirement,
              SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return nil }
        return true
    }
}

final class FlowClassifier {
    private let resolve: (Data) -> Bool?
    private let clock: () -> TimeInterval
    private let lock = NSLock()
    private var cache = [Data: (target: Bool, expires: TimeInterval)]()

    init(resolve: @escaping (Data) -> Bool? = ClaudeIdentity.lookup,
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.resolve = resolve
        self.clock = clock
    }

    private func target(_ token: Data?) -> Bool {
        guard let token, token.count == MemoryLayout<audit_token_t>.size else { return false }
        let now = clock()
        lock.lock()
        let hit = cache[token]
        lock.unlock()
        if let hit, now < hit.expires { return hit.target }
        guard let match = resolve(token) else { return false }
        lock.lock()
        defer { lock.unlock() }
        if cache.count >= 512 { cache.removeAll(keepingCapacity: true) }
        cache[token] = (match, now + 5)
        return match
    }

    func shouldDrop(outbound: Bool, process: Data?, app: Data?, permits: () -> Bool) -> Bool {
        guard outbound, target(process) || (app != process && target(app)) else { return false }
        return !permits()
    }
}
