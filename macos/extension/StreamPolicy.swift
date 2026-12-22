import Foundation

// Receives metadata and counts only, never the data or network endpoints.
struct FlowOrigin: Equatable {
    let process, app: Data?
}

final class StreamPolicy {
    enum Decision { case bypass, drop, inspect }

    private final class Entry {
        let origin: FlowOrigin
        var binding: FlowBinding
        var next = 0
        var busy = false
        var seen: TimeInterval
        init(_ origin: FlowOrigin, _ binding: FlowBinding, _ seen: TimeInterval) {
            self.origin = origin
            self.binding = binding
            self.seen = seen
        }
    }

    private let identities: FlowClassifier
    private let lock = NSLock()
    private var active = [UUID: Entry]()
    private let clock: () -> TimeInterval
    private final class Attempt {}
    private var opening = [UUID: Attempt]()

    init(identities: FlowClassifier = FlowClassifier(),
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.identities = identities
        self.clock = clock
    }

    func reset() {
        lock.withLock {
            active.removeAll()
            opening.removeAll()
        }
    }

    // The classifier calls the closure only for a positively identified
    // protected source. Unrelated traffic never consults the grant store.
    func open(_ id: UUID, origin: FlowOrigin, outbound: Bool, supported: Bool,
              denyOnly: Bool, read: () -> FlowBinding?) -> Decision {
        // A reset, cancellation or overlapping callback must also veto
        // an admission that is still resolving its source or reading files.
        let attempt = Attempt()
        var duplicate = false
        let reserved = lock.withLock {
            if opening.removeValue(forKey: id) != nil || active.removeValue(forKey: id) != nil {
                duplicate = true
                return false
            }
            guard opening.count < 512 else { return false }
            opening[id] = attempt
            return true
        }
        if duplicate { return .drop }
        var binding: FlowBinding?
        let veto = identities.shouldDrop(outbound: outbound, process: origin.process, app: origin.app) {
            guard reserved, supported, !denyOnly else { return false }
            binding = read()
            return binding != nil
        }
        return lock.withLock {
            if reserved {
                guard opening[id] === attempt else { return .drop }
                opening[id] = nil
            }
            guard !veto else { return .drop }
            guard let binding else { return .bypass }
            let now = clock()
            guard reserved, now.isFinite, now >= 0 else { return .drop }
            if active.count >= 512 {
                // A missing completion must not grow memory without bound.
                // A later callback for a retired entry is denied.
                active = active.filter { now - $0.value.seen < 300 }
            }
            guard active.count < 512 else { return .drop }
            active[id] = Entry(origin, binding, now)
            return .inspect
        }
    }

    func chunk(_ id: UUID, origin: FlowOrigin, offset: Int, length: Int, read: () -> FlowBinding?) -> Bool {
        verify(id, origin: origin, offset: offset, length: length, final: false, read: read)
    }

    func finish(_ id: UUID, origin: FlowOrigin, read: () -> FlowBinding?) -> Bool {
        verify(id, origin: origin, offset: 0, length: 0, final: true, read: read)
    }

    func cancel(_ id: UUID) {
        lock.withLock {
            opening[id] = nil
            active[id] = nil
        }
    }

    private func verify(_ id: UUID, origin: FlowOrigin, offset: Int, length: Int, final: Bool,
                        read: () -> FlowBinding?) -> Bool {
        let entry: Entry? = lock.withLock {
            guard opening.removeValue(forKey: id) == nil, let current = active[id],
                  !current.busy, origin == current.origin,
                  final || (offset == current.next && length > 0 && length < Int.max - current.next)
            else {
                active[id] = nil
                return nil
            }
            current.busy = true
            return current
        }
        guard let entry else { return false }

        // No lock is held while Security.framework or the snapshot reader
        // runs. A concurrent veto removes the same entry and wins on return.
        var candidate: FlowBinding?
        let veto = identities.shouldDrop(outbound: true, process: origin.process, app: origin.app) {
            candidate = read()
            return candidate != nil
        }
        return lock.withLock {
            guard active[id] === entry else { return false }
            let now = clock()
            guard !veto, let candidate, candidate.follows(entry.binding), now.isFinite, now >= entry.seen else {
                active[id] = nil
                return false
            }
            if final {
                active[id] = nil
            } else {
                entry.binding = candidate
                entry.next += length
                entry.seen = now
                entry.busy = false
            }
            return true
        }
    }
}
