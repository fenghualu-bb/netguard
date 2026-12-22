// Disposable VM only. The receiver independently checks the TCP peer's
// PID and the kernel supplies the full audit token. This is NOT an NE callback.
import Darwin
import Foundation

@main
enum ProbeDecision {
    static func token(pid: pid_t) -> Data? {
        var port: mach_port_name_t = 0
        guard task_name_for_pid(mach_task_self_, pid, &port) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, port) }
        var audit = audit_token_t()
        let length = MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size
        var count = mach_msg_type_number_t(length)
        let result = withUnsafeMutablePointer(to: &audit) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: length) {
                task_info(port, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        guard result == KERN_SUCCESS, count == length else { return nil }
        return withUnsafeBytes(of: audit) { Data($0) }
    }

    // Hold one policy instance across a complete loss and revalidation.
    // The peer is real. All offsets and lengths here are synthetic.
    static func exerciseStream(pid: pid_t, audit: Data, store: FlowStore, now: Double) {
        let policy = StreamPolicy()
        let source = FlowOrigin(process: audit, app: nil)
        let first = UUID(), second = UUID()
        func read() -> FlowBinding? {
            store.binding(now: now, uptime: 600, interfaceExists: { $0 == "utun5" })
        }
        func start(_ id: UUID, _ count: Int) -> Bool {
            policy.open(id, origin: source, outbound: true, supported: true, denyOnly: false,
                        read: read) == .inspect &&
                policy.chunk(id, origin: source, offset: 0, length: count, read: read)
        }
        func requireStep(_ command: Int32, _ reply: Int32, _ check: () -> Bool) {
            guard getchar() == command, token(pid: pid) == audit, ClaudeIdentity.lookup(audit) == true,
                  check(), token(pid: pid) == audit, putchar(reply) == reply, fflush(stdout) == 0
            else { exit(4) }
        }
        requireStep(49, 65) { start(first, 32) }
        requireStep(50, 68) {
            !policy.chunk(first, origin: source, offset: 32, length: 8, read: read) &&
                start(second, 16) &&
                !policy.chunk(first, origin: source, offset: 32, length: 8, read: read)
        }
        requireStep(51, 68) {
            read() == nil && !policy.chunk(second, origin: source, offset: 16, length: 8, read: read)
        }
    }

    static func main() {
        let args = CommandLine.arguments
        let stream = args.count == 5 && args[4] == "--stream"
        guard args.count == 4 || stream, let pid = Int32(args[1]), pid > 1,
              let now = Double(args[3]), let audit = token(pid: pid) else {
            print("missing-audit-token")
            exit(2)
        }
        guard let matched = ClaudeIdentity.lookup(audit) else {
            print("unresolved-signature")
            exit(3)
        }
        let store = FlowStore(testRoot: args[2], owner: getuid())
        if stream {
            guard matched else { exit(3) }
            exerciseStream(pid: pid, audit: audit, store: store, now: now)
            return
        }
        let denied = FlowClassifier().shouldDrop(outbound: true, process: audit, app: nil) {
            store.permits(now: now, uptime: 600, interfaceExists: { $0 == "utun5" })
        }
        print((matched ? "target" : "control") + (denied ? " deny" : " allow"))
    }
}
