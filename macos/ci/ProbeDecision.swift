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

    static func main() {
        let args = CommandLine.arguments
        guard args.count == 4, let pid = Int32(args[1]), pid > 1,
              let now = Double(args[3]), let audit = token(pid: pid) else {
            print("missing-audit-token")
            exit(2)
        }
        guard let matched = ClaudeIdentity.lookup(audit) else {
            print("unresolved-signature")
            exit(3)
        }
        let store = FlowStore(testRoot: args[2], owner: getuid())
        let denied = FlowClassifier().shouldDrop(outbound: true, process: audit, app: nil) {
            store.permits(now: now, uptime: 600, interfaceExists: { $0 == "utun5" })
        }
        print((matched ? "target" : "control") + (denied ? " deny" : " allow"))
    }
}
