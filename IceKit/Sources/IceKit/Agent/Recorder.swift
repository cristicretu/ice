import Darwin
import Foundation

/// Whether an Ice is writing to a record right now. Without that, a quiet hour can't be told from an hour nobody recorded.
public enum Recorder: Hashable, Sendable {
    case running(since: Date)
    case stopped
    /// A sandbox doesn't let everybody see who has a file open.
    case unknown

    /// Call it with the record open: if macOS doesn't even name this program, it can't be believed about others.
    static func of(_ path: String) -> Recorder {
        var pids = [pid_t](repeating: 0, count: 64)
        let size = proc_listpidspath(UInt32(PROC_ALL_PIDS), 0, path, 0, &pids, Int32(pids.count * MemoryLayout<pid_t>.stride))
        let found = pids.prefix(max(0, Int(size)) / MemoryLayout<pid_t>.stride)
        // A sandbox may only show what is in it. Everybody else may see launchd, which always runs.
        var short = proc_bsdshortinfo()
        guard found.contains(getpid()), proc_pidinfo(1, PROC_PIDT_SHORTBSDINFO, 0, &short, Int32(MemoryLayout<proc_bsdshortinfo>.size)) > 0 else { return .unknown }
        for pid in found where pid != getpid() {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { continue }
            let name = withUnsafeBytes(of: info.pbi_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            if name.hasPrefix("Ice") { return .running(since: Date(timeIntervalSince1970: Double(info.pbi_start_tvsec))) }
        }
        return .stopped
    }
}
