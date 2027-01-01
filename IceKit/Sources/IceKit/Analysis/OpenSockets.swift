import Darwin
import Foundation

/// The connections that programs of this user have open right now, straight from the kernel.
///
/// Good for as long as the system extension isn't on. It sees no traffic, and nothing of what other users or macOS itself do.
public enum OpenSockets {
    public struct Socket: Hashable, Sendable {
        public let pid: Int32
        public let transport: TransportProtocol
        public let localHost: String
        public let localPort: UInt16
        public let remoteHost: String
        public let remotePort: UInt16

        /// Nothing says who began. A service's port on this side is a good hint.
        public var isInbound: Bool { localPort < 1_024 && remotePort >= 1_024 }
    }

    /// Those that lead somewhere. A socket that only listens doesn't count.
    public static func connected() -> Set<Socket> {
        var pids = [pid_t](repeating: 0, count: Int(proc_listallpids(nil, 0)) + 64)
        let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.stride))
        var found: Set<Socket> = []
        var files = [proc_fdinfo](repeating: proc_fdinfo(), count: 512)
        for pid in pids.prefix(Int(max(0, count))) where pid > 0 {
            for file in open(by: pid, &files) where file.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
                var info = socket_fdinfo()
                let size = Int32(MemoryLayout<socket_fdinfo>.size)
                guard proc_pidfdinfo(pid, file.proc_fd, PROC_PIDFDSOCKETINFO, &info, size) == size, let socket = Socket(pid, info.psi) else { continue }
                found.insert(socket)
            }
        }
        return found
    }

    private static func open(by pid: pid_t, _ files: inout [proc_fdinfo]) -> ArraySlice<proc_fdinfo> {
        let stride = MemoryLayout<proc_fdinfo>.stride
        while true {
            let bytes = Int(proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &files, Int32(files.count * stride)))
            // A full list may have been cut short.
            guard bytes == files.count * stride, files.count < 1 << 20 else { return files.prefix(max(0, bytes) / stride) }
            files = [proc_fdinfo](repeating: proc_fdinfo(), count: files.count * 2)
        }
    }
}

private extension OpenSockets.Socket {
    init?(_ pid: pid_t, _ info: socket_info) {
        let ends: in_sockinfo
        switch Int(info.soi_kind) {
        case SOCKINFO_TCP: (transport, ends) = (.tcp, info.soi_proto.pri_tcp.tcpsi_ini)
        case SOCKINFO_IN where info.soi_protocol == IPPROTO_UDP: (transport, ends) = (.udp, info.soi_proto.pri_in)
        default: return nil
        }
        // The kernel keeps ports the way they travel.
        remotePort = UInt16(truncatingIfNeeded: ends.insi_fport).byteSwapped
        guard remotePort > 0 else { return nil }
        localPort = UInt16(truncatingIfNeeded: ends.insi_lport).byteSwapped
        let isIPv4 = Int32(ends.insi_vflag) & INI_IPV4 != 0
        self.pid = pid
        remoteHost = isIPv4 ? Self.text(AF_INET, ends.insi_faddr.ina_46.i46a_addr4) : Self.text(AF_INET6, ends.insi_faddr.ina_6)
        localHost = isIPv4 ? Self.text(AF_INET, ends.insi_laddr.ina_46.i46a_addr4) : Self.text(AF_INET6, ends.insi_laddr.ina_6)
    }

    static func text<T>(_ family: Int32, _ address: T) -> String {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return withUnsafeBytes(of: address) { bytes in
            inet_ntop(family, bytes.baseAddress!, &text, socklen_t(text.count)).map { String(cString: $0) } ?? ""
        }
    }
}
