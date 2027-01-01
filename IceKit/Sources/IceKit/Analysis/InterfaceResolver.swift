import Darwin
import Foundation
import Network
import Synchronization

/// O(1) local IP -> network interface (`en0`, `en5`, `utun4`, etc.) and active VPN tunnel resolver.
/// Refreshes via `getifaddrs` automatically on `NWPathMonitor` changes so `NEFilterDataProvider`
/// performs zero syscalls per socket.
public final class InterfaceResolver: @unchecked Sendable {
    public static let shared = InterfaceResolver()

    public struct InterfaceInfo: Hashable, Sendable {
        public let name: String
        public let isVPN: Bool
    }

    private struct State: Sendable {
        var ipToInterface: [String: InterfaceInfo] = [:]
        var activeVPNInterfaces: [String] = []
        var primaryInterface: String?
        var started = false
    }

    private let state = Mutex(State())
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "com.mihaicristian.ice.interface-resolver", qos: .utility)

    private init() {
        refresh()
    }

    public func startMonitoring() {
        let shouldStart = state.withLock { s -> Bool in
            guard !s.started else { return false }
            s.started = true
            return true
        }
        guard shouldStart else { return }
        monitor.pathUpdateHandler = { [weak self] path in
            // In the order in which macOS prefers them.
            let primary = path.availableInterfaces.first { $0.type != .loopback && !Self.isVPNInterfaceName($0.name) }?.name
            self?.state.withLock { $0.primaryInterface = primary }
            self?.refresh()
        }
        monitor.start(queue: queue)
    }

    public func refresh() {
        var addrList: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&addrList) == 0, let first = addrList else { return }
        defer { freeifaddrs(addrList) }

        var map: [String: InterfaceInfo] = [:]
        var vpnSet: Set<String> = []

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            defer { ptr = current.pointee.ifa_next }
            guard let namePtr = current.pointee.ifa_name,
                  let sa = current.pointee.ifa_addr else { continue }

            let flags = Int32(current.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_RUNNING) != 0 else { continue }

            let ifName = String(cString: namePtr)
            let family = Int32(sa.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }

            var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let saLen: socklen_t = family == AF_INET
                ? socklen_t(MemoryLayout<sockaddr_in>.size)
                : socklen_t(MemoryLayout<sockaddr_in6>.size)
            guard getnameinfo(sa, saLen, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 else {
                continue
            }
            let nulIdx = hostBuf.firstIndex(of: 0) ?? hostBuf.endIndex
            var ipStr = String(decoding: hostBuf[..<nulIdx].map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if let pct = ipStr.firstIndex(of: "%") {
                ipStr = String(ipStr[..<pct])
            }
            guard !ipStr.isEmpty else { continue }

            let isVPN = Self.isVPNInterfaceName(ifName)
            map[ipStr] = InterfaceInfo(name: ifName, isVPN: isVPN)

            if isVPN && !Self.isLinkLocalOrLoopback(ipStr) {
                vpnSet.insert(ifName)
            }
        }

        state.withLock { s in
            s.ipToInterface = map
            s.activeVPNInterfaces = vpnSet.sorted()
        }
    }

    /// The network an address on this Mac belongs to. Nil when the address isn't known (yet), because a guess could be wrong.
    public func resolve(localIP: String) -> InterfaceInfo? { state.withLock { $0.ipToInterface[localIP] } }

    /// The network that macOS prefers now, leaving out VPNs. Nil until ``startMonitoring()`` has heard from the system.
    public var primaryInterface: String? { state.withLock { $0.primaryInterface } }

    public var hasActiveVPNTunnel: Bool {
        state.withLock { !$0.activeVPNInterfaces.isEmpty }
    }

    public var activeVPNInterfaces: [String] {
        state.withLock { $0.activeVPNInterfaces }
    }

    public static func isVPNInterfaceName(_ name: String) -> Bool {
        name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp")
    }

    private static func isLinkLocalOrLoopback(_ ip: String) -> Bool {
        ip == "127.0.0.1" || ip == "::1" || ip.hasPrefix("169.254.") || ip.lowercased().hasPrefix("fe80:")
    }
}
