import Foundation

/// Which packets a recording from the page of a connection is about.
///
/// An open connection is known down to its port on this Mac. One that is over has no packets left, so it is about what
/// goes to the same place next, and that is often another address of the same name, or HTTP/3 instead of TCP.
public struct RecordingScope: Sendable {
    /// In the words of the filter in the kernel.
    public let filter: String

    /// More than any site hands out, and little enough for the kernel.
    static let mostAddresses = 24

    /// `others` are the connections in memory. Nobody is asked for more addresses.
    public init(of flow: NetworkFlow, others: some Sequence<NetworkFlow>) {
        let isKnown = { (address: String) in NetworkAddress(address) != nil }
        guard isKnown(flow.remoteHost) else {
            filter = Self.servicePort(of: flow).map { "port \($0)" } ?? ""
            return
        }
        if flow.state == .active, flow.localPort > 0, flow.remotePort > 0 {
            let transport = flow.transportProtocol == .udp ? "udp" : "tcp"
            filter = "\(transport) and host \(flow.remoteHost) and port \(flow.remotePort) and port \(flow.localPort)"
            return
        }
        var addresses = [flow.remoteHost]
        if let name = flow.resolvedDomain, !name.isEmpty {
            for other in others where other.resolvedDomain == name && isKnown(other.remoteHost) && !addresses.contains(other.remoteHost) {
                addresses.append(other.remoteHost)
                if addresses.count == Self.mostAddresses { break }
            }
        }
        let hosts = addresses.map { "host \($0)" }.joined(separator: " or ")
        let places = addresses.count > 1 ? "(\(hosts))" : hosts
        filter = Self.servicePort(of: flow).map { "\(places) and port \($0)" } ?? places
    }

    /// The end that stays the same from one connection to the next.
    private static func servicePort(of flow: NetworkFlow) -> UInt16? {
        let port = flow.direction == .inbound ? flow.localPort : flow.remotePort
        return port > 0 ? port : nil
    }

    /// By the port, because the next connection may go to another address.
    public static func isReceived(_ packet: DecodedPacket, in flow: NetworkFlow) -> Bool {
        if let service = servicePort(of: flow), let ports = packet.ports, (ports.src == service) != (ports.dst == service) {
            return flow.direction == .inbound ? ports.dst == service : ports.src == service
        }
        return packet.ips?.source == flow.remoteHost
    }
}
