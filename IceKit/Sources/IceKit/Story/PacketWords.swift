import Foundation

extension PlainWords {
    /// What one packet does for its connection, instead of its ports, flags and sequence numbers.
    public static func packet(_ packet: DecodedPacket, data: Data) -> String {
        // Whatever it seems to say, some of it is wrong.
        if packet.isBadFCS { return "Arrived damaged" }
        if let words = notInAConnection(packet) { return words }
        let payload = packet.payloadRange.clamped(to: 0..<data.count)
        if let dns = packet.dns {
            let name = dns.queryName
            guard !name.isEmpty else { return dns.isResponse ? "Answers a lookup" : "Looks something up" }
            guard dns.isResponse else { return "Looks up \(name)" }
            let addresses = dns.answers.filter { $0.type == "A" || $0.type == "AAAA" }.map(\.value)
            return addresses.isEmpty ? "Answers for \(name)" : "\(name) is at \(addresses.prefix(2).joined(separator: " and "))"
        }
        if let line = packet.httpFirstLine, !line.isEmpty { return line }
        if let tls = packet.tls { return tls.sni.map { "Says hello, asks for \($0)" } ?? "Says hello" }
        if case .tcp(let tcp)? = packet.transport {
            let isAnswering = tcp.flags & 0x10 != 0
            if tcp.flags & 0x04 != 0 { return "Cuts the connection off" }
            if tcp.flags & 0x02 != 0 { return isAnswering ? "Agrees to connect" : "Asks to connect" }
            if payload.isEmpty { return tcp.flags & 0x01 != 0 ? "Is done sending" : "Confirms what arrived" }
        }
        if payload.isEmpty { return "Nothing inside" }
        // The first bytes of a TLS record: its type, then a version that starts with 3.
        let start = data.startIndex + payload.lowerBound
        if payload.count > 5, data[start + 1] == 3 {
            switch data[start] {
            case 0x17: return "Encrypted data"
            case 0x16: return data[start + 5] == 2 ? "Answers the hello" : "Agrees on encryption"
            case 0x15: return "Ends the encryption"
            case 0x14: return "Switches to encryption"
            default: break
            }
        }
        return packet.quic != nil ? "Encrypted data" : "Data"
    }

    /// What isn't part of anyone's connection: devices finding each other, and Wi-Fi itself.
    private static func notInAConnection(_ packet: DecodedPacket) -> String? {
        switch packet.transport {
        case .tcp, .udp: return nil
        case .icmp(let icmp): return message(icmp)
        case .fragment: return "Part of a larger packet"
        case .other(let number, _): return PacketDescriber.protocolName(number)
        case nil: break
        }
        switch packet.network {
        case .arp(let arp):
            if arp.operation != 1 { return "\(arp.senderIP) is at \(OUIRegistry.formatMAC(arp.senderMAC))" }
            return arp.senderIP == arp.targetIP ? "Says it has \(arp.targetIP)" : "Asks who has \(arp.targetIP)"
        case .other: return "Not internet traffic"
        case .ipv4, .ipv6, nil: break
        }
        if let wifi = packet.wifi {
            if wifi.isProtected { return "Encrypted data" }
            return packet.management?.ssid.map { "\(wifi.kindName) for \($0)" } ?? wifi.kindName
        }
        return packet.note
    }

    private static func message(_ icmp: ICMPHeader) -> String {
        switch (icmp.isV6, icmp.icmpType) {
        case (false, 8), (true, 128): "Asks whether it’s there"
        case (false, 0), (true, 129): "Says it’s there"
        case (false, 3), (true, 1): "Says it couldn’t be delivered"
        case (false, 11), (true, 3): "Says it took too long to arrive"
        case (true, 2): "Says it was too big to pass"
        case (true, 133): "Asks for a router"
        case (true, 134): "Says it is a router"
        case (true, 135): "Asks who has an address"
        case (true, 136): "Says which address it has"
        default: icmp.isV6 ? "ICMPv6 message \(icmp.icmpType)" : "ICMP message \(icmp.icmpType)"
        }
    }
}
