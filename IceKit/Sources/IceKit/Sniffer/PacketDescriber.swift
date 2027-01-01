import Foundation

/// Summary row representation displayed in the Packet Sniffer table.
public struct PacketSummary: Hashable, Sendable {
    public let source: String
    public let destination: String
    public let protocolName: String
    public let info: String
    public let processLabel: String?
    public let isBadFCS: Bool
    public let isEncrypted: Bool

    public init(
        source: String = "",
        destination: String = "",
        protocolName: String = "",
        info: String = "",
        processLabel: String? = nil,
        isBadFCS: Bool = false,
        isEncrypted: Bool = false
    ) {
        self.source = source
        self.destination = destination
        self.protocolName = protocolName
        self.info = info
        self.processLabel = processLabel
        self.isBadFCS = isBadFCS
        self.isEncrypted = isEncrypted
    }
}

public enum PacketFieldBadge: Hashable, Sendable {
    case valid
    case invalid
    case warning
    case accent
}

public struct PacketField: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let value: String
    public let badge: PacketFieldBadge?

    public init(index: Int, name: String, value: String, badge: PacketFieldBadge? = nil) {
        self.id = "\(index)-\(name)"
        self.name = name
        self.value = value
        self.badge = badge
    }
}

public struct PacketSection: Identifiable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let byteRange: Range<Int>?
    public let fields: [PacketField]

    public init(id: String, title: String, byteRange: Range<Int>? = nil, fields: [PacketField]) {
        self.id = id
        self.title = title
        self.byteRange = byteRange
        self.fields = fields
    }
}

public struct HexDumpRow: Identifiable, Hashable, Sendable {
    public var id: Int { offset }
    public let offset: Int
    public let bytes: [UInt8]
}

/// Human-readable summary, protocol-layer dissector tree, and hex/ASCII formatter for `DecodedPacket`.
public enum PacketDescriber {
    private static let radiotapFlags: [(UInt16, String)] = [
        (0x01, "CFP"),
        (0x02, "short preamble"),
        (0x04, "WEP"),
        (0x08, "fragmented"),
        (0x10, "FCS at end"),
        (0x20, "data pad"),
        (0x40, "bad FCS"),
        (0x80, "short GI")
    ]

    private static let channelFlags: [(UInt16, String)] = [
        (0x0010, "turbo"),
        (0x0020, "CCK"),
        (0x0040, "OFDM"),
        (0x0080, "2 GHz"),
        (0x0100, "5 GHz"),
        (0x0200, "passive"),
        (0x0400, "dynamic CCK-OFDM"),
        (0x0800, "GFSK")
    ]

    private static let frameControlFlags: [(UInt16, String)] = [
        (0x01, "ToDS"),
        (0x02, "FromDS"),
        (0x04, "more fragments"),
        (0x08, "retry"),
        (0x10, "power management"),
        (0x20, "more data"),
        (0x40, "protected"),
        (0x80, "+HTC/order")
    ]

    private static let capabilityFlags: [(UInt16, String)] = [
        (0x0001, "ESS"),
        (0x0002, "IBSS"),
        (0x0010, "privacy"),
        (0x0020, "short preamble"),
        (0x0100, "spectrum management"),
        (0x0200, "QoS"),
        (0x0400, "short slot time"),
        (0x1000, "radio measurement")
    ]

    private static let tcpFlags: [(UInt16, String)] = [
        (0x100, "NS"),
        (0x080, "CWR"),
        (0x040, "ECE"),
        (0x020, "URG"),
        (0x010, "ACK"),
        (0x008, "PSH"),
        (0x004, "RST"),
        (0x002, "SYN"),
        (0x001, "FIN")
    ]

    // MARK: - Summary

    public static func summary(for packet: DecodedPacket, data: Data) -> PacketSummary {
        var source = ""
        var destination = ""
        var proto = ""
        var info = ""
        let processLabel = packet.pktap?.displayProcess
        var isEncrypted = false

        if let w = packet.wifi {
            source = w.source.map(OUIRegistry.formatMAC) ?? ""
            destination = w.destination.map(OUIRegistry.formatMAC) ?? ""
            proto = "802.11"
            info = w.kindName
            if let m = packet.management {
                info = "\(w.kindName) SSID=\(m.ssid ?? "Hidden")"
                if let ch = m.elements.dsChannel {
                    info += " ch=\(ch)"
                }
            }
            if w.isProtected {
                isEncrypted = true
                info += " [encrypted]"
            }
        }

        if let e = packet.ethernet {
            source = OUIRegistry.formatMAC(e.source)
            destination = OUIRegistry.formatMAC(e.destination)
            proto = "Ethernet"
            info = String(format: "EtherType 0x%04x", e.etherType)
        }

        switch packet.network {
        case .ipv4(let h):
            source = h.source
            destination = h.destination
            proto = "IPv4"
            info = "protocol \(h.protocolNumber) (\(protocolName(h.protocolNumber)))"
        case .ipv6(let h):
            source = h.source
            destination = h.destination
            proto = "IPv6"
            info = "next header \(h.upperProtocol) (\(protocolName(h.upperProtocol)))"
        case .arp(let a):
            proto = "ARP"
            if a.operation == 1 {
                info = "Who has \(a.targetIP)? Tell \(a.senderIP)"
            } else {
                info = "\(a.senderIP) is at \(OUIRegistry.formatMAC(a.senderMAC))"
            }
        case .other(let t, _):
            proto = etherTypeName(t)
        case nil:
            break
        }

        if let ips = packet.ips {
            switch packet.transport {
            case .tcp(let t):
                source = endpoint(ips.source, port: t.sourcePort, isV6: ips.isV6)
                destination = endpoint(ips.destination, port: t.destinationPort, isV6: ips.isV6)
                proto = "TCP"
                let flags = flagNames(t.flags, table: tcpFlags)
                info = "\(t.sourcePort) to \(t.destinationPort) [\(flags)] Seq=\(t.sequence) Ack=\(t.acknowledgment) Win=\(t.window) Len=\(packet.payloadRange.count)"

                if let tls = packet.tls {
                    proto = "TLS"
                    let hostPart = tls.sni.map { "SNI=\($0)" } ?? "no SNI"
                    let alpnPart = tls.alpnProtocols.isEmpty ? "" : " ALPN=\(tls.alpnProtocols.joined(separator: ","))"
                    info = "\(tls.tlsVersion) ClientHello \(hostPart)\(alpnPart)"
                } else if packet.isHTTP {
                    proto = "HTTP"
                    info = packet.httpFirstLine ?? asciiText(data, range: packet.payloadRange).split(separator: "\n").first.map(String.init) ?? ""
                } else if let dns = packet.dns {
                    proto = "DNS"
                    info = dnsSummary(dns)
                }

            case .udp(let u):
                source = endpoint(ips.source, port: u.sourcePort, isV6: ips.isV6)
                destination = endpoint(ips.destination, port: u.destinationPort, isV6: ips.isV6)
                proto = "UDP"
                info = "\(u.sourcePort) to \(u.destinationPort) Len=\(u.length)"
                if let dns = packet.dns {
                    proto = (u.sourcePort == 5353 || u.destinationPort == 5353) ? "mDNS" : "DNS"
                    info = dnsSummary(dns)
                } else if let quic = packet.quic {
                    proto = "QUIC"
                    if let ver = quic.version {
                        info = String(format: "%@ v0x%08x DCID=%@", quic.packetType, ver, quic.dcidHex.isEmpty ? "-" : quic.dcidHex)
                    } else {
                        info = "\(quic.packetType) DCID=\(quic.dcidHex.isEmpty ? "-" : quic.dcidHex) Len=\(packet.payloadRange.count)"
                    }
                }

            case .icmp(let i):
                proto = i.isV6 ? "ICMPv6" : "ICMP"
                info = icmpName(i)

            case .fragment:
                info = "IP fragment (no transport header)"

            case .other, nil:
                break
            }
        }

        if info.isEmpty, let note = packet.note {
            info = note
        }
        let isBadFCS = packet.isBadFCS
        if isBadFCS {
            info = "[bad FCS] \(info)"
        }

        return PacketSummary(
            source: source,
            destination: destination,
            protocolName: proto.isEmpty ? "Raw" : proto,
            info: info,
            processLabel: processLabel,
            isBadFCS: isBadFCS,
            isEncrypted: isEncrypted
        )
    }

    // MARK: - Protocol Layer Sections

    public static func sections(for packet: DecodedPacket, data: Data, linkType: Int32, wireLength: UInt32) -> [PacketSection] {
        var result: [PacketSection] = []

        var frameFields: [PacketField] = [
            PacketField(index: 0, name: "Captured length", value: "\(data.count) bytes"),
            PacketField(index: 1, name: "Wire length", value: "\(wireLength) bytes"),
            PacketField(index: 2, name: "Link layer", value: PacketLinkType.name(for: linkType))
        ]
        if !packet.payloadRange.isEmpty {
            frameFields.append(
                PacketField(index: 3, name: "Payload range", value: "\(packet.payloadRange.lowerBound)..<\(packet.payloadRange.upperBound) (\(packet.payloadRange.count) bytes)")
            )
        }
        result.append(PacketSection(id: "frame", title: "Frame", byteRange: 0..<data.count, fields: frameFields))

        if let pt = packet.pktap {
            result.append(PacketSection(id: "pktap", title: "Process (PKTAP)", byteRange: pt.byteRange, fields: pktapFields(pt)))
        }
        if let lo = packet.loopback {
            result.append(PacketSection(id: "loopback", title: "Loopback header", byteRange: lo.byteRange, fields: [
                PacketField(index: 0, name: "Address family", value: lo.familyName)
            ]))
        }
        if let rt = packet.radiotap {
            result.append(PacketSection(id: "radiotap", title: "Radiotap header", byteRange: rt.byteRange, fields: radiotapFields(rt)))
        }
        if let w = packet.wifi {
            result.append(PacketSection(id: "wifi", title: "802.11 header", byteRange: w.byteRange, fields: macFields(w)))
        }
        if let m = packet.management {
            result.append(PacketSection(id: "mgmt", title: "802.11 management frame", byteRange: m.byteRange, fields: managementFields(m)))
        }
        if let e = packet.ethernet {
            result.append(PacketSection(id: "ethernet", title: "Ethernet header", byteRange: e.byteRange, fields: ethernetFields(e)))
        }
        if let l = packet.llc {
            result.append(PacketSection(id: "llc", title: "LLC and SNAP header", byteRange: l.byteRange, fields: llcFields(l)))
        }

        switch packet.network {
        case .ipv4(let h):
            result.append(PacketSection(id: "ipv4", title: "IPv4 header", byteRange: h.byteRange, fields: ipv4Fields(h)))
        case .ipv6(let h):
            result.append(PacketSection(id: "ipv6", title: "IPv6 header", byteRange: h.byteRange, fields: ipv6Fields(h)))
        case .arp(let a):
            result.append(PacketSection(id: "arp", title: "ARP", byteRange: a.byteRange, fields: arpFields(a)))
        case .other(let t, let range):
            result.append(PacketSection(id: "net-other", title: "Network layer", byteRange: range, fields: [
                PacketField(index: 0, name: "EtherType", value: String(format: "0x%04x (%@)", t, etherTypeName(t)))
            ]))
        case nil:
            break
        }

        switch packet.transport {
        case .tcp(let t):
            result.append(PacketSection(id: "tcp", title: "TCP header", byteRange: t.byteRange, fields: tcpFields(t, payloadLength: packet.payloadRange.count)))
        case .udp(let u):
            result.append(PacketSection(id: "udp", title: "UDP header", byteRange: u.byteRange, fields: udpFields(u)))
        case .icmp(let i):
            result.append(PacketSection(id: "icmp", title: i.isV6 ? "ICMPv6 header" : "ICMP header", byteRange: i.byteRange, fields: icmpFields(i)))
        case .fragment(let range):
            result.append(PacketSection(id: "fragment", title: "IP fragment", byteRange: range, fields: [
                PacketField(index: 0, name: "Payload", value: "\(range.count) bytes (subsequent fragment, no transport header)")
            ]))
        case .other(let proto, let range):
            result.append(PacketSection(id: "trans-other", title: "Upper protocol", byteRange: range, fields: [
                PacketField(index: 0, name: "Protocol", value: "\(proto) (\(protocolName(proto)))")
            ]))
        case nil:
            break
        }

        if let dns = packet.dns {
            result.append(PacketSection(id: "dns", title: "DNS message", byteRange: packet.payloadRange, fields: dnsFields(dns)))
        }
        if let tls = packet.tls {
            result.append(PacketSection(id: "tls", title: "TLS ClientHello", byteRange: packet.payloadRange, fields: tlsFields(tls)))
        }
        if let quic = packet.quic {
            result.append(PacketSection(id: "quic", title: "QUIC header", byteRange: packet.payloadRange, fields: quicFields(quic)))
        }
        if let note = packet.note {
            result.append(PacketSection(id: "note", title: "Note", byteRange: nil, fields: [
                PacketField(index: 0, name: "Status", value: note, badge: packet.isBadFCS ? .invalid : .warning)
            ]))
        }

        return result
    }

    // MARK: - Section Builders

    private static func pktapFields(_ pt: PktapHeader) -> [PacketField] {
        var rows: [(String, String, PacketFieldBadge?)] = [
            ("Interface", pt.interfaceName.isEmpty ? "-" : pt.interfaceName, nil),
            ("Inner link type", PacketLinkType.name(for: pt.innerLinkType), nil),
            ("Direction", pt.direction?.label ?? "Unknown", nil)
        ]
        if pt.pid > 0 || !pt.processName.isEmpty {
            rows.append(("Process", "\(pt.processName) (pid \(pt.pid))", .accent))
        }
        if pt.effectivePID > 0 && pt.effectivePID != pt.pid {
            rows.append(("Effective process", "\(pt.effectiveProcessName) (pid \(pt.effectivePID))", .accent))
        }
        return makeFields(rows)
    }

    private static func radiotapFields(_ r: RadiotapHeader) -> [PacketField] {
        var rows: [(String, String, PacketFieldBadge?)] = [
            ("Version", String(r.version), nil),
            ("Header length", "\(r.length) bytes", nil),
            ("Present bitmasks", r.present.map { String(format: "0x%08x", $0) }.joined(separator: " "), nil)
        ]
        if let tsft = r.tsft {
            rows.append(("TSFT (MAC timestamp)", "\(tsft) µs", nil))
        }
        if let flags = r.flags {
            let badge: PacketFieldBadge? = r.hasFlag(RadiotapHeader.flagBadFCS) ? .invalid : nil
            rows.append(("Flags", withFlags(UInt16(flags), width: 2, table: radiotapFlags), badge))
        }
        if let rate = r.rate {
            rows.append(("Data rate", String(format: "%.1f Mb/s", Double(rate) / 2.0), nil))
        }
        if let freq = r.frequency {
            let ch = IEEE80211Parser.frequencyToChannel(freq).map(String.init) ?? "?"
            rows.append(("Channel frequency", "\(freq) MHz (channel \(ch))", nil))
        }
        if let cf = r.channelFlags {
            rows.append(("Channel flags", withFlags(cf, width: 4, table: channelFlags), nil))
        }
        if let sig = r.signal {
            rows.append(("Antenna signal", "\(sig) dBm", nil))
        }
        if let noise = r.noise {
            rows.append(("Antenna noise", "\(noise) dBm", nil))
        }
        if let ant = r.antenna {
            rows.append(("Antenna index", String(ant), nil))
        }
        return makeFields(rows)
    }

    private static func macFields(_ w: IEEE80211Header) -> [PacketField] {
        let oui = OUIRegistry.shared
        var rows: [(String, String, PacketFieldBadge?)] = [
            ("Protocol version", String(w.version), nil),
            ("Type / subtype", "\(w.frameType) / \(w.subtype) = \(w.kindName)", nil),
            ("Flags", withFlags(UInt16(w.flags), width: 2, table: frameControlFlags), w.isProtected ? .warning : nil),
            ("Duration / ID", String(w.duration), nil),
            ("Address 1", oui.macWithVendor(w.addr1), nil)
        ]
        if let a2 = w.addr2 { rows.append(("Address 2", oui.macWithVendor(a2), nil)) }
        if let a3 = w.addr3 { rows.append(("Address 3", oui.macWithVendor(a3), nil)) }
        if let a4 = w.addr4 { rows.append(("Address 4", oui.macWithVendor(a4), nil)) }

        if w.frameType == IEEE80211Header.typeControl {
            rows.append(("Receiver (RA)", oui.macWithVendor(w.addr1), nil))
            if let a2 = w.addr2 { rows.append(("Transmitter (TA)", oui.macWithVendor(a2), nil)) }
        } else {
            if let da = w.destination { rows.append(("Destination (DA)", oui.macWithVendor(da), nil)) }
            if let sa = w.source { rows.append(("Source (SA)", oui.macWithVendor(sa), nil)) }
            if let bssid = w.bssid { rows.append(("BSSID", oui.macWithVendor(bssid), nil)) }
        }
        if let seq = w.sequence {
            rows.append(("Sequence number", String(seq >> 4), nil))
            rows.append(("Fragment number", String(seq & 0x0F), nil))
        }
        if let qos = w.qos {
            rows.append(("QoS control", String(format: "0x%04x (TID %u)", qos, qos & 0x0F), nil))
        }
        rows.append(("Header length", "\(w.length) bytes", nil))
        return makeFields(rows)
    }

    private static func managementFields(_ m: IEEE80211Management) -> [PacketField] {
        var rows: [(String, String, PacketFieldBadge?)] = []
        if let ts = m.timestamp {
            rows.append(("Timestamp", "\(ts) µs", nil))
        }
        if let interval = m.interval {
            rows.append(("Beacon interval", String(format: "%u TU (%.1f ms)", interval, Double(interval) * 1.024), nil))
        }
        if let cap = m.capability {
            rows.append(("Capability info", withFlags(cap, width: 4, table: capabilityFlags), nil))
        }
        rows.append(("SSID", m.ssid ?? "Hidden", .accent))
        let e = m.elements
        if !e.rates.isEmpty {
            let ratesText = e.rates.map { String(format: "%g", Double($0) / 2.0) }.joined(separator: " ")
            rows.append(("Supported rates", "\(ratesText) Mb/s", nil))
        }
        if let ch = e.dsChannel {
            rows.append(("DS parameter set", "channel \(ch)", nil))
        }
        if let ht = e.htPrimary {
            rows.append(("HT operation", "primary channel \(ht)", nil))
        }
        if let country = e.country {
            rows.append(("Country", country, nil))
        }
        if let rsn = e.rsn {
            rows.append(("RSN element (48)", cipherText(rsn), nil))
        }
        if let wpa = e.wpa {
            rows.append(("WPA vendor (221)", cipherText(wpa), nil))
        }
        if m.capability != nil {
            rows.append(("Security", m.securitySummary, nil))
            rows.append(("Wi-Fi standard", m.standard, nil))
            rows.append(("Channel width", "\(m.channelWidthMHz) MHz", nil))
        }
        let ieList = e.list.map { "\($0.id)(\($0.length))" }.joined(separator: " ")
        if !ieList.isEmpty {
            rows.append(("Information elements", ieList, nil))
        }
        return makeFields(rows)
    }

    private static func ethernetFields(_ e: EthernetHeader) -> [PacketField] {
        let oui = OUIRegistry.shared
        var rows: [(String, String, PacketFieldBadge?)] = [
            ("Destination", oui.macWithVendor(e.destination), nil),
            ("Source", oui.macWithVendor(e.source), nil)
        ]
        if let vlan = e.vlan {
            rows.append(("VLAN ID", String(vlan), nil))
        }
        rows.append(("EtherType", String(format: "0x%04x (%@)", e.etherType, etherTypeName(e.etherType)), nil))
        return makeFields(rows)
    }

    private static func llcFields(_ l: LLCSnapHeader) -> [PacketField] {
        makeFields([
            ("DSAP", String(format: "0x%02x", l.dsap), nil),
            ("SSAP", String(format: "0x%02x", l.ssap), nil),
            ("Control", String(format: "0x%02x", l.control), nil),
            ("OUI", String(format: "%02x:%02x:%02x", l.oui[0], l.oui[1], l.oui[2]), nil),
            ("EtherType", String(format: "0x%04x (%@)", l.etherType, etherTypeName(l.etherType)), nil)
        ])
    }

    private static func ipv4Fields(_ h: IPv4Header) -> [PacketField] {
        var flagList: [String] = []
        if (h.flags & 0b010) != 0 { flagList.append("DF") }
        if (h.flags & 0b001) != 0 { flagList.append("MF") }
        let flagsBits = String(h.flags, radix: 2)
        let paddedBits = String(repeating: "0", count: max(0, 3 - flagsBits.count)) + flagsBits

        return makeFields([
            ("Version", "4", nil),
            ("Header length", "\(h.headerLength) bytes (IHL \(h.headerLength / 4))", nil),
            ("DSCP / ECN", "DSCP \(h.dscp), ECN \(h.ecn)", nil),
            ("Total length", "\(h.totalLength) bytes", nil),
            ("Identification", String(format: "0x%04x (%u)", h.identification, h.identification), nil),
            ("Flags", "0b\(paddedBits) [\(flagList.joined(separator: ", "))]", nil),
            ("Fragment offset", "\(h.fragmentOffset) (\(UInt32(h.fragmentOffset) * 8) bytes)", nil),
            ("Time to live", String(h.ttl), nil),
            ("Protocol", "\(h.protocolNumber) (\(protocolName(h.protocolNumber)))", nil),
            ("Header checksum", String(format: "0x%04x [%@]", h.checksum, h.checksumValid ? "valid" : "invalid"), h.checksumValid ? .valid : .invalid),
            ("Source address", h.source, nil),
            ("Destination address", h.destination, nil),
            ("Options", h.options.isEmpty ? "none" : "\(h.options.count) bytes", nil)
        ])
    }

    private static func ipv6Fields(_ h: IPv6Header) -> [PacketField] {
        let exts = h.extensionHeaders.map { "\($0) (\(protocolName($0)))" }.joined(separator: ", ")
        return makeFields([
            ("Version", "6", nil),
            ("Traffic class", String(format: "0x%02x (DSCP %u, ECN %u)", h.trafficClass, h.trafficClass >> 2, h.trafficClass & 0x03), nil),
            ("Flow label", String(format: "0x%05x", h.flowLabel), nil),
            ("Payload length", "\(h.payloadLength) bytes", nil),
            ("Next header", "\(h.nextHeader) (\(protocolName(h.nextHeader)))", nil),
            ("Hop limit", String(h.hopLimit), nil),
            ("Source address", h.source, nil),
            ("Destination address", h.destination, nil),
            ("Extension headers", exts.isEmpty ? "none" : exts, nil),
            ("Upper protocol", "\(h.upperProtocol) (\(protocolName(h.upperProtocol)))", nil)
        ])
    }

    private static func arpFields(_ a: ARPHeader) -> [PacketField] {
        let oui = OUIRegistry.shared
        return makeFields([
            ("Operation", "\(a.operation) (\(a.operation == 1 ? "request" : "reply"))", nil),
            ("Sender MAC", oui.macWithVendor(a.senderMAC), nil),
            ("Sender IP", a.senderIP, nil),
            ("Target MAC", oui.macWithVendor(a.targetMAC), nil),
            ("Target IP", a.targetIP, nil)
        ])
    }

    private static func tcpFields(_ t: TCPHeader, payloadLength: Int) -> [PacketField] {
        makeFields([
            ("Source port", PortServiceCatalog.formattedPort(t.sourcePort, ipProtocol: 6), nil),
            ("Destination port", PortServiceCatalog.formattedPort(t.destinationPort, ipProtocol: 6), nil),
            ("Sequence number", String(t.sequence), nil),
            ("Acknowledgment", String(t.acknowledgment), nil),
            ("Data offset", "\(t.dataOffset) bytes (\(t.dataOffset / 4) words)", nil),
            ("Flags", withFlags(t.flags, width: 3, table: tcpFlags), nil),
            ("Window", String(t.window), nil),
            ("Checksum", String(format: "0x%04x", t.checksum), nil),
            ("Urgent pointer", String(t.urgentPointer), nil),
            ("Options", t.options.isEmpty ? "none" : t.options.joined(separator: ", "), nil),
            ("Payload length", "\(payloadLength) bytes", nil)
        ])
    }

    private static func udpFields(_ u: UDPHeader) -> [PacketField] {
        makeFields([
            ("Source port", PortServiceCatalog.formattedPort(u.sourcePort, ipProtocol: 17), nil),
            ("Destination port", PortServiceCatalog.formattedPort(u.destinationPort, ipProtocol: 17), nil),
            ("Length", "\(u.length) bytes", nil),
            ("Checksum", String(format: "0x%04x", u.checksum), nil)
        ])
    }

    private static func icmpFields(_ i: ICMPHeader) -> [PacketField] {
        makeFields([
            ("Type", icmpName(i), nil),
            ("Checksum", String(format: "0x%04x", i.checksum), nil)
        ])
    }

    private static func dnsFields(_ d: DNSInfo) -> [PacketField] {
        var rows: [(String, String, PacketFieldBadge?)] = [
            ("Transaction ID", String(format: "0x%04x", d.transactionID), nil),
            ("Type", d.isResponse ? "Response" : "Query", nil),
            ("Question", "\(d.queryName) (\(d.queryType))", .accent)
        ]
        for ans in d.answers {
            rows.append(("Answer", "\(ans.name), \(ans.type) \(ans.value) (TTL \(ans.ttl) s)", nil))
        }
        return makeFields(rows)
    }

    private static func tlsFields(_ t: TLSInfo) -> [PacketField] {
        var rows: [(String, String, PacketFieldBadge?)] = [
            ("Version", t.tlsVersion, nil),
            ("Server name (SNI)", t.sni ?? "None", t.sni != nil ? .accent : nil),
            ("Cipher suites", "\(t.cipherSuiteCount) (GREASE filtered)", nil)
        ]
        if !t.alpnProtocols.isEmpty {
            rows.append(("ALPN", t.alpnProtocols.joined(separator: ", "), nil))
        }
        if let ja4 = t.ja4Fingerprint {
            rows.append(("JA4 fingerprint", ja4, nil))
        }
        return makeFields(rows)
    }

    private static func quicFields(_ q: QUICPacketInfo) -> [PacketField] {
        var rows: [(String, String, PacketFieldBadge?)] = [
            ("Header form", q.isLongHeader ? "Long" : "Short", nil),
            ("Packet type", q.packetType, .accent)
        ]
        if let ver = q.version {
            rows.append(("Version", String(format: "0x%08x", ver), nil))
        }
        if !q.dcidHex.isEmpty {
            rows.append(("Destination CID", q.dcidHex, nil))
        }
        if let scid = q.scidHex, !scid.isEmpty {
            rows.append(("Source CID", scid, nil))
        }
        return makeFields(rows)
    }

    // MARK: - Helpers

    public static func protocolName(_ p: UInt8) -> String {
        switch p {
        case 0: "Hop-by-Hop options"
        case 1: "ICMP"
        case 2: "IGMP"
        case 6: "TCP"
        case 17: "UDP"
        case 41: "IPv6 encapsulation"
        case 43: "Routing header"
        case 44: "Fragment header"
        case 47: "GRE"
        case 50: "ESP"
        case 51: "AH"
        case 58: "ICMPv6"
        case 59: "No next header"
        case 60: "Destination options"
        default: "unknown"
        }
    }

    public static func etherTypeName(_ t: UInt16) -> String {
        switch t {
        case 0x0800: "IPv4"
        case 0x0806: "ARP"
        case 0x86DD: "IPv6"
        case 0x8100: "802.1Q VLAN"
        case 0x888E: "EAPOL (802.1X)"
        case 0x88CC: "LLDP"
        default: "unknown"
        }
    }

    public static func icmpName(_ i: ICMPHeader) -> String {
        let name: String = switch (i.isV6, i.icmpType) {
        case (false, 0): "Echo reply"
        case (false, 3): "Destination unreachable"
        case (false, 5): "Redirect"
        case (false, 8): "Echo request"
        case (false, 11): "Time exceeded"
        case (true, 1): "Destination unreachable"
        case (true, 2): "Packet too big"
        case (true, 3): "Time exceeded"
        case (true, 128): "Echo request"
        case (true, 129): "Echo reply"
        case (true, 133): "Router solicitation"
        case (true, 134): "Router advertisement"
        case (true, 135): "Neighbor solicitation"
        case (true, 136): "Neighbor advertisement"
        default: "other"
        }
        return "\(name) (type \(i.icmpType), code \(i.code))"
    }

    public static func asciiText(_ data: Data, range: Range<Int>? = nil) -> String {
        let bytes = Array(data)
        let r = range ?? (0..<bytes.count)
        let low = max(0, min(r.lowerBound, bytes.count))
        let high = max(low, min(r.upperBound, bytes.count))
        var out = ""
        out.reserveCapacity(high - low)
        for idx in low..<high {
            let b = bytes[idx]
            if b == 0x0D { continue }
            if b == 0x0A || b == 0x09 {
                out.append(Character(UnicodeScalar(b)))
            } else if (0x20...0x7E).contains(b) {
                out.append(Character(UnicodeScalar(b)))
            } else {
                out.append(".")
            }
        }
        return out
    }

    public static func hexRows(for data: Data, maxBytes: Int = 16_384) -> [HexDumpRow] {
        let bytes = Array(data.prefix(maxBytes))
        var rows: [HexDumpRow] = []
        rows.reserveCapacity((bytes.count + 15) / 16)
        for offset in stride(from: 0, to: bytes.count, by: 16) {
            let end = min(offset + 16, bytes.count)
            rows.append(HexDumpRow(offset: offset, bytes: Array(bytes[offset..<end])))
        }
        return rows
    }

    private static func makeFields(_ rows: [(String, String, PacketFieldBadge?)]) -> [PacketField] {
        rows.enumerated().map { idx, row in
            PacketField(index: idx, name: row.0, value: row.1, badge: row.2)
        }
    }

    private static func flagNames(_ value: UInt16, table: [(UInt16, String)]) -> String {
        table.filter { (value & $0.0) != 0 }.map(\.1).joined(separator: ", ")
    }

    private static func withFlags(_ value: UInt16, width: Int, table: [(UInt16, String)]) -> String {
        let hex = String(format: "0x%0\(width)x", value)
        let names = flagNames(value, table: table)
        return names.isEmpty ? hex : "\(hex) [\(names)]"
    }

    private static func endpoint(_ ip: String, port: UInt16, isV6: Bool) -> String {
        isV6 ? "[\(ip)]:\(port)" : "\(ip):\(port)"
    }

    private static func dnsSummary(_ d: DNSInfo) -> String {
        let q = "\(d.queryType) \(d.queryName)"
        if d.isResponse {
            let answers = d.answers.map(\.value).joined(separator: ", ")
            return answers.isEmpty ? "Response \(q)" : "Response \(q), \(answers)"
        }
        return "Query \(q)"
    }

    private static func cipherText(_ c: WiFiCipherInfo) -> String {
        let pairwise = c.pairwise.map(IEEE80211Security.cipherName).joined(separator: "+")
        let akm = c.akm.map(IEEE80211Security.akmName).joined(separator: "+")
        let group = c.group.map(IEEE80211Security.cipherName) ?? "-"
        var text = "version \(c.version), group \(group), pairwise \(pairwise), AKM \(akm)"
        if let cap = c.capabilities {
            text += String(format: ", capabilities 0x%04x", cap)
        }
        return text
    }
}
