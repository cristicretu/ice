import Foundation

// MARK: - Link Types

public enum PacketLinkType {
    public static let null: Int32 = 0
    public static let ethernet: Int32 = 1
    public static let raw: Int32 = 12
    public static let rawLinkType: Int32 = 101
    public static let radiotap: Int32 = 127
    public static let pktap: Int32 = 149
    public static let pktapLinkType: Int32 = 258

    public static func name(for linkType: Int32) -> String {
        switch linkType {
        case null: "BSD Loopback (DLT_NULL)"
        case ethernet: "Ethernet II (DLT_EN10MB)"
        case raw, rawLinkType: "Raw IP (DLT_RAW)"
        case radiotap: "Radiotap 802.11 (DLT_IEEE802_11_RADIO)"
        case pktap, pktapLinkType: "Apple PKTAP (DLT_PKTAP)"
        default: "DLT \(linkType)"
        }
    }

    public static func shortName(for linkType: Int32) -> String {
        switch linkType {
        case null: "Loopback"
        case ethernet: "Ethernet II"
        case raw, rawLinkType: "Raw IP"
        case radiotap: "Radiotap 802.11"
        case pktap, pktapLinkType: "PKTAP"
        default: "DLT \(linkType)"
        }
    }
}

// MARK: - Capture Configuration & Status

public enum SnifferCaptureMode: Hashable, Codable, Sendable {
    case managed
    case monitorHopping
    case monitorFixed(channel: UInt8)

    public var isMonitor: Bool {
        switch self {
        case .managed: false
        case .monitorHopping, .monitorFixed: true
        }
    }

    /// For the log.
    public var label: String {
        switch self {
        case .managed: "connected as usual"
        case .monitorHopping: "listening on every channel"
        case .monitorFixed(let channel): "listening on channel \(channel)"
        }
    }
}

public struct SnifferConfiguration: Hashable, Codable, Sendable {
    public var interface: String
    public var mode: SnifferCaptureMode
    public var bpfFilter: String
    public var promiscuous: Bool
    public var snaplen: Int32

    public init(
        interface: String = "en0",
        mode: SnifferCaptureMode = .managed,
        bpfFilter: String = "",
        promiscuous: Bool = false,
        snaplen: Int32 = 65535
    ) {
        self.interface = interface
        self.mode = mode
        self.bpfFilter = bpfFilter
        self.promiscuous = promiscuous
        self.snaplen = snaplen
    }
}

public struct NetworkInterfaceInfo: Identifiable, Hashable, Codable, Sendable {
    public var id: String { name }
    public let name: String
    public let description: String
    public let isUp: Bool
    public let isRunning: Bool
    public let isLoopback: Bool
    public let isWireless: Bool
    public let isPktap: Bool
    public let addresses: [String]

    public init(
        name: String,
        description: String = "",
        isUp: Bool = true,
        isRunning: Bool = true,
        isLoopback: Bool = false,
        isWireless: Bool = false,
        isPktap: Bool = false,
        addresses: [String] = []
    ) {
        self.name = name
        self.description = description
        self.isUp = isUp
        self.isRunning = isRunning
        self.isLoopback = isLoopback
        self.isWireless = isWireless
        self.isPktap = isPktap
        self.addresses = addresses
    }
}

public struct SnifferStatus: Hashable, Codable, Sendable {
    public var isCapturing: Bool
    public var interface: String?
    public var mode: SnifferCaptureMode
    public var linkType: Int32?
    public var currentChannel: UInt8?
    public var packetsCaptured: UInt64
    public var packetsDropped: UInt64
    public var lastError: String?
    public var availableInterfaces: [NetworkInterfaceInfo]

    public init(
        isCapturing: Bool = false,
        interface: String? = nil,
        mode: SnifferCaptureMode = .managed,
        linkType: Int32? = nil,
        currentChannel: UInt8? = nil,
        packetsCaptured: UInt64 = 0,
        packetsDropped: UInt64 = 0,
        lastError: String? = nil,
        availableInterfaces: [NetworkInterfaceInfo] = []
    ) {
        self.isCapturing = isCapturing
        self.interface = interface
        self.mode = mode
        self.linkType = linkType
        self.currentChannel = currentChannel
        self.packetsCaptured = packetsCaptured
        self.packetsDropped = packetsDropped
        self.lastError = lastError
        self.availableInterfaces = availableInterfaces
    }
}

/// Wire-level captured packet transferred over XPC or read/written from `.pcap` files.
public struct CapturedPacket: Hashable, Codable, Sendable {
    public let timestamp: Double
    public let wireLength: UInt32
    public let linkType: Int32
    public let data: Data

    public init(timestamp: Double, wireLength: UInt32, linkType: Int32, data: Data) {
        self.timestamp = timestamp
        self.wireLength = wireLength
        self.linkType = linkType
        self.data = data
    }
}

// MARK: - Protocol Header Models

public struct PktapHeader: Hashable, Sendable {
    public let headerLength: Int
    public let innerLinkType: Int32
    public let interfaceName: String
    public let direction: FlowDirection?
    public let pid: Int32
    public let processName: String
    public let effectivePID: Int32
    public let effectiveProcessName: String
    public let byteRange: Range<Int>

    public var displayProcess: String? {
        if !effectiveProcessName.isEmpty && effectivePID > 0 {
            return "\(effectiveProcessName) (\(effectivePID))"
        }
        if !processName.isEmpty && pid > 0 {
            return "\(processName) (\(pid))"
        }
        return nil
    }
}

public struct LoopbackHeader: Hashable, Sendable {
    public let addressFamily: UInt32
    public let byteRange: Range<Int>

    public var familyName: String {
        switch addressFamily {
        case 2: "IPv4 (AF_INET)"
        case 30, 24, 28: "IPv6 (AF_INET6)"
        default: "AF \(addressFamily)"
        }
    }
}

public struct RadiotapHeader: Hashable, Sendable {
    public static let flagFCSAtEnd: UInt8 = 0x10
    public static let flagDataPad: UInt8 = 0x20
    public static let flagBadFCS: UInt8 = 0x40

    public let version: UInt8
    public let length: Int
    public let present: [UInt32]
    public let tsft: UInt64?
    public let flags: UInt8?
    public let rate: UInt8?
    public let frequency: UInt16?
    public let channelFlags: UInt16?
    public let signal: Int8?
    public let noise: Int8?
    public let antenna: UInt8?
    public let byteRange: Range<Int>

    public func hasFlag(_ flag: UInt8) -> Bool {
        guard let flags else { return false }
        return (flags & flag) != 0
    }
}

public struct IEEE80211Header: Hashable, Sendable {
    public static let typeManagement: UInt8 = 0
    public static let typeControl: UInt8 = 1
    public static let typeData: UInt8 = 2

    public static let subtypeProbeRequest: UInt8 = 4
    public static let subtypeProbeResponse: UInt8 = 5
    public static let subtypeBeacon: UInt8 = 8

    public let version: UInt8
    public let frameType: UInt8
    public let subtype: UInt8
    public let flags: UInt8
    public let duration: UInt16
    public let addr1: [UInt8]
    public let addr2: [UInt8]?
    public let addr3: [UInt8]?
    public let addr4: [UInt8]?
    public let sequence: UInt16?
    public let qos: UInt16?
    public let length: Int
    public let byteRange: Range<Int>

    public var isToDS: Bool { (flags & 0x01) != 0 }
    public var isFromDS: Bool { (flags & 0x02) != 0 }
    public var isProtected: Bool { (flags & 0x40) != 0 }
    public var isOrder: Bool { (flags & 0x80) != 0 }

    public var destination: [UInt8]? {
        if frameType == Self.typeData && isToDS {
            return addr3
        }
        return addr1
    }

    public var source: [UInt8]? {
        if frameType == Self.typeData {
            if !isToDS && isFromDS { return addr3 }
            if isToDS && isFromDS { return addr4 }
        }
        return addr2
    }

    public var bssid: [UInt8]? {
        switch (frameType, isToDS, isFromDS) {
        case (Self.typeManagement, _, _): return addr3
        case (Self.typeData, false, false): return addr3
        case (Self.typeData, true, false): return addr1
        case (Self.typeData, false, true): return addr2
        default: return nil
        }
    }

    public var kindName: String {
        switch (frameType, subtype) {
        case (0, 0): "Association Request"
        case (0, 1): "Association Response"
        case (0, 2): "Reassociation Request"
        case (0, 3): "Reassociation Response"
        case (0, 4): "Probe Request"
        case (0, 5): "Probe Response"
        case (0, 6): "Timing Advertisement"
        case (0, 8): "Beacon"
        case (0, 9): "ATIM"
        case (0, 10): "Disassociation"
        case (0, 11): "Authentication"
        case (0, 12): "Deauthentication"
        case (0, 13): "Action"
        case (0, 14): "Action No Ack"
        case (0, _): "Management (reserved)"
        case (1, 4): "Beamforming Report Poll"
        case (1, 5): "VHT NDP Announcement"
        case (1, 7): "Control Wrapper"
        case (1, 8): "Block Ack Request"
        case (1, 9): "Block Ack"
        case (1, 10): "PS-Poll"
        case (1, 11): "RTS"
        case (1, 12): "CTS"
        case (1, 13): "ACK"
        case (1, 14): "CF-End"
        case (1, 15): "CF-End + CF-Ack"
        case (1, _): "Control (other)"
        case (2, 0): "Data"
        case (2, 4): "Null (no data)"
        case (2, 8): "QoS Data"
        case (2, 12): "QoS Null (no data)"
        case (2, _): "Data (other)"
        default: "Extension"
        }
    }
}

public struct WiFiCipherInfo: Hashable, Sendable {
    public let version: UInt16
    public let group: [UInt8]?
    public let pairwise: [[UInt8]]
    public let akm: [[UInt8]]
    public let capabilities: UInt16?

    public init(
        version: UInt16,
        group: [UInt8]? = nil,
        pairwise: [[UInt8]] = [],
        akm: [[UInt8]] = [],
        capabilities: UInt16? = nil
    ) {
        self.version = version
        self.group = group
        self.pairwise = pairwise
        self.akm = akm
        self.capabilities = capabilities
    }
}

public struct IEEE80211Elements: Hashable, Sendable {
    public var ssidRaw: Data?
    public var rates: [UInt8] = []
    public var dsChannel: UInt8?
    public var htPrimary: UInt8?
    public var country: String?
    public var rsn: WiFiCipherInfo?
    public var wpa: WiFiCipherInfo?
    public var wps = false
    public var htCapabilities = false
    public var vhtCapabilities = false
    public var heCapabilities = false
    public var ehtCapabilities = false
    public var htFortyMHz = false
    public var vhtWidth: UInt8?
    public var list: [ElementTag] = []

    public struct ElementTag: Hashable, Sendable {
        public let id: UInt8
        public let length: UInt8

        public init(id: UInt8, length: UInt8) {
            self.id = id
            self.length = length
        }
    }

    public init() {}
}

public struct IEEE80211Management: Hashable, Sendable {
    public let timestamp: UInt64?
    public let interval: UInt16?
    public let capability: UInt16?
    public let elements: IEEE80211Elements
    public let byteRange: Range<Int>

    public init(
        timestamp: UInt64? = nil,
        interval: UInt16? = nil,
        capability: UInt16? = nil,
        elements: IEEE80211Elements = IEEE80211Elements(),
        byteRange: Range<Int> = 0..<0
    ) {
        self.timestamp = timestamp
        self.interval = interval
        self.capability = capability
        self.elements = elements
        self.byteRange = byteRange
    }

    public var hasPrivacy: Bool {
        guard let capability else { return false }
        return (capability & 0x0010) != 0
    }

    public var ssid: String? {
        guard let raw = elements.ssidRaw, !raw.isEmpty, raw.contains(where: { $0 != 0 }) else {
            return nil
        }
        let decoded = String(decoding: raw, as: UTF8.self)
        return String(decoded.map { ch in
            ch.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }) ? ch : "."
        })
    }

    public var standard: String {
        if elements.ehtCapabilities { return "Wi-Fi 7 (be)" }
        if elements.heCapabilities { return "Wi-Fi 6 (ax)" }
        if elements.vhtCapabilities { return "Wi-Fi 5 (ac)" }
        if elements.htCapabilities { return "Wi-Fi 4 (n)" }
        if elements.rates.contains(where: { $0 > 22 }) { return "802.11g" }
        return "802.11b"
    }

    public var channelWidthMHz: UInt16 {
        switch elements.vhtWidth {
        case 1: return 80
        case 2, 3: return 160
        default: return elements.htFortyMHz ? 40 : 20
        }
    }

    public var securitySummary: String {
        let base = IEEE80211Security.summary(
            privacy: hasPrivacy,
            rsn: elements.rsn,
            wpa: elements.wpa
        )
        return elements.wps ? "\(base), WPS" : base
    }
}

public struct EthernetHeader: Hashable, Sendable {
    public let destination: [UInt8]
    public let source: [UInt8]
    public let vlan: UInt16?
    public let etherType: UInt16
    public let byteRange: Range<Int>
}

public struct LLCSnapHeader: Hashable, Sendable {
    public let dsap: UInt8
    public let ssap: UInt8
    public let control: UInt8
    public let oui: [UInt8]
    public let etherType: UInt16
    public let byteRange: Range<Int>
}

public struct IPv4Header: Hashable, Sendable {
    public let headerLength: Int
    public let dscp: UInt8
    public let ecn: UInt8
    public let totalLength: UInt16
    public let identification: UInt16
    public let flags: UInt8
    public let fragmentOffset: UInt16
    public let ttl: UInt8
    public let protocolNumber: UInt8
    public let checksum: UInt16
    public let checksumValid: Bool
    public let source: String
    public let destination: String
    public let options: Data
    public let byteRange: Range<Int>
}

public struct IPv6Header: Hashable, Sendable {
    public let trafficClass: UInt8
    public let flowLabel: UInt32
    public let payloadLength: UInt16
    public let nextHeader: UInt8
    public let hopLimit: UInt8
    public let source: String
    public let destination: String
    public let extensionHeaders: [UInt8]
    public let upperProtocol: UInt8
    public let byteRange: Range<Int>
}

public struct ARPHeader: Hashable, Sendable {
    public let operation: UInt16
    public let senderMAC: [UInt8]
    public let senderIP: String
    public let targetMAC: [UInt8]
    public let targetIP: String
    public let byteRange: Range<Int>
}

public enum NetworkLayer: Hashable, Sendable {
    case ipv4(IPv4Header)
    case ipv6(IPv6Header)
    case arp(ARPHeader)
    case other(etherType: UInt16, byteRange: Range<Int>)
}

public struct TCPHeader: Hashable, Sendable {
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let sequence: UInt32
    public let acknowledgment: UInt32
    public let dataOffset: Int
    public let flags: UInt16
    public let window: UInt16
    public let checksum: UInt16
    public let urgentPointer: UInt16
    public let options: [String]
    public let byteRange: Range<Int>
}

public struct UDPHeader: Hashable, Sendable {
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let length: UInt16
    public let checksum: UInt16
    public let byteRange: Range<Int>
}

public struct ICMPHeader: Hashable, Sendable {
    public let icmpType: UInt8
    public let code: UInt8
    public let checksum: UInt16
    public let isV6: Bool
    public let byteRange: Range<Int>
}

public enum TransportLayer: Hashable, Sendable {
    case tcp(TCPHeader)
    case udp(UDPHeader)
    case icmp(ICMPHeader)
    case fragment(byteRange: Range<Int>)
    case other(protocolNumber: UInt8, byteRange: Range<Int>)
}

public struct QUICPacketInfo: Hashable, Sendable {
    public let isLongHeader: Bool
    public let packetType: String
    public let version: UInt32?
    public let dcidHex: String
    public let scidHex: String?
}

public struct DecodedPacket: Hashable, Sendable {
    public var pktap: PktapHeader?
    public var loopback: LoopbackHeader?
    public var radiotap: RadiotapHeader?
    public var wifi: IEEE80211Header?
    public var management: IEEE80211Management?
    public var ethernet: EthernetHeader?
    public var llc: LLCSnapHeader?
    public var network: NetworkLayer?
    public var transport: TransportLayer?
    public var dns: DNSInfo?
    public var tls: TLSInfo?
    public var quic: QUICPacketInfo?
    public var isHTTP: Bool = false
    public var httpFirstLine: String?
    public var payloadRange: Range<Int>
    public var note: String?

    public init(payloadRange: Range<Int> = 0..<0) {
        self.payloadRange = payloadRange
    }

    public var ips: (source: String, destination: String, isV6: Bool)? {
        switch network {
        case .ipv4(let h): (h.source, h.destination, false)
        case .ipv6(let h): (h.source, h.destination, true)
        default: nil
        }
    }

    public var ports: (proto: UInt8, src: UInt16, dst: UInt16)? {
        switch transport {
        case .tcp(let t): (6, t.sourcePort, t.destinationPort)
        case .udp(let u): (17, u.sourcePort, u.destinationPort)
        default: nil
        }
    }

    public var isBadFCS: Bool {
        radiotap?.hasFlag(RadiotapHeader.flagBadFCS) == true
    }

    public var isWiFiNonData: Bool {
        if let wifi, wifi.frameType != IEEE80211Header.typeData {
            return true
        }
        return false
    }
}
