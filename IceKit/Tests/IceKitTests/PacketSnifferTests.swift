import Foundation
import Testing
@testable import IceKit

@Suite("Packet Sniffer Dissector, OUI, PCAP & BPF Tests")
struct PacketSnifferTests {
    private let bssid: [UInt8] = [0x18, 0xD6, 0xC7, 0xBB, 0x9D, 0x24]

    func makeRadiotapHeader(frequency: UInt16, signal: Int8, flags: UInt8) -> [UInt8] {
        var v: [UInt8] = [0, 0, 23, 0, 0x2F, 0, 0, 0]
        var tsft: UInt64 = 548_914_103
        withUnsafeBytes(of: &tsft) { v.append(contentsOf: $0) }
        v.append(flags)
        v.append(2)
        v.append(UInt8(frequency & 0xFF))
        v.append(UInt8(frequency >> 8))
        v.append(contentsOf: [0xA0, 0x00])
        v.append(UInt8(bitPattern: signal))
        return v
    }

    func makeBeaconFrame() -> [UInt8] {
        var f: [UInt8] = [0x80, 0x00, 0x00, 0x00]
        f.append(contentsOf: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        f.append(contentsOf: bssid)
        f.append(contentsOf: bssid)
        f.append(contentsOf: [0x10, 0x00])
        f.append(contentsOf: [UInt8](repeating: 0, count: 8))
        f.append(contentsOf: [0x64, 0x00, 0x11, 0x04])
        f.append(contentsOf: [0, 7])
        f.append(contentsOf: Array("TestNet".utf8))
        f.append(contentsOf: [1, 4, 0x82, 0x84, 0x8B, 0x96])
        f.append(contentsOf: [3, 1, 6])
        f.append(contentsOf: [
            48, 22, 1, 0,
            0x00, 0x0F, 0xAC, 4,
            1, 0, 0x00, 0x0F, 0xAC, 4,
            2, 0, 0x00, 0x0F, 0xAC, 2, 0x00, 0x0F, 0xAC, 8
        ])
        return f
    }

    func makeEthernetIPv4TCPHTTP(vlan: UInt16? = nil) -> [UInt8] {
        let payload = Array("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        var ip: [UInt8] = [
            0x45, 0x00, 0, 0, 0x12, 0x34, 0x40, 0x00,
            64, 6, 0, 0,
            192, 168, 0, 115,
            93, 184, 216, 34
        ]
        let total = UInt16(20 + 28 + payload.count)
        ip[2] = UInt8(total >> 8)
        ip[3] = UInt8(total & 0xFF)
        let checksum = PacketDecoder.internetChecksum(ip)
        ip[10] = UInt8(checksum >> 8)
        ip[11] = UInt8(checksum & 0xFF)

        // TCP header with 8 bytes of options (MSS + NOP + WScale + SACK-OK) -> dataOffset = 28 (0x70)
        var tcp: [UInt8] = [0xC3, 0x50, 0x00, 0x50] // 50000 -> 80
        tcp.append(contentsOf: [0x00, 0x00, 0x03, 0xE8]) // seq 1000
        tcp.append(contentsOf: [0x00, 0x00, 0x07, 0xD0]) // ack 2000
        tcp.append(contentsOf: [0x70, 0x18, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]) // PSH+ACK, win 2048
        tcp.append(contentsOf: [2, 4, 0x05, 0xB4, 3, 3, 7, 1]) // MSS=1460, WScale=7, NOP

        var frame: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
        frame.append(contentsOf: bssid)
        if let vlan {
            frame.append(contentsOf: [0x81, 0x00, UInt8((vlan >> 8) & 0x0F), UInt8(vlan & 0xFF)])
        }
        frame.append(contentsOf: [0x08, 0x00])
        frame.append(contentsOf: ip)
        frame.append(contentsOf: tcp)
        frame.append(contentsOf: payload)
        return frame
    }

    @Test("Radiotap fields parse with proper byte alignment")
    func radiotapFieldsAligned() throws {
        let rt = try #require(RadiotapParser.parse(makeRadiotapHeader(frequency: 2437, signal: -42, flags: 0x10)))
        #expect(rt.length == 23)
        #expect(rt.tsft == 548_914_103)
        #expect(rt.rate == 2)
        #expect(rt.frequency == 2437)
        #expect(rt.channelFlags == 0x00A0)
        #expect(rt.signal == -42)
        #expect(rt.hasFlag(RadiotapHeader.flagFCSAtEnd))
    }

    @Test("IEEE 802.11 Beacon decodes SSID, channel, BSSID, and WPA2/WPA3 security")
    func beaconFullyDecoded() throws {
        var packet = makeRadiotapHeader(frequency: 2437, signal: -42, flags: 0x00)
        packet.append(contentsOf: makeBeaconFrame())
        let d = PacketDecoder.decode(linkType: PacketLinkType.radiotap, data: Data(packet))
        let header = try #require(d.wifi)
        #expect(header.frameType == IEEE80211Header.typeManagement)
        #expect(header.subtype == IEEE80211Header.subtypeBeacon)
        #expect(header.bssid == bssid)
        let mgmt = try #require(d.management)
        #expect(mgmt.ssid == "TestNet")
        #expect(mgmt.elements.dsChannel == 6)
        #expect(mgmt.hasPrivacy)
        #expect(mgmt.securitySummary == "WPA2/WPA3-Personal (CCMP-128)")
        #expect(IEEE80211Parser.channelToFrequency(6, heardOn: 2437) == 2437)
    }

    @Test("Radiotap strips trailing FCS and flags corrupted bad-FCS frames")
    func fcsStrippedAndBadFCSFlagged() {
        var packet = makeRadiotapHeader(frequency: 2412, signal: -80, flags: 0x10 | 0x40)
        packet.append(contentsOf: makeBeaconFrame())
        packet.append(contentsOf: [0xDE, 0xAD, 0xBE, 0xEF])
        let data = Data(packet)
        let d = PacketDecoder.decode(linkType: PacketLinkType.radiotap, data: data)
        #expect(d.payloadRange.upperBound == packet.count - 4)
        #expect(d.isBadFCS)
        let summary = PacketDescriber.summary(for: d, data: data)
        #expect(summary.isBadFCS)
        #expect(summary.info.hasPrefix("[bad FCS]"))
    }

    @Test("Hidden SSID and Open/WEP security variants")
    func hiddenSSIDAndSecurityVariants() {
        let elements = IEEE80211Parser.parseElements([0, 3, 0, 0, 0], start: 0, end: 5)
        let hidden = IEEE80211Management(elements: elements)
        #expect(hidden.ssid == nil)
        #expect(IEEE80211Security.summary(privacy: false, rsn: nil, wpa: nil) == "Open")
        #expect(IEEE80211Security.summary(privacy: true, rsn: nil, wpa: nil) == "WEP")
    }

    @Test("Ethernet + VLAN + IPv4 (checksum verified) + TCP options + HTTP")
    func ethernetVLANIPv4TCPHTTP() throws {
        let frame = makeEthernetIPv4TCPHTTP(vlan: 100)
        let data = Data(frame)
        let d = PacketDecoder.decode(linkType: PacketLinkType.ethernet, data: data)
        let eth = try #require(d.ethernet)
        #expect(eth.vlan == 100)
        #expect(eth.etherType == 0x0800)

        guard case .ipv4(let ip) = d.network else {
            Issue.record("Expected IPv4")
            return
        }
        #expect(ip.checksumValid)
        #expect(ip.ttl == 64)
        #expect(ip.flags == 0b010)
        #expect(ip.source == "192.168.0.115")
        #expect(ip.destination == "93.184.216.34")

        guard case .tcp(let tcp) = d.transport else {
            Issue.record("Expected TCP")
            return
        }
        #expect(tcp.sourcePort == 50000)
        #expect(tcp.destinationPort == 80)
        #expect(tcp.flags == 0x018)
        #expect(tcp.options.contains("MSS = 1460"))
        #expect(tcp.options.contains("Window scale = 7 (×128)"))
        #expect(d.isHTTP)

        let summary = PacketDescriber.summary(for: d, data: data)
        #expect(summary.protocolName == "HTTP")
        #expect(summary.info == "GET / HTTP/1.1")

        let sections = PacketDescriber.sections(for: d, data: data, linkType: PacketLinkType.ethernet, wireLength: UInt32(data.count))
        #expect(sections.contains(where: { $0.id == "ethernet" }))
        #expect(sections.contains(where: { $0.id == "ipv4" }))
        #expect(sections.contains(where: { $0.id == "tcp" }))
    }

    @Test("Wi-Fi data frame with LLC/SNAP decodes through IPv4/TCP/HTTP")
    func wifiDataFrameLLCSNAP() throws {
        let eth = makeEthernetIPv4TCPHTTP()
        var frame = makeRadiotapHeader(frequency: 2412, signal: -50, flags: 0x00)
        frame.append(contentsOf: [0x08, 0x01, 0x00, 0x00]) // Data, ToDS
        frame.append(contentsOf: bssid)
        frame.append(contentsOf: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
        frame.append(contentsOf: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        frame.append(contentsOf: [0x00, 0x00])
        frame.append(contentsOf: [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00])
        frame.append(contentsOf: eth[14...])

        let d = PacketDecoder.decode(linkType: PacketLinkType.radiotap, data: Data(frame))
        let wifi = try #require(d.wifi)
        #expect(wifi.frameType == IEEE80211Header.typeData)
        #expect(wifi.bssid == bssid)
        #expect(wifi.destination == [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        #expect(d.llc != nil)
        #expect(d.isHTTP)
    }

    @Test("ARP, IPv6 extension headers, ICMPv6, UDP/DNS, TLS ClientHello, and QUIC")
    func arpIPv6DNSTLSQUIC() throws {
        // 1. ARP Request
        var arpFrame: [UInt8] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] + bssid + [0x08, 0x06]
        arpFrame.append(contentsOf: [
            0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01,
            0x18, 0xD6, 0xC7, 0xBB, 0x9D, 0x24, 192, 168, 1, 10,
            0, 0, 0, 0, 0, 0, 192, 168, 1, 1
        ])
        let arpDecoded = PacketDecoder.decode(linkType: PacketLinkType.ethernet, data: Data(arpFrame))
        let arpSummary = PacketDescriber.summary(for: arpDecoded, data: Data(arpFrame))
        #expect(arpSummary.protocolName == "ARP")
        #expect(arpSummary.info == "Who has 192.168.1.1? Tell 192.168.1.10")

        // 2. IPv6 + Hop-by-Hop ext header (0) -> ICMPv6 Echo Request (128) over BSD Loopback (DLT_NULL)
        var loIPv6: [UInt8] = [30, 0, 0, 0] // AF_INET6 on macOS
        loIPv6.append(contentsOf: [0x60, 0x00, 0x00, 0x01, 0x00, 0x10, 0, 64]) // next=0 (Hop-by-Hop), payload=16
        loIPv6.append(contentsOf: [0x20, 0x01, 0x0D, 0xB8] + [UInt8](repeating: 0, count: 11) + [1]) // 2001:db8::1
        loIPv6.append(contentsOf: [0x20, 0x01, 0x0D, 0xB8] + [UInt8](repeating: 0, count: 11) + [2]) // 2001:db8::2
        loIPv6.append(contentsOf: [58, 0, 0, 0, 0, 0, 0, 0]) // Hop-by-Hop ext (8 bytes), next=58 (ICMPv6)
        loIPv6.append(contentsOf: [128, 0, 0x12, 0x34, 0, 1, 0, 1]) // ICMPv6 Echo Request
        let v6Decoded = PacketDecoder.decode(linkType: PacketLinkType.null, data: Data(loIPv6))
        guard case .ipv6(let v6) = v6Decoded.network else {
            Issue.record("Expected IPv6")
            return
        }
        #expect(v6.source == "2001:db8::1")
        #expect(v6.destination == "2001:db8::2")
        #expect(v6.extensionHeaders == [0])
        #expect(v6.upperProtocol == 58)
        let v6Summary = PacketDescriber.summary(for: v6Decoded, data: Data(loIPv6))
        #expect(v6Summary.protocolName == "ICMPv6")
        #expect(v6Summary.info.contains("Echo request"))

        // 3. Raw IP + UDP/443 QUIC Initial
        var quicIP: [UInt8] = [
            0x45, 0x00, 0x00, 44, 0, 1, 0x40, 0, 64, 17, 0, 0,
            10, 0, 0, 2, 1, 1, 1, 1
        ]
        let csum = PacketDecoder.internetChecksum(quicIP)
        quicIP[10] = UInt8(csum >> 8)
        quicIP[11] = UInt8(csum & 0xFF)
        var quicPkt = quicIP
        quicPkt.append(contentsOf: [0xC0, 0x01, 0x01, 0xBB, 0x00, 24, 0, 0]) // UDP 49153 -> 443, len 24
        // QUIC v1 Initial: flags=0xC0 (Long, Fixed=1, Type=0 Initial), version=0x00000001, dcidLen=4, scidLen=2
        quicPkt.append(contentsOf: [0xC0, 0x00, 0x00, 0x00, 0x01, 4, 0xAA, 0xBB, 0xCC, 0xDD, 2, 0x11, 0x22, 0, 0, 0])
        let quicDecoded = PacketDecoder.decode(linkType: PacketLinkType.raw, data: Data(quicPkt))
        let quicInfo = try #require(quicDecoded.quic)
        #expect(quicInfo.isLongHeader)
        #expect(quicInfo.packetType == "Initial")
        #expect(quicInfo.version == 1)
        #expect(quicInfo.dcidHex == "aabbccdd")
        #expect(PacketDescriber.summary(for: quicDecoded, data: Data(quicPkt)).protocolName == "QUIC")

        // 4. Ethernet + IPv4 (corrupted checksum) + UDP/53 DNS response with compression pointer
        var dnsMsg: [UInt8] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]
        dnsMsg.append(contentsOf: [7] + Array("example".utf8) + [3] + Array("com".utf8) + [0])
        dnsMsg.append(contentsOf: [0, 1, 0, 1])
        dnsMsg.append(contentsOf: [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x01, 0x2C, 0, 4, 93, 184, 216, 34])
        let udpLen = UInt16(8 + dnsMsg.count)
        let ipLen = UInt16(20 + Int(udpLen))
        let dnsIP: [UInt8] = [
            0x45, 0x00, UInt8(ipLen >> 8), UInt8(ipLen & 0xFF), 0, 2, 0x40, 0,
            64, 17, 0xDE, 0xAD, // intentionally invalid checksum
            8, 8, 8, 8, 192, 168, 1, 10
        ]
        var dnsFrame: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66] + bssid + [0x08, 0x00]
        dnsFrame.append(contentsOf: dnsIP)
        dnsFrame.append(contentsOf: [0x00, 0x35, 0xC3, 0x50, UInt8(udpLen >> 8), UInt8(udpLen & 0xFF), 0, 0])
        dnsFrame.append(contentsOf: dnsMsg)
        let dnsDecoded = PacketDecoder.decode(linkType: PacketLinkType.ethernet, data: Data(dnsFrame))
        guard case .ipv4(let badIP) = dnsDecoded.network else {
            Issue.record("Expected IPv4")
            return
        }
        #expect(!badIP.checksumValid)
        let dnsInfo = try #require(dnsDecoded.dns)
        #expect(dnsInfo.queryName == "example.com")
        #expect(dnsInfo.answers.first?.value == "93.184.216.34")
        let dnsSummary = PacketDescriber.summary(for: dnsDecoded, data: Data(dnsFrame))
        #expect(dnsSummary.protocolName == "DNS")
        #expect(dnsSummary.info.contains("93.184.216.34"))

        // 5. Ethernet + IPv4 + TCP/443 TLS ClientHello with SNI
        let sniHost = Array("ice.example.org".utf8)
        let sniEntryLen = UInt16(3 + sniHost.count)
        let sniListLen = UInt16(2 + Int(sniEntryLen))
        var sniExt: [UInt8] = [0x00, 0x00, UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF)]
        sniExt.append(contentsOf: [UInt8(sniEntryLen >> 8), UInt8(sniEntryLen & 0xFF), 0x00, UInt8(sniHost.count >> 8), UInt8(sniHost.count & 0xFF)])
        sniExt.append(contentsOf: sniHost)
        var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 0xAB, count: 32) + [0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]
        body.append(contentsOf: [UInt8(sniExt.count >> 8), UInt8(sniExt.count & 0xFF)])
        body.append(contentsOf: sniExt)
        let hs: [UInt8] = [0x01, 0x00, UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)] + body
        let tlsRecord: [UInt8] = [0x16, 0x03, 0x01, UInt8(hs.count >> 8), UInt8(hs.count & 0xFF)] + hs
        let tlsTotal = UInt16(20 + 20 + tlsRecord.count)
        var tlsIP: [UInt8] = [
            0x45, 0x00, UInt8(tlsTotal >> 8), UInt8(tlsTotal & 0xFF), 0, 3, 0x40, 0,
            64, 6, 0, 0, 192, 168, 1, 10, 1, 1, 1, 1
        ]
        let tlsCsum = PacketDecoder.internetChecksum(tlsIP)
        tlsIP[10] = UInt8(tlsCsum >> 8); tlsIP[11] = UInt8(tlsCsum & 0xFF)
        let tlsTCP: [UInt8] = [0xC3, 0x51, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0x10, 0x00, 0, 0, 0, 0]
        let tlsFrame: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66] + bssid + [0x08, 0x00] + tlsIP + tlsTCP + tlsRecord
        let tlsDecoded = PacketDecoder.decode(linkType: PacketLinkType.ethernet, data: Data(tlsFrame))
        let tlsInfo = try #require(tlsDecoded.tls)
        #expect(tlsInfo.sni == "ice.example.org")
        let tlsSummary = PacketDescriber.summary(for: tlsDecoded, data: Data(tlsFrame))
        #expect(tlsSummary.protocolName == "TLS")
        #expect(tlsSummary.info.contains("SNI=ice.example.org"))
    }

    @Test("Apple PKTAP header extracts PID, process name, interface, direction, and inner Ethernet")
    func applePktapDecoding() throws {
        var hdr = [UInt8](repeating: 0, count: 108)
        hdr[0] = 108 // pth_length
        hdr[4] = 1   // pth_type_next = packet
        hdr[8] = 1   // pth_dlt = DLT_EN10MB
        let ifBytes = Array("en0".utf8)
        for (i, b) in ifBytes.enumerated() { hdr[12 + i] = b }
        hdr[36] = 0x02 // PTH_FLAG_DIR_OUT
        hdr[52] = 0x39; hdr[53] = 0x05 // pid = 1337
        let commBytes = Array("curl".utf8)
        for (i, b) in commBytes.enumerated() { hdr[56 + i] = b }

        var pkt = hdr
        pkt.append(contentsOf: makeEthernetIPv4TCPHTTP())
        let data = Data(pkt)
        let d = PacketDecoder.decode(linkType: PacketLinkType.pktap, data: data)
        let pt = try #require(d.pktap)
        #expect(pt.interfaceName == "en0")
        #expect(pt.direction == .outbound)
        #expect(pt.pid == 1337)
        #expect(pt.processName == "curl")
        #expect(d.isHTTP)
        #expect(PacketDescriber.summary(for: d, data: data).processLabel == "curl (1337)")
    }

    @Test("OUI registry resolves IEEE vendors, randomized MACs, and broadcast/multicast")
    func ouiRegistryLookup() {
        let oui = OUIRegistry.shared
        #expect(oui.vendor(for: bssid).localizedStandardContains("Tp-Link"))
        #expect(oui.vendor(for: [0xF2, 0x9E, 0x28, 0xD9, 0xE5, 0x50]) == "Locally administered (randomized)")
        #expect(oui.vendorShort(for: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]) == "Broadcast")
        #expect(oui.vendorShort(for: [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB]) == "Multicast")
    }

    @Test("PCAP file codec round-trips captured packets cleanly")
    func pcapFileRoundTrip() throws {
        let eth = Data(makeEthernetIPv4TCPHTTP())
        let input = [
            CapturedPacket(timestamp: 1_767_000_000.125, wireLength: UInt32(eth.count), linkType: PacketLinkType.ethernet, data: eth),
            CapturedPacket(timestamp: 1_767_000_001.500, wireLength: UInt32(eth.count), linkType: PacketLinkType.ethernet, data: eth)
        ]
        let encoded = try PCAPFileCodec.encode(packets: input)
        let decoded = try PCAPFileCodec.decode(encoded)
        #expect(decoded.count == 2)
        #expect(decoded[0].linkType == PacketLinkType.ethernet)
        #expect(decoded[0].data == eth)
        #expect(abs(decoded[1].timestamp - 1_767_000_001.500) < 0.001)
    }

    @Test("BPF filter validation accepts valid expressions and rejects invalid syntax")
    func bpfValidation() {
        #expect(PacketCaptureSession.validateBPFFilter("tcp port 443 or udp port 53") == nil)
        #expect(PacketCaptureSession.validateBPFFilter("") == nil)
        #expect(PacketCaptureSession.validateBPFFilter("definitely not valid bpf @@@") != nil)
    }

    @Test("Malformed and truncated frames never crash across all supported link types")
    func fuzzMalformedPackets() {
        let linkTypes = [
            PacketLinkType.null,
            PacketLinkType.ethernet,
            PacketLinkType.raw,
            PacketLinkType.radiotap,
            PacketLinkType.pktap,
            999
        ]
        let buffers: [Data] = [
            Data(),
            Data([0x00]),
            Data([0xFF, 0xFF, 0xFF, 0xFF]),
            Data(repeating: 0xAA, count: 16),
            Data(repeating: 0x45, count: 64),
            Data(repeating: 0x60, count: 64)
        ]
        for lt in linkTypes {
            for buf in buffers {
                let d = PacketDecoder.decode(linkType: lt, data: buf)
                _ = PacketDescriber.summary(for: d, data: buf)
                _ = PacketDescriber.sections(for: d, data: buf, linkType: lt, wireLength: UInt32(buf.count))
            }
        }
    }

    @Test("QUICInitialParser decrypts RFC 9001 v1 Initial packet and extracts TLS 1.3 SNI & ALPN h3")
    func quicInitialDecryptionRoundTrip() throws {
        // Build minimal TLS 1.3 ClientHello handshake message (without 5-byte TLS record header)
        let sni = "quic.example.org"
        let hostBytes = Array(sni.utf8)
        var sniExt = Data()
        let listLen = UInt16(3 + hostBytes.count)
        sniExt.append(contentsOf: [UInt8(listLen >> 8), UInt8(listLen & 0xFF), 0x00, UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)])
        sniExt.append(contentsOf: hostBytes)

        var exts = Data([0x00, 0x00, UInt8(sniExt.count >> 8), UInt8(sniExt.count & 0xFF)])
        exts.append(sniExt)
        // ALPN: h3
        exts.append(contentsOf: [0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x33])
        // supported_versions: TLS 1.3 (0x0304)
        exts.append(contentsOf: [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04])

        var chBody = Data([0x03, 0x03])
        chBody.append(Data(repeating: 0x55, count: 32))
        chBody.append(0x00) // session id 0
        chBody.append(contentsOf: [0x00, 0x02, 0x13, 0x01]) // TLS_AES_128_GCM_SHA256
        chBody.append(contentsOf: [0x01, 0x00]) // null compression
        chBody.append(contentsOf: [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)])
        chBody.append(exts)

        var handshake = Data([0x01, UInt8((chBody.count >> 16) & 0xFF), UInt8((chBody.count >> 8) & 0xFF), UInt8(chBody.count & 0xFF)])
        handshake.append(chBody)

        let dcid = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let quicInitial = try #require(QUICInitialParser.buildSyntheticInitialPacket(dcid: dcid, tlsClientHelloHandshake: handshake, packetNumber: 2))

        let extracted = try #require(QUICInitialParser.extractTLSClientHello(from: quicInitial))
        #expect(extracted.sni == "quic.example.org")
        #expect(extracted.alpnProtocols == ["h3"])
        #expect(extracted.tlsVersion == "TLS 1.3")
        #expect(extracted.ja4Fingerprint?.hasPrefix("t13d") == true)
    }

    @Test("StreamReassembler follows bidirectional TCP stream and deduplicates retransmissions")
    func streamReassemblerFollowsTCP() throws {
        func makeTCPPacket(srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16, seq: UInt32, flags: UInt8, payload: Data) -> Data {
            var frame = Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08, 0x00])
            let totalLen = UInt16(20 + 20 + payload.count)
            var ip: [UInt8] = [0x45, 0x00, UInt8(totalLen >> 8), UInt8(totalLen & 0xFF), 0, 1, 0x40, 0, 64, 6, 0, 0] + srcIP + dstIP
            let csum = PacketDecoder.internetChecksum(ip[...])
            ip[10] = UInt8(csum >> 8); ip[11] = UInt8(csum & 0xFF)
            frame.append(contentsOf: ip)
            let tcp: [UInt8] = [
                UInt8(srcPort >> 8), UInt8(srcPort & 0xFF),
                UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
                UInt8((seq >> 24) & 0xFF), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF),
                0, 0, 0, 1, 0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0
            ]
            frame.append(contentsOf: tcp)
            frame.append(payload)
            return frame
        }

        let cIP: [UInt8] = [192, 168, 0, 10]
        let sIP: [UInt8] = [93, 184, 216, 34]
        let rawList: [Data] = [
            makeTCPPacket(srcIP: cIP, dstIP: sIP, srcPort: 55000, dstPort: 80, seq: 100, flags: 0x02, payload: Data()), // SYN
            makeTCPPacket(srcIP: cIP, dstIP: sIP, srcPort: 55000, dstPort: 80, seq: 101, flags: 0x18, payload: Data("GET / HTTP/1.1\r\n\r\n".utf8)),
            makeTCPPacket(srcIP: cIP, dstIP: sIP, srcPort: 55000, dstPort: 80, seq: 101, flags: 0x18, payload: Data("GET / HTTP/1.1\r\n\r\n".utf8)), // Retransmit!
            makeTCPPacket(srcIP: sIP, dstIP: cIP, srcPort: 80, dstPort: 55000, seq: 500, flags: 0x18, payload: Data("HTTP/1.1 200 OK\r\n\r\nhi".utf8))
        ]
        let inputs = rawList.enumerated().map { idx, data in
            StreamReassembler.PacketInput(
                number: UInt64(idx + 1),
                timestamp: Double(idx),
                data: data,
                decoded: PacketDecoder.decode(linkType: PacketLinkType.ethernet, data: data)
            )
        }
        let stream = try #require(StreamReassembler.followStream(for: inputs[1], in: inputs))
        #expect(stream.transportLabel == "TCP")
        #expect(stream.clientEndpoint == "192.168.0.10:55000")
        #expect(stream.serverEndpoint == "93.184.216.34:80")
        #expect(stream.segments.count == 2)
        #expect(stream.segments[0].isClient)
        #expect(String(data: stream.segments[0].data, encoding: .utf8) == "GET / HTTP/1.1\r\n\r\n")
        #expect(!stream.segments[1].isClient)
        #expect(String(data: stream.segments[1].data, encoding: .utf8) == "HTTP/1.1 200 OK\r\n\r\nhi")
    }

    @Test("DisplayFilterEngine compiles Wireshark-style boolean ASTs, comparisons, fallbacks, and analytics")
    func displayFilterEngineAndAnalytics() throws {
        // Build two realistic packet contexts: a TLS 1.3 ClientHello on TCP/443 and a DNS query on UDP/53
        var tlsDecoded = DecodedPacket()
        tlsDecoded.network = .ipv4(IPv4Header(
            headerLength: 20, dscp: 0, ecn: 0, totalLength: 240, identification: 1, flags: 2,
            fragmentOffset: 0, ttl: 64, protocolNumber: 6, checksum: 0, checksumValid: true,
            source: "192.168.0.10", destination: "140.82.121.6", options: Data(), byteRange: 0..<20
        ))
        tlsDecoded.transport = .tcp(TCPHeader(
            sourcePort: 54321, destinationPort: 443, sequence: 1, acknowledgment: 1, dataOffset: 20,
            flags: 0x018, window: 65535, checksum: 0, urgentPointer: 0, options: [], byteRange: 20..<40
        ))
        tlsDecoded.tls = TLSInfo(sni: "api.github.com", alpnProtocols: ["h2"], tlsVersion: "TLS 1.3", cipherSuiteCount: 15, ja4Fingerprint: "t13d1516h2_abc_def")
        tlsDecoded.pktap = PktapHeader(headerLength: 108, innerLinkType: PacketLinkType.ethernet, interfaceName: "en0", direction: .outbound, pid: 4242, processName: "gh", effectivePID: 4242, effectiveProcessName: "gh", byteRange: 0..<108)
        let tlsCtx = DisplayFilterEngine.PacketContext(
            decoded: tlsDecoded,
            summary: PacketSummary(source: "192.168.0.10:54321", destination: "140.82.121.6:443", protocolName: "TLS", info: "ClientHello SNI=api.github.com", processLabel: "gh (4242)"),
            wireLength: 254
        )

        var dnsDecoded = DecodedPacket()
        dnsDecoded.network = .ipv4(IPv4Header(
            headerLength: 20, dscp: 0, ecn: 0, totalLength: 68, identification: 2, flags: 0,
            fragmentOffset: 0, ttl: 64, protocolNumber: 17, checksum: 0, checksumValid: true,
            source: "192.168.0.10", destination: "1.1.1.1", options: Data(), byteRange: 0..<20
        ))
        dnsDecoded.transport = .udp(UDPHeader(sourcePort: 51111, destinationPort: 53, length: 48, checksum: 0, byteRange: 20..<28))
        dnsDecoded.dns = DNSInfo(transactionID: 7, isResponse: false, queryName: "example.com", queryType: "A")
        let dnsCtx = DisplayFilterEngine.PacketContext(
            decoded: dnsDecoded,
            summary: PacketSummary(source: "192.168.0.10:51111", destination: "1.1.1.1:53", protocolName: "DNS", info: "Query A example.com"),
            wireLength: 82
        )

        let f1 = try DisplayFilterEngine.compile("tls.sni contains github && tcp.port == 443 && frame.len > 200").get()
        #expect(f1.matches(tlsCtx))
        #expect(!f1.matches(dnsCtx))

        let f2 = try DisplayFilterEngine.compile("(dns or quic) and !tcp").get()
        #expect(!f2.matches(tlsCtx))
        #expect(f2.matches(dnsCtx))

        let f3 = try DisplayFilterEngine.compile("proc.name == gh and proc.pid == 4242").get()
        #expect(f3.matches(tlsCtx))
        #expect(!f3.matches(dnsCtx))

        // Plain word falls back to substring search cleanly
        let fallback = try DisplayFilterEngine.compile("example.com").get()
        #expect(fallback.matches(dnsCtx))
        #expect(!fallback.matches(tlsCtx))

        // Malformed syntax produces a CompileError
        if case .success = DisplayFilterEngine.compile("tcp.port ==") {
            Issue.record("Expected compile error for incomplete comparison")
        }
        if case .success = DisplayFilterEngine.compile("(dns && udp") {
            Issue.record("Expected compile error for unclosed parenthesis")
        }

        // Analytics calculation
        let stats = PacketCaptureAnalytics.compute(from: [tlsCtx, dnsCtx])
        #expect(stats.totalPackets == 2)
        #expect(stats.totalBytes == 336)
        #expect(stats.protocolHierarchy.count == 2)
        #expect(stats.topProcesses.first?.label == "gh (4242)")
    }
}
