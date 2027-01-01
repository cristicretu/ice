import Darwin
import Foundation

/// Pure-Swift bounds-checked multi-layer packet dissector (L2 through L7).
/// Supports Radiotap/802.11, Ethernet II (+802.1Q VLAN), Apple PKTAP, BSD Loopback, Raw IP,
/// LLC/SNAP, IPv4 (with header checksum verification), IPv6 (with extension header chain),
/// ARP, TCP (with options), UDP, ICMP/ICMPv6, DNS, TLS ClientHello (SNI/JA4), HTTP, and QUIC.
public enum PacketDecoder {
    public static func decode(linkType: Int32, data: Data) -> DecodedPacket {
        let bytes = Array(data)
        var out = DecodedPacket(payloadRange: bytes.count..<bytes.count)
        decodeLayer2(linkType: linkType, bytes: bytes, start: 0, end: bytes.count, out: &out)
        return out
    }

    private static func decodeLayer2(
        linkType: Int32,
        bytes: [UInt8],
        start: Int,
        end: Int,
        out: inout DecodedPacket
    ) {
        switch linkType {
        case PacketLinkType.radiotap:
            decodeRadiotap(bytes, start: start, end: end, out: &out)
        case PacketLinkType.ethernet:
            decodeEthernet(bytes, start: start, end: end, out: &out)
        case PacketLinkType.null:
            decodeLoopback(bytes, start: start, end: end, out: &out)
        case PacketLinkType.raw, PacketLinkType.rawLinkType:
            decodeRawIP(bytes, start: start, end: end, out: &out)
        case PacketLinkType.pktap, PacketLinkType.pktapLinkType:
            decodePktap(bytes, start: start, end: end, out: &out)
        default:
            out.note = "Unsupported link type \(linkType)"
        }
    }

    // MARK: - Apple PKTAP

    private static func decodePktap(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard start + 108 <= end else {
            out.note = "Truncated PKTAP header"
            return
        }
        let headerLen = Int(le32(bytes, at: start))
        guard headerLen >= 108, start + headerLen <= end else {
            out.note = "Malformed PKTAP header length \(headerLen)"
            return
        }
        let typeNext = le32(bytes, at: start + 4)
        let innerDLT = Int32(bitPattern: le32(bytes, at: start + 8))
        let ifName = readCString(bytes, start: start + 12, maxLength: 24)
        let flags = le32(bytes, at: start + 36)
        let preLen = Int(le32(bytes, at: start + 44))
        let postLen = Int(le32(bytes, at: start + 48))
        let pid = Int32(bitPattern: le32(bytes, at: start + 52))
        let comm = readCString(bytes, start: start + 56, maxLength: 20)
        let epid = Int32(bitPattern: le32(bytes, at: start + 84))
        let ecomm = readCString(bytes, start: start + 88, maxLength: 20)

        let direction: FlowDirection?
        if (flags & 0x01) != 0 {
            direction = .inbound
        } else if (flags & 0x02) != 0 {
            direction = .outbound
        } else {
            direction = nil
        }

        out.pktap = PktapHeader(
            headerLength: headerLen,
            innerLinkType: innerDLT,
            interfaceName: ifName,
            direction: direction,
            pid: pid,
            processName: comm,
            effectivePID: epid,
            effectiveProcessName: ecomm,
            byteRange: start..<(start + headerLen)
        )

        guard typeNext == 1 else { return }
        let innerStart = min(end, start + headerLen + max(0, preLen))
        let innerEnd = max(innerStart, end - max(0, postLen))
        if innerDLT != PacketLinkType.pktap && innerDLT != PacketLinkType.pktapLinkType {
            decodeLayer2(linkType: innerDLT, bytes: bytes, start: innerStart, end: innerEnd, out: &out)
        }
    }

    // MARK: - BSD Loopback & Raw IP

    private static func decodeLoopback(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard start + 4 <= end else {
            out.note = "Truncated loopback header"
            return
        }
        let af = le32(bytes, at: start)
        out.loopback = LoopbackHeader(addressFamily: af, byteRange: start..<(start + 4))
        let next = start + 4
        out.payloadRange = next..<end
        switch af {
        case 2: // AF_INET
            decodeIPv4(bytes, start: next, end: end, out: &out)
        case 30, 24, 28: // AF_INET6 (macOS = 30, OpenBSD = 24, FreeBSD = 28)
            decodeIPv6(bytes, start: next, end: end, out: &out)
        default:
            out.note = "Loopback address family \(af)"
        }
    }

    private static func decodeRawIP(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard start < end else { return }
        let version = bytes[start] >> 4
        if version == 4 {
            decodeIPv4(bytes, start: start, end: end, out: &out)
        } else if version == 6 {
            decodeIPv6(bytes, start: start, end: end, out: &out)
        } else {
            out.note = "Unknown raw IP version \(version)"
        }
    }

    // MARK: - Radiotap + 802.11 + LLC/SNAP

    private static func decodeRadiotap(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard let rt = RadiotapParser.parse(bytes, offset: start) else {
            out.note = "Malformed Radiotap header"
            return
        }
        let macStart = start + rt.length
        var frameEnd = end
        if rt.hasFlag(RadiotapHeader.flagFCSAtEnd) && frameEnd >= macStart + 4 {
            frameEnd -= 4
        }
        if rt.hasFlag(RadiotapHeader.flagBadFCS) {
            out.note = "Bad FCS: the frame was corrupted over the air"
        }
        let padded = rt.hasFlag(RadiotapHeader.flagDataPad)
        out.radiotap = rt

        guard let header = IEEE80211Parser.parseHeader(bytes, start: macStart, end: frameEnd) else {
            out.note = "Truncated 802.11 header"
            return
        }
        let alignedHeaderLen = padded ? ((header.length + 3) / 4) * 4 : header.length
        let bodyStart = min(frameEnd, macStart + alignedHeaderLen)
        out.payloadRange = bodyStart..<frameEnd
        out.wifi = header

        if header.frameType == IEEE80211Header.typeManagement {
            out.management = IEEE80211Parser.parseManagement(
                subtype: header.subtype,
                bytes: bytes,
                start: bodyStart,
                end: frameEnd
            )
        } else if header.frameType == IEEE80211Header.typeData && header.isProtected {
            if out.note == nil {
                out.note = "Encrypted payload: IP/TCP are not visible without the network key"
            }
        } else if header.frameType == IEEE80211Header.typeData && (header.subtype & 0x04) == 0 {
            decodeLLC(bytes, start: bodyStart, end: frameEnd, out: &out)
        }
    }

    private static func decodeLLC(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard start + 8 <= end else { return }
        guard bytes[start] == 0xAA, bytes[start + 1] == 0xAA, bytes[start + 2] == 0x03 else { return }
        let etherType = be16(bytes, at: start + 6)
        out.llc = LLCSnapHeader(
            dsap: bytes[start],
            ssap: bytes[start + 1],
            control: bytes[start + 2],
            oui: [bytes[start + 3], bytes[start + 4], bytes[start + 5]],
            etherType: etherType,
            byteRange: start..<(start + 8)
        )
        decodeEtherType(etherType, bytes: bytes, start: start + 8, end: end, out: &out)
    }

    // MARK: - Ethernet II

    private static func decodeEthernet(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard start + 14 <= end else {
            out.note = "Truncated Ethernet header"
            return
        }
        let dst = Array(bytes[start..<(start + 6)])
        let src = Array(bytes[(start + 6)..<(start + 12)])
        var etherType = be16(bytes, at: start + 12)
        var offset = start + 14
        var vlan: UInt16?

        if etherType == 0x8100 {
            guard start + 18 <= end else {
                out.note = "Truncated 802.1Q VLAN tag"
                return
            }
            vlan = be16(bytes, at: start + 14) & 0x0FFF
            etherType = be16(bytes, at: start + 16)
            offset = start + 18
        }

        out.ethernet = EthernetHeader(
            destination: dst,
            source: src,
            vlan: vlan,
            etherType: etherType,
            byteRange: start..<offset
        )
        decodeEtherType(etherType, bytes: bytes, start: offset, end: end, out: &out)
    }

    private static func decodeEtherType(
        _ etherType: UInt16,
        bytes: [UInt8],
        start: Int,
        end: Int,
        out: inout DecodedPacket
    ) {
        let clampedStart = min(start, end)
        out.payloadRange = clampedStart..<end
        switch etherType {
        case 0x0800:
            decodeIPv4(bytes, start: clampedStart, end: end, out: &out)
        case 0x86DD:
            decodeIPv6(bytes, start: clampedStart, end: end, out: &out)
        case 0x0806:
            decodeARP(bytes, start: clampedStart, end: end, out: &out)
        default:
            out.network = .other(etherType: etherType, byteRange: clampedStart..<end)
        }
    }

    // MARK: - Internet Checksum (RFC 1071)

    public static func internetChecksum(_ bytes: ArraySlice<UInt8>) -> UInt16 {
        var sum: UInt32 = 0
        var i = bytes.startIndex
        while i < bytes.endIndex {
            let hi = UInt32(bytes[i]) << 8
            let next = bytes.index(after: i)
            let lo: UInt32 = next < bytes.endIndex ? UInt32(bytes[next]) : 0
            sum &+= (hi | lo)
            i = next < bytes.endIndex ? bytes.index(after: next) : bytes.endIndex
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }

    public static func internetChecksum(_ bytes: [UInt8]) -> UInt16 {
        internetChecksum(bytes[...])
    }

    // MARK: - IPv4

    private static func decodeIPv4(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard start < end else { return }
        let first = bytes[start]
        let headerLen = Int(first & 0x0F) * 4
        guard (first >> 4) == 4, headerLen >= 20, start + headerLen <= end else { return }

        let totalLen = be16(bytes, at: start + 2)
        let flagsFrag = be16(bytes, at: start + 6)
        let checksum = be16(bytes, at: start + 10)
        let valid = internetChecksum(bytes[start..<(start + headerLen)]) == 0
        let proto = bytes[start + 9]
        let fragOffset = flagsFrag & 0x1FFF

        let header = IPv4Header(
            headerLength: headerLen,
            dscp: bytes[start + 1] >> 2,
            ecn: bytes[start + 1] & 0x03,
            totalLength: totalLen,
            identification: be16(bytes, at: start + 4),
            flags: UInt8(flagsFrag >> 13),
            fragmentOffset: fragOffset,
            ttl: bytes[start + 8],
            protocolNumber: proto,
            checksum: checksum,
            checksumValid: valid,
            source: formatIPv4(bytes, at: start + 12),
            destination: formatIPv4(bytes, at: start + 16),
            options: headerLen > 20 ? Data(bytes[(start + 20)..<(start + headerLen)]) : Data(),
            byteRange: start..<(start + headerLen)
        )

        let stop = Int(totalLen) >= headerLen ? min(start + Int(totalLen), end) : end
        out.network = .ipv4(header)
        let transportStart = start + headerLen
        out.payloadRange = transportStart..<stop

        if fragOffset == 0 {
            decodeTransport(protocolNumber: proto, isV6: false, bytes: bytes, start: transportStart, end: stop, out: &out)
        } else {
            out.transport = .fragment(byteRange: transportStart..<stop)
        }
    }

    // MARK: - IPv6

    private static func decodeIPv6(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard start + 40 <= end else { return }
        let word = be32(bytes, at: start)
        guard (word >> 28) == 6 else { return }

        let payloadLen = be16(bytes, at: start + 4)
        let nextHeader = bytes[start + 6]
        let hopLimit = bytes[start + 7]

        var proto = nextHeader
        var pos = start + 40
        var extHeaders: [UInt8] = []
        var laterFragment = false

        while pos < end {
            let extLen: Int?
            switch proto {
            case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
                guard pos + 2 <= end else { return }
                extLen = (Int(bytes[pos + 1]) + 1) * 8
            case 44: // Fragment
                guard pos + 8 <= end else { return }
                let fragField = be16(bytes, at: pos + 2)
                if (fragField >> 3) != 0 {
                    laterFragment = true
                }
                extLen = 8
            case 51: // AH
                guard pos + 2 <= end else { return }
                extLen = (Int(bytes[pos + 1]) + 2) * 4
            default:
                extLen = nil
            }
            guard let extLen, pos + extLen <= end else { break }
            extHeaders.append(proto)
            proto = bytes[pos]
            pos += extLen
        }

        let header = IPv6Header(
            trafficClass: UInt8((word >> 20) & 0xFF),
            flowLabel: word & 0x000F_FFFF,
            payloadLength: payloadLen,
            nextHeader: nextHeader,
            hopLimit: hopLimit,
            source: formatIPv6(bytes, at: start + 8),
            destination: formatIPv6(bytes, at: start + 24),
            extensionHeaders: extHeaders,
            upperProtocol: proto,
            byteRange: start..<pos
        )

        let stop = payloadLen == 0 ? end : min(start + 40 + Int(payloadLen), end)
        let clampedPos = min(pos, stop)
        out.network = .ipv6(header)
        out.payloadRange = clampedPos..<stop

        if laterFragment {
            out.transport = .fragment(byteRange: clampedPos..<stop)
        } else {
            decodeTransport(protocolNumber: proto, isV6: true, bytes: bytes, start: clampedPos, end: stop, out: &out)
        }
    }

    // MARK: - ARP

    private static func decodeARP(_ bytes: [UInt8], start: Int, end: Int, out: inout DecodedPacket) {
        guard start + 28 <= end,
              be16(bytes, at: start) == 1,
              be16(bytes, at: start + 2) == 0x0800,
              bytes[start + 4] == 6,
              bytes[start + 5] == 4 else {
            out.network = .other(etherType: 0x0806, byteRange: start..<end)
            return
        }
        let arp = ARPHeader(
            operation: be16(bytes, at: start + 6),
            senderMAC: Array(bytes[(start + 8)..<(start + 14)]),
            senderIP: formatIPv4(bytes, at: start + 14),
            targetMAC: Array(bytes[(start + 18)..<(start + 24)]),
            targetIP: formatIPv4(bytes, at: start + 24),
            byteRange: start..<(start + 28)
        )
        out.network = .arp(arp)
        out.payloadRange = end..<end
    }

    // MARK: - Transport (TCP / UDP / ICMP) + L7 (DNS / TLS / HTTP / QUIC)

    private static func decodeTransport(
        protocolNumber: UInt8,
        isV6: Bool,
        bytes: [UInt8],
        start: Int,
        end: Int,
        out: inout DecodedPacket
    ) {
        guard start <= end else { return }
        out.payloadRange = start..<end

        switch protocolNumber {
        case 6: // TCP
            guard let tcp = parseTCP(bytes, start: start, end: end) else { return }
            let payloadStart = start + tcp.dataOffset
            out.payloadRange = payloadStart..<end
            out.transport = .tcp(tcp)

            if payloadStart < end {
                bytes.withUnsafeBytes { fullRaw in
                    let payloadRaw = UnsafeRawBufferPointer(rebasing: fullRaw[payloadStart..<end])
                    if TLSClientHelloParser.isTLSClientHello(payloadRaw),
                       let tlsInfo = TLSClientHelloParser.parse(payloadRaw) {
                        out.tls = tlsInfo
                    } else if let h2Summary = HTTP2StreamParser.summarizePacket(payloadRaw) {
                        out.isHTTP = true
                        out.httpFirstLine = h2Summary
                    } else if isHTTPPayload(payloadRaw, srcPort: tcp.sourcePort, dstPort: tcp.destinationPort) {
                        out.isHTTP = true
                        out.httpFirstLine = extractFirstASCIILine(bytes[payloadStart..<end])
                    } else if (tcp.sourcePort == 53 || tcp.destinationPort == 53),
                              let dnsInfo = DNSWireParser.parse(payloadRaw, isTCP: true) {
                        out.dns = dnsInfo
                    }
                }
            }

        case 17: // UDP
            guard let udp = parseUDP(bytes, start: start, end: end) else { return }
            let stop = udp.length >= 8 ? min(start + Int(udp.length), end) : end
            let payloadStart = start + 8
            out.payloadRange = payloadStart..<stop
            out.transport = .udp(udp)

            if payloadStart < stop {
                if udp.sourcePort == 53 || udp.destinationPort == 53 || udp.sourcePort == 5353 || udp.destinationPort == 5353 {
                    bytes.withUnsafeBytes { fullRaw in
                        let payloadRaw = UnsafeRawBufferPointer(rebasing: fullRaw[payloadStart..<stop])
                        out.dns = DNSWireParser.parse(payloadRaw, isTCP: false)
                    }
                } else if udp.sourcePort == 443 || udp.destinationPort == 443 {
                    let quicInfo = parseQUICHeader(bytes, start: payloadStart, end: stop)
                    out.quic = quicInfo
                    if let quicInfo, quicInfo.isLongHeader, quicInfo.packetType == "Initial" {
                        bytes.withUnsafeBytes { fullRaw in
                            let payloadRaw = UnsafeRawBufferPointer(rebasing: fullRaw[payloadStart..<stop])
                            if let tlsInfo = QUICInitialParser.extractTLSClientHello(from: payloadRaw) {
                                out.tls = tlsInfo
                            }
                        }
                    }
                }
            }

        case 1, 58: // ICMP / ICMPv6
            guard start + 4 <= end else { return }
            let icmp = ICMPHeader(
                icmpType: bytes[start],
                code: bytes[start + 1],
                checksum: be16(bytes, at: start + 2),
                isV6: isV6,
                byteRange: start..<(start + 4)
            )
            out.transport = .icmp(icmp)
            out.payloadRange = (start + 4)..<end

        default:
            out.transport = .other(protocolNumber: protocolNumber, byteRange: start..<end)
        }
    }

    private static func parseUDP(_ bytes: [UInt8], start: Int, end: Int) -> UDPHeader? {
        guard start + 8 <= end else { return nil }
        return UDPHeader(
            sourcePort: be16(bytes, at: start),
            destinationPort: be16(bytes, at: start + 2),
            length: be16(bytes, at: start + 4),
            checksum: be16(bytes, at: start + 6),
            byteRange: start..<(start + 8)
        )
    }

    private static func parseTCP(_ bytes: [UInt8], start: Int, end: Int) -> TCPHeader? {
        guard start + 20 <= end else { return nil }
        let dataOffset = Int(bytes[start + 12] >> 4) * 4
        guard dataOffset >= 20, start + dataOffset <= end else { return nil }

        let flags = (UInt16(bytes[start + 12] & 0x01) << 8) | UInt16(bytes[start + 13])
        let options = parseTCPOptions(bytes, start: start + 20, end: start + dataOffset)

        return TCPHeader(
            sourcePort: be16(bytes, at: start),
            destinationPort: be16(bytes, at: start + 2),
            sequence: be32(bytes, at: start + 4),
            acknowledgment: be32(bytes, at: start + 8),
            dataOffset: dataOffset,
            flags: flags,
            window: be16(bytes, at: start + 14),
            checksum: be16(bytes, at: start + 16),
            urgentPointer: be16(bytes, at: start + 18),
            options: options,
            byteRange: start..<(start + dataOffset)
        )
    }

    private static func parseTCPOptions(_ bytes: [UInt8], start: Int, end: Int) -> [String] {
        var out: [String] = []
        var i = start
        while i < end {
            let kind = bytes[i]
            switch kind {
            case 0:
                out.append("End of options")
                return out
            case 1:
                out.append("NOP")
                i += 1
            default:
                guard i + 1 < end else { return out }
                let length = Int(bytes[i + 1])
                guard length >= 2, i + length <= end else { return out }
                let valStart = i + 2
                let valLen = length - 2
                switch kind {
                case 2 where valLen >= 2:
                    out.append("MSS = \(be16(bytes, at: valStart))")
                case 3 where valLen >= 1:
                    let shift = bytes[valStart]
                    let mult = UInt32(1) << min(shift, 14)
                    out.append("Window scale = \(shift) (×\(mult))")
                case 4:
                    out.append("SACK permitted")
                case 5:
                    out.append("SACK (\(valLen / 8) blocks)")
                case 8 where valLen >= 8:
                    let val = be32(bytes, at: valStart)
                    let ecr = be32(bytes, at: valStart + 4)
                    out.append("Timestamps val=\(val) ecr=\(ecr)")
                default:
                    out.append("Option kind \(kind), \(length) bytes")
                }
                i += length
            }
        }
        return out
    }

    private static func isHTTPPayload(_ payload: UnsafeRawBufferPointer, srcPort: UInt16, dstPort: UInt16) -> Bool {
        if HTTPStreamParser.looksLikeHTTPRequest(payload) || HTTPStreamParser.looksLikeHTTPResponse(payload) {
            return true
        }
        return (srcPort == 80 || dstPort == 80) && !payload.isEmpty
    }

    private static func parseQUICHeader(_ bytes: [UInt8], start: Int, end: Int) -> QUICPacketInfo? {
        guard start < end else { return nil }
        let first = bytes[start]
        let isLongHeader = (first & 0x80) != 0
        let fixedBit = (first & 0x40) != 0
        guard fixedBit else { return nil }

        if isLongHeader {
            guard start + 7 <= end else { return nil }
            let version = be32(bytes, at: start + 1)
            let dcidLen = Int(bytes[start + 5])
            guard start + 6 + dcidLen + 1 <= end else { return nil }
            let dcid = bytes[(start + 6)..<(start + 6 + dcidLen)]
            let scidLenPos = start + 6 + dcidLen
            let scidLen = Int(bytes[scidLenPos])
            guard scidLenPos + 1 + scidLen <= end else { return nil }
            let scid = bytes[(scidLenPos + 1)..<(scidLenPos + 1 + scidLen)]

            let typeBits = (first & 0x30) >> 4
            let packetType: String
            if version == 0 {
                packetType = "Version negotiation"
            } else {
                switch typeBits {
                case 0: packetType = "Initial"
                case 1: packetType = "0-RTT"
                case 2: packetType = "Handshake"
                case 3: packetType = "Retry"
                default: packetType = "Unknown"
                }
            }
            return QUICPacketInfo(
                isLongHeader: true,
                packetType: packetType,
                version: version,
                dcidHex: fastHex(dcid),
                scidHex: fastHex(scid)
            )
        } else {
            let previewLen = min(8, end - (start + 1))
            let dcid = previewLen > 0 ? bytes[(start + 1)..<(start + 1 + previewLen)] : bytes[start..<start]
            return QUICPacketInfo(
                isLongHeader: false,
                packetType: "1-RTT",
                version: nil,
                dcidHex: fastHex(dcid),
                scidHex: nil
            )
        }
    }

    private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)

    private static func fastHex(_ slice: ArraySlice<UInt8>) -> String {
        guard !slice.isEmpty else { return "" }
        var out: [UInt8] = []
        out.reserveCapacity(slice.count * 2)
        for b in slice {
            out.append(hexDigits[Int(b >> 4)])
            out.append(hexDigits[Int(b & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    // MARK: - Byte Reading & Formatting Helpers

    private static func be16(_ b: [UInt8], at i: Int) -> UInt16 {
        (UInt16(b[i]) << 8) | UInt16(b[i + 1])
    }

    private static func be32(_ b: [UInt8], at i: Int) -> UInt32 {
        (UInt32(be16(b, at: i)) << 16) | UInt32(be16(b, at: i + 2))
    }

    private static func le16(_ b: [UInt8], at i: Int) -> UInt16 {
        UInt16(b[i]) | (UInt16(b[i + 1]) << 8)
    }

    private static func le32(_ b: [UInt8], at i: Int) -> UInt32 {
        UInt32(le16(b, at: i)) | (UInt32(le16(b, at: i + 2)) << 16)
    }

    private static func readCString(_ b: [UInt8], start: Int, maxLength: Int) -> String {
        let end = min(b.count, start + maxLength)
        var sliceEnd = start
        while sliceEnd < end && b[sliceEnd] != 0 {
            sliceEnd += 1
        }
        guard sliceEnd > start else { return "" }
        return String(decoding: b[start..<sliceEnd], as: UTF8.self)
    }

    private static func formatIPv4(_ b: [UInt8], at i: Int) -> String {
        "\(b[i]).\(b[i + 1]).\(b[i + 2]).\(b[i + 3])"
    }

    private static func formatIPv6(_ b: [UInt8], at i: Int) -> String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { dst in
            for idx in 0..<16 {
                dst[idx] = b[i + idx]
            }
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
            let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
            return String(decoding: bytes, as: UTF8.self)
        }
        var groups: [String] = []
        for g in stride(from: 0, to: 16, by: 2) {
            groups.append(String(format: "%x", be16(b, at: i + g)))
        }
        return groups.joined(separator: ":")
    }

    private static func extractFirstASCIILine(_ slice: ArraySlice<UInt8>) -> String {
        var out = ""
        out.reserveCapacity(min(slice.count, 128))
        for b in slice {
            if b == 0x0A { break }
            if b == 0x0D { continue }
            if b == 0x09 {
                out.append("\t")
            } else if (0x20...0x7E).contains(b) {
                out.append(Character(UnicodeScalar(b)))
            } else {
                out.append(".")
            }
            if out.count >= 240 { break }
        }
        return out
    }
}
