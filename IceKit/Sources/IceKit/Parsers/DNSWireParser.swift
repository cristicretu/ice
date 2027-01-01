import Darwin
import Foundation
import Synchronization

/// Pure-Swift, zero-copy RFC 1035 DNS wire-format parser with safe pointer-compression handling.
public enum DNSWireParser {
    public static func parse(_ data: Data, isTCP: Bool = false) -> DNSInfo? {
        data.withUnsafeBytes { raw in
            parse(raw, isTCP: isTCP)
        }
    }

    static func parse(_ raw: UnsafeRawBufferPointer, isTCP: Bool = false) -> DNSInfo? {
        let bytes: UnsafeRawBufferPointer
        if isTCP {
            guard raw.count >= 2 else { return nil }
            let declaredLen = Int((UInt16(raw[0]) << 8) | UInt16(raw[1]))
            guard raw.count >= 2 + declaredLen else { return nil }
            bytes = UnsafeRawBufferPointer(rebasing: raw[2..<(2 + declaredLen)])
        } else {
            bytes = raw
        }

        let count = bytes.count
        guard count >= 12 else { return nil }

        let txID = readUInt16(bytes, at: 0)
        let flags = readUInt16(bytes, at: 2)
        let isResponse = (flags & 0x8000) != 0
        let qdCount = Int(readUInt16(bytes, at: 4))
        let anCount = Int(readUInt16(bytes, at: 6))

        // Real messages ask one question. Thousands of them, all pointing at the same long name, would only keep the parser busy.
        guard (1...16).contains(qdCount) else { return nil }

        var offset = 12
        var firstQueryName = ""
        var firstQueryType = "A"

        for i in 0..<qdCount {
            guard let (name, nextOffset) = readName(bytes, at: offset) else { return nil }
            offset = nextOffset
            guard offset + 4 <= count else { return nil }
            let qType = readUInt16(bytes, at: offset)
            offset += 4
            if i == 0 {
                firstQueryName = name
                firstQueryType = recordTypeName(qType)
            }
        }

        var answers: [DNSAnswer] = []
        if isResponse && anCount > 0 {
            let cap = min(anCount, 32)
            answers.reserveCapacity(cap)
            for _ in 0..<cap {
                guard let (name, nextOffset) = readName(bytes, at: offset) else { break }
                offset = nextOffset
                guard offset + 10 <= count else { break }

                let rType = readUInt16(bytes, at: offset)
                // rClass at offset + 2
                let ttl = readUInt32(bytes, at: offset + 4)
                let rdLen = Int(readUInt16(bytes, at: offset + 8))
                offset += 10
                guard offset + rdLen <= count else { break }

                let value = parseRData(bytes: bytes, type: rType, start: offset, length: rdLen)
                answers.append(
                    DNSAnswer(
                        name: name,
                        type: recordTypeName(rType),
                        value: value,
                        ttl: ttl
                    )
                )
                offset += rdLen
            }
        }

        return DNSInfo(
            transactionID: txID,
            isResponse: isResponse,
            queryName: firstQueryName,
            queryType: firstQueryType,
            answers: answers
        )
    }

    private static func readName(_ bytes: UnsafeRawBufferPointer, at startOffset: Int) -> (String, Int)? {
        let count = bytes.count
        var outBytes: [UInt8] = []
        outBytes.reserveCapacity(64)
        var offset = startOffset
        var endOffset: Int?
        var jumps = 0

        while offset < count {
            let len = bytes[offset]
            if len == 0 {
                if endOffset == nil { endOffset = offset + 1 }
                break
            } else if (len & 0xC0) == 0xC0 {
                guard offset + 1 < count else { return nil }
                jumps += 1
                guard jumps <= 16 else { return nil }
                if endOffset == nil { endOffset = offset + 2 }
                let ptr = Int(((UInt16(len & 0x3F) << 8) | UInt16(bytes[offset + 1])))
                guard ptr < count else { return nil }
                offset = ptr
            } else {
                let labelLen = Int(len)
                offset += 1
                // The two other label types were never used, and no name is longer than 255 bytes.
                guard len & 0xC0 == 0, offset + labelLen <= count, outBytes.count + labelLen < 255 else { return nil }
                if !outBytes.isEmpty { outBytes.append(0x2E) } // '.'
                let slice = UnsafeRawBufferPointer(rebasing: bytes[offset..<(offset + labelLen)])
                outBytes.append(contentsOf: slice)
                offset += labelLen
            }
        }

        guard let finalOffset = endOffset else { return nil }
        return (String(decoding: outBytes, as: UTF8.self), finalOffset)
    }

    private static func parseRData(bytes: UnsafeRawBufferPointer, type: UInt16, start: Int, length: Int) -> String {
        switch type {
        case 1 where length == 4: // A
            return "\(bytes[start]).\(bytes[start + 1]).\(bytes[start + 2]).\(bytes[start + 3])"

        case 28 where length == 16: // AAAA (fast zero-format inet_ntop)
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { dst in
                for i in 0..<16 { dst[i] = bytes[start + i] }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                let len = strnlen(buf, Int(INET6_ADDRSTRLEN))
                return buf.withUnsafeBufferPointer { ptr in
                    ptr.baseAddress.map { base in
                        String(decoding: UnsafeRawBufferPointer(start: base, count: len), as: UTF8.self)
                    } ?? ""
                }
            }
            return "::"

        case 5, 2, 12: // CNAME, NS, PTR
            return readName(bytes, at: start)?.0 ?? "<name>"

        case 16 where length >= 1: // TXT
            var parts: [String] = []
            var p = start
            let end = start + length
            while p < end {
                let txtLen = Int(bytes[p])
                p += 1
                guard p + txtLen <= end else { break }
                let slice = UnsafeRawBufferPointer(rebasing: bytes[p..<(p + txtLen)])
                parts.append(String(decoding: slice, as: UTF8.self))
                p += txtLen
            }
            return parts.joined(separator: " ")

        case 64 where length >= 3, 65 where length >= 3: // SVCB / HTTPS (RFC 9460)
            return parseSVCBOrHTTPS(bytes: bytes, start: start, length: length)

        default:
            return "\(length) bytes"
        }
    }

    private static func parseSVCBOrHTTPS(bytes: UnsafeRawBufferPointer, start: Int, length: Int) -> String {
        let end = start + length
        guard start + 3 <= end else { return "\(length) bytes" }

        let priority = readUInt16(bytes, at: start)
        var p = start + 2

        // RFC 9460 §2.2: TargetName is an uncompressed domain name (no compression pointers)
        var targetBytes: [UInt8] = []
        while p < end {
            let labelLen = bytes[p]
            p += 1
            if labelLen == 0 { break }
            if (labelLen & 0xC0) != 0 { return "\(length) bytes" }
            let count = Int(labelLen)
            guard p + count <= end else { return "\(length) bytes" }
            if !targetBytes.isEmpty { targetBytes.append(0x2E) }
            let slice = UnsafeRawBufferPointer(rebasing: bytes[p..<(p + count)])
            targetBytes.append(contentsOf: slice)
            p += count
        }
        let targetName = targetBytes.isEmpty ? "." : String(decoding: targetBytes, as: UTF8.self)

        var alpnList: [String] = []
        var ipv4Hints: [String] = []
        var ipv6Hints: [String] = []

        while p + 4 <= end {
            let key = readUInt16(bytes, at: p)
            let valLen = Int(readUInt16(bytes, at: p + 2))
            p += 4
            guard p + valLen <= end else { break }
            let valEnd = p + valLen

            switch key {
            case 1: // alpn
                var q = p
                while q < valEnd {
                    let protoLen = Int(bytes[q])
                    q += 1
                    guard protoLen > 0, q + protoLen <= valEnd else { break }
                    let slice = UnsafeRawBufferPointer(rebasing: bytes[q..<(q + protoLen)])
                    alpnList.append(String(decoding: slice, as: UTF8.self))
                    q += protoLen
                }

            case 4 where valLen >= 4 && valLen % 4 == 0: // ipv4hint
                var q = p
                while q + 4 <= valEnd {
                    ipv4Hints.append("\(bytes[q]).\(bytes[q + 1]).\(bytes[q + 2]).\(bytes[q + 3])")
                    q += 4
                }

            case 6 where valLen >= 16 && valLen % 16 == 0: // ipv6hint
                var q = p
                while q + 16 <= valEnd {
                    var addr = in6_addr()
                    withUnsafeMutableBytes(of: &addr) { dst in
                        for i in 0..<16 { dst[i] = bytes[q + i] }
                    }
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                        let len = strnlen(buf, Int(INET6_ADDRSTRLEN))
                        let ip = buf.withUnsafeBufferPointer { ptr in
                            ptr.baseAddress.map { base in
                                String(decoding: UnsafeRawBufferPointer(start: base, count: len), as: UTF8.self)
                            } ?? ""
                        }
                        if !ip.isEmpty { ipv6Hints.append(ip) }
                    }
                    q += 16
                }

            default:
                break
            }

            p = valEnd
        }

        var summary: [String] = ["priority=\(priority)", "target=\(targetName)"]
        if !alpnList.isEmpty {
            summary.append("alpn=\(alpnList.joined(separator: ","))")
        }
        if !ipv4Hints.isEmpty {
            summary.append("ipv4hint=\(ipv4Hints.joined(separator: ","))")
        }
        if !ipv6Hints.isEmpty {
            summary.append("ipv6hint=\(ipv6Hints.joined(separator: ","))")
        }
        return summary.joined(separator: " ")
    }

    /// Extracts `ipv4hint` and `ipv6hint` IP literals from a parsed RFC 9460 `HTTPS`/`SVCB` answer value.
    public static func extractSVCBHintIPs(from value: String) -> [String] {
        var ips: [String] = []
        for token in value.split(separator: " ") {
            if token.hasPrefix("ipv4hint=") {
                for ip in token.dropFirst(9).split(separator: ",") where !ip.isEmpty {
                    ips.append(String(ip))
                }
            } else if token.hasPrefix("ipv6hint=") {
                for ip in token.dropFirst(9).split(separator: ",") where !ip.isEmpty {
                    ips.append(String(ip))
                }
            }
        }
        return ips
    }

    /// Extracts the AliasMode target hostname from a `priority=0` `HTTPS`/`SVCB` answer value, if present.
    public static func extractSVCBAliasTarget(from value: String) -> String? {
        guard value.hasPrefix("priority=0 ") else { return nil }
        for token in value.split(separator: " ") where token.hasPrefix("target=") {
            let target = token.dropFirst(7)
            if !target.isEmpty && target != "." {
                return String(target)
            }
        }
        return nil
    }

    private static func recordTypeName(_ type: UInt16) -> String {
        switch type {
        case 1: "A"
        case 2: "NS"
        case 5: "CNAME"
        case 12: "PTR"
        case 15: "MX"
        case 16: "TXT"
        case 28: "AAAA"
        case 33: "SRV"
        case 64: "SVCB"
        case 65: "HTTPS"
        default: "TYPE\(type)"
        }
    }

    @inline(__always)
    private static func readUInt16(_ bytes: UnsafeRawBufferPointer, at index: Int) -> UInt16 {
        (UInt16(bytes[index]) << 8) | UInt16(bytes[index + 1])
    }

    @inline(__always)
    private static func readUInt32(_ bytes: UnsafeRawBufferPointer, at index: Int) -> UInt32 {
        (UInt32(bytes[index]) << 24)
            | (UInt32(bytes[index + 1]) << 16)
            | (UInt32(bytes[index + 2]) << 8)
            | UInt32(bytes[index + 3])
    }
}

/// Thread-safe IP-to-domain cache fed by observed DNS responses.
/// Supports both per-app `(appKey, IP)` correlation (preventing CDN IP cross-attribution)
/// and full `CNAME` chain tracking for CNAME-cloaked tracker detection.
public final class DNSCache: Sendable {
    public struct LookupResult: Hashable, Sendable {
        public let domain: String
        public let cnameChain: [String]
    }

    private struct Entry: Sendable {
        let domain: String
        let cnameChain: [String]
        let expiresAt: Date
    }

    private struct ScopedKey: Hashable, Sendable {
        let appKey: String
        let ip: String
    }

    private struct CacheState: Sendable {
        var globalTable = RecentTable<String, Entry>(limit: 10_000)
        var scopedTable = RecentTable<ScopedKey, Entry>(limit: 10_000)
    }

    private let storage = Mutex(CacheState())

    public init() {}

    public func record(dnsInfo: DNSInfo, appKey: String? = nil, now: Date = Date()) {
        guard dnsInfo.isResponse, !dnsInfo.queryName.isEmpty else { return }
        var cnameChain: [String] = []
        for answer in dnsInfo.answers {
            if answer.type == "CNAME" && !answer.value.isEmpty {
                let target = answer.value.lowercased()
                if !cnameChain.contains(target) {
                    cnameChain.append(target)
                }
            } else if (answer.type == "HTTPS" || answer.type == "SVCB"),
                      let aliasTarget = DNSWireParser.extractSVCBAliasTarget(from: answer.value)?.lowercased(),
                      !cnameChain.contains(aliasTarget) {
                cnameChain.append(aliasTarget)
            }
        }

        storage.withLock { state in
            for answer in dnsInfo.answers {
                let ttl = max(60, min(answer.ttl, 86_400))
                let entry = Entry(
                    domain: dnsInfo.queryName,
                    cnameChain: cnameChain,
                    expiresAt: now.addingTimeInterval(TimeInterval(ttl))
                )
                if answer.type == "A" || answer.type == "AAAA" {
                    state.globalTable[answer.value] = entry
                    if let appKey, !appKey.isEmpty {
                        state.scopedTable[ScopedKey(appKey: appKey, ip: answer.value)] = entry
                    }
                } else if answer.type == "HTTPS" || answer.type == "SVCB" {
                    let hintIPs = DNSWireParser.extractSVCBHintIPs(from: answer.value)
                    for ip in hintIPs {
                        state.globalTable[ip] = entry
                        if let appKey, !appKey.isEmpty {
                            state.scopedTable[ScopedKey(appKey: appKey, ip: ip)] = entry
                        }
                    }
                }
            }
        }
    }

    public func lookup(forIP ip: String, appKey: String? = nil, now: Date = Date()) -> LookupResult? {
        storage.withLock { state in
            if let appKey, !appKey.isEmpty,
               let scoped = state.scopedTable[ScopedKey(appKey: appKey, ip: ip)],
               scoped.expiresAt > now {
                return LookupResult(domain: scoped.domain, cnameChain: scoped.cnameChain)
            }
            if let global = state.globalTable[ip], global.expiresAt > now {
                return LookupResult(domain: global.domain, cnameChain: global.cnameChain)
            }
            return nil
        }
    }

    public func domain(forIP ip: String, appKey: String? = nil, now: Date = Date()) -> String? {
        lookup(forIP: ip, appKey: appKey, now: now)?.domain
    }

    public var entryCount: Int {
        storage.withLock { $0.globalTable.count }
    }

    /// Trims expired and excess entries cleanly under macOS memory pressure.
    public func trimForMemoryPressure(now: Date = Date()) {
        storage.withLock { state in
            state.globalTable.removeAll { $1.expiresAt <= now }
            state.globalTable.keepNewest(1_024)
            state.scopedTable.removeAll()
        }
    }
}
