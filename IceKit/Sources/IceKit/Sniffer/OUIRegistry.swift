import Compression
import Foundation

/// Offline IEEE OUI MAC vendor registry backed by the compressed Wireshark `manuf` database.
public final class OUIRegistry: Sendable {
    public static let shared = OUIRegistry()

    private struct Entry: Sendable {
        let short: String
        let long: String
    }

    private struct LookupKey: Hashable, Sendable {
        let bits: UInt8
        let masked: UInt64
    }

    private let entries: [LookupKey: Entry]

    private init() {
        self.entries = Self.loadEntries()
    }

    private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)

    /// Formats a 6-byte MAC address as lowercase colon-separated hex (`aa:bb:cc:dd:ee:ff`)
    /// without invoking `String(format:)`.
    public static func formatMAC(_ mac: [UInt8]) -> String {
        guard mac.count >= 6 else { return "" }
        let b0 = mac[0], b1 = mac[1], b2 = mac[2], b3 = mac[3], b4 = mac[4], b5 = mac[5]
        let buf: [UInt8] = [
            hexDigits[Int(b0 >> 4)], hexDigits[Int(b0 & 0x0F)], 0x3A,
            hexDigits[Int(b1 >> 4)], hexDigits[Int(b1 & 0x0F)], 0x3A,
            hexDigits[Int(b2 >> 4)], hexDigits[Int(b2 & 0x0F)], 0x3A,
            hexDigits[Int(b3 >> 4)], hexDigits[Int(b3 & 0x0F)], 0x3A,
            hexDigits[Int(b4 >> 4)], hexDigits[Int(b4 & 0x0F)], 0x3A,
            hexDigits[Int(b5 >> 4)], hexDigits[Int(b5 & 0x0F)]
        ]
        return String(decoding: buf, as: UTF8.self)
    }

    public func vendor(for mac: [UInt8]) -> String {
        guard mac.count >= 6 else { return "Unknown" }
        if let special = Self.specialAddress(mac) {
            return special
        }
        if let entry = lookup(mac) {
            return entry.long
        }
        if (mac[0] & 0x02) != 0 {
            return "Locally administered (randomized)"
        }
        return "Unknown"
    }

    public func vendorShort(for mac: [UInt8]) -> String {
        guard mac.count >= 6 else { return "Unknown" }
        if let special = Self.specialAddress(mac) {
            return special
        }
        if let entry = lookup(mac) {
            return entry.short
        }
        if (mac[0] & 0x02) != 0 {
            return "Randomized"
        }
        return "Unknown"
    }

    public func macWithVendor(_ mac: [UInt8]) -> String {
        "\(Self.formatMAC(mac)) (\(vendorShort(for: mac)))"
    }

    private func lookup(_ mac: [UInt8]) -> Entry? {
        var value: UInt64 = 0
        for i in 0..<6 {
            value = (value << 8) | UInt64(mac[i])
        }
        for bits: UInt8 in [36, 28, 24] {
            let masked = value & Self.mask(bits: bits)
            if let entry = entries[LookupKey(bits: bits, masked: masked)] {
                return entry
            }
        }
        return nil
    }

    private static func specialAddress(_ mac: [UInt8]) -> String? {
        if mac.prefix(6).allSatisfy({ $0 == 0xFF }) {
            return "Broadcast"
        }
        if (mac[0] & 0x01) != 0 {
            return "Multicast"
        }
        return nil
    }

    private static func mask(bits: UInt8) -> UInt64 {
        let shift = 48 - UInt64(bits)
        return (UInt64.max << shift) & 0x0000_FFFF_FFFF_FFFF
    }

    private static func loadEntries() -> [LookupKey: Entry] {
        guard let url = Bundle.module.url(forResource: "manuf", withExtension: "gz"),
              let compressed = try? Data(contentsOf: url),
              let decompressed = gunzip(compressed),
              let text = String(data: decompressed, encoding: .utf8) else {
            return [:]
        }

        var map: [LookupKey: Entry] = [:]
        map.reserveCapacity(60_000)

        text.enumerateLines { line, _ in
            guard !line.isEmpty, !line.hasPrefix("#") else { return }
            let cols = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard cols.count >= 2 else { return }

            let prefixStr = cols[0].trimmingCharacters(in: .whitespaces)
            let shortName = cols[1].trimmingCharacters(in: .whitespaces)
            let longName = cols.count >= 3
                ? cols[2].trimmingCharacters(in: .whitespaces)
                : shortName
            guard !prefixStr.isEmpty, !shortName.isEmpty else { return }

            let hexPart: Substring
            let declaredBits: UInt8?
            if let slashIdx = prefixStr.firstIndex(of: "/") {
                hexPart = prefixStr[..<slashIdx]
                declaredBits = UInt8(prefixStr[prefixStr.index(after: slashIdx)...])
            } else {
                hexPart = Substring(prefixStr)
                declaredBits = nil
            }

            let octets = hexPart.split(separator: ":").compactMap { UInt8($0, radix: 16) }
            guard !octets.isEmpty, octets.count <= 6 else { return }

            let bits = declaredBits ?? UInt8(octets.count * 8)
            var value: UInt64 = 0
            for (idx, octet) in octets.enumerated() {
                value |= UInt64(octet) << UInt64(40 - 8 * idx)
            }
            let key = LookupKey(bits: bits, masked: value & mask(bits: bits))
            map[key] = Entry(short: shortName, long: longName.isEmpty ? shortName : longName)
        }
        return map
    }

    private static func gunzip(_ data: Data) -> Data? {
        let bytes = Array(data)
        guard bytes.count >= 18, bytes[0] == 0x1F, bytes[1] == 0x8B, bytes[2] == 0x08 else {
            return nil
        }
        let flags = bytes[3]
        var offset = 10
        if (flags & 0x04) != 0 {
            guard offset + 2 <= bytes.count else { return nil }
            let xlen = Int(bytes[offset]) | (Int(bytes[offset + 1]) << 8)
            offset += 2 + xlen
        }
        if (flags & 0x08) != 0 {
            while offset < bytes.count && bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        if (flags & 0x10) != 0 {
            while offset < bytes.count && bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        if (flags & 0x02) != 0 {
            offset += 2
        }
        guard offset < bytes.count - 8 else { return nil }

        let deflateSlice = Array(bytes[offset..<(bytes.count - 8)])
        var stream = compression_stream(
            dst_ptr: UnsafeMutablePointer<UInt8>(bitPattern: 1)!,
            dst_size: 0,
            src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
            src_size: 0,
            state: nil
        )
        guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
            return nil
        }
        defer { compression_stream_destroy(&stream) }

        var output = Data()
        output.reserveCapacity(4 * 1024 * 1024)
        let chunkSize = 65_536
        var dstBuffer = [UInt8](repeating: 0, count: chunkSize)

        return deflateSlice.withUnsafeBufferPointer { srcBuf -> Data? in
            guard let srcBase = srcBuf.baseAddress else { return nil }
            stream.src_ptr = srcBase
            stream.src_size = srcBuf.count

            while true {
                let status: compression_status = dstBuffer.withUnsafeMutableBufferPointer { dstBuf in
                    stream.dst_ptr = dstBuf.baseAddress!
                    stream.dst_size = dstBuf.count
                    return compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                }
                let produced = chunkSize - stream.dst_size
                if produced > 0 {
                    output.append(contentsOf: dstBuffer[0..<produced])
                }
                switch status {
                case COMPRESSION_STATUS_OK:
                    continue
                case COMPRESSION_STATUS_END:
                    return output
                default:
                    return nil
                }
            }
        }
    }
}
