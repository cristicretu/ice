import Foundation

/// Pure-Swift Wireshark-compatible `.pcap` (libpcap classic format) reader and writer.
/// Supports little-endian and big-endian files, microsecond and nanosecond timestamps.
public enum PCAPFileCodec {
    public enum CodecError: Error, LocalizedError {
        case invalidMagic
        case truncatedFile
        case emptyCapture

        public var errorDescription: String? {
            switch self {
            case .invalidMagic: "It isn’t a .pcap file."
            case .truncatedFile: "The beginning of the .pcap file is missing."
            case .emptyCapture: "There are no packets to save."
            }
        }
    }

    private static let magicMicroLE: UInt32 = 0xA1B2C3D4
    private static let magicMicroBE: UInt32 = 0xD4C3B2A1
    private static let magicNanoLE: UInt32 = 0xA1B23C4D
    private static let magicNanoBE: UInt32 = 0x4D3CB2A1

    public static func encode(packets: [CapturedPacket], snaplen: UInt32 = 65535) throws -> Data {
        guard let first = packets.first else {
            throw CodecError.emptyCapture
        }
        let linkType = UInt32(bitPattern: first.linkType)

        var out = Data()
        out.reserveCapacity(24 + packets.count * 128)

        // 24-byte libpcap Global Header (Little Endian, microsecond precision)
        appendLE32(&out, magicMicroLE)
        appendLE16(&out, 2) // major version
        appendLE16(&out, 4) // minor version
        appendLE32(&out, 0) // thiszone
        appendLE32(&out, 0) // sigfigs
        appendLE32(&out, snaplen)
        appendLE32(&out, linkType)

        for pkt in packets {
            // Files can hold any time, also one this format has no room for.
            let microseconds = UInt64(max(0, min(pkt.timestamp, Double(UInt32.max))) * 1_000_000 + 0.5)
            let secs = UInt32(clamping: microseconds / 1_000_000), usecs = UInt32(microseconds % 1_000_000)
            let inclLen = UInt32(pkt.data.count)
            let origLen = max(pkt.wireLength, inclLen)

            appendLE32(&out, secs)
            appendLE32(&out, usecs)
            appendLE32(&out, inclLen)
            appendLE32(&out, origLen)
            out.append(pkt.data)
        }
        return out
    }

    /// The packets of a file. It isn't read as a whole into memory first, as recordings run to gigabytes.
    public static func decode(_ data: Data) throws -> [CapturedPacket] { try decode(data, last: .max).packets }

    /// Only the last packets of a file, how many came before those, and when the first of all was.
    public static func decode(_ data: Data, last most: Int) throws -> (packets: [CapturedPacket], skipped: Int, first: Double?) {
        try data.withUnsafeBytes { bytes in
            guard bytes.count >= 24 else { throw CodecError.truncatedFile }
            var isBigEndian = false, fraction = 1_000_000.0
            func number(at offset: Int) -> UInt32 {
                let value = bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self)
                return isBigEndian ? UInt32(bigEndian: value) : UInt32(littleEndian: value)
            }
            switch number(at: 0) {
            case magicMicroLE: break
            case magicMicroBE: isBigEndian = true
            case magicNanoLE: fraction = 1_000_000_000
            case magicNanoBE: (isBigEndian, fraction) = (true, 1_000_000_000)
            default: throw CodecError.invalidMagic
            }
            let linkType = Int32(bitPattern: number(at: 20))
            func time(at offset: Int) -> Double { Double(number(at: offset)) + Double(number(at: offset + 4)) / fraction }

            var starts: [Int] = [], offset = 24
            while offset + 16 <= bytes.count {
                let next = offset + 16 + Int(number(at: offset + 8))
                guard next <= bytes.count else { break }
                starts.append(offset)
                offset = next
            }
            let packets = starts.suffix(most).map { start in
                let from = start + 16, length = Int(number(at: start + 8))
                return CapturedPacket(timestamp: time(at: start), wireLength: number(at: start + 12), linkType: linkType, data: Data(bytes[from..<(from + length)]))
            }
            return (packets, starts.count - packets.count, starts.first.map(time))
        }
    }

    private static func appendLE16(_ data: inout Data, _ v: UInt16) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
    }

    private static func appendLE32(_ data: inout Data, _ v: UInt32) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8((v >> 16) & 0xFF))
        data.append(UInt8((v >> 24) & 0xFF))
    }
}
