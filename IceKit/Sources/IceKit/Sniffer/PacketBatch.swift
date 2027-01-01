import Foundation

/// Packets on their way from the extension to the app. A capture can bring thousands a second, and as text they would
/// take a third more room and many times the work.
public enum PacketBatch {
    /// Time, length on the wire, link type and length here.
    private static let headerSize = 8 + 4 + 4 + 4

    public static func encode(_ packets: [CapturedPacket]) -> Data {
        var out = Data(capacity: packets.reduce(0) { $0 + headerSize + $1.data.count })
        func append(_ value: some FixedWidthInteger) { withUnsafeBytes(of: value.littleEndian) { out.append(contentsOf: $0) } }
        for packet in packets {
            append(packet.timestamp.bitPattern)
            append(packet.wireLength)
            append(packet.linkType)
            append(UInt32(packet.data.count))
            out.append(packet.data)
        }
        return out
    }

    /// Everything up to the first packet that isn't complete.
    public static func decode(_ message: Data) -> [CapturedPacket] {
        message.withUnsafeBytes { bytes in
            var packets: [CapturedPacket] = [], position = 0
            func read<T: FixedWidthInteger>(_: T.Type, at offset: Int) -> T { T(littleEndian: bytes.loadUnaligned(fromByteOffset: position + offset, as: T.self)) }
            while bytes.count - position >= headerSize {
                let length = Int(read(UInt32.self, at: 16))
                guard length <= bytes.count - position - headerSize else { break }
                let start = position + headerSize
                packets.append(CapturedPacket(
                    timestamp: Double(bitPattern: read(UInt64.self, at: 0)),
                    wireLength: read(UInt32.self, at: 8),
                    linkType: read(Int32.self, at: 12),
                    data: Data(bytes[start..<(start + length)])
                ))
                position = start + length
            }
            return packets
        }
    }
}
