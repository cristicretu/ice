import Foundation

/// Pure-Swift bounds-checked Radiotap header parser (IEEE 802.11 radio metadata).
public enum RadiotapParser {
    private static let fieldAlignSize: [(align: Int, size: Int)] = [
        (8, 8),   // 0: TSFT
        (1, 1),   // 1: Flags
        (1, 1),   // 2: Rate
        (2, 4),   // 3: Channel
        (1, 2),   // 4: FHSS
        (1, 1),   // 5: dBm Antenna Signal
        (1, 1),   // 6: dBm Antenna Noise
        (2, 2),   // 7: Lock Quality
        (2, 2),   // 8: TX Attenuation
        (2, 2),   // 9: dB TX Attenuation
        (1, 1),   // 10: dBm TX Power
        (1, 1),   // 11: Antenna
        (1, 1),   // 12: dB Antenna Signal
        (1, 1),   // 13: dB Antenna Noise
        (2, 2),   // 14: RX Flags
        (2, 2),   // 15: TX Flags
        (1, 1),   // 16: RTS Retries
        (1, 1),   // 17: Data Retries
        (4, 8),   // 18: XChannel
        (1, 3),   // 19: MCS
        (4, 8),   // 20: A-MPDU Status
        (2, 12),  // 21: VHT
        (8, 12),  // 22: Timestamp
        (2, 12),  // 23: HE
        (2, 12),  // 24: HE-MU
        (2, 6),   // 25: HE-MU-other-user
        (1, 1),   // 26: 0-length-PSDU
        (2, 4)    // 27: L-SIG
    ]

    public static func parse(_ bytes: [UInt8], offset baseOffset: Int = 0) -> RadiotapHeader? {
        guard baseOffset + 8 <= bytes.count else { return nil }
        let version = bytes[baseOffset]
        let length = Int(le16(bytes, at: baseOffset + 2))
        guard version == 0, length >= 8, baseOffset + length <= bytes.count else {
            return nil
        }

        let end = baseOffset + length
        var present: [UInt32] = []
        var offset = baseOffset + 4
        while true {
            guard offset + 4 <= end else { return nil }
            let word = le32(bytes, at: offset)
            present.append(word)
            offset += 4
            if (word & (1 << 31)) == 0 {
                break
            }
        }
        guard !present.isEmpty else { return nil }

        var tsft: UInt64?
        var flags: UInt8?
        var rate: UInt8?
        var frequency: UInt16?
        var channelFlags: UInt16?
        var signal: Int8?
        var noise: Int8?
        var antenna: UInt8?

        let firstWord = present[0]
        for (bit, spec) in fieldAlignSize.enumerated() {
            if (firstWord & (1 << bit)) == 0 { continue }
            let relative = offset - baseOffset
            let alignedRelative = ((relative + spec.align - 1) / spec.align) * spec.align
            offset = baseOffset + alignedRelative
            if offset + spec.size > end { break }

            switch bit {
            case 0:
                tsft = le64(bytes, at: offset)
            case 1:
                flags = bytes[offset]
            case 2:
                rate = bytes[offset]
            case 3:
                frequency = le16(bytes, at: offset)
                channelFlags = le16(bytes, at: offset + 2)
            case 5:
                signal = Int8(bitPattern: bytes[offset])
            case 6:
                noise = Int8(bitPattern: bytes[offset])
            case 11:
                antenna = bytes[offset]
            default:
                break
            }
            offset += spec.size
        }

        return RadiotapHeader(
            version: version,
            length: length,
            present: present,
            tsft: tsft,
            flags: flags,
            rate: rate,
            frequency: frequency,
            channelFlags: channelFlags,
            signal: signal,
            noise: noise,
            antenna: antenna,
            byteRange: baseOffset..<end
        )
    }

    private static func le16(_ b: [UInt8], at i: Int) -> UInt16 {
        UInt16(b[i]) | (UInt16(b[i + 1]) << 8)
    }

    private static func le32(_ b: [UInt8], at i: Int) -> UInt32 {
        UInt32(le16(b, at: i)) | (UInt32(le16(b, at: i + 2)) << 16)
    }

    private static func le64(_ b: [UInt8], at i: Int) -> UInt64 {
        UInt64(le32(b, at: i)) | (UInt64(le32(b, at: i + 4)) << 32)
    }
}
