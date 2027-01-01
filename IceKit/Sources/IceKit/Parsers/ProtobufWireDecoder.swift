import Foundation

/// Pure-Swift schemaless Protocol Buffers & gRPC wire-format dissector.
/// Decodes arbitrary `application/grpc`, `application/x-protobuf`, and binary Protobuf payloads
/// without needing `.proto` schemas, including 5-byte gRPC frame unwrapping (with gzip support)
/// and heuristic nested-message vs. UTF-8 string disambiguation.
public enum ProtobufWireDecoder {
    public enum WireType: UInt8, Sendable {
        case varint = 0
        case fixed64 = 1
        case lengthDelimited = 2
        case fixed32 = 5
    }

    public indirect enum FieldValue: Hashable, Sendable {
        case varint(UInt64)
        case fixed64(UInt64)
        case fixed32(UInt32)
        case utf8String(String)
        case bytes(Data)
        case embedded([Field])
    }

    public struct Field: Hashable, Sendable {
        public let number: UInt32
        public let wireType: WireType
        public let value: FieldValue

        public init(number: UInt32, wireType: WireType, value: FieldValue) {
            self.number = number
            self.wireType = wireType
            self.value = value
        }
    }

    public struct GRPCFrame: Hashable, Sendable {
        public let isCompressed: Bool
        public let rawPayload: Data
        public let decodedPayload: Data
    }

    // MARK: - gRPC 5-Byte Length-Prefixed Framing

    /// Unwraps one or more gRPC length-prefixed frames (`[compressed: 1B][length: 4B BE][payload]`).
    /// Transparently decompresses gzip-compressed gRPC frames when `compressed == 1`.
    public static func unwrapGRPCFrames(from data: Data, maxFrames: Int = 32) -> [GRPCFrame]? {
        guard data.count >= 5 else { return nil }
        let bytes = [UInt8](data)
        var offset = 0
        var frames: [GRPCFrame] = []

        while offset + 5 <= bytes.count && frames.count < maxFrames {
            let flag = bytes[offset]
            guard flag == 0 || flag == 1 else { return nil }
            let length = (Int(bytes[offset + 1]) << 24)
                | (Int(bytes[offset + 2]) << 16)
                | (Int(bytes[offset + 3]) << 8)
                | Int(bytes[offset + 4])
            offset += 5
            guard length >= 0, offset + length <= bytes.count else { return nil }

            let raw = Data(bytes[offset..<(offset + length)])
            offset += length
            let decoded: Data = flag == 1
                ? HTTPStreamParser.decompressIfNeeded(raw, encoding: "gzip")
                : raw
            frames.append(GRPCFrame(isCompressed: flag == 1, rawPayload: raw, decodedPayload: decoded))
        }

        guard !frames.isEmpty, offset == bytes.count else { return nil }
        return frames
    }

    // MARK: - Schemaless Protobuf Wire Decoding

    /// Strictly decodes a binary Protocol Buffers message without a `.proto` schema.
    /// Returns `nil` if the buffer does not conform cleanly to valid wire framing from start to end.
    public static func decodeMessage(_ data: Data, maxDepth: Int = 6, maxFields: Int = 512) -> [Field]? {
        guard !data.isEmpty else { return [] }
        let bytes = [UInt8](data)
        return decodeSlice(bytes[...], depth: 0, maxDepth: maxDepth, maxFields: maxFields)
    }

    private static func decodeSlice(
        _ bytes: ArraySlice<UInt8>,
        depth: Int,
        maxDepth: Int,
        maxFields: Int
    ) -> [Field]? {
        var offset = bytes.startIndex
        let end = bytes.endIndex
        var fields: [Field] = []

        while offset < end {
            guard fields.count < maxFields else { break }
            guard let tag = readVarint(bytes, offset: &offset, end: end) else { return nil }
            let wireRaw = UInt8(tag & 0x07)
            let fieldNum64 = tag >> 3
            // Valid Protobuf field numbers are 1 .. 2^29 - 1
            guard fieldNum64 >= 1 && fieldNum64 <= 536_870_911,
                  let wireType = WireType(rawValue: wireRaw) else {
                return nil
            }
            let fieldNum = UInt32(fieldNum64)

            switch wireType {
            case .varint:
                guard let v = readVarint(bytes, offset: &offset, end: end) else { return nil }
                fields.append(Field(number: fieldNum, wireType: .varint, value: .varint(v)))

            case .fixed64:
                guard offset + 8 <= end else { return nil }
                var v: UInt64 = 0
                for i in 0..<8 {
                    v |= UInt64(bytes[offset + i]) << (i * 8)
                }
                offset += 8
                fields.append(Field(number: fieldNum, wireType: .fixed64, value: .fixed64(v)))

            case .fixed32:
                guard offset + 4 <= end else { return nil }
                var v: UInt32 = 0
                for i in 0..<4 {
                    v |= UInt32(bytes[offset + i]) << (i * 8)
                }
                offset += 4
                fields.append(Field(number: fieldNum, wireType: .fixed32, value: .fixed32(v)))

            case .lengthDelimited:
                guard let len64 = readVarint(bytes, offset: &offset, end: end),
                      len64 <= UInt64(end - offset) else {
                    return nil
                }
                let len = Int(len64)
                let slice = bytes[offset..<(offset + len)]
                offset += len

                let value: FieldValue
                if len == 0 {
                    value = .utf8String("")
                } else if isLikelyPrintableUTF8(slice),
                          let str = String(bytes: slice, encoding: .utf8) {
                    value = .utf8String(str)
                } else if depth < maxDepth,
                          len >= 2,
                          let nested = decodeSlice(slice, depth: depth + 1, maxDepth: maxDepth, maxFields: maxFields),
                          !nested.isEmpty,
                          looksPlausibleNestedMessage(nested) {
                    value = .embedded(nested)
                } else if let str = String(bytes: slice, encoding: .utf8), isMostlyReadableUTF8(str) {
                    value = .utf8String(str)
                } else {
                    value = .bytes(Data(slice))
                }
                fields.append(Field(number: fieldNum, wireType: .lengthDelimited, value: value))
            }
        }

        return fields
    }

    /// Formats a gRPC or raw Protobuf payload into an indented, human-readable wire tree.
    public static func formatPretty(data: Data, contentType: String? = nil) -> String? {
        guard !data.isEmpty else { return nil }
        let ct = contentType?.lowercased() ?? ""
        let isGRPC = ct.contains("application/grpc")
        let isProto = ct.contains("protobuf") || ct.contains("grpc") || ct.contains("proto")

        if isGRPC, let frames = unwrapGRPCFrames(from: data) {
            var sections: [String] = []
            for (idx, frame) in frames.enumerated() {
                let header = "// gRPC Frame #\(idx + 1) (\(frame.decodedPayload.count) B\(frame.isCompressed ? ", gzip" : ""))"
                if let fields = decodeMessage(frame.decodedPayload), !fields.isEmpty {
                    sections.append(header + "\n" + render(fields: fields, indent: 0))
                } else if frame.decodedPayload.isEmpty {
                    sections.append(header + "\n{}")
                } else {
                    sections.append(header + "\n" + PayloadFormatter.hexDump(frame.decodedPayload))
                }
            }
            return sections.joined(separator: "\n\n")
        }

        // Also detect unlabelled gRPC framing if contentType wasn't explicitly set
        if !isProto, let frames = unwrapGRPCFrames(from: data),
           frames.allSatisfy({ f in
               guard let decoded = decodeMessage(f.decodedPayload), !decoded.isEmpty else { return false }
               return looksPlausibleNestedMessage(decoded)
           }) {
            var sections: [String] = []
            for (idx, frame) in frames.enumerated() {
                let header = "// gRPC Frame #\(idx + 1) (\(frame.decodedPayload.count) B\(frame.isCompressed ? ", gzip" : ""))"
                let fields = decodeMessage(frame.decodedPayload) ?? []
                sections.append(header + "\n" + render(fields: fields, indent: 0))
            }
            return sections.joined(separator: "\n\n")
        }

        guard let fields = decodeMessage(data), !fields.isEmpty else { return nil }
        // If contentType wasn't explicitly protobuf, require strong structural plausibility
        if !isProto && !looksPlausibleNestedMessage(fields) {
            return nil
        }
        return "// Protobuf Wire Decode (\(data.count) B, \(fields.count) fields)\n" + render(fields: fields, indent: 0)
    }

    // MARK: - Formatting

    public static func render(fields: [Field], indent: Int = 0) -> String {
        let pad = String(repeating: "  ", count: indent)
        var lines: [String] = []
        lines.reserveCapacity(fields.count)

        for field in fields {
            switch field.value {
            case .varint(let v):
                let zigzag = Int64(bitPattern: (v >> 1) ^ (0 &- (v & 1)))
                // `abs` of the smallest number there is ends the app, and -1 in protobuf reads as exactly that.
                if v > 1000 && zigzag != Int64(bitPattern: v) && zigzag.magnitude < 10_000_000 {
                    lines.append("\(pad)\(field.number): \(v)  // varint (sint: \(zigzag))")
                } else {
                    lines.append("\(pad)\(field.number): \(v)")
                }

            case .fixed64(let v):
                let d = Double(bitPattern: v)
                if d.isFinite && abs(d) > 1e-6 && abs(d) < 1e12 {
                    lines.append(String(format: "%@%u: 0x%016llx  // double: %.6g", pad, field.number, v, d))
                } else {
                    lines.append(String(format: "%@%u: 0x%016llx  // fixed64", pad, field.number, v))
                }

            case .fixed32(let v):
                let f = Float(bitPattern: v)
                if f.isFinite && abs(f) > 1e-5 && abs(f) < 1e9 {
                    lines.append(String(format: "%@%u: 0x%08x  // float: %.5g", pad, field.number, v, f))
                } else {
                    lines.append(String(format: "%@%u: 0x%08x  // fixed32", pad, field.number, v))
                }

            case .utf8String(let s):
                let escaped = s
                    .replacingOccurrences(of: "\\", with: "\\\\")
                    .replacingOccurrences(of: "\"", with: "\\\"")
                    .replacingOccurrences(of: "\n", with: "\\n")
                    .replacingOccurrences(of: "\r", with: "\\r")
                lines.append("\(pad)\(field.number): \"\(escaped)\"")

            case .bytes(let data):
                let hex = data.prefix(32).map { String(format: "%02x", $0) }.joined(separator: " ")
                let suffix = data.count > 32 ? " … (\(data.count) B)" : " (\(data.count) B)"
                lines.append("\(pad)\(field.number): <\(hex)\(suffix)>")

            case .embedded(let children):
                lines.append("\(pad)\(field.number) {")
                lines.append(render(fields: children, indent: indent + 1))
                lines.append("\(pad)}")
            }
        }
        return lines.joined(separator: "\n")
    }

    // MARK: - Helpers

    private static func readVarint(_ bytes: ArraySlice<UInt8>, offset: inout Int, end: Int) -> UInt64? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        var consumed = 0
        while offset < end && consumed < 10 {
            let b = bytes[offset]
            offset += 1
            consumed += 1
            if consumed == 10 && b > 1 { return nil } // overflow guard
            result |= UInt64(b & 0x7F) << shift
            if (b & 0x80) == 0 {
                return result
            }
            shift += 7
        }
        return nil
    }

    private static func isLikelyPrintableUTF8(_ slice: ArraySlice<UInt8>) -> Bool {
        guard !slice.isEmpty else { return true }
        // Fast check: no NUL or non-whitespace ASCII control bytes
        var asciiPrintable = 0
        for b in slice {
            if b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D {
                return false
            }
            if b == 0x7F { return false }
            if b >= 0x20 && b <= 0x7E { asciiPrintable += 1 }
        }
        // Reject tiny 1–2 byte strings that might actually be a valid tiny nested message unless clearly alphabetic
        if slice.count <= 2 {
            return slice.allSatisfy { ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) }
        }
        return asciiPrintable * 2 >= slice.count
    }

    private static func isMostlyReadableUTF8(_ str: String) -> Bool {
        guard !str.isEmpty else { return true }
        var controlCount = 0
        for scalar in str.unicodeScalars {
            if scalar.value < 0x20 && scalar.value != 0x09 && scalar.value != 0x0A && scalar.value != 0x0D {
                controlCount += 1
            }
        }
        return controlCount == 0
    }

    private static func looksPlausibleNestedMessage(_ fields: [Field]) -> Bool {
        guard !fields.isEmpty else { return false }
        // Real Protobuf messages overwhelmingly use small field numbers (< 10_000)
        let reasonableCount = fields.filter { $0.number <= 10_000 }.count
        return reasonableCount * 2 >= fields.count
    }

    // MARK: - Test / Synthetic Wire Encoder

    public static func encodeVarint(_ value: UInt64, into out: inout Data) {
        var v = value
        while v >= 0x80 {
            out.append(UInt8((v & 0x7F) | 0x80))
            v >>= 7
        }
        out.append(UInt8(v))
    }

    public static func encodeTag(fieldNumber: UInt32, wireType: WireType, into out: inout Data) {
        encodeVarint((UInt64(fieldNumber) << 3) | UInt64(wireType.rawValue), into: &out)
    }

    public static func encodeStringField(fieldNumber: UInt32, value: String, into out: inout Data) {
        let utf8 = Data(value.utf8)
        encodeTag(fieldNumber: fieldNumber, wireType: .lengthDelimited, into: &out)
        encodeVarint(UInt64(utf8.count), into: &out)
        out.append(utf8)
    }

    public static func encodeVarintField(fieldNumber: UInt32, value: UInt64, into out: inout Data) {
        encodeTag(fieldNumber: fieldNumber, wireType: .varint, into: &out)
        encodeVarint(value, into: &out)
    }

    public static func encodeEmbeddedField(fieldNumber: UInt32, message: Data, into out: inout Data) {
        encodeTag(fieldNumber: fieldNumber, wireType: .lengthDelimited, into: &out)
        encodeVarint(UInt64(message.count), into: &out)
        out.append(message)
    }

    public static func wrapGRPCFrame(_ payload: Data, compressed: Bool = false) -> Data {
        var out = Data(capacity: 5 + payload.count)
        out.append(compressed ? 1 : 0)
        let len = UInt32(payload.count)
        out.append(UInt8((len >> 24) & 0xFF))
        out.append(UInt8((len >> 16) & 0xFF))
        out.append(UInt8((len >> 8) & 0xFF))
        out.append(UInt8(len & 0xFF))
        out.append(payload)
        return out
    }
}
