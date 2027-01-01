import CryptoKit
import Foundation

/// Pure-Swift bounds-checked, zero-copy parser for TLS ClientHello messages.
/// Extracts SNI, ALPN, negotiated version hint, cipher count, and a JA4-style fingerprint
/// without copying the packet buffer or invoking `String(format:)`.
public enum TLSClientHelloParser {
    private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)

    @inline(__always)
    private static func isGREASE(_ value: UInt16) -> Bool {
        (value & 0x0F0F) == 0x0A0A && (value >> 8) == (value & 0x00FF)
    }

    public static func isTLSClientHello(_ data: Data) -> Bool {
        guard data.count >= 6 else { return false }
        return data.withUnsafeBytes { raw in
            isTLSClientHello(raw)
        }
    }

    @inline(__always)
    static func isTLSClientHello(_ bytes: UnsafeRawBufferPointer) -> Bool {
        guard bytes.count >= 6 else { return false }
        return bytes[0] == 0x16 && bytes[1] == 0x03 && bytes[5] == 0x01
    }

    public static func parse(_ data: Data) -> TLSInfo? {
        data.withUnsafeBytes { raw in
            parse(raw)
        }
    }

    /// The handshake message on its own, as QUIC carries it, or put together from several TLS records.
    static func parse(handshake: Data) -> TLSInfo? {
        let length = min(handshake.count, 65_535)
        var record = Data(capacity: 5 + length)
        record.append(contentsOf: [0x16, 0x03, 0x01, UInt8(length >> 8), UInt8(length & 0xFF)])
        record.append(handshake.prefix(length))
        return parse(record)
    }

    static func parse(_ bytes: UnsafeRawBufferPointer) -> TLSInfo? {
        let count = bytes.count
        guard count >= 43 else { return nil }

        // TLS Record Header: ContentType(1) = 0x16, LegacyVersion(2) = 0x03xx, Length(2)
        guard bytes[0] == 0x16, bytes[1] == 0x03 else { return nil }

        var offset = 5
        // Handshake Header: HandshakeType(1) = 0x01 (ClientHello), Length(3)
        guard bytes[offset] == 0x01 else { return nil }
        offset += 4

        // ClientHello: LegacyVersion(2) + Random(32)
        guard offset + 34 <= count else { return nil }
        let legacyVersion = readUInt16(bytes, at: offset)
        offset += 34

        // Session ID: length(1) + bytes
        guard offset < count else { return nil }
        let sessionIDLen = Int(bytes[offset])
        offset += 1 + sessionIDLen

        // Cipher Suites: length(2) + suites(2 each)
        guard offset + 2 <= count else { return nil }
        let cipherSuitesLen = Int(readUInt16(bytes, at: offset))
        offset += 2
        guard cipherSuitesLen >= 2, (cipherSuitesLen & 1) == 0, offset + cipherSuitesLen <= count else {
            return nil
        }

        var ciphers: [UInt16] = []
        ciphers.reserveCapacity(cipherSuitesLen >> 1)
        var i = 0
        while i < cipherSuitesLen {
            let suite = readUInt16(bytes, at: offset + i)
            if !isGREASE(suite) {
                ciphers.append(suite)
            }
            i += 2
        }
        offset += cipherSuitesLen

        // Compression Methods: length(1) + methods
        guard offset < count else { return nil }
        let compLen = Int(bytes[offset])
        offset += 1 + compLen

        var sni: String?
        var alpn: [String] = []
        var highestSupportedVersion: UInt16 = legacyVersion
        var extensionTypes: [UInt16] = []

        // Extensions (optional)
        if offset + 2 <= count {
            let extensionsLen = Int(readUInt16(bytes, at: offset))
            offset += 2
            let extensionsEnd = min(count, offset + extensionsLen)
            extensionTypes.reserveCapacity(16)

            while offset + 4 <= extensionsEnd {
                let extType = readUInt16(bytes, at: offset)
                let extLen = Int(readUInt16(bytes, at: offset + 2))
                offset += 4
                guard offset + extLen <= extensionsEnd else { break }

                if !isGREASE(extType) {
                    extensionTypes.append(extType)
                }

                let extStart = offset
                let extEnd = offset + extLen

                switch extType {
                case 0x0000: // server_name (SNI)
                    if extStart + 2 <= extEnd {
                        let listLen = Int(readUInt16(bytes, at: extStart))
                        var p = extStart + 2
                        let listEnd = min(extEnd, p + listLen)
                        while p + 3 <= listEnd {
                            let nameType = bytes[p]
                            let nameLen = Int(readUInt16(bytes, at: p + 1))
                            p += 3
                            guard p + nameLen <= listEnd else { break }
                            if nameType == 0x00 { // host_name
                                let slice = UnsafeRawBufferPointer(rebasing: bytes[p..<(p + nameLen)])
                                sni = String(decoding: slice, as: UTF8.self)
                                break
                            }
                            p += nameLen
                        }
                    }

                case 0x0010: // application_layer_protocol_negotiation (ALPN)
                    if extStart + 2 <= extEnd {
                        let listLen = Int(readUInt16(bytes, at: extStart))
                        var p = extStart + 2
                        let listEnd = min(extEnd, p + listLen)
                        while p < listEnd {
                            let protoLen = Int(bytes[p])
                            p += 1
                            guard p + protoLen <= listEnd else { break }
                            let slice = UnsafeRawBufferPointer(rebasing: bytes[p..<(p + protoLen)])
                            alpn.append(String(decoding: slice, as: UTF8.self))
                            p += protoLen
                        }
                    }

                case 0x002b: // supported_versions
                    if extStart < extEnd {
                        let listLen = Int(bytes[extStart])
                        var p = extStart + 1
                        let listEnd = min(extEnd, p + listLen)
                        while p + 2 <= listEnd {
                            let ver = readUInt16(bytes, at: p)
                            if !isGREASE(ver), ver > highestSupportedVersion {
                                highestSupportedVersion = ver
                            }
                            p += 2
                        }
                    }

                default:
                    break
                }

                offset = extEnd
            }
        }

        let versionLabel = formatTLSVersion(highestSupportedVersion)
        let ja4 = buildJA4(
            version: highestSupportedVersion,
            hasSNI: sni != nil,
            ciphers: &ciphers,
            extensions: &extensionTypes,
            firstALPN: alpn.first
        )

        return TLSInfo(
            sni: sni,
            alpnProtocols: alpn,
            tlsVersion: versionLabel,
            cipherSuiteCount: ciphers.count,
            ja4Fingerprint: ja4
        )
    }

    @inline(__always)
    private static func readUInt16(_ bytes: UnsafeRawBufferPointer, at index: Int) -> UInt16 {
        (UInt16(bytes[index]) << 8) | UInt16(bytes[index + 1])
    }

    private static func formatTLSVersion(_ version: UInt16) -> String {
        switch version {
        case 0x0304: "TLS 1.3"
        case 0x0303: "TLS 1.2"
        case 0x0302: "TLS 1.1"
        case 0x0301: "TLS 1.0"
        default:
            "TLS 0x" + hex4String(version)
        }
    }

    private static func buildJA4(
        version: UInt16,
        hasSNI: Bool,
        ciphers: inout [UInt16],
        extensions: inout [UInt16],
        firstALPN: String?
    ) -> String {
        let origExtCount = extensions.count
        ciphers.sort()

        // Filter out SNI (0x0000) and ALPN (0x0010) in-place, then sort
        extensions.removeAll { $0 == 0x0000 || $0 == 0x0010 }
        extensions.sort()

        // Assemble final 36-byte JA4 ASCII string directly in a byte buffer
        var out: [UInt8] = []
        out.reserveCapacity(36)

        // Prefix: t<ver><sni><cc><ee><alpn>_
        out.append(0x74) // 't'
        switch version {
        case 0x0304: out.append(contentsOf: [0x31, 0x33]) // "13"
        case 0x0303: out.append(contentsOf: [0x31, 0x32]) // "12"
        case 0x0302: out.append(contentsOf: [0x31, 0x31]) // "11"
        case 0x0301: out.append(contentsOf: [0x31, 0x30]) // "10"
        default: out.append(contentsOf: [0x30, 0x30]) // "00"
        }
        out.append(hasSNI ? 0x64 : 0x69) // 'd' or 'i'
        appendTwoDigits(min(99, ciphers.count), to: &out)
        appendTwoDigits(min(99, origExtCount), to: &out)
        if let firstALPN, let f = firstALPN.utf8.first, let l = firstALPN.utf8.last {
            out.append(f)
            out.append(l)
        } else {
            out.append(contentsOf: [0x30, 0x30])
        }
        out.append(0x5F) // '_'

        appendJA4HashPrefix(for: ciphers, to: &out)
        out.append(0x5F) // '_'
        appendJA4HashPrefix(for: extensions, to: &out)

        return String(decoding: out, as: UTF8.self)
    }

    private static func appendJA4HashPrefix(for values: [UInt16], to out: inout [UInt8]) {
        if values.isEmpty {
            for _ in 0..<12 { out.append(0x30) }
            return
        }
        var ascii: [UInt8] = []
        ascii.reserveCapacity(values.count * 5)
        for (idx, val) in values.enumerated() {
            if idx > 0 { ascii.append(0x2C) } // ','
            ascii.append(hexDigits[Int((val >> 12) & 0x0F)])
            ascii.append(hexDigits[Int((val >> 8) & 0x0F)])
            ascii.append(hexDigits[Int((val >> 4) & 0x0F)])
            ascii.append(hexDigits[Int(val & 0x0F)])
        }
        let digest = SHA256.hash(data: ascii)
        var written = 0
        for byte in digest {
            out.append(hexDigits[Int(byte >> 4)])
            out.append(hexDigits[Int(byte & 0x0F)])
            written += 1
            if written == 6 { break }
        }
    }

    @inline(__always)
    private static func appendTwoDigits(_ value: Int, to out: inout [UInt8]) {
        out.append(0x30 &+ UInt8(value / 10))
        out.append(0x30 &+ UInt8(value % 10))
    }

    private static func hex4String(_ val: UInt16) -> String {
        let buf: [UInt8] = [
            hexDigits[Int((val >> 12) & 0x0F)],
            hexDigits[Int((val >> 8) & 0x0F)],
            hexDigits[Int((val >> 4) & 0x0F)],
            hexDigits[Int(val & 0x0F)]
        ]
        return String(decoding: buf, as: UTF8.self)
    }
}
