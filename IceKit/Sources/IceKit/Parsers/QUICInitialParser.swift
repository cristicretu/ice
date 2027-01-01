import CommonCrypto
import CryptoKit
import Foundation

/// Pure-Swift RFC 9001 QUIC v1 & v2 Initial packet decryptor.
///
/// QUIC Initial packets are protected using keys deterministically derived from the public
/// Destination Connection ID (DCID) and the RFC 9001 fixed salt — no private keys or MITM CA
/// are required. Decrypting the Initial payload and reassembling its `CRYPTO` frames exposes
/// the embedded TLS 1.3 `ClientHello` (SNI, ALPN `h3`, cipher suites, and JA4 fingerprint).
public enum QUICInitialParser {
    private static let quicV1Version: UInt32 = 0x0000_0001
    private static let quicV2Version: UInt32 = 0x6B33_43CF

    // RFC 9001 Section 5.2 (QUIC v1)
    private static let v1Salt = Data([
        0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
        0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A
    ])
    // RFC 9369 Section 3.3.1 (QUIC v2)
    private static let v2Salt = Data([
        0x0D, 0xED, 0xE3, 0xDE, 0xF7, 0x00, 0xA6, 0xDB, 0x81, 0x93,
        0x81, 0xBE, 0x6E, 0x26, 0x9D, 0xCB, 0xF9, 0xBD, 0x2E, 0xD9
    ])

    /// The ClientHello when it fits in one datagram. Use ``QUICHelloReader`` for a connection: with post-quantum keys it takes two.
    public static func extractTLSClientHello(from datagram: Data) -> TLSInfo? {
        var reader = QUICHelloReader()
        reader.feed(datagram)
        return reader.hello
    }

    static func extractTLSClientHello(from bytes: UnsafeRawBufferPointer) -> TLSInfo? {
        var reader = QUICHelloReader()
        reader.feed(bytes)
        return reader.hello
    }

    /// Opens the first packet in `bytes`. Returns what its CRYPTO frames carry, and how long the packet is.
    static func openInitial(_ bytes: UnsafeRawBufferPointer) -> (pieces: [(offset: Int, data: Data)], length: Int)? {
        let count = bytes.count
        // Minimum viable QUIC Initial: 1(flags) + 4(ver) + 1(dcidLen) + 1(scidLen) + 1(tokLen) + 1(len) + 4(pn) + 16(tag)
        guard count >= 32 else { return nil }

        let firstByte = bytes[0]
        // Must be Long Header (0x80) with Fixed Bit (0x40)
        guard (firstByte & 0xC0) == 0xC0 else { return nil }

        let version = (UInt32(bytes[1]) << 24) | (UInt32(bytes[2]) << 16) | (UInt32(bytes[3]) << 8) | UInt32(bytes[4])
        let isV1 = (version == quicV1Version)
        let isV2 = (version == quicV2Version)
        guard isV1 || isV2 else { return nil }

        // Initial packet type bits: 0x00 for v1, 0x01 for v2
        let typeBits = (firstByte & 0x30) >> 4
        if isV1 && typeBits != 0 { return nil }
        if isV2 && typeBits != 1 { return nil }

        let dcidLen = Int(bytes[5])
        guard dcidLen <= 20, 6 + dcidLen < count else { return nil }
        let dcid = Data(bytes[6..<(6 + dcidLen)])

        let scidLenOffset = 6 + dcidLen
        let scidLen = Int(bytes[scidLenOffset])
        guard scidLen <= 20, scidLenOffset + 1 + scidLen < count else { return nil }

        var pos = scidLenOffset + 1 + scidLen
        guard let (tokenLen, afterTokenLen) = readVarInt(bytes, at: pos) else { return nil }
        pos = afterTokenLen + Int(tokenLen)
        guard pos < count else { return nil }

        guard let (payloadLen64, pnOffset) = readVarInt(bytes, at: pos) else { return nil }
        let payloadLen = Int(payloadLen64)
        // Payload includes PN (1..4B) + ciphertext + 16B GCM tag; HP sample starts at pnOffset + 4
        guard payloadLen >= 20, pnOffset + payloadLen <= count, pnOffset + 4 + 16 <= count else {
            return nil
        }

        // Derive RFC 9001 client initial keys
        let salt = isV1 ? v1Salt : v2Salt
        let initialPRK = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: dcid), salt: salt)
        let clientSecret = hkdfExpandLabel(prk: initialPRK, label: "client in", length: 32)

        let keyLabel = isV1 ? "quic key" : "quicv2 key"
        let ivLabel = isV1 ? "quic iv" : "quicv2 iv"
        let hpLabel = isV1 ? "quic hp" : "quicv2 hp"

        let key = hkdfExpandLabel(secret: clientSecret, label: keyLabel, length: 16)
        let iv = hkdfExpandLabel(secret: clientSecret, label: ivLabel, length: 12)
        let hpKey = hkdfExpandLabel(secret: clientSecret, label: hpLabel, length: 16)

        // Header protection removal (AES-128-ECB over 16-byte sample at pnOffset + 4)
        let sample = Array(bytes[(pnOffset + 4)..<(pnOffset + 20)])
        guard let mask = aes128ECBBlock(key: hpKey, block: sample) else { return nil }

        let unmaskedFirst = firstByte ^ (mask[0] & 0x0F)
        let pnLen = Int(unmaskedFirst & 0x03) + 1
        guard pnOffset + pnLen + 16 <= pnOffset + payloadLen else { return nil }

        // Build unmasked AAD header (bytes[0..<pnOffset] + unmasked PN bytes)
        var aad = Data(bytes[0..<(pnOffset + pnLen)])
        aad[0] = unmaskedFirst
        var packetNumber: UInt64 = 0
        for i in 0..<pnLen {
            let pnByte = bytes[pnOffset + i] ^ mask[1 + i]
            aad[pnOffset + i] = pnByte
            packetNumber = (packetNumber << 8) | UInt64(pnByte)
        }

        // Nonce = IV XOR left-zero-padded packet number
        var nonceBytes = iv
        for i in 0..<8 {
            let shift = (7 - i) * 8
            nonceBytes[4 + i] ^= UInt8((packetNumber >> shift) & 0xFF)
        }

        let cipherStart = pnOffset + pnLen
        let cipherTotalLen = payloadLen - pnLen
        let tagStart = cipherStart + cipherTotalLen - 16
        let ciphertext = Data(bytes[cipherStart..<tagStart])
        let tag = Data(bytes[tagStart..<(tagStart + 16)])

        guard let nonce = try? AES.GCM.Nonce(data: nonceBytes),
              let sealedBox = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag),
              let plaintext = try? AES.GCM.open(sealedBox, using: SymmetricKey(data: key), authenticating: aad) else {
            return nil
        }

        return (cryptoPieces(in: plaintext), pnOffset + payloadLen)
    }

    /// Encrypts a synthetic QUIC v1 Client Initial packet containing a TLS ClientHello
    /// (used for deterministic RFC 9001 round-trip unit testing).
    public static func buildSyntheticInitialPacket(
        dcid: Data,
        tlsClientHelloHandshake: Data,
        at offset: Int = 0,
        packetNumber: UInt32 = 0
    ) -> Data? {
        guard !dcid.isEmpty, dcid.count <= 20 else { return nil }

        // Build CRYPTO frame: type(0x06) + offset(varint) + length(varint) + handshake data
        var plaintext = Data([0x06])
        plaintext.append(encodeVarInt(UInt64(offset)))
        plaintext.append(encodeVarInt(UInt64(tlsClientHelloHandshake.count)))
        plaintext.append(tlsClientHelloHandshake)
        // Pad to ensure sample availability
        while plaintext.count < 32 { plaintext.append(0x00) }

        let initialPRK = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: dcid), salt: v1Salt)
        let clientSecret = hkdfExpandLabel(prk: initialPRK, label: "client in", length: 32)
        let key = hkdfExpandLabel(secret: clientSecret, label: "quic key", length: 16)
        let iv = hkdfExpandLabel(secret: clientSecret, label: "quic iv", length: 12)
        let hpKey = hkdfExpandLabel(secret: clientSecret, label: "quic hp", length: 16)

        let pnLen = 2
        let payloadLen = pnLen + plaintext.count + 16
        var header = Data()
        header.append(0xC0 | UInt8(pnLen - 1)) // Long header, fixed bit, Initial (0), 2-byte PN
        header.append(contentsOf: [0x00, 0x00, 0x00, 0x01]) // QUIC v1
        header.append(UInt8(dcid.count))
        header.append(dcid)
        header.append(0x00) // SCID len 0
        header.append(0x00) // Token len 0
        header.append(encodeVarInt(UInt64(payloadLen)))
        let pnOffset = header.count
        header.append(UInt8((packetNumber >> 8) & 0xFF))
        header.append(UInt8(packetNumber & 0xFF))

        var nonceBytes = iv
        nonceBytes[10] ^= UInt8((packetNumber >> 8) & 0xFF)
        nonceBytes[11] ^= UInt8(packetNumber & 0xFF)

        guard let nonce = try? AES.GCM.Nonce(data: nonceBytes),
              let sealed = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: nonce, authenticating: header) else {
            return nil
        }

        var packet = header
        packet.append(sealed.ciphertext)
        packet.append(sealed.tag)

        // Apply RFC 9001 header protection
        let sample = Array(packet[(pnOffset + 4)..<(pnOffset + 20)])
        guard let mask = aes128ECBBlock(key: hpKey, block: sample) else { return nil }
        packet[0] ^= (mask[0] & 0x0F)
        for i in 0..<pnLen {
            packet[pnOffset + i] ^= mask[1 + i]
        }
        return packet
    }

    // MARK: - Helpers

    private static func cryptoPieces(in plaintext: Data) -> [(offset: Int, data: Data)] {
        var pieces: [(offset: Int, data: Data)] = []
        plaintext.withUnsafeBytes { bytes in
            var pos = 0
            let count = bytes.count
            while pos < count {
                let frameType = bytes[pos]
                pos += 1
                switch frameType {
                case 0x00, 0x01: // PADDING, PING
                    continue
                case 0x06: // CRYPTO
                    guard let (offset, afterOffset) = readVarInt(bytes, at: pos),
                          let (length, start) = readVarInt(bytes, at: afterOffset),
                          length <= UInt64(count - start) else { return }
                    let end = start + Int(length)
                    pieces.append((Int(offset), Data(bytes[start..<end])))
                    pos = end
                case 0x02, 0x03: // ACK: largest, delay, how many ranges, the first one, then the ranges, then the ECN counts
                    var rest = 0, next = pos
                    for index in 0..<4 {
                        guard let (value, after) = readVarInt(bytes, at: next) else { return }
                        if index == 2 { rest = Int(min(value, 1_024)) * 2 + (frameType == 0x03 ? 3 : 0) }
                        next = after
                    }
                    for _ in 0..<rest {
                        guard let (_, after) = readVarInt(bytes, at: next) else { return }
                        next = after
                    }
                    pos = next
                default:
                    return
                }
            }
        }
        return pieces
    }

    private static func hkdfExpandLabel(prk: HashedAuthenticationCode<SHA256>, label: String, length: Int) -> Data {
        let info = buildTLS13LabelInfo(label: label, length: length)
        let derived = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: info, outputByteCount: length)
        return derived.withUnsafeBytes { Data($0) }
    }

    private static func hkdfExpandLabel(secret: Data, label: String, length: Int) -> Data {
        let info = buildTLS13LabelInfo(label: label, length: length)
        let derived = HKDF<SHA256>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
        return derived.withUnsafeBytes { Data($0) }
    }

    private static func buildTLS13LabelInfo(label: String, length: Int) -> Data {
        let fullLabel = "tls13 " + label
        let labelBytes = Array(fullLabel.utf8)
        var info = Data(capacity: 4 + labelBytes.count)
        info.append(UInt8((length >> 8) & 0xFF))
        info.append(UInt8(length & 0xFF))
        info.append(UInt8(labelBytes.count))
        info.append(contentsOf: labelBytes)
        info.append(0x00) // empty context
        return info
    }

    private static func aes128ECBBlock(key: Data, block: [UInt8]) -> [UInt8]? {
        guard key.count == 16, block.count == 16 else { return nil }
        var out = [UInt8](repeating: 0, count: 16)
        var numBytes: size_t = 0
        let status = key.withUnsafeBytes { keyRaw in
            CCCrypt(
                CCOperation(kCCEncrypt),
                CCAlgorithm(kCCAlgorithmAES),
                CCOptions(kCCOptionECBMode),
                keyRaw.baseAddress,
                kCCKeySizeAES128,
                nil,
                block,
                16,
                &out,
                16,
                &numBytes
            )
        }
        guard status == kCCSuccess, numBytes == 16 else { return nil }
        return out
    }

    @inline(__always)
    private static func readVarInt(_ bytes: UnsafeRawBufferPointer, at pos: Int) -> (UInt64, Int)? {
        guard pos < bytes.count else { return nil }
        let first = bytes[pos]
        let prefix = first >> 6
        let length = 1 << Int(prefix)
        guard pos + length <= bytes.count else { return nil }
        var val = UInt64(first & 0x3F)
        for i in 1..<length {
            val = (val << 8) | UInt64(bytes[pos + i])
        }
        return (val, pos + length)
    }

    private static func encodeVarInt(_ value: UInt64) -> Data {
        if value < 64 {
            return Data([UInt8(value)])
        } else if value < 16_384 {
            return Data([0x40 | UInt8((value >> 8) & 0x3F), UInt8(value & 0xFF)])
        } else {
            return Data([
                0x80 | UInt8((value >> 24) & 0x3F),
                UInt8((value >> 16) & 0xFF),
                UInt8((value >> 8) & 0xFF),
                UInt8(value & 0xFF)
            ])
        }
    }
}

/// Collects a QUIC ClientHello from the first datagrams of a connection. They can arrive in any order,
/// and browsers cut the ClientHello into shuffled pieces on purpose.
public struct QUICHelloReader: Sendable {
    /// Far more than any real one: what a browser sends today is under 2 KB.
    static let limit = 16 * 1024

    private var pieces: [(offset: Int, data: Data)] = []
    /// The handshake message from its start, as far as it has no holes.
    private var message = Data()
    /// What the ClientHello says, once all of it is there.
    public private(set) var hello: TLSInfo?

    public init() {}

    /// Returns whether another datagram can still bring what's missing.
    @discardableResult
    public mutating func feed(_ datagram: Data) -> Bool {
        datagram.withUnsafeBytes { feed($0) }
    }

    @discardableResult
    mutating func feed(_ datagram: UnsafeRawBufferPointer) -> Bool {
        guard hello == nil else { return false }
        var found: [(offset: Int, data: Data)] = [], rest = datagram[...]
        // One datagram can carry several packets, one behind the other.
        while let (pieces, length) = QUICInitialParser.openInitial(UnsafeRawBufferPointer(rebasing: rest)) {
            found += pieces
            rest = rest.dropFirst(length)
        }
        guard !found.isEmpty else { return !message.isEmpty || !pieces.isEmpty }
        pieces += found.filter { $0.offset < Self.limit }
        guard pieces.count <= 256 else { return false }
        pieces.sort { $0.offset < $1.offset }
        for piece in pieces where piece.offset <= message.count && piece.offset + piece.data.count > message.count {
            message.append(piece.data.dropFirst(message.count - piece.offset))
        }
        pieces.removeAll { $0.offset + $0.data.count <= message.count }

        guard message.count >= 4 else { return true }
        guard message[0] == 0x01 else { return false }
        let length = 4 + (Int(message[1]) << 16 | Int(message[2]) << 8 | Int(message[3]))
        guard length <= Self.limit else { return false }
        guard message.count >= length else { return true }
        hello = TLSClientHelloParser.parse(handshake: message.prefix(length))
        return false
    }
}
