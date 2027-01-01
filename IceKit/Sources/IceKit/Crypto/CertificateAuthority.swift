import CryptoKit
import Foundation
import Security
import Synchronization

public enum CertificateAuthorityError: Error, LocalizedError, Sendable {
    case invalidKeyData
    case invalidCertificateData
    case secKeyCreationFailed(String)
    case identityCreationFailed(OSStatus)
    case keychainError(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .invalidKeyData:
            "The key of Ice’s certificate is damaged."
        case .invalidCertificateData:
            "macOS can’t read Ice’s certificate."
        case .secKeyCreationFailed(let detail):
            "macOS can’t use the key of Ice’s certificate. \(detail)"
        case .identityCreationFailed(let status):
            "macOS can’t use Ice’s certificate (error \(status))."
        case .keychainError(let status):
            "macOS doesn’t give Ice the key of its certificate from the Keychain right now (error \(status))."
        }
    }
}

public struct CACredentialBundle: Hashable, Codable, Sendable {
    public let rootCertificateDER: Data
    public let rootPrivateKeyDER: Data
    public let leafPrivateKeyDER: Data
    public let createdAt: Date

    public init(
        rootCertificateDER: Data,
        rootPrivateKeyDER: Data,
        leafPrivateKeyDER: Data,
        createdAt: Date = Date()
    ) {
        self.rootCertificateDER = rootCertificateDER
        self.rootPrivateKeyDER = rootPrivateKeyDER
        self.leafPrivateKeyDER = leafPrivateKeyDER
        self.createdAt = createdAt
    }

    public var sha256Fingerprint: String {
        let digest = SHA256.hash(data: rootCertificateDER)
        return digest.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    public var rootCertificatePEM: String {
        CertificateAuthority.pemEncode(der: rootCertificateDER, label: "CERTIFICATE")
    }
}

/// Pure-Swift RFC 5280 X.509 v3 Root CA and dynamic SAN leaf certificate minter using CryptoKit P-256.
public final class CertificateAuthority: Sendable {
    public let bundle: CACredentialBundle
    private let rootKey: P256.Signing.PrivateKey
    private let leafKey: P256.Signing.PrivateKey
    private let rootSKI: Data

    /// How long a certificate for a host is valid.
    static let leafLifetime: TimeInterval = 30 * 86_400

    public init(bundle: CACredentialBundle) throws {
        self.bundle = bundle
        do {
            self.rootKey = try P256.Signing.PrivateKey(derRepresentation: bundle.rootPrivateKeyDER)
            self.leafKey = try P256.Signing.PrivateKey(derRepresentation: bundle.leafPrivateKeyDER)
        } catch {
            throw CertificateAuthorityError.invalidKeyData
        }
        self.rootSKI = Self.keyIdentifier(for: rootKey.publicKey)
    }

    public static func generateNew(
        commonName: String = IceIdentifiers.rootCACommonName,
        organization: String = "Ice Network Observability"
    ) throws -> CertificateAuthority {
        let rootKey = P256.Signing.PrivateKey()
        let leafKey = P256.Signing.PrivateKey()
        let now = Date()
        let notBefore = now.addingTimeInterval(-3600)
        let notAfter = now.addingTimeInterval(365 * 10 * 86_400) // 10 years

        let rootDER = try buildCertificateDER(
            issuerCN: commonName,
            issuerOrg: organization,
            subjectCN: commonName,
            subjectOrg: organization,
            subjectPublicKey: rootKey.publicKey,
            signingKey: rootKey,
            notBefore: notBefore,
            notAfter: notAfter,
            isCA: true,
            sanHosts: [],
            authorityKeyIdentifier: nil
        )

        guard SecCertificateCreateWithData(nil, rootDER as CFData) != nil else {
            throw CertificateAuthorityError.invalidCertificateData
        }

        let bundle = CACredentialBundle(
            rootCertificateDER: rootDER,
            rootPrivateKeyDER: rootKey.derRepresentation,
            leafPrivateKeyDER: leafKey.derRepresentation,
            createdAt: now
        )
        return try CertificateAuthority(bundle: bundle)
    }

    /// A new certificate for `host`, a name or an address. ``EphemeralIdentityProvider`` keeps them.
    public func leafCertificateDER(for host: String, at now: Date = Date()) throws -> Data {
        let name = Self.normalized(host)
        let der = try Self.buildCertificateDER(
            issuerCN: IceIdentifiers.rootCACommonName,
            issuerOrg: "Ice Network Observability",
            // A common name has 64 characters at most. Apps look at the list of names, which has no such limit.
            subjectCN: name.utf8.count <= 64 ? name : "Ice",
            subjectOrg: nil,
            subjectPublicKey: leafKey.publicKey,
            signingKey: rootKey,
            // Clocks differ, and a certificate from the future is refused.
            notBefore: now.addingTimeInterval(-86_400),
            notAfter: now.addingTimeInterval(Self.leafLifetime),
            isCA: false,
            sanHosts: [name],
            authorityKeyIdentifier: rootSKI
        )
        guard SecCertificateCreateWithData(nil, der as CFData) != nil else {
            throw CertificateAuthorityError.invalidCertificateData
        }
        return der
    }

    static func normalized(_ host: String) -> String { host.lowercased().trimmingCharacters(in: .whitespacesAndNewlines) }

    public func secRootCertificate() throws -> SecCertificate {
        guard let cert = SecCertificateCreateWithData(nil, bundle.rootCertificateDER as CFData) else {
            throw CertificateAuthorityError.invalidCertificateData
        }
        return cert
    }

    /// Evaluates whether macOS currently trusts this Root CA for SSL server authentication.
    public func isRootCATrustedBySystem() -> Bool {
        guard let rootCert = try? secRootCertificate(),
              let probeDER = try? leafCertificateDER(for: "ice-trust-probe.local"),
              let probeCert = SecCertificateCreateWithData(nil, probeDER as CFData) else {
            return false
        }

        let policy = SecPolicyCreateSSL(true, "ice-trust-probe.local" as CFString)
        var trustRef: SecTrust?
        let status = SecTrustCreateWithCertificates([probeCert, rootCert] as CFArray, policy, &trustRef)
        guard status == errSecSuccess, let trust = trustRef else { return false }

        var error: CFError?
        return SecTrustEvaluateWithError(trust, &error)
    }

    public static func pemEncode(der: Data, label: String) -> String {
        let base64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\(base64)\n-----END \(label)-----\n"
    }

    // MARK: - X.509 v3 DER Construction

    private static func keyIdentifier(for publicKey: P256.Signing.PublicKey) -> Data {
        let hash = SHA256.hash(data: publicKey.x963Representation)
        return Data(hash.prefix(20))
    }

    private static func buildCertificateDER(
        issuerCN: String,
        issuerOrg: String?,
        subjectCN: String,
        subjectOrg: String?,
        subjectPublicKey: P256.Signing.PublicKey,
        signingKey: P256.Signing.PrivateKey,
        notBefore: Date,
        notAfter: Date,
        isCA: Bool,
        sanHosts: [String],
        authorityKeyIdentifier: Data?
    ) throws -> Data {
        let version = DER.contextExplicit(tag: 0, content: DER.integer(UInt64(2))) // v3
        let serial = DER.positiveInteger(randomSerialBytes())
        let sigAlg = ecdsaSHA256AlgorithmIdentifier()
        let issuer = buildName(commonName: issuerCN, organization: issuerOrg)
        let validity = DER.sequence([encodeValidityTime(notBefore), encodeValidityTime(notAfter)])
        let subject = buildName(commonName: subjectCN, organization: subjectOrg)
        let spki = subjectPublicKey.derRepresentation

        let ski = keyIdentifier(for: subjectPublicKey)
        var extensions: [Data] = []

        // BasicConstraints (2.5.29.19), critical
        let bcValue = isCA ? DER.sequence([DER.boolean(true)]) : DER.sequence([])
        extensions.append(extensionDER(oid: [2, 5, 29, 19], critical: true, value: bcValue))

        // KeyUsage (2.5.29.15), critical
        // CA: keyCertSign (bit 5) | cRLSign (bit 6) => unused=1, byte=0x06
        // Leaf: digitalSignature (bit 0) => unused=7, byte=0x80
        let kuValue = isCA
            ? DER.bitString(Data([0x06]), unusedBits: 1)
            : DER.bitString(Data([0x80]), unusedBits: 7)
        extensions.append(extensionDER(oid: [2, 5, 29, 15], critical: true, value: kuValue))

        // SubjectKeyIdentifier (2.5.29.14)
        extensions.append(extensionDER(oid: [2, 5, 29, 14], critical: false, value: DER.octetString(ski)))

        if let aki = authorityKeyIdentifier {
            // AuthorityKeyIdentifier (2.5.29.35): SEQUENCE { [0] IMPLICIT keyIdentifier }
            let akiValue = DER.sequence([DER.contextPrimitive(tag: 0, content: aki)])
            extensions.append(extensionDER(oid: [2, 5, 29, 35], critical: false, value: akiValue))
        }

        if !isCA {
            // ExtendedKeyUsage (2.5.29.37): serverAuth (1.3.6.1.5.5.7.3.1)
            let ekuValue = DER.sequence([DER.oid([1, 3, 6, 1, 5, 5, 7, 3, 1])])
            extensions.append(extensionDER(oid: [2, 5, 29, 37], critical: false, value: ekuValue))

            // SubjectAltName (2.5.29.17)
            if !sanHosts.isEmpty {
                var sanEntries: [Data] = []
                for host in sanHosts {
                    if let ipBytes = parseIPBytes(host) {
                        // [7] IMPLICIT OCTET STRING (iPAddress)
                        sanEntries.append(DER.contextPrimitive(tag: 7, content: ipBytes))
                    } else {
                        // [2] IMPLICIT IA5String (dNSName)
                        sanEntries.append(DER.contextPrimitive(tag: 2, content: Data(host.utf8)))
                    }
                }
                extensions.append(extensionDER(oid: [2, 5, 29, 17], critical: false, value: DER.sequence(sanEntries)))
            }
        }

        let extensionsBlock = DER.contextExplicit(tag: 3, content: DER.sequence(extensions))
        let tbs = DER.sequence([version, serial, sigAlg, issuer, validity, subject, spki, extensionsBlock])

        let signature = try signingKey.signature(for: tbs)
        let sigBitString = DER.bitString(signature.derRepresentation, unusedBits: 0)

        return DER.sequence([tbs, sigAlg, sigBitString])
    }

    private static func ecdsaSHA256AlgorithmIdentifier() -> Data {
        // RFC 5758 §3.2: parameters MUST be omitted for ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        DER.sequence([DER.oid([1, 2, 840, 10045, 4, 3, 2])])
    }

    private static func buildName(commonName: String, organization: String?) -> Data {
        var rdns: [Data] = []
        if let organization {
            let orgAttr = DER.sequence([DER.oid([2, 5, 4, 10]), DER.utf8String(organization)])
            rdns.append(DER.set([orgAttr]))
        }
        let cnAttr = DER.sequence([DER.oid([2, 5, 4, 3]), DER.utf8String(commonName)])
        rdns.append(DER.set([cnAttr]))
        return DER.sequence(rdns)
    }

    private static func extensionDER(oid: [UInt64], critical: Bool, value: Data) -> Data {
        var fields: [Data] = [DER.oid(oid)]
        if critical {
            fields.append(DER.boolean(true))
        }
        fields.append(DER.octetString(value))
        return DER.sequence(fields)
    }

    private static func encodeValidityTime(_ date: Date) -> Data {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt
        let comps = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        let year = comps.year ?? 2026
        let month = comps.month ?? 1
        let day = comps.day ?? 1
        let hour = comps.hour ?? 0
        let minute = comps.minute ?? 0
        let second = comps.second ?? 0

        if year >= 1950 && year <= 2049 {
            let text = String(format: "%02d%02d%02d%02d%02d%02dZ", year % 100, month, day, hour, minute, second)
            return DER.tlv(tag: 0x17, content: Data(text.utf8)) // UTCTime
        } else {
            let text = String(format: "%04d%02d%02d%02d%02d%02dZ", year, month, day, hour, minute, second)
            return DER.tlv(tag: 0x18, content: Data(text.utf8)) // GeneralizedTime
        }
    }

    private static func randomSerialBytes() -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        for i in bytes.indices {
            bytes[i] = UInt8.random(in: 0...255)
        }
        bytes[0] &= 0x7F
        if bytes[0] == 0 { bytes[0] = 0x01 }
        return Data(bytes)
    }

    private static func parseIPBytes(_ host: String) -> Data? {
        var addr4 = in_addr()
        if inet_pton(AF_INET, host, &addr4) == 1 {
            return withUnsafeBytes(of: &addr4) { Data($0) }
        }
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, host, &addr6) == 1 {
            return withUnsafeBytes(of: &addr6) { Data($0) }
        }
        return nil
    }
}

/// Minimal, strict ASN.1 DER encoder for X.509 certificates.
private enum DER {
    static func tlv(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(encodeLength(content.count))
        out.append(content)
        return out
    }

    static func encodeLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        var lenBytes: [UInt8] = []
        var rem = length
        while rem > 0 {
            lenBytes.insert(UInt8(rem & 0xFF), at: 0)
            rem >>= 8
        }
        return Data([0x80 | UInt8(lenBytes.count)] + lenBytes)
    }

    static func sequence(_ items: [Data]) -> Data {
        var body = Data()
        for item in items { body.append(item) }
        return tlv(tag: 0x30, content: body)
    }

    static func set(_ items: [Data]) -> Data {
        var body = Data()
        for item in items { body.append(item) }
        return tlv(tag: 0x31, content: body)
    }

    static func boolean(_ value: Bool) -> Data {
        tlv(tag: 0x01, content: Data([value ? 0xFF : 0x00]))
    }

    static func integer(_ value: UInt64) -> Data {
        if value == 0 { return tlv(tag: 0x02, content: Data([0x00])) }
        var bytes: [UInt8] = []
        var v = value
        while v > 0 {
            bytes.insert(UInt8(v & 0xFF), at: 0)
            v >>= 8
        }
        if let first = bytes.first, (first & 0x80) != 0 {
            bytes.insert(0x00, at: 0)
        }
        return tlv(tag: 0x02, content: Data(bytes))
    }

    static func positiveInteger(_ rawBytes: Data) -> Data {
        var bytes = Array(rawBytes)
        while bytes.count > 1 && bytes[0] == 0 {
            bytes.removeFirst()
        }
        if let first = bytes.first, (first & 0x80) != 0 {
            bytes.insert(0x00, at: 0)
        }
        return tlv(tag: 0x02, content: Data(bytes))
    }

    static func bitString(_ data: Data, unusedBits: UInt8) -> Data {
        var content = Data([unusedBits])
        content.append(data)
        return tlv(tag: 0x03, content: content)
    }

    static func octetString(_ data: Data) -> Data {
        tlv(tag: 0x04, content: data)
    }

    static func utf8String(_ string: String) -> Data {
        tlv(tag: 0x0C, content: Data(string.utf8))
    }

    static func oid(_ arcs: [UInt64]) -> Data {
        precondition(arcs.count >= 2)
        var bytes: [UInt8] = [UInt8(arcs[0] * 40 + arcs[1])]
        for arc in arcs.dropFirst(2) {
            if arc == 0 {
                bytes.append(0)
            } else {
                var encoded: [UInt8] = []
                var val = arc
                while val > 0 {
                    encoded.insert(UInt8(val & 0x7F), at: 0)
                    val >>= 7
                }
                for i in 0..<(encoded.count - 1) {
                    encoded[i] |= 0x80
                }
                bytes.append(contentsOf: encoded)
            }
        }
        return tlv(tag: 0x06, content: Data(bytes))
    }

    static func contextExplicit(tag: UInt8, content: Data) -> Data {
        tlv(tag: 0xA0 | tag, content: content)
    }

    static func contextPrimitive(tag: UInt8, content: Data) -> Data {
        tlv(tag: 0x80 | tag, content: content)
    }
}

/// Creates and caches in-memory `SecIdentity` objects by pairing dynamically minted leaf
/// certificates with Ice's ECDSA P-256 leaf private key via `SecIdentityCreate` — zero keychain
/// files and zero Login Keychain pollution.
public final class EphemeralIdentityProvider: Sendable {
    private struct State: @unchecked Sendable {
        var key: SecKey?
        var identities = RecentTable<String, (identity: SecIdentity, madeAt: Date)>(limit: 256)
    }

    private let ca: CertificateAuthority
    private let state = Mutex(State())

    public init(ca: CertificateAuthority) {
        self.ca = ca
    }

    /// Returns an in-memory `SecIdentity` for `host` suitable for `sec_identity_create`.
    public func identity(for host: String, at now: Date = Date()) throws -> SecIdentity {
        let name = CertificateAuthority.normalized(host)
        return try state.withLock { state in
            // The extension runs for weeks. A certificate is replaced long before it expires.
            if let known = state.identities[name], (0..<CertificateAuthority.leafLifetime / 2).contains(now.timeIntervalSince(known.madeAt)) {
                return known.identity
            }
            guard let certificate = SecCertificateCreateWithData(nil, try ca.leafCertificateDER(for: name, at: now) as CFData) else {
                throw CertificateAuthorityError.invalidCertificateData
            }
            let key = try state.key ?? Self.makeLeafSecKey(from: ca.bundle.leafPrivateKeyDER)
            state.key = key
            guard let identity = SecIdentityCreate(nil, certificate, key) else {
                throw CertificateAuthorityError.identityCreationFailed(errSecItemNotFound)
            }
            state.identities[name] = (identity, now)
            return identity
        }
    }

    /// The same for a handshake, with the authority's certificate behind it. The reader's own programs would find that one in
    /// their keychain. Those that run as root look elsewhere, and trust it only when they are shown it.
    public func serverIdentity(for host: String) throws -> sec_identity_t {
        guard let identity = sec_identity_create_with_certificates(try identity(for: host), [try ca.secRootCertificate()] as CFArray) else {
            throw CertificateAuthorityError.identityCreationFailed(errSecItemNotFound)
        }
        return identity
    }

    private static func makeLeafSecKey(from der: Data) throws -> SecKey {
        let p256Key = try P256.Signing.PrivateKey(derRepresentation: der)
        let x963Data = p256Key.x963Representation

        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256
        ]
        var error: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(x963Data as CFData, attrs as CFDictionary, &error) else {
            let desc = error?.takeRetainedValue().localizedDescription ?? "unknown"
            throw CertificateAuthorityError.secKeyCreationFailed(desc)
        }
        return secKey
    }
}
