import CryptoKit
import Foundation

/// Pure-Swift bounds-checked DER ASN.1 X.509 certificate inspector.
/// Extracts Subject/Issuer CN & Organization, SHA-256 fingerprint, validity timestamps,
/// self-signed status, expiration, and certificate age with zero external dependencies.
public enum X509CertificateInspector {
    private static let oidCommonName: [UInt8] = [0x55, 0x04, 0x03]     // 2.5.4.3 (CN)
    private static let oidOrganization: [UInt8] = [0x55, 0x04, 0x0A]   // 2.5.4.10 (O)

    private struct TLV {
        let tag: UInt8
        let totalRange: Range<Int>
        let valueRange: Range<Int>
    }

    public static func inspect(derData: Data, now: Date = Date()) -> UpstreamCertInfo? {
        guard !derData.isEmpty else { return nil }
        let bytes = [UInt8](derData)

        let digest = SHA256.hash(data: derData)
        let sha256Hex = digest.map { String(format: "%02x", $0) }.joined()

        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        guard let certSeq = readTLV(bytes, at: 0, end: bytes.count), certSeq.tag == 0x30 else {
            return nil
        }
        guard let tbsSeq = readTLV(bytes, at: certSeq.valueRange.lowerBound, end: certSeq.valueRange.upperBound),
              tbsSeq.tag == 0x30 else {
            return nil
        }

        var cursor = tbsSeq.valueRange.lowerBound
        let tbsEnd = tbsSeq.valueRange.upperBound

        // 1. Optional [0] EXPLICIT version
        if let first = readTLV(bytes, at: cursor, end: tbsEnd), first.tag == 0xA0 {
            cursor = first.totalRange.upperBound
        }
        // 2. serialNumber (INTEGER)
        guard let serial = readTLV(bytes, at: cursor, end: tbsEnd) else { return nil }
        cursor = serial.totalRange.upperBound
        // 3. signature (AlgorithmIdentifier SEQUENCE)
        guard let sigAlg = readTLV(bytes, at: cursor, end: tbsEnd) else { return nil }
        cursor = sigAlg.totalRange.upperBound
        // 4. issuer (Name SEQUENCE)
        guard let issuer = readTLV(bytes, at: cursor, end: tbsEnd), issuer.tag == 0x30 else { return nil }
        cursor = issuer.totalRange.upperBound
        // 5. validity (SEQUENCE { notBefore, notAfter })
        guard let validity = readTLV(bytes, at: cursor, end: tbsEnd), validity.tag == 0x30 else { return nil }
        cursor = validity.totalRange.upperBound
        // 6. subject (Name SEQUENCE)
        guard let subject = readTLV(bytes, at: cursor, end: tbsEnd), subject.tag == 0x30 else { return nil }

        let (issuerCN, _) = parseName(bytes, range: issuer.valueRange)
        let (subjectCN, subjectOrg) = parseName(bytes, range: subject.valueRange)

        var notBefore: Date?
        var notAfter: Date?
        if let nb = readTLV(bytes, at: validity.valueRange.lowerBound, end: validity.valueRange.upperBound) {
            notBefore = parseASN1Time(bytes, tlv: nb)
            if let na = readTLV(bytes, at: nb.totalRange.upperBound, end: validity.valueRange.upperBound) {
                notAfter = parseASN1Time(bytes, tlv: na)
            }
        }

        let isSelfSigned = bytes[issuer.totalRange] == bytes[subject.totalRange]
        let isExpired: Bool = {
            if let na = notAfter, now > na { return true }
            if let nb = notBefore, now < nb { return true }
            return false
        }()
        let ageDays: Int? = notBefore.map { max(0, Int(now.timeIntervalSince($0) / 86_400.0)) }

        return UpstreamCertInfo(
            subjectCommonName: subjectCN,
            issuerCommonName: issuerCN,
            organization: subjectOrg,
            sha256Fingerprint: sha256Hex,
            notBefore: notBefore,
            notAfter: notAfter,
            isSelfSigned: isSelfSigned,
            isExpired: isExpired,
            ageDays: ageDays
        )
    }

    // MARK: - ASN.1 Helpers

    private static func readTLV(_ bytes: [UInt8], at start: Int, end: Int) -> TLV? {
        guard start + 2 <= end else { return nil }
        let tag = bytes[start]
        let lenByte = bytes[start + 1]
        var cursor = start + 2
        let length: Int

        if (lenByte & 0x80) == 0 {
            length = Int(lenByte)
        } else {
            let numOctets = Int(lenByte & 0x7F)
            guard numOctets >= 1 && numOctets <= 4 && cursor + numOctets <= end else { return nil }
            var val = 0
            for _ in 0..<numOctets {
                val = (val << 8) | Int(bytes[cursor])
                cursor += 1
            }
            length = val
        }

        guard length >= 0 && cursor + length <= end else { return nil }
        return TLV(tag: tag, totalRange: start..<(cursor + length), valueRange: cursor..<(cursor + length))
    }

    private static func parseName(_ bytes: [UInt8], range: Range<Int>) -> (cn: String?, org: String?) {
        var cn: String?
        var org: String?
        var cursor = range.lowerBound

        // Name ::= SEQUENCE OF RelativeDistinguishedName (SET 0x31)
        while cursor < range.upperBound {
            guard let rdnSet = readTLV(bytes, at: cursor, end: range.upperBound) else { break }
            cursor = rdnSet.totalRange.upperBound
            var setCursor = rdnSet.valueRange.lowerBound
            while setCursor < rdnSet.valueRange.upperBound {
                guard let attrSeq = readTLV(bytes, at: setCursor, end: rdnSet.valueRange.upperBound) else { break }
                setCursor = attrSeq.totalRange.upperBound
                guard let oidTLV = readTLV(bytes, at: attrSeq.valueRange.lowerBound, end: attrSeq.valueRange.upperBound),
                      oidTLV.tag == 0x06,
                      let valTLV = readTLV(bytes, at: oidTLV.totalRange.upperBound, end: attrSeq.valueRange.upperBound) else {
                    continue
                }
                let oidSlice = Array(bytes[oidTLV.valueRange])
                let text = String(decoding: bytes[valTLV.valueRange], as: UTF8.self)
                if oidSlice == oidCommonName && cn == nil {
                    cn = text
                } else if oidSlice == oidOrganization && org == nil {
                    org = text
                }
            }
        }
        return (cn, org)
    }

    private static func parseASN1Time(_ bytes: [UInt8], tlv: TLV) -> Date? {
        let str = String(decoding: bytes[tlv.valueRange], as: UTF8.self)
        let digits = Array(str)
        var comps = DateComponents()
        comps.timeZone = TimeZone(secondsFromGMT: 0)

        if tlv.tag == 0x17, digits.count >= 12 {
            // UTCTime: YYMMDDHHMMSSZ
            guard let yy = Int(String(digits[0..<2])),
                  let mm = Int(String(digits[2..<4])),
                  let dd = Int(String(digits[4..<6])),
                  let hh = Int(String(digits[6..<8])),
                  let mi = Int(String(digits[8..<10])),
                  let ss = Int(String(digits[10..<12])) else { return nil }
            comps.year = yy >= 50 ? 1900 + yy : 2000 + yy
            comps.month = mm
            comps.day = dd
            comps.hour = hh
            comps.minute = mi
            comps.second = ss
        } else if tlv.tag == 0x18, digits.count >= 14 {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            guard let yyyy = Int(String(digits[0..<4])),
                  let mm = Int(String(digits[4..<6])),
                  let dd = Int(String(digits[6..<8])),
                  let hh = Int(String(digits[8..<10])),
                  let mi = Int(String(digits[10..<12])),
                  let ss = Int(String(digits[12..<14])) else { return nil }
            comps.year = yyyy
            comps.month = mm
            comps.day = dd
            comps.hour = hh
            comps.minute = mi
            comps.second = ss
        } else {
            return nil
        }

        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!
        return cal.date(from: comps)
    }
}
