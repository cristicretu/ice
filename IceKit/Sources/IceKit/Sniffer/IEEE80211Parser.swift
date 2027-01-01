import Foundation

/// Pure-Swift IEEE 802.11 MAC header, Management frame, Information Element, and RSN/WPA security parsers.
public enum IEEE80211Parser {
    private static let wpaOUIType: [UInt8] = [0x00, 0x50, 0xF2, 0x01]
    private static let wpsOUIType: [UInt8] = [0x00, 0x50, 0xF2, 0x04]
    private static let extHECapabilities: UInt8 = 35
    private static let extEHTCapabilities: UInt8 = 108

    public static func parseHeader(_ bytes: [UInt8], start: Int, end: Int) -> IEEE80211Header? {
        guard start + 10 <= end else { return nil }

        let b0 = bytes[start]
        let version = b0 & 0x03
        let frameType = (b0 >> 2) & 0x03
        let subtype = b0 >> 4
        let flags = bytes[start + 1]
        let duration = le16(bytes, at: start + 2)
        let addr1 = Array(bytes[(start + 4)..<(start + 10)])

        var addr2: [UInt8]?
        var addr3: [UInt8]?
        var addr4: [UInt8]?
        var sequence: UInt16?
        var qos: UInt16?
        var length = 10

        let isToDS = (flags & 0x01) != 0
        let isFromDS = (flags & 0x02) != 0
        let isOrder = (flags & 0x80) != 0

        switch frameType {
        case IEEE80211Header.typeManagement:
            guard start + 24 <= end else { return nil }
            addr2 = Array(bytes[(start + 10)..<(start + 16)])
            addr3 = Array(bytes[(start + 16)..<(start + 22)])
            sequence = le16(bytes, at: start + 22)
            length = isOrder ? 28 : 24

        case IEEE80211Header.typeControl:
            length = 10
            if subtype != 12 && subtype != 13 {
                guard start + 16 <= end else { return nil }
                addr2 = Array(bytes[(start + 10)..<(start + 16)])
                length = 16
            }

        case IEEE80211Header.typeData:
            guard start + 24 <= end else { return nil }
            addr2 = Array(bytes[(start + 10)..<(start + 16)])
            addr3 = Array(bytes[(start + 16)..<(start + 22)])
            sequence = le16(bytes, at: start + 22)
            length = 24
            if isToDS && isFromDS {
                guard start + 30 <= end else { return nil }
                addr4 = Array(bytes[(start + 24)..<(start + 30)])
                length = 30
            }
            if (subtype & 0x08) != 0 {
                guard start + length + 2 <= end else { return nil }
                qos = le16(bytes, at: start + length)
                length += 2
                if isOrder {
                    length += 4
                }
            }

        default:
            length = 10
        }

        guard start + length <= end else { return nil }
        return IEEE80211Header(
            version: version,
            frameType: frameType,
            subtype: subtype,
            flags: flags,
            duration: duration,
            addr1: addr1,
            addr2: addr2,
            addr3: addr3,
            addr4: addr4,
            sequence: sequence,
            qos: qos,
            length: length,
            byteRange: start..<(start + length)
        )
    }

    public static func parseManagement(subtype: UInt8, bytes: [UInt8], start: Int, end: Int) -> IEEE80211Management? {
        switch subtype {
        case IEEE80211Header.subtypeBeacon, IEEE80211Header.subtypeProbeResponse:
            guard start + 12 <= end else { return nil }
            let timestamp = le64(bytes, at: start)
            let interval = le16(bytes, at: start + 8)
            let capability = le16(bytes, at: start + 10)
            let elements = parseElements(bytes, start: start + 12, end: end)
            return IEEE80211Management(
                timestamp: timestamp,
                interval: interval,
                capability: capability,
                elements: elements,
                byteRange: start..<end
            )

        case IEEE80211Header.subtypeProbeRequest:
            let elements = parseElements(bytes, start: start, end: end)
            return IEEE80211Management(
                elements: elements,
                byteRange: start..<end
            )

        default:
            return nil
        }
    }

    public static func parseElements(_ bytes: [UInt8], start: Int, end: Int) -> IEEE80211Elements {
        var elements = IEEE80211Elements()
        var i = start
        while i + 2 <= end {
            let id = bytes[i]
            let len = Int(bytes[i + 1])
            let valueStart = i + 2
            let valueEnd = valueStart + len
            guard valueEnd <= end else { break }
            let slice = Array(bytes[valueStart..<valueEnd])
            elements.list.append(IEEE80211Elements.ElementTag(id: id, length: UInt8(len)))

            switch id {
            case 0:
                elements.ssidRaw = Data(slice)
            case 1, 50:
                elements.rates.append(contentsOf: slice.map { $0 & 0x7F })
            case 3 where len >= 1:
                elements.dsChannel = slice[0]
            case 7 where len >= 2:
                elements.country = String(decoding: slice[0..<2], as: UTF8.self)
            case 45:
                elements.htCapabilities = true
            case 48:
                elements.rsn = IEEE80211Security.parseSuites(slice)
            case 61 where len >= 2:
                elements.htPrimary = slice[0]
                elements.htFortyMHz = (slice[1] & 0x03) != 0 && (slice[1] & 0x04) != 0
            case 191:
                elements.vhtCapabilities = true
            case 192 where len >= 1:
                elements.vhtWidth = slice[0]
            case 221 where len >= 4 && Array(slice[0..<4]) == wpaOUIType:
                elements.wpa = IEEE80211Security.parseSuites(Array(slice[4...]))
            case 221 where len >= 4 && Array(slice[0..<4]) == wpsOUIType:
                elements.wps = true
            case 255 where len >= 1 && slice[0] == extHECapabilities:
                elements.heCapabilities = true
            case 255 where len >= 1 && slice[0] == extEHTCapabilities:
                elements.ehtCapabilities = true
            default:
                break
            }
            i = valueEnd
        }
        return elements
    }

    public static func frequencyToChannel(_ freq: UInt16) -> UInt8? {
        switch freq {
        case 2412...2472: UInt8((freq - 2407) / 5)
        case 2484: 14
        case 5000...5895: UInt8((freq - 5000) / 5)
        case 5955...7115: UInt8((freq - 5950) / 5)
        default: nil
        }
    }

    public static func channelToFrequency(_ channel: UInt8, heardOn: UInt16? = nil) -> UInt16 {
        let sixGHz = (heardOn ?? 0) >= 5925
        let ch = UInt16(channel)
        if sixGHz { return 5950 + 5 * ch }
        if channel == 14 { return 2484 }
        if (1...13).contains(channel) { return 2407 + 5 * ch }
        return 5000 + 5 * ch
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

public enum IEEE80211Security {
    private static let pskAKMs: Set<UInt8> = [2, 4, 6]
    private static let enterpriseAKMs: Set<UInt8> = [1, 3, 5]
    private static let saeAKMs: Set<UInt8> = [8, 9, 24, 25]
    private static let suiteBAKMs: Set<UInt8> = [11, 12]
    private static let oweAKM: UInt8 = 18

    public static func parseSuites(_ bytes: [UInt8]) -> WiFiCipherInfo? {
        guard bytes.count >= 2 else { return nil }
        let version = UInt16(bytes[0]) | (UInt16(bytes[1]) << 8)
        var i = 2

        guard i + 4 <= bytes.count else {
            return WiFiCipherInfo(version: version)
        }
        let group = Array(bytes[i..<(i + 4)])
        i += 4

        var pairwise: [[UInt8]] = []
        guard readSuiteList(bytes, index: &i, into: &pairwise) else {
            return WiFiCipherInfo(version: version, group: group)
        }

        var akm: [[UInt8]] = []
        guard readSuiteList(bytes, index: &i, into: &akm) else {
            return WiFiCipherInfo(version: version, group: group, pairwise: pairwise)
        }

        let capabilities: UInt16? = (i + 2 <= bytes.count)
            ? (UInt16(bytes[i]) | (UInt16(bytes[i + 1]) << 8))
            : nil

        return WiFiCipherInfo(
            version: version,
            group: group,
            pairwise: pairwise,
            akm: akm,
            capabilities: capabilities
        )
    }

    private static func readSuiteList(_ bytes: [UInt8], index i: inout Int, into list: inout [[UInt8]]) -> Bool {
        guard i + 2 <= bytes.count else { return false }
        let count = Int(UInt16(bytes[i]) | (UInt16(bytes[i + 1]) << 8))
        i += 2
        guard i + count * 4 <= bytes.count else { return false }
        for _ in 0..<count {
            list.append(Array(bytes[i..<(i + 4)]))
            i += 4
        }
        return true
    }

    public static func cipherName(_ suite: [UInt8]) -> String {
        guard suite.count >= 4 else { return "unknown" }
        switch suite[3] {
        case 1: return "WEP-40"
        case 2: return "TKIP"
        case 4: return "CCMP-128"
        case 5: return "WEP-104"
        case 6: return "BIP-CMAC-128"
        case 8: return "GCMP-128"
        case 9: return "GCMP-256"
        case 10: return "CCMP-256"
        case 11: return "BIP-GMAC-128"
        case 12: return "BIP-GMAC-256"
        case 13: return "BIP-CMAC-256"
        case let t: return "suite \(t)"
        }
    }

    public static func akmName(_ suite: [UInt8]) -> String {
        guard suite.count >= 4 else { return "unknown" }
        switch suite[3] {
        case 1: return "802.1X"
        case 2: return "PSK"
        case 3: return "FT-802.1X"
        case 4: return "FT-PSK"
        case 5: return "802.1X-SHA256"
        case 6: return "PSK-SHA256"
        case 8: return "SAE"
        case 9: return "FT-SAE"
        case 11: return "802.1X-Suite-B"
        case 12: return "802.1X-Suite-B-192"
        case 18: return "OWE"
        case 24: return "SAE-EXT-KEY"
        case 25: return "FT-SAE-EXT-KEY"
        case let t: return "AKM \(t)"
        }
    }

    public static func summary(privacy: Bool, rsn: WiFiCipherInfo?, wpa: WiFiCipherInfo?) -> String {
        if rsn == nil && wpa == nil {
            return privacy ? "WEP" : "Open"
        }

        let rsnAKMs: [UInt8] = rsn?.akm.compactMap { $0.count >= 4 ? $0[3] : nil } ?? []
        let allAKMs: [UInt8] = [rsn, wpa]
            .compactMap { $0 }
            .flatMap { $0.akm.compactMap { $0.count >= 4 ? $0[3] : nil } }

        var ciphers: [String] = []
        for info in [wpa, rsn].compactMap({ $0 }) {
            for suite in info.pairwise {
                let name = cipherName(suite)
                if !ciphers.contains(name) {
                    ciphers.append(name)
                }
            }
        }
        let cipherText = ciphers.isEmpty ? "" : " (\(ciphers.joined(separator: "+")))"

        if rsnAKMs.contains(oweAKM) && rsnAKMs.count == 1 {
            return "OWE (Enhanced Open)\(cipherText)"
        }

        var generations: [String] = []
        if wpa != nil {
            generations.append("WPA")
        }
        if rsn != nil && (rsnAKMs.contains(where: pskAKMs.contains) || rsnAKMs.contains(where: enterpriseAKMs.contains) || rsnAKMs.isEmpty) {
            generations.append("WPA2")
        }
        if rsnAKMs.contains(where: saeAKMs.contains) || rsnAKMs.contains(where: suiteBAKMs.contains) {
            generations.append("WPA3")
        }

        let kind: String
        if allAKMs.contains(where: enterpriseAKMs.contains) || allAKMs.contains(where: suiteBAKMs.contains) {
            kind = "-Enterprise"
        } else if allAKMs.contains(where: pskAKMs.contains) || allAKMs.contains(where: saeAKMs.contains) {
            kind = "-Personal"
        } else {
            kind = ""
        }

        return "\(generations.joined(separator: "/"))\(kind)\(cipherText)"
    }
}
