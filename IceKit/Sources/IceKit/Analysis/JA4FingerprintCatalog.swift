import Foundation

public struct JA4Match: Hashable, Sendable {
    public enum Category: String, Hashable, Sendable {
        case malwareOrC2
        case offensiveScanner
        case automationClient
        case browserOrOS
    }

    public let fingerprint: String
    public let label: String
    public let category: Category
    public let severity: AnomalySeverity
    public let detail: String

    public init(fingerprint: String, label: String, category: Category, severity: AnomalySeverity, detail: String) {
        self.fingerprint = fingerprint
        self.label = label
        self.category = category
        self.severity = severity
        self.detail = detail
    }
}

/// Offline JA4 TLS ClientHello fingerprint catalog & structural classifier.
/// Matches known C2 frameworks, offensive scanners, and automation stacks in O(1) without
/// any network lookups, and detects suspicious minimal/non-standard TLS stacks used by malware.
public enum JA4FingerprintCatalog {
    /// Known exact JA4 fingerprints (FoxIO JA4+ / public threat-intel corpus).
    private static let exactCatalog: [String: (label: String, category: JA4Match.Category, detail: String)] = [
        // Known Malware / C2 Frameworks & Offensive Tooling
        "t13d190900_9dc949149365_97f8aa674fd9": ("Sliver C2 (Go TLS)", .malwareOrC2, "Matches public Sliver C2 Go TLS implant JA4 signature."),
        "t12d190800_d83cc789557e_16bbda4055b2": ("Cobalt Strike Beacon", .malwareOrC2, "Matches known Cobalt Strike Beacon TLS ClientHello JA4."),
        "t12d131100_f57a46bbacb6_e5627efa2ab1": ("Metasploit / Meterpreter", .malwareOrC2, "Matches Metasploit reverse_https TLS ClientHello JA4."),
        "t12d170700_5b57614c22b0_3b5074b1b5d0": ("AsyncRAT / .NET Implant", .malwareOrC2, "Matches AsyncRAT TLS ClientHello JA4 signature."),
        "t12d201200_2b729b4bf6f3_9e2b98c3f184": ("IcedID / BokBot", .malwareOrC2, "Matches IcedID malware loader JA4 fingerprint."),
        "t12d150900_8daaf6152771_b0da82dd1658": ("QakBot / QBot", .malwareOrC2, "Matches QakBot C2 TLS JA4 fingerprint."),
        "t13d1516h2_8daaf6152771_02713d6af862": ("Nuclei / Go Scanner", .offensiveScanner, "Matches ProjectDiscovery Nuclei / Go security scanner JA4."),
        "t13d1516h2_8daaf6152771_b186095e22b6": ("Python Requests / urllib3", .automationClient, "Programmatic Python TLS stack."),
        "t13d1715h2_5b57614c22b0_3d5424432f57": ("curl (OpenSSL/LibreSSL)", .automationClient, "Command-line curl TLS stack."),
        "t13d2013h2_a09f3c656075_e0fce182f1ce": ("Apple URLSession / CFNetwork", .browserOrOS, "Native macOS SecureTransport / Network.framework stack.")
    ]

    public static func classify(ja4: String?, customBlockedJA4s: Set<String> = []) -> JA4Match? {
        guard let raw = ja4?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !raw.isEmpty else {
            return nil
        }

        if customBlockedJA4s.contains(raw) {
            return JA4Match(
                fingerprint: raw,
                label: "Custom Watchlisted JA4",
                category: .malwareOrC2,
                severity: .critical,
                detail: "Matched user-watchlisted JA4 fingerprint \(raw)."
            )
        }

        if let hit = exactCatalog[raw] {
            let sev: AnomalySeverity = switch hit.category {
            case .malwareOrC2: .critical
            case .offensiveScanner: .warning
            case .automationClient, .browserOrOS: .info
            }
            return JA4Match(
                fingerprint: raw,
                label: hit.label,
                category: hit.category,
                severity: sev,
                detail: hit.detail
            )
        }

        // Structural JA4 anomaly heuristic:
        // JA4_a format: <proto:1><ver:2><sni:1><ciphers:2><exts:2><alpn:2>
        // Example: "t10i030100_..." (TLS 1.0, IP-only SNI 'i', <=4 ciphers, no ALPN) -> legacy/custom implant stack
        let parts = raw.split(separator: "_")
        guard let a = parts.first, a.count == 10 else { return nil }
        let chars = Array(a)
        let ver = String(chars[1...2])
        let sniFlag = chars[3]
        let cipherCount = Int(String(chars[4...5])) ?? 99
        let extCount = Int(String(chars[6...7])) ?? 99

        if ver == "10" || ver == "11" {
            return JA4Match(
                fingerprint: raw,
                label: "Deprecated TLS 1.\(ver == "10" ? "0" : "1") Stack",
                category: .offensiveScanner,
                severity: .warning,
                detail: "Outbound ClientHello negotiated obsolete TLS 1.\(ver == "10" ? "0" : "1") (JA4 \(raw))."
            )
        }

        if sniFlag == "i" && cipherCount <= 4 && extCount <= 3 {
            return JA4Match(
                fingerprint: raw,
                label: "Minimal Raw-IP TLS Implant",
                category: .offensiveScanner,
                severity: .warning,
                detail: "Bare-bones TLS ClientHello without SNI (\(cipherCount) ciphers, \(extCount) extensions, JA4 \(raw)), characteristic of custom implants or raw sockets."
            )
        }

        return nil
    }
}
