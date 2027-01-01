import Foundation
import Synchronization

public struct DNSTunnelFinding: Hashable, Sendable {
    public enum Kind: String, Hashable, Sendable {
        case tunneling
        case dga
    }

    public let kind: Kind
    public let severity: AnomalySeverity
    public let domain: String
    public let entropy: Double
    public let detail: String

    public init(kind: Kind, severity: AnomalySeverity, domain: String, entropy: Double, detail: String) {
        self.kind = kind
        self.severity = severity
        self.domain = domain
        self.entropy = entropy
        self.detail = detail
    }
}

/// Pure-Swift sub-microsecond DNS Tunneling, Data Exfiltration, and Domain Generation Algorithm (DGA) detector.
/// Uses stack-allocated Shannon entropy histograms, label-length / encoding analysis, and a strict
/// benign-CDN / infrastructure allowlist to avoid false positives on normal macOS traffic.
public enum DNSTunnelDetector {
    /// Infrastructure, CDN, reverse-DNS, and cloud suffixes that legitimately use long/random hostnames.
    private static let benignSuffixes: Set<Substring> = [
        "in-addr.arpa", "ip6.arpa", "local", "lan", "home.arpa",
        "apple.com", "icloud.com", "aaplimg.com", "apple-dns.net", "mzstatic.com", "cdn-apple.com", "icloud-content.com",
        "googleapis.com", "googleusercontent.com", "googlevideo.com", "1e100.net", "gstatic.com", "google.com", "gvt1.com", "gvt2.com",
        "amazonaws.com", "cloudfront.net", "awsstatic.com", "aws.dev",
        "akadns.net", "akamaiedge.net", "akamaitechnologies.com", "akamai.net", "edgesuite.net", "edgekey.net", "akamaized.net",
        "cloudflare.net", "cloudflare.com", "cloudflare-dns.com", "workers.dev", "pages.dev",
        "fastly.net", "fastlylb.net",
        "azureedge.net", "trafficmanager.net", "windows.net", "microsoft.com", "office.com", "office365.com", "msedge.net", "live.com",
        "github.com", "githubusercontent.com", "githubassets.com",
        "tailscale.com", "tailscale.io", "ts.net",
        "whatsapp.net", "fbcdn.net", "facebook.com", "cdninstagram.com",
        "netflix.com", "nflxvideo.net", "spotify.com", "scdn.co",
        "sentry.io", "datadoghq.com", "stripe.com", "slack.com", "discord.gg", "discordapp.com",
        "digicert.com", "letsencrypt.org", "verisign.com", "sectigo.com"
    ]

    public static func analyze(domain rawDomain: String, queryType: String? = nil) -> DNSTunnelFinding? {
        var domain = rawDomain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        while domain.hasSuffix(".") { domain.removeLast() }
        guard !domain.isEmpty, domain.contains(".") else { return nil }
        guard !AnomalyDetector.isIPLiteral(domain) else { return nil }
        if isBenignInfrastructureDomain(domain) { return nil }

        let labels = domain.split(separator: ".")
        guard labels.count >= 2 else { return nil }

        // Skip standard DNS service discovery / DKIM / DMARC / SRV prefixes (`_tcp`, `_domainkey`, etc.)
        if labels.contains(where: { $0.hasPrefix("_") || $0.hasPrefix("xn--") }) {
            return nil
        }

        let baseDomain = "\(labels[labels.count - 2]).\(labels[labels.count - 1])"
        let sld = labels[labels.count - 2]

        // 1. Subdomain DNS Tunneling / Exfiltration heuristics (when >= 3 labels exist)
        if labels.count >= 3 {
            let subLabels = labels.dropLast(2)
            let longestSub = subLabels.max(by: { $0.count < $1.count }) ?? subLabels[0]
            let combinedSub = subLabels.joined(separator: "")
            let maxLabelEntropy = shannonEntropy(longestSub)
            let combinedEntropy = shannonEntropy(combinedSub)

            let isTunnelRecordType = queryType == "TXT" || queryType == "NULL" || queryType == "CNAME" || queryType == "MX"

            // A: Very long FQDN with encoded subdomain chunks (e.g. iodine / dnscat2 / exfil chunks)
            if domain.count >= 80 && combinedSub.count >= 52 && combinedEntropy >= 3.6 {
                return DNSTunnelFinding(
                    kind: .tunneling,
                    severity: .critical,
                    domain: domain,
                    entropy: combinedEntropy,
                    detail: String(
                        format: "Oversized high-entropy DNS query (%d chars, H=%.2f bits/char) under %@, characteristic of DNS tunneling or data exfiltration.",
                        domain.count, combinedEntropy, baseDomain
                    )
                )
            }

            // B: Long encoded single label (hex/base32/base64 payload)
            if longestSub.count >= 32 && (maxLabelEntropy >= 3.85 || isHexOrBase32Blob(longestSub)) {
                return DNSTunnelFinding(
                    kind: .tunneling,
                    severity: .warning,
                    domain: domain,
                    entropy: maxLabelEntropy,
                    detail: String(
                        format: "Encoded %d-char subdomain label (H=%.2f bits/char) under %@.",
                        longestSub.count, maxLabelEntropy, baseDomain
                    )
                )
            }

            // C: Suspicious TXT / NULL / CNAME query with high-entropy payload label
            if isTunnelRecordType && longestSub.count >= 24 && (maxLabelEntropy >= 3.65 || isHexOrBase32Blob(longestSub)) {
                return DNSTunnelFinding(
                    kind: .tunneling,
                    severity: .warning,
                    domain: domain,
                    entropy: maxLabelEntropy,
                    detail: String(
                        format: "High-entropy %@ query (%d-char label, H=%.2f) under %@, a common DNS C2/tunneling channel.",
                        queryType ?? "DNS", longestSub.count, maxLabelEntropy, baseDomain
                    )
                )
            }
        }

        // 2. Domain Generation Algorithm (DGA) heuristic on the registrable SLD
        if sld.count >= 14 && !sld.contains("-") {
            let entropy = shannonEntropy(sld)
            let stats = characterStats(sld)
            let vowelRatio = Double(stats.vowels) / Double(max(1, stats.letters))
            let digitRatio = Double(stats.digits) / Double(max(1, sld.count))

            let looksDGA = (entropy >= 3.7 && (vowelRatio < 0.14 || stats.maxConsonantRun >= 6))
                || (entropy >= 3.8 && digitRatio >= 0.28 && stats.letters >= 6)
            if looksDGA {
                return DNSTunnelFinding(
                    kind: .dga,
                    severity: .warning,
                    domain: domain,
                    entropy: entropy,
                    detail: String(
                        format: "Algorithmic-looking domain '%@' (len=%d, H=%.2f, vowels=%.0f%%, max consonants=%d).",
                        baseDomain, sld.count, entropy, vowelRatio * 100.0, stats.maxConsonantRun
                    )
                )
            }
        }

        return nil
    }

    public static func isBenignInfrastructureDomain(_ domain: String) -> Bool {
        var rem = domain[...]
        if benignSuffixes.contains(rem) { return true }
        while let dot = rem.firstIndex(of: ".") {
            let next = rem[rem.index(after: dot)...]
            if benignSuffixes.contains(next) {
                return true
            }
            rem = next
        }
        return false
    }

    /// Computes exact Shannon entropy in bits/char using a fixed 128-entry ASCII frequency table.
    public static func shannonEntropy<S: StringProtocol>(_ text: S) -> Double {
        let utf8 = text.utf8
        let total = utf8.count
        guard total > 1 else { return 0 }

        var counts = [Int](repeating: 0, count: 128)
        var nonASCII = 0
        for b in utf8 {
            if b < 128 {
                counts[Int(b)] += 1
            } else {
                nonASCII += 1
            }
        }

        let invTotal = 1.0 / Double(total)
        var entropy = 0.0
        for c in counts where c > 0 {
            let p = Double(c) * invTotal
            entropy -= p * log2(p)
        }
        if nonASCII > 0 {
            let p = Double(nonASCII) * invTotal
            entropy -= p * log2(p)
        }
        return entropy
    }

    private static func isHexOrBase32Blob(_ label: Substring) -> Bool {
        guard label.count >= 24 else { return false }
        var allHex = true
        var allBase32 = true
        var digitCount = 0
        var alphaCount = 0

        for b in label.utf8 {
            let isDigit = (b >= 0x30 && b <= 0x39)
            let isHexAlpha = (b >= 0x61 && b <= 0x66)
            let isBase32Alpha = (b >= 0x61 && b <= 0x7A)
            let isBase32Digit = (b >= 0x32 && b <= 0x37)

            if isDigit { digitCount += 1 }
            if isBase32Alpha { alphaCount += 1 }
            if !(isDigit || isHexAlpha) { allHex = false }
            if !(isBase32Alpha || isBase32Digit) { allBase32 = false }
        }
        if allHex && digitCount >= 4 && alphaCount >= 4 { return true }
        if allBase32 && digitCount >= 4 && alphaCount >= 12 && label.count >= 32 { return true }
        return false
    }

    private static func characterStats(_ label: Substring) -> (letters: Int, vowels: Int, digits: Int, maxConsonantRun: Int) {
        var letters = 0
        var vowels = 0
        var digits = 0
        var currentConsonants = 0
        var maxConsonants = 0

        for b in label.utf8 {
            if b >= 0x30 && b <= 0x39 {
                digits += 1
                currentConsonants = 0
            } else if b >= 0x61 && b <= 0x7A {
                letters += 1
                switch b {
                case 0x61, 0x65, 0x69, 0x6F, 0x75, 0x79: // a e i o u y
                    vowels += 1
                    currentConsonants = 0
                default:
                    currentConsonants += 1
                    if currentConsonants > maxConsonants { maxConsonants = currentConsonants }
                }
            } else {
                currentConsonants = 0
            }
        }
        return (letters, vowels, digits, maxConsonants)
    }
}

/// Thread-safe sliding-window tracker that flags high-cardinality unique subdomain bursts
/// (e.g. ≥ 25 distinct subdomains under one non-CDN base domain within 10 minutes).
public final class DNSTunnelTracker: Sendable {
    private struct Bucket: Sendable {
        var subdomains: Set<String> = []
        var windowStart: Date
    }

    private let state = Mutex(RecentTable<String, Bucket>(limit: 1_024))
    private let windowSeconds: TimeInterval
    private let uniqueThreshold: Int

    public init(windowSeconds: TimeInterval = 600, uniqueThreshold: Int = 25) {
        self.windowSeconds = windowSeconds
        self.uniqueThreshold = uniqueThreshold
    }

    public func record(appKey: String, domain rawDomain: String, at now: Date = Date()) -> DNSTunnelFinding? {
        var domain = rawDomain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        while domain.hasSuffix(".") { domain.removeLast() }
        guard !domain.isEmpty, !DNSTunnelDetector.isBenignInfrastructureDomain(domain) else { return nil }

        let labels = domain.split(separator: ".")
        guard labels.count >= 3 else { return nil }
        if labels.contains(where: { $0.hasPrefix("_") }) { return nil }

        let baseDomain = "\(labels[labels.count - 2]).\(labels[labels.count - 1])"
        let sub = labels.dropLast(2).joined(separator: ".")
        let entropy = DNSTunnelDetector.shannonEntropy(sub)
        // Only track moderately high-entropy subdomains so normal numbered API shards don't trigger
        guard sub.count >= 12 && entropy >= 3.3 else { return nil }

        let key = "\(appKey)|\(baseDomain)"
        let uniqueCount: Int = state.withLock { map in
            var bucket = map[key] ?? Bucket(windowStart: now)
            if now.timeIntervalSince(bucket.windowStart) > windowSeconds {
                bucket = Bucket(windowStart: now)
            }
            if bucket.subdomains.count < 500 {
                bucket.subdomains.insert(sub)
            }
            map[key] = bucket
            return bucket.subdomains.count
        }

        guard uniqueCount >= uniqueThreshold else { return nil }
        return DNSTunnelFinding(
            kind: .tunneling,
            severity: .critical,
            domain: domain,
            entropy: entropy,
            detail: "Observed \(uniqueCount) distinct high-entropy subdomains queried under \(baseDomain) within \(Int(windowSeconds / 60))m, a strong DNS tunneling/exfiltration signature."
        )
    }

    public func reset() {
        state.withLock { $0.removeAll() }
    }
}
