import Darwin
import Foundation

/// Zero-latency offline IP / ASN / network owner classifier for macOS observability.
/// Precompiles all IPv4 & IPv6 CIDR tables once at startup into flat bitwise-mask arrays
/// so per-flow classification performs a single parse + branchless integer mask loop with
/// zero heap allocations and zero background network requests.
public enum IPIntelligenceClassifier {
    private struct IPv4Prefix: Sendable {
        let network: UInt32
        let mask: UInt32
        let info: IPIntelligence
    }

    private struct IPv6Prefix: Sendable {
        let high: UInt64
        let low: UInt64
        let maskHigh: UInt64
        let maskLow: UInt64
        let info: IPIntelligence
    }

    private static let rawPrefixes: [(cidr: String, info: IPIntelligence)] = [
        // Local & Private
        ("127.0.0.0/8", IPIntelligence(organization: "Loopback (This Mac)", category: "Local")),
        ("::1/128", IPIntelligence(organization: "Loopback (This Mac)", category: "Local")),
        ("10.0.0.0/8", IPIntelligence(organization: "Private LAN (RFC 1918)", category: "LAN")),
        ("172.16.0.0/12", IPIntelligence(organization: "Private LAN (RFC 1918)", category: "LAN")),
        ("192.168.0.0/16", IPIntelligence(organization: "Private LAN (RFC 1918)", category: "LAN")),
        ("169.254.0.0/16", IPIntelligence(organization: "Link-Local", category: "LAN")),
        ("100.64.0.0/10", IPIntelligence(organization: "CGNAT / Tailscale Overlay", category: "VPN / Mesh")),
        ("fe80::/10", IPIntelligence(organization: "IPv6 Link-Local", category: "LAN")),
        ("fc00::/7", IPIntelligence(organization: "IPv6 Unique Local", category: "LAN")),

        // Major Cloud, CDN & Platform Autonomous Systems
        ("17.0.0.0/8", IPIntelligence(organization: "Apple Inc.", asn: "AS714", countryCode: "US", category: "Platform")),
        ("1.1.1.0/24", IPIntelligence(organization: "Cloudflare DNS", asn: "AS13335", countryCode: "US", category: "DNS / CDN")),
        ("1.0.0.0/24", IPIntelligence(organization: "Cloudflare DNS", asn: "AS13335", countryCode: "US", category: "DNS / CDN")),
        ("104.16.0.0/12", IPIntelligence(organization: "Cloudflare", asn: "AS13335", countryCode: "US", category: "CDN")),
        ("172.64.0.0/13", IPIntelligence(organization: "Cloudflare", asn: "AS13335", countryCode: "US", category: "CDN")),
        ("162.158.0.0/15", IPIntelligence(organization: "Cloudflare", asn: "AS13335", countryCode: "US", category: "CDN")),
        ("8.8.8.0/24", IPIntelligence(organization: "Google Public DNS", asn: "AS15169", countryCode: "US", category: "DNS")),
        ("8.8.4.0/24", IPIntelligence(organization: "Google Public DNS", asn: "AS15169", countryCode: "US", category: "DNS")),
        ("142.250.0.0/15", IPIntelligence(organization: "Google LLC", asn: "AS15169", countryCode: "US", category: "Cloud / Platform")),
        ("172.217.0.0/16", IPIntelligence(organization: "Google LLC", asn: "AS15169", countryCode: "US", category: "Cloud / Platform")),
        ("216.58.192.0/19", IPIntelligence(organization: "Google LLC", asn: "AS15169", countryCode: "US", category: "Cloud / Platform")),
        ("34.0.0.0/9", IPIntelligence(organization: "Google Cloud", asn: "AS396982", countryCode: "US", category: "Cloud")),
        ("35.184.0.0/13", IPIntelligence(organization: "Google Cloud", asn: "AS396982", countryCode: "US", category: "Cloud")),
        ("140.82.112.0/20", IPIntelligence(organization: "GitHub / Microsoft", asn: "AS36459", countryCode: "US", category: "Developer")),
        ("185.199.108.0/22", IPIntelligence(organization: "GitHub Pages / Fastly", asn: "AS54113", countryCode: "US", category: "CDN")),
        ("151.101.0.0/16", IPIntelligence(organization: "Fastly CDN", asn: "AS54113", countryCode: "US", category: "CDN")),
        ("23.32.0.0/11", IPIntelligence(organization: "Akamai Technologies", asn: "AS20940", countryCode: "US", category: "CDN")),
        ("104.64.0.0/10", IPIntelligence(organization: "Akamai Technologies", asn: "AS20940", countryCode: "US", category: "CDN")),
        ("13.32.0.0/15", IPIntelligence(organization: "Amazon CloudFront", asn: "AS16509", countryCode: "US", category: "CDN")),
        ("52.0.0.0/11", IPIntelligence(organization: "Amazon AWS", asn: "AS16509", countryCode: "US", category: "Cloud")),
        ("54.64.0.0/11", IPIntelligence(organization: "Amazon AWS", asn: "AS16509", countryCode: "US", category: "Cloud")),
        ("3.0.0.0/9", IPIntelligence(organization: "Amazon AWS", asn: "AS16509", countryCode: "US", category: "Cloud")),
        ("20.0.0.0/10", IPIntelligence(organization: "Microsoft Azure", asn: "AS8075", countryCode: "US", category: "Cloud")),
        ("40.64.0.0/10", IPIntelligence(organization: "Microsoft Azure", asn: "AS8075", countryCode: "US", category: "Cloud")),
        ("157.240.0.0/16", IPIntelligence(organization: "Meta Platforms", asn: "AS32934", countryCode: "US", category: "Platform")),
        ("9.9.9.0/24", IPIntelligence(organization: "Quad9 DNS", asn: "AS19281", countryCode: "CH", category: "DNS"))
    ]

    private static let compiledV4: [IPv4Prefix] = {
        var out: [IPv4Prefix] = []
        out.reserveCapacity(rawPrefixes.count)
        for entry in rawPrefixes {
            let parts = entry.cidr.split(separator: "/")
            guard parts.count == 2,
                  let prefixLen = Int(parts[1]),
                  (0...32).contains(prefixLen),
                  let addr = FirewallRuleEngine.parseIPv4Fast(String(parts[0])) else {
                continue
            }
            let mask: UInt32 = prefixLen == 0 ? 0 : (~UInt32(0) << (32 - prefixLen))
            out.append(IPv4Prefix(network: addr & mask, mask: mask, info: entry.info))
        }
        return out
    }()

    private static let compiledV6: [IPv6Prefix] = {
        var out: [IPv6Prefix] = []
        for entry in rawPrefixes where entry.cidr.contains(":") {
            let parts = entry.cidr.split(separator: "/")
            guard parts.count == 2,
                  let prefixLen = Int(parts[1]),
                  (0...128).contains(prefixLen),
                  let (hi, lo) = FirewallRuleEngine.parseIPv6Fast(String(parts[0])) else {
                continue
            }
            let (mHi, mLo) = FirewallRuleEngine.ipv6PrefixMask(prefixLen)
            out.append(IPv6Prefix(high: hi & mHi, low: lo & mLo, maskHigh: mHi, maskLow: mLo, info: entry.info))
        }
        return out
    }()

    private static let appleFallback = IPIntelligence(organization: "Apple Services", asn: "AS714", countryCode: "US", category: "Platform")
    private static let awsFallback = IPIntelligence(organization: "Amazon AWS", asn: "AS16509", category: "Cloud")
    private static let googleFallback = IPIntelligence(organization: "Google LLC", asn: "AS15169", category: "Cloud")
    private static let externalFallback = IPIntelligence(organization: "External Network", category: "External")

    public static func classify(ip: String, domain: String? = nil) -> IPIntelligence {
        classify(ip: ip, domain: domain, useFullOfflineDatabase: false)
    }

    /// Full-internet offline classification backed by `OfflineASNDatabase` (~462k BGP IPv4 ranges).
    /// Used by `Ice.app` so every external IP receives exact ASN, org, and country code without
    /// increasing the System Extension's ~20 MB memory footprint.
    public static func classifyFull(ip: String, domain: String? = nil) -> IPIntelligence {
        classify(ip: ip, domain: domain, useFullOfflineDatabase: true)
    }

    /// Whether the address is in Apple's own network. What Apple rents from others isn't.
    static func isApple(_ ip: String) -> Bool { classifyFull(ip: ip).asn == "AS714" }

    private static func classify(ip: String, domain: String?, useFullOfflineDatabase: Bool) -> IPIntelligence {
        if let v4 = FirewallRuleEngine.parseIPv4Fast(ip) {
            for prefix in compiledV4 where (v4 & prefix.mask) == prefix.network {
                return prefix.info
            }
            if useFullOfflineDatabase, let full = OfflineASNDatabase.shared.lookup(ipv4: v4) {
                return full
            }
        } else if let (hi, lo) = FirewallRuleEngine.parseIPv6Fast(ip) {
            for prefix in compiledV6 where (hi & prefix.maskHigh) == prefix.high && (lo & prefix.maskLow) == prefix.low {
                return prefix.info
            }
            if useFullOfflineDatabase, let fullV6 = OfflineASNDatabase.shared.lookup(ipv6High: hi, low: lo) {
                return fullV6
            }
        }

        if let domain, !domain.isEmpty {
            let lower = domain.lowercased()
            if lower.hasSuffix(".apple.com") || lower.hasSuffix(".icloud.com") || lower == "apple.com" {
                return appleFallback
            }
            if lower.hasSuffix(".amazonaws.com") {
                return awsFallback
            }
            if lower.hasSuffix(".googleapis.com") || lower.hasSuffix(".googleusercontent.com") {
                return googleFallback
            }
        }
        return externalFallback
    }
}
