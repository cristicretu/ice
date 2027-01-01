import Foundation

public struct EncryptedDNSMatch: Hashable, Sendable {
    public let protocolLabel: String
    public let provider: String
    public let reason: String

    public init(protocolLabel: String, provider: String, reason: String) {
        self.protocolLabel = protocolLabel
        self.provider = provider
        self.reason = reason
    }
}

/// Detects applications bypassing the macOS system DNS resolver via DNS-over-HTTPS (DoH),
/// DNS-over-TLS (DoT), or DNS-over-QUIC (DoQ).
/// Exempts macOS's own `mDNSResponder` so system-configured encrypted DNS never generates noise.
public enum EncryptedDNSDetector {
    private static let systemDNSProcesses: Set<String> = [
        "mdnsresponder",
        "com.apple.mdnsresponder",
        "mdnsresponderhelper"
    ]

    private static let knownDoHDomains: [String: String] = [
        "dns.google": "Google Public DoH",
        "dns.google.com": "Google Public DoH",
        "cloudflare-dns.com": "Cloudflare DoH",
        "mozilla.cloudflare-dns.com": "Cloudflare Firefox DoH",
        "chrome.cloudflare-dns.com": "Cloudflare Chrome DoH",
        "security.cloudflare-dns.com": "Cloudflare Security DoH",
        "family.cloudflare-dns.com": "Cloudflare Family DoH",
        "one.one.one.one": "Cloudflare DoH",
        "dns.quad9.net": "Quad9 DoH",
        "dns9.quad9.net": "Quad9 DoH",
        "dns10.quad9.net": "Quad9 DoH",
        "dns11.quad9.net": "Quad9 DoH",
        "doh.opendns.com": "OpenDNS DoH",
        "doh.umbrella.com": "Cisco Umbrella DoH",
        "dns.nextdns.io": "NextDNS DoH",
        "dns.adguard-dns.com": "AdGuard DoH",
        "dns.adguard.com": "AdGuard DoH",
        "doh.mullvad.net": "Mullvad DoH",
        "dns.mullvad.net": "Mullvad DoH",
        "doh.cleanbrowsing.org": "CleanBrowsing DoH",
        "dns.controld.com": "Control D DoH",
        "freedns.controld.com": "Control D DoH",
        "doh.dns.sb": "DNS.SB DoH",
        "dns.alidns.com": "AliDNS DoH",
        "doh.pub": "DNSPod DoH"
    ]

    private static let knownDoHIPs: [String: String] = [
        "1.1.1.1": "Cloudflare DoH",
        "1.0.0.1": "Cloudflare DoH",
        "8.8.8.8": "Google Public DoH",
        "8.8.4.4": "Google Public DoH",
        "9.9.9.9": "Quad9 DoH",
        "149.112.112.112": "Quad9 DoH",
        "208.67.222.222": "OpenDNS DoH",
        "208.67.220.220": "OpenDNS DoH",
        "94.140.14.14": "AdGuard DoH",
        "94.140.15.15": "AdGuard DoH",
        "2606:4700:4700::1111": "Cloudflare DoH",
        "2606:4700:4700::1001": "Cloudflare DoH",
        "2001:4860:4860::8888": "Google Public DoH",
        "2001:4860:4860::8844": "Google Public DoH",
        "2620:fe::fe": "Quad9 DoH",
        "2620:fe::9": "Quad9 DoH"
    ]

    public static func detect(flow: NetworkFlow) -> EncryptedDNSMatch? {
        guard flow.direction == .outbound else { return nil }

        // Exempt macOS's own system resolver daemon
        let procNameLower = flow.process.name.lowercased()
        let bundleLower = flow.process.bundleIdentifier?.lowercased() ?? ""
        if systemDNSProcesses.contains(procNameLower) || systemDNSProcesses.contains(bundleLower) {
            return nil
        }

        // 1. DNS-over-TLS (TCP/853) or DNS-over-QUIC (UDP/853)
        if flow.remotePort == 853 {
            let proto = flow.transportProtocol == .udp ? "DoQ" : "DoT"
            let host = flow.displayDestination
            let provider = matchDomainProvider(host) ?? knownDoHIPs[flow.remoteHost] ?? host
            return EncryptedDNSMatch(
                protocolLabel: proto,
                provider: provider,
                reason: "Direct \(proto) connection on port 853 to \(host), bypassing macOS system DNS."
            )
        }

        // 2. Decrypted or plaintext RFC 8484 HTTP DoH (/dns-query or application/dns-message)
        for ex in flow.httpExchanges {
            let pathLower = ex.path.lowercased()
            let reqCT = ex.requestContentType?.lowercased() ?? ""
            let respCT = ex.responseContentType?.lowercased() ?? ""
            let accept = ex.requestHeaders.first { $0.name.caseInsensitiveCompare("accept") == .orderedSame }?.value.lowercased() ?? ""
            if pathLower == "/dns-query"
                || pathLower.hasPrefix("/dns-query?")
                || reqCT.contains("application/dns-message")
                || respCT.contains("application/dns-message")
                || accept.contains("application/dns-message") {
                let host = ex.host ?? flow.displayDestination
                let provider = matchDomainProvider(host) ?? knownDoHIPs[flow.remoteHost] ?? host
                return EncryptedDNSMatch(
                    protocolLabel: "DoH",
                    provider: provider,
                    reason: "RFC 8484 DNS-over-HTTPS request (\(ex.method) \(ex.path)) to \(host)."
                )
            }
        }

        // 3. Known DoH domain or direct DoH resolver IP on HTTPS/QUIC port 443
        if flow.remotePort == 443 {
            if let domain = AnomalyDetector.effectiveDomain(for: flow),
               let provider = matchDomainProvider(domain) {
                return EncryptedDNSMatch(
                    protocolLabel: "DoH",
                    provider: provider,
                    reason: "Encrypted DNS endpoint \(domain) contacted directly over port 443, bypassing system DNS visibility."
                )
            }

            // Direct IP connection to a well-known DNS resolver on port 443 (with no non-DoH SNI)
            if let provider = knownDoHIPs[flow.remoteHost] {
                let sni = flow.tlsInfo?.sni?.lowercased()
                if sni == nil || matchDomainProvider(sni!) != nil || sni == flow.remoteHost {
                    return EncryptedDNSMatch(
                        protocolLabel: "DoH",
                        provider: provider,
                        reason: "Direct HTTPS/QUIC connection to public DNS resolver \(flow.remoteHost):443 (\(provider))."
                    )
                }
            }
        }

        return nil
    }

    private static func matchDomainProvider(_ rawDomain: String) -> String? {
        var host = rawDomain.lowercased()
        while host.hasSuffix(".") { host.removeLast() }
        if let exact = knownDoHDomains[host] {
            return exact
        }
        // Match customer-prefixed subdomains like `<id>.dns.nextdns.io` or `<id>.freedns.controld.com`
        var remainder = host[...]
        while let dot = remainder.firstIndex(of: ".") {
            let next = remainder[remainder.index(after: dot)...]
            if let match = knownDoHDomains[String(next)] {
                return match
            }
            remainder = next
        }
        return nil
    }
}
