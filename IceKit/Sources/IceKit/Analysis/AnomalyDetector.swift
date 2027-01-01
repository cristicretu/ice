import Foundation

/// Evaluates flows against behavioral baselines and security heuristics to highlight unintended traffic.
public enum AnomalyDetector {
    private static let commonWebAndServicePorts: Set<UInt16> = [
        22, 53, 80, 123, 143, 443, 465, 587, 853, 993, 995,
        1900, 3000, 3478, 3479, 5000, 5222, 5223, 5228, 5351, 5353,
        8000, 8080, 8443, 41641
    ]

    private static let nonDNSInfrastructurePorts: Set<UInt16> = [
        53, 1900, 3478, 3479, 5351, 5353, 41641
    ]

    /// Found in what was said, which isn't always at hand any more.
    private static let kindsFromContents: Set<AnomalyKind> = [.cleartextHTTP, .sensitiveDataLeak, .encryptedDNSBypass]

    /// `leaks` is what ``SensitiveDataScanner`` found so far. Without it, everything said on the connection is looked through.
    public static func analyze(
        flow: NetworkFlow,
        knownDomainsForApp: Set<String>?,
        hasPriorDNS: Bool,
        dnsVisibilityAvailable: Bool = true,
        beacon: BeaconDetection? = nil,
        firewallPolicy: FirewallPolicy? = nil,
        trustedBinaryPins: [String: TrustedBinaryPin] = [:],
        dnsTunnelFinding: DNSTunnelFinding? = nil,
        alertOnVPNBypass: Bool = false,
        hasActiveVPNTunnel: Bool = false,
        mutedRuleKeys: Set<String> = [],
        leaks knownLeaks: [SensitiveDataFinding]? = nil
    ) -> [AnomalyFlag] {
        var flags: [AnomalyFlag] = []

        // 1. Binary Integrity Pinning & Code Signing Status
        let pin = flow.process.executablePath.isEmpty ? nil : trustedBinaryPins[flow.process.executablePath]
        let isVerifiedPinnedMatch: Bool
        if let pin, let currentSHA = flow.process.binarySHA256, !currentSHA.isEmpty {
            if currentSHA == pin.pinnedSHA256 {
                isVerifiedPinnedMatch = true
            } else {
                isVerifiedPinnedMatch = false
                flags.append(
                    AnomalyFlag(
                        kind: .binaryTampered,
                        severity: .critical,
                        title: "Pinned binary modified on disk",
                        detail: "\(flow.process.displayName) (\(flow.process.executablePath)) SHA-256 changed from \(pin.pinnedSHA256.prefix(12))… to \(currentSHA.prefix(12))…."
                    )
                )
            }
        } else {
            isVerifiedPinnedMatch = false
        }

        if !isVerifiedPinnedMatch {
            switch flow.process.codeSigning.status {
            case .unsigned:
                flags.append(
                    AnomalyFlag(
                        kind: .unsignedBinary,
                        severity: .critical,
                        title: "Unsigned binary",
                        detail: "\(flow.process.displayName) has no valid code signature."
                    )
                )
            case .adHoc:
                flags.append(
                    AnomalyFlag(
                        kind: .adHocSigned,
                        severity: .warning,
                        title: "Ad-hoc signed binary",
                        detail: "\(flow.process.displayName) is ad-hoc signed without a verified Apple or Developer ID identity."
                    )
                )
            case .apple, .developerID, .unknown:
                break
            }
        }

        let isExternal = !isPrivateOrLocalIP(flow.remoteHost)
        let hasTransferredBytes = flow.bytesOut > 0 || flow.bytesIn > 0
        let isDNSLookupFlow = flow.remotePort == 53 || flow.remotePort == 5353 || flow.dnsInfo != nil

        // 2. Direct IP connection with no DNS or TLS SNI
        if dnsVisibilityAvailable && isExternal && flow.direction == .outbound && !nonDNSInfrastructurePorts.contains(flow.remotePort) && (hasTransferredBytes || flow.state == .blocked) {
            let hasName = (flow.resolvedDomain?.isEmpty == false) || (flow.tlsInfo?.sni?.isEmpty == false)
            if !hasName && !hasPriorDNS && isIPLiteral(flow.remoteHost) {
                flags.append(
                    AnomalyFlag(
                        kind: .rawIPWithoutDNS,
                        severity: .warning,
                        title: "Direct IP without DNS",
                        detail: "Connected directly to \(flow.remoteHost):\(flow.remotePort) with no preceding DNS lookup or TLS SNI."
                    )
                )
            }
        }

        // 3. First-time domain for this app (only once app has an established baseline; exclude DNS resolver lookups)
        if !isDNSLookupFlow,
           let knownDomainsForApp,
           !knownDomainsForApp.isEmpty,
           let domain = effectiveDomain(for: flow),
           !knownDomainsForApp.contains(domain) {
            flags.append(
                AnomalyFlag(
                    kind: .firstTimeDomain,
                    severity: .info,
                    title: "New destination for app",
                    detail: "First observed connection from \(flow.process.displayName) to \(domain)."
                )
            )
        }

        // 4. Unencrypted HTTP over external network
        if isExternal && !flow.isDeepInspected {
            let hasPlaintextHTTP = flow.httpExchanges.contains { !$0.isDecrypted }
            if hasPlaintextHTTP || (flow.remotePort == 80 && flow.bytesOut > 0 && flow.tlsInfo == nil) {
                flags.append(
                    AnomalyFlag(
                        kind: .cleartextHTTP,
                        severity: .warning,
                        title: "Unencrypted HTTP",
                        detail: "Traffic to \(flow.displayDestination):\(flow.remotePort) is sent in cleartext without TLS."
                    )
                )
            }
        }

        // 5. High upload-to-download ratio (potential exfiltration signal)
        if isExternal && flow.bytesOut >= 100_000 {
            let downloadFloor = max(flow.bytesIn, 1)
            let ratio = Double(flow.bytesOut) / Double(downloadFloor)
            if ratio >= 5.0 {
                flags.append(
                    AnomalyFlag(
                        kind: .highUploadRatio,
                        severity: .warning,
                        title: "High upload ratio",
                        detail: String(
                            format: "Sent %@ vs %@ received (%.1f× outbound).",
                            Int64(clamping: flow.bytesOut).formatted(.byteCount(style: .file)),
                            Int64(clamping: flow.bytesIn).formatted(.byteCount(style: .file)),
                            ratio
                        )
                    )
                )
            }
        }

        // 6. Unusual external port (skip 0-byte unanswered probes and high ephemeral UDP peer ports such as P2P/WebRTC/DHT)
        let isEphemeralUDPPeerPort = flow.transportProtocol == .udp && flow.remotePort >= 1024
        if isExternal && flow.direction == .outbound && (hasTransferredBytes || flow.state == .blocked) && !isEphemeralUDPPeerPort && !commonWebAndServicePorts.contains(flow.remotePort) {
            flags.append(
                AnomalyFlag(
                    kind: .unusualPort,
                    severity: .info,
                    title: "Non-standard port \(flow.remotePort)",
                    detail: "Outbound \(flow.transportProtocol.label) traffic to non-standard port \(flow.remotePort)."
                )
            )
        }

        // 7. Periodic Beaconing detection (C2 / background telemetry heartbeat)
        if let beacon {
            flags.append(
                AnomalyFlag(
                    kind: .beaconing,
                    severity: .warning,
                    title: String(format: "Periodic beaconing (~%.0fs)", beacon.meanIntervalSeconds),
                    detail: String(
                        format: "%@ contacted %@ %d times at regular %.1fs intervals (%.1f%% jitter).",
                        flow.process.displayName,
                        flow.displayDestination,
                        beacon.sampleCount,
                        beacon.meanIntervalSeconds,
                        beacon.jitterRatio * 100.0
                    )
                )
            )
        }

        // 8. Threat Intelligence & Tracker matching
        if let domain = effectiveDomain(for: flow) {
            let customDomains = firewallPolicy?.customThreatDomains ?? []
            if let match = ThreatIntelCatalog.match(domain: domain, customDomains: customDomains) {
                let categoryAction = firewallPolicy?.threatCategoryActions[match.category] ?? .alertOnly
                if categoryAction != .off {
                    let isMalicious = match.category == .malicious
                    flags.append(
                        AnomalyFlag(
                            kind: isMalicious ? .knownMalicious : .knownTracker,
                            severity: isMalicious ? .critical : .warning,
                            title: isMalicious ? "Threat intelligence match" : match.category.displayName,
                            detail: "Matched \(match.matchedDomain) in \(match.category.displayName)."
                        )
                    )
                }
            }
        }

        // 9. Blocked / Firewall Rule match indicator
        if let ruleName = flow.blockedByRuleName, !flow.isSwitchedToHTTP2 {
            flags.append(
                AnomalyFlag(
                    kind: .firewallRuleMatch,
                    severity: flow.state == .blocked ? .warning : .info,
                    title: flow.state == .blocked ? "Blocked by Firewall" : "Matched Rule",
                    detail: "Matched rule: \(ruleName)."
                )
            )
        }

        // 10. Local Sensitive Data / Credential Leak detection on outbound HTTP/HTTPS payloads
        if isExternal && (!flow.httpExchanges.isEmpty || !flow.payloadChunks.isEmpty) {
            let leaks = knownLeaks ?? SensitiveDataScanner.scan(flow: flow)
            for leak in leaks {
                flags.append(
                    AnomalyFlag(
                        kind: .sensitiveDataLeak,
                        severity: .critical,
                        title: "Sensitive data outbound: \(leak.kind)",
                        detail: "Detected \(leak.kind) (\(leak.redactedPreview)) leaving to \(flow.displayDestination) in \(leak.location)."
                    )
                )
            }
        }

        // 11. Encrypted DNS (DoH / DoT / DoQ) System-Resolver Bypass detection
        if isExternal, let dohMatch = EncryptedDNSDetector.detect(flow: flow) {
            flags.append(
                AnomalyFlag(
                    kind: .encryptedDNSBypass,
                    severity: .warning,
                    title: "\(dohMatch.protocolLabel) bypass (\(dohMatch.provider))",
                    detail: dohMatch.reason
                )
            )
        }

        // 12. DNS Tunneling, Exfiltration & DGA (Entropy) detection
        let effectiveTunnelFinding: DNSTunnelFinding? = dnsTunnelFinding ?? {
            guard let domain = flow.dnsInfo?.queryName.isEmpty == false ? flow.dnsInfo?.queryName : effectiveDomain(for: flow) else {
                return nil
            }
            return DNSTunnelDetector.analyze(domain: domain, queryType: flow.dnsInfo?.queryType)
        }()
        if let finding = effectiveTunnelFinding {
            flags.append(
                AnomalyFlag(
                    kind: finding.kind == .tunneling ? .dnsTunneling : .suspiciousDGA,
                    severity: finding.severity,
                    title: finding.kind == .tunneling ? "Potential DNS tunneling" : "Suspicious algorithmic domain (DGA)",
                    detail: finding.detail
                )
            )
        }

        // 13. JA4 TLS Fingerprint Intelligence & Upstream Certificate Auditing
        if isExternal, let tls = flow.tlsInfo {
            if let ja4Match = JA4FingerprintCatalog.classify(ja4: tls.ja4Fingerprint),
               ja4Match.severity >= .warning {
                flags.append(
                    AnomalyFlag(
                        kind: .suspiciousJA4,
                        severity: ja4Match.severity,
                        title: "Suspicious TLS fingerprint: \(ja4Match.label)",
                        detail: ja4Match.detail
                    )
                )
            }
            if let cert = tls.upstreamCert {
                if cert.isSelfSigned {
                    flags.append(
                        AnomalyFlag(
                            kind: .suspiciousCertificate,
                            severity: .critical,
                            title: "Self-signed upstream certificate",
                            detail: "Server \(flow.displayDestination) presented a self-signed certificate (CN=\(cert.subjectCommonName ?? "unknown"), SHA-256 \(cert.sha256Fingerprint.prefix(12))…)."
                        )
                    )
                } else if cert.isExpired {
                    flags.append(
                        AnomalyFlag(
                            kind: .suspiciousCertificate,
                            severity: .critical,
                            title: "Expired upstream certificate",
                            detail: "Server \(flow.displayDestination) presented an expired/not-yet-valid certificate (CN=\(cert.subjectCommonName ?? "unknown"))."
                        )
                    )
                } else if let ageDays = cert.ageDays, ageDays <= 2 {
                    flags.append(
                        AnomalyFlag(
                            kind: .suspiciousCertificate,
                            severity: .info,
                            title: "Newly issued TLS certificate (\(ageDays)d old)",
                            detail: "Server \(flow.displayDestination) is using a certificate issued within the last \(ageDays) days by \(cert.issuerCommonName ?? "unknown CA")."
                        )
                    )
                }
            }
        }

        // 14. Dropper / Temp-Execution, macOS Quarantine & Freshly-Dropped Binary Forensics
        if isExternal && flow.direction == .outbound {
            let riskFindings = ExecutionRiskDetector.analyze(
                process: flow.process,
                flowStartedAt: flow.startedAt,
                isPinnedTrusted: isVerifiedPinnedMatch
            )
            for risk in riskFindings {
                flags.append(
                    AnomalyFlag(
                        kind: risk.kind,
                        severity: risk.severity,
                        title: risk.title,
                        detail: risk.detail
                    )
                )
            }
        }

        // 15. CNAME-Cloaked Tracker / Malware Detection
        let cnameHops: [String] = {
            if let chain = flow.dnsCnameChain, !chain.isEmpty { return chain }
            if let dns = flow.dnsInfo {
                return dns.answers.compactMap { $0.type == "CNAME" && !$0.value.isEmpty ? $0.value : nil }
            }
            return []
        }()
        if !cnameHops.isEmpty {
            let customDomains = firewallPolicy?.customThreatDomains ?? []
            let directMatch = effectiveDomain(for: flow).flatMap {
                ThreatIntelCatalog.match(domain: $0, customDomains: customDomains)
            }
            if directMatch == nil {
                for hop in cnameHops {
                    if let match = ThreatIntelCatalog.match(domain: hop, customDomains: customDomains) {
                        let catAction = firewallPolicy?.threatCategoryActions[match.category] ?? .alertOnly
                        if catAction != .off {
                            let isMalicious = match.category == .malicious
                            flags.append(
                                AnomalyFlag(
                                    kind: .cnameCloaking,
                                    severity: isMalicious ? .critical : .warning,
                                    title: "CNAME-cloaked \(match.category.displayName)",
                                    detail: "\(flow.displayDestination) silently CNAME-redirects to \(hop) (matched \(match.matchedDomain) in \(match.category.displayName))."
                                )
                            )
                            break
                        }
                    }
                }
            }
        }

        // 16. Opt-In VPN Split-Tunnel Bypass / Leak Detection
        if alertOnVPNBypass,
           hasActiveVPNTunnel,
           isExternal,
           flow.direction == .outbound,
           flow.isVPNInterface == false,
           let iface = flow.interfaceName,
           !Self.isVPNTransportDaemon(flow.process) {
            flags.append(
                AnomalyFlag(
                    kind: .vpnBypassLeak,
                    severity: .warning,
                    title: "Traffic bypassed active VPN (\(iface))",
                    detail: "\(flow.process.displayName) sent outbound traffic to \(flow.displayDestination) over physical interface \(iface) while a VPN tunnel is active."
                )
            )
        }

        // 17. Runtime Code-Injection, DYLD Hijacking & Live Signature Invalidation
        if let injected = flow.process.injectedLibraries, !injected.isEmpty {
            flags.append(
                AnomalyFlag(
                    kind: .runtimeInjection,
                    severity: .critical,
                    title: "Dynamic library injection (DYLD)",
                    detail: "\(flow.process.displayName) was launched with DYLD injection/override: \(injected.prefix(3).joined(separator: ", "))."
                )
            )
        } else if flow.process.runtimeCodeSigningValid == false && flow.process.codeSigning.status.isTrusted {
            flags.append(
                AnomalyFlag(
                    kind: .runtimeInjection,
                    severity: .critical,
                    title: "Runtime code signature invalidated",
                    detail: "\(flow.process.displayName) is \(flow.process.codeSigning.status.label) on disk, but the macOS kernel reports CS_VALID=0 for the live process (pid \(flow.process.pid))."
                )
            )
        } else if flow.process.isDebugged == true && flow.process.codeSigning.status.isTrusted && isExternal {
            flags.append(
                AnomalyFlag(
                    kind: .runtimeInjection,
                    severity: .warning,
                    title: "Process running under debugger (CS_DEBUGGED)",
                    detail: "\(flow.process.displayName) (pid \(flow.process.pid)) has the kernel CS_DEBUGGED flag set while contacting external host \(flow.displayDestination)."
                )
            )
        }

        if flow.isAbridged {
            let known = Set(flags.map(\.kind))
            flags += flow.anomalies.filter { kindsFromContents.contains($0.kind) && !known.contains($0.kind) }
        }

        if !mutedRuleKeys.isEmpty && !flags.isEmpty {
            let appKey = flow.process.appKey
            flags.removeAll { flag in
                mutedRuleKeys.contains(AlertMuteRule.key(appKey: appKey, kind: flag.kind))
                    || mutedRuleKeys.contains(AlertMuteRule.key(appKey: "*", kind: flag.kind))
            }
        }

        return flags
    }

    private static func isVPNTransportDaemon(_ proc: ProcessSnapshot) -> Bool {
        let name = proc.name.lowercased()
        let bid = proc.bundleIdentifier?.lowercased() ?? ""
        return name.contains("tailscale") || bid.contains("tailscale")
            || name.contains("wireguard") || bid.contains("wireguard")
            || name.contains("openvpn") || name.contains("mullvad")
            || name == "mdnsresponder" || name == "nesessionmanager"
    }

    public static func effectiveDomain(for flow: NetworkFlow) -> String? {
        if let sni = flow.tlsInfo?.sni, !sni.isEmpty { return sni.lowercased() }
        if let domain = flow.resolvedDomain, !domain.isEmpty { return domain.lowercased() }
        return nil
    }

    public static func isIPLiteral(_ host: String) -> Bool {
        if FirewallRuleEngine.parseIPv4Fast(host) != nil { return true }
        return FirewallRuleEngine.parseIPv6Fast(host) != nil
    }

    /// Whether an address stays on this Mac or its own network. A name is only local when it says so: `ff.example.com` isn't.
    public static func isPrivateOrLocalIP(_ host: String) -> Bool {
        if let address = NetworkAddress(host) { return address.isLocal }
        return host.caseInsensitiveCompare("localhost") == .orderedSame
    }
}
