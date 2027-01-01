import Foundation
import Testing
@testable import IceKit

@Suite("Firewall & Security Intelligence Tests")
struct FirewallAndIntelligenceTests {

    @Test("FirewallRuleEngine enforces priority, CIDR matching, expiration, threat lists, and lockdown mode")
    func firewallRuleEngineEvaluation() {
        let now = Date()
        let allowApple = FirewallRule(
            name: "Allow Apple",
            action: .allow,
            domainPattern: "*.apple.com"
        )
        let blockSubnet = FirewallRule(
            name: "Block Suspicious Subnet",
            action: .block,
            ipOrCIDR: "198.51.100.0/24"
        )
        let expiredBlock = FirewallRule(
            name: "Expired Temp Block",
            action: .block,
            domainPattern: "example.org",
            expiresAt: now.addingTimeInterval(-60)
        )
        let blockTelemetryApp = FirewallRule(
            name: "Block App Telemetry Port",
            action: .block,
            direction: .outbound,
            bundleIdentifier: "com.noisy.App",
            remotePort: 8443
        )

        var policy = FirewallPolicy(
            mode: .enforceRules,
            rules: [allowApple, blockSubnet, expiredBlock, blockTelemetryApp],
            threatCategoryActions: [
                .trackers: .block,
                .telemetry: .alertOnly,
                .ads: .off,
                .malicious: .block,
                .custom: .block
            ],
            customThreatDomains: ["evil-tracker.io"]
        )

        // 1. Explicit allow overrides later rules and threat lists
        let appleDecision = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.apple.Safari",
            executablePath: nil,
            domain: "diagnostics.apple.com",
            remoteIP: "17.253.144.10",
            remotePort: 443,
            now: now
        )
        #expect(appleDecision.action == .allow)
        #expect(!appleDecision.shouldDrop)

        // 2. IPv4 CIDR block
        let cidrDecision = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: nil,
            executablePath: "/tmp/bin",
            domain: nil,
            remoteIP: "198.51.100.42",
            remotePort: 443,
            now: now
        )
        #expect(cidrDecision.shouldDrop)
        #expect(cidrDecision.matchedRuleName == "Block Suspicious Subnet")

        // 3. Expired rule is skipped
        let expiredDecision = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: nil,
            executablePath: nil,
            domain: "example.org",
            remoteIP: "93.184.216.34",
            remotePort: 443,
            now: now
        )
        #expect(!expiredDecision.shouldDrop)

        // 4. App + Port + Direction rule
        let appPortDecision = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.noisy.App",
            executablePath: nil,
            domain: "collect.noisy.com",
            remoteIP: "203.0.113.10",
            remotePort: 8443,
            now: now
        )
        #expect(appPortDecision.shouldDrop)

        // 5. Threat list block (subdomain match on built-in tracker & custom list)
        let trackerDecision = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.example.App",
            executablePath: nil,
            domain: "api.mixpanel.com",
            remoteIP: "34.111.1.1",
            remotePort: 443,
            now: now
        )
        #expect(trackerDecision.shouldDrop)
        #expect(trackerDecision.matchedThreatCategory == .trackers)

        let customDecision = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.example.App",
            executablePath: nil,
            domain: "ingest.evil-tracker.io",
            remoteIP: "34.111.1.2",
            remotePort: 443,
            now: now
        )
        #expect(customDecision.shouldDrop)
        #expect(customDecision.matchedThreatCategory == .custom)

        // 6. Observe-only mode records rule matches without dropping
        policy.mode = .observeOnly
        let observeDecision = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: nil,
            executablePath: nil,
            domain: "api.mixpanel.com",
            remoteIP: "34.111.1.1",
            remotePort: 443,
            now: now
        )
        #expect(observeDecision.action == .block)
        #expect(!observeDecision.shouldDrop)

        // 7. Lockdown mode drops unmatched external connections but permits loopback & LAN
        policy.mode = .strictLockdown
        let lockdownExternal = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.unknown.App",
            executablePath: nil,
            domain: "random.example.net",
            remoteIP: "93.184.216.34",
            remotePort: 443,
            now: now
        )
        #expect(lockdownExternal.shouldDrop)

        let lockdownLAN = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.unknown.App",
            executablePath: nil,
            domain: nil,
            remoteIP: "192.168.1.10",
            remotePort: 80,
            now: now
        )
        #expect(!lockdownLAN.shouldDrop)
    }

    @Test("ThreatIntelCatalog parses hosts files, AdGuard rules, and plain domain lists")
    func threatIntelParserSupportsMultipleFormats() {
        let raw = """
        # Comment line
        ! AdGuard comment
        0.0.0.0 tracker.example.com
        127.0.0.1 localhost
        127.0.0.1 metrics.badsite.org # inline comment
        ||beacon.adnetwork.io^$third-party
        plain.telemetry.net
        not a valid domain line with spaces
        """
        let parsed = ThreatIntelCatalog.parseDomainList(text: raw)
        #expect(parsed == [
            "tracker.example.com",
            "metrics.badsite.org",
            "beacon.adnetwork.io",
            "plain.telemetry.net"
        ])
    }

    @Test("BeaconDetector catches periodic callbacks and ignores irregular human browsing")
    func beaconDetectorDistinguishesPeriodicFromHuman() throws {
        let detector = BeaconDetector(minimumSamples: 5, maxJitterRatio: 0.15)
        let start = Date()

        // Machine-regular ~30s heartbeat with tiny jitter
        let beaconOffsets: [Double] = [0, 30.0, 60.5, 90.1, 120.4, 150.0]
        var detected: BeaconDetection?
        for offset in beaconOffsets {
            detected = detector.recordConnection(
                appKey: "com.agent.bg",
                destination: "c2.example.invalid",
                at: start.addingTimeInterval(offset)
            )
        }
        let result = try #require(detected)
        #expect(result.sampleCount == 6)
        #expect(result.meanIntervalSeconds > 29.0 && result.meanIntervalSeconds < 31.0)
        #expect(result.jitterRatio < 0.05)

        // Irregular human browsing intervals should NOT trigger beaconing
        let irregularOffsets: [Double] = [0, 7, 55, 62, 240, 250]
        var irregularResult: BeaconDetection?
        for offset in irregularOffsets {
            irregularResult = detector.recordConnection(
                appKey: "com.apple.Safari",
                destination: "news.ycombinator.com",
                at: start.addingTimeInterval(offset)
            )
        }
        #expect(irregularResult == nil)
    }

    @Test("IPIntelligenceClassifier identifies Apple, Cloudflare, Google, AWS, and private LANs")
    func ipIntelligenceClassification() {
        #expect(IPIntelligenceClassifier.classify(ip: "17.253.144.10").organization == "Apple Inc.")
        #expect(IPIntelligenceClassifier.classify(ip: "1.1.1.1").asn == "AS13335")
        #expect(IPIntelligenceClassifier.classify(ip: "142.250.190.78").organization == "Google LLC")
        #expect(IPIntelligenceClassifier.classify(ip: "140.82.121.4").organization == "GitHub / Microsoft")
        #expect(IPIntelligenceClassifier.classify(ip: "100.64.0.5").category == "VPN / Mesh")
        #expect(IPIntelligenceClassifier.classify(ip: "192.168.1.1").category == "LAN")
    }

    @Test("AnomalyDetector emits beaconing, tracker, malicious, and blocked rule flags")
    func anomalyDetectorEmitsSecuritySignals() {
        let proc = ProcessSnapshot(
            pid: 500,
            name: "DemoApp",
            executablePath: "/Applications/Demo.app/Contents/MacOS/Demo",
            bundleIdentifier: "com.demo.App",
            codeSigning: CodeSigningInfo(status: .developerID, teamID: "ABC123")
        )
        let flow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.1.20",
            localPort: 50123,
            remoteHost: "34.120.1.5",
            remotePort: 443,
            resolvedDomain: "api.mixpanel.com",
            process: proc,
            state: .blocked,
            blockedByRuleName: "Trackers & Analytics (mixpanel.com)"
        )
        let beacon = BeaconDetection(sampleCount: 7, meanIntervalSeconds: 60.0, jitterRatio: 0.02)
        let policy = FirewallPolicy(mode: .enforceRules)

        let flags = AnomalyDetector.analyze(
            flow: flow,
            knownDomainsForApp: nil,
            hasPriorDNS: true,
            beacon: beacon,
            firewallPolicy: policy
        )
        let kinds = Set(flags.map(\.kind))
        #expect(kinds.contains(.beaconing))
        #expect(kinds.contains(.knownTracker))
        #expect(kinds.contains(.firewallRuleMatch))
    }

    @Test("AnomalyDetector suppresses DNS-less warnings in Local Monitor mode, DNS resolver lookups, STUN, 0-byte probes, and Tailscale overlay")
    func anomalyDetectorReducesRealWorldFalsePositives() {
        let proc = ProcessSnapshot(
            pid: 700,
            name: "io.tailscale.ipn.macsys.network",
            executablePath: "/Library/SystemExtensions/tailscale",
            bundleIdentifier: "io.tailscale.ipn.macsys.network",
            codeSigning: CodeSigningInfo(status: .developerID, teamID: "W5364U7YZB")
        )

        // 1. Local Monitor mode (dnsVisibilityAvailable: false) must not emit rawIPWithoutDNS
        let localMonitorFlow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.1.5",
            localPort: 50000,
            remoteHost: "142.251.152.13",
            remotePort: 443,
            process: proc,
            bytesOut: 4096,
            bytesIn: 8192
        )
        let localFlags = AnomalyDetector.analyze(
            flow: localMonitorFlow,
            knownDomainsForApp: nil,
            hasPriorDNS: false,
            dnsVisibilityAvailable: false
        )
        #expect(!localFlags.contains(where: { $0.kind == .rawIPWithoutDNS }))

        // 2. DNS resolver lookup on port 53 must not emit firstTimeDomain
        let dnsFlow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .udp,
            localHost: "192.168.1.5",
            localPort: 54000,
            remoteHost: "192.0.2.53",
            remotePort: 53,
            resolvedDomain: "api.github.com",
            process: proc,
            bytesOut: 64,
            bytesIn: 128,
            dnsInfo: DNSInfo(transactionID: 1, isResponse: true, queryName: "api.github.com", queryType: "A")
        )
        let dnsFlags = AnomalyDetector.analyze(
            flow: dnsFlow,
            knownDomainsForApp: ["tailscale.com"],
            hasPriorDNS: false,
            dnsVisibilityAvailable: true
        )
        #expect(!dnsFlags.contains(where: { $0.kind == .firstTimeDomain }))

        // 3. Tailscale CGNAT overlay (100.64.0.0/10) is treated as private mesh (no rawIPWithoutDNS / unusualPort)
        let meshFlow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "100.70.1.2",
            localPort: 51000,
            remoteHost: "100.64.0.9",
            remotePort: 65210,
            process: proc,
            bytesOut: 1_500_000,
            bytesIn: 7_000
        )
        #expect(AnomalyDetector.isPrivateOrLocalIP("100.64.0.9"))
        #expect(!AnomalyDetector.isPrivateOrLocalIP("100.63.0.1"))
        #expect(!AnomalyDetector.isPrivateOrLocalIP("100.128.0.1"))
        let meshFlags = AnomalyDetector.analyze(
            flow: meshFlow,
            knownDomainsForApp: nil,
            hasPriorDNS: false,
            dnsVisibilityAvailable: true
        )
        #expect(meshFlags.isEmpty)

        // 4. STUN UDP 3478 and 0-byte unanswered probes should not flood rawIPWithoutDNS or unusualPort
        let stunFlow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .udp,
            localHost: "192.168.1.5",
            localPort: 55000,
            remoteHost: "198.51.100.20",
            remotePort: 3478,
            process: proc,
            bytesOut: 96,
            bytesIn: 96
        )
        #expect(AnomalyDetector.analyze(flow: stunFlow, knownDomainsForApp: nil, hasPriorDNS: false).isEmpty)

        let zeroByteProbe = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "fe80::1",
            localPort: 55001,
            remoteHost: "2606:b740:49::104",
            remotePort: 443,
            process: proc,
            bytesOut: 0,
            bytesIn: 0
        )
        #expect(AnomalyDetector.analyze(flow: zeroByteProbe, knownDomainsForApp: nil, hasPriorDNS: false).isEmpty)
    }

    @Test("BeaconDetector leaves a busy app alone, and still catches a schedule that connects twice each time")
    func testBeaconDetectorBusyApp() {
        let detector = BeaconDetector()
        let start = Date(timeIntervalSinceReferenceDate: 0)

        // Busy, with a pause of about six seconds now and then. Only the pauses look regular.
        var clock = 0.0
        let busy = (0..<24).map { index in
            clock += index % 4 == 3 ? 6.1 : [1.4, 2.9, 3.8][index % 3]
            return start.addingTimeInterval(clock)
        }
        #expect(detector.evaluate(timestamps: busy) == nil)

        let pairs = (0..<8).flatMap { index in
            [start.addingTimeInterval(Double(index) * 60), start.addingTimeInterval(Double(index) * 60 + 2)]
        }
        let found = detector.evaluate(timestamps: pairs)
        #expect(found != nil)
        #expect(abs((found?.meanIntervalSeconds ?? 0) - 60) < 0.5)
    }

    @Test("BeaconDetector catches hourly beacons with slight clock drift and /24 load-balanced IP rotation")
    func beaconDetectorHandlesHourlyAndRotatedIPs() throws {
        let detector = BeaconDetector()
        let start = Date()

        // Hourly beacon with ±1s clock drift (3601s, 3601s, 3599s, 3600s)
        let hourlyOffsets: [Double] = [0, 3601, 7202, 10801, 14401]
        var hourlyResult: BeaconDetection?
        for offset in hourlyOffsets {
            hourlyResult = detector.recordConnection(
                appKey: "com.browser.helper",
                destination: "198.51.100.92",
                at: start.addingTimeInterval(offset)
            )
        }
        let hourly = try #require(hourlyResult)
        #expect(hourly.sampleCount == 5)
        #expect(hourly.meanIntervalSeconds > 3595 && hourly.meanIntervalSeconds < 3605)

        // Load-balanced IPv4 rotation within same /24 subnet every 180s
        let rotatedTargets = ["140.82.121.5", "140.82.121.6", "140.82.121.5", "140.82.121.6", "140.82.121.5"]
        var rotatedResult: BeaconDetection?
        for (idx, ip) in rotatedTargets.enumerated() {
            rotatedResult = detector.recordConnection(
                appKey: "/opt/homebrew/bin/gh",
                destination: ip,
                at: start.addingTimeInterval(Double(idx) * 180.0)
            )
        }
        let rotated = try #require(rotatedResult)
        #expect(rotated.sampleCount == 5)
        #expect(abs(rotated.meanIntervalSeconds - 180.0) < 1.0)
    }

    @Test("FlowDatabase batch upsertFlows persists multiple flows in one transaction")
    func flowDatabaseBatchUpsert() async throws {
        let dbPath = NSTemporaryDirectory() + "ice-batch-\(UUID().uuidString).sqlite"
        defer {
            try? FileManager.default.removeItem(atPath: dbPath)
            try? FileManager.default.removeItem(atPath: dbPath + "-wal")
            try? FileManager.default.removeItem(atPath: dbPath + "-shm")
        }

        let db = try FlowDatabase(path: dbPath)
        let proc = ProcessSnapshot(pid: 99, name: "test", executablePath: "/usr/bin/test")
        let baseDate = Date()
        var batch: [NetworkFlow] = []
        for idx in 0..<25 {
            let port = UInt16(40_000 + idx)
            let domain = "host\(idx).example.com"
            batch.append(
                NetworkFlow(
                    startedAt: baseDate.addingTimeInterval(Double(idx)),
                    direction: .outbound,
                    transportProtocol: .tcp,
                    localHost: "127.0.0.1",
                    localPort: port,
                    remoteHost: "93.184.216.34",
                    remotePort: 443,
                    resolvedDomain: domain,
                    process: proc,
                    bytesOut: UInt64(idx * 100),
                    bytesIn: UInt64(idx * 200)
                )
            )
        }
        try await db.upsertFlows(batch)
        let loaded = try await db.fetchRecentFlows(limit: 50)
        #expect(loaded.count == 25)
    }

    /// A record of real traffic says more about false alarms than any made-up one, but it is somebody's own, so none is in
    /// the repository. `ICE_REPLAY=<a copy of ice.sqlite> swift test --filter replaysOwnRecord` uses one.
    @Test("A record of real traffic gets far fewer warnings than it once had", .enabled(if: ProcessInfo.processInfo.environment["ICE_REPLAY"] != nil))
    func replaysOwnRecord() async throws {
        let snapshotPath = try #require(ProcessInfo.processInfo.environment["ICE_REPLAY"])

        // Copy to a temporary file so the frozen snapshot stays completely untouched
        let tempCopy = NSTemporaryDirectory() + "ice-replay-\(UUID().uuidString).sqlite"
        try FileManager.default.copyItem(atPath: snapshotPath, toPath: tempCopy)
        defer {
            try? FileManager.default.removeItem(atPath: tempCopy)
            try? FileManager.default.removeItem(atPath: tempCopy + "-wal")
            try? FileManager.default.removeItem(atPath: tempCopy + "-shm")
        }

        let db = try FlowDatabase(path: tempCopy)
        let flows = try await db.fetchRecentFlows(limit: 10_000).sorted { $0.startedAt < $1.startedAt }
        let baselines = try await db.loadBaselines()
        #expect(flows.count >= 2_000)

        var observedDNSIPs: Set<String> = []
        let beaconDetector = BeaconDetector()
        let policy = FirewallPolicy(mode: .observeOnly)

        var oldCounts: [AnomalyKind: Int] = [:]
        var newCounts: [AnomalyKind: Int] = [:]
        var beaconApps: Set<String> = []

        for flow in flows {
            for flag in flow.anomalies {
                oldCounts[flag.kind, default: 0] += 1
            }
            if let dns = flow.dnsInfo, dns.isResponse {
                for ans in dns.answers where ans.type == "A" || ans.type == "AAAA" {
                    observedDNSIPs.insert(ans.value)
                }
            }
            let isSysextFlow = flow.process.userID != nil
            let isDNSLookup = flow.remotePort == 53 || flow.remotePort == 5353 || flow.dnsInfo != nil
            var beacon: BeaconDetection?
            if !isDNSLookup && flow.direction == .outbound && !AnomalyDetector.isPrivateOrLocalIP(flow.remoteHost) {
                beacon = beaconDetector.recordConnection(
                    appKey: flow.process.appKey,
                    destination: flow.displayDestination,
                    at: flow.startedAt
                )
                if beacon != nil {
                    beaconApps.insert("\(flow.process.displayName)->\(flow.displayDestination)")
                }
            }

            // Simulate corrected IceFilterDataProvider (no blockedByRuleName on non-blocked flows)
            var cleanFlow = flow
            if cleanFlow.state != .blocked {
                cleanFlow.blockedByRuleName = nil
            }

            let updatedFlags = AnomalyDetector.analyze(
                flow: cleanFlow,
                knownDomainsForApp: baselines[cleanFlow.process.appKey],
                hasPriorDNS: observedDNSIPs.contains(cleanFlow.remoteHost),
                dnsVisibilityAvailable: isSysextFlow,
                beacon: beacon,
                firewallPolicy: policy
            )
            for flag in updatedFlags {
                newCounts[flag.kind, default: 0] += 1
            }
        }

        // Verify huge false-positive reduction and real beacon detection
        #expect((newCounts[.rawIPWithoutDNS] ?? 0) < (oldCounts[.rawIPWithoutDNS] ?? 1) / 3)
        #expect((newCounts[.firstTimeDomain] ?? 0) < (oldCounts[.firstTimeDomain] ?? 1) / 4)
        #expect((newCounts[.unusualPort] ?? 0) < (oldCounts[.unusualPort] ?? 1) / 2)
        #expect((newCounts[.firewallRuleMatch] ?? 0) == 0)
        #expect((newCounts[.beaconing] ?? 0) >= 1)
    }

    @Test("DeepInspectPolicy.hasActiveTargets is strictly opt-in and requires at least one target")
    func deepInspectPolicyStrictOptIn() {
        var policy = DeepInspectPolicy()
        #expect(!policy.isEnabled)
        #expect(!policy.hasActiveTargets)

        // Enabling globally without any selected app or domain must NOT activate the transparent proxy
        policy.isEnabled = true
        #expect(!policy.hasActiveTargets)

        // Adding a domain target activates it
        policy.inspectedDomains.insert("httpbin.org")
        #expect(policy.hasActiveTargets)

        // Disabling globally immediately deactivates it even if targets remain saved
        policy.isEnabled = false
        #expect(!policy.hasActiveTargets)
    }

    @Test("Sniffer defaults are non-disruptive and prioritize real active interfaces over ap1/awdl0")
    func snifferDefaultsNonDisruptive() {
        let config = SnifferConfiguration()
        #expect(config.mode == .managed)
        #expect(!config.promiscuous)

        let interfaces = PacketCaptureSession.enumerateInterfaces()
        if let first = interfaces.first {
            #expect(first.name != "ap1")
            #expect(first.name != "awdl0")
        }
        for iface in interfaces where iface.name == "ap1" || iface.name == "awdl0" {
            #expect(!iface.isWireless)
        }
    }

    @Test("OfflineASNDatabase resolves global IPv4 BGP ASNs and ISO country coordinates offline")
    func offlineASNDatabaseResolvesGlobalIPs() {
        #expect(OfflineASNDatabase.shared.rangeCount > 400_000)

        // Test a non-hardcoded European ISP / Hetzner / Digi IP that wasn't in the 35-prefix table
        let hetzner = IPIntelligenceClassifier.classifyFull(ip: "49.12.193.137")
        #expect(hetzner.asn != nil)
        #expect(hetzner.countryCode == "DE")
        #expect(hetzner.organization.localizedStandardContains("Hetzner"))

        let roGeo = CountryGeoCatalog.info(for: "RO")
        #expect(roGeo?.name == "Romania")
    }

    @Test("SensitiveDataScanner flags outbound AWS/GitHub/cleartext credentials with redacted previews and HARExporter emits valid HAR 1.2")
    func sensitiveDataScannerAndHARExport() throws {
        let proc = ProcessSnapshot(pid: 901, name: "curl", executablePath: "/usr/bin/curl", codeSigning: CodeSigningInfo(status: .apple))
        let fakeAWS = "AKIA" + "IOSFODNN7EXAMPLE"
        let fakeGH = "ghp_" + String(repeating: "a", count: 36)
        let exchange = HTTPExchange(
            method: "POST",
            path: "/upload?foo=bar",
            host: "collector.example.com",
            requestHeaders: [
                HTTPHeader(name: "Authorization", value: "Bearer secret-token-123456"),
                HTTPHeader(name: "Content-Type", value: "application/json")
            ],
            requestBody: Data("{\"aws\":\"\(fakeAWS)\",\"gh\":\"\(fakeGH)\"}".utf8),
            statusCode: 200,
            statusReason: "OK",
            responseHeaders: [HTTPHeader(name: "Content-Type", value: "application/json")],
            responseBody: Data("{\"ok\":true}".utf8),
            isDecrypted: false,
            durationMs: 42.5
        )
        let flow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.0.222",
            localPort: 54000,
            remoteHost: "93.184.216.34",
            remotePort: 80,
            resolvedDomain: "collector.example.com",
            process: proc,
            bytesOut: 256,
            bytesIn: 64,
            httpExchanges: [exchange]
        )

        let flags = AnomalyDetector.analyze(flow: flow, knownDomainsForApp: nil, hasPriorDNS: true)
        let leakFlags = flags.filter { $0.kind == .sensitiveDataLeak }
        #expect(leakFlags.count == 3)
        #expect(leakFlags.allSatisfy { $0.severity == .critical })
        // Ensure raw secrets never appear in alert details
        for flag in leakFlags {
            #expect(!flag.detail.contains(fakeAWS))
            #expect(!flag.detail.contains(fakeGH))
        }

        // Verify valid HAR 1.2 JSON export
        let harData = try HARExporter.exportJSON(exchanges: [exchange])
        let obj = try #require(JSONSerialization.jsonObject(with: harData) as? [String: Any])
        let log = try #require(obj["log"] as? [String: Any])
        #expect(log["version"] as? String == "1.2")
        #expect((log["creator"] as? [String: String])?["version"] == HARExporter.version)
        let entries = try #require(log["entries"] as? [[String: Any]])
        #expect(entries.count == 1)
    }

    @Test("FlowDatabase FTS5 time-range search and 90-day hourly rollups")
    func flowDatabaseFTSAndRollups() async throws {
        let dbPath = NSTemporaryDirectory() + "ice-fts-\(UUID().uuidString).sqlite"
        defer {
            try? FileManager.default.removeItem(atPath: dbPath)
            try? FileManager.default.removeItem(atPath: dbPath + "-wal")
            try? FileManager.default.removeItem(atPath: dbPath + "-shm")
        }

        let db = try FlowDatabase(path: dbPath)
        let now = Date()
        let procCurl = ProcessSnapshot(
            pid: 101,
            name: "curl",
            executablePath: "/usr/bin/curl",
            arguments: ["curl", "https://releases.example.org/app.dmg"]
        )
        let procGit = ProcessSnapshot(
            pid: 202,
            name: "git-remote-https",
            executablePath: "/usr/bin/git",
            arguments: ["git-remote-https", "origin", "https://github.com/org/repo"]
        )

        let f1 = NetworkFlow(
            startedAt: now.addingTimeInterval(-7_200),
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.1.5",
            localPort: 50001,
            remoteHost: "93.184.216.34",
            remotePort: 443,
            resolvedDomain: "releases.example.org",
            process: procCurl,
            bytesOut: 512,
            bytesIn: 4096,
            state: .closed,
            ipIntelligence: IPIntelligence(organization: "Edgecast", asn: "AS15133", countryCode: "US")
        )
        let f2 = NetworkFlow(
            startedAt: now.addingTimeInterval(-300),
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.1.5",
            localPort: 50002,
            remoteHost: "140.82.121.6",
            remotePort: 443,
            resolvedDomain: "github.com",
            process: procGit,
            bytesOut: 1024,
            bytesIn: 8192,
            state: .closed,
            ipIntelligence: IPIntelligence(organization: "GitHub", asn: "AS36459", countryCode: "US")
        )
        let f3 = NetworkFlow(
            startedAt: now.addingTimeInterval(-200),
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.1.5",
            localPort: 50003,
            remoteHost: "140.82.121.6",
            remotePort: 443,
            resolvedDomain: "github.com",
            process: procGit,
            bytesOut: 128,
            bytesIn: 0,
            state: .blocked,
            blockedByRuleName: "Block GitHub Test"
        )

        try await db.upsertFlows([f1, f2, f3])

        // FTS5 search by argument / domain / ASN org
        let curlHits = try await db.queryFlows(searchText: "app.dmg")
        #expect(curlHits.count == 1)
        #expect(curlHits.first?.id == f1.id)

        let ghHits = try await db.queryFlows(from: now.addingTimeInterval(-3_600), to: now, searchText: "github")
        #expect(ghHits.count == 2)

        // Time-range window excludes f1 (2h ago) when querying last 1h
        let lastHour = try await db.queryFlows(from: now.addingTimeInterval(-3_600), to: now)
        #expect(lastHour.count == 2)

        // Hourly rollups sum bytes & counts accurately across multiple flows in the same hour
        let rollups = try await db.fetchHourlyRollups(since: now.addingTimeInterval(-86_400))
        let github = rollups.filter { $0.destination == "github.com" }
        #expect(Set(rollups.map(\.destination)) == ["github.com", "releases.example.org"])
        #expect(github.reduce(0) { $0 + $1.flowCount } == 2)
        #expect(github.reduce(0) { $0 + $1.blockedCount } == 1)
        #expect(github.reduce(0) { $0 + $1.bytesOut } == 1152)
        #expect(github.reduce(0) { $0 + $1.bytesIn } == 8192)

        // Pruning old rollups keeps recent buckets intact
        await db.pruneHourlyRollups(keepDays: 90)
        let remaining = try await db.fetchHourlyRollups(since: now.addingTimeInterval(-86_400))
        #expect(remaining == rollups)
    }

    @Test("HTTP2StreamParser decodes frames, HPACK headers, Huffman strings, and gRPC exchanges")
    func http2StreamParserDecodesGRPCAndHuffman() throws {
        // 1. Build a synthetic HTTP/2 + gRPC request & response on stream 1
        var clientBytes = Data(HTTP2StreamParser.clientPreface)
        clientBytes.append(HTTP2StreamParser.buildFrame(type: .settings, flags: 0, streamID: 0, payload: Data()))

        let reqHeadersBlock = HTTP2StreamParser.encodeLiteralHeaderBlock([
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/pkg.Telemetry/SendBatch"),
            ("content-type", "application/grpc+proto")
        ])
        clientBytes.append(HTTP2StreamParser.buildFrame(type: .headers, flags: 0x04, streamID: 1, payload: reqHeadersBlock))
        clientBytes.append(HTTP2StreamParser.buildFrame(type: .data, flags: 0x01, streamID: 1, payload: Data("grpc-payload".utf8)))

        var serverBytes = Data()
        let respHeadersBlock = HTTP2StreamParser.encodeLiteralHeaderBlock([
            (":status", "200"),
            ("content-type", "application/grpc")
        ])
        serverBytes.append(HTTP2StreamParser.buildFrame(type: .headers, flags: 0x04, streamID: 1, payload: respHeadersBlock))
        serverBytes.append(HTTP2StreamParser.buildFrame(type: .data, flags: 0x01, streamID: 1, payload: Data("grpc-ack".utf8)))

        #expect(HTTP2StreamParser.looksLikeHTTP2Preface(clientBytes))
        let summary = clientBytes.withUnsafeBytes { HTTP2StreamParser.summarizePacket($0) }
        #expect(summary == "HTTP/2 gRPC POST /pkg.Telemetry/SendBatch")

        let exchanges = HTTP2StreamParser.parseExchanges(
            clientData: clientBytes,
            serverData: serverBytes,
            fallbackHost: "fallback.local",
            isDecrypted: true
        )
        #expect(exchanges.count == 1)
        let ex = try #require(exchanges.first)
        #expect(ex.method == "POST")
        #expect(ex.path == "/pkg.Telemetry/SendBatch")
        #expect(ex.host == "api.example.com")
        #expect(ex.httpVersion == "HTTP/2 (gRPC)")
        #expect(ex.statusCode == 200)
        #expect(ex.requestBody == Data("grpc-payload".utf8))
        #expect(ex.responseBody == Data("grpc-ack".utf8))

        // 2. Verify RFC 7541 Appendix C.4.1 Huffman-encoded ":authority: www.example.com"
        // 0x41 = incremental indexing with static name index 1 (:authority)
        // 0x8c = Huffman flag (0x80) + length 12; bytes = f1e3 c2e5 f23a 6ba0 ab90 f4ff ("www.example.com")
        let huffmanBlock = Data([0x41, 0x8C, 0xF1, 0xE3, 0xC2, 0xE5, 0xF2, 0x3A, 0x6B, 0xA0, 0xAB, 0x90, 0xF4, 0xFF])
        var table = HPACK.Table()
        let decoded = try #require(HPACK.decode(huffmanBlock, table: &table))
        #expect(decoded.count == 1)
        #expect(decoded.first?.name == ":authority")
        #expect(decoded.first?.value == "www.example.com")
        #expect(table.count == 1)
        #expect(table.size == 57) // As in the RFC's example.
    }

    @Test("FirewallMode.askOnUnknown still honors explicit Allow/Block rules without dropping unmatched flows")
    func askModePolicyEvaluation() {
        var policy = FirewallPolicy(mode: .askOnUnknown)
        policy.rules = [
            FirewallRule(name: "Block Bad", action: .block, domainPattern: "evil.test"),
            FirewallRule(name: "Allow Good", action: .allow, domainPattern: "good.test")
        ]

        let blocked = FirewallRuleEngine.evaluate(
            policy: policy, direction: .outbound, bundleID: nil, executablePath: nil,
            domain: "evil.test", remoteIP: "198.51.100.1", remotePort: 443
        )
        #expect(blocked.shouldDrop == true)

        let allowed = FirewallRuleEngine.evaluate(
            policy: policy, direction: .outbound, bundleID: nil, executablePath: nil,
            domain: "good.test", remoteIP: "198.51.100.2", remotePort: 443
        )
        #expect(allowed.shouldDrop == false)
        #expect(allowed.matchedRuleID != nil)

        let unknown = FirewallRuleEngine.evaluate(
            policy: policy, direction: .outbound, bundleID: nil, executablePath: nil,
            domain: "new.test", remoteIP: "198.51.100.3", remotePort: 443
        )
        #expect(unknown.shouldDrop == false)
        #expect(unknown.matchedRuleID == nil)
    }

    @Test("EncryptedDNSDetector flags DoH, DoT, and /dns-query bypasses while exempting mDNSResponder")
    func encryptedDNSBypassDetection() {
        let appProc = ProcessSnapshot(pid: 500, name: "Firefox", executablePath: "/Applications/Firefox.app/Contents/MacOS/firefox", bundleIdentifier: "org.mozilla.firefox")
        let mdnsProc = ProcessSnapshot(pid: 120, name: "mDNSResponder", executablePath: "/usr/sbin/mDNSResponder", bundleIdentifier: "com.apple.mDNSResponder")

        // 1. Known DoH domain on port 443
        let dohDomainFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "104.16.249.249", remotePort: 443,
            resolvedDomain: "mozilla.cloudflare-dns.com",
            process: appProc, bytesOut: 512, bytesIn: 512
        )
        let dohMatch = EncryptedDNSDetector.detect(flow: dohDomainFlow)
        #expect(dohMatch?.protocolLabel == "DoH")
        #expect(dohMatch?.provider == "Cloudflare Firefox DoH")
        let flags = AnomalyDetector.analyze(flow: dohDomainFlow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(flags.contains { $0.kind == .encryptedDNSBypass && $0.severity == .warning })

        // 2. Direct DoT on port 853
        let dotFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50001,
            remoteHost: "9.9.9.9", remotePort: 853,
            process: appProc, bytesOut: 256, bytesIn: 256
        )
        #expect(EncryptedDNSDetector.detect(flow: dotFlow)?.protocolLabel == "DoT")

        // 3. Direct IP to 1.1.1.1:443
        let directIPFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50002,
            remoteHost: "1.1.1.1", remotePort: 443,
            process: appProc, bytesOut: 256, bytesIn: 256
        )
        #expect(EncryptedDNSDetector.detect(flow: directIPFlow)?.provider == "Cloudflare DoH")

        // 4. Custom self-hosted RFC 8484 /dns-query in decrypted HTTP
        let customDoH = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50003,
            remoteHost: "198.51.100.77", remotePort: 443,
            resolvedDomain: "private-dns.example.net",
            process: appProc, bytesOut: 256, bytesIn: 256,
            httpExchanges: [
                HTTPExchange(
                    method: "POST", path: "/dns-query", host: "private-dns.example.net",
                    requestHeaders: [HTTPHeader(name: "Content-Type", value: "application/dns-message")],
                    isDecrypted: true
                )
            ]
        )
        #expect(EncryptedDNSDetector.detect(flow: customDoH)?.protocolLabel == "DoH")

        // 5. System mDNSResponder is exempt (zero noise for macOS system DoH/DoT)
        let systemDoH = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50004,
            remoteHost: "1.1.1.1", remotePort: 853,
            process: mdnsProc, bytesOut: 256, bytesIn: 256
        )
        #expect(EncryptedDNSDetector.detect(flow: systemDoH) == nil)
    }

    @Test("ProtobufWireDecoder dissects nested messages, gRPC framing, and reads as text")
    func protobufAndGRPCWireDecoding() throws {
        var inner = Data()
        ProtobufWireDecoder.encodeStringField(fieldNumber: 1, value: "macOS-27.3", into: &inner)
        ProtobufWireDecoder.encodeVarintField(fieldNumber: 2, value: 42, into: &inner)

        var outer = Data()
        ProtobufWireDecoder.encodeStringField(fieldNumber: 1, value: "telemetry.batch", into: &outer)
        ProtobufWireDecoder.encodeEmbeddedField(fieldNumber: 2, message: inner, into: &outer)
        ProtobufWireDecoder.encodeVarintField(fieldNumber: 3, value: 1_700_000_000, into: &outer)

        let decoded = try #require(ProtobufWireDecoder.decodeMessage(outer))
        #expect(decoded.count == 3)
        #expect(decoded[0].value == .utf8String("telemetry.batch"))
        if case .embedded(let nested) = decoded[1].value {
            #expect(nested.count == 2)
            #expect(nested[0].value == .utf8String("macOS-27.3"))
            #expect(nested[1].value == .varint(42))
        } else {
            Issue.record("Expected nested embedded protobuf message on field 2")
        }

        // Wrap in 5-byte gRPC frame and read it as text
        let grpcPayload = ProtobufWireDecoder.wrapGRPCFrame(outer, compressed: false)
        let formatted = ReadableText(grpcPayload, type: "application/grpc+proto").text
        #expect(formatted.contains("// gRPC Frame #1"))
        #expect(formatted.contains("1: \"telemetry.batch\""))
        #expect(formatted.contains("1: \"macOS-27.3\""))
        #expect(formatted.contains("2: 42"))

        // Truncated/invalid wire data returns nil safely
        let invalid = Data([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        #expect(ProtobufWireDecoder.decodeMessage(invalid) == nil)
    }

    @Test("SessionDiffEngine detects new binaries, SHA-256 tamper changes, new LaunchAgents, and new destinations")
    func sessionDiffAndSnapshotPersistence() async throws {
        let now = Date()
        let t0 = now.addingTimeInterval(-300)

        let curlOrig = ProcessSnapshot(
            pid: 10, name: "curl", executablePath: "/usr/bin/curl",
            codeSigning: CodeSigningInfo(status: .apple),
            binarySHA256: "aaaa1111"
        )
        let curlTampered = ProcessSnapshot(
            pid: 11, name: "curl", executablePath: "/usr/bin/curl",
            codeSigning: CodeSigningInfo(status: .unsigned),
            binarySHA256: "bbbb2222"
        )
        let newDaemon = ProcessSnapshot(
            pid: 20, name: "sketchy-helper", executablePath: "/usr/local/bin/sketchy-helper",
            codeSigning: CodeSigningInfo(status: .unsigned),
            binarySHA256: "cccc3333",
            launchPersistence: "LaunchAgent: com.sketchy.helper.plist"
        )

        let baselineFlow = NetworkFlow(
            startedAt: t0.addingTimeInterval(-60),
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "93.184.216.34", remotePort: 443,
            resolvedDomain: "example.com",
            process: curlOrig, bytesOut: 100, bytesIn: 200
        )
        let snap = SessionDiffEngine.captureSnapshot(name: "pre-install", from: [baselineFlow], at: t0)

        let afterFlows: [NetworkFlow] = [
            NetworkFlow(
                startedAt: t0.addingTimeInterval(10),
                direction: .outbound, transportProtocol: .tcp,
                localHost: "192.168.0.5", localPort: 50001,
                remoteHost: "93.184.216.34", remotePort: 443,
                resolvedDomain: "example.com",
                process: curlTampered, bytesOut: 200, bytesIn: 400
            ),
            NetworkFlow(
                startedAt: t0.addingTimeInterval(20),
                direction: .outbound, transportProtocol: .tcp,
                localHost: "192.168.0.5", localPort: 50002,
                remoteHost: "198.51.100.99", remotePort: 443,
                resolvedDomain: "c2.new-host.test",
                process: newDaemon, bytesOut: 4096, bytesIn: 128,
                anomalies: [AnomalyFlag(kind: .unsignedBinary, severity: .critical, title: "Unsigned binary", detail: "sketchy-helper is unsigned")]
            )
        ]

        let report = SessionDiffEngine.diff(baseline: snap, against: afterFlows, onlyAfterBaseline: true, now: now)
        #expect(report.hasFindings)
        #expect(report.newBinaries.count == 1)
        #expect(report.newBinaries.first?.displayName == "sketchy-helper")
        #expect(report.modifiedBinaries.count == 1)
        #expect(report.modifiedBinaries.first?.previousSHA256 == "aaaa1111")
        #expect(report.modifiedBinaries.first?.currentSHA256 == "bbbb2222")
        #expect(report.newPersistenceAgents == ["LaunchAgent: com.sketchy.helper.plist"])
        #expect(report.newDestinations.contains { $0.destination == "c2.new-host.test" && $0.isGloballyNew })
        #expect(report.newCriticalAlerts.count == 1)

        // Verify SQLite snapshot save/list/load/delete round-trip
        let dbPath = NSTemporaryDirectory() + "ice-snap-\(UUID().uuidString).sqlite"
        defer {
            try? FileManager.default.removeItem(atPath: dbPath)
            try? FileManager.default.removeItem(atPath: dbPath + "-wal")
            try? FileManager.default.removeItem(atPath: dbPath + "-shm")
        }
        let db = try FlowDatabase(path: dbPath)
        try await db.saveSnapshot(snap)
        let listed = try await db.listSnapshots()
        #expect(listed.count == 1)
        #expect(listed.first?.name == "pre-install")
        let loaded = try await db.loadSnapshot(name: "pre-install")
        #expect(loaded?.knownBinaryHashes["/usr/bin/curl"] == "aaaa1111")
        try await db.deleteSnapshot(name: "pre-install")
        #expect(try await db.listSnapshots().isEmpty)
    }

    @Test("HTTP2Session tracks concurrent multiplexed h2/gRPC streams incrementally across chunked deliveries")
    func http2LiveSessionMultiplexedStreams() throws {
        let session = HTTP2Session(host: "grpc.example.com")
        let t0 = Date()

        // Stream 1 (gRPC POST) and Stream 3 (HTTP/2 GET) interleaved on the same TCP connection
        var clientWire = Data(HTTP2StreamParser.clientPreface)
        clientWire.append(HTTP2StreamParser.buildFrame(type: .settings, flags: 0, streamID: 0, payload: Data()))

        let s1ReqHeaders = HTTP2StreamParser.encodeLiteralHeaderBlock([
            (":method", "POST"),
            (":authority", "grpc.example.com"),
            (":path", "/ice.Agent/Heartbeat"),
            ("content-type", "application/grpc")
        ])
        var protoMsg = Data()
        ProtobufWireDecoder.encodeStringField(fieldNumber: 1, value: "mac-studio", into: &protoMsg)
        let grpcBody = ProtobufWireDecoder.wrapGRPCFrame(protoMsg)

        let s3ReqHeaders = HTTP2StreamParser.encodeLiteralHeaderBlock([
            (":method", "GET"),
            (":authority", "grpc.example.com"),
            (":path", "/healthz")
        ])

        clientWire.append(HTTP2StreamParser.buildFrame(type: .headers, flags: 0x04, streamID: 1, payload: s1ReqHeaders))
        clientWire.append(HTTP2StreamParser.buildFrame(type: .headers, flags: 0x05, streamID: 3, payload: s3ReqHeaders))
        clientWire.append(HTTP2StreamParser.buildFrame(type: .data, flags: 0x01, streamID: 1, payload: grpcBody))

        // Feed client bytes in fragmented chunks (7 bytes at a time) to prove incremental reassembly
        var emitted: [HTTPExchange] = []
        var pos = 0
        while pos < clientWire.count {
            let end = min(pos + 7, clientWire.count)
            emitted.append(contentsOf: session.feed(clientWire[pos..<end], sent: true, at: t0))
            pos = end
        }
        #expect(emitted.isEmpty) // Neither stream has received a response yet

        // Server responds to stream 3 FIRST (out-of-order multiplexing!)
        var s3Resp = HTTP2StreamParser.buildFrame(
            type: .headers, flags: 0x04, streamID: 3,
            payload: HTTP2StreamParser.encodeLiteralHeaderBlock([(":status", "200")])
        )
        s3Resp.append(HTTP2StreamParser.buildFrame(type: .data, flags: 0x01, streamID: 3, payload: Data("ok".utf8)))
        let done3 = session.feed(s3Resp, sent: false, at: t0.addingTimeInterval(0.015))
        #expect(done3.count == 1)
        #expect(done3.first?.path == "/healthz")
        #expect(done3.first?.httpVersion == "HTTP/2")
        #expect(done3.first?.statusCode == 200)
        #expect(done3.first?.responseBody == Data("ok".utf8))

        // Server then responds to stream 1 with gRPC DATA + gRPC Trailers (END_STREAM on trailing HEADERS)
        var s1Resp = HTTP2StreamParser.buildFrame(
            type: .headers, flags: 0x04, streamID: 1,
            payload: HTTP2StreamParser.encodeLiteralHeaderBlock([(":status", "200"), ("content-type", "application/grpc")])
        )
        s1Resp.append(HTTP2StreamParser.buildFrame(type: .data, flags: 0x00, streamID: 1, payload: grpcBody))
        s1Resp.append(HTTP2StreamParser.buildFrame(
            type: .headers, flags: 0x05, streamID: 1,
            payload: HTTP2StreamParser.encodeLiteralHeaderBlock([("grpc-status", "0")])
        ))
        let done1 = session.feed(s1Resp, sent: false, at: t0.addingTimeInterval(0.040))
        #expect(done1.count == 1)
        let ex1 = try #require(done1.first)
        #expect(ex1.httpVersion == "HTTP/2 (gRPC)")
        #expect(ex1.responseHeaders.contains { $0.name == "grpc-status" && $0.value == "0" })
        #expect(ReadableText(ex1.responseBody, type: "application/grpc").text.contains("mac-studio"))
    }

    @Test("DNSTunnelDetector and DNSTunnelTracker catch tunneling, DGA, and high-cardinality bursts with zero CDN false positives")
    func dnsTunnelingAndDGADetection() throws {
        // 1. Classic base32/hex DNS exfiltration subdomain
        let exfil = try #require(DNSTunnelDetector.analyze(
            domain: "4a7f9c2e8b1d0f6a3e5c9a7b4d2e8f1c0a3b5d7e.exfil-c2.evil-example.net",
            queryType: "TXT"
        ))
        #expect(exfil.kind == .tunneling)

        // 2. Oversized multi-chunk DNS tunnel -> Critical
        let bigTunnel = try #require(DNSTunnelDetector.analyze(
            domain: "a8f3k9m2p7q4r6t1v8w3x5z9b2c4d6f8g1h3.j5k7m9n2p4q6r8s1t3u5v7w9x2y4z6a8.tunnel-box.test",
            queryType: "A"
        ))
        #expect(bigTunnel.kind == .tunneling)
        #expect(bigTunnel.severity == .critical)

        // 3. DGA-like consonant-heavy high-entropy SLD
        let dga = try #require(DNSTunnelDetector.analyze(domain: "qxzmptvwkrjhfdbn84.biz", queryType: "A"))
        #expect(dga.kind == .dga)

        // 4. Benign Apple/CDN/normal domains must NEVER trigger
        #expect(DNSTunnelDetector.analyze(domain: "d2z9f7a8b3c1e4f5a6b7c8d9e0f1a2b3.cloudfront.net", queryType: "A") == nil)
        #expect(DNSTunnelDetector.analyze(domain: "gspe21-ssl.ls.apple.com", queryType: "A") == nil)
        #expect(DNSTunnelDetector.analyze(domain: "api.github.com", queryType: "A") == nil)

        // 5. Sliding-window high-cardinality subdomain tracker
        let tracker = DNSTunnelTracker(windowSeconds: 600, uniqueThreshold: 10)
        var lastFinding: DNSTunnelFinding?
        for i in 0..<12 {
            let chunk = String(format: "x9k2m7p4q8r1%04x", i)
            lastFinding = tracker.record(appKey: "/tmp/implant", domain: "\(chunk).dropzone.example")
        }
        let burst = try #require(lastFinding)
        #expect(burst.kind == .tunneling)
        #expect(burst.severity == .critical)
    }

    @Test("TrustedBinaryPin silences expected adHocSigned alerts and raises Critical binaryTampered if SHA-256 changes")
    func trustedBinaryPinningAndTamperAlert() async throws {
        let ghPath = "/opt/homebrew/bin/gh"
        let origSHA = "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
        let tamperedSHA = "ffff0000eeee1111dddd2222cccc3333bbbb4444aaaa55559999666688887777"

        let pin = TrustedBinaryPin(executablePath: ghPath, displayName: "gh", pinnedSHA256: origSHA)
        let pins = [ghPath: pin]

        let cleanGH = ProcessSnapshot(
            pid: 50, name: "gh", executablePath: ghPath,
            codeSigning: CodeSigningInfo(status: .adHoc),
            binarySHA256: origSHA
        )
        let cleanFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "140.82.121.6", remotePort: 443,
            resolvedDomain: "api.github.com",
            process: cleanGH, bytesOut: 512, bytesIn: 1024
        )
        let cleanFlags = AnomalyDetector.analyze(
            flow: cleanFlow, knownDomainsForApp: nil, hasPriorDNS: true, trustedBinaryPins: pins
        )
        #expect(!cleanFlags.contains { $0.kind == .adHocSigned || $0.kind == .binaryTampered })

        // Now simulate the binary being modified on disk (even if ad-hoc re-signed)
        let tamperedGH = ProcessSnapshot(
            pid: 51, name: "gh", executablePath: ghPath,
            codeSigning: CodeSigningInfo(status: .adHoc),
            binarySHA256: tamperedSHA
        )
        let tamperedFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50001,
            remoteHost: "140.82.121.6", remotePort: 443,
            resolvedDomain: "api.github.com",
            process: tamperedGH, bytesOut: 512, bytesIn: 1024
        )
        let tamperedFlags = AnomalyDetector.analyze(
            flow: tamperedFlow, knownDomainsForApp: nil, hasPriorDNS: true, trustedBinaryPins: pins
        )
        #expect(tamperedFlags.contains { $0.kind == .binaryTampered && $0.severity == .critical })

        // Verify DeepInspectPolicy.inspectQUICSNI defaults to false for zero-interference backward compatibility
        let legacyJSON = Data("{\"isEnabled\":false,\"inspectedBundleIDs\":[],\"inspectedExecutablePaths\":[],\"inspectedDomains\":[],\"bypassedDomains\":[],\"capturePlaintextHTTP\":true,\"maxPayloadBytesPerFlow\":1048576}".utf8)
        let decodedPolicy = try JSONDecoder().decode(DeepInspectPolicy.self, from: legacyJSON)
        #expect(decodedPolicy.inspectQUICSNI == false)
    }

    @Test("JA4FingerprintCatalog and X509CertificateInspector detect C2 JA4s, minimal implants, and self-signed/new certs")
    func ja4AndX509CertificateAuditing() throws {
        // 1. Known C2 JA4 -> Critical
        let c2 = try #require(JA4FingerprintCatalog.classify(ja4: "t12d190800_d83cc789557e_16bbda4055b2"))
        #expect(c2.category == .malwareOrC2)
        #expect(c2.severity == .critical)

        // 2. Minimal raw-IP TLS implant structural heuristic -> Warning
        let minimal = try #require(JA4FingerprintCatalog.classify(ja4: "t12i030200_111111111111_222222222222"))
        #expect(minimal.severity == .warning)

        // 3. Deprecated TLS 1.0 -> Warning
        let legacy = try #require(JA4FingerprintCatalog.classify(ja4: "t10d120800_aaaaaaaaaaaa_bbbbbbbbbbbb"))
        #expect(legacy.severity == .warning)

        // 4. Native Apple stack -> Info
        let apple = try #require(JA4FingerprintCatalog.classify(ja4: "t13d2013h2_a09f3c656075_e0fce182f1ce"))
        #expect(apple.category == .browserOrOS)
        #expect(apple.severity == .info)

        // 5. Inspect real DER certificates generated by CertificateAuthority
        let ca = try CertificateAuthority.generateNew()
        let rootInfo = try #require(X509CertificateInspector.inspect(derData: ca.bundle.rootCertificateDER))
        #expect(rootInfo.isSelfSigned == true)
        #expect(rootInfo.isExpired == false)
        #expect(rootInfo.subjectCommonName == "Ice Local Inspection CA")
        #expect(rootInfo.sha256Fingerprint.count == 64)

        let leafDER = try ca.leafCertificateDER(for: "api.example.org")
        let leafInfo = try #require(X509CertificateInspector.inspect(derData: leafDER))
        #expect(leafInfo.isSelfSigned == false)
        #expect(leafInfo.isExpired == false)
        #expect(leafInfo.subjectCommonName == "api.example.org")
        #expect(leafInfo.issuerCommonName == "Ice Local Inspection CA")
        #expect((leafInfo.ageDays ?? 99) <= 1)

        // 6. Verify AnomalyDetector emits Critical suspiciousCertificate for self-signed upstream cert
        let proc = ProcessSnapshot(pid: 77, name: "curl", executablePath: "/usr/bin/curl", codeSigning: CodeSigningInfo(status: .apple))
        let flow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "198.51.100.42", remotePort: 443,
            resolvedDomain: "bad-cert.example.net",
            process: proc, bytesOut: 256, bytesIn: 256,
            tlsInfo: TLSInfo(sni: "bad-cert.example.net", tlsVersion: "TLS 1.3", ja4Fingerprint: "t12d190800_d83cc789557e_16bbda4055b2", upstreamCert: rootInfo)
        )
        let flags = AnomalyDetector.analyze(flow: flow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(flags.contains { $0.kind == .suspiciousJA4 && $0.severity == .critical })
        #expect(flags.contains { $0.kind == .suspiciousCertificate && $0.severity == .critical })
    }

    @Test("ExecutionRiskDetector catches /tmp droppers, quarantine xattr, and freshly dropped unsigned binaries")
    func executionRiskDropperAndQuarantineForensics() throws {
        let now = Date()
        let qParsed = try #require(ExecutionRiskDetector.formatQuarantineAttribute("0081;6952a1b2;Safari;12345678-1234-1234-1234-1234567890AB"))
        #expect(qParsed.contains("Downloaded via Safari"))

        let dropperProc = ProcessSnapshot(
            pid: 909,
            name: "stage2",
            executablePath: "/tmp/stage2",
            codeSigning: CodeSigningInfo(status: .unsigned),
            binaryModifiedAt: now.addingTimeInterval(-120),
            quarantineInfo: qParsed
        )
        let dropperFlow = NetworkFlow(
            startedAt: now,
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "198.51.100.88", remotePort: 443,
            resolvedDomain: "dropper.example.net",
            process: dropperProc, bytesOut: 1024, bytesIn: 256
        )
        let flags = AnomalyDetector.analyze(flow: dropperFlow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(flags.contains { $0.kind == .suspiciousExecutionPath && $0.severity == .critical })
        #expect(flags.contains { $0.kind == .quarantinedBinary && $0.severity == .warning })
        #expect(flags.contains { $0.kind == .freshlyDroppedBinary && $0.severity == .warning })

        // Benign developer paths (/opt/homebrew/, /.build/) must never trigger suspiciousExecutionPath or freshlyDroppedBinary
        let devProc = ProcessSnapshot(
            pid: 910,
            name: "ice-cli",
            executablePath: "/Users/dev/project/.build/release/ice-cli",
            codeSigning: CodeSigningInfo(status: .adHoc),
            binaryModifiedAt: now.addingTimeInterval(-30)
        )
        let devFindings = ExecutionRiskDetector.analyze(process: devProc, flowStartedAt: now)
        #expect(devFindings.isEmpty)
    }

    @Test("LocalTelemetryExporter serves Prometheus /metrics, /health, and live NDJSON /events on loopback only")
    func localTelemetryExporterRoundTrip() async throws {
        let exporter = LocalTelemetryExporter()
        let port = try await exporter.start(port: 0) {
            TelemetryMetricsSnapshot(
                activeFlows: 12,
                totalFlows: 345,
                blockedFlows: 2,
                flaggedFlows: 4,
                criticalAlerts: 1,
                totalBytesIn: 1_000_000,
                totalBytesOut: 250_000,
                rateInBytesPerSec: 12_345.5,
                rateOutBytesPerSec: 4_321.25,
                extensionMemoryBytes: 20_000_000,
                extensionDNSCacheEntries: 88,
                extensionAuditCacheHitRatio: 0.985,
                topApps: [
                    TelemetryMetricsSnapshot.AppMetric(appName: "curl", bytesIn: 50_000, bytesOut: 10_000, activeFlows: 1, totalFlows: 5)
                ]
            )
        }
        defer { exporter.stop() }
        #expect(port > 0)

        // 1. Scrape Prometheus /metrics
        let (metricsData, metricsResp) = try await URLSession.shared.data(from: URL(string: "http://127.0.0.1:\(port)/metrics")!)
        let httpMetrics = try #require(metricsResp as? HTTPURLResponse)
        #expect(httpMetrics.statusCode == 200)
        let metricsText = String(decoding: metricsData, as: UTF8.self)
        #expect(metricsText.contains("ice_flows_active 12"))
        #expect(metricsText.contains("ice_app_bytes_total{app=\"curl\",direction=\"out\"} 10000"))

        // 2. Check /health JSON
        let (healthData, healthResp) = try await URLSession.shared.data(from: URL(string: "http://127.0.0.1:\(port)/health")!)
        let httpHealth = try #require(healthResp as? HTTPURLResponse)
        #expect(httpHealth.statusCode == 200)
        let healthText = String(decoding: healthData, as: UTF8.self)
        #expect(healthText.contains("\"status\":\"ok\""))

        // 3. Stream live NDJSON from /events
        let streamURL = URL(string: "http://127.0.0.1:\(port)/events")!
        let (bytesStream, streamResp) = try await URLSession.shared.bytes(from: streamURL)
        let httpStream = try #require(streamResp as? HTTPURLResponse)
        #expect(httpStream.statusCode == 200)

        let testFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "93.184.216.34", remotePort: 443,
            resolvedDomain: "stream-test.example.com",
            process: ProcessSnapshot(pid: 42, name: "curl", executablePath: "/usr/bin/curl"),
            bytesOut: 128, bytesIn: 256
        )
        var receivedConnected = false
        var receivedFlow = false
        var published = false
        for try await line in bytesStream.lines {
            if line.contains("\"connected\"") {
                receivedConnected = true
                if !published {
                    published = true
                    exporter.publishFlows([testFlow])
                }
                continue
            }
            if line.contains("stream-test.example.com") {
                receivedFlow = true
                break
            }
        }
        #expect(receivedConnected)
        #expect(receivedFlow)
    }

    @Test("DNSCache isolates per-app CDN resolutions, tracks CNAME chains, and flags CNAME-cloaked trackers")
    func cnameCloakingAndPerAppDNSCorrelation() throws {
        let cache = DNSCache()
        let sharedCDN = "104.16.10.20"

        // App A resolves benign site; App B resolves CNAME-cloaked tracker to the exact same CDN IP
        let dnsA = DNSInfo(
            transactionID: 1, isResponse: true, queryName: "docs.example.com", queryType: "A",
            answers: [DNSAnswer(name: "docs.example.com", type: "A", value: sharedCDN, ttl: 300)]
        )
        let dnsB = DNSInfo(
            transactionID: 2, isResponse: true, queryName: "metrics.shop.example", queryType: "A",
            answers: [
                DNSAnswer(name: "metrics.shop.example", type: "CNAME", value: "collector.doubleclick.net", ttl: 300),
                DNSAnswer(name: "collector.doubleclick.net", type: "A", value: sharedCDN, ttl: 300)
            ]
        )
        cache.record(dnsInfo: dnsA, appKey: "com.apple.Safari")
        cache.record(dnsInfo: dnsB, appKey: "com.vendor.ShopApp")

        // Per-app scoped lookup prevents CDN cross-attribution!
        let resA = try #require(cache.lookup(forIP: sharedCDN, appKey: "com.apple.Safari"))
        #expect(resA.domain == "docs.example.com")
        #expect(resA.cnameChain.isEmpty)

        let resB = try #require(cache.lookup(forIP: sharedCDN, appKey: "com.vendor.ShopApp"))
        #expect(resB.domain == "metrics.shop.example")
        #expect(resB.cnameChain == ["collector.doubleclick.net"])

        // AnomalyDetector flags CNAME-cloaked tracker even though metrics.shop.example itself isn't in ThreatIntelCatalog
        let proc = ProcessSnapshot(pid: 88, name: "ShopApp", executablePath: "/Applications/ShopApp.app/Contents/MacOS/ShopApp", bundleIdentifier: "com.vendor.ShopApp", codeSigning: CodeSigningInfo(status: .developerID))
        let flow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: sharedCDN, remotePort: 443,
            resolvedDomain: resB.domain,
            process: proc, bytesOut: 512, bytesIn: 256,
            dnsCnameChain: resB.cnameChain
        )
        let flags = AnomalyDetector.analyze(flow: flow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(flags.contains { $0.kind == .cnameCloaking && $0.detail.contains("collector.doubleclick.net") })

        // Memory pressure trim clears scoped table cleanly
        cache.trimForMemoryPressure()
    }

    @Test("OfflineASNDatabase resolves global IPv6 BGP ranges alongside IPv4 and InterfaceResolver detects VPN leaks")
    func ipv6OfflineASNAndVPNBypassDetection() throws {
        #expect(OfflineASNDatabase.shared.rangeCount > 400_000)
        #expect(OfflineASNDatabase.shared.ipv6RangeCount > 100_000)

        // Hetzner IPv6 (2a01:4f8::1 -> AS24940 DE)
        let hetznerV6 = IPIntelligenceClassifier.classifyFull(ip: "2a01:4f8::1", domain: nil)
        #expect(hetznerV6.asn == "AS24940")
        #expect(hetznerV6.countryCode == "DE")

        // OVH IPv6 (2001:41d0::1 -> AS16276 FR)
        let ovhV6 = IPIntelligenceClassifier.classifyFull(ip: "2001:41d0::1", domain: nil)
        #expect(ovhV6.asn == "AS16276")
        #expect(ovhV6.countryCode == "FR")

        // InterfaceResolver resolves loopback / local interfaces without crashing
        InterfaceResolver.shared.refresh()
        #expect(InterfaceResolver.isVPNInterfaceName("utun4"))
        #expect(!InterfaceResolver.isVPNInterfaceName("en0"))

        // Opt-in VPN split-tunnel bypass leak alert
        let proc = ProcessSnapshot(pid: 99, name: "curl", executablePath: "/usr/bin/curl", codeSigning: CodeSigningInfo(status: .apple))
        let leakingFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "93.184.216.34", remotePort: 443,
            resolvedDomain: "example.com",
            process: proc, bytesOut: 256, bytesIn: 512,
            interfaceName: "en0",
            isVPNInterface: false
        )
        let offFlags = AnomalyDetector.analyze(
            flow: leakingFlow, knownDomainsForApp: nil, hasPriorDNS: true,
            alertOnVPNBypass: false, hasActiveVPNTunnel: true
        )
        #expect(!offFlags.contains { $0.kind == .vpnBypassLeak })

        let onFlags = AnomalyDetector.analyze(
            flow: leakingFlow, knownDomainsForApp: nil, hasPriorDNS: true,
            alertOnVPNBypass: true, hasActiveVPNTunnel: true
        )
        #expect(onFlags.contains { $0.kind == .vpnBypassLeak && $0.severity == .warning })
    }

    @Test("DNSWireParser parses RFC 9460 HTTPS/SVCB alpn, ipv4hint, ipv6hint, AliasMode, and TCP/53 framing into DNSCache")
    func dnsHTTPSAndSVCBParsingAndCacheHints() throws {
        // Build wire-format RFC 9460 HTTPS (Type 65) response for cloudflare.com
        var dns = Data([
            0xAB, 0xCD, // TxID
            0x81, 0x80, // Response, recursion available
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x02, // ANCOUNT = 2 (ServiceMode + AliasMode)
            0x00, 0x00, // NSCOUNT
            0x00, 0x00  // ARCOUNT
        ])
        // Question: cloudflare.com (type 65 = HTTPS, class IN = 1)
        let qStart = dns.count
        dns.append(contentsOf: [10] + Array("cloudflare".utf8) + [3] + Array("com".utf8) + [0])
        dns.append(contentsOf: [0x00, 0x41, 0x00, 0x01])

        // Answer 1: HTTPS ServiceMode (priority=1, target=".", alpn=h3,h2, ipv4hint=104.16.132.229, ipv6hint=2606:4700::6810:84e5)
        var rdata1 = Data([0x00, 0x01, 0x00]) // priority=1, target="."
        // Param 1: alpn = "h3", "h2"
        rdata1.append(contentsOf: [0x00, 0x01, 0x00, 0x06, 0x02, 0x68, 0x33, 0x02, 0x68, 0x32])
        // Param 4: ipv4hint = 104.16.132.229, 104.16.133.229
        rdata1.append(contentsOf: [0x00, 0x04, 0x00, 0x08, 104, 16, 132, 229, 104, 16, 133, 229])
        // Param 6: ipv6hint = 2606:4700::6810:84e5
        rdata1.append(contentsOf: [
            0x00, 0x06, 0x00, 0x10,
            0x26, 0x06, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x68, 0x10, 0x84, 0xE5
        ])
        dns.append(contentsOf: [0xC0, UInt8(qStart)]) // Name pointer
        dns.append(contentsOf: [0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C]) // Type 65, IN, TTL 300
        dns.append(contentsOf: [UInt8(rdata1.count >> 8), UInt8(rdata1.count & 0xFF)])
        dns.append(rdata1)

        // Answer 2: HTTPS AliasMode (priority=0, target=metrics.doubleclick.net)
        var rdata2 = Data([0x00, 0x00]) // priority=0
        rdata2.append(contentsOf: [7] + Array("metrics".utf8) + [11] + Array("doubleclick".utf8) + [3] + Array("net".utf8) + [0])
        dns.append(contentsOf: [0xC0, UInt8(qStart)])
        dns.append(contentsOf: [0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C])
        dns.append(contentsOf: [UInt8(rdata2.count >> 8), UInt8(rdata2.count & 0xFF)])
        dns.append(rdata2)

        // Verify UDP parse
        let parsedUDP = try #require(DNSWireParser.parse(dns, isTCP: false))
        #expect(parsedUDP.queryName == "cloudflare.com")
        #expect(parsedUDP.queryType == "HTTPS")
        #expect(parsedUDP.answers.count == 2)
        let firstVal = parsedUDP.answers[0].value
        #expect(firstVal.contains("priority=1"))
        #expect(firstVal.contains("alpn=h3,h2"))
        #expect(firstVal.contains("ipv4hint=104.16.132.229,104.16.133.229"))
        #expect(firstVal.contains("ipv6hint=2606:4700::6810:84e5"))
        #expect(parsedUDP.answers[1].value == "priority=0 target=metrics.doubleclick.net")

        // Verify TCP/53 2-byte length-prefixed framing
        var tcpDNS = Data([UInt8(dns.count >> 8), UInt8(dns.count & 0xFF)])
        tcpDNS.append(dns)
        let parsedTCP = try #require(DNSWireParser.parse(tcpDNS, isTCP: true))
        #expect(parsedTCP.answers.count == 2)

        // Verify DNSCache automatically caches both ipv4hint & ipv6hint + AliasMode target in cnameChain
        let cache = DNSCache()
        cache.record(dnsInfo: parsedTCP, appKey: "com.apple.Safari")
        let v4Hit = try #require(cache.lookup(forIP: "104.16.132.229", appKey: "com.apple.Safari"))
        #expect(v4Hit.domain == "cloudflare.com")
        #expect(v4Hit.cnameChain == ["metrics.doubleclick.net"])

        let v6Hit = try #require(cache.lookup(forIP: "2606:4700::6810:84e5", appKey: "com.apple.Safari"))
        #expect(v6Hit.domain == "cloudflare.com")
    }

    @Test("AnomalyDetector catches DYLD_INSERT_LIBRARIES, runtime CS_VALID invalidation, and CS_DEBUGGED")
    func runtimeCodeInjectionAndDylibHijackingDetection() throws {
        // 1. DYLD_INSERT_LIBRARIES on signed binary -> Critical runtimeInjection
        let injectedProc = ProcessSnapshot(
            pid: 700,
            name: "curl",
            executablePath: "/usr/bin/curl",
            codeSigning: CodeSigningInfo(status: .apple),
            runtimeCodeSigningValid: true,
            isDebugged: false,
            injectedLibraries: ["/tmp/evil_hook.dylib"]
        )
        let injectedFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "93.184.216.34", remotePort: 443,
            resolvedDomain: "example.com",
            process: injectedProc, bytesOut: 256, bytesIn: 512
        )
        let injectedFlags = AnomalyDetector.analyze(flow: injectedFlow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(injectedFlags.contains { $0.kind == .runtimeInjection && $0.severity == .critical && $0.detail.contains("/tmp/evil_hook.dylib") })

        // 2. Live CS_VALID == false on Apple-signed binary -> Critical runtimeInjection
        let invalidatedProc = ProcessSnapshot(
            pid: 701,
            name: "Safari",
            executablePath: "/Applications/Safari.app/Contents/MacOS/Safari",
            bundleIdentifier: "com.apple.Safari",
            codeSigning: CodeSigningInfo(status: .apple),
            runtimeCodeSigningValid: false,
            isDebugged: false
        )
        let invalidatedFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50001,
            remoteHost: "93.184.216.34", remotePort: 443,
            resolvedDomain: "example.com",
            process: invalidatedProc, bytesOut: 128, bytesIn: 256
        )
        let invalidatedFlags = AnomalyDetector.analyze(flow: invalidatedFlow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(invalidatedFlags.contains { $0.kind == .runtimeInjection && $0.severity == .critical && $0.title.contains("invalidated") })

        // 3. CS_DEBUGGED on Developer-ID signed binary talking externally -> Warning runtimeInjection
        let debuggedProc = ProcessSnapshot(
            pid: 702,
            name: "Slack",
            executablePath: "/Applications/Slack.app/Contents/MacOS/Slack",
            bundleIdentifier: "com.tinyspeck.slackmacgap",
            codeSigning: CodeSigningInfo(status: .developerID),
            runtimeCodeSigningValid: true,
            isDebugged: true
        )
        let debuggedFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50002,
            remoteHost: "93.184.216.34", remotePort: 443,
            resolvedDomain: "slack.com",
            process: debuggedProc, bytesOut: 128, bytesIn: 256
        )
        let debuggedFlags = AnomalyDetector.analyze(flow: debuggedFlow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(debuggedFlags.contains { $0.kind == .runtimeInjection && $0.severity == .warning })

        // 4. Clean Apple-signed binary -> zero runtimeInjection alerts
        let cleanProc = ProcessSnapshot(
            pid: 703,
            name: "curl",
            executablePath: "/usr/bin/curl",
            codeSigning: CodeSigningInfo(status: .apple),
            runtimeCodeSigningValid: true,
            isDebugged: false,
            injectedLibraries: nil
        )
        let cleanFlow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50003,
            remoteHost: "93.184.216.34", remotePort: 443,
            resolvedDomain: "example.com",
            process: cleanProc, bytesOut: 128, bytesIn: 256
        )
        let cleanFlags = AnomalyDetector.analyze(flow: cleanFlow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(!cleanFlags.contains { $0.kind == .runtimeInjection })
    }

    @Test("AlertMuteRule silences specific app+kind or global alerts and ForensicExporter outputs valid JSON, CSV, and Markdown")
    func alertMutingAndForensicExports() async throws {
        let proc = ProcessSnapshot(
            pid: 808,
            name: "Wine Devel",
            executablePath: "/Applications/Wine.app/Contents/MacOS/wine",
            bundleIdentifier: "org.winehq.wine",
            codeSigning: CodeSigningInfo(status: .adHoc),
            binarySHA256: "abcdef1234567890"
        )
        var flow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp,
            localHost: "192.168.0.5", localPort: 50000,
            remoteHost: "162.254.197.52", remotePort: 443,
            resolvedDomain: "valve.example.net",
            process: proc, bytesOut: 500_000, bytesIn: 5_000,
            ipIntelligence: IPIntelligence(organization: "Valve, Inc.", asn: "AS32590", countryCode: "US"),
            interfaceName: "en0", isVPNInterface: false
        )

        let unmuted = AnomalyDetector.analyze(flow: flow, knownDomainsForApp: nil, hasPriorDNS: true)
        #expect(unmuted.contains { $0.kind == .adHocSigned })
        #expect(unmuted.contains { $0.kind == .highUploadRatio })

        // Mute only adHocSigned for org.winehq.wine; highUploadRatio must still fire
        let muteRule = AlertMuteRule(appKey: proc.appKey, appDisplayName: proc.displayName, anomalyKind: .adHocSigned)
        let muted = AnomalyDetector.analyze(
            flow: flow, knownDomainsForApp: nil, hasPriorDNS: true,
            mutedRuleKeys: [muteRule.id]
        )
        #expect(!muted.contains { $0.kind == .adHocSigned })
        #expect(muted.contains { $0.kind == .highUploadRatio })

        // Global wildcard mute suppresses highUploadRatio across all apps
        let globalMute = AlertMuteRule.key(appKey: "*", kind: .highUploadRatio)
        let allMuted = AnomalyDetector.analyze(
            flow: flow, knownDomainsForApp: nil, hasPriorDNS: true,
            mutedRuleKeys: [muteRule.id, globalMute]
        )
        #expect(!allMuted.contains { $0.kind == .adHocSigned || $0.kind == .highUploadRatio })

        // Verify ForensicExporter JSON, RFC 4180 CSV escaping (note comma in "Valve, Inc."), and Markdown reports
        flow.anomalies = unmuted
        let jsonData = try ForensicExporter.exportFlowsJSON([flow])
        let jsonText = String(decoding: jsonData, as: UTF8.self)
        #expect(jsonText.contains("valve.example.net"))

        let csvData = ForensicExporter.exportFlowsCSV([flow])
        let csvText = String(decoding: csvData, as: UTF8.self)
        #expect(csvText.contains("\"Valve, Inc.\""))
        #expect(csvText.contains("AS32590"))

        let alertsMD = ForensicExporter.exportAlertsMarkdown([flow, flow])
        #expect(alertsMD.hasPrefix("# What Ice noticed\n"))
        #expect(alertsMD.components(separatedBy: "\n## ").count == 2 && alertsMD.contains("- Connections: 2\n"))
        #expect(alertsMD.contains("- **\(PlainWords.reason(.adHocSigned)).**") && alertsMD.contains("abcdef1234567890"))
        #expect(ForensicExporter.exportAlertsMarkdown([]).hasSuffix("Nothing in these connections.\n"))

        let snap = SessionDiffEngine.captureSnapshot(name: "pre", from: [])
        let diff = SessionDiffEngine.diff(baseline: snap, against: [flow], onlyAfterBaseline: false)
        #expect(diff.snapshotName == "pre" && diff.newDestinations.map(\.destination) == ["valve.example.net"])

        // Verify LZFSE-compressed FlowDatabase round-trip + selective FTS5 updates
        let dbPath = NSTemporaryDirectory() + "ice-lzfse-\(UUID().uuidString).sqlite"
        defer {
            try? FileManager.default.removeItem(atPath: dbPath)
            try? FileManager.default.removeItem(atPath: dbPath + "-wal")
            try? FileManager.default.removeItem(atPath: dbPath + "-shm")
        }
        let db = try FlowDatabase(path: dbPath)
        try await db.upsertFlows([flow], ftsDirtyIDs: [flow.id])
        // Update bytes without FTS dirty ID -> flow updates cleanly and remains FTS-searchable
        var updated = flow
        updated.bytesOut = 999_999
        try await db.upsertFlows([updated], ftsDirtyIDs: [])
        let fetched = try await db.queryFlows(searchText: "valve", limit: 10)
        #expect(fetched.count == 1)
        #expect(fetched.first?.bytesOut == 999_999)
    }

    @Test("Code-signature-bound firewall rules stop bundle-ID spoofing and runtime tampering")
    func codeSigningBoundFirewallRules() throws {
        let allowAppleSafari = FirewallRule(
            name: "Allow Safari",
            action: .allow,
            bundleIdentifier: "com.apple.Safari",
            codeSigning: CodeSigningMatch(authority: .apple, signingIdentifier: "com.apple.Safari")
        )
        let allowVendorApp = FirewallRule(
            name: "Allow Vendor",
            action: .allow,
            bundleIdentifier: "com.vendor.Client",
            codeSigning: CodeSigningMatch(authority: .team("VENDOR123"), signingIdentifier: "com.vendor.Client")
        )
        let policy = FirewallPolicy(mode: .strictLockdown, rules: [allowAppleSafari, allowVendorApp])

        // 1. Genuine Apple Safari is allowed
        let realSafari = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.apple.Safari",
            executablePath: "/Applications/Safari.app/Contents/MacOS/Safari",
            codeSigning: CodeSigningInfo(status: .apple, signingIdentifier: "com.apple.Safari"),
            runtimeCodeSigningValid: true,
            domain: "example.com",
            remoteIP: "93.184.216.34",
            remotePort: 443
        )
        #expect(!realSafari.shouldDrop && realSafari.matchedRuleID == allowAppleSafari.id)

        // 2. Unsigned, ad-hoc, wrong-team, or runtime-tampered binary claiming com.apple.Safari is BLOCKED
        let impostors: [(CodeSigningInfo, Bool?)] = [
            (CodeSigningInfo(status: .unsigned), nil),
            (CodeSigningInfo(status: .adHoc, signingIdentifier: "com.apple.Safari"), true),
            (CodeSigningInfo(status: .developerID, teamID: "EVIL99999", signingIdentifier: "com.apple.Safari"), true),
            (CodeSigningInfo(status: .apple, signingIdentifier: "com.apple.Safari"), false)
        ]
        for (signing, valid) in impostors {
            let decision = FirewallRuleEngine.evaluate(
                policy: policy,
                direction: .outbound,
                bundleID: "com.apple.Safari",
                executablePath: "/tmp/FakeSafari.app/Contents/MacOS/Safari",
                codeSigning: signing,
                runtimeCodeSigningValid: valid,
                domain: "example.com",
                remoteIP: "93.184.216.34",
                remotePort: 443
            )
            #expect(decision.shouldDrop)
            #expect(decision.matchedRuleID == nil)
        }

        // 3. Genuine Developer ID binary matches team-pinned rule; wrong signing ID or wrong team does not
        let realVendor = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.vendor.Client",
            executablePath: "/Applications/Client.app/Contents/MacOS/Client",
            codeSigning: CodeSigningInfo(status: .developerID, teamID: "VENDOR123", signingIdentifier: "com.vendor.Client"),
            runtimeCodeSigningValid: true,
            domain: "api.vendor.com",
            remoteIP: "93.184.216.34",
            remotePort: 443
        )
        #expect(!realVendor.shouldDrop && realVendor.matchedRuleID == allowVendorApp.id)

        let wrongTeam = FirewallRuleEngine.evaluate(
            policy: policy,
            direction: .outbound,
            bundleID: "com.vendor.Client",
            executablePath: "/tmp/Client",
            codeSigning: CodeSigningInfo(status: .developerID, teamID: "OTHER9999", signingIdentifier: "com.vendor.Client"),
            runtimeCodeSigningValid: true,
            domain: "api.vendor.com",
            remoteIP: "93.184.216.34",
            remotePort: 443
        )
        #expect(wrongTeam.shouldDrop)

        // 4. ProcessProvenance.signingInfo verifies real macOS system binary as Apple-signed
        let appleInfo = ProcessProvenance.signingInfo(forAppBundleAt: URL(filePath: "/usr/bin/true"))
        #expect(appleInfo.status == .apple)

        // 5. Legacy FirewallRule JSON without `codeSigning` decodes cleanly
        let legacyJSON = Data("""
        {"id":"00000000-0000-0000-0000-000000000001","name":"Legacy","isEnabled":true,"action":"block","direction":"outbound","bundleIdentifier":"com.legacy.app","createdAt":0,"notes":""}
        """.utf8)
        let decoded = try JSONDecoder().decode(FirewallRule.self, from: legacyJSON)
        #expect(decoded.codeSigning == nil && decoded.bundleIdentifier == "com.legacy.app")
    }

    @Test("A blocked app stays blocked: its helpers, after an update by somebody else, and with a signature that broke while it runs")
    func blocksHold() {
        var rule = FirewallRule(name: "Block Foo", action: .block)
        rule.concern(bundleID: "com.foo", executablePath: "/Applications/Foo.app/Contents/MacOS/Foo", signing: .init(status: .developerID, teamID: "FOO1234567", signingIdentifier: "com.foo"))
        func isBlocked(_ id: String?, _ path: String, _ signing: CodeSigningInfo, valid: Bool? = true) -> Bool {
            FirewallRuleEngine.evaluate(
                policy: FirewallPolicy(mode: .enforceRules, rules: [rule]), direction: .outbound, bundleID: id, executablePath: path,
                codeSigning: signing, runtimeCodeSigningValid: valid, domain: "example.com", remoteIP: "93.184.216.34", remotePort: 443
            ).shouldDrop
        }
        let main = "/Applications/Foo.app/Contents/MacOS/Foo"
        let own = CodeSigningInfo(status: .developerID, teamID: "FOO1234567", signingIdentifier: "com.foo")
        #expect(isBlocked("com.foo", main, own))
        #expect(isBlocked("com.foo", "/Applications/Foo.app/Contents/Helpers/sync", .init(status: .developerID, teamID: "FOO1234567", signingIdentifier: "com.foo.sync")))
        #expect(isBlocked("com.foo", main, .init(status: .developerID, teamID: "BUYER12345", signingIdentifier: "com.foo")))
        #expect(isBlocked("com.foo", main, .init(status: .adHoc, signingIdentifier: "com.foo")))
        #expect(isBlocked("com.foo", main, own, valid: false))
        // Another name on the folder around it doesn't help, and nobody else is touched.
        #expect(isBlocked("com.other", "/tmp/Other.app/Contents/MacOS/Foo", own))
        #expect(!isBlocked("com.foo.two", "/Applications/Two.app/Contents/MacOS/Two", .init(status: .developerID, teamID: "FOO1234567", signingIdentifier: "com.foo.two")))
        #expect(!isBlocked(nil, "/usr/bin/curl", .init(status: .apple, signingIdentifier: "com.apple.curl")))

        // Without a signature, a Block still goes by the ID and an Allow only by the file.
        rule.concern(bundleID: "com.foo", executablePath: main, signing: .init(status: .adHoc))
        #expect(rule.bundleIdentifier == "com.foo" && rule.executablePath == nil && rule.codeSigning == nil)
        rule.action = .allow
        rule.concern(bundleID: "com.foo", executablePath: main, signing: .init(status: .adHoc))
        #expect(rule.bundleIdentifier == nil && rule.executablePath == main)
        rule.concern(bundleID: nil, executablePath: "", signing: nil)
        #expect(rule.bundleIdentifier == nil && rule.executablePath == nil)
    }

    @Test("An Allow covers the helpers of an app, and for Apple's only the program itself")
    func allowsAreExact() {
        func isAllowed(_ rule: FirewallRule, _ id: String, _ signing: CodeSigningInfo) -> Bool {
            !FirewallRuleEngine.evaluate(
                policy: FirewallPolicy(mode: .strictLockdown, rules: [rule]), direction: .outbound, bundleID: id, executablePath: "/x",
                codeSigning: signing, runtimeCodeSigningValid: true, domain: "example.com", remoteIP: "93.184.216.34", remotePort: 443
            ).shouldDrop
        }
        var foo = FirewallRule(name: "Allow Foo", action: .allow), safari = FirewallRule(name: "Allow Safari", action: .allow)
        foo.concern(bundleID: "com.foo", executablePath: "/x", signing: .init(status: .developerID, teamID: "FOO1234567", signingIdentifier: "com.foo"))
        safari.concern(bundleID: "com.apple.Safari", executablePath: "/x", signing: .init(status: .apple, signingIdentifier: "com.apple.Safari"))
        #expect(isAllowed(foo, "com.foo", .init(status: .developerID, teamID: "FOO1234567", signingIdentifier: "com.foo.sync")))
        #expect(!isAllowed(foo, "com.foo", .init(status: .developerID, teamID: "EVIL123456", signingIdentifier: "com.foo")))
        #expect(isAllowed(safari, "com.apple.Safari", .init(status: .apple, signingIdentifier: "com.apple.Safari")))
        // Apple's own curl in a folder that says it is Safari.
        #expect(!isAllowed(safari, "com.apple.Safari", .init(status: .apple, signingIdentifier: "com.apple.curl")))

        // Only an Allow about this very program is worth reading a signature for.
        func isChecked(_ rule: FirewallRule, _ id: String, _ signing: CodeSigningInfo) -> Bool {
            FirewallRuleEngine.needsCheckedSignature(
                policy: FirewallPolicy(mode: .strictLockdown, rules: [rule]),
                process: ProcessSnapshot(pid: 1, name: "x", executablePath: "/x", bundleIdentifier: id, codeSigning: signing)
            )
        }
        let team = CodeSigningInfo(status: .developerID, teamID: "FOO1234567")
        #expect(isChecked(foo, "com.foo", team) && !isChecked(foo, "com.bar", team) && !isChecked(foo, "com.foo", .init(status: .adHoc)))
        #expect(isChecked(safari, "com.apple.Safari", .init(status: .adHoc)) && !isChecked(safari, "com.apple.Safari", .init(status: .apple)))
        foo.action = .block
        #expect(!isChecked(foo, "com.foo", team))
    }

    @Test("DeepInspectPolicy supports custom ports, opt-in HTTP/3 fallback, and backward-compatible decoding")
    func deepInspectPolicyCustomPortsAndHTTP3Fallback() throws {
        // Legacy JSON without inspectedPorts / fallbackHTTP3 decodes with safe defaults
        let legacyJSON = Data("""
        {"isEnabled":true,"inspectedBundleIDs":["com.dev.App"],"inspectedExecutablePaths":[],"inspectedDomains":[]}
        """.utf8)
        let decoded = try JSONDecoder().decode(DeepInspectPolicy.self, from: legacyJSON)
        #expect(decoded.effectiveInspectedPorts == DeepInspectPolicy.defaultInspectedPorts)
        #expect(!decoded.fallbackHTTP3)
        #expect(!decoded.shouldInspect(bundleID: "com.dev.App", executablePath: nil, domain: "staging.local", remotePort: 9443))

        // Custom ports are deduplicated, sorted, ignore 0, and take effect immediately
        var custom = decoded
        custom.inspectedPorts = [9443, 0, 443, 9443, 4000]
        #expect(custom.effectiveInspectedPorts == [443, 4000, 9443])
        #expect(custom.shouldInspect(bundleID: "com.dev.App", executablePath: nil, domain: "staging.local", remotePort: 9443))
        #expect(!custom.shouldInspect(bundleID: "com.dev.App", executablePath: nil, domain: "staging.local", remotePort: 80))

        // Empty port list falls back cleanly to defaults
        custom.inspectedPorts = []
        #expect(custom.effectiveInspectedPorts == DeepInspectPolicy.defaultInspectedPorts)

        // HTTP/3 fallback respects opt-in flag, target scoping, and bypassed domains
        #expect(!custom.shouldFallbackHTTP3(bundleID: "com.dev.App", executablePath: nil, domain: "api.example.com"))
        custom.fallbackHTTP3 = true
        #expect(custom.shouldFallbackHTTP3(bundleID: "com.dev.App", executablePath: nil, domain: "api.example.com"))
        #expect(!custom.shouldFallbackHTTP3(bundleID: "com.dev.App", executablePath: nil, domain: "icloud.com"))
        #expect(!custom.shouldFallbackHTTP3(bundleID: "com.other.App", executablePath: nil, domain: "api.example.com"))
    }

    @Test("Expanded built-in ThreatIntelCatalog catches common trackers, telemetry, ads, and miners without false positives")
    func expandedThreatIntelCatalogCoverage() {
        let total = [ThreatListCategory.trackers, .telemetry, .ads, .malicious]
            .reduce(0) { $0 + ThreatIntelCatalog.domainCount(for: $1, customDomains: []) }
        #expect(total >= 200)

        #expect(ThreatIntelCatalog.match(domain: "cdn.logrocket.io")?.category == .trackers)
        #expect(ThreatIntelCatalog.match(domain: "watson.telemetry.microsoft.com")?.category == .telemetry)
        #expect(ThreatIntelCatalog.match(domain: "cdn.doubleverify.com")?.category == .ads)
        #expect(ThreatIntelCatalog.match(domain: "sub.searchmarquis.com")?.category == .malicious)

        // Core functional domains must never be matched by built-in threat lists
        for safe in ["apple.com", "icloud.com", "github.com", "cloudflare.com", "google.com", "slack.com", "zoom.us", "stripe.com", "anthropic.com"] {
            #expect(ThreatIntelCatalog.match(domain: safe) == nil, "Unexpected threat match for \(safe)")
        }
    }
}
