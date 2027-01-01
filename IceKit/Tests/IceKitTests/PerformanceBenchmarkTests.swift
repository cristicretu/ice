import Foundation
import Testing
@testable import IceKit

@Suite("Performance Benchmarks & Concurrency Reliability")
struct PerformanceBenchmarkTests {

    // MARK: - Synthetic Fixtures

    private static func makeTLSClientHello(sni: String) -> Data {
        var extensions = Data()
        let hostBytes = Array(sni.utf8)
        var sniExt = Data()
        let listLen = UInt16(3 + hostBytes.count)
        sniExt.append(contentsOf: [UInt8(listLen >> 8), UInt8(listLen & 0xFF)])
        sniExt.append(0x00)
        sniExt.append(contentsOf: [UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)])
        sniExt.append(contentsOf: hostBytes)
        extensions.append(contentsOf: [0x00, 0x00, UInt8(sniExt.count >> 8), UInt8(sniExt.count & 0xFF)])
        extensions.append(sniExt)

        // ALPN: h2, http/1.1
        let alpnBody: [UInt8] = [0x00, 0x0C, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2F, 0x31, 0x2E, 0x31]
        extensions.append(contentsOf: [0x00, 0x10, 0x00, UInt8(alpnBody.count)])
        extensions.append(contentsOf: alpnBody)

        // supported_versions: GREASE 0x2a2a, TLS 1.3 (0x0304), TLS 1.2 (0x0303)
        extensions.append(contentsOf: [0x00, 0x2B, 0x00, 0x07, 0x06, 0x2A, 0x2A, 0x03, 0x04, 0x03, 0x03])

        // GREASE extension 0x4a4a + status_request + key_share dummy
        extensions.append(contentsOf: [0x4A, 0x4A, 0x00, 0x00])
        extensions.append(contentsOf: [0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00])
        extensions.append(contentsOf: [0x00, 0x33, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D])

        var body = Data()
        body.append(contentsOf: [0x03, 0x03]) // Legacy TLS 1.2
        body.append(Data(repeating: 0xAB, count: 32)) // Random
        body.append(0x20) // Session ID len 32
        body.append(Data(repeating: 0xCD, count: 32))

        // 16 cipher suites including GREASE
        let suites: [UInt16] = [
            0x1A1A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8,
            0xC02C, 0xC030, 0xC00A, 0xC009, 0xC013, 0xC014, 0x009C, 0x009D
        ]
        let suitesLen = UInt16(suites.count * 2)
        body.append(contentsOf: [UInt8(suitesLen >> 8), UInt8(suitesLen & 0xFF)])
        for s in suites {
            body.append(contentsOf: [UInt8(s >> 8), UInt8(s & 0xFF)])
        }
        body.append(contentsOf: [0x01, 0x00]) // Compression null
        let extLen = UInt16(extensions.count)
        body.append(contentsOf: [UInt8(extLen >> 8), UInt8(extLen & 0xFF)])
        body.append(extensions)

        var handshake = Data([0x01])
        let hsLen = body.count
        handshake.append(contentsOf: [UInt8((hsLen >> 16) & 0xFF), UInt8((hsLen >> 8) & 0xFF), UInt8(hsLen & 0xFF)])
        handshake.append(body)

        var record = Data([0x16, 0x03, 0x01, UInt8(handshake.count >> 8), UInt8(handshake.count & 0xFF)])
        record.append(handshake)
        return record
    }

    private static func makeDNSResponse() -> Data {
        // Response for api.github.com -> 140.82.121.6 (A) + 2606:50c0:8000::153 (AAAA)
        var d = Data([
            0x12, 0x34, // TxID
            0x81, 0x80, // Flags: standard response
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x02, // ANCOUNT = 2
            0x00, 0x00, 0x00, 0x00
        ])
        // QNAME: api.github.com
        d.append(contentsOf: [3, 0x61, 0x70, 0x69, 6, 0x67, 0x69, 0x74, 0x68, 0x75, 0x62, 3, 0x63, 0x6F, 0x6D, 0x00])
        d.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // QTYPE A, QCLASS IN
        // Answer 1: pointer to offset 12, A, IN, TTL 300, 140.82.121.6
        d.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04, 140, 82, 121, 6])
        // Answer 2: pointer to offset 12, AAAA, IN, TTL 300
        d.append(contentsOf: [
            0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x10,
            0x26, 0x06, 0x50, 0xC0, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x53
        ])
        return d
    }

    private static func makeEthernetIPv4TCPTLSFrame(tlsPayload: Data) -> Data {
        var frame = Data()
        // Ethernet header (14 bytes): dst MAC, src MAC, EtherType 0x0800
        frame.append(contentsOf: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        frame.append(contentsOf: [0xF0, 0x18, 0x98, 0x12, 0x34, 0x56])
        frame.append(contentsOf: [0x08, 0x00])

        let ipTotalLen = UInt16(20 + 20 + tlsPayload.count)
        var ipHeader: [UInt8] = [
            0x45, 0x00, UInt8(ipTotalLen >> 8), UInt8(ipTotalLen & 0xFF),
            0x12, 0x34, 0x40, 0x00,
            0x40, 0x06, 0x00, 0x00, // TTL 64, TCP (6), checksum placeholder
            192, 168, 0, 222,       // src IP
            140, 82, 121, 6         // dst IP
        ]
        let csum = PacketDecoder.internetChecksum(ipHeader[...])
        ipHeader[10] = UInt8(csum >> 8)
        ipHeader[11] = UInt8(csum & 0xFF)
        frame.append(contentsOf: ipHeader)

        // TCP header (20 bytes): src 54321, dst 443, PSH+ACK
        let tcpHeader: [UInt8] = [
            0xD4, 0x31, 0x01, 0xBB,
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x01,
            0x50, 0x18, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0x00
        ]
        frame.append(contentsOf: tcpHeader)
        frame.append(tlsPayload)
        return frame
    }

    private static func measureMs(_ block: () throws -> Void) rethrows -> Double {
        let clock = ContinuousClock()
        let elapsed = try clock.measure {
            try block()
        }
        return Double(elapsed.components.seconds) * 1000.0
            + Double(elapsed.components.attoseconds) / 1e15
    }

    private static func measureAsyncMs(_ block: () async throws -> Void) async rethrows -> Double {
        let clock = ContinuousClock()
        let elapsed = try await clock.measure {
            try await block()
        }
        return Double(elapsed.components.seconds) * 1000.0
            + Double(elapsed.components.attoseconds) / 1e15
    }

    // MARK: - Benchmarks

    @Test("Benchmark core hot-path parsers, classifiers, firewall, sniffer, and SQLite")
    func runCoreBenchmarks() async throws {
        // 1. IPIntelligenceClassifier (50,000 mixed IPv4 & IPv6 lookups)
        let testIPs = [
            "192.168.1.4", "100.64.0.7", "17.248.213.67", "140.82.121.6",
            "142.251.152.13", "185.199.109.153", "203.0.113.185", "9.9.9.9",
            "fe80::1", "fd7a:115c:a1e0::1", "2606:50c0:8000::153", "127.0.0.1"
        ]
        var ipHits = 0
        let ipMs = Self.measureMs {
            for i in 0..<50_000 {
                let res = IPIntelligenceClassifier.classify(ip: testIPs[i % testIPs.count])
                if !res.organization.isEmpty { ipHits += 1 }
            }
        }
        #expect(ipHits == 50_000)

        // 2. FirewallRuleEngine (50,000 evaluations against 40 rules + threat catalog)
        var rules: [FirewallRule] = []
        for i in 0..<40 {
            rules.append(FirewallRule(
                name: "Rule \(i)",
                action: i % 3 == 0 ? .block : .allow,
                direction: .outbound,
                bundleIdentifier: i % 4 == 0 ? "com.example.app\(i)" : nil,
                domainPattern: i % 2 == 0 ? "*.blocked-\(i).example.net" : nil,
                ipOrCIDR: i % 5 == 0 ? "198.51.\(i).0/24" : nil,
                remotePort: i % 7 == 0 ? UInt16(8000 + i) : nil
            ))
        }
        let enforcePolicy = FirewallPolicy(mode: .enforceRules, rules: rules)
        let observePolicy = FirewallPolicy(mode: .observeOnly, rules: rules)
        var fwAllowed = 0
        let fwMs = Self.measureMs {
            for i in 0..<50_000 {
                let d = FirewallRuleEngine.evaluate(
                    policy: enforcePolicy,
                    direction: .outbound,
                    bundleID: "com.apple.Safari",
                    executablePath: "/Applications/Safari.app/Contents/MacOS/Safari",
                    domain: i % 10 == 0 ? "sub.blocked-2.example.net" : "api.github.com",
                    remoteIP: testIPs[i % testIPs.count],
                    remotePort: 443
                )
                if !d.shouldDrop { fwAllowed += 1 }
            }
        }
        #expect(fwAllowed > 0)
        // Verify strict opt-in: observeOnly NEVER drops even on explicit Block match
        let obsDecision = FirewallRuleEngine.evaluate(
            policy: observePolicy,
            direction: .outbound,
            bundleID: "com.example.app0",
            executablePath: "/usr/bin/curl",
            domain: "sub.blocked-0.example.net",
            remoteIP: "198.51.0.42",
            remotePort: 8000
        )
        #expect(!obsDecision.shouldDrop)

        // 3. TLSClientHelloParser (10,000 TLS 1.3 ClientHellos)
        let clientHello = Self.makeTLSClientHello(sni: "daily-cloudcode-pa.googleapis.com")
        var tlsOK = 0
        let tlsMs = Self.measureMs {
            for _ in 0..<10_000 {
                if let parsed = TLSClientHelloParser.parse(clientHello),
                   parsed.sni == "daily-cloudcode-pa.googleapis.com" {
                    tlsOK += 1
                }
            }
        }
        #expect(tlsOK == 10_000)

        // 4. DNSWireParser + DNSCache (10,000 parses + 50,000 cache lookups)
        let dnsResp = Self.makeDNSResponse()
        let dnsCache = DNSCache()
        var dnsOK = 0
        let dnsMs = Self.measureMs {
            for _ in 0..<10_000 {
                if let info = DNSWireParser.parse(dnsResp, isTCP: false) {
                    dnsCache.record(dnsInfo: info)
                    dnsOK += 1
                }
            }
        }
        #expect(dnsOK == 10_000)
        var cacheHits = 0
        let dnsLookupMs = Self.measureMs {
            for _ in 0..<50_000 {
                if dnsCache.domain(forIP: "140.82.121.6") == "api.github.com" {
                    cacheHits += 1
                }
            }
        }
        #expect(cacheHits == 50_000)

        // 5. HTTPStreamParser (50,000 looksLikeHTTPRequest + 5,000 full parses)
        let httpReq = Data("POST /v1/events HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"event\":\"ping\",\"seq\":1234}".utf8)
        let binaryBuf = Data(repeating: 0x17, count: 64)
        var looksCount = 0
        let httpLookMs = Self.measureMs {
            for i in 0..<50_000 {
                if HTTPStreamParser.looksLikeHTTPRequest(i % 2 == 0 ? httpReq : binaryBuf) {
                    looksCount += 1
                }
            }
        }
        #expect(looksCount == 25_000)

        var httpParsed = 0
        let httpParseMs = Self.measureMs {
            for _ in 0..<5_000 {
                if let req = HTTPStreamParser.parseRequest(from: httpReq), req.host == "api.example.com" {
                    httpParsed += 1
                }
            }
        }
        #expect(httpParsed == 5_000)

        // 6. AnomalyDetector (10,000 flow evaluations)
        let sampleProc = ProcessSnapshot(
            pid: 1234,
            name: "Safari",
            executablePath: "/Applications/Safari.app/Contents/MacOS/Safari",
            bundleIdentifier: "com.apple.Safari",
            codeSigning: CodeSigningInfo(status: .apple, signingIdentifier: "com.apple.Safari")
        )
        let sampleFlow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.0.222",
            localPort: 54321,
            remoteHost: "140.82.121.6",
            remotePort: 443,
            resolvedDomain: "api.github.com",
            process: sampleProc,
            bytesOut: 4_096,
            bytesIn: 16_384
        )
        let baseline: Set<String> = ["api.github.com", "github.com"]
        var anomalyRuns = 0
        let anomalyMs = Self.measureMs {
            for _ in 0..<10_000 {
                let flags = AnomalyDetector.analyze(
                    flow: sampleFlow,
                    knownDomainsForApp: baseline,
                    hasPriorDNS: true,
                    dnsVisibilityAvailable: true,
                    firewallPolicy: observePolicy
                )
                if flags.isEmpty { anomalyRuns += 1 }
            }
        }
        #expect(anomalyRuns == 10_000)

        // 7. PacketDecoder + PacketDescriber + OUIRegistry.formatMAC (10,000 frames)
        let ethFrame = Self.makeEthernetIPv4TCPTLSFrame(tlsPayload: clientHello)
        var decodedOK = 0
        let decodeMs = Self.measureMs {
            for _ in 0..<10_000 {
                let decoded = PacketDecoder.decode(linkType: PacketLinkType.ethernet, data: ethFrame)
                let summary = PacketDescriber.summary(for: decoded, data: ethFrame)
                if summary.protocolName == "TLS" { decodedOK += 1 }
            }
        }
        #expect(decodedOK == 10_000)

        // 8. FlowDatabase SQLite WAL (1,000 batch upsert + 500 fetch + 500 baselines + prune)
        let tmpPath = NSTemporaryDirectory() + "ice-bench-\(UUID().uuidString).sqlite"
        defer {
            try? FileManager.default.removeItem(atPath: tmpPath)
            try? FileManager.default.removeItem(atPath: tmpPath + "-wal")
            try? FileManager.default.removeItem(atPath: tmpPath + "-shm")
        }
        let db = try FlowDatabase(path: tmpPath)
        let batchFlows: [NetworkFlow] = (0..<1_000).map { i in
            NetworkFlow(
                startedAt: Date().addingTimeInterval(Double(-i)),
                direction: .outbound,
                transportProtocol: .tcp,
                localHost: "192.168.0.222",
                localPort: UInt16(40_000 + (i % 20_000)),
                remoteHost: testIPs[i % testIPs.count],
                remotePort: 443,
                resolvedDomain: "host-\(i % 50).example.com",
                process: sampleProc,
                bytesOut: UInt64(1024 + i),
                bytesIn: UInt64(4096 + i * 2)
            )
        }
        let dbUpsertMs = try await Self.measureAsyncMs {
            try await db.upsertFlows(batchFlows)
        }
        var fetchedCount = 0
        let dbFetchMs = try await Self.measureAsyncMs {
            fetchedCount = try await db.fetchRecentFlows(limit: 500).count
        }
        #expect(fetchedCount == 500)

        let baselinePairs = (0..<500).map { i in (appKey: "com.apple.Safari", domain: "site-\(i).example.com") }
        let dbBaselineMs = try await Self.measureAsyncMs {
            try await db.recordBaselines(baselinePairs)
        }
        let loadedBaselines = try await db.loadBaselines()
        #expect(loadedBaselines["com.apple.Safari"]?.count == 500)

        let dbPruneMs = try await Self.measureAsyncMs {
            try await db.pruneFlows(keepLatest: 500)
        }
        let afterPrune = try await db.fetchRecentFlows(limit: 1_000)
        #expect(afterPrune.count == 500)

        print(String(format: """
        [BENCHMARK_SUMMARY]
        IPIntelligenceClassifier (50k) : %7.2f ms (%.2f us/op)
        FirewallRuleEngine 40r   (50k) : %7.2f ms (%.2f us/op)
        TLSClientHelloParser     (10k) : %7.2f ms (%.2f us/op)
        DNSWireParser + record   (10k) : %7.2f ms (%.2f us/op)
        DNSCache lookup          (50k) : %7.2f ms (%.2f us/op)
        HTTP looksLikeRequest    (50k) : %7.2f ms (%.2f us/op)
        HTTP parseRequest        ( 5k) : %7.2f ms (%.2f us/op)
        AnomalyDetector.analyze  (10k) : %7.2f ms (%.2f us/op)
        PacketDecoder+Describer  (10k) : %7.2f ms (%.2f us/op)
        SQLite upsertFlows       ( 1k) : %7.2f ms (%.2f us/op)
        SQLite fetchRecent       (500) : %7.2f ms (%.2f us/op)
        SQLite baselines batch   (500) : %7.2f ms (%.2f us/op)
        SQLite pruneFlows        (500) : %7.2f ms
        """,
            ipMs, ipMs * 1000.0 / 50_000.0,
            fwMs, fwMs * 1000.0 / 50_000.0,
            tlsMs, tlsMs * 1000.0 / 10_000.0,
            dnsMs, dnsMs * 1000.0 / 10_000.0,
            dnsLookupMs, dnsLookupMs * 1000.0 / 50_000.0,
            httpLookMs, httpLookMs * 1000.0 / 50_000.0,
            httpParseMs, httpParseMs * 1000.0 / 5_000.0,
            anomalyMs, anomalyMs * 1000.0 / 10_000.0,
            decodeMs, decodeMs * 1000.0 / 10_000.0,
            dbUpsertMs, dbUpsertMs * 1000.0 / 1_000.0,
            dbFetchMs, dbFetchMs * 1000.0 / 500.0,
            dbBaselineMs, dbBaselineMs * 1000.0 / 500.0,
            dbPruneMs
        ))
    }

    @Test("Fast-path parser and classifier edge-case correctness")
    func fastPathEdgeCases() {
        // IPv4 strict parser rejects leading zeros, out-of-range octets, garbage
        #expect(FirewallRuleEngine.ipMatches(ip: "192.168.0.222", rule: "192.168.0.0/16"))
        #expect(!FirewallRuleEngine.ipMatches(ip: "192.168.01.1", rule: "192.168.0.0/16"))
        #expect(!FirewallRuleEngine.ipMatches(ip: "999.0.0.1", rule: "0.0.0.0/0"))
        #expect(FirewallRuleEngine.ipMatches(ip: "fe80::1234", rule: "fe80::/10"))
        #expect(FirewallRuleEngine.ipMatches(ip: "fd7a:115c:a1e0::1", rule: "fc00::/7"))
        #expect(!FirewallRuleEngine.ipMatches(ip: "2606:4700:4700::1111", rule: "fc00::/7"))

        // Domain matcher case-insensitivity, wildcard, trailing dots, label boundaries
        #expect(FirewallRuleEngine.domainMatches(domain: "API.GitHub.COM.", pattern: "*.github.com"))
        #expect(FirewallRuleEngine.domainMatches(domain: "github.com", pattern: "*.github.com"))
        #expect(!FirewallRuleEngine.domainMatches(domain: "evilgithub.com", pattern: "github.com"))

        // ThreatIntelCatalog priority: malicious > custom > trackers > telemetry > ads
        let malMatch = ThreatIntelCatalog.match(domain: "sub.coinhive.com.", customDomains: ["coinhive.com"])
        #expect(malMatch?.category == .malicious)
        let customOverTracker = ThreatIntelCatalog.match(domain: "api.mixpanel.com", customDomains: ["mixpanel.com"])
        #expect(customOverTracker?.category == .custom)

        // All 9 HTTP methods + binary rejection
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE"] {
            #expect(HTTPStreamParser.looksLikeHTTPRequest(Data("\(method) / HTTP/1.1\r\n".utf8)))
        }
        #expect(!HTTPStreamParser.looksLikeHTTPRequest(Data("GETX / HTTP/1.1\r\n".utf8)))
        #expect(!HTTPStreamParser.looksLikeHTTPRequest(Data([0x16, 0x03, 0x01, 0x00, 0x20])))

        // Fast MAC formatting matches lowercase colon format
        #expect(OUIRegistry.formatMAC([0x00, 0x00, 0x5E, 0x00, 0x53, 0xFF]) == "00:00:5e:00:53:ff")
    }

    @Test("Concurrent stress test across DNSCache, BeaconDetector, FirewallRuleEngine, parsers, and FlowDatabase")
    func concurrentReliabilityStressTest() async throws {
        let dnsCache = DNSCache()
        let beaconDetector = BeaconDetector()
        let dnsResp = Self.makeDNSResponse()
        let clientHello = Self.makeTLSClientHello(sni: "stress.example.com")
        let tmpPath = NSTemporaryDirectory() + "ice-stress-\(UUID().uuidString).sqlite"
        defer {
            try? FileManager.default.removeItem(atPath: tmpPath)
            try? FileManager.default.removeItem(atPath: tmpPath + "-wal")
            try? FileManager.default.removeItem(atPath: tmpPath + "-shm")
        }
        let db = try FlowDatabase(path: tmpPath)
        let policy = FirewallPolicy(mode: .observeOnly, rules: [
            FirewallRule(name: "Block Example", action: .block, domainPattern: "stress.example.com")
        ])

        try await withThrowingTaskGroup(of: Int.self) { group in
            for worker in 0..<8 {
                group.addTask {
                    var ok = 0
                    let proc = ProcessSnapshot(
                        pid: Int32(2000 + worker),
                        name: "worker-\(worker)",
                        executablePath: "/usr/bin/worker",
                        codeSigning: CodeSigningInfo(status: .apple)
                    )
                    var batch: [NetworkFlow] = []
                    for i in 0..<250 {
                        if let dns = DNSWireParser.parse(dnsResp, isTCP: false) {
                            dnsCache.record(dnsInfo: dns)
                        }
                        _ = dnsCache.domain(forIP: "140.82.121.6")
                        let tls = TLSClientHelloParser.parse(clientHello)
                        #expect(tls?.sni == "stress.example.com")
                        let intel = IPIntelligenceClassifier.classify(ip: "140.82.121.6")
                        #expect(intel.asn == "AS36459")
                        let decision = FirewallRuleEngine.evaluate(
                            policy: policy,
                            direction: .outbound,
                            bundleID: nil,
                            executablePath: proc.executablePath,
                            domain: "stress.example.com",
                            remoteIP: "140.82.121.6",
                            remotePort: 443
                        )
                        #expect(!decision.shouldDrop)
                        _ = beaconDetector.recordConnection(
                            appKey: proc.appKey,
                            destination: "stress.example.com",
                            at: Date(timeIntervalSince1970: Double(1_700_000_000 + i * 30))
                        )
                        if i < 25 {
                            batch.append(NetworkFlow(
                                direction: .outbound,
                                transportProtocol: .tcp,
                                localHost: "192.168.0.222",
                                localPort: UInt16(30_000 + worker * 100 + i),
                                remoteHost: "140.82.121.6",
                                remotePort: 443,
                                resolvedDomain: "stress.example.com",
                                process: proc,
                                tlsInfo: tls,
                                ipIntelligence: intel
                            ))
                        }
                        ok += 1
                    }
                    try await db.upsertFlows(batch)
                    return ok
                }
            }
            var total = 0
            for try await count in group {
                total += count
            }
            #expect(total == 8 * 250)
        }
        let persisted = try await db.fetchRecentFlows(limit: 500)
        #expect(persisted.count == 8 * 25)
    }
}
