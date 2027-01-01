import Compression
import Foundation
import Network
import Security
import Testing
@testable import IceKit

@Suite("IceKit Core & Integration Tests")
struct IceKitTests {

    // MARK: - TLS ClientHello Parser

    @Test("Parses TLS 1.3 ClientHello with SNI, ALPN, and GREASE filtering")
    func parsesTLSClientHello() throws {
        let hello = makeSyntheticTLSClientHello(
            sni: "api.openai.com",
            alpn: ["h2", "http/1.1"],
            ciphers: [0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02f]
        )
        #expect(TLSClientHelloParser.isTLSClientHello(hello))

        let info = try #require(TLSClientHelloParser.parse(hello))
        #expect(info.sni == "api.openai.com")
        #expect(info.alpnProtocols == ["h2", "http/1.1"])
        #expect(info.tlsVersion == "TLS 1.3")
        #expect(info.cipherSuiteCount == 4) // GREASE 0x0a0a filtered
        #expect(info.ja4Fingerprint?.hasPrefix("t13d04") == true)
    }

    @Test("Handles malformed and truncated TLS buffers safely without crashing")
    func handlesMalformedTLSBuffers() {
        let cases: [Data] = [
            Data(),
            Data([0x16, 0x03, 0x01]),
            Data(repeating: 0x16, count: 64),
            Data([0x16, 0x03, 0x01, 0x00, 0x20, 0x01] + Array(repeating: 0xFF, count: 40)),
            Data("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        ]
        for input in cases {
            _ = TLSClientHelloParser.parse(input)
        }
        #expect(!TLSClientHelloParser.isTLSClientHello(Data("GET / HTTP/1.1".utf8)))
    }

    // MARK: - DNS Wire Parser & Cache

    @Test("Parses DNS response with compression pointer and populates DNSCache")
    func parsesDNSResponseAndCachesIP() throws {
        let bytes: [UInt8] = [
            0x12, 0x34, // txID
            0x81, 0x80, // flags: standard query response
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            // QNAME: example.com
            0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
            0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x01, // QTYPE = A
            0x00, 0x01, // QCLASS = IN
            // Answer: pointer to offset 12 (0xC00C)
            0xC0, 0x0C,
            0x00, 0x01, // TYPE = A
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x01, 0x2C, // TTL = 300
            0x00, 0x04, // RDLENGTH = 4
            93, 184, 216, 34
        ]

        let dns = try #require(DNSWireParser.parse(Data(bytes)))
        #expect(dns.transactionID == 0x1234)
        #expect(dns.isResponse)
        #expect(dns.queryName == "example.com")
        #expect(dns.queryType == "A")
        #expect(dns.answers.count == 1)
        #expect(dns.answers.first?.value == "93.184.216.34")

        // Also test 2-byte TCP length-prefixed framing
        let tcpFramed = Data([0x00, UInt8(bytes.count)] + bytes)
        let tcpDNS = try #require(DNSWireParser.parse(tcpFramed, isTCP: true))
        #expect(tcpDNS.queryName == "example.com")

        let cache = DNSCache()
        let now = Date()
        cache.record(dnsInfo: dns, now: now)
        #expect(cache.domain(forIP: "93.184.216.34", now: now.addingTimeInterval(10)) == "example.com")
        #expect(cache.domain(forIP: "93.184.216.34", now: now.addingTimeInterval(3600)) == nil)
    }

    @Test("Rejects cyclic DNS compression pointers safely without infinite loop")
    func rejectsCyclicDNSPointer() {
        let cyclic: [UInt8] = [
            0x00, 0x01, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C, // self-referencing compression pointer at offset 12
            0x00, 0x01, 0x00, 0x01
        ]
        #expect(DNSWireParser.parse(Data(cyclic)) == nil)
    }

    // MARK: - HTTP, Gzip, WebSocket & Formatters

    @Test("Parses HTTP/1.1 POST request, chunked JSON response, and formats cURL & hex dump")
    func parsesHTTPRequestAndChunkedResponse() throws {
        let reqRaw = """
        POST /v1/events HTTP/1.1\r
        Host: telemetry.example.com\r
        Content-Type: application/json\r
        X-Trace-ID: abc-123\r
        Content-Length: 17\r
        \r
        {"device":"mac1"}
        """
        let reqData = Data(reqRaw.utf8)
        #expect(HTTPStreamParser.looksLikeHTTPRequest(reqData))

        let req = try #require(HTTPStreamParser.parseRequest(from: reqData))
        #expect(req.method == "POST")
        #expect(req.path == "/v1/events")
        #expect(req.host == "telemetry.example.com")
        #expect(String(data: req.body, encoding: .utf8) == "{\"device\":\"mac1\"}")

        let respRaw = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{\"ok\":tru\r\n2\r\ne}\r\n0\r\n\r\n"
        let resp = try #require(HTTPStreamParser.parseResponse(from: Data(respRaw.utf8)))
        #expect(resp.statusCode == 200)
        #expect(String(data: resp.body, encoding: .utf8) == "{\"ok\":true}")

        #expect(ReadableText(resp.body, type: "application/json").text == "{\n  \"ok\": true\n}")

        let exchange = HTTPExchange(
            method: req.method,
            path: req.path,
            host: req.host,
            requestHeaders: req.headers,
            requestBody: req.body,
            statusCode: resp.statusCode,
            responseHeaders: resp.headers,
            responseBody: resp.body,
            isDecrypted: true
        )
        let curl = PayloadFormatter.curlCommand(for: exchange)
        #expect(curl.contains("curl -X POST"))
        #expect(curl.contains("https://telemetry.example.com/v1/events"))
        #expect(curl.contains("X-Trace-ID: abc-123"))

        let hex = PayloadFormatter.hexDump(Data("ICE!".utf8))
        #expect(hex.contains("49 43 45 21"))
        #expect(hex.contains("|ICE!|"))
    }

    @Test("Decompresses gzip HTTP response bodies transparently")
    func decompressesGzipBody() throws {
        let original = Data("{\"secret\":\"hello-from-gzip\",\"count\":42}".utf8)
        let rawDeflate = try deflateRaw(original)

        // Wrap raw deflate in minimal valid RFC 1952 gzip container (10-byte header + deflate + 8-byte trailer)
        var gzipped = Data([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff])
        gzipped.append(rawDeflate)
        gzipped.append(Data(repeating: 0x00, count: 8))

        let decompressed = HTTPStreamParser.decompressIfNeeded(gzipped, encoding: "gzip")
        #expect(decompressed == original)
    }

    @Test("Unmasks client-to-server WebSocket text frame and rejects incomplete frames")
    func parsesMaskedWebSocketFrame() throws {
        let mask: [UInt8] = [0x37, 0xfa, 0x21, 0x3d]
        let text = Array("hello".utf8)
        let masked = text.enumerated().map { $0.element ^ mask[$0.offset % 4] }
        let frame = Data([0x81, 0x80 | UInt8(text.count)] + mask + masked)

        let (ws, consumed) = try #require(HTTPStreamParser.parseWebSocketFrame(from: frame, isOutbound: true))
        #expect(consumed == frame.count)
        #expect(ws.opcode == "text")
        #expect(ws.payloadPreview == "hello")
        #expect(ws.isOutbound)

        // Truncated frame must return nil instead of crashing
        #expect(HTTPStreamParser.parseWebSocketFrame(from: frame.prefix(4), isOutbound: true) == nil)
    }

    // MARK: - X.509 Certificate Authority, SecTrust & Live TLS Handshake Integration

    @Test("Generates Root CA and leaf cert verified by Apple SecTrust SSL policy and creates SecIdentity")
    func certificateAuthorityProducesTrustedLeafAndIdentity() throws {
        let ca = try CertificateAuthority.generateNew()
        let rootCert = try ca.secRootCertificate()

        // Reload from JSON bundle and verify identical fingerprint
        let encoded = try JSONEncoder().encode(ca.bundle)
        let decodedBundle = try JSONDecoder().decode(CACredentialBundle.self, from: encoded)
        let reloadedCA = try CertificateAuthority(bundle: decodedBundle)
        #expect(reloadedCA.bundle.sha256Fingerprint == ca.bundle.sha256Fingerprint)
        #expect(reloadedCA.bundle.rootCertificatePEM.hasPrefix("-----BEGIN CERTIFICATE-----"))

        let leafDER = try reloadedCA.leafCertificateDER(for: "api.example.com")

        let leafCert = try #require(SecCertificateCreateWithData(nil, leafDER as CFData))

        // Verify leaf cert against our generated Root CA using Apple's strict SSL policy
        let policy = SecPolicyCreateSSL(true, "api.example.com" as CFString)
        var trustRef: SecTrust?
        #expect(SecTrustCreateWithCertificates([leafCert] as CFArray, policy, &trustRef) == errSecSuccess)

        let trust = try #require(trustRef)
        #expect(SecTrustSetAnchorCertificates(trust, [rootCert] as CFArray) == errSecSuccess)
        #expect(SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess)

        var cfError: CFError?
        let trusted = SecTrustEvaluateWithError(trust, &cfError)
        #expect(trusted, "Expected leaf cert to pass Apple SSL SecTrust evaluation: \(String(describing: cfError))")

        // Verify IP SAN leaf certificate parses cleanly
        let ipLeafDER = try reloadedCA.leafCertificateDER(for: "1.1.1.1")
        #expect(SecCertificateCreateWithData(nil, ipLeafDER as CFData) != nil)

        // Verify EphemeralIdentityProvider produces an in-memory SecIdentity
        let identityProvider = EphemeralIdentityProvider(ca: reloadedCA)
        let identity = try identityProvider.identity(for: "api.example.com")
        var extractedCert: SecCertificate?
        #expect(SecIdentityCopyCertificate(identity, &extractedCert) == errSecSuccess)
        #expect(extractedCert != nil)
    }

    @Test("End-to-end live NWProtocolTLS handshake and decrypted HTTP/1.1 exchange using generated Root CA")
    func endToEndLiveTLSMITMHandshake() async throws {
        let ca = try CertificateAuthority.generateNew()
        let rootCert = try ca.secRootCertificate()
        let identityProvider = EphemeralIdentityProvider(ca: ca)
        let hostName = "echo.ice.local"
        let leafIdentity = try identityProvider.identity(for: hostName)

        let queue = DispatchQueue(label: "com.mihaicristian.ice.test-tls")

        // Server TLS using our dynamically minted SecIdentity (same path as IceTransparentProxyProvider)
        let serverTLS = NWProtocolTLS.Options()
        let secID = try #require(sec_identity_create(leafIdentity))
        sec_protocol_options_set_local_identity(serverTLS.securityProtocolOptions, secID)
        sec_protocol_options_add_tls_application_protocol(serverTLS.securityProtocolOptions, "http/1.1")

        let listenerParams = NWParameters(tls: serverTLS, tcp: NWProtocolTCP.Options())
        listenerParams.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        let listener = try NWListener(using: listenerParams)

        let receivedRequest = AsyncBox<HTTPStreamParser.ParsedRequest>()
        let listenerPort = AsyncBox<NWEndpoint.Port>()

        listener.newConnectionHandler = { serverConn in
            serverConn.start(queue: queue)
            serverConn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { data, _, _, _ in
                if let data, let parsed = HTTPStreamParser.parseRequest(from: data) {
                    receivedRequest.resolve(parsed)
                    let reply = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}"
                    serverConn.send(content: Data(reply.utf8), completion: .contentProcessed { _ in
                        serverConn.cancel()
                    })
                }
            }
        }

        listener.stateUpdateHandler = { state in
            if case .ready = state, let port = listener.port {
                listenerPort.resolve(port)
            }
        }
        listener.start(queue: queue)
        defer { listener.cancel() }

        let port = try await listenerPort.wait(timeoutSeconds: 5)

        // Client TLS verifying server cert against our generated Root CA
        let clientTLS = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(clientTLS.securityProtocolOptions, hostName)
        sec_protocol_options_add_tls_application_protocol(clientTLS.securityProtocolOptions, "http/1.1")
        sec_protocol_options_set_verify_block(clientTLS.securityProtocolOptions, { _, secTrust, complete in
            let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
            SecTrustSetAnchorCertificates(trust, [rootCert] as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
            var err: CFError?
            complete(SecTrustEvaluateWithError(trust, &err))
        }, queue)

        let clientParams = NWParameters(tls: clientTLS, tcp: NWProtocolTCP.Options())
        let client = NWConnection(host: .ipv4(.loopback), port: port, using: clientParams)
        defer { client.cancel() }

        let receivedResponse = AsyncBox<HTTPStreamParser.ParsedResponse>()

        client.stateUpdateHandler = { state in
            if case .ready = state {
                let req = "POST /api/check HTTP/1.1\r\nHost: \(hostName)\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"ping\":true}"
                client.send(content: Data(req.utf8), completion: .contentProcessed { _ in
                    client.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { data, _, _, _ in
                        if let data, let parsed = HTTPStreamParser.parseResponse(from: data) {
                            receivedResponse.resolve(parsed)
                        }
                    }
                })
            }
        }
        client.start(queue: queue)

        let serverParsedReq = try await receivedRequest.wait(timeoutSeconds: 5)
        let clientParsedResp = try await receivedResponse.wait(timeoutSeconds: 5)

        #expect(serverParsedReq.method == "POST")
        #expect(serverParsedReq.path == "/api/check")
        #expect(String(data: serverParsedReq.body, encoding: .utf8) == "{\"ping\":true}")
        #expect(clientParsedResp.statusCode == 200)
        #expect(String(data: clientParsedResp.body, encoding: .utf8) == "{\"status\":\"ok\"}")
    }

    // MARK: - Deep Inspect Policy & Anomaly Detection

    @Test("DeepInspectPolicy matches apps & subdomains while always respecting pinned bypass")
    func deepInspectPolicyRespectsPinnedBypass() {
        var policy = DeepInspectPolicy(isEnabled: true)
        policy.inspectedBundleIDs.insert("com.example.App")
        policy.inspectedDomains.insert("customapi.io")

        #expect(policy.shouldInspect(
            bundleID: "com.example.App",
            executablePath: "/Applications/Example.app/Contents/MacOS/Example",
            domain: "api.thirdparty.io",
            remotePort: 443
        ))

        // Subdomain match on explicit domain rule even on non-standard port
        #expect(policy.shouldInspect(
            bundleID: "com.other.CLI",
            executablePath: "/usr/local/bin/cli",
            domain: "v2.customapi.io",
            remotePort: 9443
        ))

        // Apple & pinned domains must always be bypassed
        #expect(!policy.shouldInspect(
            bundleID: "com.example.App",
            executablePath: "/Applications/Example.app/Contents/MacOS/Example",
            domain: "gateway.icloud.com",
            remotePort: 443
        ))

        // Disabled global switch turns off all inspection
        policy.isEnabled = false
        #expect(!policy.shouldInspect(
            bundleID: "com.example.App",
            executablePath: nil,
            domain: "api.thirdparty.io",
            remotePort: 443
        ))
    }

    @Test("AnomalyDetector flags suspicious external flows and ignores private LAN traffic")
    func anomalyDetectorFlagsSuspiciousAndIgnoresLAN() {
        let unsignedProc = ProcessSnapshot(
            pid: 4242,
            name: "sketchy",
            executablePath: "/tmp/sketchy",
            codeSigning: CodeSigningInfo(status: .unsigned)
        )
        let externalFlow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.1.50",
            localPort: 54321,
            remoteHost: "198.51.100.77",
            remotePort: 4444,
            process: unsignedProc,
            bytesOut: 500_000,
            bytesIn: 2_000
        )

        let flags = AnomalyDetector.analyze(flow: externalFlow, knownDomainsForApp: nil, hasPriorDNS: false)
        let kinds = Set(flags.map(\.kind))
        #expect(kinds.contains(.unsignedBinary))
        #expect(kinds.contains(.rawIPWithoutDNS))
        #expect(kinds.contains(.highUploadRatio))
        #expect(kinds.contains(.unusualPort))

        // Trusted Apple binary talking to private LAN IP should raise zero anomalies
        let signedProc = ProcessSnapshot(
            pid: 100,
            name: "Safari",
            executablePath: "/Applications/Safari.app/Contents/MacOS/Safari",
            bundleIdentifier: "com.apple.Safari",
            codeSigning: CodeSigningInfo(status: .apple)
        )
        let lanFlow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.1.50",
            localPort: 51000,
            remoteHost: "192.168.1.1",
            remotePort: 80,
            process: signedProc,
            bytesOut: 1024,
            bytesIn: 2048
        )
        #expect(AnomalyDetector.analyze(flow: lanFlow, knownDomainsForApp: nil, hasPriorDNS: false).isEmpty)

        // First-time domain detection against learned baseline
        let newDomainFlow = NetworkFlow(
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "192.168.1.50",
            localPort: 51001,
            remoteHost: "93.184.216.34",
            remotePort: 443,
            resolvedDomain: "brandnew.example.org",
            process: signedProc
        )
        let newDomainFlags = AnomalyDetector.analyze(
            flow: newDomainFlow,
            knownDomainsForApp: ["apple.com"],
            hasPriorDNS: true
        )
        #expect(newDomainFlags.map(\.kind) == [.firstTimeDomain])

        let trustedDomainFlags = AnomalyDetector.analyze(
            flow: newDomainFlow,
            knownDomainsForApp: ["apple.com", "brandnew.example.org"],
            hasPriorDNS: true
        )
        #expect(trustedDomainFlags.isEmpty)
    }

    // MARK: - SQLite FlowDatabase

    @Test("Persists, reloads, and prunes flows, baselines, and policies in SQLite")
    func flowDatabaseRoundTrip() async throws {
        let dbPath = NSTemporaryDirectory() + "ice-test-\(UUID().uuidString).sqlite"
        defer {
            try? FileManager.default.removeItem(atPath: dbPath)
            try? FileManager.default.removeItem(atPath: dbPath + "-wal")
            try? FileManager.default.removeItem(atPath: dbPath + "-shm")
        }

        let db = try FlowDatabase(path: dbPath)
        let proc = ProcessSnapshot(pid: 100, name: "curl", executablePath: "/usr/bin/curl")
        let flow1 = NetworkFlow(
            startedAt: Date().addingTimeInterval(-10),
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "10.0.0.2",
            localPort: 51234,
            remoteHost: "93.184.216.34",
            remotePort: 443,
            resolvedDomain: "example.com",
            process: proc,
            bytesOut: 1200,
            bytesIn: 4500,
            isDeepInspected: true
        )
        let flow2 = NetworkFlow(
            startedAt: Date(),
            direction: .outbound,
            transportProtocol: .tcp,
            localHost: "10.0.0.2",
            localPort: 51235,
            remoteHost: "1.1.1.1",
            remotePort: 443,
            resolvedDomain: "cloudflare.com",
            process: proc
        )

        try await db.upsertFlow(flow1)
        try await db.upsertFlow(flow2)
        try await db.recordBaseline(appKey: proc.appKey, domain: "example.com")

        var policy = DeepInspectPolicy(isEnabled: true)
        policy.inspectedDomains.insert("example.com")
        try await db.saveCodable(policy, forKey: "policy")

        let loadedFlows = try await db.fetchRecentFlows(limit: 10)
        #expect(loadedFlows.count == 2)
        #expect(loadedFlows.first?.id == flow2.id)

        try await db.pruneFlows(keepLatest: 1)
        let afterPrune = try await db.fetchRecentFlows(limit: 10)
        #expect(afterPrune.count == 1)
        #expect(afterPrune.first?.id == flow2.id)

        let baselines = try await db.loadBaselines()
        #expect(baselines[proc.appKey]?.contains("example.com") == true)

        let loadedPolicy = try await db.loadCodable(DeepInspectPolicy.self, forKey: "policy")
        #expect(loadedPolicy == policy)
    }

    // MARK: - Test Helpers

    private func deflateRaw(_ input: Data) throws -> Data {
        let capacity = max(input.count * 2, 1024)
        var out = Data(count: capacity)
        let count = out.withUnsafeMutableBytes { dstPtr -> Int in
            input.withUnsafeBytes { srcPtr -> Int in
                guard let dst = dstPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let src = srcPtr.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return 0
                }
                return compression_encode_buffer(dst, capacity, src, input.count, nil, COMPRESSION_ZLIB)
            }
        }
        #expect(count > 0)
        out.count = count
        return out
    }

    private func makeSyntheticTLSClientHello(sni: String, alpn: [String], ciphers: [UInt16]) -> Data {
        var extensions = Data()

        // SNI extension (0x0000)
        let sniBytes = Data(sni.utf8)
        var sniList = Data([0x00])
        sniList.appendUInt16(UInt16(sniBytes.count))
        sniList.append(sniBytes)
        var sniExtData = Data()
        sniExtData.appendUInt16(UInt16(sniList.count))
        sniExtData.append(sniList)
        extensions.appendUInt16(0x0000)
        extensions.appendUInt16(UInt16(sniExtData.count))
        extensions.append(sniExtData)

        // ALPN extension (0x0010)
        var alpnList = Data()
        for proto in alpn {
            let pBytes = Data(proto.utf8)
            alpnList.append(UInt8(pBytes.count))
            alpnList.append(pBytes)
        }
        var alpnExtData = Data()
        alpnExtData.appendUInt16(UInt16(alpnList.count))
        alpnExtData.append(alpnList)
        extensions.appendUInt16(0x0010)
        extensions.appendUInt16(UInt16(alpnExtData.count))
        extensions.append(alpnExtData)

        // supported_versions extension (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
        let svData = Data([0x04, 0x03, 0x04, 0x03, 0x03])
        extensions.appendUInt16(0x002b)
        extensions.appendUInt16(UInt16(svData.count))
        extensions.append(svData)

        var body = Data()
        body.appendUInt16(0x0303) // legacy version TLS 1.2
        body.append(Data(repeating: 0xAA, count: 32)) // random
        body.append(0x00) // session ID length 0
        body.appendUInt16(UInt16(ciphers.count * 2))
        for c in ciphers { body.appendUInt16(c) }
        body.append(contentsOf: [0x01, 0x00]) // compression methods: null
        body.appendUInt16(UInt16(extensions.count))
        body.append(extensions)

        var handshake = Data([0x01]) // ClientHello
        handshake.append(UInt8((body.count >> 16) & 0xFF))
        handshake.append(UInt8((body.count >> 8) & 0xFF))
        handshake.append(UInt8(body.count & 0xFF))
        handshake.append(body)

        var record = Data([0x16, 0x03, 0x01])
        record.appendUInt16(UInt16(handshake.count))
        record.append(handshake)
        return record
    }
}

private final class AsyncBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?
    private var continuations: [CheckedContinuation<T, Error>] = []

    func resolve(_ value: T) {
        let waiting: [CheckedContinuation<T, Error>] = lock.withLock {
            guard self.value == nil else { return [] }
            self.value = value
            let c = continuations
            continuations.removeAll()
            return c
        }
        for cont in waiting {
            cont.resume(returning: value)
        }
    }

    func wait(timeoutSeconds: Double) async throws -> T {
        try await withCheckedThrowingContinuation { cont in
            let existing: T? = lock.withLock {
                if let value { return value }
                continuations.append(cont)
                return nil
            }
            if let existing {
                cont.resume(returning: existing)
                return
            }
            Task {
                try? await Task.sleep(for: .seconds(timeoutSeconds))
                let timedOut: [CheckedContinuation<T, Error>] = self.lock.withLock {
                    guard self.value == nil else { return [] }
                    let c = self.continuations
                    self.continuations.removeAll()
                    return c
                }
                for c in timedOut {
                    c.resume(throwing: CancellationError())
                }
            }
        }
    }
}

private extension Data {
    mutating func appendUInt16(_ value: UInt16) {
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }
}
