import Foundation
import Network
import Synchronization
import Testing
@testable import IceKit

@Suite("The local metrics server")
struct MetricsServerTests {
    /// Sends the pieces one after the other and gives back everything the server says until it closes.
    private func ask(_ port: UInt16, _ pieces: String..., closesWithin limit: Duration = .seconds(5)) async throws -> String {
        let connection = NWConnection(host: "127.0.0.1", port: .init(rawValue: port)!, using: .tcp)
        defer { connection.cancel() }
        connection.start(queue: .global())
        for piece in pieces {
            connection.send(content: Data(piece.utf8), completion: .idempotent)
            try await Task.sleep(for: .milliseconds(30))
        }
        return try await withThrowingTaskGroup(of: String.self) { group in
            group.addTask {
                var all = Data()
                while true {
                    let (data, isOver): (Data?, Bool) = await withCheckedContinuation { continuation in
                        connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { data, _, isComplete, error in
                            continuation.resume(returning: (data, isComplete || error != nil))
                        }
                    }
                    all += data ?? Data()
                    if isOver { return String(decoding: all, as: UTF8.self) }
                }
            }
            group.addTask {
                try await Task.sleep(for: limit)
                connection.cancel()
                throw CancellationError()
            }
            defer { group.cancelAll() }
            return try await group.next()!
        }
    }

    @Test func `a page that points its own name at this Mac gets nothing`() async throws {
        let server = LocalTelemetryExporter()
        let port = try await server.start(port: 0) { TelemetryMetricsSnapshot(activeFlows: 7) }
        defer { server.stop() }
        for host in ["evil.example", "evil.example:\(port)", "localhost.evil.example", "127.0.0.1.evil.example", "", "[::1", "a.local"] {
            for path in ["/metrics", "/events", "/health"] {
                let answer = try await ask(port, "GET \(path) HTTP/1.1\r\nHost: \(host)\r\n\r\n")
                #expect(answer.hasPrefix("HTTP/1.1 403"), "\(host) \(path)")
                #expect(!answer.contains("ice_"))
            }
        }
        #expect(try await ask(port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\n\r\n").hasPrefix("HTTP/1.1 403"))
        for host in ["127.0.0.1:\(port)", "localhost", "LOCALHOST:\(port)", "[::1]:\(port)", "host.docker.internal:\(port)", "ice.localhost"] {
            #expect(try await ask(port, "GET /metrics HTTP/1.1\r\nHost: \(host)\r\n\r\n").contains("ice_flows_active 7"), "\(host)")
        }
        #expect(try await ask(port, "GET /metrics HTTP/1.0\r\n\r\n").contains("ice_flows_active 7"))
    }

    @Test func `a request may come in pieces`() async throws {
        let server = LocalTelemetryExporter()
        let port = try await server.start(port: 0) { TelemetryMetricsSnapshot(activeFlows: 7) }
        defer { server.stop() }
        #expect(try await ask(port, "GET /met", "rics HTTP/1.1\r\nHost: loc", "alhost\r\n\r", "\n").contains("ice_flows_active 7"))
        #expect(try await ask(port, "POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").hasPrefix("HTTP/1.1 405"))
        #expect(try await ask(port, "GET / HTTP/1.1\r\n\r\n").hasPrefix("HTTP/1.1 404"))
        #expect(try await ask(port, "\r\n\r\n").hasPrefix("HTTP/1.1 405"))
    }

    @Test func `who says nothing, or never stops, is let go`() async throws {
        let server = LocalTelemetryExporter(patience: .milliseconds(200))
        let port = try await server.start(port: 0) { TelemetryMetricsSnapshot() }
        defer { server.stop() }
        #expect(try await ask(port, "GET /metrics HTTP/1.1\r\n") == "")
        #expect(try await ask(port, String(repeating: "a", count: 40_000)) == "")
    }

    @Test func `the last switch counts, however quickly it is switched`() async throws {
        let server = LocalTelemetryExporter()
        let port = try await server.start(port: 0) { TelemetryMetricsSnapshot() }
        // Five starts of the same port at once: one listens, the others say they were replaced.
        let outcomes = await withTaskGroup(of: String.self) { group in
            for _ in 0..<5 {
                group.addTask {
                    do { return try await server.start(port: port) { TelemetryMetricsSnapshot(activeFlows: 7) } == port ? "on" : "another port" }
                    catch { return error is CancellationError ? "replaced" : "\(error)" }
                }
            }
            return await group.reduce(into: []) { $0.append($1) }
        }
        #expect(outcomes.sorted() == ["on", "replaced", "replaced", "replaced", "replaced"])
        #expect(try await ask(port, "GET /metrics HTTP/1.1\r\n\r\n").contains("ice_flows_active 7"))

        // Stopped while a start is still waiting for the port: it stays off.
        for round in 0..<200 {
            let start = Task { try await server.start(port: port) { TelemetryMetricsSnapshot() } }
            for _ in 0..<(round % 8) { await Task.yield() }
            start.cancel()
            server.stop()
            _ = await start.result
            #expect(!server.isRunning)
        }
        // A start that was called off before it began doesn't begin.
        let late = Task { while !Task.isCancelled { await Task.yield() }; return try await server.start(port: port) { TelemetryMetricsSnapshot() } }
        late.cancel()
        await #expect(throws: CancellationError.self) { try await late.value }
        #expect(!server.isRunning)
    }

    @Test func `the numbers are counted when somebody asks`() async throws {
        let counted = Atomic(0)
        let server = LocalTelemetryExporter()
        let port = try await server.start(port: 0) {
            counted.add(1, ordering: .relaxed)
            return TelemetryMetricsSnapshot()
        }
        defer { server.stop() }
        #expect(counted.load(ordering: .relaxed) == 0)
        _ = try await ask(port, "GET /metrics HTTP/1.1\r\n\r\n")
        #expect(counted.load(ordering: .relaxed) == 1)
    }

    @Test func `a reader that stops reading is cut off, the others go on`() async throws {
        let server = LocalTelemetryExporter()
        let port = try await server.start(port: 0) { TelemetryMetricsSnapshot() }
        defer { server.stop() }
        let stuck = NWConnection(host: "127.0.0.1", port: .init(rawValue: port)!, using: .tcp)
        defer { stuck.cancel() }
        stuck.start(queue: .global())
        stuck.send(content: Data("GET /events HTTP/1.1\r\n\r\n".utf8), completion: .idempotent)

        let (lines, _) = try await URLSession.shared.bytes(from: URL(string: "http://127.0.0.1:\(port)/events")!)
        var reader = lines.lines.makeAsyncIterator()
        _ = try await reader.next()
        while server.subscriberCount < 2 { try await Task.sleep(for: .milliseconds(5)) }

        let flow = NetworkFlow(
            direction: .outbound, transportProtocol: .tcp, localHost: "10.0.0.2", localPort: 5, remoteHost: "93.184.216.34", remotePort: 443,
            resolvedDomain: String(repeating: "long", count: 2_000), process: ProcessSnapshot(pid: 1, name: "curl", executablePath: "/usr/bin/curl"),
            bytesOut: 1, bytesIn: 1
        )
        let batch = Array(repeating: flow, count: 100)
        var rounds = 0
        while server.subscriberCount == 2, rounds < 100 {
            server.publishFlows(batch)
            for _ in batch { _ = try await reader.next() }
            rounds += 1
        }
        #expect(server.subscriberCount == 1)
        #expect(rounds * 100 * 8_000 < LocalTelemetryExporter.mostWaiting * 3)
    }

    @Test func `two servers can't have one port, and the first goes on`() async throws {
        let first = LocalTelemetryExporter(), second = LocalTelemetryExporter()
        let port = try await first.start(port: 0) { TelemetryMetricsSnapshot(activeFlows: 7) }
        defer { first.stop() }
        await #expect(throws: (any Error).self) { try await second.start(port: port) { TelemetryMetricsSnapshot() } }
        #expect(!second.isRunning)
        #expect(try await ask(port, "GET /metrics HTTP/1.1\r\n\r\n").contains("ice_flows_active 7"))
    }

    @Test func `switched off and on again, it has the same port`() async throws {
        let server = LocalTelemetryExporter()
        let port = try await server.start(port: 0) { TelemetryMetricsSnapshot(activeFlows: 7) }
        defer { server.stop() }
        for _ in 0..<5 {
            #expect(try await ask(port, "GET /metrics HTTP/1.1\r\n\r\n").contains("ice_flows_active 7"))
            server.stop()
            #expect(!server.isRunning)
            #expect(try await server.start(port: port) { TelemetryMetricsSnapshot(activeFlows: 7) } == port)
        }
        // On, off and on in one go: the last one counts.
        async let early = try? server.start(port: port) { TelemetryMetricsSnapshot() }
        _ = await early
        #expect(server.isRunning)
    }
}

@Suite("The detectors")
struct DetectorTests {
    @Test func `an hourly call is found on a busy Mac`() {
        let detector = BeaconDetector()
        var found: BeaconDetection?
        for hour in 0..<8 {
            let start = Date(timeIntervalSince1970: Double(hour) * 3_600)
            found = detector.recordConnection(appKey: "agent", destination: "c2.example", at: start)
            // More places than the table holds, spread over a few hours.
            for other in 0..<900 { detector.recordConnection(appKey: "browser", destination: "\(hour)-\(other).example", at: start + Double(other)) }
        }
        #expect(found?.sampleCount == 8)
    }

    @Test func `addresses of one network count as one place`() {
        #expect(BeaconDetector.normalizedDestinationKey("140.82.121.5") == "140.82.121.0/24")
        #expect(BeaconDetector.normalizedDestinationKey("API.Example.com. ") == "api.example.com")
        #expect(BeaconDetector.normalizedDestinationKey("2001:db8::1") == "2001:db8::1")
    }

    @Test func `a burst of names is found while many other places are asked`() {
        let tracker = DNSTunnelTracker()
        var found: DNSTunnelFinding?, dice = Dice(3)
        for index in 0..<40 {
            let name = String((0..<20).map { _ in "abcdefghijklmnopqrstuvwxyz234567".randomElement(using: &dice)! })
            found = tracker.record(appKey: "a", domain: "\(name).evil.example", at: Date(timeIntervalSince1970: Double(index)))
            for other in 0..<60 { _ = tracker.record(appKey: "b", domain: "\(name).site\(index)-\(other).example", at: Date(timeIntervalSince1970: Double(index))) }
        }
        #expect(found?.severity == .critical)
    }

    @Test func `block lists in every usual form`() {
        let list = "\u{FEFF}# Title\r\n0.0.0.0 One.Example # why\r\n127.0.0.1\ttwo.example three.example\n::1 localhost\n127.0.0.1 localhost.localdomain\n"
            + "||four.example^$third-party\n||five.example/ads\n!six.example\n//seven.example\n  eight.example  \nnine.example#x\n.ten.example\neleven\n"
            + "tw_elve.example\nthirteen.example fourteen.example\n10.0.0.1 fifteen.example\n:: sixteen.example\n#\n||\n||^\n   \nmünchen.example"
        #expect(ThreatIntelCatalog.parseDomainList(text: list) == [
            "one.example", "two.example", "four.example", "five.example", "eight.example", "nine.example", "sixteen.example"
        ])
        #expect(ThreatIntelCatalog.parseDomainList(text: "").isEmpty)
        #expect(ThreatIntelCatalog.parseDomainList(text: String(repeating: "a", count: 260) + ".example").isEmpty)
    }

    @Test func `a table of networks that isn't whole answers nothing`() throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appending(path: "networks.bin")
        var whole = Data(OfflineASNDatabase.Layout.mark)
        whole += [1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0] as [UInt8]    // How many of each.
        whole += Data(count: 8)
        whole += [0, 0, 0, 8, 255, 255, 255, 8, 0, 0, 0, 0] as [UInt8]           // 8.0.0.0 to 8.255.255.255, owner 0.
        whole += [15, 0, 0, 0, 0, 0, 0, 0, 3, 0, 85, 83, 1, 0, 0, 0] as [UInt8]  // AS15, three letters, US, CDN.
        whole += Data("abc".utf8)
        try whole.write(to: file)
        let table = OfflineASNDatabase(file)
        #expect(table.lookup(ipv4: 0x0808_0808) == IPIntelligence(organization: "abc", asn: "AS15", countryCode: "US", category: "CDN"))
        #expect(table.lookup(ipv4: 0x0900_0000) == nil && table.lookup(ipv4: 0x07FF_FFFF) == nil && table.lookup(ipv6High: 0, low: 0) == nil)
        for length in 0..<whole.count {
            try whole.prefix(length).write(to: file)
            #expect(OfflineASNDatabase(file).lookup(ipv4: 0x0808_0808) == nil)
        }
        #expect(OfflineASNDatabase(nil).lookup(ipv4: 0x0808_0808) == nil)
        // A place or a length that points outside is unknown too, not a crash.
        for index in 40..<60 {
            var bad = whole
            bad[index] = 0xFF
            try bad.write(to: file)
            _ = OfflineASNDatabase(file).lookup(ipv4: 0x0808_0808)
        }
    }
}
