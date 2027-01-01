import Foundation
import SQLite3
import Testing
@testable import IceKit

private func file(_ name: String = "record") -> String {
    FileManager.default.temporaryDirectory.appending(path: "\(name)-\(UUID().uuidString).sqlite").path
}

private func talk(_ host: String = "api.example.com", secondsAgo: Double = 0, state: FlowState = .closed, requests: Int = 0, size: Int = 1_000) -> NetworkFlow {
    NetworkFlow(
        startedAt: Date(timeIntervalSince1970: 1_800_000_000 - secondsAgo), direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4",
        localPort: 50_000, remoteHost: "203.0.113.9", remotePort: 443, resolvedDomain: host,
        process: ProcessSnapshot(pid: 7, name: "Safari", executablePath: "/Applications/Safari.app/Contents/MacOS/Safari"), bytesOut: 10, bytesIn: 20, state: state,
        httpExchanges: (0..<requests).map { number in
            HTTPExchange(method: "POST", path: "/\(number)", host: host, requestBody: Data(repeating: UInt8(number), count: size),
                         statusCode: 200, responseBody: Data("answer \(number)".utf8), isDecrypted: true)
        }
    )
}

@Suite("The record")
struct RecordTests {
    @Test func `what was said is kept next to the connection, and comes back in order`() async throws {
        let db = try FlowDatabase(path: file())
        var flow = talk(requests: 5)
        flow.payloadChunks = [PayloadChunk(isOutbound: true, data: Data("hello".utf8))]
        try await db.upsertFlows([flow])

        let light = try #require(try await db.queryFlows(contents: false).first)
        #expect(light.isAbridged && light.httpExchanges.isEmpty && light.payloadChunks.isEmpty && light.bytesIn == 20)
        let whole = await db.withContents(light)
        #expect(!whole.isAbridged && whole == flow)
        #expect(try await db.queryFlows().first == flow)
        #expect(try await db.fetchRecentFlows(limit: 1).first == flow)
    }

    @Test func `a connection that goes on is written again without what was said on it`() async throws {
        let path = file(), db = try FlowDatabase(path: path)
        var flow = talk(state: .active, requests: 2)
        try await db.upsertFlows([flow])
        let first = flow.httpExchanges[0].id
        try run(path, "UPDATE contents SET place = 77 WHERE item = '\(first.uuidString)';")

        // More bytes, one more request. The first two aren't touched.
        let new = HTTPExchange(method: "GET", path: "/new", isDecrypted: true)
        flow.bytesIn = 900
        flow.httpExchanges.append(new)
        try await db.upsertFlows([flow], ftsDirtyIDs: [], contents: [new.id])
        #expect(number(path, "SELECT place FROM contents WHERE item = '\(first.uuidString)';") == 77)
        #expect(number(path, "SELECT count(*) FROM contents;") == 3)

        // Known without its contents, as after a while. Writing that doesn't take anything away.
        flow.dropContent()
        flow.bytesIn = 1_000
        try await db.upsertFlows([flow])
        let kept = try #require(try await db.queryFlows().first)
        #expect(kept.httpExchanges.count == 3 && kept.bytesIn == 1_000)
        #expect(try await db.queryFlows(searchText: "safari").count == 1)
    }

    @Test func `what was said goes when its connection goes`() async throws {
        let path = file(), db = try FlowDatabase(path: path)
        try await db.upsertFlows([talk("old.example", secondsAgo: 9_000, requests: 2), talk("new.example", requests: 1)])
        try await db.pruneFlows(keepLatest: 1, now: Date(timeIntervalSince1970: 1_800_000_000 + 8 * 86_400))
        #expect(number(path, "SELECT count(*) FROM contents;") == 1)
        try await db.clearAllFlows()
        #expect(number(path, "SELECT count(*) FROM contents;") == 0)
    }

    @Test func `when it takes too much room, the oldest go`() async throws {
        let path = file(), db = try FlowDatabase(path: path)
        // 60 connections with 100 KB each, one of them worth a look, one still talking.
        var flows = (0..<60).map { talk("site\($0).example", secondsAgo: Double($0) * 60) }
        for index in flows.indices {
            var body = Data(count: 100_000)
            body.withUnsafeMutableBytes { arc4random_buf($0.baseAddress!, $0.count) }
            flows[index].httpExchanges = [HTTPExchange(method: "POST", path: "/", requestBody: body, isDecrypted: true)]
        }
        flows[58].anomalies = [AnomalyFlag(kind: .beaconing, severity: .warning, title: "", detail: "")]
        flows[59].state = .active
        flows[59].lastActivityAt = flows[0].startedAt
        try await db.upsertFlows(flows)
        let now = flows[0].startedAt

        try await db.pruneFlows(keepLatest: 1_000, mostBytes: 50 << 20, now: now)
        #expect(try await db.queryFlows(from: .distantPast, to: .distantFuture, limit: 1_000, contents: false).count == 60)
        #expect(await db.keptSince == nil)

        try await db.pruneFlows(keepLatest: 1_000, mostBytes: 2 << 20, now: now)
        let left = try await db.queryFlows(from: .distantPast, to: .distantFuture, limit: 1_000)
        let kept = left.filter { ![flows[58].id, flows[59].id].contains($0.id) }.map(\.id)
        #expect(left.count == kept.count + 2 && (10...20).contains(kept.count))
        #expect(Set(kept) == Set(flows.prefix(kept.count).map(\.id)))
        #expect(left.allSatisfy { $0.httpExchanges.first?.requestBody.count == 100_000 })
        // From then on, everything is there.
        #expect(await db.keptSince == flows[kept.count].startedAt)
        // The room is free again, and the file gets smaller.
        let pages = number(path, "PRAGMA page_count;")
        for _ in 0..<5 { try await db.pruneFlows(keepLatest: 1_000, mostBytes: 2 << 20, now: now) }
        #expect(number(path, "PRAGMA page_count;") * 4_096 < 4 << 20 && pages * 4_096 < 7 << 20)
    }

    @Test func `what can't be written is heard of, and nothing of it is half there`() async throws {
        let path = file(), db = try FlowDatabase(path: path)
        try run(path, "CREATE TRIGGER full BEFORE INSERT ON contents WHEN NEW.place = 2 BEGIN SELECT RAISE(FAIL, 'disk is full'); END;")
        let flow = talk(requests: 5)
        await #expect(throws: FlowDatabaseError.self) { try await db.upsertFlows([talk("other.example"), flow]) }
        #expect(number(path, "SELECT (SELECT count(*) FROM contents) + (SELECT count(*) FROM flows);") == 0)
        try run(path, "DROP TRIGGER full;")
        try await db.upsertFlows([flow])
        #expect(try await db.queryFlows() == [flow])
    }

    @Test func `opening waits for whoever is writing`() async throws {
        let path = file()
        do { try await FlowDatabase(path: path).upsertFlows([talk()]) }
        // On a thread of its own: tasks of a busy machine can be late by more than the database waits.
        let (locked, lock) = AsyncStream<Bool>.makeStream()
        Thread.detachNewThread {
            var other: OpaquePointer?
            sqlite3_open(path, &other)
            lock.yield(sqlite3_exec(other, "BEGIN EXCLUSIVE; UPDATE flows SET bytes_in = 1;", nil, nil, nil) == SQLITE_OK)
            usleep(300_000)
            sqlite3_exec(other, "COMMIT;", nil, nil, nil)
            sqlite3_close(other)
        }
        #expect(await locked.first { _ in true } == true)
        #expect(try await FlowDatabase(path: path).queryFlows().count == 1)
    }

    @Test func `an older database gets its contents moved, once`() async throws {
        let path = file(), flow = talk(requests: 3)
        do { try await FlowDatabase(path: path).upsertFlows([flow, talk("plain.example")]) }
        // How it was: all of it in one row.
        let row = try JSONEncoder().encode(flow).map { String(format: "%02x", $0) }.joined()
        try run(path, "DELETE FROM contents; UPDATE flows SET payload_json = x'\(row)' WHERE id = '\(flow.id.uuidString)'; PRAGMA user_version = 1;")

        let db = try FlowDatabase(path: path)
        #expect(number(path, "SELECT count(*) FROM contents;") == 3)
        #expect(number(path, "PRAGMA user_version;") == 2)
        let light = try #require(try await db.queryFlows(contents: false).first { $0.id == flow.id })
        #expect(await db.withContents(light) == flow)
    }

    @Test func `a request too large for one row of an older version can be read back`() async throws {
        let db = try FlowDatabase(path: file())
        var generator = Dice(5)
        let noise = Data((0..<18_000_000).map { _ in UInt8.random(in: 0...255, using: &generator) })
        var flow = talk()
        flow.httpExchanges = [HTTPExchange(method: "PUT", path: "/", requestBody: noise, isDecrypted: true)]
        try await db.upsertFlows([flow])
        #expect(try await db.queryFlows().first?.httpExchanges.first?.requestBody == noise)
    }

    @Test func `a damaged file is put aside, and the settings come along`() async throws {
        let path = file()
        do {
            let db = try FlowDatabase(path: path)
            try await db.saveCodable(["a rule"], forKey: "firewall_policy")
            try await db.recordBaselines([("app", "example.com")])
            try await db.upsertFlows((0..<400).map { talk("site\($0).example") })
            await db.checkpointWALTruncate()
        }
        // Not a database at all.
        let garbage = file("garbage")
        try Data("this was a database once, and then it was not".utf8).write(to: URL(filePath: garbage))
        #expect(throws: FlowDatabaseError.self) { try FlowDatabase(path: garbage) }
        let (fresh, isNew) = try FlowDatabase.openOrStartOver(path: garbage)
        #expect(isNew)
        try await fresh.upsertFlows([talk()])
        #expect(try await fresh.queryFlows().count == 1)
        #expect(FileManager.default.fileExists(atPath: garbage + ".damaged"))

        // Broken while it was in use: whatever can still be read of the settings is there again.
        let new = try FlowDatabase.startOver(path: path)
        #expect(try await new.loadCodable([String].self, forKey: "firewall_policy") == ["a rule"])
        #expect(try await new.loadBaselines() == ["app": ["example.com"]])
        #expect(try await new.queryFlows().isEmpty)
        // An intact one is left alone.
        #expect(try FlowDatabase.openOrStartOver(path: path).isNew == false)
    }

    @Test func `damage in the middle is noticed when writing`() async throws {
        let path = file()
        do {
            let db = try FlowDatabase(path: path)
            try await db.upsertFlows((0..<800).map { talk("site\($0).example", secondsAgo: Double($0)) })
            await db.checkpointWALTruncate()
        }
        let size = PrivateFile.size(of: URL(filePath: path))
        let handle = try FileHandle(forUpdating: URL(filePath: path))
        for offset in stride(from: 4_096 * 3, to: size, by: 4_096) {
            try handle.seek(toOffset: UInt64(offset))
            try handle.write(contentsOf: Data(repeating: 0xAA, count: 4_096))
        }
        try handle.close()
        var wasNoticed = false
        do {
            let db = try FlowDatabase(path: path)
            try await db.upsertFlows((0..<50).map { talk("more\($0).example") })
        } catch FlowDatabaseError.damaged { wasNoticed = true }
        #expect(wasNoticed)
        #expect(try FlowDatabase.startOver(path: path) !== nil as FlowDatabase?)
    }

    @Test func `only its owner can read it, also the files next to it`() async throws {
        let path = file()
        // One that an older version left open to others.
        for end in ["", "-wal", "-shm"] {
            FileManager.default.createFile(atPath: path + end, contents: nil, attributes: [.posixPermissions: 0o644])
        }
        let db = try FlowDatabase(path: path)
        try await db.upsertFlows([talk()])
        for end in ["", "-wal", "-shm"] {
            let mode = try FileManager.default.attributesOfItem(atPath: path + end)[.posixPermissions] as? Int
            #expect(mode == 0o600, "\(end)")
        }
    }

    @Test func `room that was freed goes back to the disk`() async throws {
        let path = file(), db = try FlowDatabase(path: path)
        #expect(number(path, "PRAGMA auto_vacuum;") == 2)
        try await db.upsertFlows((0..<200).map { talk("site\($0).example", secondsAgo: 9_000 + Double($0), requests: 1, size: 20_000) })
        try await db.pruneFlows(keepLatest: 1, now: Date(timeIntervalSince1970: 1_800_000_000 + 8 * 86_400))
        #expect(number(path, "SELECT count(*) FROM flows;") <= 2)
        #expect(number(path, "PRAGMA freelist_count;") < 400)
    }

    private func run(_ path: String, _ sql: String) throws {
        var handle: OpaquePointer?
        defer { sqlite3_close(handle) }
        try #require(sqlite3_open(path, &handle) == SQLITE_OK)
        try #require(sqlite3_exec(handle, sql, nil, nil, nil) == SQLITE_OK, "\(String(cString: sqlite3_errmsg(handle)))")
    }

    private func number(_ path: String, _ sql: String) -> Int {
        var handle: OpaquePointer?, stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt); sqlite3_close(handle) }
        guard sqlite3_open(path, &handle) == SQLITE_OK, sqlite3_prepare_v2(handle, sql, -1, &stmt, nil) == SQLITE_OK, sqlite3_step(stmt) == SQLITE_ROW else { return -1 }
        return Int(sqlite3_column_int64(stmt, 0))
    }
}

@Suite("The connections in memory")
struct LiveFlowsTests {
    @Test func `the oldest leave, except for those that still talk`() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var live = LiveFlows(limit: 10, slack: 5)
        let old = talk("talking.example", secondsAgo: 1_800, state: .active), silent = talk("silent.example", secondsAgo: 7_200, state: .active)
        live.add(silent)
        live.add(old)
        let rest = (0..<12).map { talk("site\($0).example", secondsAgo: Double(100 - $0)) }
        for flow in rest { live.add(flow) }
        // Not yet: it waits until there are enough.
        #expect(live.trim(now: now).isEmpty && live.count == 14)
        live.add(talk("last.example"))
        let gone = live.trim(now: now)
        #expect(gone.map(\.id) == [silent.id] + rest.prefix(3).map(\.id))
        #expect(live.count == 11 && live[old.id] != nil && live[silent.id] == nil)
        for flow in live.all { #expect(live[flow.id]?.id == flow.id) }
    }

    @Test func `connections that all still talk are not gone through again for each new one`() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var live = LiveFlows(limit: 10, slack: 5)
        for number in 0..<40 {
            live.add(talk("site\(number).example", secondsAgo: 10, state: .active))
            #expect(live.trim(now: now).isEmpty)
        }
        #expect(live.count == 40)
    }

    @Test func `adding one again replaces it, and earlier ones go before it`() {
        var live = LiveFlows()
        var flow = talk(state: .active)
        live.add(flow)
        flow.bytesIn = 99
        live.add(flow)
        live.addOlder([talk("b", secondsAgo: 10), flow, talk("a", secondsAgo: 20)])
        #expect(live.all.map(\.displayDestination) == ["a", "b", "api.example.com"])
        #expect(live[flow.id]?.bytesIn == 99)
        #expect(live.change(UUID()) { $0.bytesIn = 1 } == nil)
    }

    @Test func `what was said leaves the memory once it is written and over`() {
        var live = LiveFlows()
        let open = talk("open", secondsAgo: 50, state: .active, requests: 3), unwritten = talk("unwritten", secondsAgo: 40, requests: 3)
        let old = talk("old", secondsAgo: 30, requests: 3), new = talk("new", secondsAgo: 0, requests: 3)
        for flow in [open, unwritten, old, new] { live.add(flow) }
        live.lighten(to: new.contentWeight) { $0 == unwritten.id }
        #expect(live[new.id]?.isAbridged == false && live[open.id]?.isAbridged == false && live[unwritten.id]?.isAbridged == false)
        #expect(live[old.id]?.isAbridged == true && live[old.id]?.httpExchanges.isEmpty == true)
    }

    @Test func `a warning about what was said stays when that has left the memory`() {
        var flow = talk(requests: 1)
        flow.httpExchanges = [HTTPExchange(method: "POST", path: "/", requestBody: Data("key AKIAABCDEFGHIJKLMNOP".utf8), isDecrypted: true)]
        func judge() -> [AnomalyFlag] { AnomalyDetector.analyze(flow: flow, knownDomainsForApp: nil, hasPriorDNS: true) }
        flow.anomalies = judge()
        #expect(flow.anomalies.contains { $0.kind == .sensitiveDataLeak })
        flow.dropContent()
        #expect(judge().contains { $0.kind == .sensitiveDataLeak })
        // Unless the reader said that it's fine.
        let muted = AlertMuteRule.key(appKey: flow.process.appKey, kind: .sensitiveDataLeak)
        #expect(!AnomalyDetector.analyze(flow: flow, knownDomainsForApp: nil, hasPriorDNS: true, mutedRuleKeys: [muted]).contains { $0.kind == .sensitiveDataLeak })
    }

    @Test func `each request is looked through once, and a cut character hides nothing`() {
        let secret = HTTPExchange(method: "POST", path: "/", requestBody: Data("AKIAABCDEFGHIJKLMNOP ".utf8) + Data(String(repeating: "é", count: 20_000).utf8), isDecrypted: true)
        #expect((Data("AKIAABCDEFGHIJKLMNOP ".utf8).count + 32_768) % 2 == 1)
        let first = SensitiveDataScanner.scan(secret)
        #expect(first.map(\.kind) == ["AWS Access Key ID"])
        #expect(SensitiveDataScanner.scan(secret, after: first) == first)
    }
}
