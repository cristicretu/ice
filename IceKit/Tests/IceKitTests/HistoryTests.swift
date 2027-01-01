import Foundation
import SQLite3
import Testing
@testable import IceKit

@Suite("What Ice remembers")
struct HistoryTests {
    private static let process = ProcessSnapshot(pid: 7, name: "Safari", executablePath: "/Applications/Safari.app/Contents/MacOS/Safari", bundleIdentifier: "com.apple.Safari")
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func path() -> String { FileManager.default.temporaryDirectory.appending(path: "history-\(UUID().uuidString).sqlite").path }

    private func connection(_ host: String, hoursAgo: Double) -> NetworkFlow {
        NetworkFlow(startedAt: now.addingTimeInterval(-hoursAgo * 3_600), direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4",
                    localPort: 50_000, remoteHost: "203.0.113.9", remotePort: 443, resolvedDomain: host, process: Self.process, bytesOut: 10, bytesIn: 20, state: .closed)
    }

    private func lookup(_ name: String, hoursAgo: Double, anomalies: [AnomalyFlag] = []) -> NetworkFlow {
        NetworkFlow(startedAt: now.addingTimeInterval(-hoursAgo * 3_600 - 0.02), direction: .outbound, transportProtocol: .udp, localHost: "192.168.1.4",
                    localPort: 50_001, remoteHost: "192.0.2.53", remotePort: 53, resolvedDomain: name, process: Self.process, state: .closed,
                    dnsInfo: DNSInfo(transactionID: 1, isResponse: true, queryName: name, queryType: "A", answers: [DNSAnswer(name: name, type: "A", value: "203.0.113.9", ttl: 60)]),
                    anomalies: anomalies)
    }

    private func everything(_ db: FlowDatabase) async throws -> Set<UUID> {
        Set(try await db.queryFlows(from: .distantPast, to: .distantFuture, limit: 1_000).map(\.id))
    }

    @Test("Lookups that led nowhere are forgotten after an hour, the others stay with their connection")
    func lookupsAge() async throws {
        let db = try FlowDatabase(path: path())
        let page = connection("example.com", hoursAgo: 5), used = lookup("example.com", hoursAgo: 5)
        let idle = lookup("idle.example", hoursAgo: 5), recent = lookup("recent.example", hoursAgo: 0.5)
        let odd = lookup("odd.example", hoursAgo: 5, anomalies: [AnomalyFlag(kind: .dnsTunneling, severity: .critical, title: "", detail: "")])
        try await db.upsertFlows([page, used, idle, recent, odd])
        await db.keepLookups(of: [page], in: [page, used])
        // Written again later, as happens when more is learned about it.
        try await db.upsertFlows([used])

        #expect(try await db.queryFlows(searchText: "idle").map(\.id) == [idle.id])
        try await db.pruneFlows(keepLatest: 100, now: now)
        #expect(try await everything(db) == [page.id, used.id, recent.id, odd.id])
        #expect(try await db.queryFlows(searchText: "idle").isEmpty)
    }

    @Test("The limit counts connections, not lookups")
    func limitCountsConnections() async throws {
        let db = try FlowDatabase(path: path())
        let pages = (0..<4).map { connection("site\($0).example", hoursAgo: Double($0) * 0.1) }
        let lookups = (0..<20).map { lookup("name\($0).example", hoursAgo: Double($0) * 0.01) }
        try await db.upsertFlows(pages + lookups)
        try await db.pruneFlows(keepLatest: 3, now: now)
        let left = try await everything(db)
        #expect(left.isSuperset(of: pages.prefix(3).map(\.id)))
        #expect(!left.contains(pages[3].id))
        #expect(left.count == 23)
    }

    @Test("Search finds a connection by its new name and no longer by its old one")
    func searchFollowsUpdates() async throws {
        let db = try FlowDatabase(path: path())
        var page = connection("before.example", hoursAgo: 0)
        let other = connection("other.example", hoursAgo: 0)
        try await db.upsertFlows([page, other])
        page.resolvedDomain = "after.example"
        try await db.upsertFlows([page], ftsDirtyIDs: [page.id])
        #expect(try await db.queryFlows(searchText: "before").isEmpty)
        #expect(try await db.queryFlows(searchText: "after").map(\.id) == [page.id])
        #expect(try await db.queryFlows(searchText: "other").map(\.id) == [other.id])
    }

    @Test("A database from an earlier version is sorted once, can still be searched, and keeps its totals")
    func olderDatabase() async throws {
        let path = path()
        let page = connection("example.com", hoursAgo: 5), used = lookup("example.com", hoursAgo: 5), idle = lookup("idle.example", hoursAgo: 5)
        var open = connection("open.example", hoursAgo: 4)
        open.state = .active
        do {
            let db = try FlowDatabase(path: path)
            try await db.upsertFlows([page, used, idle, open])
        }
        // Back to how it was: no kinds, search entries numbered in their own order, totals by key and host.
        let hour = HourlyRollup.hour(of: page.startedAt)
        try change(path, """
        DROP INDEX idx_flows_kind; DROP TABLE contents;
        ALTER TABLE flows DROP COLUMN row_kind;
        ALTER TABLE flows DROP COLUMN program;
        ALTER TABLE flows DROP COLUMN place;
        ALTER TABLE flows DROP COLUMN bytes_out;
        ALTER TABLE flows DROP COLUMN bytes_in;
        ALTER TABLE flows DROP COLUMN is_blocked;
        DROP TABLE hourly_totals; DROP TABLE programs; DROP TABLE places;
        CREATE TABLE hourly_rollups (hour_bucket INTEGER, app_key TEXT, app_name TEXT, destination TEXT, country_code TEXT,
            bytes_in INTEGER, bytes_out INTEGER, flow_count INTEGER, blocked_count INTEGER, PRIMARY KEY (hour_bucket, app_key, destination));
        INSERT INTO hourly_rollups VALUES
            (\(hour), 'com.apple.Safari', 'Safari', 'example.com', 'US', 20, 10, 1, 0),
            (\(hour - 7_200), 'com.apple.Safari', 'Safari', 'example.com', 'US', 200, 100, 3, 1),
            (\(hour - 7_200), '/usr/libexec/timed', 'timed', 'time.example', '', 48, 48, 1, 0),
            (\(hour - 7_200), 'com.example.gone', 'Gone', '203.0.113.77', '', 5, 5, 1, 0),
            (\(hour), '/usr/sbin/mDNSResponder', 'mDNSResponder', 'example.com', '', 60, 40, 2, 0);
        DELETE FROM flows_fts;
        INSERT INTO flows_fts(rowid, flow_id, app_name, destination, remote_ip, details) SELECT 100 - rowid, id, 'old', destination, '', '' FROM flows;
        PRAGMA user_version = 0;
        """)

        let db = try FlowDatabase(path: path)
        #expect(try await everything(db) == [page.id, used.id, idle.id, open.id])
        #expect(try await db.queryFlows(searchText: "old").isEmpty)

        let totals = try await db.fetchHourlyRollups(since: .distantPast)
        let safari = totals.filter { $0.app.id == "/Applications/Safari.app" && $0.site.id == "site:example.com" }
        #expect(safari.map(\.bytesIn) == [20, 200] && safari.map(\.flowCount) == [1, 3])
        #expect(totals.first { $0.app.name == "timed" }?.app.isSystem == true)
        #expect(totals.first { $0.appKey == "com.example.gone" }?.app.isSystem == false)
        #expect(totals.first { $0.app.name == "mDNSResponder" }?.site == .lookups)
        // It was never counted, because it was never over.
        #expect(totals.filter { $0.destination == "open.example" }.map(\.bytesIn) == [20])

        // Writing one again adds nothing that was already counted.
        try await db.upsertFlows([page, open])
        #expect(try await db.fetchHourlyRollups(since: .distantPast) == totals)
        try await db.pruneFlows(keepLatest: 100, now: now)
        #expect(try await everything(db) == [page.id, used.id, open.id])
        #expect(try await Set(db.queryFlows(searchText: "example.com").map(\.id)) == [page.id, used.id])
    }

    @Test("Bytes count in the hour they moved, and only once")
    func totalsFollowBytes() async throws {
        let db = try FlowDatabase(path: path())
        var long = connection("sync.example", hoursAgo: 3)
        long.state = .active
        long.bytesOut = 0; long.bytesIn = 0
        long.activity = FlowActivity()
        for hour in 0..<3 {
            for minute in [1.0, 20, 40] {
                let offset = Double(hour) * 3_600 + minute * 60
                long.activity?.record(at: offset, bytesOut: 10, bytesIn: 100)
                long.bytesOut += 10; long.bytesIn += 100
                long.lastActivityAt = long.startedAt.addingTimeInterval(offset)
                // Written as it goes, and more than once.
                if hour < 2 { try await db.upsertFlows([long]); try await db.upsertFlows([long]) }
            }
        }
        try await db.upsertFlows([long])
        let rows = try await db.fetchHourlyRollups(since: .distantPast).reversed()
        #expect(rows.reduce(0) { $0 + $1.bytesOut } == 90 && rows.reduce(0) { $0 + $1.bytesIn } == 900)
        #expect(rows.reduce(0) { $0 + $1.flowCount } == 1 && rows.first?.flowCount == 1)
        let starts = HourlyRollup.hour(of: long.startedAt)
        #expect(rows.map(\.hourBucket).allSatisfy { ($0 - starts) % 3_600 == 0 && $0 >= starts && $0 <= starts + 10_800 })
        #expect(rows.count >= 3)

        // The same connection written in one go ends up in the same hours.
        let other = try FlowDatabase(path: path())
        try await other.upsertFlows([long])
        #expect(try await other.fetchHourlyRollups(since: .distantPast).reversed().map(\.bytesIn) == rows.map(\.bytesIn))
    }

    @Test("A better name takes along what was counted under the old one")
    func totalsFollowNames() async throws {
        let db = try FlowDatabase(path: path())
        var page = connection("203.0.113.9", hoursAgo: 1)
        page.resolvedDomain = nil
        try await db.upsertFlows([page, connection("other.example", hoursAgo: 1)])
        page.resolvedDomain = "example.com"
        page.bytesIn = 50
        page.state = .blocked
        try await db.upsertFlows([page])
        let rows = try await db.fetchHourlyRollups(since: .distantPast)
        #expect(Set(rows.map(\.destination)) == ["example.com", "other.example"])
        let row = try #require(rows.first { $0.destination == "example.com" })
        #expect(row.bytesIn == 50 && row.bytesOut == 10 && row.flowCount == 1 && row.blockedCount == 1)
    }

    @Test("Totals outlive their connections, which are never counted twice")
    func totalsOutlive() async throws {
        let db = try FlowDatabase(path: path())
        let pages = (0..<6).map { connection("site\($0).example", hoursAgo: Double($0) * 10 + 1) }
        var long = connection("sync.example", hoursAgo: 55)
        long.state = .active
        long.lastActivityAt = now
        var odd = connection("odd.example", hoursAgo: 50)
        odd.anomalies = [AnomalyFlag(kind: .beaconing, severity: .warning, title: "", detail: "")]
        let question = lookup("odd.example", hoursAgo: 50)
        try await db.upsertFlows(pages + [long, odd, question])
        await db.keepLookups(of: [odd], in: [odd, question])
        #expect(await db.keptSince == nil)
        try await db.pruneFlows(keepLatest: 2, now: now)

        // The latest two, the one still talking, and what is worth a look with its lookup.
        #expect(try await everything(db) == [pages[0].id, pages[1].id, long.id, odd.id, question.id])
        #expect(await db.keptSince == pages[2].startedAt)
        long.bytesIn += 5
        try await db.upsertFlows([long])
        let rows = try await db.fetchHourlyRollups(since: .distantPast)
        #expect(rows.reduce(0) { $0 + $1.bytesIn } == 6 * 20 + 25 + 20)
        #expect(rows.reduce(0) { $0 + $1.flowCount } == 9)

        try await db.pruneFlows(keepLatest: 2, now: now.addingTimeInterval(6 * 86_400))
        #expect(try await everything(db).isDisjoint(with: [odd.id, question.id]))

        try await db.clearAllFlows()
        #expect(try await db.fetchHourlyRollups(since: .distantPast).isEmpty)
        #expect(await db.keptSince == nil)
    }

    @Test("What was known before a moment comes from the totals, whatever their number")
    func knownBefore() async throws {
        let db = try FlowDatabase(path: path())
        try await db.upsertFlows([connection("example.com", hoursAgo: 60), connection("www.example.com", hoursAgo: 40), connection("late.example", hoursAgo: 1), lookup("asked.example", hoursAgo: 60)])
        let start = now.addingTimeInterval(-24 * 3_600)
        let known = try #require(LineBoard.known(from: try await db.fetchTotals(before: start), before: start))
        #expect(known == ["com.apple.Safari|site:example.com"])
        await db.pruneHourlyRollups(keepDays: 2, now: now)
        #expect(try await Set(db.fetchHourlyRollups(since: .distantPast).map(\.destination)) == ["www.example.com", "late.example"])
        // The names of what is left are still there after tidying up.
        try await db.upsertFlows([connection("example.com", hoursAgo: 0)])
        #expect(try await db.fetchHourlyRollups(since: .distantPast).first?.site.name == "example.com")
    }

    private func change(_ path: String, _ sql: String) throws {
        var handle: OpaquePointer?
        var message: UnsafeMutablePointer<CChar>?
        #expect(sqlite3_open(path, &handle) == SQLITE_OK)
        #expect(sqlite3_exec(handle, sql, nil, nil, &message) == SQLITE_OK, "\(message.map { String(cString: $0) } ?? "")")
        sqlite3_close(handle)
    }
}

@Suite("A week in lines")
struct WeekTests {
    private let end = Date(timeIntervalSince1970: 1_800_000_000 / 3_600 * 3_600)
    private var start: Date { end.addingTimeInterval(-168 * 3_600) }
    private let birch = AppParty(id: "/Applications/Birch.app", name: "Birch", path: "/Applications/Birch.app", isSystem: false)
    private let timed = AppParty(id: "/usr/libexec/timed", name: "timed", path: "/usr/libexec/timed", isSystem: true)

    private func row(_ app: AppParty, _ destination: String, hoursAgo: Int, out: UInt64 = 100, in received: UInt64 = 1_000, count: Int = 1, blocked: Int = 0) -> HourlyRollup {
        HourlyRollup(hourBucket: Int64(end.timeIntervalSince1970) - Int64(hoursAgo) * 3_600, appKey: app.id, app: app, destination: destination,
                     site: SiteParty.of(destination: destination), countryCode: "", bytesIn: received, bytesOut: out, flowCount: count, blockedCount: blocked)
    }

    private func flow(_ host: String, hoursAgo: Double) -> NetworkFlow {
        NetworkFlow(startedAt: end.addingTimeInterval(-hoursAgo * 3_600), direction: .outbound, transportProtocol: .tcp, localHost: "192.168.1.4", localPort: 50_000,
                    remoteHost: "203.0.113.9", remotePort: 443, resolvedDomain: host,
                    process: ProcessSnapshot(pid: 7, name: "Birch", executablePath: "/Applications/Birch.app/Contents/MacOS/Birch"), bytesOut: 100, bytesIn: 1_000, state: .closed)
    }

    private func board(_ flows: [NetworkFlow], _ totals: [HourlyRollup], scope: LineBoard.Scope = .everything, search: String = "", known: Set<String>? = nil) -> LineBoard {
        LineBoard(flows: flows, totals: [totals], scope: scope, search: search, from: start, to: end, bars: 84, known: known)
    }

    @Test("Amounts come from the totals alone, and lines open what is left")
    func amounts() throws {
        let totals = [row(birch, "a.example.com", hoursAgo: 1), row(birch, "b.example.com", hoursAgo: 100, count: 4), row(birch, "old.example.net", hoursAgo: 120), row(timed, "time.example", hoursAgo: 90)]
        let recent = flow("a.example.com", hoursAgo: 0.5)
        let home = board([recent], totals)
        #expect(home.lines.map(\.app.name) == ["Birch", "macOS"])
        #expect(home.lines[0].bytes == 3_300 && home.lines[0].connections == 6)
        #expect(home.whole.bytes == 4_400 && home.whole.connections == 7 && home.whole.sites == 3)
        #expect(home.lines[0].opens == .scope(.app(birch.id)))
        #expect(home.lines[0].bars.count == 84)
        #expect(home.lines[0].bars.indices.filter { home.lines[0].bars[$0] != .empty } == [24, 34, 83])
        #expect(home.span.lowerBound == end.addingTimeInterval(-120 * 3_600))

        let inside = board([recent], totals, scope: .app(birch.id))
        #expect(inside.lines.map(\.opens) == [.flow(recent.id), .scope(.pair(app: birch.id, site: "site:example.net"))])
        let past = try #require(board([recent], totals, scope: .pair(app: birch.id, site: "site:example.net")).lines.first)
        #expect(past.host == "old.example.net" && past.connections == 1)
        #expect(board([recent], totals, scope: .site("site:example.com")).lines.map(\.connections) == [5])
        // An hour outside the week isn't part of it.
        #expect(board([], [row(birch, "a.example.com", hoursAgo: 169), row(birch, "a.example.com", hoursAgo: 0)]).lines.isEmpty)
    }

    @Test("Search and new look through the totals too")
    func finding() {
        let totals = [row(birch, "a.example.com", hoursAgo: 1), row(birch, "old.example.net", hoursAgo: 120)]
        #expect(board([], totals, search: "birch old").lines.map(\.host) == ["old.example.net"])
        let known: Set = ["\(birch.id)|site:example.com"]
        #expect(board([], totals, scope: .app(birch.id), known: known).lines.filter(\.isNew).map(\.host) == ["old.example.net"])
    }

    @Test("What is left of the past is told no more exactly than it is known")
    func sentences() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        let noon = try #require(calendar.date(from: DateComponents(year: 2027, month: 1, day: 15, hour: 12, minute: 30)))
        func told(_ rows: [(hoursBeforeNoon: Int, count: Int, blocked: Int)], to destination: String = "api.example.com", site: SiteParty? = nil) throws -> String {
            let totals = rows.map { row in
                HourlyRollup(hourBucket: HourlyRollup.hour(of: noon) - Int64(row.hoursBeforeNoon) * 3_600, appKey: birch.id, app: birch, destination: destination,
                             site: site ?? SiteParty.of(destination: destination), countryCode: "", bytesIn: 1, bytesOut: 1, flowCount: row.count, blockedCount: row.blocked)
            }
            let board = LineBoard(flows: [], totals: [Array(totals.prefix(1)), Array(totals.dropFirst())], from: noon.addingTimeInterval(-7 * 86_400), to: noon.addingTimeInterval(3_600), bars: 84)
            return try #require(board.lines.first).pastSentence(now: noon, calendar: calendar)
        }
        let day = { (hours: Double) in noon.addingTimeInterval(-hours * 3_600).formatted(.dateTime.weekday(.wide)) }
        #expect(try told([(72, 1, 0)]) == "Birch reached api.example.com once on \(day(72)) between 12:00 and 13:00.")
        #expect(try told([(72, 30, 0), (47, 7, 0)]) == "Birch reached api.example.com 37 times between 12:00 on \(day(72)) and 14:00 on \(day(47)).")
        #expect(try told([(3, 1, 0), (0, 1, 0)]) == "Birch reached api.example.com twice today between 09:00 and now.")
        #expect(try told([(24, 3, 3)]) == "Birch tried to reach api.example.com 3 times yesterday between 12:00 and 13:00. Ice blocked it every time.")
        #expect(try told([(24, 3, 1)]) == "Birch reached api.example.com 3 times yesterday between 12:00 and 13:00. Ice blocked it once.")
        #expect(try told([(60, 1, 0), (30, 0, 0)]) == "Birch was connected to api.example.com between midnight on \(day(60)) and 07:00 yesterday.")
        #expect(try told([(167, 2, 0)], to: "192.168.1.9") == "Birch reached 192.168.1.9 twice last \(day(167)) between 13:00 and 14:00.")
        #expect(try told([(72, 5, 0)], site: .lookups) == "Birch looked up names 5 times on \(day(72)) between 12:00 and 13:00.")
    }
}
