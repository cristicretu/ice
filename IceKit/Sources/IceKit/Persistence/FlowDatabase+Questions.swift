import Foundation
import SQLite3

/// What only a reader asks. The database picks and adds up, so that a day of connections doesn't have to be in memory: that
/// took a second and a half, and 170 MB that never went back.
extension FlowDatabase {
    struct Choice: Sendable {
        var from: Date
        var to: Date
        /// ``AppParty/id``
        var apps: Set<String>?
        /// ``SiteParty/id``
        var sites: Set<String>?
        var isBlocked = false
        var isFlagged = false
        var hasLookups = true
        var order = Question.Order.newest
        var limit = 100_000
    }

    /// Every connection that was there at some time between the two moments, also those that began before. With `take`, only
    /// what it makes of them, and nothing of those it doesn't want.
    func flows(_ choice: Choice, take: (NetworkFlow) -> NetworkFlow? = { $0 }) throws -> [NetworkFlow] {
        try some(of: choice, most: .max, take: take).flows
    }

    /// The first `most` that `take` wants, and how many it would have wanted.
    func some(of choice: Choice, most: Int, take: (NetworkFlow) -> NetworkFlow?) throws -> (flows: [NetworkFlow], total: Int) {
        let order = switch choice.order {
        case .newest: "f.started_at DESC"
        case .total: "f.bytes_out + f.bytes_in DESC, f.started_at DESC"
        case .sent: "f.bytes_out DESC, f.started_at DESC"
        case .received: "f.bytes_in DESC, f.started_at DESC"
        }
        var flows: [NetworkFlow] = [], total = 0
        // A few hundred programs make thousands of connections, so they share one description.
        var processes: Set<ProcessSnapshot> = []
        let codec = FlowCodec()
        try read("SELECT f.payload_json \(Self.matching(choice)) ORDER BY \(order) LIMIT \(max(0, choice.limit));", Self.values(choice)) { row in
            guard var flow = codec.flow(from: UnsafeRawBufferPointer(start: sqlite3_column_blob(row, 0), count: Int(sqlite3_column_bytes(row, 0)))) else { return }
            flow.isAbridged = true
            guard var flow = take(flow) else { return }
            total += 1
            guard flows.count < most else { return }
            flow.process = processes.insert(flow.process).memberAfterInsert
            flows.append(flow)
        }
        return (flows, total)
    }

    /// How much each app moved to and from each place on the connections that were there between the two moments, whole ones.
    /// Two rows for each: the first has all of it, the second is only there to say when it ended.
    func totals(of choice: Choice) throws -> [HourlyRollup] {
        let programs = Dictionary(try numberedPrograms().map { ($0.id, $0) }) { first, _ in first }
        var rows: [HourlyRollup] = []
        try read("""
        SELECT f.program, f.place, l.destination, l.site_id, l.site_name, l.country_code, min(f.started_at), max(f.last_activity_at),
            sum(f.bytes_out), sum(f.bytes_in), count(*), sum(f.is_blocked)
        \(Self.matching(choice)) GROUP BY f.program, f.place;
        """, Self.values(choice)) { row in
            let program = sqlite3_column_int64(row, 0), place = sqlite3_column_int64(row, 1)
            guard let who = programs[program] else { return }
            func part(_ time: Double, _ out: Int64, _ received: Int64, _ count: Int64, _ blocked: Int64) -> HourlyRollup {
                HourlyRollup(
                    hourBucket: Int64(time.rounded(.down)), appKey: who.key, app: who.app, destination: Self.text(row, 2),
                    site: SiteParty(id: Self.text(row, 3), name: Self.text(row, 4)), countryCode: Self.text(row, 5), bytesIn: UInt64(max(0, received)),
                    bytesOut: UInt64(max(0, out)), flowCount: Int(count), blockedCount: Int(blocked), pair: program << 32 | place
                )
            }
            rows.append(part(sqlite3_column_double(row, 6), sqlite3_column_int64(row, 8), sqlite3_column_int64(row, 9), sqlite3_column_int64(row, 10), sqlite3_column_int64(row, 11)))
            rows.append(part(sqlite3_column_double(row, 7), 0, 0, 0, 0))
        }
        return rows
    }

    func count(_ choice: Choice) throws -> Int {
        var count = 0
        try read("SELECT count(*) \(Self.matching(choice));", Self.values(choice)) { count = Int(sqlite3_column_int64($0, 0)) }
        return count
    }

    /// The connections whose ID begins like this. Two are enough to know that it isn't clear which one is meant.
    func flows(withID start: String) throws -> [NetworkFlow] {
        var flows: [NetworkFlow] = []
        let codec = FlowCodec()
        // G comes after every digit an ID is made of.
        try read("SELECT payload_json FROM flows WHERE id >= ?1 AND id < ?1 || 'G' LIMIT 2;", [.text(start.uppercased())]) { row in
            guard var flow = codec.flow(from: UnsafeRawBufferPointer(start: sqlite3_column_blob(row, 0), count: Int(sqlite3_column_bytes(row, 0)))) else { return }
            flow.isAbridged = true
            flows.append(flow)
        }
        return flows
    }

    /// What to call these connections: the beginning of their ID where no other begins like that, and all of it where one does.
    /// Most IDs are random, but macOS has given thousands of connections on one Mac an ID with the same beginning.
    func names(of ids: [UUID]) throws -> [UUID: String] {
        var names: [UUID: String] = [:]
        for id in ids where names[id] == nil {
            let whole = id.uuidString, start = String(whole.prefix(13))
            var isShared = false
            try read("SELECT id FROM flows WHERE id >= ?1 AND id < ?1 || 'G' LIMIT 2;", [.text(start)]) { if Self.text($0, 0) != whole { isShared = true } }
            names[id] = isShared ? whole : start
        }
        return names
    }

    /// How many pieces of what was said on a connection are here: requests, or parts of a conversation.
    func countContents(of flow: UUID) throws -> Int {
        var count = 0
        try read("SELECT count(*) FROM contents WHERE flow = ?1;", [.text(flow.uuidString)]) { count = Int(sqlite3_column_int64($0, 0)) }
        return count
    }

    /// Everybody who was online between two moments, or ever, as far as the hourly totals go back.
    func programs(from: Date? = nil, to: Date? = nil) throws -> [(app: AppParty, key: String)] {
        try numberedPrograms(from: from, to: to).map { ($0.app, $0.key) }
    }

    private func numberedPrograms(from: Date? = nil, to: Date? = nil) throws -> [(id: Int64, app: AppParty, key: String)] {
        var programs: [(Int64, AppParty, String)] = []
        let isLimited = from != nil || to != nil
        try read(
            "SELECT id, app_id, name, path, is_system, app_key FROM programs\(isLimited ? " WHERE id IN (SELECT program FROM hourly_totals WHERE hour >= ?1 AND hour <= ?2)" : "") ORDER BY id;",
            isLimited ? [.number(Double(from.map(HourlyRollup.hour) ?? 0)), .number((to ?? .distantFuture).timeIntervalSince1970)] : []
        ) { row in
            let app = AppParty(id: Self.text(row, 1), name: Self.text(row, 2), path: Self.text(row, 3), isSystem: sqlite3_column_int(row, 4) != 0)
            programs.append((sqlite3_column_int64(row, 0), app, Self.text(row, 5)))
        }
        return programs
    }

    /// Every site somebody went to, as far as the hourly totals go back.
    func sites() throws -> [SiteParty] {
        var sites: [SiteParty] = []
        try read("SELECT DISTINCT site_id, site_name FROM places;", []) { sites.append(SiteParty(id: Self.text($0, 0), name: Self.text($0, 1))) }
        return sites
    }

    /// Whether Ice saw any name being looked up around then. Where it didn't, a missing lookup means nothing.
    func hasLookups(around date: Date) throws -> Bool {
        var has = false
        // Kept lookups are 2, others 1.
        try read(
            "SELECT 1 FROM flows WHERE row_kind IN (1, 2) AND started_at >= ?1 AND started_at <= ?2 LIMIT 1;",
            [.number(date.timeIntervalSince1970 - 86_400), .number(date.timeIntervalSince1970 + 86_400)]
        ) { _ in has = true }
        return has
    }

    struct Extent: Sendable {
        var connections = 0
        var first: Date?
        var last: Date?
        /// The first hour with a total.
        var totalsSince: Date?
    }

    func extent() throws -> Extent {
        var extent = Extent()
        func date(_ row: OpaquePointer, _ column: Int32) -> Date? {
            sqlite3_column_type(row, column) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(row, column))
        }
        try read("SELECT count(*), min(started_at), max(last_activity_at) FROM flows;", []) {
            extent.connections = Int(sqlite3_column_int64($0, 0))
            (extent.first, extent.last) = (date($0, 1), date($0, 2))
        }
        try read("SELECT min(hour) FROM hourly_totals;", []) { extent.totalsSince = date($0, 0) }
        return extent
    }

    // MARK: -

    private enum Value { case text(String), number(Double) }

    private static func matching(_ choice: Choice) -> String {
        var sql = "FROM flows f LEFT JOIN places l ON l.id = f.place WHERE f.started_at <= ?1 AND f.last_activity_at >= ?2"
        var next = 3
        func marks(_ count: Int) -> String {
            defer { next += count }
            return (next..<(next + count)).map { "?\($0)" }.joined(separator: ", ")
        }
        if let apps = choice.apps { sql += " AND f.program IN (SELECT id FROM programs WHERE app_id IN (\(marks(apps.count))))" }
        if let sites = choice.sites { sql += " AND l.site_id IN (\(marks(sites.count)))" }
        if choice.isBlocked { sql += " AND f.is_blocked = 1" }
        if choice.isFlagged { sql += " AND f.row_kind = 3" }
        if !choice.hasLookups { sql += " AND l.site_id IS NOT '\(SiteParty.lookups.id)'" }
        return sql
    }

    private static func values(_ choice: Choice) -> [Value] {
        [.number(choice.to.timeIntervalSince1970), .number(choice.from.timeIntervalSince1970)]
            + (choice.apps ?? []).map(Value.text) + (choice.sites ?? []).map(Value.text)
    }

    private static func text(_ row: OpaquePointer, _ column: Int32) -> String { sqlite3_column_text(row, column).map { String(cString: $0) } ?? "" }

    private func read(_ sql: String, _ values: [Value], _ take: (OpaquePointer) -> Void) throws {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db))) }
        for (index, value) in values.enumerated() {
            switch value {
            case .text(let text): sqlite3_bind_text(stmt, Int32(index + 1), text, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
            case .number(let number): sqlite3_bind_double(stmt, Int32(index + 1), number)
            }
        }
        while true {
            switch sqlite3_step(stmt) {
            case SQLITE_ROW: take(stmt)
            case SQLITE_DONE: return
            // Half an answer would look like a whole one.
            default: throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
            }
        }
    }
}
