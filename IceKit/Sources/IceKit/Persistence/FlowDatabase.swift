import Foundation
import OSLog
import SQLite3

public enum FlowDatabaseError: Error, LocalizedError, Sendable {
    case openFailed(String)
    case executionFailed(String)
    /// The file isn't a database any more. ``FlowDatabase/openOrStartOver(path:)`` goes on with a new one.
    case damaged(String)
    /// Nothing was recorded there yet.
    case missing(String)
    /// Written by another version of Ice. Only the app may bring it up to date.
    case otherVersion(isNewer: Bool)

    public var errorDescription: String? {
        switch self {
        case .openFailed(let msg): "Failed to open SQLite database: \(msg)"
        case .executionFailed(let msg): "SQLite query failed: \(msg)"
        case .damaged(let msg): "The database is damaged: \(msg)"
        case .missing(let path): "Ice has no record at \(path). Open Ice once, so that it starts one."
        case .otherVersion(isNewer: false): "This record is from an older Ice. Open Ice once, so that it brings it up to date."
        case .otherVersion(isNewer: true): "This record is from a newer Ice. Use the ice-cli that came with it."
        }
    }
}

/// What one app moved to and from one place within one hour. Kept for 90 days, long after the connections are gone.
public struct HourlyRollup: Identifiable, Hashable, Codable, Sendable {
    public var id: String { "\(hourBucket)|\(app.id)|\(appKey)|\(site.id)|\(destination)" }
    public let hourBucket: Int64
    public let appKey: String
    public let app: AppParty
    public let destination: String
    public let site: SiteParty
    public let countryCode: String
    public let bytesIn: UInt64
    public let bytesOut: UInt64
    /// Connections that began in this hour. None for an hour that only carried on what was already open.
    public let flowCount: Int
    public let blockedCount: Int
    /// The same for every hour of one app and one place, so rows can be told apart without comparing their names.
    var pair: Int64 = 0

    private enum CodingKeys: String, CodingKey {
        case hourBucket, appKey, app, destination, site, countryCode, bytesIn, bytesOut, flowCount, blockedCount
    }

    public var hourDate: Date { Date(timeIntervalSince1970: TimeInterval(hourBucket)) }
    public var totalBytes: UInt64 { bytesIn &+ bytesOut }

    static func hour(of date: Date) -> Int64 { Int64((date.timeIntervalSince1970 / 3_600).rounded(.down)) * 3_600 }
}

private final class SQLiteConnectionHandle: @unchecked Sendable {
    let pointer: OpaquePointer
    var upsertFlowStmt: OpaquePointer?
    var fetchRecentStmt: OpaquePointer?
    var recordBaselineStmt: OpaquePointer?
    var saveKVStmt: OpaquePointer?
    var loadKVStmt: OpaquePointer?
    var setKindStmt: OpaquePointer?
    var ftsInsertStmt: OpaquePointer?
    var countedStmt: OpaquePointer?
    var addTotalStmt: OpaquePointer?
    var takeTotalStmt: OpaquePointer?
    var setCountedStmt: OpaquePointer?
    var setItemStmt: OpaquePointer?
    var getItemsStmt: OpaquePointer?

    init(pointer: OpaquePointer) {
        self.pointer = pointer
    }

    deinit {
        if let s = upsertFlowStmt { sqlite3_finalize(s) }
        if let s = fetchRecentStmt { sqlite3_finalize(s) }
        if let s = recordBaselineStmt { sqlite3_finalize(s) }
        if let s = saveKVStmt { sqlite3_finalize(s) }
        if let s = loadKVStmt { sqlite3_finalize(s) }
        if let s = setKindStmt { sqlite3_finalize(s) }
        if let s = ftsInsertStmt { sqlite3_finalize(s) }
        if let s = countedStmt { sqlite3_finalize(s) }
        if let s = addTotalStmt { sqlite3_finalize(s) }
        if let s = takeTotalStmt { sqlite3_finalize(s) }
        if let s = setCountedStmt { sqlite3_finalize(s) }
        if let s = setItemStmt { sqlite3_finalize(s) }
        if let s = getItemsStmt { sqlite3_finalize(s) }
        sqlite3_close(pointer)
    }
}

/// The record: connections, what was said on them, their hourly totals for 90 days, and the reader's settings.
///
/// - A connection is one small row, written again as it goes on. What was said on it is written once, next to it, and only
///   read when somebody opens that connection.
/// - Everything happens in batches, and the file only ever belongs to the user who made it.
public actor FlowDatabase {
    private static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "FlowDatabase")
    private static let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    private let connection: SQLiteConnectionHandle
    var db: OpaquePointer { connection.pointer }
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    private var names = Names()
    private static let version: Int64 = 2

    public init(path: String) throws {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // SQLite gives the files next to it the same permissions, so this has to come first.
        let file = Darwin.open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        if file >= 0 {
            fchmod(file, 0o600)
            Darwin.close(file)
        }
        // The ones an earlier version left behind keep theirs.
        for end in ["-wal", "-shm"] { PrivateFile.close(URL(fileURLWithPath: path + end)) }

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(path, &handle, flags, nil) == SQLITE_OK, let handle else {
            let message = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "unknown error"
            if let handle { sqlite3_close(handle) }
            throw FlowDatabaseError.openFailed(message)
        }
        let conn = SQLiteConnectionHandle(pointer: handle)
        self.connection = conn
        // Before anything else: ice-cli and the app may be at it at the same time, and the first statement already waits.
        sqlite3_busy_timeout(handle, 5_000)

        // A damaged file opens all the same. Reading its first page is what tells.
        guard sqlite3_exec(handle, "SELECT count(*) FROM sqlite_master;", nil, nil, nil) == SQLITE_OK else { throw Self.failure(handle) }
        let wasRewritten = try Self.bootstrapSchema(db: handle)
        let version = Self.number("PRAGMA user_version;", db: handle)
        // What a connection is, and what the hourly totals already count of it.
        for column in ["row_kind", "program", "place", "bytes_out", "bytes_in", "is_blocked"]
        where Self.number("SELECT count(*) FROM pragma_table_info('flows') WHERE name = '\(column)';", db: handle) == 0 {
            sqlite3_exec(handle, "ALTER TABLE flows ADD COLUMN \(column) INTEGER NOT NULL DEFAULT 0;", nil, nil, nil)
        }
        sqlite3_exec(handle, "CREATE INDEX IF NOT EXISTS idx_flows_kind ON flows(row_kind, started_at);", nil, nil, nil)
        try Self.prepareCachedStatements(conn: conn)
        // Compacting may hand out new row numbers, which the search index goes by.
        if version < 1 || wasRewritten {
            // Not worth losing the whole database over. It is tried again next time.
            do { try Self.sortRows(conn: conn, isUpgrade: version < 1) } catch { Self.logger.error("Couldn't sort old rows: \(error, privacy: .public)") }
        }
        if version < Self.version {
            do { try Self.moveOldContents(conn: conn) } catch { Self.logger.error("Couldn't move old contents: \(error, privacy: .public)") }
        }
    }

    /// Opens a record only to ask it something. Nothing in it can be changed this way, and none is made where there is none.
    public init(reading path: String) throws {
        guard FileManager.default.fileExists(atPath: path) else { throw FlowDatabaseError.missing(path) }
        func open(_ name: String, _ flags: Int32) throws -> SQLiteConnectionHandle {
            var handle: OpaquePointer?
            let result = sqlite3_open_v2(name, &handle, flags | SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil)
            guard let handle else { throw FlowDatabaseError.openFailed("no memory") }
            let conn = SQLiteConnectionHandle(pointer: handle)
            guard result == SQLITE_OK else { throw FlowDatabaseError.openFailed(String(cString: sqlite3_errmsg(handle))) }
            sqlite3_busy_timeout(handle, 5_000)
            guard sqlite3_exec(handle, "PRAGMA temp_store = MEMORY; SELECT count(*) FROM sqlite_master;", nil, nil, nil) == SQLITE_OK else { throw Self.failure(handle) }
            return conn
        }
        do {
            connection = try open(path, 0)
        } catch let error where PrivateFile.size(of: URL(filePath: path + "-wal")) == 0 {
            // SQLite wants to put a file next to it, and a sandbox may not let it. While Ice is closed, everything is in this one.
            guard let alone = try? open("file:\(URL(filePath: path).path(percentEncoded: true))?immutable=1", SQLITE_OPEN_URI) else { throw error }
            connection = alone
        }
        let version = Self.number("PRAGMA user_version;", db: connection.pointer)
        guard version == Self.version else { throw FlowDatabaseError.otherVersion(isNewer: version > Self.version) }
        try Self.prepareCachedStatements(conn: connection)
    }

    /// Opens the database. If the file is damaged, puts it aside and goes on with a new one that has the settings, as far as
    /// they can still be read. Recording nothing at all would be worse than losing the last day.
    ///
    /// Only for the app. A second program would pull the file out from under it.
    public static func openOrStartOver(path: String) throws -> (database: FlowDatabase, isNew: Bool) {
        do {
            return (try FlowDatabase(path: path), false)
        } catch FlowDatabaseError.damaged(let message) {
            logger.fault("Starting over with a new database: \(message, privacy: .public)")
            return (try startOver(path: path), true)
        }
    }

    /// The same, for a database that turned out to be damaged while it was in use. Let go of it first.
    public static func startOver(path: String) throws -> FlowDatabase {
        let aside = path + ".damaged"
        for end in ["", "-wal", "-shm"] {
            unlink(aside + end)
            rename(path + end, aside + end)
        }
        let new = try FlowDatabase(path: path)
        var old: OpaquePointer?
        defer { sqlite3_close(old) }
        guard sqlite3_open_v2(aside, &old, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let old else { return new }
        for (table, columns) in [("kv_store", 3), ("app_domain_baselines", 3)] {
            var read: OpaquePointer?, write: OpaquePointer?
            defer { sqlite3_finalize(read); sqlite3_finalize(write) }
            let marks = Array(repeating: "?", count: columns).joined(separator: ", ")
            guard sqlite3_prepare_v2(old, "SELECT * FROM \(table);", -1, &read, nil) == SQLITE_OK,
                  sqlite3_prepare_v2(new.connection.pointer, "INSERT OR REPLACE INTO \(table) VALUES (\(marks));", -1, &write, nil) == SQLITE_OK
            else { continue }
            while sqlite3_step(read) == SQLITE_ROW {
                // When the connections went, this no longer says anything.
                if table == "kv_store", sqlite3_column_text(read, 0).map({ String(cString: $0) }) == keptSinceKey { continue }
                for column in 0..<Int32(columns) { sqlite3_bind_value(write, column + 1, sqlite3_column_value(read, column)) }
                sqlite3_step(write)
                sqlite3_reset(write)
            }
        }
        return new
    }

    private static func failure(_ db: OpaquePointer) -> FlowDatabaseError {
        let message = String(cString: sqlite3_errmsg(db))
        let isDamaged = [SQLITE_CORRUPT, SQLITE_NOTADB].contains(sqlite3_errcode(db))
        return isDamaged ? .damaged(message) : .executionFailed(message)
    }

    private static func rowBytes(_ stmt: OpaquePointer?, _ column: Int32) -> UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(start: sqlite3_column_blob(stmt, column), count: Int(sqlite3_column_bytes(stmt, column)))
    }

    /// Up to version 1, what was said on a connection was part of its row, and written again with every change.
    private static func moveOldContents(conn: SQLiteConnectionHandle) throws {
        let db = conn.pointer, codec = FlowCodec()
        guard sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else { throw failure(db) }
        do {
            var read: OpaquePointer?, write: OpaquePointer?
            defer { sqlite3_finalize(read); sqlite3_finalize(write) }
            guard sqlite3_prepare_v2(db, "SELECT rowid, payload_json FROM flows ORDER BY rowid;", -1, &read, nil) == SQLITE_OK,
                  sqlite3_prepare_v2(db, "UPDATE flows SET payload_json = ?1 WHERE rowid = ?2;", -1, &write, nil) == SQLITE_OK
            else { throw failure(db) }
            while sqlite3_step(read) == SQLITE_ROW {
                guard let flow = codec.flow(from: rowBytes(read, 1)), !flow.httpExchanges.isEmpty || !flow.payloadChunks.isEmpty,
                      let light = try? codec.encode(flow) else { continue }
                try keepContents(of: flow, only: nil, codec: codec, conn: conn)
                bind(light, to: write, at: 1)
                sqlite3_bind_int64(write, 2, sqlite3_column_int64(read, 0))
                guard sqlite3_step(write) == SQLITE_DONE else { throw failure(db) }
                sqlite3_reset(write)
            }
        } catch {
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw error
        }
        guard sqlite3_exec(db, "PRAGMA user_version = \(version); COMMIT;", nil, nil, nil) == SQLITE_OK else {
            let error = failure(db)
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw error
        }
    }

    private static func bind(_ data: Data, to stmt: OpaquePointer?, at place: Int32) {
        _ = data.withUnsafeBytes { sqlite3_bind_blob(stmt, place, $0.baseAddress, Int32($0.count), sqliteTransient) }
    }

    /// Writes what was said on a connection. `items` names what is new; nil means everything.
    private static func keepContents(of flow: NetworkFlow, only items: Set<UUID>?, codec: FlowCodec, conn: SQLiteConnectionHandle) throws {
        guard let stmt = conn.setItemStmt else { return }
        defer { sqlite3_reset(stmt); sqlite3_clear_bindings(stmt) }
        func keep(_ id: UUID, _ place: Int, _ encoded: @autoclosure () throws -> Data) throws {
            guard items?.contains(id) ?? true, let data = try? encoded() else { return }
            sqlite3_bind_text(stmt, 1, flow.id.uuidString, -1, sqliteTransient)
            sqlite3_bind_text(stmt, 2, id.uuidString, -1, sqliteTransient)
            sqlite3_bind_int(stmt, 3, Int32(place))
            bind(data, to: stmt, at: 4)
            // Whoever wrote it lets go of it afterwards, so a full disk has to be heard of.
            guard sqlite3_step(stmt) == SQLITE_DONE else { throw failure(conn.pointer) }
            sqlite3_reset(stmt)
        }
        for (place, exchange) in flow.httpExchanges.enumerated() { try keep(exchange.id, place, try codec.encode(exchange)) }
        for (place, chunk) in flow.payloadChunks.enumerated() { try keep(chunk.id, place, try codec.encode(chunk)) }
    }

    private static func readContents(of flow: inout NetworkFlow, codec: FlowCodec, conn: SQLiteConnectionHandle) {
        guard let stmt = conn.getItemsStmt else { return }
        defer { sqlite3_reset(stmt) }
        sqlite3_bind_text(stmt, 1, flow.id.uuidString, -1, sqliteTransient)
        while sqlite3_step(stmt) == SQLITE_ROW {
            switch codec.item(from: rowBytes(stmt, 0)) {
            case .exchange(let exchange): flow.httpExchanges.append(exchange)
            case .chunk(let chunk): flow.payloadChunks.append(chunk)
            case nil: break
            }
        }
        flow.isAbridged = false
    }

    /// The connection with what was said on it, which may be more than is in the record so far.
    public func withContents(_ flow: NetworkFlow) -> NetworkFlow {
        guard flow.isAbridged else { return flow }
        var whole = flow
        Self.readContents(of: &whole, codec: FlowCodec(), conn: connection)
        return whole
    }

    public func withContents(_ flows: [NetworkFlow]) -> [NetworkFlow] {
        let codec = FlowCodec()
        return flows.map { flow in
            guard flow.isAbridged else { return flow }
            var whole = flow
            Self.readContents(of: &whole, codec: codec, conn: connection)
            return whole
        }
    }

    /// What a row in `flows` is. Most lookups lead nowhere anyone will ask about, so those are kept for less time.
    private enum RowKind: Int32 {
        case connection = 0, lookup = 1
        /// It led to a connection that is kept, or was blocked.
        case keptLookup = 2
        /// Worth a look, or the lookup that led to one that is. Kept for a week, however much came after it.
        case flagged = 3

        init(_ flow: NetworkFlow) {
            self = if flow.anomalies.contains(where: { PlainWords.isWorthALook($0, in: flow) }) {
                .flagged
            } else if !flow.isLookup {
                .connection
            } else {
                flow.state == .blocked ? .keptLookup : .lookup
            }
        }
    }

    private static func number(_ sql: String, db: OpaquePointer) -> Int64 {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, sqlite3_step(stmt) == SQLITE_ROW else { return 0 }
        return sqlite3_column_int64(stmt, 0)
    }

    /// Rebuilds the search index so that each entry has the row number of its connection. On a database from an
    /// earlier version, also tells lookups from connections and moves the hourly totals to their new place.
    private static func sortRows(conn: SQLiteConnectionHandle, isUpgrade: Bool) throws {
        let db = conn.pointer
        guard sqlite3_exec(db, """
        BEGIN IMMEDIATE;
        DROP TABLE flows_fts;
        \(searchIndexSQL)
        """, nil, nil, nil) == SQLITE_OK else {
            let message = String(cString: sqlite3_errmsg(db))
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw FlowDatabaseError.executionFailed(message)
        }
        var flows: [NetworkFlow] = []
        let codec = FlowCodec()
        var read: OpaquePointer?
        if sqlite3_prepare_v2(db, "SELECT payload_json FROM flows;", -1, &read, nil) == SQLITE_OK {
            while sqlite3_step(read) == SQLITE_ROW {
                if let flow = codec.flow(from: rowBytes(read, 0)) { flows.append(flow) }
            }
        }
        sqlite3_finalize(read)

        for flow in flows { index(flow, conn: conn) }
        if isUpgrade {
            for (lookup, kind) in usedLookups(by: flows, in: flows) { setKind(kind, id: lookup, conn: conn) }
            for flow in flows { setKind(RowKind(flow), id: flow.id, conn: conn) }
            moveOldTotals(flows, conn: conn)
        }
        guard sqlite3_exec(db, "PRAGMA user_version = \(isUpgrade ? 1 : number("PRAGMA user_version;", db: db)); COMMIT;", nil, nil, nil) == SQLITE_OK else {
            let message = String(cString: sqlite3_errmsg(db))
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw FlowDatabaseError.executionFailed(message)
        }
    }

    /// The lookups these connections started with, and how long each is worth keeping.
    private static func usedLookups(by flows: [NetworkFlow], in all: [NetworkFlow]) -> [UUID: RowKind] {
        let lookups = LookupIndex(all)
        var kinds: [UUID: RowKind] = [:]
        for flow in flows {
            guard let lookup = lookups.lookup(for: flow)?.id else { continue }
            if kinds[lookup] != .flagged { kinds[lookup] = RowKind(flow) == .flagged ? .flagged : .keptLookup }
        }
        return kinds
    }

    /// Totals used to name an app by its key and a place by its host. The connections still here know who and
    /// where those were. For the rest, the key and the host have to do.
    private static func moveOldTotals(_ flows: [NetworkFlow], conn: SQLiteConnectionHandle) {
        let db = conn.pointer
        let hasTotals = number("SELECT count(*) FROM sqlite_master WHERE name = 'hourly_rollups';", db: db) > 0
        var apps: [String: AppParty] = [:], sites: [String: SiteParty] = [:]
        for flow in flows.sorted(by: { $0.startedAt < $1.startedAt }) {
            apps[flow.process.appKey] = AppParty.of(flow.process)
            if !flow.isLookup { sites[flow.displayDestination] = SiteParty.of(flow) }
        }
        var ids = Names()
        var read: OpaquePointer?
        if sqlite3_prepare_v2(db, "SELECT hour_bucket, app_key, app_name, destination, country_code, bytes_out, bytes_in, flow_count, blocked_count FROM hourly_rollups;", -1, &read, nil) == SQLITE_OK {
            while sqlite3_step(read) == SQLITE_ROW {
                func text(_ column: Int32) -> String { sqlite3_column_text(read, column).map { String(cString: $0) } ?? "" }
                let key = text(1), destination = text(3)
                let app = apps[key] ?? AppParty.of(key: key, name: text(2))
                let site = key.hasSuffix("mDNSResponder") ? .lookups : sites[destination] ?? SiteParty.of(destination: destination)
                add(
                    Counted(
                        program: ids.program(app, key: key, conn: conn), place: ids.place(destination, site: site, country: text(4), conn: conn),
                        out: UInt64(max(0, sqlite3_column_int64(read, 5))), in: UInt64(max(0, sqlite3_column_int64(read, 6)))
                    ),
                    hour: sqlite3_column_int64(read, 0), connections: sqlite3_column_int(read, 7), blocked: sqlite3_column_int(read, 8), conn: conn
                )
            }
        }
        sqlite3_finalize(read)
        // Connections used to be counted once they were over. Those that never were still have to be.
        for flow in flows { count(flow, isCounted: hasTotals && flow.state != .active, names: &ids, conn: conn) }
        sqlite3_exec(db, "DROP TABLE IF EXISTS hourly_rollups;", nil, nil, nil)
    }

    private static func setKind(_ kind: RowKind, id: UUID, conn: SQLiteConnectionHandle) {
        guard let stmt = conn.setKindStmt else { return }
        sqlite3_bind_int(stmt, 1, kind.rawValue)
        sqlite3_bind_text(stmt, 2, id.uuidString, -1, sqliteTransient)
        sqlite3_step(stmt)
        sqlite3_reset(stmt)
    }

    /// Puts a connection in the search index, or replaces what was there. Goes by row number: the index can
    /// find those directly, while finding an entry by its text means reading through all of them.
    private static func index(_ flow: NetworkFlow, conn: SQLiteConnectionHandle) {
        guard let stmt = conn.ftsInsertStmt else { return }
        var details: [String] = []
        if let bundle = flow.process.bundleIdentifier { details.append(bundle) }
        if let acting = flow.process.actingProcessName { details.append(acting) }
        if let organization = flow.ipIntelligence?.organization { details.append(organization) }
        if let country = flow.ipIntelligence?.countryCode { details.append(country) }
        if !flow.process.arguments.isEmpty { details.append(flow.process.arguments.prefix(4).joined(separator: " ")) }
        if let rule = flow.blockedByRuleName { details.append(rule) }
        var whole = flow
        if flow.isAbridged { readContents(of: &whole, codec: FlowCodec(), conn: conn) }
        for exchange in whole.httpExchanges.prefix(3) { details.append("\(exchange.method) \(exchange.path)") }

        sqlite3_bind_text(stmt, 1, flow.id.uuidString, -1, sqliteTransient)
        sqlite3_bind_text(stmt, 2, flow.process.displayName, -1, sqliteTransient)
        sqlite3_bind_text(stmt, 3, flow.displayDestination, -1, sqliteTransient)
        sqlite3_bind_text(stmt, 4, flow.remoteHost, -1, sqliteTransient)
        sqlite3_bind_text(stmt, 5, details.joined(separator: " "), -1, sqliteTransient)
        sqlite3_step(stmt)
        sqlite3_reset(stmt)
        sqlite3_clear_bindings(stmt)
    }

    private static let searchIndexSQL = """
    CREATE VIRTUAL TABLE IF NOT EXISTS flows_fts USING fts5(
        flow_id UNINDEXED,
        app_name,
        destination,
        remote_ip,
        details,
        tokenize='unicode61'
    );
    """

    /// True when the whole file was rewritten.
    private static func bootstrapSchema(db: OpaquePointer) throws -> Bool {
        // It only counts before anything is written, and switching to WAL writes.
        let sql = """
        PRAGMA auto_vacuum = INCREMENTAL;
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -2000;
        PRAGMA mmap_size = 16777216;
        PRAGMA wal_autocheckpoint = 1000;
        PRAGMA journal_size_limit = 16777216;

        CREATE TABLE IF NOT EXISTS flows (
            id TEXT PRIMARY KEY,
            started_at REAL NOT NULL,
            last_activity_at REAL NOT NULL,
            app_key TEXT NOT NULL,
            destination TEXT NOT NULL,
            direction TEXT NOT NULL,
            is_deep_inspected INTEGER NOT NULL DEFAULT 0,
            max_severity INTEGER NOT NULL DEFAULT 0,
            payload_json BLOB NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_flows_started_at ON flows(started_at DESC);
        DROP INDEX IF EXISTS idx_flows_app_key;
        CREATE TABLE IF NOT EXISTS contents (
            flow TEXT NOT NULL,
            item TEXT NOT NULL,
            place INTEGER NOT NULL,
            payload BLOB NOT NULL,
            PRIMARY KEY (flow, item)
        );

        \(searchIndexSQL)

        CREATE TABLE IF NOT EXISTS programs (
            id INTEGER PRIMARY KEY,
            app_key TEXT NOT NULL,
            app_id TEXT NOT NULL,
            name TEXT NOT NULL,
            path TEXT NOT NULL,
            is_system INTEGER NOT NULL,
            UNIQUE (app_id, app_key)
        );
        CREATE TABLE IF NOT EXISTS places (
            id INTEGER PRIMARY KEY,
            destination TEXT NOT NULL,
            site_id TEXT NOT NULL,
            site_name TEXT NOT NULL,
            country_code TEXT NOT NULL,
            UNIQUE (destination, site_id)
        );
        CREATE TABLE IF NOT EXISTS hourly_totals (
            hour INTEGER NOT NULL,
            program INTEGER NOT NULL,
            place INTEGER NOT NULL,
            bytes_out INTEGER NOT NULL DEFAULT 0,
            bytes_in INTEGER NOT NULL DEFAULT 0,
            connections INTEGER NOT NULL DEFAULT 0,
            blocked INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour, program, place)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS app_domain_baselines (
            app_key TEXT NOT NULL,
            domain TEXT NOT NULL,
            first_seen_at REAL NOT NULL,
            PRIMARY KEY (app_key, domain)
        );

        CREATE TABLE IF NOT EXISTS kv_store (
            key TEXT PRIMARY KEY,
            value BLOB NOT NULL,
            updated_at REAL NOT NULL
        );
        """
        var errMsg: UnsafeMutablePointer<CChar>?
        if sqlite3_exec(db, sql, nil, nil, &errMsg) != SQLITE_OK {
            sqlite3_free(errMsg)
            throw failure(db)
        }

        // One-time compaction for upgraded databases that still have auto_vacuum=0 and >500 dead pages
        var autoVac: Int32 = 0
        var freePages: Int32 = 0
        var pStmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "PRAGMA auto_vacuum;", -1, &pStmt, nil) == SQLITE_OK {
            if sqlite3_step(pStmt) == SQLITE_ROW { autoVac = sqlite3_column_int(pStmt, 0) }
            sqlite3_finalize(pStmt)
            pStmt = nil
        }
        if sqlite3_prepare_v2(db, "PRAGMA freelist_count;", -1, &pStmt, nil) == SQLITE_OK {
            if sqlite3_step(pStmt) == SQLITE_ROW { freePages = sqlite3_column_int(pStmt, 0) }
            sqlite3_finalize(pStmt)
            pStmt = nil
        }
        if autoVac == 0 && freePages > 500 {
            sqlite3_exec(db, "PRAGMA temp_store = FILE; PRAGMA auto_vacuum = INCREMENTAL; VACUUM; PRAGMA temp_store = MEMORY;", nil, nil, nil)
            return true
        } else if freePages > 200 {
            sqlite3_exec(db, "PRAGMA incremental_vacuum(250);", nil, nil, nil)
        }
        return false
    }

    /// Gently migrates legacy uncompressed `RAW_JSON` rows to LZFSE in bounded batches
    /// and reclaims freed pages via `PRAGMA incremental_vacuum`. Returns number of rows compressed.
    public func compressLegacyRowsBatch(limit: Int = 400) -> Int {
        var selectStmt: OpaquePointer?
        let selectSQL = """
        SELECT id, payload_json FROM flows
        WHERE length(payload_json) >= 256 AND substr(payload_json, 1, 4) != X'4943455A'
        LIMIT ?1;
        """
        guard sqlite3_prepare_v2(db, selectSQL, -1, &selectStmt, nil) == SQLITE_OK, let selectStmt else {
            return 0
        }
        defer { sqlite3_finalize(selectStmt) }
        sqlite3_bind_int(selectStmt, 1, Int32(max(1, limit)))

        var updates: [(String, Data)] = []
        updates.reserveCapacity(limit)
        let codec = FlowCodec()
        while sqlite3_step(selectStmt) == SQLITE_ROW {
            guard let idPtr = sqlite3_column_text(selectStmt, 0),
                  let blobPtr = sqlite3_column_blob(selectStmt, 1) else { continue }
            let id = String(cString: idPtr)
            let len = Int(sqlite3_column_bytes(selectStmt, 1))
            guard len >= 256 else { continue }
            let raw = Data(bytes: blobPtr, count: len)
            let compressed = codec.packed(raw)
            if compressed.count < raw.count {
                updates.append((id, compressed))
            }
        }

        guard !updates.isEmpty else { return 0 }

        var updateStmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "UPDATE flows SET payload_json = ?1 WHERE id = ?2;", -1, &updateStmt, nil) == SQLITE_OK,
              let updateStmt else {
            return 0
        }
        defer { sqlite3_finalize(updateStmt) }

        sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil)
        for (id, compressed) in updates {
            sqlite3_reset(updateStmt)
            sqlite3_clear_bindings(updateStmt)
            _ = compressed.withUnsafeBytes { rawBuf in
                sqlite3_bind_blob(updateStmt, 1, rawBuf.baseAddress, Int32(rawBuf.count), Self.sqliteTransient)
            }
            sqlite3_bind_text(updateStmt, 2, id, -1, Self.sqliteTransient)
            sqlite3_step(updateStmt)
        }
        sqlite3_exec(db, "COMMIT;", nil, nil, nil)
        sqlite3_exec(db, "PRAGMA incremental_vacuum(400);", nil, nil, nil)
        return updates.count
    }

    private static func prepareCachedStatements(conn: SQLiteConnectionHandle) throws {
        let db = conn.pointer

        let upsertSQL = """
        INSERT INTO flows (id, started_at, last_activity_at, app_key, destination, direction, is_deep_inspected, max_severity, payload_json, row_kind)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        ON CONFLICT(id) DO UPDATE SET
            last_activity_at = excluded.last_activity_at,
            destination = excluded.destination,
            is_deep_inspected = excluded.is_deep_inspected,
            max_severity = excluded.max_severity,
            payload_json = excluded.payload_json,
            row_kind = max(row_kind, excluded.row_kind);
        """
        guard sqlite3_prepare_v2(db, upsertSQL, -1, &conn.upsertFlowStmt, nil) == SQLITE_OK else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }

        let fetchSQL = "SELECT payload_json FROM flows ORDER BY started_at DESC LIMIT ?1;"
        guard sqlite3_prepare_v2(db, fetchSQL, -1, &conn.fetchRecentStmt, nil) == SQLITE_OK else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }

        let baselineSQL = """
        INSERT OR IGNORE INTO app_domain_baselines (app_key, domain, first_seen_at)
        VALUES (?1, ?2, ?3);
        """
        guard sqlite3_prepare_v2(db, baselineSQL, -1, &conn.recordBaselineStmt, nil) == SQLITE_OK else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }

        let saveKVSQL = """
        INSERT INTO kv_store (key, value, updated_at) VALUES (?1, ?2, ?3)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;
        """
        guard sqlite3_prepare_v2(db, saveKVSQL, -1, &conn.saveKVStmt, nil) == SQLITE_OK else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }

        let loadKVSQL = "SELECT value FROM kv_store WHERE key = ?1;"
        guard sqlite3_prepare_v2(db, loadKVSQL, -1, &conn.loadKVStmt, nil) == SQLITE_OK else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }

        _ = sqlite3_prepare_v2(
            db, "INSERT OR REPLACE INTO contents (flow, item, place, payload) VALUES (?1, ?2, ?3, ?4);", -1, &conn.setItemStmt, nil
        )
        _ = sqlite3_prepare_v2(db, "SELECT payload FROM contents WHERE flow = ?1 ORDER BY place;", -1, &conn.getItemsStmt, nil)

        _ = sqlite3_prepare_v2(db, "UPDATE flows SET row_kind = max(row_kind, ?1) WHERE id = ?2;", -1, &conn.setKindStmt, nil)
        _ = sqlite3_prepare_v2(
            db,
            "INSERT OR REPLACE INTO flows_fts (rowid, flow_id, app_name, destination, remote_ip, details) SELECT rowid, ?1, ?2, ?3, ?4, ?5 FROM flows WHERE id = ?1;",
            -1,
            &conn.ftsInsertStmt,
            nil
        )

        _ = sqlite3_prepare_v2(db, "SELECT program, place, bytes_out, bytes_in, is_blocked FROM flows WHERE id = ?1;", -1, &conn.countedStmt, nil)
        _ = sqlite3_prepare_v2(db, "UPDATE flows SET program = ?2, place = ?3, bytes_out = ?4, bytes_in = ?5, is_blocked = ?6 WHERE id = ?1;", -1, &conn.setCountedStmt, nil)
        let addSQL = """
        INSERT INTO hourly_totals (hour, program, place, bytes_out, bytes_in, connections, blocked)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT (hour, program, place) DO UPDATE SET
            bytes_out = bytes_out + excluded.bytes_out,
            bytes_in = bytes_in + excluded.bytes_in,
            connections = connections + excluded.connections,
            blocked = blocked + excluded.blocked;
        """
        _ = sqlite3_prepare_v2(db, addSQL, -1, &conn.addTotalStmt, nil)
        let takeSQL = """
        UPDATE hourly_totals SET bytes_out = max(0, bytes_out - ?4), bytes_in = max(0, bytes_in - ?5),
            connections = max(0, connections - ?6), blocked = max(0, blocked - ?7)
        WHERE hour = ?1 AND program = ?2 AND place = ?3;
        """
        _ = sqlite3_prepare_v2(db, takeSQL, -1, &conn.takeTotalStmt, nil)
    }

    public func upsertFlow(_ flow: NetworkFlow) throws {
        try upsertFlows([flow])
    }

    /// Writes connections, all of them or none. What moved since they were last written goes into the hourly totals.
    ///
    /// `ftsDirtyIDs` names the ones that search has to learn about, and `contents` the requests and pieces of traffic that
    /// aren't in the record yet. Nil means all of them.
    public func upsertFlows(_ flows: [NetworkFlow], ftsDirtyIDs: Set<UUID>? = nil, contents: Set<UUID>? = nil) throws {
        guard !flows.isEmpty, let stmt = connection.upsertFlowStmt else { return }

        let transient = Self.sqliteTransient, codec = FlowCodec()
        guard sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else { throw Self.failure(db) }
        defer {
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
        }

        do {
            for flow in flows {
                let storedBlob = try codec.encode(flow)
                let idStr = flow.id.uuidString
                let dest = flow.displayDestination
                let before = Self.counted(flow.id, conn: connection)

                sqlite3_reset(stmt)
                sqlite3_clear_bindings(stmt)
                sqlite3_bind_text(stmt, 1, idStr, -1, transient)
                sqlite3_bind_double(stmt, 2, flow.startedAt.timeIntervalSince1970)
                sqlite3_bind_double(stmt, 3, flow.lastActivityAt.timeIntervalSince1970)
                sqlite3_bind_text(stmt, 4, flow.process.appKey, -1, transient)
                sqlite3_bind_text(stmt, 5, dest, -1, transient)
                sqlite3_bind_text(stmt, 6, flow.direction.rawValue, -1, transient)
                sqlite3_bind_int(stmt, 7, flow.isDeepInspected ? 1 : 0)
                sqlite3_bind_int(stmt, 8, Int32(flow.highestSeverity?.rawValue ?? 0))
                _ = storedBlob.withUnsafeBytes { raw in
                    sqlite3_bind_blob(stmt, 9, raw.baseAddress, Int32(storedBlob.count), transient)
                }
                sqlite3_bind_int(stmt, 10, RowKind(flow).rawValue)

                guard sqlite3_step(stmt) == SQLITE_DONE else { throw Self.failure(db) }
                if contents?.isEmpty != true { try Self.keepContents(of: flow, only: contents, codec: codec, conn: connection) }
                Self.count(flow, before: before, names: &names, conn: connection)

                // Only re-index FTS5 when the flow is new or searchable text fields actually changed
                if ftsDirtyIDs?.contains(flow.id) ?? true { Self.index(flow, conn: connection) }
            }
            guard sqlite3_exec(db, "COMMIT;", nil, nil, nil) == SQLITE_OK else { throw Self.failure(db) }
        } catch {
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            // Some of those names may have been taken back with it.
            names = Names()
            throw error
        }
    }

    /// Without what was said on them, unless `contents` asks for it.
    public func fetchRecentFlows(limit: Int = 500, contents: Bool = true) throws -> [NetworkFlow] {
        guard let stmt = connection.fetchRecentStmt else { return [] }
        defer {
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
        }
        sqlite3_bind_int(stmt, 1, Int32(limit))

        var results: [NetworkFlow] = []
        results.reserveCapacity(min(limit, 1024))
        let codec = FlowCodec()
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard var flow = codec.flow(from: Self.rowBytes(stmt, 0)) else { continue }
            flow.isAbridged = true
            results.append(flow)
        }
        return contents ? withContents(results) : results
    }

    /// One-time migration helper: populates `flows_fts` for databases upgraded from prior versions.
    public func backfillFTSIfNeeded() throws {
        var ftsCount: Int64 = 0
        var flowCount: Int64 = 0
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "SELECT count(*) FROM flows_fts;", -1, &stmt, nil) == SQLITE_OK {
            if sqlite3_step(stmt) == SQLITE_ROW { ftsCount = sqlite3_column_int64(stmt, 0) }
            sqlite3_finalize(stmt)
            stmt = nil
        }
        guard ftsCount == 0 else { return }
        if sqlite3_prepare_v2(db, "SELECT count(*) FROM flows;", -1, &stmt, nil) == SQLITE_OK {
            if sqlite3_step(stmt) == SQLITE_ROW { flowCount = sqlite3_column_int64(stmt, 0) }
            sqlite3_finalize(stmt)
            stmt = nil
        }
        guard flowCount > 0 else { return }

        let all = try fetchRecentFlows(limit: Int(flowCount))
        guard !all.isEmpty, sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else { return }
        for flow in all { Self.index(flow, conn: connection) }
        sqlite3_exec(db, "COMMIT;", nil, nil, nil)
    }

    /// Connections that began in a stretch of time, newest first, or those of them that match a search. Without what was said
    /// on them, unless `contents` asks for it: a day of that can be more than fits in memory.
    public func queryFlows(
        from startDate: Date? = nil,
        to endDate: Date? = nil,
        searchText: String? = nil,
        limit: Int = 500,
        contents: Bool = true
    ) throws -> [NetworkFlow] {
        let trimmedSearch = searchText?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let startTs = startDate?.timeIntervalSince1970 ?? 0
        let endTs = endDate?.timeIntervalSince1970 ?? Date.distantFuture.timeIntervalSince1970
        let transient = Self.sqliteTransient

        let sql: String
        let ftsQuery: String?
        if !trimmedSearch.isEmpty {
            // Convert user terms into safe FTS5 prefix tokens: "github curl" -> "\"github\"* \"curl\"*"
            let tokens = trimmedSearch
                .split(whereSeparator: \.isWhitespace)
                .map { token -> String in
                    let cleaned = token.replacingOccurrences(of: "\"", with: "")
                    return "\"\(cleaned)\"*"
                }
            ftsQuery = tokens.joined(separator: " ")
            sql = """
            SELECT f.payload_json FROM flows f
            INNER JOIN flows_fts fts ON f.id = fts.flow_id
            WHERE flows_fts MATCH ?1 AND f.started_at >= ?2 AND f.started_at <= ?3
            ORDER BY f.started_at DESC LIMIT ?4;
            """
        } else {
            ftsQuery = nil
            sql = """
            SELECT payload_json FROM flows
            WHERE started_at >= ?1 AND started_at <= ?2
            ORDER BY started_at DESC LIMIT ?3;
            """
        }

        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }

        if let ftsQuery {
            sqlite3_bind_text(stmt, 1, ftsQuery, -1, transient)
            sqlite3_bind_double(stmt, 2, startTs)
            sqlite3_bind_double(stmt, 3, endTs)
            sqlite3_bind_int(stmt, 4, Int32(limit))
        } else {
            sqlite3_bind_double(stmt, 1, startTs)
            sqlite3_bind_double(stmt, 2, endTs)
            sqlite3_bind_int(stmt, 3, Int32(limit))
        }

        var results: [NetworkFlow] = []
        results.reserveCapacity(min(limit, 512))
        // A few hundred programs make thousands of connections, so they share one description.
        var processes: Set<ProcessSnapshot> = []
        let codec = FlowCodec()
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard var flow = codec.flow(from: Self.rowBytes(stmt, 0)) else { continue }
            flow.process = processes.insert(flow.process).memberAfterInsert
            flow.isAbridged = true
            results.append(flow)
        }
        return contents ? withContents(results) : results
    }

    // MARK: - Hourly Totals, Kept For 90 Days

    /// Row numbers of programs and places, so that writing the same ones again doesn't mean looking them up.
    private struct Names {
        private var programs: [String: Int64] = [:]
        private var places: [String: Int64] = [:]

        mutating func program(_ app: AppParty, key: String, conn: SQLiteConnectionHandle) -> Int64 {
            let name = "\(app.id)|\(key)"
            if let id = programs[name] { return id }
            let id = FlowDatabase.row(
                "INSERT INTO programs (app_key, app_id, name, path, is_system) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO UPDATE SET name = excluded.name RETURNING id;",
                [key, app.id, app.name, app.path, app.isSystem ? "1" : "0"], conn: conn
            )
            programs[name] = id
            return id
        }

        mutating func place(_ destination: String, site: SiteParty, country: String, conn: SQLiteConnectionHandle) -> Int64 {
            let name = "\(destination)|\(site.id)"
            if let id = places[name] { return id }
            // Enough for a few hours of new places. The database has the rest.
            if places.count > 4_000 { places.removeAll(keepingCapacity: true) }
            let id = FlowDatabase.row(
                "INSERT INTO places (destination, site_id, site_name, country_code) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO UPDATE SET site_name = excluded.site_name RETURNING id;",
                [destination, site.id, site.name, country], conn: conn
            )
            places[name] = id
            return id
        }
    }

    private static func row(_ sql: String, _ values: [String], conn: SQLiteConnectionHandle) -> Int64 {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(conn.pointer, sql, -1, &stmt, nil) == SQLITE_OK else { return 0 }
        for (index, value) in values.enumerated() { sqlite3_bind_text(stmt, Int32(index + 1), value, -1, sqliteTransient) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { return 0 }
        let id = sqlite3_column_int64(stmt, 0)
        sqlite3_step(stmt)
        return id
    }

    /// What the totals hold of one connection: whose, where to, and how much so far.
    private struct Counted: Equatable {
        var program: Int64
        var place: Int64
        var out: UInt64 = 0
        var `in`: UInt64 = 0
        var isBlocked = false
    }

    /// Nil for a connection that isn't in the database yet.
    private static func counted(_ id: UUID, conn: SQLiteConnectionHandle) -> Counted? {
        guard let stmt = conn.countedStmt else { return nil }
        defer { sqlite3_reset(stmt) }
        sqlite3_bind_text(stmt, 1, id.uuidString, -1, sqliteTransient)
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return Counted(
            program: sqlite3_column_int64(stmt, 0), place: sqlite3_column_int64(stmt, 1), out: UInt64(max(0, sqlite3_column_int64(stmt, 2))),
            in: UInt64(max(0, sqlite3_column_int64(stmt, 3))), isBlocked: sqlite3_column_int(stmt, 4) != 0
        )
    }

    /// Adds what is new about a connection to the hours it happened in. When its app or its place got a better
    /// name in the meantime, what was counted under the old one moves over.
    private static func count(_ flow: NetworkFlow, before: Counted? = nil, isCounted: Bool = false, names: inout Names, conn: SQLiteConnectionHandle) {
        let site = flow.isLookup ? .lookups : SiteParty.of(flow)
        let now = Counted(
            program: names.program(AppParty.of(flow.process), key: flow.process.appKey, conn: conn),
            place: names.place(flow.displayDestination, site: site, country: flow.ipIntelligence?.countryCode ?? "", conn: conn),
            out: flow.bytesOut, in: flow.bytesIn, isBlocked: flow.isBlocked
        )
        guard now != before else { return }
        if !isCounted {
            var known = before
            if let before, before.program != now.program || before.place != now.place {
                record(flow, as: before, from: nil, adding: false, conn: conn)
                known = nil
            }
            record(flow, as: now, from: known, adding: true, conn: conn)
        }
        guard let stmt = conn.setCountedStmt else { return }
        sqlite3_bind_text(stmt, 1, flow.id.uuidString, -1, sqliteTransient)
        sqlite3_bind_int64(stmt, 2, now.program)
        sqlite3_bind_int64(stmt, 3, now.place)
        sqlite3_bind_int64(stmt, 4, Int64(clamping: now.out))
        sqlite3_bind_int64(stmt, 5, Int64(clamping: now.in))
        sqlite3_bind_int(stmt, 6, now.isBlocked ? 1 : 0)
        sqlite3_step(stmt)
        sqlite3_reset(stmt)
    }

    private static func record(_ flow: NetworkFlow, as now: Counted, from before: Counted?, adding: Bool, conn: SQLiteConnectionHandle) {
        let start = HourlyRollup.hour(of: flow.startedAt)
        let isNew = before == nil, isNewlyBlocked = now.isBlocked && before?.isBlocked != true
        var hours = moved(flow, out: min(before?.out ?? 0, now.out)..<now.out, in: min(before?.in ?? 0, now.in)..<now.in)
        if isNew || isNewlyBlocked { hours[start, default: (0, 0)].out &+= 0 }
        for (hour, bytes) in hours {
            var part = now
            (part.out, part.in) = bytes
            add(part, hour: hour, connections: isNew && hour == start ? 1 : 0, blocked: isNewlyBlocked && hour == start ? 1 : 0, adding: adding, conn: conn)
        }
    }

    private static func add(_ part: Counted, hour: Int64, connections: Int32, blocked: Int32, adding: Bool = true, conn: SQLiteConnectionHandle) {
        guard let stmt = adding ? conn.addTotalStmt : conn.takeTotalStmt else { return }
        sqlite3_bind_int64(stmt, 1, hour)
        sqlite3_bind_int64(stmt, 2, part.program)
        sqlite3_bind_int64(stmt, 3, part.place)
        sqlite3_bind_int64(stmt, 4, Int64(clamping: part.out))
        sqlite3_bind_int64(stmt, 5, Int64(clamping: part.in))
        sqlite3_bind_int(stmt, 6, connections)
        sqlite3_bind_int(stmt, 7, blocked)
        sqlite3_step(stmt)
        sqlite3_reset(stmt)
    }

    /// The hours in which a stretch of a connection's bytes moved. The stretch is counted from its first byte.
    private static func moved(_ flow: NetworkFlow, out: Range<UInt64>, in received: Range<UInt64>) -> [Int64: (out: UInt64, in: UInt64)] {
        guard !out.isEmpty || !received.isEmpty else { return [:] }
        let last = HourlyRollup.hour(of: flow.lastActivityAt)
        guard let samples = flow.activity?.samples, HourlyRollup.hour(of: flow.startedAt) != last else {
            return [last: (UInt64(out.count), UInt64(received.count))]
        }
        var hours: [Int64: (out: UInt64, in: UInt64)] = [:]
        var sent: UInt64 = 0, got: UInt64 = 0
        func add(_ moreOut: UInt64, _ moreIn: UInt64, in hour: Int64) {
            let newOut = out.clamped(to: sent..<max(sent, sent &+ moreOut)), newIn = received.clamped(to: got..<max(got, got &+ moreIn))
            sent &+= moreOut
            got &+= moreIn
            guard !newOut.isEmpty || !newIn.isEmpty else { return }
            hours[hour, default: (0, 0)].out &+= UInt64(newOut.count)
            hours[hour, default: (0, 0)].in &+= UInt64(newIn.count)
        }
        for sample in samples { add(sample.bytesOut, sample.bytesIn, in: min(last, HourlyRollup.hour(of: flow.startedAt.addingTimeInterval(sample.offset)))) }
        // Whatever the samples don't explain, up to the end.
        add(max(sent, out.upperBound) - sent, max(got, received.upperBound) - got, in: last)
        return hours
    }

    public func fetchHourlyRollups(since: Date, limit: Int = 500) throws -> [HourlyRollup] {
        try totals("""
        SELECT hour, program, place, bytes_out, bytes_in, connections, blocked FROM hourly_totals
        WHERE hour >= ?1 AND (bytes_out > 0 OR bytes_in > 0 OR connections > 0)
        ORDER BY hour DESC, (bytes_in + bytes_out) DESC LIMIT ?2;
        """, HourlyRollup.hour(of: since), Int64(limit))
    }

    /// Everything in the totals before a moment, as one row per app and place. Each has the hour it was first seen.
    public func fetchTotals(before: Date) throws -> [HourlyRollup] {
        try totals("""
        SELECT min(hour), program, place, sum(bytes_out), sum(bytes_in), sum(connections), sum(blocked) FROM hourly_totals
        WHERE hour < ?1 AND (bytes_out > 0 OR bytes_in > 0 OR connections > 0)
        GROUP BY program, place LIMIT ?2;
        """, HourlyRollup.hour(of: before), 1_000_000)
    }

    /// How much each app moved to and from each place between two moments, in whole hours. The first hour has all of it, and the
    /// last one is only there to say when it ended, so ninety days don't have to be held hour by hour.
    func fetchTotals(from start: Date, to end: Date) throws -> [HourlyRollup] {
        let hours = "FROM hourly_totals WHERE hour >= ?1 AND hour < ?2 AND (bytes_out > 0 OR bytes_in > 0 OR connections > 0) GROUP BY program, place"
        let first = HourlyRollup.hour(of: start), last = Int64(end.timeIntervalSince1970.rounded(.up))
        return try totals("SELECT min(hour), program, place, sum(bytes_out), sum(bytes_in), sum(connections), sum(blocked) \(hours);", first, last)
            + totals("SELECT max(hour), program, place, 0, 0, 0, 0 \(hours) HAVING max(hour) > min(hour);", first, last)
    }

    private func totals(_ sql: String, _ first: Int64, _ second: Int64) throws -> [HourlyRollup] {
        var stmt: OpaquePointer?, program: OpaquePointer?, place: OpaquePointer?
        defer { for one in [stmt, program, place] { sqlite3_finalize(one) } }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
              sqlite3_prepare_v2(db, "SELECT app_key, app_id, name, path, is_system FROM programs WHERE id = ?1;", -1, &program, nil) == SQLITE_OK,
              sqlite3_prepare_v2(db, "SELECT destination, site_id, site_name, country_code FROM places WHERE id = ?1;", -1, &place, nil) == SQLITE_OK else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }
        sqlite3_bind_int64(stmt, 1, first)
        sqlite3_bind_int64(stmt, 2, second)

        func text(_ stmt: OpaquePointer?, _ column: Int32) -> String { sqlite3_column_text(stmt, column).map { String(cString: $0) } ?? "" }
        // Tens of thousands of rows name the same few hundred programs and places, so each name is read once.
        var programs: [Int64: (key: String, app: AppParty)] = [:]
        var places: [Int64: (destination: String, site: SiteParty, country: String)] = [:]
        var rows: [HourlyRollup] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let programID = sqlite3_column_int64(stmt, 1), placeID = sqlite3_column_int64(stmt, 2)
            if programs[programID] == nil {
                sqlite3_bind_int64(program, 1, programID)
                defer { sqlite3_reset(program) }
                guard sqlite3_step(program) == SQLITE_ROW else { continue }
                programs[programID] = (text(program, 0), AppParty(id: text(program, 1), name: text(program, 2), path: text(program, 3), isSystem: sqlite3_column_int(program, 4) != 0))
            }
            if places[placeID] == nil {
                sqlite3_bind_int64(place, 1, placeID)
                defer { sqlite3_reset(place) }
                guard sqlite3_step(place) == SQLITE_ROW else { continue }
                places[placeID] = (text(place, 0), SiteParty(id: text(place, 1), name: text(place, 2)), text(place, 3))
            }
            guard let who = programs[programID], let whereTo = places[placeID] else { continue }
            rows.append(HourlyRollup(
                hourBucket: sqlite3_column_int64(stmt, 0), appKey: who.key, app: who.app, destination: whereTo.destination, site: whereTo.site,
                countryCode: whereTo.country, bytesIn: UInt64(max(0, sqlite3_column_int64(stmt, 4))), bytesOut: UInt64(max(0, sqlite3_column_int64(stmt, 3))),
                flowCount: Int(sqlite3_column_int(stmt, 5)), blockedCount: Int(sqlite3_column_int(stmt, 6)), pair: programID << 32 | placeID
            ))
        }
        return rows
    }

    public func pruneHourlyRollups(keepDays: Int = 90, now: Date = Date()) {
        let cutoff = HourlyRollup.hour(of: now.addingTimeInterval(-Double(keepDays) * 86_400))
        sqlite3_exec(db, "DELETE FROM hourly_totals WHERE hour < \(cutoff);", nil, nil, nil)
        guard sqlite3_changes(db) > 0 else { return }
        sqlite3_exec(db, """
        DELETE FROM programs WHERE id NOT IN (SELECT program FROM hourly_totals) AND id NOT IN (SELECT program FROM flows);
        DELETE FROM places WHERE id NOT IN (SELECT place FROM hourly_totals) AND id NOT IN (SELECT place FROM flows);
        """, nil, nil, nil)
        names = Names()
    }

    // MARK: - Keeping Within Limits

    /// Marks the lookups that led to these connections, so they are kept for as long as the connections are.
    public func keepLookups(of flows: [NetworkFlow], in all: [NetworkFlow]) {
        for (id, kind) in Self.usedLookups(by: flows, in: all) { Self.setKind(kind, id: id, conn: connection) }
    }

    /// From when on every connection is still here. Nil when none had to go yet.
    public var keptSince: Date? { try? loadCodable(Date.self, forKey: Self.keptSinceKey) }
    private static let keptSinceKey = "flows_kept_since"

    /// Keeps the latest connections with the lookups that led to them. Lookups that led nowhere are forgotten
    /// sooner: they are about half of all rows, and nothing on screen leads to them later. What is worth a look
    /// stays for a week. A connection that is still talking is never removed, or it would be counted twice.
    ///
    /// What was said on connections can take far more room than the connections do. Fewer of them are kept when all of it
    /// is over `mostBytes`.
    public func pruneFlows(keepLatest: Int, mostBytes: Int64 = .max, lookupsFor lookupAge: TimeInterval = 3_600, flaggedFor flaggedAge: TimeInterval = 7 * 86_400, now: Date = Date()) throws {
        // The start says the same as the last activity here, and has an index.
        delete(where: "row_kind = \(RowKind.lookup.rawValue) AND started_at < ?1 AND last_activity_at < ?1", now.timeIntervalSince1970 - lookupAge)

        if let last = [try firstPast(keepLatest), try firstPast(bytes: mostBytes)].compactMap({ $0 }).max() {
            // Never back in time: a connection that stayed because it was still talking may be the oldest one here.
            let oldest = max(last, keptSince?.timeIntervalSince1970 ?? 0)
            delete(where: "started_at <= ?1 AND last_activity_at <= ?1 AND row_kind != \(RowKind.flagged.rawValue)", oldest)
            delete(where: "last_activity_at <= ?1", min(oldest, now.timeIntervalSince1970 - flaggedAge))
            try saveCodable(Date(timeIntervalSince1970: oldest), forKey: Self.keptSinceKey)
        }
        // Some free pages are always needed again. After a lot has gone, the file gets smaller step by step.
        let spare = Self.number("PRAGMA freelist_count;", db: db) - Self.number("PRAGMA page_count;", db: db) / 10
        sqlite3_exec(db, "PRAGMA incremental_vacuum(\(min(max(spare, 200), 5_000)));", nil, nil, nil)
    }

    /// When the newest connection began that is one too many.
    private func firstPast(_ count: Int) throws -> Double? {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        let sql = "SELECT started_at FROM flows WHERE row_kind = \(RowKind.connection.rawValue) ORDER BY started_at DESC LIMIT 1 OFFSET ?1;"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw Self.failure(db) }
        sqlite3_bind_int(stmt, 1, Int32(clamping: count))
        return sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_double(stmt, 0) : nil
    }

    /// When the newest connection began that has no room any more. Some more than needed go, so that this isn't due again
    /// right away.
    private func firstPast(bytes most: Int64) throws -> Double? {
        let pages = Self.number("PRAGMA page_count;", db: db) - Self.number("PRAGMA freelist_count;", db: db)
        guard pages * Self.number("PRAGMA page_size;", db: db) > most else { return nil }
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        // The length of a blob is known without reading it.
        let sql = """
        SELECT started_at, 1024 + COALESCE((SELECT SUM(LENGTH(payload)) FROM contents WHERE flow = flows.id), 0)
        FROM flows ORDER BY started_at DESC;
        """
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw Self.failure(db) }
        var left = most / 10 * 9
        while sqlite3_step(stmt) == SQLITE_ROW {
            left -= sqlite3_column_int64(stmt, 1)
            if left < 0 { return sqlite3_column_double(stmt, 0) }
        }
        return nil
    }

    /// Removes connections, their search entries and what was said on them.
    private func delete(where condition: String, _ value: Double) {
        for sql in [
            "DELETE FROM flows_fts WHERE rowid IN (SELECT rowid FROM flows WHERE \(condition));",
            "DELETE FROM contents WHERE flow IN (SELECT id FROM flows WHERE \(condition));",
            "DELETE FROM flows WHERE \(condition);"
        ] {
            var stmt: OpaquePointer?
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return }
            sqlite3_bind_double(stmt, 1, value)
            sqlite3_step(stmt)
        }
    }

    public func optimizeFTS() {
        sqlite3_exec(db, "INSERT INTO flows_fts(flows_fts) VALUES('optimize');", nil, nil, nil)
    }

    public func checkpointWAL() {
        sqlite3_wal_checkpoint_v2(db, nil, SQLITE_CHECKPOINT_PASSIVE, nil, nil)
    }

    public func checkpointWALTruncate() {
        sqlite3_wal_checkpoint_v2(db, nil, SQLITE_CHECKPOINT_TRUNCATE, nil, nil)
    }

    /// Forgets every connection, and the totals with them.
    public func clearAllFlows() throws {
        sqlite3_exec(db, """
        DELETE FROM flows; DELETE FROM contents; DELETE FROM flows_fts; DELETE FROM hourly_totals; DELETE FROM programs; DELETE FROM places;
        DELETE FROM kv_store WHERE key = '\(Self.keptSinceKey)';
        """, nil, nil, nil)
        names = Names()
    }

    // MARK: - App Domain Baselines

    public func loadBaselines() throws -> [String: Set<String>] {
        let sql = "SELECT app_key, domain FROM app_domain_baselines;"
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }

        var map: [String: Set<String>] = [:]
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let appPtr = sqlite3_column_text(stmt, 0),
                  let domainPtr = sqlite3_column_text(stmt, 1) else { continue }
            let appKey = String(cString: appPtr)
            let domain = String(cString: domainPtr)
            map[appKey, default: []].insert(domain)
        }
        return map
    }

    public func recordBaseline(appKey: String, domain: String, at date: Date = Date()) throws {
        try recordBaselines([(appKey, domain)], at: date)
    }

    /// Inserts multiple `(appKey, domain)` baseline rows inside a single SQLite transaction.
    public func recordBaselines(_ pairs: [(appKey: String, domain: String)], at date: Date = Date()) throws {
        guard !pairs.isEmpty, let stmt = connection.recordBaselineStmt else { return }
        let transient = Self.sqliteTransient
        let ts = date.timeIntervalSince1970
        let useTransaction = pairs.count > 1

        if useTransaction {
            guard sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else {
                throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
            }
        }
        defer {
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
        }

        do {
            for (appKey, domain) in pairs {
                sqlite3_reset(stmt)
                sqlite3_clear_bindings(stmt)
                sqlite3_bind_text(stmt, 1, appKey, -1, transient)
                sqlite3_bind_text(stmt, 2, domain.lowercased(), -1, transient)
                sqlite3_bind_double(stmt, 3, ts)
                guard sqlite3_step(stmt) == SQLITE_DONE else {
                    throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
                }
            }
            if useTransaction {
                guard sqlite3_exec(db, "COMMIT;", nil, nil, nil) == SQLITE_OK else {
                    throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
                }
            }
        } catch {
            if useTransaction {
                sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            }
            throw error
        }
    }

    // MARK: - Key-Value Settings

    public func saveCodable<T: Encodable>(_ value: T, forKey key: String) throws {
        guard let stmt = connection.saveKVStmt else { return }
        let data = try encoder.encode(value)
        defer {
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
        }
        let transient = Self.sqliteTransient
        sqlite3_bind_text(stmt, 1, key, -1, transient)
        _ = data.withUnsafeBytes { raw in
            sqlite3_bind_blob(stmt, 2, raw.baseAddress, Int32(data.count), transient)
        }
        sqlite3_bind_double(stmt, 3, Date().timeIntervalSince1970)
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw FlowDatabaseError.executionFailed(String(cString: sqlite3_errmsg(db)))
        }
    }

    public func loadCodable<T: Decodable>(_ type: T.Type, forKey key: String) throws -> T? {
        guard let stmt = connection.loadKVStmt else { return nil }
        defer {
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
        }
        let transient = Self.sqliteTransient
        sqlite3_bind_text(stmt, 1, key, -1, transient)
        guard sqlite3_step(stmt) == SQLITE_ROW, let blob = sqlite3_column_blob(stmt, 0) else {
            return nil
        }
        let len = Int(sqlite3_column_bytes(stmt, 0))
        let view = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: blob), count: len, deallocator: .none)
        return try decoder.decode(T.self, from: view)
    }

    // MARK: - Forensic Snapshot Storage

    private static let snapshotIndexKey = "forensic_snapshot_names"

    public func saveSnapshot(_ snapshot: ForensicSnapshot) throws {
        try saveCodable(snapshot, forKey: "forensic_snapshot:\(snapshot.name)")
        var names = (try? loadCodable([String].self, forKey: Self.snapshotIndexKey)) ?? []
        if !names.contains(snapshot.name) {
            names.append(snapshot.name)
            try saveCodable(names, forKey: Self.snapshotIndexKey)
        }
    }

    public func loadSnapshot(name: String) throws -> ForensicSnapshot? {
        try loadCodable(ForensicSnapshot.self, forKey: "forensic_snapshot:\(name)")
    }

    public func listSnapshots() throws -> [ForensicSnapshot] {
        let names = (try? loadCodable([String].self, forKey: Self.snapshotIndexKey)) ?? []
        var out: [ForensicSnapshot] = []
        for name in names {
            if let snap = try? loadSnapshot(name: name) {
                out.append(snap)
            }
        }
        return out.sorted { $0.createdAt > $1.createdAt }
    }

    public func deleteSnapshot(name: String) throws {
        let key = "forensic_snapshot:\(name)"
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        if sqlite3_prepare_v2(db, "DELETE FROM kv_store WHERE key = ?1;", -1, &stmt, nil) == SQLITE_OK {
            sqlite3_bind_text(stmt, 1, key, -1, Self.sqliteTransient)
            sqlite3_step(stmt)
        }
        var names = (try? loadCodable([String].self, forKey: Self.snapshotIndexKey)) ?? []
        names.removeAll { $0 == name }
        try saveCodable(names, forKey: Self.snapshotIndexKey)
    }

    // MARK: - Trusted Binary SHA-256 Pinning

    private static let trustedPinsKey = "trusted_binary_pins"

    public func loadTrustedBinaryPins() throws -> [String: TrustedBinaryPin] {
        try loadCodable([String: TrustedBinaryPin].self, forKey: Self.trustedPinsKey) ?? [:]
    }

    public func saveTrustedBinaryPins(_ pins: [String: TrustedBinaryPin]) throws {
        try saveCodable(pins, forKey: Self.trustedPinsKey)
    }
}
