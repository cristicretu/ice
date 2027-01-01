import CryptoKit
import Foundation
import IceKit

/// The record as it is, for scripts: raw connections, hourly totals, and comparing one moment with another.
enum Records {
    /// More than Ice keeps, so nothing in the asked time is left out of a total or a comparison.
    private static let everything = 100_000

    /// A moment that long before now. "24h" when nothing was asked for.
    private static func moment(_ options: CommandLineOptions, _ option: String = "since", or usual: String = "24h", before now: Date = Date()) throws -> Date {
        try Question.moment(options[option] ?? usual, now: now)
    }

    /// For what is saved in the record. Only Ice starts one.
    private static func writable(_ path: String) throws -> FlowDatabase {
        guard FileManager.default.fileExists(atPath: path) else { throw FlowDatabaseError.missing(path) }
        return try FlowDatabase(path: path)
    }

    private static func write(_ value: some Encodable) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        Swift.print(String(decoding: try encoder.encode(value), as: UTF8.self))
    }

    /// Names come from strangers, and a terminal obeys some of what they can contain.
    private static func print(_ text: String) { Swift.print(text.visible) }

    private static func none(called name: String) -> any Error { Failure(words: "There is no snapshot “\(name)”.") }

    static func flows(_ options: CommandLineOptions, _ path: String) async throws {
        let db = try FlowDatabase(reading: path)
        let flows = try await db.queryFlows(
            from: try moment(options), to: Date(), searchText: options["search"], limit: try options.whole("limit", or: 50), contents: options.has("contents")
        )

        if options.has("json") {
            try write(flows)
            return
        }

        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        print("TIME      DIR  IFACE  APP                       DESTINATION                          PROTO   OUT       IN        STATE")
        for f in flows {
            let ts = fmt.string(from: f.startedAt)
            let dir = f.direction == .outbound ? "OUT" : "IN "
            let iface = pad(f.interfaceName ?? "-", to: 5)
            let app = pad(f.process.attributionLabel, to: 24)
            let dst = pad("\(f.displayDestination):\(f.remotePort)", to: 35)
            let proto = pad(f.applicationProtocolLabel, to: 6)
            let outB = pad(formatBytes(f.bytesOut), to: 8)
            let inB = pad(formatBytes(f.bytesIn), to: 8)
            print("\(ts)  \(dir)  \(iface)  \(app)  \(dst)  \(proto)  \(outB)  \(inB)  \(f.stateWord)")
        }
        print("\n\(PlainWords.count(flows.count, "connection"))")
    }

    static func top(_ options: CommandLineOptions, _ path: String) async throws {
        let db = try FlowDatabase(reading: path)
        let limit = try options.whole("limit", or: 15)
        let flows = try await db.queryFlows(from: try moment(options), to: Date(), limit: everything, contents: false)

        struct TopEntry: Codable {
            let app: String
            var flows: Int
            var bytesOut: UInt64
            var bytesIn: UInt64
            var totalBytes: UInt64 { bytesOut &+ bytesIn }
        }
        var byApp: [String: TopEntry] = [:]
        for f in flows {
            var e = byApp[f.process.displayName] ?? TopEntry(app: f.process.displayName, flows: 0, bytesOut: 0, bytesIn: 0)
            e.flows += 1
            e.bytesOut &+= f.bytesOut
            e.bytesIn &+= f.bytesIn
            byApp[f.process.displayName] = e
        }
        let sorted = byApp.values.sorted { $0.totalBytes > $1.totalBytes }.prefix(limit)

        if options.has("json") {
            try write(Array(sorted))
            return
        }

        print("APP                         FLOWS   SENT       RECEIVED   TOTAL")
        for row in sorted {
            print("\(pad(row.app, to: 26))  \(pad("\(row.flows)", to: 6))  \(pad(formatBytes(row.bytesOut), to: 9))  \(pad(formatBytes(row.bytesIn), to: 9))  \(formatBytes(row.totalBytes))")
        }
    }

    static func alerts(_ options: CommandLineOptions, _ path: String) async throws {
        let db = try FlowDatabase(reading: path)
        let onlyCritical = options.has("critical")
        let limit = try options.whole("limit", or: 50)
        let flows = try await db.queryFlows(from: try moment(options), to: Date(), limit: everything, contents: false)

        let flagged = flows.filter { f in
            guard !f.anomalies.isEmpty else { return false }
            if onlyCritical {
                return f.anomalies.contains { $0.severity == .critical }
            }
            return true
        }.prefix(limit)

        if options.has("json") {
            try write(options.has("contents") ? await db.withContents(Array(flagged)) : Array(flagged))
            return
        }

        for f in flagged {
            let flags = f.anomalies.map { "\($0.title) (\($0.severity.label.lowercased()))" }.joined(separator: ", ")
            print("\(f.process.attributionLabel) to \(f.displayDestination):\(f.remotePort): \(flags)")
        }
        print("\n\(PlainWords.count(flagged.count, "connection")) with something to look at")
    }

    static func rollups(_ options: CommandLineOptions, _ path: String) async throws {
        let db = try FlowDatabase(reading: path)
        let days = Double(try options.whole("days", or: 7))
        let limit = try options.whole("limit", or: 50)
        let rollups = try await db.fetchHourlyRollups(since: Date().addingTimeInterval(-days * 86_400), limit: limit)

        if options.has("json") {
            try write(rollups)
            return
        }

        let fmt = DateFormatter()
        fmt.dateFormat = "MM-dd HH:00"
        print("HOUR         APP                   DESTINATION                       CC  FLOWS  TOTAL")
        for r in rollups {
            print("\(fmt.string(from: r.hourDate))  \(pad(r.app.name, to: 20))  \(pad(r.destination, to: 32))  \(pad(r.countryCode, to: 2))  \(pad("\(r.flowCount)", to: 5))  \(formatBytes(r.totalBytes))")
        }
    }

    static func snapshot(_ options: CommandLineOptions, _ path: String) async throws {
        let action = options.words[0], name = options.words.dropFirst().first
        switch action {
        case "save":
            guard let name else { throw CommandLineOptions.Mistake("The name of the snapshot is missing.") }
            let db = try writable(path)
            let flows = try await db.queryFlows(from: try moment(options), to: Date(), limit: everything, contents: false)
            let snap = SessionDiffEngine.captureSnapshot(name: name, from: flows)
            try await db.saveSnapshot(snap)
            if options.has("json") {
                try write(snap)
            } else {
                print("Saved “\(snap.name)”: \(PlainWords.count(snap.knownAppKeys.count, "app")), \(PlainWords.count(snap.knownGlobalDestinations.count, "place")) and \(PlainWords.count(snap.knownBinaryHashes.count, "file")), from \(PlainWords.count(snap.baselineFlowCount, "connection"))")
            }

        case "list":
            let snaps = try await FlowDatabase(reading: path).listSnapshots()
            if options.has("json") {
                try write(snaps)
                return
            }
            if snaps.isEmpty {
                print("There are no snapshots.")
                return
            }
            let fmt = ISO8601DateFormatter()
            print("NAME                  CREATED                    APPS   DESTS  HASHES")
            for s in snaps {
                print("\(pad(s.name, to: 20))  \(pad(fmt.string(from: s.createdAt), to: 25))  \(pad("\(s.knownAppKeys.count)", to: 5))  \(pad("\(s.knownGlobalDestinations.count)", to: 5))  \(s.knownBinaryHashes.count)")
            }

        case "delete":
            guard let name else { throw CommandLineOptions.Mistake("The name of the snapshot is missing.") }
            let db = try writable(path)
            guard try await db.loadSnapshot(name: name) != nil else { throw none(called: name) }
            try await db.deleteSnapshot(name: name)
            print("Deleted “\(name)”.")

        default:
            throw CommandLineOptions.Mistake("“\(action)” has to be one of: save, list, delete.")
        }
    }

    static func diff(_ options: CommandLineOptions, _ path: String) async throws {
        let db = try FlowDatabase(reading: path)
        let now = Date()
        let report: SessionDiffReport

        if let sinceRaw = options["since"] {
            guard options.words.isEmpty else { throw CommandLineOptions.Mistake("Compare with a snapshot or with --since, not with both.") }
            // Ad-hoc time-split diff: compare recent window against prior baseline window
            let cutoff = try moment(options)
            let baselineStart = try moment(options, "baseline", before: cutoff)
            let baselineFlows = try await db.queryFlows(from: baselineStart, to: cutoff, limit: everything, contents: false)
            let recentFlows = try await db.queryFlows(from: cutoff, to: now, limit: everything, contents: false)
            let snap = SessionDiffEngine.captureSnapshot(name: "window-\(sinceRaw)", from: baselineFlows, at: cutoff)
            report = SessionDiffEngine.diff(baseline: snap, against: recentFlows, onlyAfterBaseline: true, now: now)
        } else if let name = options.words.first {
            guard let snap = try await db.loadSnapshot(name: name) else { throw none(called: name) }
            let recentFlows = try await db.queryFlows(from: snap.createdAt, to: now, limit: everything, contents: false)
            report = SessionDiffEngine.diff(baseline: snap, against: recentFlows, onlyAfterBaseline: true, now: now)
        } else {
            throw CommandLineOptions.Mistake("What to compare with is missing: the name of a snapshot, or --since.")
        }

        if options.has("json") {
            try write(report)
            return
        }

        print("Compared with “\(report.snapshotName)”: \(PlainWords.count(report.analyzedFlowCount, "connection")), \(formatBytes(report.totalBytesOut)) sent, \(formatBytes(report.totalBytesIn)) received")
        part("Programs whose file changed", report.modifiedBinaries) {
            "\($0.displayName) (\($0.executablePath)), from \($0.previousSHA256.prefix(12)) to \($0.currentSHA256.prefix(12))"
        }
        part("New programs", report.newBinaries, most: 20) {
            "\($0.displayName) (\($0.codeSigningStatus.label)), \(PlainWords.count($0.flowCount, "connection")), \(formatBytes($0.bytesOut)) sent, to \($0.destinations.prefix(3).joined(separator: ", "))"
        }
        part("New programs that start by themselves", report.newPersistenceAgents) { $0 }
        part("New places", report.newDestinations, most: 25) {
            let who = [$0.organization, $0.countryCode].compactMap(\.self).joined(separator: ", ")
            return "\($0.appDisplayName) to \($0.destination)\(who.isEmpty ? "" : " (\(who))"), \(PlainWords.count($0.flowCount, "connection")), \(formatBytes($0.bytesOut)) sent\($0.isGloballyNew ? "" : ", new only for this app")"
        }
        part("To look at", report.newCriticalAlerts, most: 20) { "\($0.appDisplayName) to \($0.destination): \($0.title). \($0.detail)" }
    }

    /// One part of a comparison. It says how many there are when not all of them are shown.
    private static func part<Item>(_ title: String, _ items: [Item], most: Int = .max, words: (Item) -> String) {
        print("\n\(title): \(items.isEmpty ? "none" : "\(items.count)")")
        for item in items.prefix(most) { print("  \(words(item))") }
        if items.count > most { print("  and \(items.count - most) more, all of them with --json") }
    }

    static func pins(_ options: CommandLineOptions, _ path: String) async throws {
        let pins = try await FlowDatabase(reading: path).loadTrustedBinaryPins()
        let sorted = pins.values.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
        if options.has("json") {
            try write(sorted)
            return
        }
        if sorted.isEmpty {
            print("No file is watched for changes.")
            return
        }
        print("NAME                  SHA-256 (PREFIX)    PATH")
        for p in sorted {
            print("\(pad(p.displayName, to: 20))  \(pad(String(p.pinnedSHA256.prefix(16)), to: 18))  \(p.executablePath)")
        }
    }

    static func pin(_ options: CommandLineOptions, _ record: String) async throws {
        let db = try writable(record), path = options.words[0]
        var pins = try await db.loadTrustedBinaryPins()
        let url = URL(fileURLWithPath: path).resolvingSymlinksInPath()
        let fh = try FileHandle(forReadingFrom: url)
        defer { try? fh.close() }
        var hasher = SHA256()
        while let chunk = try fh.read(upToCount: 65_536), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        let hex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        let pin = TrustedBinaryPin(
            executablePath: url.path,
            displayName: url.lastPathComponent,
            pinnedSHA256: hex
        )
        pins[url.path] = pin
        try await db.saveTrustedBinaryPins(pins)
        print("Watching \(pin.displayName) (\(pin.executablePath)) for changes. Its SHA-256 is \(hex).")
    }

    static func unpin(_ options: CommandLineOptions, _ record: String) async throws {
        let db = try writable(record), path = options.words[0]
        var pins = try await db.loadTrustedBinaryPins()
        let resolved = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        if pins.removeValue(forKey: path) != nil || pins.removeValue(forKey: resolved) != nil {
            try await db.saveTrustedBinaryPins(pins)
            print("No longer watching \(path).")
        } else {
            print("\(path) wasn’t watched.")
        }
    }

    static func asn(_ options: CommandLineOptions) throws {
        let ip = options.words[0]
        guard AnomalyDetector.isIPLiteral(ip) else { throw QuestionError.notAnAddress(ip) }
        let intel = IPIntelligenceClassifier.classifyFull(ip: ip, domain: nil)
        if options.has("json") {
            try write(intel)
            return
        }
        print("\(ip): " + [intel.organization, intel.asn, intel.countryCode, "\(intel.category)"].compactMap(\.self).joined(separator: ", "))
    }

    private static func formatBytes(_ bytes: UInt64) -> String {
        let d = Double(bytes)
        if d >= 1_073_741_824 { return String(format: "%.1f GB", d / 1_073_741_824) }
        if d >= 1_048_576 { return String(format: "%.1f MB", d / 1_048_576) }
        if d >= 1_024 { return String(format: "%.1f KB", d / 1_024) }
        return "\(bytes) B"
    }

    private static func pad(_ s: String, to width: Int) -> String {
        if s.count >= width { return String(s.prefix(width)) }
        return s + String(repeating: " ", count: width - s.count)
    }
}
