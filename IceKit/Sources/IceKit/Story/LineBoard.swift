import Foundation

/// The handful of lines on screen, folded from thousands of connections.
///
/// Lookups belong to the connection they led to, helpers to their app, macOS services to one row, and hosts to
/// their site. Nothing is dropped: every connection stays reachable through the line it was folded into.
///
/// Over more than a day the connections themselves aren't all there any more. Then the hourly totals say how much
/// went where and when, and the connections that are left say what can still be opened.
public struct LineBoard: Hashable, Sendable {
    public enum Scope: Hashable, Sendable {
        case everything
        case system
        case app(String)
        case site(String)
        /// One app and one site, when only their totals are left.
        case pair(app: String, site: String)
    }

    public enum Filter: Hashable, Sendable { case all, flagged, new }

    public struct Line: Identifiable, Hashable, Sendable {
        public let id: String
        public let app: AppParty
        public let site: SiteParty
        /// How many other sites (or, for macOS, services) the line stands for.
        public let others: Int
        /// The full host when the line leads to only one, so nothing is hidden behind the site name.
        public let host: String
        public let bars: [LineBar]
        public let flowIDs: [UUID]
        public let bytes: UInt64
        /// How much of it went out.
        public let sent: UInt64
        public let connections: Int
        public let blocked: Int
        public let firstAt: Date
        public let lastAt: Date
        public let isTalking: Bool
        public let flag: AnomalyFlag?
        public let flaggedFlowID: UUID?
        public let isNew: Bool
        /// Where a click leads.
        public let opens: Destination

        public var isBlocked: Bool { blocked > 0 }
        /// Where it goes, in words. Asking for a name isn't going there, and the connection that did may be the next line.
        public var place: String { site == .lookups && host != site.name ? "Lookup of \(host)" : host }
    }

    public enum Destination: Hashable, Sendable {
        case scope(Scope)
        case flow(UUID)
    }

    /// Everything on the board drawn as one line, for the top of a page about one app or one site.
    public struct Whole: Hashable, Sendable {
        public let bars: [LineBar]
        public let bytes: UInt64
        public let sent: UInt64
        public let apps: Int
        public let sites: Int
        public let connections: Int
        public let isTalking: Bool
    }

    public private(set) var lines: [Line]
    public let whole: Whole
    public private(set) var total: Int
    /// Apps with something to look at.
    public let flagged: Int
    public private(set) var new: Int
    public let span: ClosedRange<Date>
    /// Which time each bar stands for, the same for every line.
    public let axis: BarAxis

    public static let empty = LineBoard(flows: [], from: .distantPast, to: .distantPast)
    public static let barCount = 90

    /// `known` is everything seen before this span, from ``known(from:before:)``. Without it nothing is called new.
    /// With `totals`, every amount comes from them and none from the connections, so nothing counts twice. They can
    /// come in parts, so that a long list doesn't have to be copied to add a few rows.
    /// What is in `findings` counts as something to look at even if it was before `start`.
    public init(
        flows: [NetworkFlow],
        totals: [[HourlyRollup]]? = nil,
        scope: Scope = .everything,
        filter: Filter = .all,
        search: String = "",
        from start: Date,
        to end: Date,
        bars barCount: Int = LineBoard.barCount,
        known: Set<String>? = nil,
        findings: Findings? = nil
    ) {
        struct Group {
            var app: AppParty
            var buckets: [(out: UInt64, in: UInt64)]
            var sites: [String: (party: SiteParty, bytes: UInt64, host: String, hostCount: Set<String>)] = [:]
            var services: Set<String> = []
            var ids: [UUID] = []
            var bytes: UInt64 = 0
            var sent: UInt64 = 0
            var connections = 0
            var blocked = 0
            var firstAt = Date.distantFuture
            var lastAt = Date.distantPast
            var talking = false
            var flag: AnomalyFlag?
            var flaggedID: UUID?
            var new = false
            /// The newest connection, and the newest that carried something. Lookups only count among lookups.
            var newest: [String: UUID] = [:]
            var newestWithBytes: [String: UUID] = [:]
        }
        struct Place: Hashable { let host: String, ip: String, organization: String? }

        var groups: [String: Group] = [:]
        let noBytes = [(out: UInt64, in: UInt64)](repeating: (0, 0), count: barCount)
        var allBuckets = noBytes
        var allApps: Set<String> = [], allSites: Set<String> = []
        var allBytes: UInt64 = 0, allSent: UInt64 = 0, allCount = 0, allTalking = false
        var appByPath: [String: AppParty] = [:], siteByPlace: [Place: SiteParty] = [:]
        let words = Self.words(in: search)
        // A search finds the connection. Its lookup is a stop on it, so it only answers when nothing followed.
        let reached = words.isEmpty ? [] : Set(flows.lazy.filter { !$0.isLookup }.map(\.displayDestination))
            .union((totals ?? []).lazy.joined().filter { $0.site != .lookups }.map(\.destination))
        let length = max(1, end.timeIntervalSince(start))
        let width = length / Double(barCount)
        axis = BarAxis(start: start, width: width)
        let blame = findings?.blame ?? Blame(flows)
        var toLookAt = findings?.apps ?? []

        /// The line something belongs to, if it is on this page at all.
        func key(_ app: AppParty, _ site: SiteParty) -> String? {
            switch scope {
            case .everything:
                // A search answers with pairs, since either end may be what matched.
                if !words.isEmpty { return "\(app.id)|\(site.id)" }
                return filter == .all && app.isSystem ? AppParty.macOS.id : app.id
            case .system: return app.isSystem ? app.id : nil
            case .app(let id): return app.id == id ? "\(app.id)|\(site.id)" : nil
            case .site(let id): return site.id == id ? "\(app.id)|\(site.id)" : nil
            case .pair(let one, let other): return app.id == one && site.id == other ? "\(app.id)|\(site.id)" : nil
            }
        }
        func isNew(_ app: AppParty, key: String, site: SiteParty, destination: String) -> Bool {
            guard let known, site != .lookups, !app.isSystem, site.id != "lan", site.id != "here" else { return false }
            return !known.contains(Self.knownKey(app: key, site: site.id)) && !known.contains(Self.knownKey(app: key, site: "ip:\(destination)"))
        }
        func empty(_ key: String, _ app: AppParty) -> Group { Group(app: key == AppParty.macOS.id ? .macOS : app, buckets: noBytes) }

        // Newest first, so the first id in a group is the one worth opening. Places are sorted, not the
        // connections: those are large, and this runs over all of them once a second.
        let order = flows.indices.filter { flows[$0].lastActivityAt >= start && flows[$0].startedAt <= end }
            .sorted { flows[$0].startedAt > flows[$1].startedAt }
        for index in order {
            let flow = flows[index]
            let pathKey = flow.process.executablePath + "#" + flow.process.displayName
            let app = appByPath[pathKey] ?? AppParty.of(flow.process)
            appByPath[pathKey] = app
            let destination = flow.displayDestination
            let site: SiteParty
            if flow.isLookup {
                site = .lookups
            } else {
                let place = Place(host: destination, ip: flow.remoteHost, organization: flow.ipIntelligence?.organization)
                site = siteByPlace[place] ?? SiteParty.of(flow)
                siteByPlace[place] = site
            }

            guard let key = key(app, site) else { continue }
            if !words.isEmpty {
                if flow.isLookup, let name = flow.dnsInfo?.queryName, reached.contains(name) { continue }
                guard Self.matches(words, flow, app: app, site: site) else { continue }
            }

            let worst = blame.flags(of: flow).max { PlainWords.weight($0) < PlainWords.weight($1) }
            if worst != nil { toLookAt.insert(app.id) }
            let isNew = isNew(app, key: flow.process.appKey, site: site, destination: destination)

            // Changed where it is. Taking a group out and putting it back would copy its bars every time.
            func add(to group: inout Group) {
                group.ids.append(flow.id)
                group.services.insert(app.id)
                group.talking = group.talking || flow.isTalking(at: end)
                group.new = group.new || isNew
                let kind = flow.isLookup ? "lookups" : ""
                if group.newest[kind] == nil { group.newest[kind] = flow.id }
                if flow.totalBytes > 0, group.newestWithBytes[kind] == nil { group.newestWithBytes[kind] = flow.id }

                if group.sites[site.id] == nil { group.sites[site.id] = (site, 0, PlainWords.host(destination), []) }
                group.sites[site.id]?.hostCount.insert(destination)
                if let worst, PlainWords.weight(worst) > (group.flag.map(PlainWords.weight) ?? -1) {
                    group.flag = worst
                    group.flaggedID = flow.id
                }
                guard totals == nil else { return }

                group.sites[site.id]?.bytes &+= flow.totalBytes
                group.bytes &+= flow.totalBytes
                group.sent &+= flow.bytesOut
                group.connections += 1
                group.blocked += flow.isBlocked ? 1 : 0
                group.firstAt = min(group.firstAt, flow.startedAt)
                group.lastAt = max(group.lastAt, flow.lastActivityAt)
                if let samples = flow.activity?.samples, !samples.isEmpty {
                    let offset = flow.startedAt.timeIntervalSince(start)
                    for sample in samples {
                        let position = (offset + sample.offset) / width
                        guard position >= 0, position < Double(barCount) else { continue }
                        group.buckets[Int(position)].out &+= sample.bytesOut
                        group.buckets[Int(position)].in &+= sample.bytesIn
                    }
                } else if flow.totalBytes > 0 {
                    let position = flow.startedAt.timeIntervalSince(start) / width
                    if position >= 0, position < Double(barCount) {
                        group.buckets[Int(position)].out &+= flow.bytesOut
                        group.buckets[Int(position)].in &+= flow.bytesIn
                    }
                }
            }
            add(to: &groups[key, default: empty(key, app)])
            allApps.insert(app.id)
            if !flow.isLookup { allSites.insert(site.id) }
            allTalking = allTalking || flow.isTalking(at: end)
        }

        // One app and one place first, and only then into its line. There are many more hours than there are those.
        struct Pair {
            let row: HourlyRollup
            let line: String
            var bytes: UInt64 = 0
            var sent: UInt64 = 0
            var connections = 0
            var blocked = 0
            var first = Date.distantFuture
            var last = Date.distantPast
            var buckets: [Int: (out: UInt64, in: UInt64)] = [:]
        }
        var pairs: [Pair] = [], pairByID: [Int64: Int] = [:]
        for part in totals ?? [] { for row in part where row.hourDate >= start && row.hourDate < end {
            let id = row.pair != 0 ? row.pair : Int64([row.app.id, row.appKey, row.site.id, row.destination].hashValue)
            let index: Int
            if let known = pairByID[id] {
                index = known
            } else if let line = key(row.app, row.site) {
                index = pairs.count
                pairs.append(Pair(row: row, line: line))
                pairByID[id] = index
            } else {
                index = -1
                pairByID[id] = index
            }
            // Not on this page.
            guard index >= 0 else { continue }
            pairs[index].bytes &+= row.totalBytes
            pairs[index].sent &+= row.bytesOut
            pairs[index].connections += row.flowCount
            pairs[index].blocked += row.blockedCount
            pairs[index].first = min(pairs[index].first, row.hourDate)
            pairs[index].last = max(pairs[index].last, row.hourDate)
            let bar = min(barCount - 1, Int(row.hourDate.timeIntervalSince(start) / width))
            pairs[index].buckets[bar, default: (0, 0)].out &+= row.bytesOut
            pairs[index].buckets[bar, default: (0, 0)].in &+= row.bytesIn
        } }
        for pair in pairs {
            let row = pair.row
            if !words.isEmpty {
                if row.site == .lookups, reached.contains(row.destination) { continue }
                let haystack = "\(row.app.name) \(row.site.name) \(row.destination)".lowercased()
                guard words.allSatisfy(haystack.contains) else { continue }
            }
            let isNew = isNew(row.app, key: row.appKey, site: row.site, destination: row.destination)

            func add(to group: inout Group) {
                group.services.insert(row.app.id)
                group.sites[row.site.id, default: (row.site, 0, PlainWords.host(row.destination), [])].bytes &+= pair.bytes
                group.sites[row.site.id]?.hostCount.insert(row.destination)
                group.bytes &+= pair.bytes
                group.sent &+= pair.sent
                group.connections += pair.connections
                group.blocked += pair.blocked
                group.firstAt = min(group.firstAt, pair.first)
                group.lastAt = max(group.lastAt, pair.last)
                for (bar, bytes) in pair.buckets {
                    group.buckets[bar].out &+= bytes.out
                    group.buckets[bar].in &+= bytes.in
                }
                group.new = group.new || isNew
            }
            add(to: &groups[pair.line, default: empty(pair.line, row.app)])
            allApps.insert(row.app.id)
            if row.site != .lookups { allSites.insert(row.site.id) }
        }

        for group in groups.values {
            allBytes &+= group.bytes
            allSent &+= group.sent
            allCount += group.connections
            for index in 0..<barCount {
                allBuckets[index].out &+= group.buckets[index].out
                allBuckets[index].in &+= group.buckets[index].in
            }
        }
        whole = Whole(
            bars: LineBar.bars(from: allBuckets), bytes: allBytes, sent: allSent, apps: allApps.count, sites: allSites.count,
            connections: allCount, isTalking: allTalking
        )

        var lines: [Line] = groups.map { key, group in
            // Lookups never name a line while there is anything else to name it by.
            let places = group.sites.values.sorted {
                let a = $0.party.id == "lookups", b = $1.party.id == "lookups"
                if a != b { return b }
                return ($0.bytes, $1.party.id) > ($1.bytes, $0.party.id)
            }
            let real = places.filter { $0.party.id != "lookups" }
            let main = places[0]
            let isFold = key == AppParty.macOS.id
            let others = isFold ? group.services.count : max(0, max(real.count, 1) - 1)
            let opens: Destination = if isFold {
                .scope(.system)
            } else if filter == .flagged, let id = group.flaggedID {
                .flow(id)
            } else if key.contains("|") || others == 0 {
                (Self.mostTelling(group.newestWithBytes, group.newest, site: main.party.id) ?? group.ids.first).map(Destination.flow)
                    ?? .scope(.pair(app: group.app.id, site: main.party.id))
            } else {
                .scope(.app(group.app.id))
            }
            return Line(
                id: key, app: group.app, site: main.party, others: others,
                host: main.hostCount.count == 1 ? main.host : main.party.name,
                bars: LineBar.bars(from: group.buckets), flowIDs: group.ids, bytes: group.bytes, sent: group.sent,
                connections: group.connections, blocked: group.blocked, firstAt: group.firstAt, lastAt: group.lastAt,
                isTalking: group.talking, flag: group.flag, flaggedFlowID: group.flaggedID, isNew: group.new, opens: opens
            )
        }

        total = lines.reduce(0) { $0 + ($1.app.isSystem ? 0 : 1) }
        flagged = toLookAt.count
        new = lines.count { $0.isNew }
        switch filter {
        case .all: break
        case .flagged: lines.removeAll { $0.flag == nil }
        case .new: lines.removeAll { !$0.isNew }
        }
        self.lines = lines.sorted {
            if ($0.id == AppParty.macOS.id) != ($1.id == AppParty.macOS.id) { return $1.id == AppParty.macOS.id }
            if filter == .flagged, let a = $0.flag, let b = $1.flag, PlainWords.weight(a) != PlainWords.weight(b) {
                return PlainWords.weight(a) > PlainWords.weight(b)
            }
            return ($0.bytes, $1.id) > ($1.bytes, $0.id)
        }
        let oldest = totals.map { $0.lazy.joined().map(\.hourDate).min() } ?? flows.lazy.map(\.startedAt).min()
        span = max(start, min(oldest ?? end, end))...end
    }

    static func words(in search: String) -> [String] { search.lowercased().split(separator: " ").map(String.init) }

    /// Whether every word is somewhere in what a connection is known by.
    static func matches(_ words: [String], _ flow: NetworkFlow, app: AppParty, site: SiteParty) -> Bool {
        let haystack = "\(app.name) \(flow.process.name) \(site.name) \(flow.displayDestination) \(flow.remoteHost) \(flow.remotePort) \(flow.ipIntelligence?.organization ?? "")".lowercased()
        return words.allSatisfy(haystack.contains)
    }

    /// The same board with its lines in another order. Lines that tie keep theirs.
    public func reordered(by place: (Line) -> Int) -> LineBoard {
        var board = self
        board.lines = lines.enumerated()
            .map { (place($1), $0, $1) }
            .sorted { ($0.0, $0.1) < ($1.0, $1.1) }
            .map(\.2)
        return board
    }

    /// The same lines, under the counts of another board.
    public func counting(like other: LineBoard) -> LineBoard {
        var board = self
        (board.total, board.new) = (other.total, other.new)
        return board
    }

    /// The newest connection that carried something, else simply the newest. A lookup only if it's all there is.
    private static func mostTelling(_ withBytes: [String: UUID], _ any: [String: UUID], site: String) -> UUID? {
        let real = withBytes[""] ?? any[""]
        guard site == "lookups" else { return real }
        return real ?? withBytes["lookups"] ?? any["lookups"]
    }

    static func knownKey(app: String, site: String) -> String { "\(app)|\(site)" }

    /// Which apps had gone where when a moment was marked.
    public static func known(from mark: ForensicSnapshot) -> Set<String> {
        var known: Set<String> = []
        for (app, destinations) in mark.knownDestinationsByApp {
            for destination in destinations { known.formUnion(keys(app: app, destination: destination)) }
        }
        return known
    }

    /// An address counts by itself too, in case its owner was named differently at the time.
    private static func keys(app: String, destination: String) -> [String] {
        [knownKey(app: app, site: SiteParty.of(destination: destination).id)]
            + (AnomalyDetector.isIPLiteral(destination) ? [knownKey(app: app, site: "ip:\(destination)")] : [])
    }

    /// Which apps went where before `start`, from the hourly history. Nil until that history covers a full day:
    /// on the first morning everything would be new, which says nothing.
    public static func known(from history: [HourlyRollup], before start: Date) -> Set<String>? {
        let cutoff = Int64(start.timeIntervalSince1970) / 3_600 * 3_600
        guard let oldest = history.map(\.hourBucket).min(), cutoff - oldest >= 86_400 else { return nil }
        var known: Set<String> = []
        for row in history where row.hourBucket < cutoff && row.site != .lookups {
            known.insert(knownKey(app: row.appKey, site: row.site.id))
            // An address counts by itself too, in case its owner was named differently at the time.
            if AnomalyDetector.isIPLiteral(row.destination) { known.insert(knownKey(app: row.appKey, site: "ip:\(row.destination)")) }
        }
        return known
    }

    /// Every connection between the same two ends, oldest first. Used to step to the one before or after.
    public static func siblings(of flow: NetworkFlow, in flows: [NetworkFlow]) -> [NetworkFlow] {
        let app = AppParty.of(flow.process).id
        let site = SiteParty.of(flow).id
        var isSameApp: [String: Bool] = [:], isSameSite: [String: Bool] = [:]
        return flows
            .filter { other in
                guard other.isLookup == flow.isLookup else { return false }
                let program = other.process.executablePath + "#" + other.process.displayName
                let matches = isSameApp[program] ?? (AppParty.of(other.process).id == app)
                isSameApp[program] = matches
                guard matches else { return false }
                if other.isLookup { return true }
                let place = "\(other.displayDestination)|\(other.remoteHost)|\(other.ipIntelligence?.organization ?? "")"
                let goesThere = isSameSite[place] ?? (SiteParty.of(other).id == site)
                isSameSite[place] = goesThere
                return goesThere
            }
            .sorted { $0.startedAt < $1.startedAt }
    }
}
