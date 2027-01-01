import Foundation

/// What Ice sends a notification about.
public enum NoticeLevel: String, CaseIterable, Codable, Sendable {
    /// Whatever turns the mark in the menu bar into an exclamation mark.
    case everything
    case serious
    case nothing
}

/// Decides what is news, and when to tell it.
///
/// The same finding comes back with every new connection of an app. On a day that was looked at, 18 apps made 25 different
/// findings on more than 600 connections. Told each time, nobody would read them any more. So each is told once, what comes
/// together is told together, and there is a pause after every notification.
public struct NoticeQueue: Sendable {
    /// One finding about one app. What a warning says about a place, and not about the app, is news again at the next place.
    public struct Finding: Hashable, Codable, Sendable {
        let app: String
        let kind: AnomalyKind
        let site: String?
        let isSerious: Bool

        init(_ flag: AnomalyFlag, in flow: NetworkFlow) {
            app = flow.process.appKey
            kind = flag.kind
            site = [.knownMalicious, .sensitiveDataLeak].contains(flag.kind) ? SiteParty.of(flow).id : nil
            isSerious = flag.severity == .critical
        }

        var id: String { [app, kind.rawValue, site ?? "", isSerious ? "serious" : ""].joined(separator: "|") }
    }

    /// The words of one notification, and what to open when it is clicked.
    public struct Message: Equatable, Sendable {
        public let id: String
        public let title: String
        public let subtitle: String
        public let body: String
        public let isSerious: Bool
        /// Nil when it is about more than one app. Then the list is the place to go.
        public let flowID: UUID?
        public let kind: AnomalyKind?
        /// When the first of the connections began.
        public let since: Date
    }

    private struct Waiting {
        let app: AppParty
        let flag: AnomalyFlag
        let flowID: UUID
        let began: Date
        let place: String
        /// What ties a lookup to the connection it led to.
        let isLookup: Bool, blame: String
        let came: Date
    }

    /// What belongs together rarely comes in the same moment.
    static let gathers: TimeInterval = 2
    static let pause: TimeInterval = 60
    static let day: TimeInterval = 86_400, week = 7 * day
    static let mostWaiting = 100, mostTold = 1_000

    /// What was told already, and when. The app keeps it, or every launch would tell everything again.
    public private(set) var told: [Finding: Date] = [:]
    private var waiting: [Finding: Waiting] = [:]
    /// Not before this.
    private var rests = Date.distantPast

    public var level: NoticeLevel {
        didSet { waiting = waiting.filter { isWanted($0.key) } }
    }

    public init(level: NoticeLevel) { self.level = level }

    /// When the next notification is due, or nil when there is nothing to tell.
    public var due: Date? {
        waiting.values.lazy.map(\.came).min().map { max($0.addingTimeInterval(Self.gathers), rests) }
    }

    public mutating func add(_ flags: [AnomalyFlag], of flow: NetworkFlow, now: Date = Date()) {
        guard level != .nothing else { return }
        for flag in flags {
            let finding = Finding(flag, in: flow)
            guard isWanted(finding), waiting[finding] == nil, isNews(finding, now: now) else { continue }
            if waiting.count >= Self.mostWaiting, let oldest = waiting.min(by: { $0.value.came < $1.value.came })?.key { waiting[oldest] = nil }
            waiting[finding] = Waiting(
                app: AppParty.of(flow.process), flag: flag, flowID: flow.id, began: flow.startedAt,
                place: "\(flow.direction == .inbound ? "from" : "to") \(PlainWords.host(flow.displayDestination))",
                isLookup: flow.isLookup, blame: Blame.key(flag, in: flow), came: now
            )
        }
    }

    /// Everything that waits, in one notification. From now on it counts as told.
    public mutating func take(now: Date = Date()) -> Message? {
        guard !waiting.isEmpty else { return nil }
        for finding in waiting.keys { told[finding] = now }
        forgetOld(now: now)
        rests = now.addingTimeInterval(Self.pause)
        // As in the window: whoever looks names up for everyone isn't to blame for what an app asked it.
        let blamed = Set(waiting.values.lazy.filter { !$0.isLookup }.map(\.blame))
        waiting = waiting.filter { !$0.value.isLookup || !blamed.contains($0.value.blame) }
        defer { waiting = [:] }

        // One line for each app, the way the window shows it, with the worst that was found.
        func isWorse(_ a: Waiting, _ b: Waiting) -> Bool {
            (PlainWords.weight(a.flag), b.came, b.app.name) > (PlainWords.weight(b.flag), a.came, a.app.name)
        }
        let worst = Dictionary(grouping: waiting, by: \.value.app.id).values
            .compactMap { $0.min { isWorse($0.value, $1.value) } }
            .sorted { isWorse($0.value, $1.value) }
        let since = waiting.values.map(\.began).min() ?? now, isSerious = waiting.keys.contains(where: \.isSerious)
        let first = worst[0].value

        guard worst.count > 1 else {
            let isAboutApp = FlowStory.home(of: first.flag.kind) == .started
            return Message(
                id: worst[0].key.id, title: PlainWords.reason(first.flag.kind),
                subtitle: isAboutApp ? first.app.name : "\(first.app.name), \(first.place)",
                body: PlainWords.explanation(first.flag, app: first.app.name), isSerious: isSerious,
                flowID: first.flowID, kind: first.flag.kind, since: since
            )
        }
        // A banner has room for about four lines.
        let shown = worst.prefix(worst.count > 4 ? 3 : 4), left = worst.count - shown.count
        let lines = shown.map { "\($0.value.app.name): \(PlainWords.reason($0.value.flag.kind))" } + (left > 0 ? ["And \(left) more"] : [])
        return Message(
            id: "\(worst[0].key.id)|\(worst.count)", title: "\(PlainWords.count(worst.count, "app")) to look at", subtitle: "",
            body: lines.joined(separator: "\n"), isSerious: isSerious, flowID: nil, kind: nil, since: since
        )
    }

    /// macOS doesn't let Ice tell anything right now. What waits goes on waiting.
    public mutating func rest(until date: Date) { rests = date }

    /// The reader said that this is fine. Returns the notifications that say otherwise.
    public mutating func drop(app: String, kind: AnomalyKind) -> [String] {
        waiting = waiting.filter { $0.key.app != app || $0.key.kind != kind }
        return told.keys.filter { $0.app == app && $0.kind == kind }.map(\.id)
    }

    /// With the record goes what was told about it.
    public mutating func forget() {
        told = [:]
        waiting = [:]
    }

    /// What earlier launches told.
    public mutating func remember(_ earlier: [Finding: Date], now: Date = Date()) {
        told.merge(earlier) { max($0, $1) }
        forgetOld(now: now)
    }

    private func isWanted(_ finding: Finding) -> Bool {
        switch level {
        case .everything: true
        case .serious: finding.isSerious
        case .nothing: false
        }
    }

    private func isNews(_ finding: Finding, now: Date) -> Bool {
        guard let last = told[finding] else { return true }
        // Either way: a clock that is set back must not silence anything for long, nor repeat it for a second’s difference.
        return abs(now.timeIntervalSince(last)) >= (finding.isSerious ? Self.day : Self.week)
    }

    private mutating func forgetOld(now: Date) {
        told = told.filter { abs(now.timeIntervalSince($0.value)) < Self.week }
        guard told.count > Self.mostTold else { return }
        told = Dictionary(uniqueKeysWithValues: told.sorted { $0.value > $1.value }.prefix(Self.mostTold * 3 / 4).map { ($0.key, $0.value) })
    }
}
