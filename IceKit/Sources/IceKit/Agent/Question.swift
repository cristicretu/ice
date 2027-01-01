import Foundation

/// What somebody asks Ice's record from outside the app: in Terminal, or an agent on their behalf.
public struct Question: Sendable, Equatable {
    public enum Show: String, Sendable, CaseIterable {
        case all
        case toLookAt = "to_look_at"
        /// Pairs of an app and a site that weren't there before.
        case new
        case blocked
    }

    public enum Order: String, Sendable, CaseIterable { case newest, total, sent, received }

    public var since: Date
    public var until: Date?
    public var app: String?
    public var site: String?
    public var search = ""
    public var show = Show.all
    public var order = Order.newest
    public var showsLookups = false
    public var limit = 30

    /// Enough to see everything that matters, and still short enough to be read.
    public static let mostRows = 200
    /// The hourly totals don't go back further.
    public static let mostDays = 90

    public init(since: Date) { self.since = since }

    /// "15m", "24h", "7d" or "2w" back from now, or a moment: "2026-12-30", "2026-12-30T14:05", with a time zone or without.
    /// Anything else is a mistake and not a day: an answer about another time than the one asked for would be wrong.
    public static func moment(_ text: String, now: Date = Date()) throws(QuestionError) -> Date {
        let text = text.trimmingCharacters(in: .whitespaces)
        if let match = text.wholeMatch(of: /([0-9]{1,6}(?:\.[0-9]{1,3})?)\s*([smhdwSMHDW])/), let count = Double(match.1) {
            let unit: Double = switch match.2.lowercased() {
            case "s": 1
            case "m": 60
            case "h": 3_600
            case "d": 86_400
            default: 604_800
            }
            return now.addingTimeInterval(-count * unit)
        }
        if let match = text.wholeMatch(of: /([0-9]{4})-([0-9]{2})-([0-9]{2})(?:[T ]([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]+)?)?\s*(Z|[+-][0-9]{2}:?[0-9]{2})?)?/) {
            func number(_ part: Substring?) -> Int { part.flatMap { Int($0) } ?? 0 }
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = .current
            if let zone = match.7 {
                let digits = zone.filter(\.isNumber)
                let seconds = (number(digits.prefix(2)) * 60 + number(digits.suffix(2))) * 60
                guard let zone = TimeZone(secondsFromGMT: zone.hasPrefix("-") ? -seconds : seconds) else { throw .unclearTime(text) }
                calendar.timeZone = zone
            }
            let parts = DateComponents(
                calendar: calendar, timeZone: calendar.timeZone, year: number(match.1), month: number(match.2), day: number(match.3),
                hour: number(match.4), minute: number(match.5), second: number(match.6)
            )
            if parts.isValidDate, let date = calendar.date(from: parts) { return date }
        }
        throw .unclearTime(text)
    }

    /// Whether it can be answered at all.
    func check(now: Date) throws(QuestionError) {
        guard since < now else { throw .wrongTime("“since” is in the future.") }
        if let until, until <= since { throw .wrongTime("“until” has to be later than “since”.") }
        guard since >= now.addingTimeInterval(-Double(Self.mostDays) * 86_400 - 60) else { throw .wrongTime("Ice keeps \(Self.mostDays) days. Ask for less.") }
        guard (1...Self.mostRows).contains(limit) else { throw .wrongLimit }
    }
}

/// Why there is no answer, in words that say what to ask instead.
public enum QuestionError: Error, LocalizedError, Equatable, Sendable {
    case unclearTime(String)
    case wrongTime(String)
    case wrongLimit
    case unknownApp(String, similar: [String])
    case severalApps(String, [String])
    case unknownSite(String, similar: [String])
    case unclearID(String)
    case unknownConnection(String)
    case severalConnections(String)
    case notAnAddress(String)
    case noSuchRequest(Int, of: Int)

    public var errorDescription: String? {
        switch self {
        case .unclearTime(let text): "“\(text.shortened(to: 40))” isn’t a time. Use 15m, 24h, 7d or 2w for how far back, or a moment such as 2026-12-30T14:05."
        case .wrongTime(let words): words
        case .wrongLimit: "The limit has to be between 1 and \(Question.mostRows)."
        case .unknownApp(let name, let similar): "No program called “\(name.shortened(to: 80))” was online." + Self.instead(similar)
        case .severalApps(let name, let paths): "“\(name.shortened(to: 80))” fits several programs. Ask again with one of these: \(paths.joined(separator: ", "))"
        case .unknownSite(let name, let similar): "Nothing went to “\(name.shortened(to: 80))”." + Self.instead(similar)
        case .unclearID(let text): "“\(text.shortened(to: 40))” isn’t the ID of a connection. It looks like 3F2504E0-4F89."
        case .unknownConnection(let id): "There is no connection \(id) in the record. Ice keeps the latest 25,000, and those worth a look for a week."
        case .severalConnections(let id): "More than one connection has an ID that begins with \(id). Use all of it, as it is in the list."
        case .notAnAddress(let text): "“\(text.shortened(to: 80))” isn’t an IP address. Names aren’t looked up, because nothing here goes online."
        case .noSuchRequest(let number, let count): count == 0 ? "Ice didn’t read any request on this connection." : "There is no request \(number). This connection has \(count)."
        }
    }

    /// The question itself has to change. Otherwise only the record has no answer to it.
    public var isUnclear: Bool {
        switch self {
        case .unclearTime, .wrongTime, .wrongLimit, .unclearID, .notAnAddress: true
        default: false
        }
    }

    private static func instead(_ similar: [String]) -> String { similar.isEmpty ? "" : " Similar: \(similar.joined(separator: ", "))." }
}
