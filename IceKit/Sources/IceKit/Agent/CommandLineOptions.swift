import Foundation

/// What was typed after a command. Everything has to be understood: with a mistake that nobody mentions, the answer would be
/// to another question than the one asked.
public struct CommandLineOptions: Sendable, Equatable {
    public struct Mistake: Error, LocalizedError, Equatable {
        public let words: String
        public var errorDescription: String? { words }
        public init(_ words: String) { self.words = words }
    }

    /// Without the dashes. An option with a value is there with it, one without is there with nothing.
    private var given: [String: String] = [:]
    public private(set) var words: [String] = []

    /// - Parameters:
    ///   - values: options that need something after them, such as `--since 24h` or `--since=24h`.
    ///   - switches: options that stand alone.
    ///   - words: how many words may come without an option, and what they are.
    public init(_ arguments: [String], values: Set<String>, switches: Set<String>, words expected: ClosedRange<Int> = 0...0, called name: String = "") throws(Mistake) {
        var rest = arguments[...], areOptionsOver = false
        while let next = rest.popFirst() {
            guard next.hasPrefix("-"), next != "-", !areOptionsOver else { words.append(next); continue }
            if next == "--" { areOptionsOver = true; continue }
            let parts = next.drop { $0 == "-" }.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            let option = parts.first ?? ""
            guard next.hasPrefix("--"), values.contains(option) || switches.contains(option) else {
                let known = values.union(switches).sorted().map { "--\($0)" }.joined(separator: ", ")
                throw Mistake("There is no option \(next).\(known.isEmpty ? "" : " There are: \(known).")")
            }
            guard given[option] == nil else { throw Mistake("--\(option) is there twice.") }
            if switches.contains(option) {
                guard parts.count == 1 else { throw Mistake("--\(option) takes no value.") }
                given[option] = ""
            } else if parts.count == 2 {
                given[option] = parts[1]
            } else {
                // A value that looks like an option is a value that was forgotten.
                guard let value = rest.first, !value.hasPrefix("--") else { throw Mistake("--\(option) needs a value.") }
                given[option] = value
                rest.removeFirst()
            }
        }
        if words.count < expected.lowerBound { throw Mistake("\(name) is missing.") }
        if words.count > expected.upperBound { throw Mistake("“\(words[expected.upperBound])” is too much. Put names with spaces between quotes.") }
    }

    public subscript(option: String) -> String? { given[option] }
    public func has(_ option: String) -> Bool { given[option] != nil }

    public func whole(_ option: String, or usual: Int) throws(Mistake) -> Int {
        guard let text = given[option] else { return usual }
        guard let number = Int(text), number > 0 else { throw Mistake("--\(option) has to be a whole number above 0, not “\(text)”.") }
        return number
    }

    public func choice<Choice: RawRepresentable & CaseIterable>(_ option: String, of all: [Choice], or usual: Choice) throws(Mistake) -> Choice where Choice.RawValue == String {
        guard let text = given[option] else { return usual }
        // to-look-at is how it is typed, to_look_at how it is written.
        if let choice = all.first(where: { $0.rawValue == text.replacing("-", with: "_") }) { return choice }
        throw Mistake("--\(option) has to be one of: \(all.map { $0.rawValue.replacing("_", with: "-") }.joined(separator: ", ")).")
    }

    /// The options that ask the record something.
    public func question(show: [Question.Show], order: [Question.Order], now: Date = Date()) throws -> Question {
        var question = Question(since: try Question.moment(given["since"] ?? "24h", now: now))
        question.until = try given["until"].map { try Question.moment($0, now: now) }
        question.app = given["app"]
        question.site = given["site"]
        question.search = given["search"] ?? ""
        question.show = try choice("show", of: show, or: .all)
        question.order = try choice("order", of: order, or: order[0])
        question.showsLookups = has("lookups")
        question.limit = try whole("limit", or: question.limit)
        return question
    }
}
