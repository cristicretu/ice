import Foundation

/// Decides when the part of the extension that reads along is started, and when once more.
///
/// macOS starts it over when its setting is saved while it is starting. That fails, and macOS doesn't try again by itself.
/// Ice wants it on from several places at once after a launch, and the reading was off for good without a word.
public struct ReaderStart: Equatable, Sendable {
    public enum Next: Equatable, Sendable {
        /// Somebody ended it on purpose.
        case nothing
        case again(after: Duration)
        case givesUp
    }

    static let pauses: [Duration] = [.seconds(1), .seconds(5), .seconds(30)]
    /// Something that ran this long and then ended is a new fault, not the same one again.
    static let isStable: TimeInterval = 60

    private var isStarting = false
    private var failures = 0
    private var runsSince: Date?

    public init() {}

    /// It is wanted. Whether to save its setting and start it now.
    public mutating func begins(isRunning: Bool) -> Bool {
        guard !isStarting, !isRunning else { return false }
        isStarting = true
        return true
    }

    public mutating func runs(at now: Date = Date()) {
        isStarting = false
        runsSince = runsSince ?? now
    }

    /// Nobody wants it any more.
    public mutating func isOff() { self = ReaderStart() }

    /// It ended while it is wanted. Without an error it was ended on purpose, unless that was before it had even started.
    public mutating func ended(withError hasError: Bool, at now: Date = Date()) -> Next {
        let failed = hasError || isStarting
        if let runsSince, now.timeIntervalSince(runsSince) >= Self.isStable { failures = 0 }
        (isStarting, runsSince) = (false, nil)
        guard failed else { return .nothing }
        guard failures < Self.pauses.count else { return .givesUp }
        defer { failures += 1 }
        return .again(after: Self.pauses[failures])
    }
}
