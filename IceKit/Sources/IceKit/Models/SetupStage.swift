/// Where somebody is between opening Ice for the first time and Ice seeing every connection.
public enum SetupStage: String, Hashable, Sendable, CaseIterable {
    /// macOS takes an extension only from an app in the Applications folder.
    case move
    case start
    case turningOn
    /// The switch in System Settings.
    case approve
    case restart
    case failed
    /// macOS asks whether Ice may filter.
    case allow
    case refused
    case connecting
    /// Everything is on, and still nobody answers.
    case unreachable
    /// It answers, but macOS doesn't run its filter. So it sees nothing, and blocks nothing.
    case notFiltering
    case done

    /// What macOS and the extension have said so far.
    public struct Facts: Equatable, Sendable {
        public enum Extension: Sendable { case off, asked, needsApproval, needsRestart, failed }
        public enum Filter: Sendable { case off, asked, refused, on }

        public var isInApplications: Bool
        public var `extension`: Extension
        public var filter: Filter
        public var isConnected: Bool
        /// What the extension says about its filter. Nil until macOS had the time to start it.
        public var filterRuns: Bool?
        /// It should have answered by now.
        public var isLate: Bool

        public init(isInApplications: Bool = true, extension: Extension = .off, filter: Filter = .off, isConnected: Bool = false, filterRuns: Bool? = nil, isLate: Bool = false) {
            self.isInApplications = isInApplications
            self.extension = `extension`
            self.filter = filter
            self.isConnected = isConnected
            self.filterRuns = filterRuns
            self.isLate = isLate
        }
    }

    public init(_ facts: Facts) {
        // The extension can answer while its filter is off, and then it sees nothing. That the filter is set up doesn't mean
        // that macOS runs it.
        if facts.isConnected, facts.filter == .on, facts.filterRuns == true { self = .done; return }
        guard facts.isInApplications else { self = .move; return }
        // The switch in System Settings can be turned off again while the filter is still set up. So it comes first.
        switch facts.extension {
        case .needsApproval: self = .approve; return
        case .needsRestart: self = .restart; return
        case .failed: self = .failed; return
        case .off, .asked: break
        }
        self = switch facts.filter {
        case .asked: .allow
        case .on where facts.isConnected: facts.filterRuns == false ? .notFiltering : .connecting
        case .on: facts.isLate ? .unreachable : .connecting
        // Asked again: macOS already has the extension, and the same question comes next.
        case .refused: facts.extension == .asked ? .allow : .refused
        case .off: facts.extension == .asked ? .turningOn : .start
        }
    }

    /// The stops along the line.
    public enum Stop: Int, CaseIterable, Sendable {
        case installed, turnedOn, allowed, watching

        /// Before and after.
        public var words: (toDo: String, done: String) {
            switch self {
            case .installed: ("Install", "Installed")
            case .turnedOn: ("Turn on", "Turned on")
            case .allowed: ("Allow", "Allowed")
            case .watching: ("Watch", "Watching")
            }
        }
    }

    /// The one that comes next, or nil when all of them are behind.
    public var next: Stop? {
        switch self {
        case .move: .installed
        case .start, .turningOn, .approve, .restart, .failed: .turnedOn
        case .allow, .refused: .allowed
        case .connecting, .unreachable, .notFiltering: .watching
        case .done: nil
        }
    }
}
