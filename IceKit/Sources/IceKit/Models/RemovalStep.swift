/// Taking Ice off a Mac, one thing after the other. macOS asks before some of them, and somebody may say no.
public enum RemovalStep: CaseIterable, Sendable {
    /// With everything it keeps. It goes first: without the app, nobody could turn off what it still blocks.
    case `extension`
    /// Before the files, because one of them is the key to it.
    case certificate
    case commandLineTool
    case loginItem
    /// The app and what it recorded. Until everything else is gone, Ice is needed to go on.
    case files

    public enum Answer: Equatable, Sendable {
        /// Also when it wasn't there: a second try begins at the beginning again.
        case gone
        case kept(because: String)
    }

    /// Stops at the first one that has to stay, and says which and why. Nil when all of them are gone.
    @discardableResult
    public static func takeAll(
        isolation: isolated (any Actor)? = #isolation, _ take: (RemovalStep) async -> Answer
    ) async -> (step: RemovalStep, reason: String)? {
        for step in allCases {
            if case .kept(let reason) = await take(step) { return (step, reason) }
        }
        return nil
    }
}
