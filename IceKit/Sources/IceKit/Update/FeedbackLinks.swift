import Foundation

/// Two ways to say what is broken or unclear: a form on GitHub (`.github/ISSUE_TEMPLATE/feedback.yml`), which everybody can
/// read, and an email, for those without an account there, or with something that isn't for everybody.
///
/// Ice sends nothing itself. It opens an address, and the reader sees what is filled in before they send it. That is only
/// the two versions, and nothing that Ice saw.
public struct FeedbackLinks: Sendable {
    public static let email = "ice@mihaicristian.dev"

    private let ice: String
    private let macOS: String

    public init(version: String, build: String, macOS: OperatingSystemVersion) {
        ice = "\(version) (\(build))"
        self.macOS = "\(macOS.majorVersion).\(macOS.minorVersion)" + (macOS.patchVersion > 0 ? ".\(macOS.patchVersion)" : "")
    }

    public var issue: URL {
        URL(string: "https://github.com/mihaicristianfarcas/ice/issues/new")!.appending(queryItems: [
            URLQueryItem(name: "template", value: "feedback.yml"),
            URLQueryItem(name: "version", value: ice),
            URLQueryItem(name: "macos", value: macOS)
        ])
    }

    public var message: URL {
        URL(string: "mailto:\(Self.email)")!.appending(queryItems: [
            URLQueryItem(name: "subject", value: "Ice feedback"),
            // Below the place where the reader begins to write.
            URLQueryItem(name: "body", value: "\r\n\r\nIce \(ice), macOS \(macOS)")
        ])
    }
}
