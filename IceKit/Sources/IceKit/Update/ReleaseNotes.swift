import Foundation

/// What a version brought, in sentences for its readers.
///
/// All of them are in `CHANGELOG.md`, which the app carries along. `release.sh` puts those of the newest into `latest.json`,
/// so that somebody with an older Ice can read them before they install it.
public struct ReleaseNotes: Equatable, Identifiable, Sendable {
    public let version: String
    public let points: [String]
    public var id: String { version }

    /// Reads `CHANGELOG.md`, the newest version first: a heading for each version, and one line for each point.
    public static func read(_ changelog: String) -> [ReleaseNotes] {
        var all: [ReleaseNotes] = [], version: String?, points: [String] = []
        func finish() {
            if let version, !points.isEmpty { all.append(ReleaseNotes(version: version, points: points)) }
            points = []
        }
        for line in changelog.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("## ") {
                finish()
                version = String(line.dropFirst(3))
            } else if line.hasPrefix("- ") {
                points.append(String(line.dropFirst(2)))
            }
        }
        finish()
        return all
    }
}

extension AppRelease {
    /// Its notes have one point on each line. They come from the server, so there is an end to how many are shown.
    public var points: [String] {
        (notes ?? "").split(whereSeparator: \.isNewline).prefix(20).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
}
