import Foundation
import Testing
@testable import IceKit

@Suite("What’s new")
struct ReleaseNotesTests {
    private static let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    private func text(_ name: String) throws -> String { try String(contentsOf: Self.root.appending(path: name), encoding: .utf8) }

    @Test("The list of changes begins with the version that is built, and goes down from there")
    func beginsWithThisVersion() throws {
        let all = ReleaseNotes.read(try text("CHANGELOG.md"))
        let newest = try #require(all.first)
        #expect(try text("project.yml").contains("MARKETING_VERSION: \"\(newest.version)\"\n"), "\(newest.version) isn’t the version in project.yml")
        let versions = try all.map { try #require(AppVersion($0.version)) }
        #expect(zip(versions, versions.dropFirst()).allSatisfy { $0 > $1 })
    }

    @Test("Every line of the list is read, and written the way Ice speaks")
    func everyLineIsRead() throws {
        let changelog = try text("CHANGELOG.md")
        let lines = changelog.split(separator: "\n").dropFirst()
        let all = ReleaseNotes.read(changelog)
        // A point that goes on in a second line would lose it.
        #expect(lines.count == all.count + all.map(\.points.count).reduce(0, +))
        for point in all.flatMap(\.points) {
            #expect(point.hasSuffix("."), "\(point)")
            // Shown as it is written, so no Markdown, and none of the signs that Ice doesn’t use.
            #expect(!point.contains { "'\"`*_[]\u{B7}\u{2014}\u{2192}".contains($0) }, "\(point)")
        }
        // `latest.json` has room for this much.
        #expect(all.allSatisfy { $0.points.joined(separator: "\n").count < 4_000 && $0.points.count <= 20 })
    }

    @Test("The notes of an update are shown one by one, however they were sent")
    func pointsOfAnUpdate() {
        func points(_ notes: String?) -> [String] {
            AppRelease(version: "1.0", build: 1, minimumOS: "27.0", url: AppUpdateFeed.feedURL, sha256: "", size: 1, notes: notes).points
        }
        #expect(points(nil).isEmpty)
        #expect(points("One.") == ["One."])
        #expect(points("One.\n\n  Two.\r\n\t\nThree.\n") == ["One.", "Two.", "Three."])
        #expect(points(String(repeating: "More.\n", count: 2_000)).count == 20)
    }
}
