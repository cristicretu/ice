import Foundation
import Testing

/// Rules about words that are easy to break by accident.
@Suite("Wording")
struct WordingTests {
    /// What people read is written in all of these, and what only a log says today is on a page tomorrow.
    private static let folders = ["Ice", "IceKit/Sources", "IceNetworkExtension", "site/public"]

    @Test("There is no middot in Ice, nor on its website")
    func noMiddots() throws {
        let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        var looked = 0
        for folder in Self.folders {
            let files = try #require(FileManager.default.enumerator(at: root.appending(path: folder), includingPropertiesForKeys: nil))
            for case let file as URL in files where ["swift", "html", "js", "css", "plist", "txt", "strings", "xcstrings"].contains(file.pathExtension) {
                let text = try String(contentsOf: file, encoding: .utf8).lowercased()
                looked += 1
                for middot in ["\u{B7}", "\u{2219}", "\u{22C5}", "\u{2027}", "\u{30FB}", "&middot;", "&#183;", "&#xb7;", "u{b7}", "u{00b7}", "\\00b7"] {
                    #expect(!text.contains(middot), "\(file.lastPathComponent) has one")
                }
            }
        }
        #expect(looked > 100)
    }
}
