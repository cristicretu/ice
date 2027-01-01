import Foundation
import Testing
@testable import IceKit

@Suite("Feedback")
struct FeedbackLinksTests {
    private func links(patch: Int = 0) -> FeedbackLinks {
        FeedbackLinks(version: "0.1.5", build: "44", macOS: OperatingSystemVersion(majorVersion: 27, minorVersion: 2, patchVersion: patch))
    }

    private func filledIn(_ url: URL) throws -> [String: String] {
        let items = try #require(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
        return Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
    }

    @Test("Feedback fills in the two versions, and nothing else")
    func onlyVersions() throws {
        #expect(try filledIn(links().issue) == ["template": "feedback.yml", "version": "0.1.5 (44)", "macos": "27.2"])
        #expect(try filledIn(links(patch: 1).issue)["macos"] == "27.2.1")
        #expect(links().message.absoluteString == "mailto:ice@mihaicristian.dev?subject=Ice%20feedback&body=%0D%0A%0D%0AIce%200.1.5%20(44),%20macOS%2027.2")
    }

    @Test("The form on GitHub has every field that Ice fills in, and the website opens the same one")
    func formHasTheFields() throws {
        let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        var fields = try filledIn(links().issue)
        let template = fields.removeValue(forKey: "template")
        let name = try #require(template)
        let form = try String(contentsOf: root.appending(path: ".github/ISSUE_TEMPLATE/\(name)"), encoding: .utf8)
        for field in fields.keys { #expect(form.contains("id: \(field)\n"), "\(field) is missing") }
        let page = try String(contentsOf: root.appending(path: "site/public/index.html"), encoding: .utf8)
        #expect(page.contains("https://github.com/mihaicristianfarcas/ice/issues/new?template=\(name)\""))
        #expect(page.contains("mailto:\(FeedbackLinks.email)?"))
    }
}
