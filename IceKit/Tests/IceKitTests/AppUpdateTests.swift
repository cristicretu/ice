import CryptoKit
import Foundation
import Network
import Synchronization
import Testing
@testable import IceKit

@Suite("Updating Ice")
struct AppUpdateTests {
    private static let validSHA = String(repeating: "a1", count: 32)

    private func feedJSON(
        version: String = "0.2.0",
        build: Int = 45,
        minimumOS: String = "15.5",
        url: String = "https://download.ice.mihaicristian.dev/Ice.dmg",
        sha256: String = AppUpdateTests.validSHA,
        size: Int64 = 12_345_678,
        notes: String? = "Signed rules and Keychain CA storage."
    ) -> Data {
        let notesField = notes.map { ",\"notes\":\"\($0)\"" } ?? ""
        return Data("""
        {"version":"\(version)","build":\(build),"minimumOS":"\(minimumOS)","url":"\(url)","sha256":"\(sha256)","size":\(size),"publishedAt":"2026-12-31T09:00:00Z"\(notesField)}
        """.utf8)
    }

    @Test("Parses a valid release feed and strips invisible control characters from notes")
    func parsesValidFeedAndSanitizesNotes() throws {
        let data = feedJSON(
            sha256: Self.validSHA.uppercased(),
            notes: "Clean\\u0007 notes\\u202e here"
        )
        let release = try AppUpdateFeed.parse(data)
        #expect(release.version == "0.2.0")
        #expect(release.build == 45)
        #expect(release.minimumOS == "15.5")
        #expect(release.sha256 == Self.validSHA)
        #expect(release.size == 12_345_678)
        #expect(release.notes == "Clean notes here")
    }

    @Test("Refuses untrusted hosts, HTTP links, non-DMG files, bad checksums, and oversized packages")
    func rejectsUntrustedAndMalformedFeeds() {
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(url: "http://download.ice.mihaicristian.dev/Ice.dmg")) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(url: "https://evil.example.com/Ice.dmg")) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(url: "https://download.ice.mihaicristian.dev/Ice.pkg")) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(url: "https://user:pass@download.ice.mihaicristian.dev/Ice.dmg")) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(sha256: "not-a-sha256")) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(sha256: String(repeating: "z", count: 64))) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(size: 0)) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(size: AppUpdateFeed.maxPackageBytes + 1)) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(version: "0.2.0-rc1;rm")) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(build: 0)) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(feedJSON(minimumOS: "bad")) }
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.parse(Data(repeating: 0x20, count: AppUpdateFeed.maxFeedBytes + 1)) }
    }

    @Test("Evaluates availability by strictly higher build number and minimum macOS version")
    func evaluatesAvailabilityCorrectly() throws {
        let release = try AppUpdateFeed.parse(feedJSON(version: "0.2.0", build: 45, minimumOS: "15.5"))
        let macOS15_5 = OperatingSystemVersion(majorVersion: 15, minorVersion: 5, patchVersion: 0)
        let macOS15_4 = OperatingSystemVersion(majorVersion: 15, minorVersion: 4, patchVersion: 1)
        let macOS27 = OperatingSystemVersion(majorVersion: 27, minorVersion: 2, patchVersion: 1)

        // Strictly newer build on supported macOS -> available
        #expect(AppUpdateFeed.evaluate(release: release, currentVersion: "0.1.2", currentBuild: 39, osVersion: macOS15_5) == .available(release))
        #expect(AppUpdateFeed.evaluate(release: release, currentVersion: "0.1.2", currentBuild: 39, osVersion: macOS27) == .available(release))

        // Same or older build -> up to date (macOS only replaces an extension for a strictly higher build)
        #expect(AppUpdateFeed.evaluate(release: release, currentVersion: "0.2.0", currentBuild: 45, osVersion: macOS27) == .upToDate)
        #expect(AppUpdateFeed.evaluate(release: release, currentVersion: "0.1.2", currentBuild: 50, osVersion: macOS27) == .upToDate)

        // Higher build but lower marketing version -> up to date (never downgrade)
        #expect(AppUpdateFeed.evaluate(release: release, currentVersion: "0.3.0", currentBuild: 39, osVersion: macOS27) == .upToDate)

        // Older macOS -> requiresNewerOS
        #expect(AppUpdateFeed.evaluate(release: release, currentVersion: "0.1.2", currentBuild: 39, osVersion: macOS15_4) == .requiresNewerOS(release))
    }

    @Test("Streams SHA-256 digest of a file accurately across multiple chunks")
    func streamsSHA256OfFile() throws {
        let small = FileManager.default.temporaryDirectory.appendingPathComponent("ice-sha-small-\(UUID().uuidString).bin")
        let large = FileManager.default.temporaryDirectory.appendingPathComponent("ice-sha-large-\(UUID().uuidString).bin")
        defer {
            try? FileManager.default.removeItem(at: small)
            try? FileManager.default.removeItem(at: large)
        }
        // Standard NIST FIPS 180-4 test vector: SHA-256("abc")
        try Data("abc".utf8).write(to: small)
        #expect(try AppUpdateFeed.sha256Hex(ofFileAt: small) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

        // Multi-chunk streaming (> 256 KB read buffer): 600 KB of repeating pattern
        let payload = Data((0..<600_000).map { UInt8($0 & 0xFF) })
        try payload.write(to: large)
        let streamed = try AppUpdateFeed.sha256Hex(ofFileAt: large)
        let expected = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
        #expect(streamed == expected)
    }

    @Test("Verifies downloaded app and embedded extension metadata, and rejects unsigned bundles")
    func verifiesBundleStructureAndRejectsUnsigned() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ice-bundle-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        func makeFakeApp(
            name: String,
            bundleID: String = IceIdentifiers.appBundleID,
            version: String = "0.2.0",
            build: String = "45",
            extBuild: String = "45",
            machService: String = "\(IceIdentifiers.appGroupID).xpc.v45",
            includeExtension: Bool = true
        ) throws -> URL {
            let app = root.appendingPathComponent(name, isDirectory: true)
            let contents = app.appendingPathComponent("Contents", isDirectory: true)
            try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
            let appPlist: [String: Any] = [
                "CFBundleIdentifier": bundleID,
                "CFBundleShortVersionString": version,
                "CFBundleVersion": build
            ]
            try PropertyListSerialization.data(fromPropertyList: appPlist, format: .xml, options: 0)
                .write(to: contents.appendingPathComponent("Info.plist"))

            if includeExtension {
                let ext = contents.appendingPathComponent("Library/SystemExtensions/com.mihaicristian.ice.network-extension.systemextension/Contents", isDirectory: true)
                try FileManager.default.createDirectory(at: ext, withIntermediateDirectories: true)
                let extPlist: [String: Any] = [
                    "CFBundleIdentifier": IceIdentifiers.extensionBundleID,
                    "CFBundleVersion": extBuild,
                    "NetworkExtension": ["NEMachServiceName": machService]
                ]
                try PropertyListSerialization.data(fromPropertyList: extPlist, format: .xml, options: 0)
                    .write(to: ext.appendingPathComponent("Info.plist"))
            }
            return app
        }

        // Valid structure passes metadata check, but MUST FAIL strict Developer ID code-signature check!
        let validStructure = try makeFakeApp(name: "Valid.app")
        try AppUpdateFeed.verifyDownloadedBundle(at: validStructure, expectedBuild: 45, expectedVersion: "0.2.0", currentBuild: 39, verifyCodeSignature: false)
        #expect(throws: AppUpdateError.self) {
            try AppUpdateFeed.verifyDownloadedBundle(at: validStructure, expectedBuild: 45, expectedVersion: "0.2.0", currentBuild: 39, verifyCodeSignature: true)
        }

        // Mismatched extension Mach service or build number is rejected even before code signing
        let badMach = try makeFakeApp(name: "BadMach.app", machService: "\(IceIdentifiers.appGroupID).xpc.v44")
        #expect(throws: AppUpdateError.self) {
            try AppUpdateFeed.verifyDownloadedBundle(at: badMach, expectedBuild: 45, expectedVersion: "0.2.0", currentBuild: 39, verifyCodeSignature: false)
        }

        let badExtBuild = try makeFakeApp(name: "BadExtBuild.app", extBuild: "44")
        #expect(throws: AppUpdateError.self) {
            try AppUpdateFeed.verifyDownloadedBundle(at: badExtBuild, expectedBuild: 45, expectedVersion: "0.2.0", currentBuild: 39, verifyCodeSignature: false)
        }

        let wrongBundle = try makeFakeApp(name: "WrongBundle.app", bundleID: "com.evil.fake")
        #expect(throws: AppUpdateError.self) {
            try AppUpdateFeed.verifyDownloadedBundle(at: wrongBundle, expectedBuild: 45, expectedVersion: "0.2.0", currentBuild: 39, verifyCodeSignature: false)
        }

        let missingExt = try makeFakeApp(name: "MissingExt.app", includeExtension: false)
        #expect(throws: AppUpdateError.self) {
            try AppUpdateFeed.verifyDownloadedBundle(at: missingExt, expectedBuild: 45, expectedVersion: "0.2.0", currentBuild: 39, verifyCodeSignature: false)
        }

        // Non-newer build is rejected
        #expect(throws: AppUpdateError.notNewer) {
            try AppUpdateFeed.verifyDownloadedBundle(at: validStructure, expectedBuild: 39, expectedVersion: "0.2.0", currentBuild: 39, verifyCodeSignature: false)
        }
    }

    @Test("The next look is a day after the last try, also when that one brought no answer")
    func asksOnceADay() {
        let now = Date(timeIntervalSince1970: 1_800_000_000), day = AppUpdateFeed.checkInterval
        #expect(AppUpdateFeed.nextCheck(after: nil, now: now) == now)
        #expect(AppUpdateFeed.nextCheck(after: now, now: now) == now + day)
        #expect(AppUpdateFeed.nextCheck(after: now - 3_600, now: now) == now + day - 3_600)
        // The Mac slept for a week, or its clock was wrong.
        #expect(AppUpdateFeed.nextCheck(after: now - 7 * day, now: now) == now)
        #expect(AppUpdateFeed.nextCheck(after: now + 400 * day, now: now) == now)
    }

    @Test("A download stops at the announced size, says how far it is, and only follows allowed addresses")
    func downloadsWithinBounds() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ice-dl-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("Ice.dmg"), body = Data((0..<3_000_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        let server = try await TinyServer { path in
            switch path {
            case "/whole": (200, ["Content-Length": "\(body.count)"], body)
            // Doesn't say how much is coming.
            case "/unannounced": (200, [:], body)
            case "/elsewhere": (302, ["Location": "http://localhost:1/whole", "Content-Length": "0"], Data())
            default: (404, ["Content-Length": "4"], Data("gone".utf8))
            }
        }
        defer { server.stop() }
        let steps = Mutex<[Double]>([])
        func fetch(_ path: String, limit: Int, to file: URL? = nil) async throws -> Data {
            try await UpdateDownload.fetch(
                URL(string: "http://127.0.0.1:\(server.port)\(path)")!, to: file, limit: Int64(limit), patience: 20,
                isAllowed: { $0.host() == "127.0.0.1" }, progress: { step in steps.withLock { $0.append(step) } }
            )
        }
        #expect(try await fetch("/whole", limit: body.count, to: file).isEmpty)
        #expect(try Data(contentsOf: file) == body)
        let seen = steps.withLock { $0 }
        #expect(seen.last == 1 && seen == seen.sorted() && seen.count <= 101)
        #expect(try await fetch("/whole", limit: body.count) == body)
        for path in ["/whole", "/unannounced"] {
            await #expect(throws: AppUpdateError.sizeLimitExceeded) { try await fetch(path, limit: body.count - 1, to: file) }
            #expect((try? Data(contentsOf: file))?.count ?? 0 < body.count)
        }
        await #expect(throws: AppUpdateError.unavailable) { try await fetch("/nothing", limit: 100) }
        await #expect(throws: AppUpdateError.untrustedURL("localhost")) { try await fetch("/elsewhere", limit: 100) }
        // Somebody who changes their mind.
        let task = Task { try await fetch("/whole", limit: body.count) }
        task.cancel()
        await #expect(throws: (any Error).self) { try await task.value }
    }

    @Test("The question for a newer Ice says nothing about this Mac or its reader")
    func asksWithoutTelling() async throws {
        let server = try await TinyServer { _ in (200, ["Content-Length": "2"], Data("{}".utf8)) }
        defer { server.stop() }
        _ = try await UpdateDownload.fetch(URL(string: "http://127.0.0.1:\(server.port)/latest.json")!, limit: 100, patience: 20, isAllowed: { _ in true })
        let asked = server.asked.text.withLock { $0 }.lowercased()
        #expect(asked.contains("user-agent: ice\r\n") && asked.contains("accept-language: *\r\n"))
        #expect(!asked.contains("darwin") && !asked.contains("cfnetwork") && !asked.contains("cookie"))
    }

    @Test("The new Ice and the old one change places in one step, and nothing is left behind")
    func changesPlaces() throws {
        let files = FileManager.default, folder = files.temporaryDirectory.appendingPathComponent("ice-swap-\(UUID().uuidString)", isDirectory: true)
        defer { try? files.removeItem(at: folder) }
        let app = folder.appendingPathComponent("Ice.app", isDirectory: true), stage = AppUpdateFeed.stagingFolder(beside: app)
        let staged = stage.appendingPathComponent("Ice.app", isDirectory: true), other = folder.appendingPathComponent(".ice-update-notes")
        for (place, word) in [(app, "old"), (staged, "new"), (other, "not Ice’s")] {
            try files.createDirectory(at: place, withIntermediateDirectories: true)
            try Data(word.utf8).write(to: place.appendingPathComponent("marker"))
        }
        func marker(_ place: URL) -> String? { (try? Data(contentsOf: place.appendingPathComponent("marker"))).map { String(decoding: $0, as: UTF8.self) } }
        try AppUpdateFeed.exchange(staged, with: app)
        #expect(marker(app) == "new" && marker(staged) == "old")
        AppUpdateFeed.removeLeftovers(beside: app)
        #expect(marker(app) == "new" && !files.fileExists(atPath: stage.path) && marker(other) == "not Ice’s")
        // When it can't be done, the old one stays as it was.
        #expect(throws: AppUpdateError.self) { try AppUpdateFeed.exchange(staged, with: app) }
        #expect(marker(app) == "new")
    }

    @Test("What comes after quitting waits for exactly that")
    func waitsForTheEnd() async throws {
        // A process that starts the helper and lives on for a moment, as Ice does while it writes its last things.
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ice-end-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let done = folder.appendingPathComponent("done"), pipe = Pipe(), helper = Process()
        helper.executableURL = URL(fileURLWithPath: "/bin/sh")
        helper.arguments = ["-c", AppUpdateFeed.reopenScript.replacing("exec /usr/bin/open -n", with: "exec /usr/bin/touch"), done.path]
        helper.standardInput = pipe
        try helper.run()
        try await Task.sleep(for: .milliseconds(300))
        #expect(helper.isRunning && !FileManager.default.fileExists(atPath: done.path))
        // What the end of a process does to its files.
        try pipe.fileHandleForWriting.close()
        helper.waitUntilExit()
        #expect(helper.terminationStatus == 0 && FileManager.default.fileExists(atPath: done.path))
    }
}

/// Answers each request with what it is told to, and hangs up.
private final class TinyServer: Sendable {
    let port: UInt16
    private let listener: NWListener
    /// The last request, as it came.
    let asked: Asked

    final class Asked: Sendable { let text = Mutex("") }

    init(answer: @escaping @Sendable (String) -> (Int, [String: String], Data)) async throws {
        let listener = try NWListener(using: .tcp, on: .any)
        let asked = Asked()
        (self.listener, self.asked) = (listener, asked)
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, _, _ in
                asked.text.withLock { $0 = String(decoding: data ?? Data(), as: UTF8.self) }
                let path = String(decoding: data ?? Data(), as: UTF8.self).split(separator: " ").dropFirst().first.map(String.init) ?? "/"
                let (status, headers, body) = answer(path)
                let head = (["HTTP/1.1 \(status) X", "Connection: close"] + headers.map { "\($0): \($1)" }).joined(separator: "\r\n") + "\r\n\r\n"
                connection.send(content: Data(head.utf8) + body, isComplete: true, completion: .contentProcessed { _ in })
            }
        }
        port = await withCheckedContinuation { continuation in
            listener.stateUpdateHandler = { state in
                guard case .ready = state else { return }
                listener.stateUpdateHandler = nil
                continuation.resume(returning: listener.port?.rawValue ?? 0)
            }
            listener.start(queue: .global())
        }
    }

    func stop() { listener.cancel() }
}
