import AppKit
import Foundation
import IceKit
import OSLog

/// Looks for a newer Ice, fetches it, makes sure that it is one, and lets the two change places.
///
/// It asks when the reader does, and by itself once a day, for as long as nobody turned that off.
@Observable
final class UpdateManager {
    enum State: Equatable {
        case idle
        case checking
        case upToDate
        case available(AppRelease)
        case downloading(AppRelease, progress: Double)
        case readyToInstall(AppRelease, stagedURL: URL)
        case installing(AppRelease)
        case unsupportedOS(AppRelease)
        case failed(String)

        /// A look by itself may only change what nobody is in the middle of.
        fileprivate var isInUse: Bool {
            switch self {
            case .checking, .downloading, .installing, .readyToInstall: true
            case .idle, .upToDate, .available, .unsupportedOS, .failed: false
            }
        }
    }

    private nonisolated static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "UpdateManager")
    private enum Key {
        static let isAutomatic = "ice_updates_check_automatically", lastTry = "ice_updates_last_try", lastAnswer = "ice_updates_last_checked_at"
    }

    private(set) var state = State.idle
    private(set) var lastCheckedAt: Date?

    var checksAutomatically: Bool {
        didSet {
            guard checksAutomatically != oldValue else { return }
            UserDefaults.standard.set(checksAutomatically, forKey: Key.isAutomatic)
            schedule()
        }
    }

    /// The newer Ice that all of this is about.
    var offered: AppRelease? {
        switch state {
        case .available(let release), .downloading(let release, _), .readyToInstall(let release, _), .installing(let release): release
        case .idle, .checking, .upToDate, .unsupportedOS, .failed: nil
        }
    }

    /// A newer Ice that can be had, for the menu bar.
    var newer: AppRelease? {
        switch state {
        case .available(let release), .readyToInstall(let release, _): release
        default: nil
        }
    }

    /// How a look at `latest.json` is made. The checks put their own here.
    @ObservationIgnored var fetchFeed: @Sendable (_ waits: Bool) async throws -> AppRelease = { try await UpdateManager.fetchReleaseFeed(waits: $0) }
    @ObservationIgnored private var scheduled: Task<Void, Never>?
    @ObservationIgnored private var work: Task<Void, Never>?
    @ObservationIgnored private var stagingRoot: URL?

    let currentVersion = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.0.0"
    let currentBuild = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String).flatMap(Int.init) ?? 0

    init() {
        let defaults = UserDefaults.standard
        checksAutomatically = defaults.object(forKey: Key.isAutomatic) as? Bool ?? true
        lastCheckedAt = defaults.object(forKey: Key.lastAnswer) as? Date
    }

    func start() {
        #if ICE_DEV
        if let demo = DemoSetup.updateState {
            state = demo
            return
        }
        #endif
        guard !IceSharedContainer.isDevCopy else { return }
        // The Ice from before this one, after an update.
        let app = Bundle.main.bundleURL
        if Self.isInPlace(app) { Task.detached(priority: .background) { AppUpdateFeed.removeLeftovers(beside: app) } }
        begin()
    }

    /// The first look is a day after the first launch: whoever has just got Ice has a new one, and time to turn this off.
    func begin() {
        if UserDefaults.standard.object(forKey: Key.lastTry) == nil { UserDefaults.standard.set(Date(), forKey: Key.lastTry) }
        schedule()
    }

    /// Ice quits, or is being removed. What was fetched and not installed goes, and is fetched again when it is wanted.
    func end() {
        scheduled?.cancel()
        // Then the old Ice is in there, and still running. The new one takes it away.
        if case .installing = state { return }
        work?.cancel()
        cleanUp()
    }

    // MARK: Looking

    /// Sleeps until exactly when the next look is due.
    func schedule() {
        scheduled?.cancel()
        scheduled = nil
        guard checksAutomatically else { return }
        scheduled = Task { [weak self] in
            while !Task.isCancelled {
                let due = AppUpdateFeed.nextCheck(after: UserDefaults.standard.object(forKey: Key.lastTry) as? Date)
                try? await Task.sleep(for: .seconds(max(0, due.timeIntervalSinceNow)), tolerance: .seconds(600))
                guard !Task.isCancelled, let self else { return }
                // Before the answer, so that no answer counts as well.
                UserDefaults.standard.set(Date(), forKey: Key.lastTry)
                await self.lookByItself()
            }
        }
    }

    private func lookByItself() async {
        do {
            let found = try await find(waits: true)
            if !state.isInUse { state = found }
        } catch {
            // Nobody asked, so nobody has to hear that it didn't work.
            Self.logger.notice("Looking for an update didn't work: \(error.localizedDescription, privacy: .public)")
        }
    }

    func checkNow() {
        guard !state.isInUse else { return }
        state = .checking
        work = Task { [weak self] in
            #if ICE_DEV
            if let demo = DemoSetup.updateState {
                try? await Task.sleep(for: .milliseconds(500))
                self?.state = demo
                return
            }
            #endif
            do {
                let found = try await self?.find(waits: false)
                self?.state = found ?? .idle
            } catch {
                self?.state = .failed(error.localizedDescription)
            }
        }
    }

    private func find(waits: Bool) async throws -> State {
        let release = try await fetchFeed(waits)
        lastCheckedAt = Date()
        UserDefaults.standard.set(lastCheckedAt, forKey: Key.lastAnswer)
        return switch AppUpdateFeed.evaluate(
            release: release, currentVersion: currentVersion, currentBuild: currentBuild, osVersion: ProcessInfo.processInfo.operatingSystemVersion
        ) {
        case .upToDate: .upToDate
        case .available(let update): .available(update)
        case .requiresNewerOS(let update): .unsupportedOS(update)
        }
    }

    @concurrent
    private nonisolated static func fetchReleaseFeed(waits: Bool) async throws -> AppRelease {
        try AppUpdateFeed.parse(await UpdateDownload.fetch(
            // A Mac that is offline now is online again some time today, and macOS says when.
            AppUpdateFeed.feedURL, limit: Int64(AppUpdateFeed.maxFeedBytes), patience: waits ? AppUpdateFeed.checkInterval / 2 : 20, waits: waits,
            isAllowed: AppUpdateFeed.isAllowedFeedURL
        ))
    }

    // MARK: Fetching

    func download(_ release: AppRelease) {
        guard !state.isInUse else { return }
        state = .downloading(release, progress: 0)
        cleanUp()
        let app = Bundle.main.bundleURL, build = currentBuild
        work = Task { [weak self] in
            #if ICE_DEV
            if IceSharedContainer.isDevCopy {
                for step in 1...10 {
                    try? await Task.sleep(for: .milliseconds(120))
                    self?.state = .downloading(release, progress: Double(step) / 10)
                }
                self?.state = .readyToInstall(release, stagedURL: URL(filePath: "/tmp/Ice-Demo.app"))
                return
            }
            #endif
            do {
                let staged = try await Self.fetchAndVerify(release, replacing: app, build: build) { [weak self] fraction in
                    Task { @MainActor [weak self] in
                        guard let self, case .downloading = self.state else { return }
                        self.state = .downloading(release, progress: fraction)
                    }
                }
                guard let self, !Task.isCancelled else { return AppUpdateFeed.removeLeftovers(beside: app) }
                stagingRoot = staged.deletingLastPathComponent()
                state = .readyToInstall(release, stagedURL: staged)
            } catch {
                Self.logger.error("The update can't be used: \(error.localizedDescription, privacy: .public)")
                self?.state = error is CancellationError ? .available(release) : .failed(error.localizedDescription)
            }
        }
    }

    private nonisolated static func isInPlace(_ app: URL) -> Bool { app.path.hasPrefix("/Applications/") }

    @concurrent
    private nonisolated static func fetchAndVerify(
        _ release: AppRelease, replacing app: URL, build: Int, progress: @escaping @Sendable (Double) -> Void
    ) async throws -> URL {
        let files = FileManager.default
        guard isInPlace(app) else { throw AppUpdateError.notInApplications }
        guard files.isWritableFile(atPath: app.deletingLastPathComponent().path), files.isWritableFile(atPath: app.path) else { throw AppUpdateError.notWritable }

        let folder = files.temporaryDirectory.appendingPathComponent("ice-update-\(UUID().uuidString)", isDirectory: true)
        try PrivateFile.makeFolder(folder)
        defer { try? files.removeItem(at: folder) }
        let image = folder.appendingPathComponent("Ice.dmg"), mount = folder.appendingPathComponent("mount", isDirectory: true)
        try PrivateFile.makeFolder(mount)

        try await UpdateDownload.fetch(release.url, to: image, limit: release.size, patience: 1_800, isAllowed: AppUpdateFeed.isAllowedDownloadURL, progress: progress)
        guard try AppUpdateFeed.sha256Hex(ofFileAt: image) == release.sha256 else { throw AppUpdateError.hashMismatch }

        try await run("/usr/bin/hdiutil", ["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", mount.path, image.path])
        let stage = AppUpdateFeed.stagingFolder(beside: app), staged = stage.appendingPathComponent("Ice.app", isDirectory: true)
        let result: Result<Void, any Error>
        do {
            // Looked through before anything of it is copied, and the copy again: that is the one that will run.
            try verify(mount.appendingPathComponent("Ice.app", isDirectory: true), release, build)
            try PrivateFile.makeFolder(stage)
            try await run("/usr/bin/ditto", [mount.appendingPathComponent("Ice.app").path, staged.path])
            try verify(staged, release, build)
            result = .success(())
        } catch {
            try? files.removeItem(at: stage)
            result = .failure(error)
        }
        try? await run("/usr/bin/hdiutil", ["detach", mount.path, "-force"])
        try result.get()
        return staged
    }

    private nonisolated static func verify(_ app: URL, _ release: AppRelease, _ build: Int) throws {
        try AppUpdateFeed.verifyDownloadedBundle(at: app, expectedBuild: release.build, expectedVersion: release.version, currentBuild: build)
    }

    // MARK: Installing

    func installAndRelaunch() {
        guard case .readyToInstall(let release, let staged) = state else { return }
        state = .installing(release)
        let app = Bundle.main.bundleURL, build = currentBuild
        work = Task { [weak self] in
            #if ICE_DEV
            if IceSharedContainer.isDevCopy {
                try? await Task.sleep(for: .seconds(1))
                self?.state = .upToDate
                return
            }
            #endif
            do {
                try await Self.putInPlace(staged, app, release, build)
            } catch {
                Self.logger.error("The update couldn't be installed: \(error.localizedDescription, privacy: .public)")
                self?.cleanUp()
                self?.state = .failed(error.localizedDescription)
                return
            }
            do {
                try AppUpdateFeed.reopenAfterQuitting(app)
            } catch {
                self?.state = .failed("Ice \(release.version) is in place. Quit Ice and open it again.")
                return
            }
            // Quitting writes what is still waiting, as always.
            NSApp.terminate(nil)
        }
    }

    /// It may have waited there for days, so it is looked through once more.
    @concurrent
    private nonisolated static func putInPlace(_ staged: URL, _ app: URL, _ release: AppRelease, _ build: Int) async throws {
        try verify(staged, release, build)
        try AppUpdateFeed.exchange(staged, with: app)
    }

    private func cleanUp() {
        if let stagingRoot { try? FileManager.default.removeItem(at: stagingRoot) }
        stagingRoot = nil
    }

    /// Runs one of the system's tools to its end.
    private nonisolated static func run(_ tool: String, _ arguments: [String]) async throws {
        let process = Process(), errors = Pipe()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = errors
        let status = try await withCheckedThrowingContinuation { continuation in
            process.terminationHandler = { continuation.resume(returning: $0.terminationStatus) }
            do { try process.run() } catch {
                process.terminationHandler = nil
                continuation.resume(throwing: error)
            }
        }
        guard status == 0 else {
            let words = String(decoding: errors.fileHandleForReading.availableData.prefix(500), as: UTF8.self).visible.trimmingCharacters(in: .whitespacesAndNewlines)
            throw AppUpdateError.invalidPackage(words.isEmpty ? "\(URL(fileURLWithPath: tool).lastPathComponent) ended with \(status)." : words)
        }
    }
}
