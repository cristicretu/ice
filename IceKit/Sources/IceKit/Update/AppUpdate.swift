import CryptoKit
import Darwin
import Foundation
import Security
import Synchronization

/// A published release of Ice described by `https://download.ice.mihaicristian.dev/latest.json`.
public struct AppRelease: Equatable, Codable, Sendable {
    public let version: String
    public let build: Int
    public let minimumOS: String
    public let url: URL
    public let sha256: String
    public let size: Int64
    public let publishedAt: Date?
    public let notes: String?

    public init(
        version: String,
        build: Int,
        minimumOS: String,
        url: URL,
        sha256: String,
        size: Int64,
        publishedAt: Date? = nil,
        notes: String? = nil
    ) {
        self.version = version
        self.build = build
        self.minimumOS = minimumOS
        self.url = url
        self.sha256 = sha256
        self.size = size
        self.publishedAt = publishedAt
        self.notes = notes
    }
}

/// Strictly parsed semantic / macOS version (`major.minor.patch`) safe against arbitrary untrusted input.
public struct AppVersion: Equatable, Comparable, Sendable, CustomStringConvertible {
    public let major: Int
    public let minor: Int
    public let patch: Int

    public init?(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= 32 else { return nil }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...3).contains(parts.count) else { return nil }
        var nums: [Int] = []
        nums.reserveCapacity(3)
        for part in parts {
            guard !part.isEmpty, part.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                  let value = Int(part), value >= 0, value <= 99_999 else { return nil }
            nums.append(value)
        }
        major = nums[0]
        minor = nums.count > 1 ? nums[1] : 0
        patch = nums.count > 2 ? nums[2] : 0
    }

    public init(_ os: OperatingSystemVersion) {
        major = os.majorVersion
        minor = os.minorVersion
        patch = os.patchVersion
    }

    public var description: String {
        patch == 0 ? "\(major).\(minor)" : "\(major).\(minor).\(patch)"
    }

    public static func < (lhs: AppVersion, rhs: AppVersion) -> Bool {
        (lhs.major, lhs.minor, lhs.patch) < (rhs.major, rhs.minor, rhs.patch)
    }
}

public enum AppUpdateError: Error, LocalizedError, Equatable, Sendable {
    case invalidFeed(String)
    case unavailable
    case untrustedURL(String)
    case sizeLimitExceeded
    case hashMismatch
    case invalidPackage(String)
    case untrustedSignature(String)
    case notNewer
    case unsupportedOS(required: String)
    case notInApplications
    case notWritable
    case notReplaced(String)

    public var errorDescription: String? {
        switch self {
        case .invalidFeed(let detail): "Couldn’t read the update information. \(detail)"
        case .unavailable: "The update server isn’t available right now."
        case .untrustedURL(let detail): "Refused an untrusted update address. \(detail)"
        case .sizeLimitExceeded: "The update file is larger than allowed."
        case .hashMismatch: "The downloaded file doesn’t match its checksum."
        case .invalidPackage(let detail): "The update isn’t a valid Ice app. \(detail)"
        case .untrustedSignature(let detail): "The update isn’t validly signed by Ice’s developer. \(detail)"
        case .notNewer: "This update isn’t newer than the Ice you already have."
        case .unsupportedOS(let required): "This update needs macOS \(required) or later."
        case .notInApplications: "Move Ice to Applications before updating."
        case .notWritable: "This user may not change what is in Applications. An administrator can install the new version from ice.mihaicristian.dev."
        case .notReplaced(let detail): "The new version couldn’t be put in place, so this one stays. \(detail)"
        }
    }
}

/// What makes a file a newer Ice, and how it takes the place of this one. `UpdateManager` in the app does the asking.
///
/// 1. It comes over HTTPS from Ice's own address, also after a redirect.
/// 2. It has the size and the SHA-256 that `latest.json` says, a higher build number, and an extension of the same build.
/// 3. Ice's developer signed it for the public, app and extension each. This is what counts: whoever gets hold of the server
///    can change the first two, but can't sign.
public enum AppUpdateFeed {
    public enum Availability: Equatable, Sendable {
        case upToDate
        case available(AppRelease)
        case requiresNewerOS(AppRelease)
    }

    public static let feedURL = URL(string: "https://download.ice.mihaicristian.dev/latest.json")!
    public static let allowedHosts: Set<String> = ["download.ice.mihaicristian.dev", "ice.mihaicristian.dev"]
    public static let maxFeedBytes = 64 * 1024
    public static let maxPackageBytes: Int64 = 50 * 1024 * 1024
    private static let maxNotesLength = 4_000
    /// `kSecCSNoNetworkAccess` — verification must not trigger network traffic of its own.
    private static let noNetworkAccess: UInt32 = 1 << 29

    public static func isAllowedFeedURL(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https",
              let host = url.host?.lowercased(),
              allowedHosts.contains(host),
              url.user == nil, url.password == nil else { return false }
        return true
    }

    public static func isAllowedDownloadURL(_ url: URL) -> Bool {
        guard isAllowedFeedURL(url) else { return false }
        return url.pathExtension.lowercased() == "dmg"
    }

    /// Parses and validates an untrusted `latest.json` payload.
    public static func parse(_ data: Data) throws -> AppRelease {
        guard !data.isEmpty, data.count <= maxFeedBytes else {
            throw AppUpdateError.invalidFeed("The file size isn’t valid.")
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let raw: AppRelease
        do {
            raw = try decoder.decode(AppRelease.self, from: data)
        } catch {
            throw AppUpdateError.invalidFeed("It isn’t valid JSON.")
        }

        let version = raw.version.trimmingCharacters(in: .whitespacesAndNewlines)
        guard AppVersion(version) != nil else {
            throw AppUpdateError.invalidFeed("The version number isn’t valid.")
        }
        guard raw.build > 0, raw.build <= 1_000_000 else {
            throw AppUpdateError.invalidFeed("The build number isn’t valid.")
        }
        let minimumOS = raw.minimumOS.trimmingCharacters(in: .whitespacesAndNewlines)
        guard AppVersion(minimumOS) != nil else {
            throw AppUpdateError.invalidFeed("The minimum macOS version isn’t valid.")
        }
        guard isAllowedDownloadURL(raw.url) else {
            throw AppUpdateError.untrustedURL(raw.url.host ?? "unknown host")
        }
        let normalizedSHA = raw.sha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidSHA256Hex(normalizedSHA) else {
            throw AppUpdateError.invalidFeed("The checksum isn’t a valid SHA-256 hex string.")
        }
        guard raw.size > 0, raw.size <= maxPackageBytes else {
            throw AppUpdateError.sizeLimitExceeded
        }
        let cleanNotes: String? = raw.notes.flatMap { text in
            let cleaned = String(text.visible.trimmingCharacters(in: .whitespacesAndNewlines).prefix(maxNotesLength))
            return cleaned.isEmpty ? nil : cleaned
        }

        return AppRelease(
            version: version,
            build: raw.build,
            minimumOS: minimumOS,
            url: raw.url,
            sha256: normalizedSHA,
            size: raw.size,
            publishedAt: raw.publishedAt,
            notes: cleanNotes
        )
    }

    public static let checkInterval: TimeInterval = 24 * 3_600

    /// When to look by itself again: a day after the last try, whatever came of it. Counting from the last answer instead would
    /// ask without a pause for as long as there is none.
    public static func nextCheck(after lastTry: Date?, now: Date = Date()) -> Date {
        // A clock that was set back mustn't put it off for years.
        guard let lastTry, lastTry <= now else { return now }
        return max(now, lastTry.addingTimeInterval(checkInterval))
    }

    /// Decides whether `release` is newer than the running Ice and compatible with this Mac's macOS version.
    ///
    /// macOS replaces a System Extension only when `CFBundleVersion` is strictly higher, so `release.build > currentBuild`
    /// is always required even if marketing version strings differ.
    public static func evaluate(
        release: AppRelease,
        currentVersion: String,
        currentBuild: Int,
        osVersion: OperatingSystemVersion
    ) -> Availability {
        guard release.build > currentBuild else { return .upToDate }
        if let current = AppVersion(currentVersion), let candidate = AppVersion(release.version), candidate < current {
            return .upToDate
        }
        if let required = AppVersion(release.minimumOS), AppVersion(osVersion) < required {
            return .requiresNewerOS(release)
        }
        return .available(release)
    }

    /// Streams a file in 256 KB chunks and returns its lowercase SHA-256 hex digest.
    public static func sha256Hex(ofFileAt url: URL) throws -> String {
        let fd = open(url.path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { throw AppUpdateError.invalidPackage("Couldn’t open the downloaded file.") }
        defer { Darwin.close(fd) }
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 256 * 1024, alignment: 16)
        defer { buffer.deallocate() }
        var hasher = SHA256()
        var total: Int64 = 0
        while true {
            let count = Darwin.read(fd, buffer.baseAddress, buffer.count)
            if count < 0 {
                if errno == EINTR { continue }
                throw AppUpdateError.invalidPackage("Couldn’t read the downloaded file.")
            }
            if count == 0 { break }
            total &+= Int64(count)
            if total > maxPackageBytes { throw AppUpdateError.sizeLimitExceeded }
            hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: buffer[..<count]))
        }
        return hex(hasher.finalize())
    }

    /// Validates that a downloaded `Ice.app` bundle has matching version/build/extension Mach service metadata and,
    /// when `verifyCodeSignature` is true, is strictly signed by Ice's Apple Developer ID without `get-task-allow`.
    public static func verifyDownloadedBundle(
        at appURL: URL,
        expectedBuild: Int,
        expectedVersion: String,
        currentBuild: Int,
        verifyCodeSignature: Bool = true
    ) throws {
        guard expectedBuild > currentBuild else { throw AppUpdateError.notNewer }
        let appPlistURL = appURL.appendingPathComponent("Contents/Info.plist")
        guard let appPlist = readPlist(at: appPlistURL) else {
            throw AppUpdateError.invalidPackage("Missing Info.plist.")
        }
        let bundleID = appPlist["CFBundleIdentifier"] as? String
        guard bundleID == IceIdentifiers.appBundleID else {
            throw AppUpdateError.invalidPackage("Unexpected bundle identifier.")
        }
        let buildString = appPlist["CFBundleVersion"] as? String
        guard let build = buildString.flatMap(Int.init), build == expectedBuild, build > currentBuild else {
            throw AppUpdateError.invalidPackage("Build number doesn’t match the release.")
        }
        let versionString = appPlist["CFBundleShortVersionString"] as? String
        guard versionString == expectedVersion else {
            throw AppUpdateError.invalidPackage("Version doesn’t match the release.")
        }

        // Verify the embedded System Extension agrees on build number and Mach service name (same check as check-build.sh).
        let sysExtDir = appURL.appendingPathComponent("Contents/Library/SystemExtensions")
        let extensions = ((try? FileManager.default.contentsOfDirectory(at: sysExtDir, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == "systemextension" }
        guard extensions.count == 1, let extensionURL = extensions.first else {
            throw AppUpdateError.invalidPackage("Missing network system extension.")
        }
        guard let extPlist = readPlist(at: extensionURL.appendingPathComponent("Contents/Info.plist")) else {
            throw AppUpdateError.invalidPackage("Missing extension Info.plist.")
        }
        let extBuild = extPlist["CFBundleVersion"] as? String
        let neDict = extPlist["NetworkExtension"] as? [String: Any]
        let machService = neDict?["NEMachServiceName"] as? String ?? ""
        guard extBuild == "\(expectedBuild)", machService.hasSuffix(".xpc.v\(expectedBuild)") else {
            throw AppUpdateError.invalidPackage("The app and its extension don’t share build \(expectedBuild).")
        }

        if verifyCodeSignature {
            try verifyStrictCodeSignature(at: appURL, requirement: PeerIdentity.app + forThePublic)
            try verifyStrictCodeSignature(at: extensionURL, requirement: PeerIdentity.networkExtension + forThePublic)
        }
    }

    /// Signed with Developer ID, and not with a certificate for trying things out, which every member of a team can get.
    static let forThePublic = " and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"

    /// Strict offline nested signature verification against an Apple designated code requirement, refusing `get-task-allow`.
    public static func verifyStrictCodeSignature(at url: URL, requirement: String) throws {
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            throw AppUpdateError.untrustedSignature("Could not inspect signature (\(createStatus)).")
        }
        var req: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req else {
            throw AppUpdateError.untrustedSignature("Could not compile code requirement.")
        }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate | noNetworkAccess)
        let validStatus = SecStaticCodeCheckValidity(code, flags, req)
        guard validStatus == errSecSuccess else {
            throw AppUpdateError.untrustedSignature("Signature check failed (\(validStatus)).")
        }
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any] else {
            throw AppUpdateError.untrustedSignature("Could not read signing entitlements.")
        }
        if let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any],
           let getTaskAllow = entitlements["com.apple.security.get-task-allow"] as? Bool,
           getTaskAllow {
            throw AppUpdateError.untrustedSignature("Refusing a debug-signed build (get-task-allow).")
        }
    }

    // MARK: In its place

    /// The new Ice waits in a folder like this beside the old one, so that the two can change places in one step.
    private static let stagePrefix = ".ice-update-"

    public static func stagingFolder(beside app: URL) -> URL {
        app.deletingLastPathComponent().appendingPathComponent("\(stagePrefix)\(UUID().uuidString)", isDirectory: true)
    }

    /// Takes away what an update left: the old Ice, or a new one that was never installed.
    public static func removeLeftovers(beside app: URL) {
        let folder = app.deletingLastPathComponent()
        for name in (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        where name.hasPrefix(stagePrefix) && UUID(uuidString: String(name.dropFirst(stagePrefix.count))) != nil {
            try? FileManager.default.removeItem(at: folder.appendingPathComponent(name, isDirectory: true))
        }
    }

    /// The two change places at once. There is no moment without an Ice in Applications, whatever happens in between.
    public static func exchange(_ staged: URL, with app: URL) throws {
        guard renamex_np(staged.path, app.path, UInt32(RENAME_SWAP)) == 0 else {
            throw AppUpdateError.notReplaced(String(cString: strerror(errno)))
        }
    }

    /// Opens Ice again once this process has ended. The script reads from a pipe that this process holds open, and that ends with it.
    /// `-n`, because macOS may still list the one that just quit.
    static let reopenScript = "read -r _; exec /usr/bin/open -n \"$0\""

    public static func reopenAfterQuitting(_ app: URL) throws {
        try whenThisProcessEnds(run: reopenScript, app.path)
    }

    static func whenThisProcessEnds(run script: String, _ argument: String) throws {
        let helper = Process(), pipe = Pipe()
        helper.executableURL = URL(fileURLWithPath: "/bin/sh")
        helper.arguments = ["-c", script, argument]
        helper.standardInput = pipe
        helper.standardOutput = FileHandle.nullDevice
        helper.standardError = FileHandle.nullDevice
        try helper.run()
        // Nobody writes to it, and it stays open until this process is gone.
        waitingPipes.withLock { $0.append(pipe) }
    }

    private static let waitingPipes = Mutex<[Pipe]>([])

    private static func readPlist(at url: URL) -> [String: Any]? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
    }

    private static func isValidSHA256Hex(_ text: String) -> Bool {
        guard text.utf8.count == 64 else { return false }
        return text.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    private static let hexDigits = Array("0123456789abcdef".utf8)
    private static func hex(_ bytes: some Sequence<UInt8>) -> String {
        String(decoding: bytes.flatMap { [hexDigits[Int($0 >> 4)], hexDigits[Int($0 & 0xF)]] }, as: UTF8.self)
    }
}
