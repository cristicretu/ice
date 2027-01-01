import AppKit
import Foundation
import IceKit
import OSLog
import ServiceManagement

/// Manages macOS Launch at Login (`SMAppService.mainApp`) and installing/uninstalling
/// the bundled `ice-cli` forensic command-line helper into the user's `PATH`.
@Observable
final class SystemIntegrationManager {
    private static let logger = Logger(subsystem: "com.mihaicristian.ice", category: "SystemIntegration")

    private(set) var isLaunchAtLoginEnabled = false
    private(set) var launchAtLoginError: String?

    private(set) var bundledCLIPath: String?
    private(set) var installedCLIPath: String?
    private(set) var cliProblem: String?
    private(set) var isWorkingCLI = false

    private static let candidateInstallDirs = [
        "/opt/homebrew/bin",
        "/usr/local/bin"
    ]

    init() {
        refresh()
    }

    func refresh() {
        isLaunchAtLoginEnabled = (SMAppService.mainApp.status == .enabled)

        let candidates = [
            Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/ice-cli").path,
            Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/ice-cli").path
        ]
        bundledCLIPath = candidates.first { FileManager.default.isExecutableFile(atPath: $0) }

        installedCLIPath = Self.candidateInstallDirs
            .map { "\($0)/ice-cli" }
            .first { FileManager.default.fileExists(atPath: $0) }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        launchAtLoginError = nil
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            isLaunchAtLoginEnabled = (SMAppService.mainApp.status == .enabled)
        } catch {
            launchAtLoginError = error.localizedDescription
            Self.logger.error("Launch at login update failed: \(error.localizedDescription, privacy: .public)")
            isLaunchAtLoginEnabled = (SMAppService.mainApp.status == .enabled)
        }
    }

    func installCLI() {
        guard let source = bundledCLIPath else { return }
        cliProblem = nil

        // Homebrew's folder belongs to the reader, so nobody has to type a password for it.
        for folder in Self.candidateInstallDirs where FileManager.default.isWritableFile(atPath: folder) {
            let link = "\(folder)/ice-cli"
            do {
                if FileManager.default.fileExists(atPath: link) { try FileManager.default.removeItem(atPath: link) }
                try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: source)
                installedCLIPath = link
                return
            } catch {
                Self.logger.debug("Couldn't put a link at \(link, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }
        changeAsAdministrator("mkdir -p /usr/local/bin && ln -sf \(Self.quoted(source)) /usr/local/bin/ice-cli")
    }

    func uninstallCLI() {
        guard let link = installedCLIPath else { return }
        cliProblem = nil
        if FileManager.default.isWritableFile(atPath: (link as NSString).deletingLastPathComponent) {
            do { try FileManager.default.removeItem(atPath: link) } catch { cliProblem = error.localizedDescription }
            refresh()
        } else {
            changeAsAdministrator("rm -f \(Self.quoted(link))")
        }
    }

    /// The same for when Ice goes, and says whether it worked.
    func removeCLI() async -> RemovalStep.Answer {
        refresh()
        guard installedCLIPath != nil else { return .gone }
        uninstallCLI()
        await cliChange?.value
        guard let left = installedCLIPath else { return .gone }
        return .kept(because: cliProblem ?? "Taking ice-cli out of \((left as NSString).deletingLastPathComponent) needs an administrator’s permission.")
    }

    @ObservationIgnored private var cliChange: Task<Void, Never>?

    private func changeAsAdministrator(_ command: String) {
        isWorkingCLI = true
        cliChange = Task {
            cliProblem = await Self.runAsAdministrator(command)
            isWorkingCLI = false
            refresh()
        }
    }

    private static func quoted(_ path: String) -> String { "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    /// What went wrong. Nil when nothing did, and when the reader changed their mind.
    @concurrent
    private static func runAsAdministrator(_ command: String) async -> String? {
        let text = command.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        var error: NSDictionary?
        NSAppleScript(source: "do shell script \"\(text)\" with administrator privileges")?.executeAndReturnError(&error)
        guard let error, error[NSAppleScript.errorNumber] as? Int != Int(userCanceledErr) else { return nil }
        return error[NSAppleScript.errorMessage] as? String ?? "macOS didn’t allow it."
    }
}
