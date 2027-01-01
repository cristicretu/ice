import AppKit
import IceKit

/// The way from the first launch to Ice seeing every connection. Takes the place of the list until then.
///
/// Every step is an answer from macOS, so it goes on by itself, whichever window the reader is in.
@Observable
final class Setup {
    private enum Progress: String { case begun, later, done }

    private static let key = "ice_setup"

    private(set) var isShown = false { didSet { settle() } }
    /// Until macOS has said whether the filter is on, a new reader sees an empty page, and not one that is about to go.
    private(set) var isDecided = false { didSet { settle() } }
    private(set) var isLate = false

    // What the last page asks. macOS is told when the reader is done with it, not before.
    var opensAtLogin = true
    var tellsWhatItFinds = true

    private var progress: Progress? {
        didSet { UserDefaults.standard.set(progress?.rawValue, forKey: Self.key) }
    }

    /// Begun since Ice was opened.
    @ObservationIgnored private var isUnderWay = false
    @ObservationIgnored private let coordinator: ExtensionCoordinator
    @ObservationIgnored private let integration: SystemIntegrationManager
    @ObservationIgnored private let notifications: AlertNotificationManager

    init(coordinator: ExtensionCoordinator, integration: SystemIntegrationManager, notifications: AlertNotificationManager) {
        (self.coordinator, self.integration, self.notifications) = (coordinator, integration, notifications)
        progress = UserDefaults.standard.string(forKey: Self.key).flatMap(Progress.init)
        tellsWhatItFinds = notifications.level != .nothing || IceSharedContainer.isDevCopy
        isDecided = progress == .done || progress == .later
        settle()
    }

    var stage: SetupStage {
        SetupStage(.init(
            isInApplications: coordinator.isRunningFromApplications, extension: coordinator.request, filter: coordinator.filterAnswer,
            isConnected: coordinator.isXPCConnected, filterRuns: coordinator.filterRuns, isLate: isLate
        ))
    }

    /// Ice doesn't see everything, and it isn't only that the extension hasn't answered yet.
    var isUnfinished: Bool {
        #if ICE_DEV
        if DemoTraffic.isOn, DemoSetup.stopsAt == nil { return false }
        #endif
        return stage != .done
    }

    /// Why macOS didn't turn the extension on.
    var problem: String? { coordinator.problem }

    // MARK: - When it is there

    /// Whoever had Ice before this page existed has been through all of it.
    func decide(isFilterOn: Bool) {
        guard !isDecided else { return }
        if isFilterOn, progress == nil { progress = .done } else { isShown = true }
        isDecided = true
    }

    func show() { isShown = true }

    /// Not now. The line at the bottom of the list leads back here.
    func leave() {
        guard isShown else { return }
        if progress != .done { progress = .later }
        isShown = false
    }

    /// The extension answers, and its filter runs. Whoever has been here before only came to turn it on again. Whoever said not now, and then
    /// turned it on in System Settings after all, gets the last page.
    func connected(say: (String) -> Void) {
        guard isShown || isUnderWay else { return }
        if progress == .done {
            isShown = false
            say("Ice sees every connection again.")
        } else {
            isShown = true
        }
        // The reader is still in System Settings, and what they were waiting for is here. macOS doesn't let an app take
        // the place of the one in front, but its window may come forward.
        if isUnderWay {
            NSApp.activate()
            NSApp.windows.first { $0.identifier?.rawValue == IceStore.mainWindow && $0.isVisible }?.orderFrontRegardless()
        }
        isUnderWay = false
    }

    // MARK: - What the reader does

    func turnOn() {
        if progress != .done { progress = .begun }
        (isLate, isUnderWay) = (false, true)
        coordinator.activateSystemExtension()
    }

    func openSystemSettings() {
        #if ICE_DEV
        if IceSharedContainer.isDevCopy { return coordinator.answerRehearsal() }
        #endif
        NSWorkspace.shared.open(Self.networkExtensions)
    }

    /// Straight to the sheet with the switch. Apple doesn't document it, so the page also says how to get there.
    private static let networkExtensions = URL(string: "x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier=com.apple.system_extension.network_extension.extension-point")!

    func showInFinder() { NSWorkspace.shared.activateFileViewerSelecting([Bundle.main.bundleURL]) }

    /// Usually it answers within a second or two. There is no event for one that doesn't.
    func waitForAnswer() async {
        guard stage == .connecting else { return }
        try? await Task.sleep(for: .seconds(10))
        if !Task.isCancelled, stage == .connecting { isLate = true }
    }

    func finish(say: (String) -> Void) {
        progress = .done
        if !IceSharedContainer.isDevCopy {
            if opensAtLogin != integration.isLaunchAtLoginEnabled { integration.setLaunchAtLogin(opensAtLogin) }
            if let error = integration.launchAtLoginError { say("Ice couldn’t be set to open when you log in. \(error)") }
            notifications.wants(tellsWhatItFinds)
        }
        isShown = false
    }

    /// While macOS asks one thing after the other, a question about notifications would be one too many.
    private func settle() { notifications.waits = isShown || !isDecided }
}
