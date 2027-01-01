#if ICE_DEV
import Foundation
import IceKit

/// The setup page in the dev copy, where nothing is ever asked of macOS.
///
/// `-demo-setup start` begins at the beginning, and every step waits for a click. Any other `SetupStage` goes there by itself and stays.
enum DemoSetup {
    static var stopsAt: SetupStage? { UserDefaults.standard.string(forKey: "demo-setup").flatMap(SetupStage.init) }

    static func begin(_ setup: Setup) {
        guard let stopsAt else { return }
        setup.show()
        if stopsAt != .start, stopsAt != .move { setup.turnOn() }
    }

    /// Plays “Remove Ice”, and removes nothing. `-demo-removal certificate` stops at that step the first time.
    static func take(_ step: RemovalStep) async -> RemovalStep.Answer {
        try? await Task.sleep(for: .seconds(0.7))
        guard UserDefaults.standard.string(forKey: "demo-removal") == "\(step)", !hasRefused else { return .gone }
        hasRefused = true
        return .kept(because: "It needs an administrator’s permission.")
    }

    private static var hasRefused = false

    /// `-demo-reading stopped` plays that somebody ended it in System Settings.
    static var isReadingStopped: Bool { IceSharedContainer.isDevCopy && UserDefaults.standard.string(forKey: "demo-reading") == "stopped" }

    /// `-demo-network hidden`, `denied`, `cable` or the name of a Wi-Fi network.
    static var network: (NetworkTrust.Network, NetworkProfileMonitor.NameAccess)? {
        switch UserDefaults.standard.string(forKey: "demo-network") {
        case nil: nil
        case "hidden": (.wiFi(name: nil, signature: "IPv4.Router=192.168.1.1;IPv4.RouterHardwareAddress=00:11:22:33:44:55"), .notAsked)
        case "denied": (.wiFi(name: nil, signature: "IPv4.Router=192.168.1.1;IPv4.RouterHardwareAddress=00:11:22:33:44:55"), .denied)
        case "cable": (.cable, .notAsked)
        case let name: (.wiFi(name: name, signature: "IPv4.Router=192.168.1.1;IPv4.RouterHardwareAddress=00:11:22:33:44:55"), .allowed)
        }
    }

    /// `-demo-update available`, `checking`, `downloading`, `ready`, `installing` or `uptodate` shows that state in Settings -> General without touching the network.
    static var updateState: UpdateManager.State? {
        let release = AppRelease(
            version: "0.2.0",
            build: 99,
            minimumOS: "27.0",
            url: URL(string: "https://download.ice.mihaicristian.dev/Ice.dmg")!,
            sha256: String(repeating: "a", count: 64),
            size: 12_000_000,
            notes: "Rules know who signed an app.\nA trusted Wi-Fi is known by its router, so another one with the same name gets none of its trust, wherever you are."
        )
        return switch UserDefaults.standard.string(forKey: "demo-update") {
        case "available": .available(release)
        case "checking": .checking
        case "downloading": .downloading(release, progress: 0.42)
        case "ready": .readyToInstall(release, stagedURL: URL(filePath: "/nowhere"))
        case "installing": .installing(release)
        case "uptodate": .upToDate
        default: nil
        }
    }
}
#endif
