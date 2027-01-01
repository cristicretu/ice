import Foundation

/// App -> System Extension XPC API.
@objc public protocol IceExtensionXPCProtocol {
    /// Asks for everything that happens, beginning with what happened while the app was closed.
    func registerClient(reply: @escaping @Sendable (Bool) -> Void)
    /// Whether anybody is looking. While nobody is, events come less often and wake both sides less.
    func setWatched(_ isWatched: Bool)
    func updateDeepInspectPolicy(_ encodedPolicy: Data, reply: @escaping @Sendable (Bool) -> Void)
    func updateFirewallPolicy(_ encodedPolicy: Data, reply: @escaping @Sendable (Bool) -> Void)
    func installCACredentials(_ encodedBundle: Data, reply: @escaping @Sendable (Bool, String?) -> Void)
    func fetchRuntimeStatus(reply: @escaping @Sendable (Data?) -> Void)
    func startPacketCapture(_ encodedConfig: Data, reply: @escaping @Sendable (Bool, String?) -> Void)
    func stopPacketCapture(reply: @escaping @Sendable (Bool) -> Void)
    func fetchSnifferStatus(reply: @escaping @Sendable (Data?) -> Void)
    func resolveConnectionPrompt(flowID: String, allow: Bool, rememberRule: Bool, reply: @escaping @Sendable (Bool) -> Void)
    /// Ice is about to be removed. Deletes everything the extension keeps on disk, and keeps nothing more until it gets settings
    /// again. The files belong to root, and macOS leaves them behind.
    func forgetEverything(reply: @escaping @Sendable () -> Void)
}

/// System Extension -> App XPC callback API.
@objc public protocol IceAppClientXPCProtocol {
    /// Replying says that the batch has arrived. Until then it isn't taken off the disk, and few others follow.
    func receiveFlowEventsBatch(_ encodedEvents: Data, reply: @escaping @Sendable () -> Void)
    func receiveRuntimeStatus(_ encodedStatus: Data)
    /// As written by ``PacketBatch``.
    func receiveCapturedPacketsBatch(_ packets: Data, reply: @escaping @Sendable () -> Void)
    func receiveSnifferStatus(_ encodedStatus: Data)
    func receivePendingConnectionPrompt(_ encodedPrompt: Data)
}

public enum IceXPCInterfaces {
    public static func extensionInterface() -> NSXPCInterface {
        NSXPCInterface(with: IceExtensionXPCProtocol.self)
    }

    public static func clientInterface() -> NSXPCInterface {
        NSXPCInterface(with: IceAppClientXPCProtocol.self)
    }
}

/// Local storage paths for Ice.
/// The SwiftUI app stores its SQLite database, policy, and CA bundle in the user's Application Support;
/// the System Extension persists its synced copy under its own Application Support directory (mode 0600).
public enum IceSharedContainer {
    public static var containerDirectory: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        return appSupport.appendingPathComponent(isDevCopy ? "Ice Dev" : "Ice", isDirectory: true)
    }

    /// The dev copy runs next to the installed app. It keeps its own data and never talks to the system extension.
    public static let isDevCopy = Bundle.main.object(forInfoDictionaryKey: "IceDevCopy") as? Bool == true

    public static var databaseURL: URL {
        containerDirectory.appendingPathComponent("ice.sqlite", isDirectory: false)
    }

    public static var caBundleURL: URL {
        containerDirectory.appendingPathComponent("ice-ca-bundle.json", isDirectory: false)
    }

    public static var policyURL: URL {
        containerDirectory.appendingPathComponent("ice-policy.json", isDirectory: false)
    }

    public static var firewallPolicyURL: URL {
        containerDirectory.appendingPathComponent("ice-firewall-policy.json", isDirectory: false)
    }

    public static var headlessSpoolURL: URL {
        containerDirectory.appendingPathComponent("headless-spool.jsonl", isDirectory: false)
    }
}
