import Foundation
import IceKit
import OSLog

/// One connection to the system extension. It works once: when it ends, the coordinator makes a new one.
///
/// XPC calls it on its own queue, so nothing here belongs to the main actor.
nonisolated final class ExtensionLink: NSObject, IceAppClientXPCProtocol, @unchecked Sendable {
    private static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "ExtensionLink")

    /// What the extension sent. `confirm` tells it that a batch has arrived, so the next one may follow.
    struct Handlers: Sendable {
        var events: @Sendable (Data, _ confirm: @escaping @Sendable () -> Void) -> Void
        var packets: @Sendable (Data, _ confirm: @escaping @Sendable () -> Void) -> Void
        var status: @Sendable (Data) -> Void
        var captureStatus: @Sendable (Data) -> Void
        var prompt: @Sendable (Data) -> Void
        /// The extension is gone, or was never there. Can come more than once.
        var ended: @Sendable () -> Void
    }

    private let connection: NSXPCConnection
    private let handlers: Handlers

    init(_ handlers: Handlers) {
        self.handlers = handlers
        connection = NSXPCConnection(machServiceName: IceIdentifiers.machServiceName, options: [])
        super.init()
        // The extension gets the rules and the key that reads traffic. Nothing else may pose as it.
        connection.setCodeSigningRequirement(PeerIdentity.networkExtension)
        connection.remoteObjectInterface = IceXPCInterfaces.extensionInterface()
        connection.exportedInterface = IceXPCInterfaces.clientInterface()
        connection.exportedObject = self
        connection.invalidationHandler = handlers.ended
        connection.interruptionHandler = handlers.ended
        connection.activate()
    }

    func close() { connection.invalidate() }

    /// Runs `body` with the extension, or `failed` when it can't be reached.
    private func ask(_ failed: @escaping @Sendable (String) -> Void = { _ in }, _ body: (any IceExtensionXPCProtocol) -> Void) {
        let remote = connection.remoteObjectProxyWithErrorHandler { error in
            Self.logger.debug("The extension didn't answer: \(error.localizedDescription, privacy: .public)")
            failed(error.localizedDescription)
        }
        guard let remote = remote as? any IceExtensionXPCProtocol else { return failed("The extension speaks another language") }
        body(remote)
    }

    // MARK: - To the extension

    func register(reply: @escaping @Sendable (Bool) -> Void) { ask({ _ in reply(false) }) { $0.registerClient(reply: reply) } }

    func setWatched(_ isWatched: Bool) { ask { $0.setWatched(isWatched) } }

    func use(policy: Data) { ask { $0.updateDeepInspectPolicy(policy) { _ in } } }

    func use(firewall: Data) { ask { $0.updateFirewallPolicy(firewall) { _ in } } }

    func use(authority: Data, reply: @escaping @Sendable (Bool, String?) -> Void) {
        ask({ reply(false, $0) }) { $0.installCACredentials(authority, reply: reply) }
    }

    func startCapture(_ configuration: Data, reply: @escaping @Sendable (Bool, String?) -> Void) {
        ask({ reply(false, $0) }) { $0.startPacketCapture(configuration, reply: reply) }
    }

    func stopCapture(reply: @escaping @Sendable (Bool) -> Void) { ask({ _ in reply(false) }) { $0.stopPacketCapture(reply: reply) } }

    func captureStatus(reply: @escaping @Sendable (Data?) -> Void) { ask({ _ in reply(nil) }) { $0.fetchSnifferStatus(reply: reply) } }

    func answer(flowID: UUID, allow: Bool, remember: Bool) {
        ask { $0.resolveConnectionPrompt(flowID: flowID.uuidString, allow: allow, rememberRule: remember) { _ in } }
    }

    /// Answers as well when the extension can't be reached: then it keeps nothing, or can't be asked.
    func forgetEverything() async {
        await withCheckedContinuation { done in
            ask({ _ in done.resume() }) { $0.forgetEverything { done.resume() } }
        }
    }

    // MARK: - From the extension

    func receiveFlowEventsBatch(_ encodedEvents: Data, reply: @escaping @Sendable () -> Void) { handlers.events(encodedEvents, reply) }
    func receiveRuntimeStatus(_ encodedStatus: Data) { handlers.status(encodedStatus) }
    func receiveCapturedPacketsBatch(_ packets: Data, reply: @escaping @Sendable () -> Void) { handlers.packets(packets, reply) }
    func receiveSnifferStatus(_ encodedStatus: Data) { handlers.captureStatus(encodedStatus) }
    func receivePendingConnectionPrompt(_ encodedPrompt: Data) { handlers.prompt(encodedPrompt) }
}
