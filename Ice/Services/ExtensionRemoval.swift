import Foundation
import IceKit
import OSLog
import SystemExtensions

/// Has macOS take the extension out. Works once.
final class ExtensionRemoval: NSObject, OSSystemExtensionRequestDelegate {
    private nonisolated static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "ExtensionRemoval")
    /// macOS doesn't hold on to whoever waits for its answer.
    private static var current: ExtensionRemoval?

    /// What macOS was asked last. The end of the question before may still come in.
    private var asked: ObjectIdentifier?
    /// What it means when macOS is done and said nothing else.
    private var atTheEnd = RemovalStep.Answer.gone
    private var done: CheckedContinuation<RemovalStep.Answer, Never>?

    static func run() async -> RemovalStep.Answer {
        guard current == nil else { return .kept(because: "macOS is still busy with it.") }
        let removal = ExtensionRemoval()
        current = removal
        defer { current = nil }
        // macOS wants the password before it looks whether there is anything to take out. This question is free.
        let id = IceIdentifiers.extensionBundleID
        // Without a clear no, it counts as being there: one that is forgotten goes on blocking.
        let isThere = RemovalStep.Answer.kept(because: "It is there.")
        if await removal.ask(.propertiesRequest(forExtensionWithIdentifier: id, queue: .main), atTheEnd: isThere) == .gone { return .gone }
        return await removal.ask(.deactivationRequest(forExtensionWithIdentifier: id, queue: .main), atTheEnd: .gone)
    }

    private func ask(_ request: OSSystemExtensionRequest, atTheEnd: RemovalStep.Answer) async -> RemovalStep.Answer {
        request.delegate = self
        self.atTheEnd = atTheEnd
        return await withCheckedContinuation {
            (asked, done) = (ObjectIdentifier(request), $0)
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    private func answer(_ answer: RemovalStep.Answer, to request: ObjectIdentifier) {
        guard request == asked else { return }
        done?.resume(returning: answer)
        done = nil
    }

    // MARK: - From macOS

    /// One that was taken out stays on the list until the next restart.
    nonisolated func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        let isThere = properties.contains { !$0.isUninstalling }
        let id = ObjectIdentifier(request)
        MainActor.assumeIsolated { answer(isThere ? .kept(because: "It is there.") : .gone, to: id) }
    }

    nonisolated func request(
        _ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties, withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction { .cancel }

    /// The password is asked for by macOS. There is nothing to do here but wait.
    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Self.logger.notice("macOS is done with the extension (\(result.rawValue, privacy: .public))")
        let id = ObjectIdentifier(request)
        MainActor.assumeIsolated { answer(atTheEnd, to: id) }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Self.logger.notice("macOS said no: \(error.localizedDescription, privacy: .public)")
        let result: RemovalStep.Answer = switch (error as? OSSystemExtensionError)?.code {
        // It never was there, or somebody deleted it in System Settings.
        case .extensionNotFound: .gone
        case .authorizationRequired, .requestCanceled: .kept(because: "It needs an administrator’s permission.")
        case .forbiddenBySystemPolicy: .kept(because: "Whoever manages this Mac doesn’t allow it.")
        default: .kept(because: error.localizedDescription)
        }
        let id = ObjectIdentifier(request)
        MainActor.assumeIsolated { answer(result, to: id) }
    }
}
