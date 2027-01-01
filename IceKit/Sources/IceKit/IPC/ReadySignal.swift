import Foundation
import notify

/// How the extension says that it has started. macOS doesn't tell the app, so it would have to ask again and again.
///
/// Any program can send this signal. All it does is make Ice try to connect, and who answers is checked as always
/// (``PeerIdentity``).
public final class ReadySignal: Sendable {
    public static let name = IceIdentifiers.extensionBundleID + ".ready"

    private let token: Int32

    /// Listens until this object is gone.
    public init?(_ name: String = name, on queue: DispatchQueue = .main, _ heard: @escaping @Sendable () -> Void) {
        var token: Int32 = 0
        guard notify_register_dispatch(name, &token, queue, { _ in heard() }) == NOTIFY_STATUS_OK else { return nil }
        self.token = token
    }

    deinit { notify_cancel(token) }

    public static func send(_ name: String = name) { notify_post(name) }
}
