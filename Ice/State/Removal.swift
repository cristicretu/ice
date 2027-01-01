import AppKit
import IceKit

/// “Remove Ice” in Settings: takes off this Mac what Ice put on it, and then Ice itself.
///
/// Finder says that it takes the extension along when Ice goes to the Trash, and doesn't (macOS 27.3). It would go on blocking,
/// with nobody there to turn it off.
@Observable
final class Removal {
    private(set) var isUnderWay = false
    /// What has to stay, and why. Another try goes on from there.
    private(set) var problem: String?

    @ObservationIgnored private let take: (RemovalStep) async -> RemovalStep.Answer
    /// Everything is gone. Ice has nothing left to do.
    @ObservationIgnored private let end: () -> Void

    init(take: @escaping (RemovalStep) async -> RemovalStep.Answer, end: @escaping () -> Void) {
        (self.take, self.end) = (take, end)
    }

    func begin() {
        guard !isUnderWay else { return }
        (isUnderWay, problem) = (true, nil)
        Task {
            let kept = await RemovalStep.takeAll { await take($0) }
            isUnderWay = false
            guard let kept else { return end() }
            problem = Self.words(for: kept.step, kept.reason)
        }
    }

    private static func words(for step: RemovalStep, _ reason: String) -> String {
        switch step {
        case .extension: "Nothing has changed. \(reason)"
        case .certificate: "The extension is gone, but this Mac still trusts Ice’s certificate. \(reason)"
        case .commandLineTool, .loginItem: "The extension is gone, the rest is still here. \(reason)"
        case .files: "Everything else is gone. Move Ice to the Trash yourself. \(reason)"
        }
    }

    // MARK: - The files

    private static var icon: NSImage?

    /// To the Trash and not away for good: whoever changes their mind finds the record and the rules there. The app goes first.
    /// If it has to stay, it keeps its record.
    static func trashFiles() -> RemovalStep.Answer {
        // For the last message. Once the app is in the Trash, macOS finds no picture for it any more.
        var twice = CGRect(x: 0, y: 0, width: 128, height: 128)
        icon = NSApp.applicationIconImage.cgImage(forProposedRect: &twice, context: nil, hints: nil).map { NSImage(cgImage: $0, size: CGSize(width: 64, height: 64)) }
        do {
            try FileManager.default.trashItem(at: Bundle.main.bundleURL, resultingItemURL: nil)
        } catch {
            return .kept(because: error.localizedDescription)
        }
        let folder = IceSharedContainer.containerDirectory
        if FileManager.default.fileExists(atPath: folder.path) { try? FileManager.default.trashItem(at: folder, resultingItemURL: nil) }
        if let id = Bundle.main.bundleIdentifier { UserDefaults.standard.removePersistentDomain(forName: id) }
        return .gone
    }

    /// The last word, because the window and the menu bar item vanish right after it.
    static func sayGoodbye() {
        let alert = NSAlert()
        alert.messageText = "Ice is off this Mac"
        alert.informativeText = "The app and everything it recorded are in the Trash."
        alert.icon = icon
        alert.addButton(withTitle: "Quit")
        NSApp.activate()
        alert.runModal()
    }
}
