import AppKit
import IceKit
import OSLog
import UserNotifications

/// Sends a notification when there is something to look at. What is news, and when to tell it, is up to `NoticeQueue`.
@Observable
final class AlertNotificationManager: NSObject, UNUserNotificationCenterDelegate {
    /// What a clicked notification was about.
    struct Click: Sendable {
        let flowID: UUID?
        let kind: AnomalyKind?
        let since: Date
    }

    /// How macOS is asked and told. The checks put their own in, so that they never show anything.
    struct Outlet {
        /// Whether notifications may be sent. The first time, macOS asks the reader, and this takes until they answered.
        var ask: () async -> Bool
        /// The same without a question. True as well when nobody was asked yet.
        var isAllowed: () async -> Bool
        var tell: (NoticeQueue.Message) async -> Bool
        var takeBack: ([String]?) -> Void
    }

    private nonisolated static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "Notifications")
    private static let levelKey = "ice_notifications"

    var level: NoticeLevel {
        didSet {
            guard level != oldValue else { return }
            queue.level = level
            UserDefaults.standard.set(level.rawValue, forKey: Self.levelKey)
            // Whoever turns it on is there to answer macOS.
            if level != .nothing { Task { await checkPermission(asks: true) } }
        }
    }

    /// Off in System Settings.
    private(set) var isDenied = false

    /// During setup. What comes in is told after it.
    @ObservationIgnored var waits = false {
        didSet { if oldValue, !waits { schedule() } }
    }

    /// The answer from the setup page. macOS asks right after it, while the reader still knows why.
    func wants(_ isWanted: Bool) {
        if !isWanted { level = .nothing } else if level == .nothing { level = .everything } else { Task { await checkPermission(asks: true) } }
    }

    /// Called with what a clicked notification was about. A click can also be what launched Ice, and then it comes first.
    @ObservationIgnored var onOpen: ((Click) -> Void)? {
        didSet {
            guard let click = missed, let onOpen else { return }
            missed = nil
            onOpen(click)
        }
    }
    /// Whether the reader sees Ice’s window already.
    @ObservationIgnored var isWatched: () -> Bool = { false }
    @ObservationIgnored var save: ([NoticeQueue.Finding: Date]) -> Void = { _ in }
    @ObservationIgnored var outlet = Outlet.macOS

    @ObservationIgnored private var queue: NoticeQueue
    @ObservationIgnored private var missed: Click?
    @ObservationIgnored private var next: Task<Void, Never>?
    @ObservationIgnored private var frontObserver: (any NSObjectProtocol)?

    override init() {
        let saved = UserDefaults.standard.string(forKey: Self.levelKey).flatMap(NoticeLevel.init)
        // Earlier versions only knew serious things, and that was off until somebody turned it on. The dev copy has nothing
        // real to tell.
        let wantedSerious = UserDefaults.standard.bool(forKey: "ice_critical_notifications_enabled")
        let level = saved ?? (IceSharedContainer.isDevCopy ? .nothing : wantedSerious ? .serious : .everything)
        self.level = level
        queue = NoticeQueue(level: level)
        super.init()
        UNUserNotificationCenter.current().delegate = self
        // Back from System Settings, perhaps. macOS doesn’t say when the permission changes.
        frontObserver = NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in await self?.checkPermission() }
        }
    }

    // MARK: - Telling

    func notice(_ flags: [AnomalyFlag], of flow: NetworkFlow) {
        queue.add(flags, of: flow)
        schedule()
    }

    /// Sleeps until the next notification is due, and not at all while nothing waits.
    private func schedule() {
        guard !waits, next == nil, let due = queue.due else { return }
        next = Task { [weak self] in
            try? await Task.sleep(for: .seconds(max(0, due.timeIntervalSinceNow)))
            guard !Task.isCancelled else { return }
            await self?.tellNext()
            self?.next = nil
            self?.schedule()
        }
    }

    private func tellNext() async {
        guard !waits else { return }
        // What comes in while macOS waits for an answer is told together.
        guard await outlet.ask() else {
            isDenied = true
            // The next look is an hour away, or when Ice comes to the front.
            queue.rest(until: Date().addingTimeInterval(3_600))
            return
        }
        guard let message = queue.take() else { return }
        if await outlet.tell(message) { save(queue.told) }
    }

    func checkPermission(asks: Bool = false) async {
        guard level != .nothing else { return }
        let isAllowed = asks ? await outlet.ask() : await outlet.isAllowed()
        guard isDenied == isAllowed else { return }
        isDenied = !isAllowed
        guard isAllowed else { return }
        // What had to wait is told now.
        queue.rest(until: .now)
        next?.cancel()
        next = nil
        schedule()
    }

    func remember(_ told: [NoticeQueue.Finding: Date]) { queue.remember(told) }

    /// The reader said that this is fine.
    func drop(app: String, kind: AnomalyKind) {
        let ids = queue.drop(app: app, kind: kind)
        if !ids.isEmpty { outlet.takeBack(ids) }
    }

    /// The record was cleared, and what was told came from it.
    func forget() {
        queue.forget()
        save([:])
        outlet.takeBack(nil)
    }

    // MARK: - What macOS calls

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        guard response.actionIdentifier == UNNotificationDefaultActionIdentifier else { return }
        let info = response.notification.request.content.userInfo
        let click = Click(
            flowID: (info["flow"] as? String).flatMap(UUID.init(uuidString:)), kind: (info["kind"] as? String).flatMap(AnomalyKind.init),
            since: (info["since"] as? Double).map(Date.init(timeIntervalSince1970:)) ?? response.notification.date
        )
        await MainActor.run { if let onOpen { onOpen(click) } else { missed = click } }
    }

    /// Only asked while Ice is in front. With its window in sight, the reader sees it there.
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        await MainActor.run { isWatched() } ? [] : [.banner, .list, .sound]
    }

    fileprivate nonisolated static func isAllowed() async -> Bool {
        await UNUserNotificationCenter.current().notificationSettings().authorizationStatus != .denied
    }

    fileprivate nonisolated static func ask() async -> Bool {
        do {
            return try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
        } catch {
            logger.notice("macOS doesn’t allow notifications: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    fileprivate nonisolated static func post(_ message: NoticeQueue.Message) async -> Bool {
        let content = UNMutableNotificationContent()
        content.title = message.title
        content.subtitle = message.subtitle
        content.body = message.body
        var info: [String: Any] = ["since": message.since.timeIntervalSince1970]
        info["flow"] = message.flowID?.uuidString
        info["kind"] = message.kind?.rawValue
        content.userInfo = info
        // Only what is serious makes a sound.
        if message.isSerious { content.sound = .default }
        do {
            try await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: message.id, content: content, trigger: nil))
            return true
        } catch {
            logger.error("Could not send a notification: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }
}

extension AlertNotificationManager.Outlet {
    static let macOS = Self(
        ask: { await AlertNotificationManager.ask() },
        isAllowed: { await AlertNotificationManager.isAllowed() },
        tell: { await AlertNotificationManager.post($0) },
        takeBack: { ids in
            let center = UNUserNotificationCenter.current()
            if let ids { center.removeDeliveredNotifications(withIdentifiers: ids) } else { center.removeAllDeliveredNotifications() }
        }
    )
}
