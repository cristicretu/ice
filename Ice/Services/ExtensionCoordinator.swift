import Foundation
import IceKit
import NetworkExtension
import OSLog
import SystemExtensions

/// Turns the system extension and its two providers on and off, and keeps the connection to it.
///
/// What the extension sends is unpacked away from the main actor and handed over in the order it came.
@Observable
final class ExtensionCoordinator: NSObject {
    private nonisolated static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "ExtensionCoordinator")

    /// What macOS said about the extension the last time Ice asked for it.
    private(set) var request = SetupStage.Facts.Extension.off
    private(set) var filterAnswer = SetupStage.Facts.Filter.off
    /// Why the extension isn't on, if macOS refused it.
    private(set) var problem: String?
    private(set) var isFilterEnabled = false { didSet { if isFilterEnabled { filterAnswer = .on } else if filterAnswer == .on { filterAnswer = .off } } }
    private(set) var isProxyEnabled = false
    private(set) var isXPCConnected = false
    /// What the extension says about its filter. Nil until macOS had the time to start it.
    private(set) var filterRuns: Bool?
    /// Only then does Ice see every connection. That the filter is set up doesn't mean that macOS runs it.
    var isWatching: Bool { isXPCConnected && filterRuns == true }
    /// The extension sees the connections, or will in a moment. It goes on answering when somebody turned its filter off, or when
    /// macOS doesn't start it, and sees nothing then.
    var isInCharge: Bool { isXPCConnected && isFilterEnabled && filterRuns != false }
    private(set) var runtimeStatus = ExtensionRuntimeStatus()
    /// Why nothing is read although the reader wants it.
    private(set) var readingProblem: String?
    private(set) var certificateProblem: String?

    var isRunningFromApplications: Bool {
        #if ICE_DEV
        if IceSharedContainer.isDevCopy { return DemoSetup.stopsAt != .move }
        #endif
        return Bundle.main.bundlePath.hasPrefix("/Applications/")
    }

    @ObservationIgnored var onFlowEvents: (([FlowEvent]) -> Void)?
    @ObservationIgnored var onXPCConnected: (() -> Void)?
    /// Called once, when macOS has said whether the filter is on.
    @ObservationIgnored var onFilterKnown: ((Bool) -> Void)?
    /// Called when the extension has its filter, and when macOS doesn't start it.
    @ObservationIgnored var onFilterRuns: ((Bool) -> Void)?
    /// The filter is off, so nothing will come from the extension until somebody turns it on.
    @ObservationIgnored var onFilterOff: (() -> Void)?
    /// Whether nothing is read although the reader wants it.
    @ObservationIgnored var onReadingStopped: ((Bool) -> Void)?
    /// Takes a ``PacketBatch`` and a closure that confirms it. Called on XPC's queue.
    @ObservationIgnored var onCapturedPackets: (@Sendable (Data, @escaping @Sendable () -> Void) -> Void)?
    @ObservationIgnored var onSnifferStatusChanged: ((SnifferStatus) -> Void)?
    @ObservationIgnored var onPendingConnectionPrompt: ((PendingConnectionPrompt) -> Void)?

    /// Whether anybody is looking at live traffic. While nobody is, the extension sends less often.
    @ObservationIgnored var isWatched = true {
        didSet {
            guard isWatched != oldValue else { return }
            link?.setWatched(isWatched)
            if isWatched { connectIfNeeded() }
        }
    }

    @ObservationIgnored private var link: ExtensionLink?
    /// Tells callbacks of a connection that has been replaced from those of the one in use.
    @ObservationIgnored private var linkID = UUID()
    @ObservationIgnored private var retry: Task<Void, Never>?
    @ObservationIgnored private var readySignal: ReadySignal?
    /// Once is enough for as long as this version runs. Saving the filter's setting would ask again each time.
    @ObservationIgnored private var hasAskedForExtension = false
    /// The extension said that it has started while a connection was being made, which may have been too early for it.
    @ObservationIgnored private var isReadyAgain = false
    @ObservationIgnored private var incoming: Pipeline<Message, Arrival?>?
    /// Encodes, saves and sends settings in the order they were made. An imported block list takes a while.
    @ObservationIgnored private let outbox = DispatchQueue(label: "com.mihaicristian.ice.settings", qos: .userInitiated)
    @ObservationIgnored private var policy = DeepInspectPolicy()
    @ObservationIgnored private var proxyTask: Task<Void, Never>?
    @ObservationIgnored private var proxy: NETransparentProxyManager?
    @ObservationIgnored private var proxyObserver: (any NSObjectProtocol)?
    @ObservationIgnored private var proxyRetry: Task<Void, Never>?
    @ObservationIgnored private var readerStart = ReaderStart()
    @ObservationIgnored private var saidItIsStopped: Bool?
    /// The reader asked for the extension, so its providers go on as soon as macOS has let it in.
    @ObservationIgnored private var turnsProvidersOn = false
    @ObservationIgnored private var filterWait: Task<Void, Never>?
    @ObservationIgnored private var hasSavedFilterAgain = false
    /// The extension is being taken out.
    @ObservationIgnored private var isLeaving = false
    @ObservationIgnored private var configurationObserver: (any NSObjectProtocol)?

    private nonisolated enum Message: Sendable {
        case events(Data, @Sendable () -> Void)
        case status(Data)
        case captureStatus(Data)
        case prompt(Data)
    }

    private nonisolated enum Arrival: Sendable {
        case events([FlowEvent], @Sendable () -> Void)
        case status(ExtensionRuntimeStatus)
        case captureStatus(SnifferStatus)
        case prompt(PendingConnectionPrompt)
    }

    // MARK: - Turning it on

    /// Call it once the saved rules are known: they are the first thing the extension gets.
    func bootstrap(policy: DeepInspectPolicy) {
        self.policy = policy
        #if ICE_DEV
        if DemoSetup.isReadingStopped { startAgain(after: nil) }
        #endif
        guard !IceSharedContainer.isDevCopy else { return }
        incoming = Pipeline(Self.unpack) { [weak self] in if let arrival = $0 { self?.take(arrival) } }

        // Somebody turned the filter on or off in System Settings, or the reader answered the question whether it may filter.
        configurationObserver = NotificationCenter.default.addObserver(forName: .NEFilterConfigurationDidChange, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.configurationChanged() }
        }
        readySignal = ReadySignal { [weak self] in MainActor.assumeIsolated { self?.extensionStarted() } }

        Task {
            await refreshNetworkExtensionPreferences()
            onFilterKnown?(isFilterEnabled)
            // An activation request replaces an older version. It goes first: a connection opened now would hold on to that one.
            if isFilterEnabled, isRunningFromApplications {
                requestActivation()
            } else {
                if !isFilterEnabled { onFilterOff?() }
                await syncProxy()
                connect()
            }
        }
    }

    /// Asks macOS for the extension, and then for the filter. Each answer moves the setup on.
    func activateSystemExtension() {
        guard isRunningFromApplications else { return }
        problem = nil
        request = .asked
        #if ICE_DEV
        if IceSharedContainer.isDevCopy { return rehearse() }
        #endif
        turnsProvidersOn = true
        forgetFilter()
        requestActivation()
    }

    private func requestActivation() {
        hasAskedForExtension = true
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: IceIdentifiers.extensionBundleID, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    private func activated() async {
        if turnsProvidersOn {
            turnsProvidersOn = false
            // Still under way: the question about the filter comes next.
            request = .asked
            await enableContentFilter()
        }
        if request != .failed { request = .off }
        await refreshNetworkExtensionPreferences()
        await syncProxy()
        connect()
    }

    // MARK: - Taking it out

    /// Takes the extension out of macOS, with everything it keeps and with what Ice set up in the network settings. macOS asks
    /// for an administrator's password. When nobody gives it, everything is as it was.
    func remove() async -> RemovalStep.Answer {
        // What it keeps belongs to root, so nobody else could delete it afterwards. The rules in force stay in force, and
        // nothing new is sent: it would be kept.
        isLeaving = true
        defer { isLeaving = false }
        if let link { await link.forgetEverything() }
        switch await ExtensionRemoval.run() {
        case .kept(let reason):
            // It has nothing on disk any more. With its settings it starts to keep things again.
            isLeaving = false
            if isXPCConnected { onXPCConnected?() }
            return .kept(because: reason)
        case .gone:
            // macOS drops these by itself sooner or later. A list of filters with one that isn't there helps nobody.
            do {
                try await NEFilterManager.shared().removeFromPreferences()
                for manager in try await NETransparentProxyManager.loadAllFromPreferences() { try await manager.removeFromPreferences() }
            } catch {
                Self.logger.notice("The network settings were gone already: \(error.localizedDescription, privacy: .public)")
            }
            (isFilterEnabled, isProxyEnabled) = (false, false)
            return .gone
        }
    }

    private func configurationChanged() {
        Task {
            await refreshNetworkExtensionPreferences()
            if isFilterEnabled {
                if isXPCConnected {
                    expectFilter()
                } else if !hasAskedForExtension, isRunningFromApplications {
                    // Ice may have been updated while its filter was off. The extension from before runs then, and doesn't
                    // answer this version.
                    requestActivation()
                } else {
                    connect()
                }
            } else {
                onFilterOff?()
            }
        }
    }

    private func refreshNetworkExtensionPreferences() async {
        do {
            try await NEFilterManager.shared().loadFromPreferences()
            isFilterEnabled = NEFilterManager.shared().isEnabled
        } catch {
            Self.logger.debug("Could not load NEFilterManager preferences: \(error.localizedDescription, privacy: .public)")
        }
    }

    /// The extension answers, so its filter should be there soon: a new version has it within 5 seconds. macOS keeps in the
    /// filter's setting who signed Ice, and doesn't start it for an Ice that somebody else signed. Saving it again helps then.
    ///
    /// Nothing tells an app that its filter wasn't started, so this waits until it is late. It isn't asked for again after that.
    private func expectFilter() {
        guard isXPCConnected, isFilterEnabled, filterRuns == nil, filterWait == nil, !isLeaving else { return }
        filterWait = Task { [weak self] in
            for savesAgain in [true, false] {
                try? await Task.sleep(for: .seconds(10))
                // Somebody may have turned it off, and then it stays off.
                await self?.refreshNetworkExtensionPreferences()
                guard let self, !Task.isCancelled else { return }
                guard isFilterEnabled, !isLeaving else { filterWait = nil; return }
                guard savesAgain, !hasSavedFilterAgain else { break }
                hasSavedFilterAgain = true
                Self.logger.notice("macOS didn’t start the filter, so its setting is saved again")
                await enableContentFilter()
                guard !Task.isCancelled else { return }
            }
            guard let self else { return }
            filterWait = nil
            filterRuns = false
            Self.logger.error("macOS doesn’t start the filter")
            onFilterRuns?(false)
        }
    }

    private func forgetFilter() {
        filterWait?.cancel()
        filterWait = nil
        filterRuns = nil
    }

    private func filterReported(_ runs: Bool) {
        if runs {
            guard filterRuns != true else { return }
            forgetFilter()
            filterRuns = true
            if isXPCConnected { onFilterRuns?(true) }
        } else {
            // It has just stopped, or hasn't started yet. Which of them it is, the next seconds show.
            if filterRuns == true { filterRuns = nil }
            expectFilter()
        }
    }

    private func enableContentFilter() async {
        let manager = NEFilterManager.shared()
        do {
            try await manager.loadFromPreferences()
            // With this the question whether Ice may filter appears, unless it was answered before.
            if !manager.isEnabled { filterAnswer = .asked }
            let config = NEFilterProviderConfiguration()
            config.filterSockets = true
            config.filterPackets = false
            config.organization = "Ice Network Observability"
            config.filterDataProviderBundleIdentifier = IceIdentifiers.extensionBundleID
            manager.providerConfiguration = config
            manager.localizedDescription = "Ice Network Monitor"
            manager.isEnabled = true
            try await manager.saveToPreferences()
            isFilterEnabled = true
            Self.logger.notice("NEFilterManager enabled and saved")
        } catch {
            Self.logger.error("Failed to enable NEFilterManager: \(error.localizedDescription, privacy: .public)")
            // The manager still has what was wanted, and would say that it is on.
            manager.isEnabled = false
            if (error as NSError).domain == NEFilterErrorDomain, (error as NSError).code == NEFilterManagerError.configurationPermissionDenied.rawValue {
                filterAnswer = .refused
            } else {
                filterAnswer = .off
                request = .failed
                problem = error.localizedDescription
            }
        }
    }

    /// The proxy is on only while the reader has chosen something to read along with. Otherwise it is off entirely, and no
    /// connection makes a detour. One change after the other: turning it on and off at once would leave it in either state.
    private func syncProxy() async {
        guard !IceSharedContainer.isDevCopy else { return }
        let task = Task { [previous = proxyTask] in
            await previous?.value
            if policy.hasActiveTargets { await enableTransparentProxy() } else { await disableTransparentProxy() }
        }
        proxyTask = task
        await task.value
    }

    private static func isIces(_ manager: NETransparentProxyManager) -> Bool {
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == IceIdentifiers.extensionBundleID
    }

    private func enableTransparentProxy() async {
        do {
            let manager = try await NETransparentProxyManager.loadAllFromPreferences().first(where: Self.isIces) ?? NETransparentProxyManager()
            let isRunning = manager.isEnabled && [.connecting, .connected, .reasserting].contains(manager.connection.status)
            guard readerStart.begins(isRunning: isRunning) else {
                // Ice was opened again, and the extension went on without it.
                if isRunning, proxy == nil { follow(manager) }
                if isRunning {
                    isProxyEnabled = true
                    noteReading(problem: nil)
                }
                return
            }
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = IceIdentifiers.extensionBundleID
            proto.serverAddress = "127.0.0.1"
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Ice Deep TLS Inspector"
            manager.isEnabled = true

            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            follow(manager)
            try manager.connection.startVPNTunnel()
            isProxyEnabled = true
            Self.logger.notice("NETransparentProxyManager enabled and started (opt-in Deep Inspect)")
        } catch {
            // Somebody may have said no to macOS, so it isn't asked again until something is chosen or Ice is opened again.
            readerStart.isOff()
            Self.logger.error("Failed to enable NETransparentProxyManager: \(error.localizedDescription, privacy: .public)")
            noteReading(problem: "Reading encrypted traffic couldn’t be set up. \(error.localizedDescription)")
        }
    }

    /// macOS says when the part that reads along runs, and when it ended.
    private func follow(_ manager: NETransparentProxyManager) {
        if let proxyObserver { NotificationCenter.default.removeObserver(proxyObserver) }
        proxy = manager
        proxyObserver = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: manager.connection, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.proxyStatusChanged() }
        }
    }

    private func proxyStatusChanged() {
        guard let connection = proxy?.connection, policy.hasActiveTargets, !isLeaving else { return }
        switch connection.status {
        case .connected:
            readerStart.runs()
            noteReading(problem: nil)
        case .disconnected, .invalid:
            connection.fetchLastDisconnectError { [weak self] error in
                Task { @MainActor in self?.startAgain(after: error) }
            }
        default:
            break
        }
    }

    private func startAgain(after error: (any Error)?) {
        // It may be starting again by now, or nobody wants it any more.
        guard policy.hasActiveTargets, !isLeaving, proxy?.connection.status != .connected else { return }
        switch readerStart.ended(withError: error != nil) {
        case .nothing:
            // macOS only stops it when somebody chooses “Disabled” there, and leaves its setting on. So nothing says that it is
            // meant to stay off, and Ice starts it again when it is opened. Its own switch is the one that holds.
            Self.logger.notice("The part that reads along was stopped, and not by Ice")
            noteReading(problem: "Reading was stopped outside Ice, in System Settings for example. To go on, turn this off and on again.")
        case .again(let pause):
            Self.logger.notice("The part that reads along ended: \(error?.localizedDescription ?? "no reason", privacy: .public)")
            proxyRetry?.cancel()
            proxyRetry = Task { [weak self] in
                try? await Task.sleep(for: pause)
                guard !Task.isCancelled else { return }
                await self?.syncProxy()
            }
        case .givesUp:
            noteReading(problem: "Ice can’t read along right now, because macOS doesn’t start it. \(error?.localizedDescription ?? "")")
        }
    }

    /// The switch goes on saying what the reader wants. Whether that happens stands beside it, and `ice-cli` has to know as well.
    private func noteReading(problem: String?) {
        readingProblem = problem
        guard saidItIsStopped != (problem != nil) else { return }
        saidItIsStopped = problem != nil
        onReadingStopped?(problem != nil)
    }

    private func disableTransparentProxy() async {
        proxyRetry?.cancel()
        readerStart.isOff()
        noteReading(problem: nil)
        do {
            guard let manager = try await NETransparentProxyManager.loadAllFromPreferences().first(where: Self.isIces) else {
                isProxyEnabled = false
                return
            }

            if manager.connection.status != .disconnected && manager.connection.status != .invalid {
                manager.connection.stopVPNTunnel()
            }
            if manager.isEnabled {
                manager.isEnabled = false
                try await manager.saveToPreferences()
            }
            isProxyEnabled = false
            Self.logger.notice("NETransparentProxyManager stopped and disabled (Deep Inspect off)")
        } catch {
            Self.logger.debug("Could not disable NETransparentProxyManager: \(error.localizedDescription, privacy: .public)")
        }
    }

    #if ICE_DEV
    // MARK: - Rehearsing

    @ObservationIgnored private var rehearsal: Task<Void, Never>?

    /// Plays what macOS would answer. It says no only once.
    private func rehearse() {
        let stopsAt = DemoSetup.stopsAt, wasRefused = filterAnswer == .refused
        rehearsal?.cancel()
        rehearsal = Task {
            /// Whether to go on to the next answer.
            func waits(_ seconds: Double, at stage: SetupStage) async -> Bool {
                guard stopsAt != stage else { return false }
                try? await Task.sleep(for: .seconds(seconds))
                return !Task.isCancelled
            }
            if !wasRefused {
                guard await waits(1, at: .turningOn) else { return }
                if stopsAt == .failed { (request, problem) = (.failed, "Whoever manages this Mac doesn’t allow it."); return }
                request = stopsAt == .restart ? .needsRestart : .needsApproval
                if [.start, .restart, .approve].contains(stopsAt) { return }
            }
            guard await waits(1, at: .approve) else { return }
            (request, filterAnswer) = (.asked, .asked)
            guard await waits(2, at: .allow) else { return }
            request = .off
            if stopsAt == .refused, !wasRefused { return filterAnswer = .refused }
            isFilterEnabled = true
            guard await waits(1, at: .connecting), stopsAt != .unreachable else { return }
            isXPCConnected = true
            filterRuns = stopsAt != .notFiltering
        }
    }

    /// The reader has turned the switch on in System Settings.
    func answerRehearsal() {
        guard DemoSetup.stopsAt == .start else { return }
        filterAnswer = .refused
        rehearse()
    }
    #endif

    // MARK: - The connection

    /// Tries now, whatever happened before.
    func connect() {
        guard !IceSharedContainer.isDevCopy else { return }
        retry?.cancel()
        retry = nil
        isReadyAgain = false
        link?.close()
        let id = UUID(), incoming = incoming
        let link = ExtensionLink(.init(
            events: { incoming?.add(.events($0, $1)) },
            packets: onCapturedPackets ?? { _, confirm in confirm() },
            status: { incoming?.add(.status($0)) },
            captureStatus: { incoming?.add(.captureStatus($0)) },
            prompt: { incoming?.add(.prompt($0)) },
            ended: { [weak self] in Task { @MainActor in self?.ended(id) } }
        ))
        self.link = link
        linkID = id
        link.setWatched(isWatched)
        link.register { [weak self] isThere in
            Task { @MainActor in
                guard isThere else { self?.ended(id); return }
                self?.connected(id)
            }
        }
    }

    private func connected(_ id: UUID) {
        guard id == linkID else { return }
        isXPCConnected = true
        // It answers, so whatever was asked for has been settled.
        request = .off
        onXPCConnected?()
        // It may have said so before this.
        if filterRuns == true { onFilterRuns?(true) } else { expectFilter() }
    }

    private func ended(_ id: UUID) {
        guard id == linkID, link != nil else { return }
        let wasConnected = isXPCConnected
        isXPCConnected = false
        forgetFilter()
        link?.close()
        link = nil
        if !isFilterEnabled { onFilterOff?() }
        // The extension says when it's there, and whoever opens a window asks as well. Only a connection that was lost, or
        // made too early, is worth one more try, in a moment: without the pause, two that end each other would never rest.
        guard isFilterEnabled, wasConnected || isReadyAgain else { return }
        retry = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1))
            guard !Task.isCancelled else { return }
            self?.connect()
        }
    }

    private func extensionStarted() {
        guard !isXPCConnected else { return }
        if link == nil { connect() } else { isReadyAgain = true }
    }

    /// Somebody looks. If the extension can't be reached, this is a good moment to ask again.
    private func connectIfNeeded() {
        if incoming != nil, isFilterEnabled, link == nil, retry == nil { connect() }
    }

    // MARK: - From the extension

    private nonisolated static func unpack(_ message: Message) -> Arrival? {
        let decoder = JSONDecoder()
        switch message {
        case .events(let data, let confirm): return .events(EventBatch.decode(data), confirm)
        case .status(let data): return (try? decoder.decode(ExtensionRuntimeStatus.self, from: data)).map(Arrival.status)
        case .captureStatus(let data): return (try? decoder.decode(SnifferStatus.self, from: data)).map(Arrival.captureStatus)
        case .prompt(let data): return (try? decoder.decode(PendingConnectionPrompt.self, from: data)).map(Arrival.prompt)
        }
    }

    private func take(_ arrival: Arrival) {
        switch arrival {
        case .events(let events, let confirm):
            if !events.isEmpty { onFlowEvents?(events) }
            confirm()
        case .status(let status):
            if runtimeStatus != status { runtimeStatus = status }
            filterReported(status.filterActive)
        case .captureStatus(let status): onSnifferStatusChanged?(status)
        case .prompt(let prompt): onPendingConnectionPrompt?(prompt)
        }
    }

    // MARK: - To the extension

    func pushPolicy(_ policy: DeepInspectPolicy) {
        self.policy = policy
        send(policy, savedTo: IceSharedContainer.policyURL) { $0.use(policy: $1) }
        if isFilterEnabled { Task { await syncProxy() } }
    }

    func pushFirewallPolicy(_ policy: FirewallPolicy) {
        send(policy, savedTo: IceSharedContainer.firewallPolicyURL) { $0.use(firewall: $1) }
    }

    func pushCACredentials(_ bundle: CACredentialBundle) {
        send(bundle, savedTo: nil) { [weak self] link, data in
            link.use(authority: data) { isIn, problem in
                guard isIn || problem != nil else { return }
                Task { @MainActor in self?.certificateProblem = isIn ? nil : "The certificate didn’t reach the extension. \(problem ?? "")" }
            }
        }
    }

    private func send<T: Encodable & Sendable>(_ value: T, savedTo url: URL?, _ send: @escaping @Sendable (ExtensionLink, Data) -> Void) {
        outbox.async { [link, isLeaving] in
            guard let data = try? JSONEncoder().encode(value) else { return }
            if let url {
                do { try PrivateFile.write(data, to: url) } catch { Self.logger.error("Could not save \(url.lastPathComponent, privacy: .public): \(error, privacy: .public)") }
            }
            if let link, !isLeaving { send(link, data) }
        }
    }

    /// Settings that are still on their way to the disk. Call it before the app ends.
    func finishSaving() { outbox.sync {} }

    func startPacketCapture(_ configuration: SnifferConfiguration, completion: @escaping @MainActor (Bool, String?) -> Void) {
        guard isXPCConnected, let link, let data = try? JSONEncoder().encode(configuration) else { return completion(false, "System Extension not connected") }
        link.startCapture(data) { isOn, problem in Task { @MainActor in completion(isOn, problem) } }
    }

    func stopPacketCapture(completion: @escaping @MainActor (Bool) -> Void) {
        guard let link else { return completion(false) }
        link.stopCapture { isOff in Task { @MainActor in completion(isOff) } }
    }

    func fetchSnifferStatus() {
        link?.captureStatus { [incoming] in if let data = $0 { incoming?.add(.captureStatus(data)) } }
    }

    func resolveConnectionPrompt(flowID: UUID, allow: Bool, rememberRule: Bool) {
        link?.answer(flowID: flowID, allow: allow, remember: rememberRule)
    }
}

// MARK: - OSSystemExtensionRequestDelegate

extension ExtensionCoordinator: OSSystemExtensionRequestDelegate {
    nonisolated func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            self.request = .needsApproval
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            switch result {
            case .completed:
                await activated()
            case .willCompleteAfterReboot:
                self.request = .needsRestart
            @unknown default:
                break
            }
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in
            // Asked twice. The later request has the answer.
            guard (error as? OSSystemExtensionError)?.code != .requestSuperseded else { return }
            Self.logger.error("macOS didn’t turn the extension on: \(error.localizedDescription, privacy: .public)")
            turnsProvidersOn = false
            self.request = .failed
            problem = switch (error as? OSSystemExtensionError)?.code {
            case .forbiddenBySystemPolicy: "Whoever manages this Mac doesn’t allow it."
            case .authorizationRequired, .requestCanceled: "It needs an administrator’s permission."
            default: error.localizedDescription
            }
            // The version that was there before goes on working.
            if isFilterEnabled { connect() }
        }
    }
}
