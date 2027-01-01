import Foundation
import IceKit
import OSLog
import Synchronization

/// Connects everything in the extension: the filter that decides, the delivery that reports, the settings the app sends,
/// and the app itself.
///
/// It outlives both providers. macOS starts and stops those as the reader turns things on and off.
final class IceIPCServer: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    static let shared = IceIPCServer()
    private static let logger = Logger(subsystem: IceIdentifiers.extensionBundleID, category: "IPCServer")

    /// The app as one connection sees it. More than one is there while the app reconnects, or when two people are logged in.
    private struct Client: @unchecked Sendable {
        let id: UUID
        let connection: NSXPCConnection
        var isWatched = true

        func call(_ body: (any IceAppClientXPCProtocol) -> Void) {
            let app = connection.remoteObjectProxyWithErrorHandler { error in
                IceIPCServer.logger.debug("The app didn't take a message: \(error.localizedDescription, privacy: .public)")
            }
            if let app = app as? any IceAppClientXPCProtocol { body(app) }
        }
    }

    private struct State: @unchecked Sendable {
        var policy = DeepInspectPolicy()
        var firewall = FirewallPolicy()
        var identities: EphemeralIdentityProvider?
        /// Those that asked for events, the latest last. That one gets them.
        var clients: [Client] = []
        var isFilterActive = false
        var isProxyActive = false
        var decrypted = 0
        var problem: String?
        var resume: (@Sendable (UUID, FlowFilter.OpenVerdict) -> Void)?
        var letGo: (@Sendable (UUID, FlowFilter.DataVerdict) -> Void)?
        var listener: NSXPCListener?
        var memoryPressure: DispatchSourceMemoryPressure?
        /// Ice is being removed. The rules stay in force until the end, and nothing is written down any more.
        var isLeaving = false
    }

    private let state = Mutex(State())
    /// Everything that leaves for the app, in order.
    private let queue: DispatchQueue
    /// Starting and stopping a capture can take a second.
    private let captureQueue = DispatchQueue(label: "com.mihaicristian.ice.capture-control", qos: .userInitiated)
    private let wake: OneShot
    let delivery: EventDelivery
    let filter: FlowFilter
    private let capture: PacketCaptureSession
    /// Batches of packets the app hasn't confirmed.
    private let packetsUnderway = Atomic(0)
    private static let mostPacketsUnderway = 8

    // Used on `queue` alone.
    private var lastStatus: ExtensionRuntimeStatus?
    private var lastStatusAt = ContinuousClock.now - .seconds(60)
    private var isStatusDue = false
    private let statusTimer: OneShot

    private override init() {
        let queue = DispatchQueue(label: "com.mihaicristian.ice.delivery", qos: .utility)
        self.queue = queue
        // None of these run before `shared` exists: nothing happens until a provider or the app calls.
        delivery = EventDelivery(
            spoolFile: IceSharedContainer.headlessSpoolURL,
            queue: queue,
            complete: { ProcessProvenance.shared.complete($0) },
            afterBatch: { IceIPCServer.shared.reportStatus() }
        )
        wake = OneShot(queue: queue) { IceIPCServer.shared.filter.wake() }
        statusTimer = OneShot(queue: queue) {
            IceIPCServer.shared.isStatusDue = false
            IceIPCServer.shared.reportStatus()
        }
        let (delivery, wake) = (delivery, wake)
        filter = FlowFilter(outlet: .init(
            event: { delivery.add($0) },
            ask: { IceIPCServer.shared.ask($0) },
            resume: { id, verdict in IceIPCServer.shared.state.withLock { $0.resume }?(id, verdict) },
            letGo: { id, verdict in IceIPCServer.shared.state.withLock { $0.letGo }?(id, verdict) },
            wakeAt: { wake.fire(at: $0) }
        ))
        capture = PacketCaptureSession(
            onPackets: { IceIPCServer.shared.pass($0) },
            onStatus: { IceIPCServer.shared.pass($0) }
        )
        super.init()
        load()
    }

    func start() {
        state.withLock { s in
            guard s.listener == nil else { return }
            let listener = NSXPCListener(machServiceName: IceIdentifiers.machServiceName)
            // macOS checks this for every message, before it gets here.
            listener.setConnectionCodeSigningRequirement(PeerIdentity.app)
            listener.delegate = self
            listener.activate()
            s.listener = listener

            let pressure = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: queue)
            pressure.setEventHandler { [self] in
                ProcessProvenance.shared.trim()
                filter.names.trimForMemoryPressure()
                Self.logger.notice("Gave back memory because the Mac is short of it")
            }
            pressure.activate()
            s.memoryPressure = pressure
        }
        InterfaceResolver.shared.startMonitoring()
        // The app may have been waiting since the extension stopped.
        ReadySignal.send()
        Self.logger.notice("Listening on \(IceIdentifiers.machServiceName, privacy: .public)")
    }

    // MARK: - For the providers

    var policy: DeepInspectPolicy { state.withLock { $0.policy } }

    func identity(for host: String) -> sec_identity_t? {
        guard let identities = state.withLock({ $0.identities }) else { return nil }
        return try? identities.serverIdentity(for: host)
    }

    func noteDecryption() { state.withLock { $0.decrypted += 1 } }

    /// `resume` continues a connection that the filter had paused, and `letGo` one whose first bytes it held back.
    func filterStarted(
        resume: @escaping @Sendable (UUID, FlowFilter.OpenVerdict) -> Void,
        letGo: @escaping @Sendable (UUID, FlowFilter.DataVerdict) -> Void
    ) {
        let client = state.withLock { s in
            s.isFilterActive = true
            s.problem = nil
            s.resume = resume
            s.letGo = letGo
            return s.clients.last
        }
        filter.start()
        // It may have been off for a while, with the app there all along.
        if let client { deliver(to: client) }
        reportStatus(isUrgent: true)
    }

    func filterStopped() {
        filter.stop()
        state.withLock { s in
            s.isFilterActive = false
            s.resume = nil
            s.letGo = nil
        }
        // macOS may end the process right after this.
        delivery.close()
        reportStatus(isUrgent: true)
    }

    func proxyChanged(isActive: Bool, problem: String? = nil) {
        state.withLock { s in
            s.isProxyActive = isActive
            if isActive || problem != nil { s.problem = problem }
        }
        useRules()
        reportStatus(isUrgent: true)
    }

    func filterFailed(_ problem: String) {
        state.withLock { s in
            s.isFilterActive = false
            s.problem = problem
        }
        reportStatus(isUrgent: true)
    }

    // MARK: - To the app

    private var client: Client? { state.withLock { $0.clients.last } }

    private func deliver(to client: Client) {
        delivery.setWatched(client.isWatched)
        delivery.connect(client.id, .init { message, confirm in
            client.call { $0.receiveFlowEventsBatch(message, reply: confirm) }
        })
    }

    private func ask(_ prompt: PendingConnectionPrompt) {
        queue.async { [self] in
            guard let client else { return }
            var prompt = prompt
            prompt.process = ProcessProvenance.shared.complete(prompt.process)
            guard let message = try? JSONEncoder().encode(prompt) else { return }
            client.call { $0.receivePendingConnectionPrompt(message) }
        }
    }

    private func currentStatus() -> ExtensionRuntimeStatus {
        let known = ProcessProvenance.shared.stats, late = delivery.deliveredLate
        var status = state.withLock { s in
            ExtensionRuntimeStatus(
                filterActive: s.isFilterActive,
                proxyActive: s.isProxyActive,
                caConfigured: s.identities != nil,
                decryptedFlowCount: s.decrypted,
                firewallMode: s.firewall.mode,
                lastError: s.problem
            )
        }
        status.activeFlowCount = filter.openConnections
        status.blockedFlowCount = filter.blockedConnections
        status.provenanceCacheHits = known.hits
        status.provenanceCacheMisses = known.misses
        status.dnsCacheEntries = filter.names.entryCount
        status.headlessSpooledEvents = late
        status.extensionMemoryMB = Self.memoryInUse()
        return status
    }

    /// Tells the app how the extension is doing, if that has changed. The numbers change all the time, so they wait a second,
    /// or ten while nobody looks. Something the reader did shows at once.
    private func reportStatus(isUrgent: Bool = false) {
        queue.async { [self] in
            guard let client else { return }
            let status = currentStatus(), now = ContinuousClock.now
            guard isUrgent || status.differs(from: lastStatus) else { return }
            let next = lastStatusAt + (client.isWatched ? .seconds(1) : .seconds(10))
            guard isUrgent || now >= next else {
                if !isStatusDue { statusTimer.fire(at: next) }
                isStatusDue = true
                return
            }
            lastStatus = status
            lastStatusAt = now
            if let message = try? JSONEncoder().encode(status) { client.call { $0.receiveRuntimeStatus(message) } }
        }
    }

    private static func memoryInUse() -> Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : 0
    }

    // MARK: - Packets

    /// Called on the thread that captures. What the app is too slow for is counted as dropped and not kept.
    private func pass(_ packets: [CapturedPacket]) {
        guard let client, packetsUnderway.load(ordering: .relaxed) < Self.mostPacketsUnderway else {
            return capture.noteUndelivered(packets.count)
        }
        packetsUnderway.add(1, ordering: .relaxed)
        client.call { app in
            app.receiveCapturedPacketsBatch(PacketBatch.encode(packets)) { [self] in packetsUnderway.subtract(1, ordering: .relaxed) }
        }
    }

    private func pass(_ status: SnifferStatus) {
        guard let client, let message = try? JSONEncoder().encode(status) else { return }
        client.call { $0.receiveSnifferStatus(message) }
    }

    // MARK: - Clients

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        let session = Session(server: self, connection: connection)
        connection.exportedInterface = IceXPCInterfaces.extensionInterface()
        connection.exportedObject = session
        connection.remoteObjectInterface = IceXPCInterfaces.clientInterface()
        let id = session.id
        connection.invalidationHandler = { [weak self] in self?.leave(id) }
        connection.interruptionHandler = { [weak self, weak connection] in
            self?.leave(id)
            connection?.invalidate()
        }
        connection.activate()
        return true
    }

    fileprivate func join(_ id: UUID, _ connection: NSXPCConnection) {
        let client = Client(id: id, connection: connection)
        state.withLock { s in
            s.clients.removeAll { $0.id == id }
            s.clients.append(client)
        }
        packetsUnderway.store(0, ordering: .relaxed)
        deliver(to: client)
        filter.setAnybodyThere(true)
        reportStatus(isUrgent: true)
        Self.logger.notice("The app is here")
    }

    private func leave(_ id: UUID) {
        let (wasThere, next): (Bool, Client?) = state.withLock { s in
            let count = s.clients.count
            s.clients.removeAll { $0.id == id }
            return (s.clients.count < count, s.clients.last)
        }
        guard wasThere else { return }
        delivery.disconnect(id)
        packetsUnderway.store(0, ordering: .relaxed)
        if let next { return deliver(to: next) }
        // Nobody is left to answer a question, or to look at packets.
        filter.setAnybodyThere(false)
        captureQueue.async { [capture] in if capture.isCapturing { capture.stop() } }
        Self.logger.notice("The app is gone. What happens now is kept until it's back")
    }

    fileprivate func setWatched(_ id: UUID, _ isWatched: Bool) {
        let isCurrent = state.withLock { s in
            guard let index = s.clients.firstIndex(where: { $0.id == id }) else { return false }
            s.clients[index].isWatched = isWatched
            return index == s.clients.count - 1
        }
        guard isCurrent else { return }
        delivery.setWatched(isWatched)
        if isWatched { reportStatus() }
    }

    // MARK: - Settings

    fileprivate func use(policy message: Data) -> Bool {
        guard let policy = try? JSONDecoder().decode(DeepInspectPolicy.self, from: message) else {
            Self.logger.error("Couldn't read the settings the app sent")
            return false
        }
        state.withLock { $0.policy = policy }
        useRules()
        save(message, to: IceSharedContainer.policyURL)
        IceTransparentProxyProvider.useSettings(for: policy)
        Self.logger.notice("Reading along: \(policy.isEnabled), \(policy.inspectedBundleIDs.count) apps, \(policy.inspectedDomains.count) domains")
        return true
    }

    fileprivate func use(firewall message: Data) -> Bool {
        guard let firewall = try? JSONDecoder().decode(FirewallPolicy.self, from: message) else {
            // The rules that are in force stay in force.
            Self.logger.error("Couldn't read the rules the app sent")
            return false
        }
        state.withLock { $0.firewall = firewall }
        useRules()
        save(message, to: IceSharedContainer.firewallPolicyURL)
        reportStatus(isUrgent: true)
        Self.logger.notice("Rules: \(firewall.mode.rawValue, privacy: .public), \(firewall.rules.count) of the reader's own")
        return true
    }

    private func useRules() {
        let (policy, firewall, isReading) = state.withLock { ($0.policy, $0.firewall, $0.isProxyActive) }
        filter.use(.init(
            firewall: firewall, capturesPlainHTTP: policy.capturePlaintextHTTP, looksIntoQUIC: policy.inspectQUICSNI, reads: isReading ? policy : nil
        ))
    }

    fileprivate func use(authority message: Data) -> String? {
        do {
            let bundle = try JSONDecoder().decode(CACredentialBundle.self, from: message)
            let identities = EphemeralIdentityProvider(ca: try CertificateAuthority(bundle: bundle))
            state.withLock { s in
                s.identities = identities
                s.problem = nil
            }
            save(message, to: IceSharedContainer.caBundleURL)
            reportStatus(isUrgent: true)
            Self.logger.notice("Got the certificate authority \(bundle.sha256Fingerprint, privacy: .public)")
            return nil
        } catch {
            let problem = error.localizedDescription
            Self.logger.error("Couldn't use the certificate authority: \(problem, privacy: .public)")
            state.withLock { $0.problem = problem }
            reportStatus(isUrgent: true)
            return problem
        }
    }

    /// The rules hold from the first connection after a restart, long before anybody logs in and the app starts.
    private func load() {
        func read<T: Decodable>(_ type: T.Type, _ url: URL) -> T? {
            guard let data = try? Data(contentsOf: url) else { return nil }
            PrivateFile.close(url)
            if let value = try? JSONDecoder().decode(type, from: data) { return value }
            Self.logger.fault("Couldn't read \(url.lastPathComponent, privacy: .public)")
            state.withLock { $0.problem = "\(url.lastPathComponent) couldn’t be read. Open Ice to send it again." }
            return nil
        }
        let policy = read(DeepInspectPolicy.self, IceSharedContainer.policyURL)
        let firewall = read(FirewallPolicy.self, IceSharedContainer.firewallPolicyURL)
        let authority = read(CACredentialBundle.self, IceSharedContainer.caBundleURL).flatMap { try? CertificateAuthority(bundle: $0) }
        state.withLock { s in
            if let policy { s.policy = policy }
            if let firewall { s.firewall = firewall }
            s.identities = authority.map { EphemeralIdentityProvider(ca: $0) }
        }
        useRules()
    }

    /// Before Ice is removed. The folder goes with the rules, the certificate's key and what the app hasn't got yet.
    fileprivate func forgetEverything() {
        state.withLock { $0.isLeaving = true }
        delivery.forget()
        do {
            try FileManager.default.removeItem(at: IceSharedContainer.containerDirectory)
            Self.logger.notice("Deleted everything that was kept")
        } catch CocoaError.fileNoSuchFile {
        } catch {
            Self.logger.error("Couldn't delete what was kept: \(error.localizedDescription, privacy: .public)")
        }
    }

    /// Settings that come after all mean that Ice stays.
    private func save(_ message: Data, to url: URL) {
        let stays = state.withLock { s in
            defer { s.isLeaving = false }
            return s.isLeaving
        }
        if stays { delivery.keepAgain() }
        do {
            try PrivateFile.write(message, to: url)
        } catch {
            Self.logger.error("Couldn't save \(url.lastPathComponent, privacy: .public): \(error.localizedDescription, privacy: .public)")
        }
    }

    // MARK: - Capture

    fileprivate func startCapture(_ message: Data, reply: @escaping @Sendable (Bool, String?) -> Void) {
        guard let configuration = try? JSONDecoder().decode(SnifferConfiguration.self, from: message) else {
            return reply(false, "Invalid capture configuration")
        }
        captureQueue.async { [capture] in
            switch capture.start(configuration: configuration) {
            case .success: reply(true, nil)
            case .failure(let error): reply(false, error.localizedDescription)
            }
        }
    }

    fileprivate func stopCapture(reply: @escaping @Sendable (Bool) -> Void) {
        captureQueue.async { [capture] in
            capture.stop()
            reply(true)
        }
    }

    fileprivate func captureStatus(reply: @escaping @Sendable (Data?) -> Void) {
        captureQueue.async { [capture] in reply(try? JSONEncoder().encode(capture.status)) }
    }

    fileprivate func runtimeStatus(reply: @escaping @Sendable (Data?) -> Void) {
        queue.async { [self] in reply(try? JSONEncoder().encode(currentStatus())) }
    }
}

/// One connection of the app, and what it may ask for.
private final class Session: NSObject, IceExtensionXPCProtocol, @unchecked Sendable {
    let id = UUID()
    private let server: IceIPCServer
    /// The connection holds on to this object, so this one must not hold on to it.
    private weak var connection: NSXPCConnection?

    init(server: IceIPCServer, connection: NSXPCConnection) {
        self.server = server
        self.connection = connection
    }

    func registerClient(reply: @escaping @Sendable (Bool) -> Void) {
        guard let connection else { return reply(false) }
        reply(true)
        server.join(id, connection)
    }

    func setWatched(_ isWatched: Bool) { server.setWatched(id, isWatched) }

    func updateDeepInspectPolicy(_ encodedPolicy: Data, reply: @escaping @Sendable (Bool) -> Void) { reply(server.use(policy: encodedPolicy)) }

    func updateFirewallPolicy(_ encodedPolicy: Data, reply: @escaping @Sendable (Bool) -> Void) { reply(server.use(firewall: encodedPolicy)) }

    func installCACredentials(_ encodedBundle: Data, reply: @escaping @Sendable (Bool, String?) -> Void) {
        let problem = server.use(authority: encodedBundle)
        reply(problem == nil, problem)
    }

    func fetchRuntimeStatus(reply: @escaping @Sendable (Data?) -> Void) { server.runtimeStatus(reply: reply) }

    func startPacketCapture(_ encodedConfig: Data, reply: @escaping @Sendable (Bool, String?) -> Void) { server.startCapture(encodedConfig, reply: reply) }

    func stopPacketCapture(reply: @escaping @Sendable (Bool) -> Void) { server.stopCapture(reply: reply) }

    func fetchSnifferStatus(reply: @escaping @Sendable (Data?) -> Void) { server.captureStatus(reply: reply) }

    func forgetEverything(reply: @escaping @Sendable () -> Void) {
        server.forgetEverything()
        reply()
    }

    /// The app adds the rule itself when the answer should be remembered.
    func resolveConnectionPrompt(flowID: String, allow: Bool, rememberRule: Bool, reply: @escaping @Sendable (Bool) -> Void) {
        guard let id = UUID(uuidString: flowID) else { return reply(false) }
        server.filter.answer(id, allow: allow)
        reply(true)
    }
}

private extension ExtensionRuntimeStatus {
    /// The memory in use and what the caches did are never the same twice, and no reason to wake anybody.
    func differs(from other: ExtensionRuntimeStatus?) -> Bool {
        guard var other else { return true }
        other.extensionMemoryMB = extensionMemoryMB
        other.provenanceCacheHits = provenanceCacheHits
        other.provenanceCacheMisses = provenanceCacheMisses
        other.dnsCacheEntries = dnsCacheEntries
        return self != other
    }
}

/// A timer that fires once, at the time it was given last.
private final class OneShot: @unchecked Sendable {
    private let timer: any DispatchSourceTimer

    init(queue: DispatchQueue, _ action: @escaping @Sendable () -> Void) {
        timer = DispatchSource.makeTimerSource(queue: queue)
        timer.setEventHandler(handler: action)
        timer.activate()
    }

    func fire(at time: ContinuousClock.Instant) {
        let left = max(.zero, time - .now)
        timer.schedule(deadline: .now() + .milliseconds(Int(left / .milliseconds(1)) + 1), leeway: .milliseconds(50))
    }
}
