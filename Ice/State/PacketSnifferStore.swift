import AppKit
import Foundation
import IceKit
import OSLog
import Synchronization

enum SnifferModeKind {
    case managed, monitorHopping, monitorFixed
}

nonisolated enum SnifferQuickFilter: String, CaseIterable, Identifiable {
    case all = "Every kind"
    case dataOnly = "With data"
    case tcp = "TCP"
    case udp = "UDP"
    case http = "HTTP"
    case tls = "TLS"
    case dns = "DNS"
    case arp = "ARP"
    case icmp = "ICMP"
    case wifi = "Wi-Fi"
    case badFCS = "Damaged"

    var id: String { rawValue }
}

/// One packet, taken apart. An object that never changes, because there are 20,000 of them in two lists: copying a list of these
/// is one reference each, where copying the packets themselves held up the window.
nonisolated final class SnifferPacketRow: Identifiable, Hashable, Sendable {
    var id: UInt64 { number }
    let number: UInt64
    let timestamp: Double
    let relativeTime: Double
    let wireLength: UInt32
    let linkType: Int32
    let data: Data
    let decoded: DecodedPacket
    let summary: PacketSummary

    init(number: UInt64, timestamp: Double, relativeTime: Double, wireLength: UInt32, linkType: Int32, data: Data, decoded: DecodedPacket, summary: PacketSummary) {
        self.number = number
        self.timestamp = timestamp
        self.relativeTime = relativeTime
        self.wireLength = wireLength
        self.linkType = linkType
        self.data = data
        self.decoded = decoded
        self.summary = summary
    }

    static func == (one: SnifferPacketRow, other: SnifferPacketRow) -> Bool { one === other }
    func hash(into hasher: inout Hasher) { hasher.combine(number) }
}

/// The packets of a recording. Separate from ``IceStore``, so that a burst of them concerns no other window.
///
/// Packets are taken apart away from the main actor, one batch after the other. The list gets them four times a second, and
/// only what is new is filtered and counted.
@Observable
final class PacketSnifferStore {
    private static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "PacketSnifferStore")
    nonisolated static let maxRows = 20_000
    /// Large packets fill the memory long before there are 20,000 of them.
    private static let maxBytes = 256 * 1024 * 1024
    static let supportedChannels: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 36, 40, 44, 48, 149, 153, 157, 161]

    // MARK: - Capture Configuration

    var selectedInterface: String = "en0" {
        didSet {
            if !selectedInterfaceSupportsMonitor && selectedModeKind != .managed {
                selectedModeKind = .managed
            }
        }
    }
    var selectedModeKind: SnifferModeKind = .managed
    var fixedChannel: UInt8 = 6
    var promiscuous = false
    var bpfFilterText = "" {
        didSet {
            validateBPF()
        }
    }
    private(set) var bpfValidationError: String?

    // MARK: - Display & Filter State

    var quickFilter: SnifferQuickFilter = .all {
        didSet { if quickFilter != oldValue { filterChanged() } }
    }
    var displayFilter = "" {
        didSet { if displayFilter != oldValue { filterChanged() } }
    }
    private(set) var displayFilterError: String?
    private(set) var analytics = PacketCaptureAnalytics.empty
    var isPaused = false

    // MARK: - Live State & Telemetry

    private(set) var status = SnifferStatus(availableInterfaces: PacketCaptureSession.enumerateInterfaces())
    private(set) var rows: [SnifferPacketRow] = []
    private(set) var filteredRows: [SnifferPacketRow] = []
    private(set) var hasAnyProcessLabels = false
    private(set) var isStartingOrStopping = false
    var errorBanner: String?
    /// The last recording failed because only the extension may listen to the network.
    private(set) var needsExtension = false

    @ObservationIgnored private weak var coordinator: ExtensionCoordinator?
    @ObservationIgnored private var localSession: PacketCaptureSession?
    @ObservationIgnored private var nextPacketNumber: UInt64 = 0
    @ObservationIgnored private var firstTimestamp: Double?
    @ObservationIgnored private var terminationObserver: NSObjectProtocol?
    /// Goes up with every clearing. What was on its way before that doesn't belong to the new list.
    private let generation = Generation()
    @ObservationIgnored private var incoming: Pipeline<Incoming, Unpacked>?
    /// Taken apart, and not in the list yet.
    @ObservationIgnored private var waiting: [SnifferPacketRow] = []
    @ObservationIgnored private var showTask: Task<Void, Never>?
    @ObservationIgnored private var filterTask: Task<Void, Never>?
    @ObservationIgnored private var filter = RowFilter()
    @ObservationIgnored private var tally = PacketTally()
    @ObservationIgnored private var bytes = 0

    private nonisolated final class Generation: Sendable {
        private let value = Atomic(0)
        var current: Int { value.load(ordering: .relaxed) }
        func next() { value.add(1, ordering: .relaxed) }
    }

    private nonisolated struct Incoming: Sendable {
        let generation: Int
        let packets: @Sendable () -> [CapturedPacket]
        var confirm: @Sendable () -> Void = {}
    }

    private nonisolated struct Unpacked: Sendable {
        let generation: Int
        let items: [DecodedBatchItem]
        let confirm: @Sendable () -> Void
    }

    init() {
        terminationObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            // Right now: a task would only get its turn after the app is gone.
            MainActor.assumeIsolated {
                self?.stopCapture()
            }
        }
        incoming = Pipeline({ Unpacked(generation: $0.generation, items: Self.decode($0.packets()), confirm: $0.confirm) }) { [weak self] unpacked in
            if let self, unpacked.generation == generation.current { append(unpacked.items) }
            unpacked.confirm()
        }
    }

    var availableInterfaces: [NetworkInterfaceInfo] {
        status.availableInterfaces
    }

    var selectedInterfaceSupportsMonitor: Bool {
        availableInterfaces.first(where: { $0.name == selectedInterface })?.isWireless == true
    }

    var activeConfiguration: SnifferConfiguration {
        let mode: SnifferCaptureMode
        if !selectedInterfaceSupportsMonitor {
            mode = .managed
        } else {
            switch selectedModeKind {
            case .managed: mode = .managed
            case .monitorHopping: mode = .monitorHopping
            case .monitorFixed: mode = .monitorFixed(channel: fixedChannel)
            }
        }
        return SnifferConfiguration(
            interface: selectedInterface,
            mode: mode,
            bpfFilter: bpfFilterText.trimmingCharacters(in: .whitespacesAndNewlines),
            promiscuous: promiscuous,
            snaplen: 65535
        )
    }

    func attach(coordinator: ExtensionCoordinator) {
        self.coordinator = coordinator
        coordinator.onCapturedPackets = { [incoming, generation] message, confirm in
            incoming?.add(Incoming(generation: generation.current, packets: { PacketBatch.decode(message) }, confirm: confirm))
        }
        coordinator.onSnifferStatusChanged = { [weak self] newStatus in
            self?.applyStatus(newStatus)
        }
        refreshInterfaces()
    }

    /// What Ice chose. As long as it's the selected one, the reader hasn't picked another.
    private var suggestedInterface = "en0"

    /// Selects the network a connection goes through, or without one the network this Mac uses, which isn't always Wi-Fi.
    func useNetwork(_ name: String?) {
        guard let name = name ?? InterfaceResolver.shared.primaryInterface else { return }
        suggestedInterface = name
        selectedInterface = name
    }

    func refreshInterfaces() {
        if !status.isCapturing, selectedInterface == suggestedInterface { useNetwork(nil) }
        if let coordinator, coordinator.isXPCConnected {
            coordinator.fetchSnifferStatus()
        } else {
            let ifaces = PacketCaptureSession.enumerateInterfaces()
            status.availableInterfaces = ifaces
            if !ifaces.contains(where: { $0.name == selectedInterface }), let first = ifaces.first {
                selectedInterface = first.name
            }
        }
    }

    // MARK: - Start / Stop Capture

    func toggleCapture() {
        if status.isCapturing {
            stopCapture()
        } else {
            startCapture()
        }
    }

    func startCapture() {
        validateBPF()
        if let bpfErr = bpfValidationError {
            errorBanner = "Ice can’t record with this filter: \(bpfErr)"
            return
        }

        errorBanner = nil
        needsExtension = false
        isPaused = false
        let config = activeConfiguration
        isStartingOrStopping = true

        if let coordinator, coordinator.isXPCConnected {
            coordinator.startPacketCapture(config) { [weak self] ok, errMsg in
                guard let self else { return }
                self.isStartingOrStopping = false
                if !ok {
                    self.errorBanner = errMsg ?? "Recording didn’t start. Try again."
                }
            }
            return
        }

        // Local fallback when System Extension is not connected (requires readable /dev/bpf* or elevated privileges)
        let session = localSession ?? PacketCaptureSession(
            onPackets: { [incoming, generation] packets in incoming?.add(Incoming(generation: generation.current, packets: { packets })) },
            onStatus: { [weak self] status in Task { @MainActor in self?.applyStatus(status) } }
        )
        localSession = session

        Task.detached(priority: .userInitiated) { [session, config] in
            let result = session.start(configuration: config)
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isStartingOrStopping = false
                switch result {
                case .success(let newStatus):
                    self.applyStatus(newStatus)
                case .failure(let error):
                    Self.logger.error("Local capture failed: \(error.localizedDescription, privacy: .public)")
                    self.needsExtension = true
                    self.errorBanner = "Ice can’t record packets until its network extension is on."
                }
            }
        }
    }

    func stopCapture() {
        if let coordinator, coordinator.isXPCConnected {
            isStartingOrStopping = true
            coordinator.stopPacketCapture { [weak self] _ in
                self?.isStartingOrStopping = false
                self?.status.isCapturing = false
                self?.status.currentChannel = nil
            }
        }
        if let local = localSession {
            local.stop()
            status.isCapturing = false
            status.currentChannel = nil
        }
    }

    func clear() {
        generation.next()
        showTask?.cancel()
        showTask = nil
        filterTask?.cancel()
        filterTask = nil
        waiting = []
        rows = []
        filteredRows = []
        tally = PacketTally()
        analytics = .empty
        bytes = 0
        firstTimestamp = nil
        nextPacketNumber = 0
        hasAnyProcessLabels = false
        errorBanner = nil
    }

    /// Both sides of the conversation a packet belongs to, put back together.
    func conversation(of selected: SnifferPacketRow) async -> ReassembledStream? { await Self.conversation(of: selected, in: rows) }

    @concurrent
    private nonisolated static func conversation(of selected: SnifferPacketRow, in rows: [SnifferPacketRow]) async -> ReassembledStream? {
        func input(_ row: SnifferPacketRow) -> StreamReassembler.PacketInput {
            .init(number: row.number, timestamp: row.timestamp, data: row.data, decoded: row.decoded)
        }
        return StreamReassembler.followStream(for: input(selected), in: rows.map(input))
    }

    // MARK: - PCAP Import / Export

    func importPCAP(from url: URL) {
        stopCapture()
        clear()
        isPaused = false
        let opened = generation.current
        Task {
            do {
                let (items, skipped, first) = try await Self.open(url)
                guard opened == generation.current else { return }
                nextPacketNumber = UInt64(skipped)
                firstTimestamp = first
                if let linkType = items.first?.packet.linkType { status.linkType = linkType }
                append(items)
                show()
            } catch {
                errorBanner = "\(url.lastPathComponent) couldn’t be opened. \(error.localizedDescription)"
            }
        }
    }

    /// The last packets of a file, as many as the list holds, how many came before them, and when the first one was.
    @concurrent
    private nonisolated static func open(_ url: URL) async throws -> (items: [DecodedBatchItem], skipped: Int, first: Double?) {
        let file = try PCAPFileCodec.decode(Data(contentsOf: url, options: .mappedIfSafe), last: maxRows)
        return (decode(file.packets), file.skipped, file.first)
    }

    func exportPCAP(filteredOnly: Bool, to url: URL) {
        let rows = filteredOnly ? filteredRows : rows
        Task {
            do {
                try await Self.save(rows, to: url)
                errorBanner = nil
            } catch {
                errorBanner = "The recording couldn’t be saved. \(error.localizedDescription)"
            }
        }
    }

    @concurrent
    private nonisolated static func save(_ rows: [SnifferPacketRow], to url: URL) async throws {
        let packets = rows.map { CapturedPacket(timestamp: $0.timestamp, wireLength: $0.wireLength, linkType: $0.linkType, data: $0.data) }
        try PCAPFileCodec.encode(packets: packets).write(to: url, options: .atomic)
    }

    // MARK: - Coming in

    /// Packets that didn't come from the extension.
    func ingest(packets: [CapturedPacket]) {
        incoming?.add(Incoming(generation: generation.current, packets: { packets }))
    }

    private nonisolated struct DecodedBatchItem: Sendable {
        let packet: CapturedPacket
        let decoded: DecodedPacket
        let summary: PacketSummary
    }

    private nonisolated static func decode(_ packets: [CapturedPacket]) -> [DecodedBatchItem] {
        packets.map { packet in
            let decoded = PacketDecoder.decode(linkType: packet.linkType, data: packet.data)
            return DecodedBatchItem(packet: packet, decoded: decoded, summary: PacketDescriber.summary(for: decoded, data: packet.data))
        }
    }

    private func append(_ items: [DecodedBatchItem]) {
        guard !isPaused, !items.isEmpty else { return }
        for item in items {
            nextPacketNumber &+= 1
            let base = firstTimestamp ?? item.packet.timestamp
            firstTimestamp = base
            waiting.append(SnifferPacketRow(
                number: nextPacketNumber,
                timestamp: item.packet.timestamp,
                relativeTime: max(0, item.packet.timestamp - base),
                wireLength: item.packet.wireLength,
                linkType: item.packet.linkType,
                data: item.packet.data,
                decoded: item.decoded,
                summary: item.summary
            ))
        }
        guard showTask == nil else { return }
        // The first ones show at once.
        guard !rows.isEmpty else { return show() }
        showTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled, let self else { return }
            showTask = nil
            show()
        }
    }

    /// Puts what came in since the last time into the list, and lets the oldest go.
    private func show() {
        // A new question is being answered. What came in since then follows right after.
        guard !waiting.isEmpty, filterTask == nil else { return }
        let new = waiting
        waiting = []
        if !hasAnyProcessLabels, new.contains(where: { $0.summary.processLabel != nil }) { hasAnyProcessLabels = true }
        rows.append(contentsOf: new)
        bytes += new.reduce(0) { $0 + $1.data.count }

        // Some more than needed each time, so that the list doesn't have to move for every batch.
        var leaving = 0
        if rows.count > Self.maxRows + 1_000 { leaving = rows.count - Self.maxRows }
        if bytes > Self.maxBytes {
            var left = bytes - rows[..<leaving].reduce(0) { $0 + $1.data.count }
            while left > Self.maxBytes * 9 / 10, leaving < rows.count - 1 { left -= rows[leaving].data.count; leaving += 1 }
        }
        let gone = rows[..<leaving]
        bytes -= gone.reduce(0) { $0 + $1.data.count }
        let firstLeft = leaving < rows.count ? rows[leaving].number : .max

        let shown = filter.matchesAll ? new : new.filter(filter.matches)
        for row in shown { tally.add(row.context) }
        if leaving > 0 {
            for row in gone where filter.matchesAll || filter.matches(row) { tally.remove(row.context) }
            rows.removeFirst(leaving)
            filteredRows.removeFirst(filteredRows.firstIndex { $0.number >= firstLeft } ?? filteredRows.count)
        }
        if filter.matchesAll { filteredRows = rows } else if !shown.isEmpty { filteredRows.append(contentsOf: shown) }
        analytics = tally.analytics
    }

    private func applyStatus(_ newStatus: SnifferStatus) {
        status = newStatus
        if let err = newStatus.lastError, !err.isEmpty {
            errorBanner = err
        }
        if !newStatus.availableInterfaces.isEmpty,
           !newStatus.availableInterfaces.contains(where: { $0.name == selectedInterface }),
           let first = newStatus.availableInterfaces.first {
            selectedInterface = first.name
        }
    }

    private func validateBPF() {
        let trimmed = bpfFilterText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            bpfValidationError = nil
            return
        }
        let dlt: Int32 = selectedModeKind == .managed ? PacketLinkType.ethernet : PacketLinkType.radiotap
        bpfValidationError = PacketCaptureSession.validateBPFFilter(trimmed, linkType: dlt)
    }

    /// A new question for the whole list. A long one is worked through in the background.
    private func filterChanged() {
        let query = displayFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        filter = RowFilter(kind: quickFilter)
        displayFilterError = nil
        switch DisplayFilterEngine.compile(query) {
        case .success(let compiled): filter.query = compiled
        case .failure(let error): displayFilterError = error.localizedDescription
        }
        filter.matchesAll = quickFilter == .all && (query.isEmpty || displayFilterError != nil)

        filterTask?.cancel()
        let (rows, filter) = (rows, filter)
        filterTask = Task { [weak self] in
            let (shown, tally) = await Self.answer(filter, in: rows)
            guard !Task.isCancelled, let self else { return }
            filterTask = nil
            filteredRows = shown
            self.tally = tally
            analytics = tally.analytics
            show()
        }
    }

    @concurrent
    private nonisolated static func answer(_ filter: RowFilter, in rows: [SnifferPacketRow]) async -> ([SnifferPacketRow], PacketTally) {
        let shown = filter.matchesAll ? rows : rows.filter(filter.matches)
        var tally = PacketTally()
        for row in shown { tally.add(row.context) }
        return (shown, tally)
    }
}

private nonisolated extension SnifferPacketRow {
    var context: DisplayFilterEngine.PacketContext { .init(decoded: decoded, summary: summary, wireLength: wireLength) }
}

private nonisolated struct RowFilter: Sendable {
    var kind = SnifferQuickFilter.all
    var query = DisplayFilterEngine.CompiledFilter.matchAll
    var matchesAll = true

    func matches(_ row: SnifferPacketRow) -> Bool { matchesKind(row.decoded) && query.matches(row.context) }

    private func matchesKind(_ packet: DecodedPacket) -> Bool {
        switch kind {
        case .all: true
        case .dataOnly: !packet.isWiFiNonData
        case .tcp: if case .tcp = packet.transport { true } else { false }
        case .udp: if case .udp = packet.transport { true } else { false }
        case .http: packet.isHTTP
        case .tls: packet.tls != nil
        case .dns: packet.dns != nil
        case .arp: if case .arp = packet.network { true } else { false }
        case .icmp: if case .icmp = packet.transport { true } else { false }
        case .wifi: packet.wifi != nil
        case .badFCS: packet.isBadFCS
        }
    }
}
