import CPcap
import Foundation
import OSLog
import Synchronization
#if canImport(CoreWLAN)
import CoreWLAN
#endif

/// Where packets come from. Only one thread reads. `interrupt` may come from any other, at any time.
protocol PacketSource: Sendable {
    var linkType: Int32 { get }
    /// A packet that is already there.
    func next() -> PacketRead
    /// Returns when there is something to read, after `interrupt`, or at `deadline`. With none, a network where nothing
    /// happens doesn't wake anybody.
    func wait(until deadline: ContinuousClock.Instant?)
    /// How many the system had to leave out.
    func dropped() -> UInt64?
    func interrupt()
    func close()
}

enum PacketRead: Sendable {
    case packet(CapturedPacket)
    /// None right now.
    case nothing
    case ended
    case failed(String)
}

/// Captures packets with `libpcap`, on a network, or in monitor mode on one Wi-Fi channel or all of them.
///
/// Every capture is a run of its own, with its own handle. Starting a new one can't touch what an old one still reads,
/// and stopping never uses a handle that was already closed. That would be a hole in a process that runs as root.
/// Monitor mode cuts the Wi-Fi connection, so the end of a run always brings it back.
public final class PacketCaptureSession: Sendable {
    private static let logger = Logger(subsystem: IceIdentifiers.extensionBundleID, category: "PacketCaptureSession")
    public static let hopChannels: [UInt8] = Array(1...13)

    /// How long the radio listens on one channel.
    private static let dwell = DispatchTimeInterval.milliseconds(300)
    /// Packets that come right after each other travel together. The last ones of a burst wait this long too.
    private static let batchPause = Duration.milliseconds(50)
    private static let countPause = Duration.seconds(1)
    private static let largestBatch = 256
    private static let largestBatchBytes = 1 << 20

    private final class Run: Sendable {
        let source: any PacketSource
        let isStopping = Atomic(false)
        /// Packets that were captured and that nobody took.
        let undelivered = Atomic<UInt64>(0)
        /// Signalled once per thread that waits for the end.
        let stopped = DispatchSemaphore(value: 0)
        let threads = DispatchGroup()

        init(source: any PacketSource) { self.source = source }

        func stop() {
            guard !isStopping.exchange(true, ordering: .acquiringAndReleasing) else { return }
            stopped.signal()
            source.interrupt()
        }
    }

    private struct State {
        var run: Run?
        var status = SnifferStatus()
        var hasCutWiFi = false
    }

    private let state = Mutex(State())
    /// One start or stop at a time.
    private let gate = Mutex(())
    private let onPackets: @Sendable ([CapturedPacket]) -> Void
    private let onStatus: @Sendable (SnifferStatus) -> Void

    public init(onPackets: @escaping @Sendable ([CapturedPacket]) -> Void, onStatus: @escaping @Sendable (SnifferStatus) -> Void) {
        self.onPackets = onPackets
        self.onStatus = onStatus
    }

    public var isCapturing: Bool { state.withLock { $0.status.isCapturing } }

    /// The interfaces are looked up when someone asks. They come and go, with every VPN and every cable.
    public var status: SnifferStatus {
        let known = state.withLock { $0.status }
        guard !known.isCapturing || known.availableInterfaces.isEmpty else { return known }
        let interfaces = Self.enumerateInterfaces()
        return state.withLock { s in
            s.status.availableInterfaces = interfaces
            return s.status
        }
    }

    /// Counts packets that couldn't be passed on.
    public func noteUndelivered(_ count: Int) {
        _ = state.withLock { $0.run }?.undelivered.add(UInt64(count), ordering: .relaxed)
    }

    /// Validates a BPF filter string offline without opening a live capture handle.
    public static func validateBPFFilter(_ filter: String, linkType: Int32 = PacketLinkType.ethernet) -> String? {
        let trimmed = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var errbuf = [CChar](repeating: 0, count: 512)
        let ok = trimmed.withCString { cFilter in
            ice_pcap_validate_bpf(linkType, 65535, cFilter, &errbuf, errbuf.count)
        }
        if ok { return nil }
        let bytes = errbuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// Lists capture-capable interfaces with Wi-Fi and Apple `pktap` options prioritized.
    public static func enumerateInterfaces() -> [NetworkInterfaceInfo] {
        let wifiName = Self.defaultWiFiInterfaceName()

        final class Collector {
            var raw: [(name: String, desc: String, flags: UInt32, addrs: [String])] = []
        }
        let collector = Collector()
        let contextPtr = Unmanaged.passUnretained(collector).toOpaque()
        var errbuf = [CChar](repeating: 0, count: 512)

        _ = ice_pcap_list_interfaces({ namePtr, descPtr, flags, addrsPtr, ctx in
            guard let ctx, let namePtr else { return }
            let col = Unmanaged<Collector>.fromOpaque(ctx).takeUnretainedValue()
            let name = String(cString: namePtr)
            let desc = descPtr.map { String(cString: $0) } ?? ""
            let addrsCSV = addrsPtr.map { String(cString: $0) } ?? ""
            let addrs = addrsCSV.isEmpty ? [] : addrsCSV.split(separator: ",").map(String.init)
            col.raw.append((name, desc, flags, addrs))
        }, contextPtr, &errbuf, errbuf.count)

        let interestingPrefixes = ["en", "lo", "utun", "bridge", "awdl", "ap", "anpi", "gif", "stf"]
        var interfaces: [NetworkInterfaceInfo] = []

        for item in collector.raw {
            guard interestingPrefixes.contains(where: { item.name.hasPrefix($0) }) else { continue }
            let isUp = (item.flags & UInt32(PCAP_IF_UP)) != 0
            let isRunning = (item.flags & UInt32(PCAP_IF_RUNNING)) != 0
            let isLoopback = (item.flags & UInt32(PCAP_IF_LOOPBACK)) != 0 || item.name == "lo0"
            // Only the primary CoreWLAN station interface (e.g. en0) supports Monitor mode;
            // exclude virtual Apple interfaces like ap1 (SoftAP) and awdl0 (AWDL P2P).
            let isWireless = (wifiName != nil && item.name == wifiName)
            guard isUp || isWireless || isLoopback else { continue }

            interfaces.append(NetworkInterfaceInfo(
                name: item.name,
                description: item.desc,
                isUp: isUp,
                isRunning: isRunning,
                isLoopback: isLoopback,
                isWireless: isWireless,
                isPktap: false,
                addresses: item.addrs
            ))
        }

        // Add Apple PKTAP pseudo-interfaces (provides per-packet PID & process name in Managed mode)
        if let wifiName {
            interfaces.append(NetworkInterfaceInfo(
                name: "pktap,\(wifiName)",
                description: "Apple PKTAP on \(wifiName) with process metadata",
                isUp: true,
                isRunning: true,
                isLoopback: false,
                isWireless: false,
                isPktap: true,
                addresses: []
            ))
        }
        interfaces.append(NetworkInterfaceInfo(
            name: "pktap,all",
            description: "Apple PKTAP across all interfaces with process metadata",
            isUp: true,
            isRunning: true,
            isLoopback: false,
            isWireless: false,
            isPktap: true,
            addresses: []
        ))

        interfaces.sort { lhs, rhs in
            func priority(_ iface: NetworkInterfaceInfo) -> Int {
                if iface.isWireless { return 0 }
                if iface.name.hasPrefix("en") && !iface.addresses.isEmpty { return 1 }
                if iface.name.hasPrefix("pktap,en") { return 2 }
                if iface.name == "pktap,all" { return 3 }
                if iface.isLoopback { return 4 }
                if iface.name.hasPrefix("utun") && !iface.addresses.isEmpty { return 5 }
                if !iface.addresses.isEmpty { return 6 }
                return 7
            }
            let lp = priority(lhs)
            let rp = priority(rhs)
            if lp != rp { return lp < rp }
            return lhs.name < rhs.name
        }

        return interfaces
    }

    public func start(configuration: SnifferConfiguration) -> Result<SnifferStatus, Error> {
        gate.withLock { _ in
            endRun()
            let isMonitor = configuration.mode.isMonitor && !configuration.interface.hasPrefix("pktap")
            if isMonitor { cutWiFi() }

            let source: PcapSource
            switch PcapSource.open(configuration, isMonitor: isMonitor) {
            case .success(let opened): source = opened
            case .failure(let failure): return .failure(fail(failure))
            }

            var channel: UInt8?
            if case .monitorFixed(let fixed) = configuration.mode, isMonitor {
                if let problem = Self.setWiFiChannel(fixed) {
                    source.close()
                    return .failure(fail(CaptureError(message: problem)))
                }
                channel = fixed
            }
            let isHopping = if case .monitorHopping = configuration.mode { isMonitor } else { false }
            begin(source, SnifferStatus(
                isCapturing: true,
                interface: configuration.interface,
                mode: configuration.mode,
                linkType: source.linkType,
                currentChannel: channel,
                availableInterfaces: Self.enumerateInterfaces()
            ), isHopping: isHopping)
            Self.logger.notice("Capturing on \(configuration.interface, privacy: .public), \(configuration.mode.label, privacy: .public)")
            return .success(state.withLock { $0.status })
        }
    }

    /// Returns once the capture has ended, or after a moment if it's stuck. It then ends by itself.
    public func stop() {
        gate.withLock { _ in endRun() }
    }

    struct CaptureError: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    private func fail(_ error: CaptureError) -> CaptureError {
        restoreWiFi()
        publish {
            $0.isCapturing = false
            $0.lastError = error.message
        }
        return error
    }

    // MARK: - One run

    func begin(_ source: any PacketSource, _ status: SnifferStatus, isHopping: Bool = false) {
        let run = Run(source: source)
        state.withLock { s in
            s.run = run
            s.status = status
        }
        onStatus(status)

        run.threads.enter()
        let reader = Thread { [self] in
            read(run)
            run.threads.leave()
        }
        reader.name = "com.mihaicristian.ice.capture"
        reader.qualityOfService = .userInitiated
        reader.start()

        guard isHopping else { return }
        run.threads.enter()
        let hopper = Thread { [self] in
            hop(run)
            run.threads.leave()
        }
        hopper.name = "com.mihaicristian.ice.channels"
        hopper.start()
    }

    private func endRun() {
        guard let run = state.withLock({ $0.run }) else { return }
        run.stop()
        if run.threads.wait(timeout: .now() + 1.5) == .timedOut {
            Self.logger.error("A capture takes long to end, and goes on alone")
            finish(run, captured: nil)
        }
    }

    private func read(_ run: Run) {
        var batch: [CapturedPacket] = [], batchBytes = 0, captured: UInt64 = 0
        var lastBatch = ContinuousClock.now, lastCount = lastBatch, told: (UInt64, UInt64) = (0, 0)
        batch.reserveCapacity(Self.largestBatch)

        func send() {
            guard !batch.isEmpty else { return }
            onPackets(batch)
            batch.removeAll(keepingCapacity: true)
            batchBytes = 0
        }

        reading: while !run.isStopping.load(ordering: .acquiring) {
            switch run.source.next() {
            case .packet(let packet):
                batch.append(packet)
                batchBytes += packet.data.count
                captured += 1
            case .nothing:
                // Something may still have to leave for the app: the end of a burst, or how many there are by now.
                let due = [
                    batch.isEmpty ? nil : lastBatch + Self.batchPause,
                    captured == told.0 ? nil : lastCount + Self.countPause,
                ].compactMap(\.self).min()
                run.source.wait(until: due)
            case .ended:
                break reading
            case .failed(let message):
                publish(from: run) { $0.lastError = "Capture error: \(message)" }
                break reading
            }

            let now = ContinuousClock.now
            if batch.count >= Self.largestBatch || batchBytes >= Self.largestBatchBytes || now - lastBatch >= Self.batchPause {
                lastBatch = now
                send()
            }
            if now - lastCount >= Self.countPause {
                lastCount = now
                let counts = (captured, dropped(by: run))
                if counts != told {
                    told = counts
                    publish(from: run) { ($0.packetsCaptured, $0.packetsDropped) = counts }
                }
            }
        }

        send()
        let missed = dropped(by: run)
        run.stop()
        run.source.close()
        finish(run, captured: (captured, missed))
        Self.logger.notice("Capture ended after \(captured) packets")
    }

    private func dropped(by run: Run) -> UInt64 {
        (run.source.dropped() ?? 0) &+ run.undelivered.load(ordering: .relaxed)
    }

    /// Only the first call for a run counts, and none after another run has begun.
    private func finish(_ run: Run, captured: (UInt64, UInt64)?) {
        let status: SnifferStatus? = state.withLock { s in
            guard s.run === run else { return nil }
            s.run = nil
            s.status.isCapturing = false
            s.status.currentChannel = nil
            if let captured { (s.status.packetsCaptured, s.status.packetsDropped) = captured }
            return s.status
        }
        guard let status else { return }
        restoreWiFi()
        onStatus(status)
    }

    private func hop(_ run: Run) {
        var channels = Self.hopChannels.makeIterator()
        repeat {
            guard let channel = channels.next() else {
                channels = Self.hopChannels.makeIterator()
                continue
            }
            if Self.setWiFiChannel(channel) == nil { publish(from: run) { $0.currentChannel = channel } }
        } while run.stopped.wait(timeout: .now() + Self.dwell) == .timedOut
    }

    private func publish(from run: Run? = nil, _ change: (inout SnifferStatus) -> Void) {
        let status: SnifferStatus? = state.withLock { s in
            guard run == nil || s.run === run else { return nil }
            change(&s.status)
            return s.status
        }
        if let status { onStatus(status) }
    }

    // MARK: - CoreWLAN Helpers

    private static func defaultWiFiInterfaceName() -> String? {
        #if canImport(CoreWLAN)
        return CWWiFiClient.shared().interface()?.interfaceName
        #else
        return nil
        #endif
    }

    private static func setWiFiChannel(_ number: UInt8) -> String? {
        #if canImport(CoreWLAN)
        guard let iface = CWWiFiClient.shared().interface() else {
            return "No Wi-Fi interface found"
        }
        let targetBand: CWChannelBand = number <= 14 ? .band2GHz : .band5GHz
        guard let channels = iface.supportedWLANChannels(),
              let target = channels.first(where: {
                  $0.channelNumber == Int(number)
                      && $0.channelBand == targetBand
                      && $0.channelWidth == .width20MHz
              }) else {
            return "Channel \(number) is not supported by this Wi-Fi adapter"
        }
        do {
            try iface.setWLANChannel(target)
            return nil
        } catch {
            return "CoreWLAN channel error: \(error.localizedDescription)"
        }
        #else
        return "CoreWLAN unavailable"
        #endif
    }

    /// macOS only hands out raw Wi-Fi frames while it isn't connected.
    private func cutWiFi() {
        #if canImport(CoreWLAN)
        guard let interface = CWWiFiClient.shared().interface() else { return }
        state.withLock { $0.hasCutWiFi = true }
        interface.disassociate()
        #endif
    }

    private func restoreWiFi() {
        let hasCut = state.withLock { s in
            defer { s.hasCutWiFi = false }
            return s.hasCutWiFi
        }
        guard hasCut else { return }
        #if canImport(CoreWLAN)
        guard let interface = CWWiFiClient.shared().interface() else { return }
        do {
            try interface.setPower(false)
            try interface.setPower(true)
            Self.logger.notice("Turned Wi-Fi off and on to bring the connection back")
        } catch {
            let message = "Could not power-cycle Wi-Fi: \(error.localizedDescription)"
            Self.logger.error("\(message, privacy: .public)")
            publish { $0.lastError = message }
        }
        #endif
    }
}

/// An open `libpcap` handle.
private final class PcapSource: PacketSource {
    let linkType: Int32
    /// Read by the one thread that reads, and closed by it. The lock is for `interrupt`, which comes from another.
    private nonisolated(unsafe) let handle: OpaquePointer
    private let doorbell: Doorbell
    private let isClosed = Mutex(false)

    private init(handle: OpaquePointer, doorbell: Doorbell) {
        self.handle = handle
        self.doorbell = doorbell
        linkType = ice_pcap_datalink(handle)
    }

    static func open(_ configuration: SnifferConfiguration, isMonitor: Bool) -> Result<PcapSource, PacketCaptureSession.CaptureError> {
        let filter = configuration.bpfFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        var problem = [CChar](repeating: 0, count: 512)
        let handle = ice_pcap_open_live(
            configuration.interface,
            isMonitor,
            configuration.promiscuous,
            configuration.snaplen,
            8 << 20,
            isMonitor ? PacketLinkType.radiotap : -1,
            filter.isEmpty ? nil : filter,
            &problem,
            problem.count
        )
        guard let handle else { return .failure(.init(message: Self.text(problem))) }
        guard let doorbell = Doorbell(ice_pcap_descriptor(handle)) else {
            ice_pcap_close(handle)
            return .failure(.init(message: "Can’t wait for packets on \(configuration.interface)"))
        }
        return .success(PcapSource(handle: handle, doorbell: doorbell))
    }

    private static func text(_ buffer: [CChar]) -> String {
        String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    func next() -> PacketRead {
        var packet = ice_pcap_packet_t()
        switch ice_pcap_next_packet(handle, &packet, nil, 0) {
        case 1:
            guard let bytes = packet.data, packet.captured_length > 0 else { return .nothing }
            return .packet(CapturedPacket(
                timestamp: packet.timestamp,
                wireLength: packet.wire_length,
                linkType: linkType,
                data: Data(bytes: bytes, count: Int(packet.captured_length))
            ))
        case 0:
            return .nothing
        case -2:
            return .ended
        default:
            // Only a failure needs room for a message, not every packet.
            var problem = [CChar](repeating: 0, count: 512)
            ice_pcap_last_error(handle, &problem, problem.count)
            return .failed(Self.text(problem))
        }
    }

    func wait(until deadline: ContinuousClock.Instant?) { doorbell.wait(until: deadline) }

    func dropped() -> UInt64? {
        var stats = ice_pcap_stats_t()
        return ice_pcap_get_stats(handle, &stats) ? stats.dropped &+ stats.if_dropped : nil
    }

    func interrupt() {
        isClosed.withLock { isClosed in
            guard !isClosed else { return }
            ice_pcap_break(handle)
            doorbell.ring()
        }
    }

    func close() {
        isClosed.withLock { isClosed in
            guard !isClosed else { return }
            isClosed = true
            ice_pcap_close(handle)
        }
    }
}
