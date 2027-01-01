import Foundation
import Synchronization
import Testing
@testable import IceKit

/// Stands in for a network card, and notices when it's used after it was closed.
private final class Card: PacketSource {
    struct State {
        var isClosed = false
        var closedTimes = 0
        var usedAfterClose = 0
        var waits = 0
        var left: Int
    }

    let linkType: Int32 = 1
    let state: Mutex<State>
    let more = DispatchSemaphore(value: 0)
    /// A driver that doesn't react for a while.
    let stuckFor: TimeInterval

    init(packets: Int, stuckFor: TimeInterval = 0) {
        state = Mutex(State(left: packets))
        self.stuckFor = stuckFor
    }

    private func use<T>(_ body: (inout State) -> T) -> T {
        state.withLock { s in
            if s.isClosed { s.usedAfterClose += 1 }
            return body(&s)
        }
    }

    func next() -> PacketRead {
        if use({ $0.left > 0 }) {
            use { $0.left -= 1 }
            return .packet(CapturedPacket(timestamp: 1, wireLength: 60, linkType: 1, data: Data(count: 60)))
        }
        return use { _ in .nothing }
    }

    func wait(until deadline: ContinuousClock.Instant?) {
        use { $0.waits += 1 }
        if stuckFor > 0 { return Thread.sleep(forTimeInterval: stuckFor) }
        guard let deadline else { return more.wait() }
        _ = more.wait(timeout: .now() + max(.zero, deadline - .now) / .seconds(1))
    }

    func receive(_ packets: Int) {
        use { $0.left += packets }
        more.signal()
    }

    func dropped() -> UInt64? { use { _ in 3 } }
    func interrupt() { if !state.withLock({ $0.isClosed }) { more.signal() } }
    func close() { state.withLock { s in s.isClosed = true; s.closedTimes += 1 } }
}

@Suite("Packet capture")
struct PacketCaptureTests {
    private final class Log: Sendable {
        let packets = Atomic(0)
        let statuses = Mutex<[SnifferStatus]>([])
        func session() -> PacketCaptureSession {
            PacketCaptureSession(
                onPackets: { [self] in packets.add($0.count, ordering: .relaxed) },
                onStatus: { [self] status in statuses.withLock { $0.append(status) } }
            )
        }
    }

    private static let running = SnifferStatus(isCapturing: true, interface: "test0")

    @Test func `Stopping hands over what was captured and closes the card once`() async throws {
        let log = Log(), session = log.session(), card = Card(packets: 1_000)
        session.begin(card, Self.running)
        // There is no event for "the card has nothing left", so this looks again every few milliseconds.
        while card.state.withLock({ $0.left }) > 0 { try await Task.sleep(for: .milliseconds(2)) }
        session.noteUndelivered(5)
        let clock = ContinuousClock(), took = clock.measure { session.stop() }
        #expect(took < .milliseconds(200)) // It doesn't sit out the time a read may take.
        #expect(log.packets.load(ordering: .relaxed) == 1_000)
        #expect(card.state.withLock { $0.closedTimes == 1 && $0.usedAfterClose == 0 })
        let last = try #require(log.statuses.withLock { $0.last })
        #expect(!last.isCapturing && last.packetsCaptured == 1_000 && last.packetsDropped == 8)
        #expect(!session.isCapturing)
    }

    @Test func `A network where nothing happens wakes nobody`() async throws {
        let log = Log(), session = log.session(), card = Card(packets: 0)
        session.begin(card, Self.running)
        // The first packet leaves at once. The next two come right after it, and may wait for more.
        try await Task.sleep(for: .milliseconds(100))
        card.receive(1)
        try await Task.sleep(for: .milliseconds(20))
        card.receive(2)
        try await Task.sleep(for: .milliseconds(1_500))
        #expect(log.packets.load(ordering: .relaxed) == 3)
        #expect(log.statuses.withLock { $0.last?.packetsCaptured } == 3)
        let waits = card.state.withLock { $0.waits }
        try await Task.sleep(for: .milliseconds(700))
        #expect(card.state.withLock { $0.waits } == waits, "it woke up for nothing")
        // One at the start. On a busy Mac the two arrivals can lie more than a second apart, and then each of them has its own:
        // for the packets to leave, for the count, for nothing at all, and one for a signal that came after its packet was read.
        #expect(waits <= 1 + 2 * 4)
        session.stop()
        #expect(card.state.withLock { $0.closedTimes == 1 && $0.usedAfterClose == 0 })
    }

    @Test func `A thread that waits wakes for something to read, for a ring, and at its time`() throws {
        var ends: [Int32] = [0, 0]
        #expect(pipe(&ends) == 0)
        defer { ends.forEach { close($0) } }
        let bell = try #require(Doorbell(ends[0])), clock = ContinuousClock()
        // Far more than a busy Mac needs, so whoever sits it out didn't hear.
        let long = Duration.seconds(40)
        #expect(Doorbell(-1) == nil)

        let sleeps = clock.measure { bell.wait(until: .now + .milliseconds(80)) }
        #expect(sleeps >= .milliseconds(79))
        #expect(clock.measure { bell.wait(until: .now - .seconds(1)) } < long / 2)

        // One ring from before counts, and only once.
        bell.ring()
        #expect(clock.measure { bell.wait(until: .now + long) } < long / 2)
        #expect(clock.measure { bell.wait(until: .now + .milliseconds(60)) } >= .milliseconds(59))
        // From a thread of its own: the shared ones are all taken for many seconds while the sanitizers slow every test down.
        Thread.detachNewThread {
            Thread.sleep(forTimeInterval: 0.05)
            bell.ring()
        }
        #expect(clock.measure { bell.wait(until: .now + long) } < long / 2)

        // For as long as there is something to read, nobody sleeps.
        #expect(write(ends[1], "x", 1) == 1)
        #expect(clock.measure { bell.wait(until: .now + long); bell.wait(until: .now + long) } < long / 2)
    }

    @Test func `Starting and stopping over and over never touches a closed card`() async {
        let log = Log(), session = log.session()
        var cards: [Card] = []
        for index in 0..<200 {
            let card = Card(packets: index % 5)
            cards.append(card)
            session.begin(card, Self.running)
            await withTaskGroup(of: Void.self) { group in
                // From several places at once, as when the app quits while the reader presses Stop.
                for _ in 0..<3 { group.addTask { session.stop() } }
            }
        }
        #expect(cards.allSatisfy { card in card.state.withLock { $0.closedTimes == 1 && $0.usedAfterClose == 0 } })
    }

    @Test func `A capture that is stuck can’t disturb the one after it`() async throws {
        let log = Log(), session = log.session(), stuck = Card(packets: 0, stuckFor: 2)
        session.begin(stuck, Self.running)
        try await Task.sleep(for: .milliseconds(20))
        session.stop()
        let card = Card(packets: 10)
        session.begin(card, Self.running)
        // Long enough for the first to come back.
        while stuck.state.withLock({ !$0.isClosed }) { try await Task.sleep(for: .milliseconds(10)) }
        try await Task.sleep(for: .milliseconds(50))
        #expect(session.isCapturing)
        #expect(card.state.withLock { !$0.isClosed })
        session.stop()
        #expect(card.state.withLock { $0.closedTimes == 1 && $0.usedAfterClose == 0 })
    }

    @Test func `A batch arrives as it was sent, and a broken one up to the break`() {
        let packets = (0..<20).map { CapturedPacket(timestamp: Double($0) + 0.25, wireLength: UInt32($0 * 100), linkType: $0.isMultiple(of: 2) ? 1 : 149, data: Data(repeating: UInt8($0), count: $0 * 7)) }
        let message = PacketBatch.encode(packets)
        #expect(PacketBatch.decode(message) == packets)
        #expect(PacketBatch.decode(Data([9]) + message.dropLast(3)).count < packets.count)
        #expect(PacketBatch.decode(message.dropLast(3)) == Array(packets.dropLast()))
        #expect(PacketBatch.decode(Data(repeating: 0xFF, count: 200)).isEmpty)
        // A slice doesn't begin at 0.
        #expect(PacketBatch.decode((Data([1, 2, 3]) + message).dropFirst(3)) == packets)
    }
}

@Suite("What a recording is about")
struct RecordingScopeTests {
    private static func flow(
        to host: String = "203.0.113.9", named name: String? = "shop.example", port: UInt16 = 443, from local: UInt16 = 50_123,
        _ transport: TransportProtocol = .tcp, _ direction: FlowDirection = .outbound, _ state: FlowState = .closed
    ) -> NetworkFlow {
        NetworkFlow(
            direction: direction, transportProtocol: transport, localHost: "192.0.2.10", localPort: local, remoteHost: host, remotePort: port,
            resolvedDomain: name, process: FilterBench.app(), state: state
        )
    }

    private static func packet(_ source: UInt16, _ destination: UInt16) -> DecodedPacket {
        var packet = DecodedPacket()
        packet.transport = .udp(UDPHeader(sourcePort: source, destinationPort: destination, length: 8, checksum: 0, byteRange: 0..<8))
        return packet
    }

    @Test func `An open connection is recorded alone`() {
        let scope = RecordingScope(of: Self.flow(.tcp, .outbound, .active), others: [Self.flow(to: "203.0.113.10")])
        #expect(scope.filter == "tcp and host 203.0.113.9 and port 443 and port 50123")
        #expect(PacketCaptureSession.validateBPFFilter(scope.filter) == nil)
    }

    @Test func `After one that is over, the next is recorded at any address of the site, and over HTTP3 as well`() {
        let others = [Self.flow(to: "2001:db8::7", .udp), Self.flow(to: "203.0.113.9"), Self.flow(to: "198.51.100.4", named: "other.example"), Self.flow(to: "203.0.113.10")]
        let scope = RecordingScope(of: Self.flow(), others: others)
        #expect(scope.filter == "(host 203.0.113.9 or host 2001:db8::7 or host 203.0.113.10) and port 443")
        #expect(PacketCaptureSession.validateBPFFilter(scope.filter) == nil)
        #expect(RecordingScope(of: Self.flow(named: nil), others: others).filter == "host 203.0.113.9 and port 443")
    }

    @Test func `A site with any number of addresses still fits into the filter`() {
        let scope = RecordingScope(of: Self.flow(), others: (0..<5_000).lazy.map { Self.flow(to: "2001:db8::\(String($0 + 1, radix: 16))") })
        #expect(scope.filter.components(separatedBy: "host ").count - 1 == RecordingScope.mostAddresses)
        #expect(PacketCaptureSession.validateBPFFilter(scope.filter) == nil)
    }

    @Test func `Whoever connected to this Mac comes back from another port`() {
        let scope = RecordingScope(of: Self.flow(port: 61_000, from: 8_080, .tcp, .inbound), others: [])
        #expect(scope.filter == "host 203.0.113.9 and port 8080")
    }

    @Test func `A place without an address doesn’t break the filter`() {
        #expect(RecordingScope(of: Self.flow(to: "not an address"), others: []).filter == "port 443")
        #expect(RecordingScope(of: Self.flow(to: "", port: 0, from: 0), others: []).filter.isEmpty)
    }

    @Test func `Sent and received stay right at another address`() {
        #expect(RecordingScope.isReceived(Self.packet(443, 50_999), in: Self.flow()))
        #expect(!RecordingScope.isReceived(Self.packet(50_999, 443), in: Self.flow()))
        let incoming = Self.flow(port: 61_000, from: 8_080, .tcp, .inbound)
        #expect(RecordingScope.isReceived(Self.packet(61_001, 8_080), in: incoming))
        #expect(!RecordingScope.isReceived(Self.packet(8_080, 61_001), in: incoming))
    }
}
