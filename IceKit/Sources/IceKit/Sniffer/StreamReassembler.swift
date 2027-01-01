import Foundation

public struct StreamSegment: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let packetNumber: UInt64
    public let timestamp: Double
    public let isClient: Bool
    public let data: Data

    public init(
        id: UUID = UUID(),
        packetNumber: UInt64,
        timestamp: Double,
        isClient: Bool,
        data: Data
    ) {
        self.id = id
        self.packetNumber = packetNumber
        self.timestamp = timestamp
        self.isClient = isClient
        self.data = data
    }
}

public struct ReassembledStream: Sendable {
    public let transportLabel: String
    public let clientEndpoint: String
    public let serverEndpoint: String
    public let segments: [StreamSegment]
    public let clientBytes: Int
    public let serverBytes: Int
    public let packetCount: Int

    public init(
        transportLabel: String,
        clientEndpoint: String,
        serverEndpoint: String,
        segments: [StreamSegment],
        clientBytes: Int,
        serverBytes: Int,
        packetCount: Int
    ) {
        self.transportLabel = transportLabel
        self.clientEndpoint = clientEndpoint
        self.serverEndpoint = serverEndpoint
        self.segments = segments
        self.clientBytes = clientBytes
        self.serverBytes = serverBytes
        self.packetCount = packetCount
    }
}

/// Puts both sides of a TCP or UDP conversation back together from captured packets: in order, and every byte once.
public enum StreamReassembler {
    public struct PacketInput: Sendable {
        public let number: UInt64
        public let timestamp: Double
        public let data: Data
        public let decoded: DecodedPacket

        public init(number: UInt64, timestamp: Double, data: Data, decoded: DecodedPacket) {
            self.number = number
            self.timestamp = timestamp
            self.data = data
            self.decoded = decoded
        }
    }

    public static func followStream(
        for target: PacketInput,
        in packets: [PacketInput],
        maxBytesPerStream: Int = 2 * 1024 * 1024
    ) -> ReassembledStream? {
        guard let targetTuple = endpointTuple(from: target.decoded) else { return nil }

        // Establish client -> server orientation (prefer SYN packet or ephemeral source port)
        var clientIP = targetTuple.srcIP
        var clientPort = targetTuple.srcPort
        var serverIP = targetTuple.dstIP
        var serverPort = targetTuple.dstPort
        if clientPort < 1024 && serverPort >= 1024 {
            swap(&clientIP, &serverIP)
            swap(&clientPort, &serverPort)
        }

        // Check for an actual TCP SYN (without ACK) to nail down true initiator
        if targetTuple.isTCP {
            for pkt in packets {
                guard let tup = endpointTuple(from: pkt.decoded), tup.isTCP else { continue }
                let matchesForward = (tup.srcIP == clientIP && tup.srcPort == clientPort && tup.dstIP == serverIP && tup.dstPort == serverPort)
                let matchesReverse = (tup.srcIP == serverIP && tup.srcPort == serverPort && tup.dstIP == clientIP && tup.dstPort == clientPort)
                if (matchesForward || matchesReverse), case .tcp(let tcp) = pkt.decoded.transport {
                    let isSYN = (tcp.flags & 0x02) != 0
                    let isACK = (tcp.flags & 0x10) != 0
                    if isSYN && !isACK {
                        clientIP = tup.srcIP
                        clientPort = tup.srcPort
                        serverIP = tup.dstIP
                        serverPort = tup.dstPort
                        break
                    }
                }
            }
        }

        var matchedPackets = 0
        var rawSegments: [(isClient: Bool, number: UInt64, timestamp: Double, payload: Data)] = []
        var sent = Order(), received = Order()
        var totalCaptured = 0

        func take(_ pieces: [Order.Piece], isClient: Bool) {
            for piece in pieces where totalCaptured < maxBytesPerStream {
                let payload = Data(piece.data.prefix(maxBytesPerStream - totalCaptured))
                totalCaptured += payload.count
                rawSegments.append((isClient, piece.number, piece.timestamp, payload))
            }
        }

        for pkt in packets {
            guard let tup = endpointTuple(from: pkt.decoded), tup.isTCP == targetTuple.isTCP else { continue }
            let isClientDir: Bool
            if tup.srcIP == clientIP && tup.srcPort == clientPort && tup.dstIP == serverIP && tup.dstPort == serverPort {
                isClientDir = true
            } else if tup.srcIP == serverIP && tup.srcPort == serverPort && tup.dstIP == clientIP && tup.dstPort == clientPort {
                isClientDir = false
            } else {
                continue
            }
            matchedPackets += 1

            let range = pkt.decoded.payloadRange
            let payload = !range.isEmpty && range.upperBound <= pkt.data.count
                ? Data(pkt.data[pkt.data.startIndex + range.lowerBound..<pkt.data.startIndex + range.upperBound]) : Data()
            guard tup.isTCP, case .tcp(let tcp) = pkt.decoded.transport else {
                if !payload.isEmpty { take([.init(number: pkt.number, timestamp: pkt.timestamp, data: payload)], isClient: isClientDir) }
                continue
            }
            let isStart = tcp.flags & 0x02 != 0
            let piece = Order.Piece(number: pkt.number, timestamp: pkt.timestamp, data: payload)
            take(isClientDir ? sent.add(piece, at: tcp.sequence, isStart: isStart) : received.add(piece, at: tcp.sequence, isStart: isStart), isClient: isClientDir)
        }
        // What is missing was never captured.
        take(sent.rest(), isClient: true)
        take(received.rest(), isClient: false)

        // Merge consecutive same-direction chunks into clean readable turns
        var merged: [StreamSegment] = []
        var clientTotal = 0
        var serverTotal = 0
        for seg in rawSegments {
            if seg.isClient { clientTotal += seg.payload.count } else { serverTotal += seg.payload.count }
            if let last = merged.last, last.isClient == seg.isClient, last.data.count + seg.payload.count <= 65_536 {
                var combined = last.data
                combined.append(seg.payload)
                merged[merged.count - 1] = StreamSegment(
                    id: last.id,
                    packetNumber: last.packetNumber,
                    timestamp: last.timestamp,
                    isClient: last.isClient,
                    data: combined
                )
            } else {
                merged.append(StreamSegment(
                    packetNumber: seg.number,
                    timestamp: seg.timestamp,
                    isClient: seg.isClient,
                    data: seg.payload
                ))
            }
        }

        return ReassembledStream(
            transportLabel: targetTuple.isTCP ? "TCP" : "UDP",
            clientEndpoint: "\(clientIP):\(clientPort)",
            serverEndpoint: "\(serverIP):\(serverPort)",
            segments: merged,
            clientBytes: clientTotal,
            serverBytes: serverTotal,
            packetCount: matchedPackets
        )
    }

    /// One side of a TCP conversation. Packets can arrive twice, overlap, or overtake each other.
    private struct Order {
        struct Piece { let number: UInt64, timestamp: Double, data: Data }

        /// Of the next byte that is due. Unknown until the first packet.
        private var next: UInt32?
        private var early: [(sequence: UInt32, piece: Piece)] = []

        /// What can be read now, in order.
        mutating func add(_ piece: Piece, at sequence: UInt32, isStart: Bool) -> [Piece] {
            if isStart { next = sequence &+ 1 }
            guard !piece.data.isEmpty else { return [] }
            early.append((isStart ? sequence &+ 1 : sequence, piece))
            if next == nil { next = sequence }
            var ready = takeReady()
            // Many packets later, the missing one won't come any more.
            if early.count > 256 { ready += skip() }
            return ready
        }

        mutating func rest() -> [Piece] {
            var rest: [Piece] = []
            while !early.isEmpty { rest += skip() }
            return rest
        }

        private mutating func takeReady() -> [Piece] {
            var ready: [Piece] = []
            while let place = early.firstIndex(where: { Int32(bitPattern: $0.sequence &- (next ?? 0)) <= 0 }) {
                let (sequence, piece) = early.remove(at: place)
                let known = Int((next ?? 0) &- sequence)
                guard known < piece.data.count else { continue }
                ready.append(Piece(number: piece.number, timestamp: piece.timestamp, data: Data(piece.data.dropFirst(known))))
                next = sequence &+ UInt32(piece.data.count)
            }
            return ready
        }

        /// Goes on after a gap.
        private mutating func skip() -> [Piece] {
            guard let expected = next, let nearest = early.min(by: { $0.sequence &- expected < $1.sequence &- expected }) else { return [] }
            next = nearest.sequence
            return takeReady()
        }
    }

    private struct Tuple {
        let isTCP: Bool
        let srcIP: String
        let srcPort: UInt16
        let dstIP: String
        let dstPort: UInt16
    }

    private static func endpointTuple(from decoded: DecodedPacket) -> Tuple? {
        let srcIP: String
        let dstIP: String
        switch decoded.network {
        case .ipv4(let h):
            srcIP = h.source
            dstIP = h.destination
        case .ipv6(let h):
            srcIP = h.source
            dstIP = h.destination
        default:
            return nil
        }

        switch decoded.transport {
        case .tcp(let tcp):
            return Tuple(isTCP: true, srcIP: srcIP, srcPort: tcp.sourcePort, dstIP: dstIP, dstPort: tcp.destinationPort)
        case .udp(let udp):
            return Tuple(isTCP: false, srcIP: srcIP, srcPort: udp.sourcePort, dstIP: dstIP, dstPort: udp.destinationPort)
        default:
            return nil
        }
    }
}
