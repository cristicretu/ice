import Darwin
import Foundation
import IceKit

/// What Ice can see without its system extension: which connections are open, and roughly how much each program moves.
///
/// Nothing tells an ordinary app about the connections of others, so this has to ask every now and then. It asks less often
/// while nobody is looking, and not at all once the extension is on.
actor LocalFallbackMonitor {
    private var known: [OpenSockets.Socket: UUID] = [:]
    private var moved: [Int32: (in: UInt64, out: UInt64)] = [:]
    private var isWatched = true
    private var pause: Task<Void, any Error>?

    private var interval: Duration { isWatched ? .seconds(2) : .seconds(10) }

    func setWatched(_ isWatched: Bool) {
        self.isWatched = isWatched
        // Whoever has just opened the window doesn't have to wait for the end of a long pause.
        if isWatched { pause?.cancel() }
    }

    /// What changed, and the time it took: the bytes in it moved in that many seconds, not all at once.
    typealias Report = (events: [FlowEvent], seconds: Double)

    nonisolated func reports() -> AsyncStream<Report> {
        AsyncStream { continuation in
            let task = Task(priority: .utility) {
                var last = ContinuousClock.now
                await forget()
                while !Task.isCancelled {
                    let now = ContinuousClock.now, events = await look()
                    continuation.yield((events, max(1, (now - last) / .seconds(1))))
                    last = now
                    await rest()
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    private func forget() {
        known = [:]
        moved = [:]
    }

    /// The end of everything it has reported as open.
    func finish() -> [FlowEvent] {
        defer { forget() }
        return known.values.map { .flowClosed(FlowClose(flowID: $0, isUncounted: true)) }
    }

    private func rest() async {
        let interval = interval
        let pause = Task { try await Task.sleep(for: interval, tolerance: interval / 5) }
        self.pause = pause
        await withTaskCancellationHandler { _ = await pause.result } onCancel: { pause.cancel() }
    }

    private func look() async -> [FlowEvent] {
        let now = Date(), open = OpenSockets.connected()
        // Bytes are only known for a whole program. Its first connection gets them.
        var bytes = open.isEmpty ? [:] : await movedSinceLastTime()
        var events: [FlowEvent] = []
        for socket in open {
            let (received, sent) = bytes.removeValue(forKey: socket.pid) ?? (0, 0)
            if let id = known[socket] {
                guard received > 0 || sent > 0 else { continue }
                events.append(.flowUpdated(FlowUpdate(flowID: id, timestamp: now, bytesOutDelta: sent, bytesInDelta: received)))
            } else {
                let id = UUID()
                known[socket] = id
                var flow = NetworkFlow(
                    id: id,
                    startedAt: now,
                    direction: socket.isInbound ? .inbound : .outbound,
                    transportProtocol: socket.transport,
                    localHost: socket.localHost,
                    localPort: socket.localPort,
                    remoteHost: socket.remoteHost,
                    remotePort: socket.remotePort,
                    process: ProcessProvenance.shared.complete(ProcessProvenance.shared.identify(pid: socket.pid)),
                    bytesOut: sent,
                    bytesIn: received
                )
                // It is connected. How much of what the program moves goes through it, nobody says.
                flow.isUncounted = true
                events.append(.flowStarted(flow))
            }
        }
        for (socket, id) in known where !open.contains(socket) {
            known[socket] = nil
            events.append(.flowClosed(FlowClose(flowID: id, endedAt: now, isUncounted: true)))
        }
        return events
    }

    /// From nettop, the only public way to these numbers. Leaving it running is no better: it looks around by the clock as
    /// well, and took twice the CPU time for each look (19 ms, and 9 ms when started anew).
    private func movedSinceLastTime() async -> [Int32: (in: UInt64, out: UInt64)] {
        guard let output = await Self.run("/usr/bin/nettop", ["-P", "-L", "1", "-n", "-x", "-J", "bytes_in,bytes_out"]) else { return [:] }
        var totals: [Int32: (in: UInt64, out: UInt64)] = [:], changes: [Int32: (in: UInt64, out: UInt64)] = [:]
        // Like "Safari.512,1024,2048,". The name can have dots and commas of its own.
        for line in output.split(separator: "\n").dropFirst() {
            let parts = line.split(separator: ",").suffix(3)
            guard parts.count == 3, let name = parts.first, let dot = name.lastIndex(of: "."), let pid = Int32(name[name.index(after: dot)...]) else { continue }
            let numbers = parts.dropFirst().map { UInt64($0) ?? 0 }
            totals[pid] = (numbers[0], numbers[1])
            if let before = moved[pid], numbers[0] > before.in || numbers[1] > before.out {
                changes[pid] = (numbers[0] - min(numbers[0], before.in), numbers[1] - min(numbers[1], before.out))
            }
        }
        moved = totals
        return changes
    }

    @concurrent
    private static func run(_ path: String, _ arguments: [String]) async -> String? {
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            let output = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return String(decoding: output, as: UTF8.self)
        } catch {
            return nil
        }
    }
}
