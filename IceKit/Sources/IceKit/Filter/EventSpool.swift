import Foundation

/// Keeps events on disk while the app isn't there to take them. One event per line.
///
/// Nothing is removed before the app has said that it has it, so a crash on either side costs nothing. When the file is
/// full, the older half goes: what happened last is what someone will look for.
///
/// Not thread-safe. ``EventDelivery`` uses it on its own queue.
final class EventSpool {
    private let current: URL
    /// What is being handed over. New events go to the other file in the meantime.
    private let leaving: URL
    private let limit: Int
    private let encoder = JSONEncoder()
    /// How much of `leaving` the app has confirmed.
    private var confirmed = 0

    init(file: URL, limit: Int = 16 * 1024 * 1024) {
        current = file
        leaving = file.deletingLastPathComponent().appendingPathComponent("\(file.lastPathComponent).leaving")
        self.limit = limit
    }

    var isEmpty: Bool { PrivateFile.size(of: current) == 0 && PrivateFile.size(of: leaving) == 0 }

    func add(_ events: [FlowEvent]) throws {
        var lines = Data()
        for event in events {
            guard let line = try? encoder.encode(event), line.count < limit / 4 else { continue }
            if lines.count + line.count > limit / 4 {
                try write(lines)
                lines = Data()
            }
            lines += line
            lines.append(0x0A)
        }
        try write(lines)
    }

    private func write(_ lines: Data) throws {
        guard !lines.isEmpty else { return }
        if PrivateFile.size(of: current) + lines.count > limit { try dropOlderHalf() }
        try PrivateFile.append(lines, to: current)
    }

    private func dropOlderHalf() throws {
        let data = (try? Data(contentsOf: current, options: .mappedIfSafe)) ?? Data()
        let half = data.startIndex + max(0, data.count - limit / 2)
        guard let end = data[half...].firstIndex(of: 0x0A) else { return try PrivateFile.write(Data(), to: current) }
        try PrivateFile.write(Data(data[(end + 1)...]), to: current)
    }

    struct Batch {
        /// A list of events, ready to send.
        let message: Data
        let count: Int
        let end: Int
    }

    /// The next events to hand over, or nil when there are none left.
    func next(most: Int = 250, bytes: Int = 512 * 1024) -> Batch? {
        while true {
            if PrivateFile.size(of: leaving) == 0 {
                try? FileManager.default.removeItem(at: leaving)
                confirmed = 0
                guard PrivateFile.size(of: current) > 0, rename(current.path, leaving.path) == 0 else { return nil }
            }
            guard let data = try? Data(contentsOf: leaving, options: .mappedIfSafe), confirmed < data.count else {
                discardLeaving()
                continue
            }
            // The lines are JSON already, so they only need brackets and commas around them.
            var message = Data("[".utf8), count = 0, position = confirmed
            while count < most, message.count < bytes, position < data.count {
                let end = data[position...].firstIndex(of: 0x0A) ?? data.endIndex
                let line = data[position..<end]
                position = min(end + 1, data.endIndex)
                // The last line of a crash may have no end.
                guard line.first == UInt8(ascii: "{"), line.last == UInt8(ascii: "}") else { continue }
                if count > 0 { message.append(UInt8(ascii: ",")) }
                message += line
                count += 1
            }
            guard count > 0 else { discardLeaving(); continue }
            message.append(UInt8(ascii: "]"))
            return Batch(message: message, count: count, end: position)
        }
    }

    /// The app has these. They aren't sent again.
    func confirm(_ batch: Batch) {
        confirmed = batch.end
        if confirmed >= PrivateFile.size(of: leaving) { discardLeaving() }
    }

    func removeAll() {
        try? FileManager.default.removeItem(at: current)
        discardLeaving()
    }

    private func discardLeaving() {
        try? FileManager.default.removeItem(at: leaving)
        confirmed = 0
    }
}
