import Foundation

/// The connections in memory: the newest ones, and older ones that still talk.
///
/// They stay in the order they began, so a new one goes at the end and nothing has to move. Trimming happens once for a few
/// hundred new ones, not once for each.
public struct LiveFlows: Sendable {
    /// Oldest first.
    public private(set) var all: [NetworkFlow] = []
    private var places: [UUID: Int] = [:]
    private let limit: Int
    private let slack: Int
    /// Trimming again before this many are here would find the same old connections still talking.
    private var trimsAt: Int

    public init(limit: Int = 1_500, slack: Int = 250) {
        self.limit = limit
        self.slack = slack
        trimsAt = limit + slack
    }

    public var count: Int { all.count }
    public var isEmpty: Bool { all.isEmpty }

    public subscript(id: UUID) -> NetworkFlow? { places[id].map { all[$0] } }

    public func contains(_ id: UUID) -> Bool { places[id] != nil }

    /// Adds a connection, or replaces what is known about it.
    public mutating func add(_ flow: NetworkFlow) {
        if let place = places[flow.id] {
            all[place] = flow
        } else {
            places[flow.id] = all.count
            all.append(flow)
        }
    }

    /// Adds connections from an earlier time. Those that are here already stay as they are.
    public mutating func addOlder(_ flows: [NetworkFlow]) {
        let older = flows.filter { places[$0.id] == nil }.sorted { $0.startedAt < $1.startedAt }
        guard !older.isEmpty else { return }
        all.insert(contentsOf: older, at: 0)
        findPlaces()
    }

    /// Changes a connection where it is. Nil when it isn't here.
    @discardableResult
    public mutating func change<T>(_ id: UUID, _ edit: (inout NetworkFlow) -> T) -> T? {
        guard let place = places[id] else { return nil }
        return edit(&all[place])
    }

    public mutating func changeAll(_ edit: (inout NetworkFlow) -> Void) {
        for place in all.indices { edit(&all[place]) }
    }

    /// Takes out the oldest when there are too many, and returns them. An old one stays as long as it talks: what it moves
    /// next still has to be counted.
    public mutating func trim(now: Date = Date()) -> [NetworkFlow] {
        guard all.count >= trimsAt else { return [] }
        let anHourAgo = now.addingTimeInterval(-3_600)
        var leaving: [NetworkFlow] = [], staying: [NetworkFlow] = []
        for flow in all[..<(all.count - limit)] {
            if flow.state == .active, flow.lastActivityAt > anHourAgo { staying.append(flow) } else { leaving.append(flow) }
        }
        if !leaving.isEmpty {
            all.replaceSubrange(..<(all.count - limit), with: staying)
            findPlaces()
        }
        trimsAt = max(limit, all.count) + slack
        return leaving
    }

    /// Lets go of what was said on connections that are over, except for the newest `room` bytes. It has to be in the record
    /// already, where it is found again when somebody opens the connection.
    public mutating func lighten(to room: Int, unless isUnwritten: (UUID) -> Bool = { _ in false }) {
        var left = room
        for place in all.indices.reversed() {
            let weight = all[place].contentWeight
            guard weight > 0 else { continue }
            left -= weight
            if left < 0, all[place].state != .active, !isUnwritten(all[place].id) { all[place].dropContent() }
        }
    }

    public mutating func removeAll() {
        all.removeAll()
        places.removeAll()
        trimsAt = limit + slack
    }

    private mutating func findPlaces() {
        places.removeAll(keepingCapacity: true)
        for (place, flow) in all.enumerated() { places[flow.id] = place }
    }
}

public extension NetworkFlow {
    /// Bytes of what was said on it that are in memory.
    var contentWeight: Int {
        guard !httpExchanges.isEmpty || !payloadChunks.isEmpty else { return 0 }
        return payloadChunks.reduce(httpExchanges.reduce(0) { $0 + $1.weight }) { $0 + $1.weight }
    }

    /// Keeps everything about the connection but what was said on it.
    mutating func dropContent() {
        guard !httpExchanges.isEmpty || !payloadChunks.isEmpty else { return }
        httpExchanges = []
        payloadChunks = []
        isAbridged = true
    }
}

public extension HTTPExchange {
    /// Bytes it takes in memory, roughly.
    var weight: Int { 1_024 + requestBody.count + responseBody.count + webSocketFrames.count * 512 }
}

public extension PayloadChunk {
    var weight: Int { 128 + data.count }
}
