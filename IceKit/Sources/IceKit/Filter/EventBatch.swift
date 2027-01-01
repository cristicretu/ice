import Foundation

/// Several events as one message.
public enum EventBatch {
    /// Folds together what belongs together, so a connection that opened and closed within one batch is one event.
    /// Only bytes are added up. Everything else is kept, in the order it happened.
    public static func folded(_ events: [FlowEvent]) -> [FlowEvent] {
        guard events.count > 1 else { return events }
        var out: [FlowEvent] = []
        out.reserveCapacity(events.count)
        var starts: [UUID: Int] = [:], moves: [UUID: Int] = [:]

        for event in events {
            switch event {
            case .flowStarted(let flow):
                if let index = starts[flow.id], case .flowStarted(var known) = out[index] {
                    // It was given up as silent, and speaks after all.
                    known.state = flow.state
                    known.endedAt = flow.endedAt
                    out[index] = .flowStarted(known)
                } else {
                    starts[flow.id] = out.count
                    out.append(event)
                }

            case .flowUpdated(let update):
                if let index = starts[update.flowID], case .flowStarted(var flow) = out[index] {
                    flow.apply(update)
                    out[index] = .flowStarted(flow)
                } else if update.isOnlyBytes, let index = moves[update.flowID], case .flowUpdated(let earlier) = out[index] {
                    out[index] = .flowUpdated(FlowUpdate(
                        flowID: update.flowID,
                        timestamp: update.timestamp,
                        bytesOutDelta: earlier.bytesOutDelta &+ update.bytesOutDelta,
                        bytesInDelta: earlier.bytesInDelta &+ update.bytesInDelta
                    ))
                } else {
                    if update.isOnlyBytes { moves[update.flowID] = out.count }
                    out.append(event)
                }

            case .flowClosed(let close):
                if let index = starts[close.flowID], case .flowStarted(var flow) = out[index] {
                    flow.state = close.wasBlocked ? .blocked : .closed
                    flow.endedAt = close.endedAt
                    flow.lastActivityAt = close.endedAt
                    if let rule = close.blockedByRuleName { flow.blockedByRuleName = rule }
                    if let bytes = close.totalBytesOut { flow.bytesOut = bytes }
                    if let bytes = close.totalBytesIn { flow.bytesIn = bytes }
                    flow.isUncounted = close.isUncounted
                    out[index] = .flowStarted(flow)
                } else {
                    // Bytes that move after this are a new beginning, and must not be counted before it.
                    moves[close.flowID] = nil
                    out.append(event)
                }

            case .payloadAppended, .httpExchangeCaptured:
                out.append(event)
            }
        }
        return out
    }

    /// How many bytes of traffic an event carries. Everything else in it is small.
    static func weight(of event: FlowEvent) -> Int {
        switch event {
        case .payloadAppended(_, let chunk): chunk.data.count
        case .httpExchangeCaptured(_, let exchange): exchange.requestBody.count + exchange.responseBody.count
        default: 0
        }
    }

    /// In parts of about `heavy` bytes. Almost always that is one.
    static func divided(_ events: [FlowEvent], heavy: Int) -> [[FlowEvent]] {
        var parts: [[FlowEvent]] = [], start = 0, total = 0
        for (index, event) in events.enumerated() {
            total += weight(of: event)
            guard total >= heavy else { continue }
            parts.append(Array(events[start...index]))
            (start, total) = (index + 1, 0)
        }
        if start < events.count { parts.append(start == 0 ? events : Array(events[start...])) }
        return parts
    }

    /// Reads a message. One event that makes no sense doesn't take the others with it.
    public static func decode(_ data: Data) -> [FlowEvent] {
        let decoder = JSONDecoder()
        if let events = try? decoder.decode([FlowEvent].self, from: data) { return events }
        return ((try? decoder.decode([Attempt].self, from: data)) ?? []).compactMap(\.event)
    }

    private struct Attempt: Decodable {
        let event: FlowEvent?
        init(from decoder: Decoder) throws { event = try? FlowEvent(from: decoder) }
    }
}

extension FlowUpdate {
    /// Nothing new but how much moved.
    var isOnlyBytes: Bool {
        resolvedDomain == nil && tlsInfo == nil && dnsInfo == nil && isDeepInspected == nil && blockedByRuleName == nil && localHost == nil
    }
}

extension NetworkFlow {
    mutating func apply(_ update: FlowUpdate) {
        bytesOut &+= update.bytesOutDelta
        bytesIn &+= update.bytesInDelta
        lastActivityAt = update.timestamp
        if let domain = update.resolvedDomain, !domain.isEmpty { resolvedDomain = domain }
        if let tls = update.tlsInfo { tlsInfo = tls }
        if let dns = update.dnsInfo { dnsInfo = dns }
        if let isRead = update.isDeepInspected { isDeepInspected = isRead }
        if let rule = update.blockedByRuleName {
            blockedByRuleName = rule
            state = .blocked
        }
        learnPlace(from: update)
    }

    /// Where on this Mac it starts, and through which network it goes.
    public mutating func learnPlace(from update: FlowUpdate) {
        guard let host = update.localHost else { return }
        localHost = host
        localPort = update.localPort ?? localPort
        interfaceName = update.interfaceName
        isVPNInterface = update.isVPNInterface
    }
}
