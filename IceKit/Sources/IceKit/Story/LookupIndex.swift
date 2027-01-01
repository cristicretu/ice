import Foundation

/// Finds the name lookup that led to a connection.
///
/// A lookup is a connection of its own on the wire, and usually another program makes it: Tailscale or
/// mDNSResponder asks on the app's behalf. So the match is by name and time, and an answer that contains the
/// connection's address settles it. The asking program is only a tiebreaker.
public struct LookupIndex: Sendable {
    private var byName: [String: [NetworkFlow]] = [:]

    /// How long before a connection its lookup may have happened. Answers are reused for about a minute.
    static let reach: TimeInterval = 60

    public init(_ flows: [NetworkFlow]) {
        for flow in flows where flow.isLookup {
            guard let name = flow.dnsInfo?.queryName, !name.isEmpty else { continue }
            byName[Self.key(name), default: []].append(flow)
        }
    }

    /// No lookup at all, so Ice isn't seeing them yet.
    public var isEmpty: Bool { byName.isEmpty }

    public func lookup(for flow: NetworkFlow) -> NetworkFlow? {
        guard !flow.isLookup, flow.direction == .outbound else { return nil }
        let names = [flow.tlsInfo?.sni, flow.resolvedDomain].compactMap { $0 }.map(Self.key)
        let candidates = Set(names).flatMap { byName[$0] ?? [] }.filter {
            let lead = flow.startedAt.timeIntervalSince($0.startedAt)
            return lead >= -1 && lead <= Self.reach
        }
        return candidates.max { score($0, for: flow) < score($1, for: flow) }
    }

    private func score(_ lookup: NetworkFlow, for flow: NetworkFlow) -> Double {
        let answers = lookup.dnsInfo?.answers ?? []
        let lead = abs(flow.startedAt.timeIntervalSince(lookup.startedAt))
        return (answers.contains { $0.value == flow.remoteHost } ? 1_000 : 0)
            + (answers.isEmpty ? 0 : 200)
            + (lookup.process.appKey == flow.process.appKey ? 100 : 0)
            - lead
    }

    private static func key(_ name: String) -> String {
        name.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }
}

extension NetworkFlow {
    /// A name lookup: the first step of some other connection, not something to list on its own.
    public var isLookup: Bool {
        dnsInfo != nil || remotePort == 53 || remotePort == 5353
    }

    /// Traffic moved recently. An open socket that has gone silent does not count.
    public func isTalking(at now: Date, within seconds: TimeInterval = 10) -> Bool {
        state == .active && now.timeIntervalSince(lastActivityAt) < seconds
    }

    public var endOrLastActivity: Date { endedAt ?? lastActivityAt }
}
