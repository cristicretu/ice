import Foundation

/// What there is to look at among some connections, whenever they were. For those in memory, this is what the exclamation
/// mark in the menu bar stands for.
public struct Findings: Sendable {
    /// Whose they are, as ``AppParty/id``.
    public let apps: Set<String>
    /// A list that begins here has a line for each of them, with each reason at least once. Nil when there are none.
    public let since: Date?
    let blame: Blame

    /// `all` is what else is known, when `flows` are only a part of it.
    public init(in flows: [NetworkFlow], among all: [NetworkFlow]? = nil) {
        blame = Blame(all ?? flows)
        var apps: Set<String> = [], latest: [String: Date] = [:]
        for flow in flows {
            let flags = blame.flags(of: flow)
            guard !flags.isEmpty else { continue }
            let app = AppParty.of(flow.process).id
            apps.insert(app)
            // The same finding comes back with every connection. The last one is enough.
            for flag in flags {
                let finding = "\(flag.kind.rawValue)|\(app)"
                latest[finding] = max(latest[finding] ?? .distantPast, flow.lastActivityAt)
            }
        }
        self.apps = apps
        since = latest.values.min()
    }
}

/// Which warnings call for a look, and on whom. The program that looks names up for everyone isn’t to blame for what an app
/// asked it.
struct Blame: Sendable {
    private let told: Set<String>

    init(_ flows: [NetworkFlow]) {
        told = Set(flows.lazy.filter { !$0.anomalies.isEmpty && !$0.isLookup }.flatMap { flow in
            flow.anomalies.filter { PlainWords.isWorthALook($0, in: flow) }.map { Self.key($0, in: flow) }
        })
    }

    func flags(of flow: NetworkFlow) -> [AnomalyFlag] {
        guard !flow.anomalies.isEmpty else { return [] }
        return flow.anomalies.filter { flag in
            PlainWords.isWorthALook(flag, in: flow) && !(flow.isLookup && told.contains(Self.key(flag, in: flow)))
        }
    }

    /// The same for a lookup and for the connection it led to.
    static func key(_ flag: AnomalyFlag, in flow: NetworkFlow) -> String {
        "\(flag.kind.rawValue)|\(flow.isLookup ? flow.dnsInfo?.queryName ?? "" : flow.displayDestination)"
    }
}
