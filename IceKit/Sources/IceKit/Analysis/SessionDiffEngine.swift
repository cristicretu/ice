import Foundation

/// Immutable point-in-time behavioral baseline used to diff new network activity
/// after installing software, running builds/scripts, or returning to an unattended Mac.
public struct ForensicSnapshot: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let name: String
    public let createdAt: Date
    public let knownAppKeys: Set<String>
    public let knownBinaryHashes: [String: String]
    public let knownDestinationsByApp: [String: Set<String>]
    public let knownGlobalDestinations: Set<String>
    public let knownASNs: Set<String>
    public let knownLaunchAgents: Set<String>
    public let baselineFlowCount: Int

    public init(
        id: UUID = UUID(),
        name: String,
        createdAt: Date = Date(),
        knownAppKeys: Set<String>,
        knownBinaryHashes: [String: String],
        knownDestinationsByApp: [String: Set<String>],
        knownGlobalDestinations: Set<String>,
        knownASNs: Set<String>,
        knownLaunchAgents: Set<String>,
        baselineFlowCount: Int
    ) {
        self.id = id
        self.name = name
        self.createdAt = createdAt
        self.knownAppKeys = knownAppKeys
        self.knownBinaryHashes = knownBinaryHashes
        self.knownDestinationsByApp = knownDestinationsByApp
        self.knownGlobalDestinations = knownGlobalDestinations
        self.knownASNs = knownASNs
        self.knownLaunchAgents = knownLaunchAgents
        self.baselineFlowCount = baselineFlowCount
    }
}

public struct NewBinaryFinding: Identifiable, Hashable, Codable, Sendable {
    public var id: String { appKey }
    public let appKey: String
    public let displayName: String
    public let executablePath: String
    public let codeSigningStatus: CodeSigningStatus
    public let binarySHA256: String?
    public let launchPersistence: String?
    public let ancestrySummary: String
    public let flowCount: Int
    public let bytesOut: UInt64
    public let bytesIn: UInt64
    public let destinations: [String]
}

public struct ModifiedBinaryFinding: Identifiable, Hashable, Codable, Sendable {
    public var id: String { executablePath }
    public let displayName: String
    public let executablePath: String
    public let previousSHA256: String
    public let currentSHA256: String
}

public struct NewDestinationFinding: Identifiable, Hashable, Codable, Sendable {
    public var id: String { "\(appDisplayName)|\(destination)" }
    public let appDisplayName: String
    public let destination: String
    public let remoteIP: String
    public let asn: String?
    public let organization: String?
    public let countryCode: String?
    public let isGloballyNew: Bool
    public let flowCount: Int
    public let bytesOut: UInt64
    public let bytesIn: UInt64
}

public struct CriticalAlertFinding: Identifiable, Hashable, Codable, Sendable {
    public var id: String { "\(appDisplayName)|\(destination)|\(title)" }
    public let appDisplayName: String
    public let destination: String
    public let title: String
    public let detail: String
    public let severity: AnomalySeverity
}

public struct SessionDiffReport: Hashable, Codable, Sendable {
    public let snapshotName: String
    public let baselineCreatedAt: Date
    public let comparedAt: Date
    public let analyzedFlowCount: Int
    public let newBinaries: [NewBinaryFinding]
    public let modifiedBinaries: [ModifiedBinaryFinding]
    public let newDestinations: [NewDestinationFinding]
    public let newPersistenceAgents: [String]
    public let newCriticalAlerts: [CriticalAlertFinding]
    public let totalBytesOut: UInt64
    public let totalBytesIn: UInt64

    public var hasFindings: Bool {
        !newBinaries.isEmpty
            || !modifiedBinaries.isEmpty
            || !newDestinations.isEmpty
            || !newPersistenceAgents.isEmpty
            || !newCriticalAlerts.isEmpty
    }
}

/// Computes forensic diffs between a saved baseline `ForensicSnapshot` and subsequent traffic.
public enum SessionDiffEngine {
    public static func captureSnapshot(
        name: String,
        from flows: [NetworkFlow],
        at date: Date = Date()
    ) -> ForensicSnapshot {
        var appKeys: Set<String> = []
        var hashes: [String: String] = [:]
        var destsByApp: [String: Set<String>] = [:]
        var globalDests: Set<String> = []
        var asns: Set<String> = []
        var agents: Set<String> = []

        for flow in flows {
            let appKey = flow.process.appKey
            appKeys.insert(appKey)
            if !flow.process.executablePath.isEmpty, let sha = flow.process.binarySHA256, !sha.isEmpty {
                hashes[flow.process.executablePath] = sha
            }
            if let persistence = flow.process.launchPersistence, !persistence.isEmpty {
                agents.insert(persistence)
            }
            let dest = normalizedDestination(for: flow)
            if !dest.isEmpty {
                destsByApp[appKey, default: []].insert(dest)
                globalDests.insert(dest)
            }
            if let asn = flow.ipIntelligence?.asn, !asn.isEmpty {
                asns.insert(asn)
            }
        }

        return ForensicSnapshot(
            name: name,
            createdAt: date,
            knownAppKeys: appKeys,
            knownBinaryHashes: hashes,
            knownDestinationsByApp: destsByApp,
            knownGlobalDestinations: globalDests,
            knownASNs: asns,
            knownLaunchAgents: agents,
            baselineFlowCount: flows.count
        )
    }

    public static func diff(
        baseline: ForensicSnapshot,
        against flows: [NetworkFlow],
        onlyAfterBaseline: Bool = true,
        now: Date = Date()
    ) -> SessionDiffReport {
        let candidateFlows: [NetworkFlow] = onlyAfterBaseline
            ? flows.filter { $0.startedAt >= baseline.createdAt }
            : flows

        struct BinaryAcc {
            let proc: ProcessSnapshot
            var flowCount = 0
            var bytesOut: UInt64 = 0
            var bytesIn: UInt64 = 0
            var destinations: Set<String> = []
        }

        struct DestAcc {
            let appName: String
            let destination: String
            let remoteIP: String
            let intel: IPIntelligence?
            let isGloballyNew: Bool
            var flowCount = 0
            var bytesOut: UInt64 = 0
            var bytesIn: UInt64 = 0
        }

        var newBinariesMap: [String: BinaryAcc] = [:]
        var modifiedMap: [String: ModifiedBinaryFinding] = [:]
        var newDestsMap: [String: DestAcc] = [:]
        var newAgents: Set<String> = []
        var criticalMap: [String: CriticalAlertFinding] = [:]
        var totalOut: UInt64 = 0
        var totalIn: UInt64 = 0

        for flow in candidateFlows {
            totalOut &+= flow.bytesOut
            totalIn &+= flow.bytesIn

            let proc = flow.process
            let appKey = proc.appKey
            let dest = normalizedDestination(for: flow)

            // 1. Brand-new binary/app
            if !baseline.knownAppKeys.contains(appKey) {
                var acc = newBinariesMap[appKey] ?? BinaryAcc(proc: proc)
                acc.flowCount += 1
                acc.bytesOut &+= flow.bytesOut
                acc.bytesIn &+= flow.bytesIn
                if !dest.isEmpty { acc.destinations.insert(dest) }
                newBinariesMap[appKey] = acc
            }

            // 2. Modified binary SHA-256 (tamper / upgrade detection)
            if !proc.executablePath.isEmpty,
               let currSHA = proc.binarySHA256, !currSHA.isEmpty,
               let prevSHA = baseline.knownBinaryHashes[proc.executablePath],
               prevSHA != currSHA {
                modifiedMap[proc.executablePath] = ModifiedBinaryFinding(
                    displayName: proc.displayName,
                    executablePath: proc.executablePath,
                    previousSHA256: prevSHA,
                    currentSHA256: currSHA
                )
            }

            // 3. New LaunchAgent / LaunchDaemon persistence making network calls
            if let agent = proc.launchPersistence, !agent.isEmpty,
               !baseline.knownLaunchAgents.contains(agent) {
                newAgents.insert(agent)
            }

            // 4. New destination per app (skip local loopback/LAN noise unless it's a brand-new external destination)
            if !dest.isEmpty, !AnomalyDetector.isPrivateOrLocalIP(flow.remoteHost) {
                let appKnown = baseline.knownDestinationsByApp[appKey]
                if appKnown == nil || !appKnown!.contains(dest) {
                    let key = "\(appKey)|\(dest)"
                    var acc = newDestsMap[key] ?? DestAcc(
                        appName: proc.attributionLabel,
                        destination: dest,
                        remoteIP: flow.remoteHost,
                        intel: flow.ipIntelligence,
                        isGloballyNew: !baseline.knownGlobalDestinations.contains(dest)
                    )
                    acc.flowCount += 1
                    acc.bytesOut &+= flow.bytesOut
                    acc.bytesIn &+= flow.bytesIn
                    newDestsMap[key] = acc
                }
            }

            // 5. Critical / Warning security signals in the diff window
            for flag in flow.anomalies where flag.severity >= .warning {
                let key = "\(proc.displayName)|\(dest)|\(flag.kind.rawValue)"
                if criticalMap[key] == nil {
                    criticalMap[key] = CriticalAlertFinding(
                        appDisplayName: proc.attributionLabel,
                        destination: dest,
                        title: flag.title,
                        detail: flag.detail,
                        severity: flag.severity
                    )
                }
            }
        }

        let newBinaries = newBinariesMap.values.map { acc in
            let ancestry = acc.proc.ancestry.map(\.name).joined(separator: ", ")
            return NewBinaryFinding(
                appKey: acc.proc.appKey,
                displayName: acc.proc.attributionLabel,
                executablePath: acc.proc.executablePath,
                codeSigningStatus: acc.proc.codeSigning.status,
                binarySHA256: acc.proc.binarySHA256,
                launchPersistence: acc.proc.launchPersistence,
                ancestrySummary: ancestry.isEmpty ? acc.proc.displayName : "\(ancestry), \(acc.proc.name)",
                flowCount: acc.flowCount,
                bytesOut: acc.bytesOut,
                bytesIn: acc.bytesIn,
                destinations: acc.destinations.sorted()
            )
        }.sorted { ($0.bytesOut &+ $0.bytesIn) > ($1.bytesOut &+ $1.bytesIn) }

        let newDestinations = newDestsMap.values.map { acc in
            NewDestinationFinding(
                appDisplayName: acc.appName,
                destination: acc.destination,
                remoteIP: acc.remoteIP,
                asn: acc.intel?.asn,
                organization: acc.intel?.organization,
                countryCode: acc.intel?.countryCode,
                isGloballyNew: acc.isGloballyNew,
                flowCount: acc.flowCount,
                bytesOut: acc.bytesOut,
                bytesIn: acc.bytesIn
            )
        }.sorted { lhs, rhs in
            if lhs.isGloballyNew != rhs.isGloballyNew { return lhs.isGloballyNew }
            return (lhs.bytesOut &+ lhs.bytesIn) > (rhs.bytesOut &+ rhs.bytesIn)
        }

        let alerts = criticalMap.values.sorted { lhs, rhs in
            if lhs.severity != rhs.severity { return lhs.severity > rhs.severity }
            return lhs.title < rhs.title
        }

        return SessionDiffReport(
            snapshotName: baseline.name,
            baselineCreatedAt: baseline.createdAt,
            comparedAt: now,
            analyzedFlowCount: candidateFlows.count,
            newBinaries: newBinaries,
            modifiedBinaries: modifiedMap.values.sorted { $0.displayName < $1.displayName },
            newDestinations: newDestinations,
            newPersistenceAgents: newAgents.sorted(),
            newCriticalAlerts: alerts,
            totalBytesOut: totalOut,
            totalBytesIn: totalIn
        )
    }

    private static func normalizedDestination(for flow: NetworkFlow) -> String {
        if let domain = AnomalyDetector.effectiveDomain(for: flow), !domain.isEmpty {
            return domain
        }
        return flow.remoteHost
    }
}
