import Foundation
import Synchronization

public struct BeaconDetection: Hashable, Codable, Sendable {
    public let sampleCount: Int
    public let meanIntervalSeconds: Double
    public let jitterRatio: Double

    public init(sampleCount: Int, meanIntervalSeconds: Double, jitterRatio: Double) {
        self.sampleCount = sampleCount
        self.meanIntervalSeconds = meanIntervalSeconds
        self.jitterRatio = jitterRatio
    }
}

/// Detects periodic, machine-regular outbound callbacks (beaconing / C2 / background telemetry)
/// by tracking inter-arrival intervals per `(appKey, destination)` and measuring jitter (CV = stddev / mean).
public final class BeaconDetector: Sendable {
    /// The destinations called last. A schedule can be hours long, so the ones called longest ago go first, never all at once.
    private let history = Mutex(RecentTable<String, [Date]>(limit: 4_096))
    private let minimumSamples: Int
    private let maxJitterRatio: Double
    private let minIntervalSeconds: Double
    private let maxIntervalSeconds: Double

    public init(
        minimumSamples: Int = 5,
        maxJitterRatio: Double = 0.15,
        minIntervalSeconds: Double = 5.0,
        maxIntervalSeconds: Double = 7500.0
    ) {
        self.minimumSamples = minimumSamples
        self.maxJitterRatio = maxJitterRatio
        self.minIntervalSeconds = minIntervalSeconds
        self.maxIntervalSeconds = maxIntervalSeconds
    }

    @discardableResult
    public func recordConnection(appKey: String, destination: String, at timestamp: Date = Date()) -> BeaconDetection? {
        let normalizedDest = Self.normalizedDestinationKey(destination)
        let key = "\(appKey)|\(normalizedDest)"
        let timestamps: [Date] = history.withLock { table in
            var list = table[key] ?? []
            // Avoid double-counting bursts within < 1s as separate beacon ticks
            if let last = list.last, abs(timestamp.timeIntervalSince(last)) < 1.0 {
                return list
            }
            list.append(timestamp)
            if list.count > 24 {
                list.removeFirst(list.count - 24)
            }
            table[key] = list
            return list
        }
        return evaluate(timestamps: timestamps)
    }

    public func evaluate(timestamps: [Date]) -> BeaconDetection? {
        guard timestamps.count >= minimumSamples else { return nil }
        let sorted = timestamps.sorted()

        // Connections close together are one call, measured from its first. An app that is busy for more than a
        // tenth of the time isn't calling on a schedule: leaving its short gaps out would make it look like it is.
        var intervals: [Double] = []
        intervals.reserveCapacity(sorted.count - 1)
        var callStart = sorted[0]
        var busy = 0.0
        for i in 1..<sorted.count {
            let gap = sorted[i].timeIntervalSince(sorted[i - 1])
            guard gap >= minIntervalSeconds else {
                busy += gap
                continue
            }
            let interval = sorted[i].timeIntervalSince(callStart)
            if gap <= maxIntervalSeconds { intervals.append(interval) }
            callStart = sorted[i]
        }
        guard busy <= 0.1 * sorted[sorted.count - 1].timeIntervalSince(sorted[0]) else { return nil }

        guard intervals.count >= (minimumSamples - 1) else { return nil }
        let recent = Array(intervals.suffix(10))
        let mean = recent.reduce(0, +) / Double(recent.count)
        guard mean >= minIntervalSeconds else { return nil }

        let variance = recent.reduce(0.0) { acc, val in
            let diff = val - mean
            return acc + diff * diff
        } / Double(recent.count)
        let stddev = sqrt(variance)
        let cv = stddev / mean

        guard cv <= maxJitterRatio else { return nil }
        return BeaconDetection(
            sampleCount: sorted.count,
            meanIntervalSeconds: mean,
            jitterRatio: cv
        )
    }

    public func reset() {
        history.withLock { $0.removeAll() }
    }

    /// Normalizes a destination for beacon grouping:
    /// - Domains are lowercased with trailing dots removed.
    /// - Raw IPv4 literals are grouped by `/24` prefix so round-robin load-balanced endpoints
    ///   (e.g. `140.82.121.5` and `140.82.121.6`) are correlated as one service.
    public static func normalizedDestinationKey(_ destination: String) -> String {
        let cleaned = ThreatIntelCatalog.normalizeDomainFast(destination)
        guard let address = FirewallRuleEngine.parseIPv4Fast(cleaned) else { return cleaned }
        return "\(address >> 24).\(address >> 16 & 0xFF).\(address >> 8 & 0xFF).0/24"
    }
}
