import Foundation
import Network
import OSLog
import Synchronization

/// Point-in-time telemetry snapshot rendered by `LocalTelemetryExporter` on `GET /metrics` (Prometheus)
/// and `GET /health`.
public struct TelemetryMetricsSnapshot: Sendable {
    public struct AppMetric: Sendable {
        public let appName: String
        public let bytesIn: UInt64
        public let bytesOut: UInt64
        public let activeFlows: Int
        public let totalFlows: Int

        public init(appName: String, bytesIn: UInt64, bytesOut: UInt64, activeFlows: Int, totalFlows: Int) {
            self.appName = appName
            self.bytesIn = bytesIn
            self.bytesOut = bytesOut
            self.activeFlows = activeFlows
            self.totalFlows = totalFlows
        }
    }

    public let activeFlows: Int
    public let totalFlows: Int
    public let blockedFlows: Int
    public let flaggedFlows: Int
    public let criticalAlerts: Int
    public let totalBytesIn: UInt64
    public let totalBytesOut: UInt64
    public let rateInBytesPerSec: Double
    public let rateOutBytesPerSec: Double
    public let extensionMemoryBytes: UInt64
    public let extensionDNSCacheEntries: Int
    public let extensionAuditCacheHitRatio: Double
    public let topApps: [AppMetric]

    public init(
        activeFlows: Int = 0,
        totalFlows: Int = 0,
        blockedFlows: Int = 0,
        flaggedFlows: Int = 0,
        criticalAlerts: Int = 0,
        totalBytesIn: UInt64 = 0,
        totalBytesOut: UInt64 = 0,
        rateInBytesPerSec: Double = 0,
        rateOutBytesPerSec: Double = 0,
        extensionMemoryBytes: UInt64 = 0,
        extensionDNSCacheEntries: Int = 0,
        extensionAuditCacheHitRatio: Double = 0,
        topApps: [AppMetric] = []
    ) {
        self.activeFlows = activeFlows
        self.totalFlows = totalFlows
        self.blockedFlows = blockedFlows
        self.flaggedFlows = flaggedFlows
        self.criticalAlerts = criticalAlerts
        self.totalBytesIn = totalBytesIn
        self.totalBytesOut = totalBytesOut
        self.rateInBytesPerSec = rateInBytesPerSec
        self.rateOutBytesPerSec = rateOutBytesPerSec
        self.extensionMemoryBytes = extensionMemoryBytes
        self.extensionDNSCacheEntries = extensionDNSCacheEntries
        self.extensionAuditCacheHitRatio = extensionAuditCacheHitRatio
        self.topApps = topApps
    }

    /// Formats metrics in standard Prometheus text exposition format (`text/plain; version=0.0.4`).
    public func renderPrometheus() -> String {
        var lines: [String] = [
            "# HELP ice_flows_active Currently active tracked network flows.",
            "# TYPE ice_flows_active gauge",
            "ice_flows_active \(activeFlows)",
            "# HELP ice_flows_total Recorded flows in the live buffer.",
            "# TYPE ice_flows_total gauge",
            "ice_flows_total \(totalFlows)",
            "# HELP ice_flows_blocked_total Blocked flows observed.",
            "# TYPE ice_flows_blocked_total counter",
            "ice_flows_blocked_total \(blockedFlows)",
            "# HELP ice_alerts_flagged_total Flagged flows with anomalies.",
            "# TYPE ice_alerts_flagged_total gauge",
            "ice_alerts_flagged_total \(flaggedFlows)",
            "# HELP ice_alerts_critical_total Critical/warning alert count.",
            "# TYPE ice_alerts_critical_total gauge",
            "ice_alerts_critical_total \(criticalAlerts)",
            "# HELP ice_bytes_in_total Cumulative inbound bytes.",
            "# TYPE ice_bytes_in_total counter",
            "ice_bytes_in_total \(totalBytesIn)",
            "# HELP ice_bytes_out_total Cumulative outbound bytes.",
            "# TYPE ice_bytes_out_total counter",
            "ice_bytes_out_total \(totalBytesOut)",
            "# HELP ice_rate_in_bytes_per_sec Current inbound rate in bytes/sec.",
            "# TYPE ice_rate_in_bytes_per_sec gauge",
            String(format: "ice_rate_in_bytes_per_sec %.2f", rateInBytesPerSec),
            "# HELP ice_rate_out_bytes_per_sec Current outbound rate in bytes/sec.",
            "# TYPE ice_rate_out_bytes_per_sec gauge",
            String(format: "ice_rate_out_bytes_per_sec %.2f", rateOutBytesPerSec),
            "# HELP ice_extension_memory_bytes System Extension physical memory footprint.",
            "# TYPE ice_extension_memory_bytes gauge",
            "ice_extension_memory_bytes \(extensionMemoryBytes)",
            "# HELP ice_extension_dns_cache_entries Entries in the extension passive DNS cache.",
            "# TYPE ice_extension_dns_cache_entries gauge",
            "ice_extension_dns_cache_entries \(extensionDNSCacheEntries)",
            "# HELP ice_extension_audit_cache_hit_ratio Provenance audit_token cache hit ratio (0..1).",
            "# TYPE ice_extension_audit_cache_hit_ratio gauge",
            String(format: "ice_extension_audit_cache_hit_ratio %.4f", extensionAuditCacheHitRatio)
        ]

        if !topApps.isEmpty {
            lines.append("# HELP ice_app_bytes_total Per-application transferred bytes by direction.")
            lines.append("# TYPE ice_app_bytes_total counter")
            for app in topApps.prefix(25) {
                let escaped = escapeLabelValue(app.appName)
                lines.append("ice_app_bytes_total{app=\"\(escaped)\",direction=\"in\"} \(app.bytesIn)")
                lines.append("ice_app_bytes_total{app=\"\(escaped)\",direction=\"out\"} \(app.bytesOut)")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private func escapeLabelValue(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
    }
}

/// Strictly opt-in, loopback-only (`127.0.0.1`) HTTP telemetry server exposing:
/// - `GET /metrics` — Prometheus text exposition format (for Grafana / Prometheus scraping)
/// - `GET /events`  — Live streaming NDJSON (`application/x-ndjson`, pipe to `jq` or local SIEM)
/// - `GET /health`  — Lightweight JSON health status
///
/// Bound exclusively to `127.0.0.1` (`IPv4Address.loopback`), never reachable from the LAN/internet. A web page can still make
/// the browser on this Mac ask, by pointing a name of its own at 127.0.0.1. So a request that names a host has to name this Mac.
///
/// Numbers are counted when somebody asks for them, not before.
public final class LocalTelemetryExporter: Sendable {
    private static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "TelemetryExporter")
    private static let maxEventSubscribers = 16
    /// Connections that haven't said yet what they want. Programs on this Mac could open any number of them.
    private static let maxAsking = 64
    private static let longestRequest = 16_384
    /// What may wait for one reader of `/events`. A reader that falls this far behind is cut off, and can come back.
    static let mostWaiting = 8 << 20

    public typealias Metrics = @Sendable () async -> TelemetryMetricsSnapshot

    private struct Subscriber {
        let connection: NWConnection
        var waiting = 0
    }

    private struct State {
        /// Counts starts and stops. A start that isn't the last thing asked for gives up, however far it got.
        var turn = 0
        var listener: NWListener?
        var metrics: Metrics?
        var asking: [ObjectIdentifier: NWConnection] = [:]
        var subscribers: [ObjectIdentifier: Subscriber] = [:]
    }

    private let state = Mutex(State())
    private let queue = DispatchQueue(label: "com.mihaicristian.ice.telemetry-exporter", qos: .utility)
    private let patience: Duration
    /// Listeners that still hold their port. A cancelled one lets go of it a moment later.
    private let open = DispatchGroup()

    /// - Parameter patience: how long a connection may stay open without asking for anything.
    public init(patience: Duration = .seconds(10)) { self.patience = patience }

    public var isRunning: Bool {
        state.withLock { $0.listener != nil }
    }

    public var subscriberCount: Int {
        state.withLock { $0.subscribers.count }
    }

    /// Starts listening exclusively on `127.0.0.1:<port>` (pass `0` for an ephemeral port in tests). Throws a
    /// `CancellationError` if it was stopped, or started again, before it was ready.
    @discardableResult
    public func start(port: UInt16 = 9464, metrics: @escaping Metrics) async throws -> UInt16 {
        // Looked at in the same step as taking the turn, so that a start that was called off can't end the one after it.
        guard let turn = end(unless: { Task.isCancelled }) else { throw CancellationError() }
        await withCheckedContinuation { continuation in
            open.notify(queue: queue) { continuation.resume() }
        }

        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcp)
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port) ?? .any)

        let listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] in self?.take($0) }
        do {
            let bound: UInt16 = try await withCheckedThrowingContinuation { continuation in
                let answer = Mutex<CheckedContinuation<UInt16, any Error>?>(continuation)
                let settle: @Sendable (Result<UInt16, any Error>) -> Void = { result in
                    answer.withLock { $0.take() }?.resume(with: result)
                }
                listener.stateUpdateHandler = { [weak listener, open] state in
                    switch state {
                    case .ready: settle(.success(listener?.port?.rawValue ?? port))
                    case .failed(let error), .waiting(let error): settle(.failure(error))
                    case .cancelled:
                        settle(.failure(CancellationError()))
                        open.leave()
                    default: break
                    }
                }
                // Together, so that whoever stops it finds a listener that has been started, or none.
                let isWanted = state.withLock { state in
                    guard state.turn == turn else { return false }
                    state.listener = listener
                    state.metrics = metrics
                    open.enter()
                    listener.start(queue: queue)
                    return true
                }
                if !isWanted { settle(.failure(CancellationError())) }
            }
            Self.logger.notice("Listening on http://127.0.0.1:\(bound) (/metrics, /events, /health)")
            return bound
        } catch {
            if !(error is CancellationError) { Self.logger.error("Could not listen: \(error.localizedDescription, privacy: .public)") }
            // Somebody may have started it again in the meantime.
            if state.withLock({ $0.listener === listener }) { stop() }
            throw error
        }
    }

    public func stop() { _ = end(unless: { false }) }

    /// Lets go of everything, and returns whose turn it is now.
    private func end(unless isCalledOff: () -> Bool) -> Int? {
        let old: State? = state.withLock { state in
            guard !isCalledOff() else { return nil }
            defer { state = State(turn: state.turn + 1) }
            return state
        }
        guard let old else { return nil }
        old.listener?.cancel()
        for connection in old.asking.values { connection.cancel() }
        for subscriber in old.subscribers.values { subscriber.connection.cancel() }
        return old.turn + 1
    }

    /// Streams newly ingested flows as newline-delimited JSON (`NDJSON`) to all connected `/events` subscribers.
    public func publishFlows(_ flows: [NetworkFlow]) {
        guard !flows.isEmpty, state.withLock({ !$0.subscribers.isEmpty }) else { return }
        queue.async { [weak self] in
            guard let self else { return }
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            var lines = Data()
            for flow in flows {
                guard let line = try? encoder.encode(flow) else { continue }
                lines.append(line)
                lines.append(0x0A)
            }
            guard !lines.isEmpty else { return }
            let chunk = Self.chunk(lines)
            for id in state.withLock({ Array($0.subscribers.keys) }) { send(chunk, toSubscriber: id) }
        }
    }

    // MARK: - Requests

    private func take(_ connection: NWConnection) {
        let id = ObjectIdentifier(connection)
        let hasRoom = state.withLock { state in
            guard state.listener != nil, state.asking.count < Self.maxAsking else { return false }
            state.asking[id] = connection
            return true
        }
        guard hasRoom else { return connection.cancel() }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + .milliseconds(Int(patience / .milliseconds(1)))) { [weak self] in
            self?.state.withLock { $0.asking.removeValue(forKey: id) }?.cancel()
        }
        read(connection, after: Data())
    }

    private func read(_ connection: NWConnection, after start: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: Self.longestRequest) { [weak self] data, _, isComplete, error in
            guard let self else { return connection.cancel() }
            let request = start + (data ?? Data())
            if request.range(of: Data("\r\n\r\n".utf8)) != nil {
                guard state.withLock({ $0.asking.removeValue(forKey: ObjectIdentifier(connection)) }) != nil else { return }
                answer(request, on: connection)
            } else if isComplete || error != nil || request.count > Self.longestRequest {
                state.withLock { _ = $0.asking.removeValue(forKey: ObjectIdentifier(connection)) }
                connection.cancel()
            } else {
                read(connection, after: request)
            }
        }
    }

    private func answer(_ request: Data, on connection: NWConnection) {
        let lines = String(decoding: request, as: UTF8.self).components(separatedBy: "\r\n")
        let first = lines[0].split(separator: " ")
        guard first.count >= 2, first[0] == "GET" else {
            return respond(connection, status: "405 Method Not Allowed", "Method Not Allowed\n")
        }
        let hosts = lines.dropFirst().prefix { !$0.isEmpty }.compactMap { line -> Substring? in
            guard let colon = line.firstIndex(of: ":"), line[..<colon].lowercased() == "host" else { return nil }
            return line[line.index(after: colon)...]
        }
        guard hosts.count <= 1, hosts.allSatisfy(Self.isThisMac) else {
            return respond(connection, status: "403 Forbidden", "Ask for 127.0.0.1 or localhost\n")
        }

        switch first[1].split(separator: "?").first {
        case "/metrics":
            withMetrics { [weak self] in
                self?.respond(connection, type: "text/plain; version=0.0.4; charset=utf-8", $0.renderPrometheus())
            }
        case "/health":
            withMetrics { [weak self] in
                guard let self else { return connection.cancel() }
                respond(connection, type: "application/json; charset=utf-8",
                        "{\"status\":\"ok\",\"service\":\"ice\",\"activeFlows\":\($0.activeFlows),\"eventSubscribers\":\(subscriberCount)}\n")
            }
        case "/events":
            subscribe(connection)
        default:
            respond(connection, status: "404 Not Found",
                    "Ice Local Telemetry Exporter (loopback only)\nEndpoints: /metrics (Prometheus), /events (NDJSON stream), /health\n")
        }
    }

    /// Addresses, and names that nobody on the internet can hand out: a page can't point one of these at this Mac.
    static func isThisMac(_ host: some StringProtocol) -> Bool {
        var name = host.trimmingCharacters(in: .whitespaces).lowercased()
        if name.hasPrefix("["), let end = name.firstIndex(of: "]") {
            return AnomalyDetector.isIPLiteral(String(name[name.index(after: name.startIndex)..<end]))
        }
        if let colon = name.lastIndex(of: ":") { name = String(name[..<colon]) }
        if name.hasSuffix(".") { name.removeLast() }
        return name == "localhost" || name.hasSuffix(".localhost") || name.hasSuffix(".internal") || AnomalyDetector.isIPLiteral(name)
    }

    private func withMetrics(_ use: @escaping @Sendable (TelemetryMetricsSnapshot) -> Void) {
        let metrics = state.withLock { $0.metrics }
        Task { use(await metrics?() ?? TelemetryMetricsSnapshot()) }
    }

    private func respond(_ connection: NWConnection, status: String = "200 OK", type: String = "text/plain", _ body: String) {
        let head = "HTTP/1.1 \(status)\r\nContent-Type: \(type)\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n"
        connection.send(content: Data((head + body).utf8), contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    // MARK: - Readers of /events

    private func subscribe(_ connection: NWConnection) {
        let id = ObjectIdentifier(connection)
        let hasRoom = state.withLock { state in
            guard state.listener != nil, state.subscribers.count < Self.maxEventSubscribers else { return false }
            state.subscribers[id] = Subscriber(connection: connection)
            return true
        }
        guard hasRoom else {
            return respond(connection, status: "503 Service Unavailable", "Too many local event subscribers\n")
        }
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.drop(id)
            default: break
            }
        }
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
        send(Data(head.utf8) + Self.chunk(Data("{\"event\":\"connected\",\"service\":\"ice\"}\n".utf8)), toSubscriber: id)
    }

    private func send(_ data: Data, toSubscriber id: ObjectIdentifier) {
        let connection: NWConnection? = state.withLock { state in
            guard let subscriber = state.subscribers[id], subscriber.waiting < Self.mostWaiting else { return nil }
            state.subscribers[id]!.waiting += data.count
            return subscriber.connection
        }
        guard let connection else { return drop(id) }
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            if error != nil { return self?.drop(id) ?? () }
            self?.state.withLock { $0.subscribers[id]?.waiting -= data.count }
        })
    }

    private func drop(_ id: ObjectIdentifier) {
        state.withLock { $0.subscribers.removeValue(forKey: id) }?.connection.cancel()
    }

    private static func chunk(_ body: Data) -> Data {
        Data((String(body.count, radix: 16) + "\r\n").utf8) + body + Data("\r\n".utf8)
    }
}
