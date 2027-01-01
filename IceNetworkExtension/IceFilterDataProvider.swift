import Foundation
import IceKit
import Network
import NetworkExtension
import OSLog
import Synchronization

/// Where macOS asks about every connection. The answers come from ``FlowFilter``; this only translates.
///
/// - Multicast and broadcast never get here: the kernel lets them pass by itself. Loopback does so by default.
/// - Everything that isn't a web request or a name lookup gets its answer at once, and moves at full speed.
/// - What moved is reported by macOS. No byte passes through here after the first ones.
final class IceFilterDataProvider: NEFilterDataProvider, @unchecked Sendable {
    private static let logger = Logger(subsystem: IceIdentifiers.extensionBundleID, category: "FilterProvider")

    /// Connections that wait for the reader's answer.
    private struct Paused: @unchecked Sendable {
        var flows: [UUID: NEFilterSocketFlow] = [:]
        /// Answers that came before the pause was noted down.
        var early: [UUID: FlowFilter.OpenVerdict] = [:]
    }

    /// A connection has to be at hand to let go of its first bytes later.
    private struct Held: @unchecked Sendable { var flows: [UUID: NEFilterSocketFlow] = [:] }

    private let paused = Mutex(Paused())
    private let held = Mutex(Held())
    private var filter: FlowFilter { IceIPCServer.shared.filter }

    // MARK: - On and off

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        nonisolated(unsafe) let finish = completionHandler
        apply(NEFilterSettings(rules: Self.rules(), defaultAction: .allow)) { [self] error in
            if let error {
                Self.logger.error("Couldn't start: \(error.localizedDescription, privacy: .public)")
                IceIPCServer.shared.filterFailed(error.localizedDescription)
            } else {
                Self.logger.notice("Started")
                IceIPCServer.shared.filterStarted(
                    resume: { [weak self] id, verdict in self?.resume(id, with: verdict) },
                    letGo: { [weak self] id, verdict in self?.letGo(id, with: verdict) }
                )
            }
            finish(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Self.logger.notice("Stopping, reason \(reason.rawValue)")
        IceIPCServer.shared.filterStopped()
        completionHandler()
    }

    private static func rules() -> [NEFilterRule] {
        func rule(_ host: NWEndpoint.Host?, prefix: Int, _ action: NEFilterAction) -> NEFilterRule {
            NEFilterRule(networkRule: NENetworkRule(
                remoteNetworkEndpoint: host.map { .hostPort(host: $0, port: .any) },
                remotePrefix: prefix,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .any,
                direction: .any
            ), action: action)
        }
        let passing: [(String, Int)] = [("224.0.0.0", 4), ("255.255.255.255", 32), ("ff00::", 8)]
        return passing.map { rule(NWEndpoint.Host($0.0), prefix: $0.1, .allow) } + [rule(nil, prefix: 0, .filterData)]
    }

    // MARK: - Opening

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let flow = flow as? NEFilterSocketFlow, let opening = opening(for: flow) else { return .allow() }
        let verdict = filter.open(opening)
        guard verdict == .pause else { return Self.translated(verdict) }
        let early = paused.withLock { s in
            if let early = s.early.removeValue(forKey: opening.id) { return Optional(early) }
            s.flows[opening.id] = flow
            return nil
        }
        return early.map(Self.translated) ?? .pause()
    }

    private func resume(_ id: UUID, with verdict: FlowFilter.OpenVerdict) {
        let flow = paused.withLock { s in
            let flow = s.flows.removeValue(forKey: id)
            if flow == nil { s.early[id] = verdict }
            return flow
        }
        if let flow { resumeFlow(flow, with: Self.translated(verdict)) }
    }

    /// Nil for the extension's own connections, which are the other half of ones it reads along with, and for the app
    /// talking to itself.
    private func opening(for flow: NEFilterSocketFlow) -> FlowFilter.Opening? {
        guard !ProcessProvenance.isThisProcess(flow.sourceProcessAuditToken ?? flow.sourceAppAuditToken) else { return nil }
        let process = ProcessProvenance.shared.identify(app: flow.sourceAppAuditToken, acting: flow.sourceProcessAuditToken)
        let remote = flow.remoteFlowEndpoint.map(HostPort.init) ?? HostPort(), local = flow.localFlowEndpoint.map(HostPort.init) ?? HostPort()
        if remote.host == "127.0.0.1" || remote.host == "::1", ProcessProvenance.shared.isIce(flow.sourceAppAuditToken, process) { return nil }
        let transport: TransportProtocol = switch flow.socketProtocol {
        case IPPROTO_TCP: .tcp
        case IPPROTO_UDP: .udp
        default: .other(flow.socketProtocol)
        }
        return FlowFilter.Opening(
            id: flow.identifier,
            direction: flow.direction == .inbound ? .inbound : .outbound,
            transport: transport,
            localHost: local.host,
            localPort: local.port,
            remoteHost: remote.host,
            remotePort: remote.port,
            hostname: flow.remoteHostname,
            process: process
        )
    }

    // MARK: - The first bytes

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        // Noted down first: the time to let go can come as soon as the filter has answered.
        held.withLock { $0.flows[flow.identifier] = flow as? NEFilterSocketFlow }
        let verdict = filter.sent(flow.identifier, readBytes, at: offset, again: { again(flow) }, from: { Self.place(of: flow) })
        if case .more(pass: 0, _) = verdict {} else { held.withLock { $0.flows[flow.identifier] = nil } }
        return Self.translated(verdict)
    }

    private func letGo(_ id: UUID, with verdict: FlowFilter.DataVerdict) {
        guard let flow = held.withLock({ $0.flows.removeValue(forKey: id) }) else { return }
        // Not `.outbound`: macOS 27 takes that for the other direction, which passes already, and refuses the whole call. What
        // passes already isn't changed by this.
        update(flow, using: Self.translated(verdict), for: .any)
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        Self.translated(filter.received(flow.identifier, readBytes, at: offset, again: { again(flow) }, from: { Self.place(of: flow) }))
    }

    private func again(_ flow: NEFilterFlow) -> FlowFilter.Opening? { (flow as? NEFilterSocketFlow).flatMap(opening) }

    private static func place(of flow: NEFilterFlow?) -> FlowFilter.Place? {
        (flow as? NEFilterSocketFlow)?.localFlowEndpoint.map { let place = HostPort($0); return (place.host, place.port) }
    }

    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        held.withLock { $0.flows[flow.identifier] = nil }
        filter.endedEarly(flow.identifier)
        return .allow()
    }

    override func handleInboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        filter.endedEarly(flow.identifier)
        return .allow()
    }

    // MARK: - What macOS reports

    override func handle(_ report: NEFilterReport) {
        guard let id = report.flow?.identifier else { return }
        let out = UInt64(max(0, report.bytesOutboundCount)), incoming = UInt64(max(0, report.bytesInboundCount))
        switch report.event {
        case .statistics: filter.moved(id, out: out, in: incoming, from: { Self.place(of: report.flow) })
        case .flowClosed:
            held.withLock { $0.flows[id] = nil }
            filter.closed(id, out: out, in: incoming, from: { Self.place(of: report.flow) })
        case .newFlow, .dataDecision: break
        @unknown default: break
        }
    }

    // MARK: - In the words of macOS

    private static func translated(_ verdict: FlowFilter.OpenVerdict) -> NEFilterNewFlowVerdict {
        switch verdict {
        case .allow:
            let allow = NEFilterNewFlowVerdict.allow()
            allow.shouldReport = true
            allow.statisticsReportFrequency = .medium
            return allow
        case .drop:
            return .drop()
        case .pause:
            return .pause()
        case .look(let direction, let bytes):
            // Without a report here: for a connection that never opens there would be nothing to report, and macOS complains.
            return .filterDataVerdict(
                withFilterInbound: direction == .inbound,
                peekInboundBytes: direction == .inbound ? bytes : 0,
                filterOutbound: direction == .outbound,
                peekOutboundBytes: direction == .outbound ? bytes : 0
            )
        case .lookBoth(let inbound, let outbound):
            return .filterDataVerdict(
                withFilterInbound: inbound > 0,
                peekInboundBytes: inbound,
                filterOutbound: outbound > 0,
                peekOutboundBytes: outbound
            )
        }
    }

    private static func translated(_ verdict: FlowFilter.DataVerdict) -> NEFilterDataVerdict {
        switch verdict {
        case .allow(let often):
            let allow = NEFilterDataVerdict.allow()
            allow.shouldReport = true
            allow.statisticsReportFrequency = often ? .medium : .low
            return allow
        case .drop:
            return .drop()
        case .more(let pass, let peek):
            return NEFilterDataVerdict(passBytes: pass, peekBytes: peek)
        }
    }
}

/// An address and a port as text, without the interface that link-local addresses carry.
struct HostPort {
    var host = ""
    var port: UInt16 = 0

    init() {}

    init(_ endpoint: NWEndpoint) {
        guard case .hostPort(let host, let port) = endpoint else {
            self.host = "\(endpoint)"
            return
        }
        let text = switch host {
        case .ipv4(let address): address.debugDescription
        case .ipv6(let address): address.debugDescription
        case .name(let name, _): name
        @unknown default: "\(host)"
        }
        self.host = text.firstIndex(of: "%").map { String(text[..<$0]) } ?? text
        self.port = port.rawValue
    }
}
