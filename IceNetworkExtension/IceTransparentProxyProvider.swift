import Foundation
import IceKit
import Network
import NetworkExtension
import OSLog
import Synchronization

/// Takes over the connections the reader chose to read along with, and hands them to ``InspectedConnection``.
///
/// While nothing is chosen there are no rules in the kernel at all, so no connection makes a detour. What isn't chosen
/// goes on untouched: returning false leaves it to macOS.
final class IceTransparentProxyProvider: NETransparentProxyProvider, @unchecked Sendable {
    private static let logger = Logger(subsystem: IceIdentifiers.extensionBundleID, category: "ProxyProvider")

    private struct Current: @unchecked Sendable { weak var provider: IceTransparentProxyProvider? }
    private static let current = Mutex(Current())

    private let open = Mutex<[UUID: InspectedConnection]>([:])

    // MARK: - On and off

    static func useSettings(for policy: DeepInspectPolicy) {
        current.withLock { $0.provider }?.use(policy)
    }

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        Self.current.withLock { $0.provider = self }
        use(IceIPCServer.shared.policy, completionHandler)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Self.logger.notice("Stopping, reason \(reason.rawValue)")
        Self.current.withLock { if $0.provider === self { $0.provider = nil } }
        for connection in open.withLock({ Array($0.values) }) { connection.stop() }
        IceIPCServer.shared.proxyChanged(isActive: false)
        completionHandler()
    }

    private func use(_ policy: DeepInspectPolicy, _ completion: ((Error?) -> Void)? = nil) {
        nonisolated(unsafe) let finish = completion
        let isNeeded = policy.hasActiveTargets
        setTunnelNetworkSettings(isNeeded ? Self.settings(for: policy) : nil) { error in
            if let error { Self.logger.error("Couldn't change what comes through here: \(error.localizedDescription, privacy: .public)") }
            IceIPCServer.shared.proxyChanged(isActive: isNeeded && error == nil, problem: isNeeded ? error?.localizedDescription : nil)
            finish?(error)
        }
    }

    private static func settings(for policy: DeepInspectPolicy) -> NETransparentProxyNetworkSettings {
        func rule(_ host: NWEndpoint.Host, prefix: Int, port: NWEndpoint.Port) -> NENetworkRule {
            NENetworkRule(
                remoteNetworkEndpoint: .hostPort(host: host, port: port),
                remotePrefix: prefix,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
        }
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = policy.effectiveInspectedPorts.flatMap { number in
            let port = NWEndpoint.Port(integerLiteral: number)
            return [rule(.ipv4(.any), prefix: 0, port: port), rule(.ipv6(.any), prefix: 0, port: port)]
        }
        settings.excludedNetworkRules = [rule(.ipv4(.loopback), prefix: 8, port: .any), rule(.ipv6(.loopback), prefix: 128, port: .any)]
        return settings
    }

    // MARK: - Connections

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let server = IceIPCServer.shared, policy = server.policy
        guard policy.hasActiveTargets, let flow = flow as? NEAppProxyTCPFlow else { return false }
        let remote = HostPort(flow.remoteFlowEndpoint), token = flow.metaData.sourceAppAuditToken
        guard !remote.host.isEmpty, remote.host != "127.0.0.1", remote.host != "::1", !ProcessProvenance.isThisProcess(token) else { return false }

        // The filter knows this connection already, and may know more: a system service can connect on behalf of an app.
        let filterID = flow.metaData.filterFlowIdentifier
        let process = filterID.flatMap(server.filter.process) ?? ProcessProvenance.shared.identify(app: token)
        guard !ProcessProvenance.shared.isIce(token, process) else { return false }
        let lookup = server.filter.names.lookup(forIP: remote.host, appKey: process.appKey)
        let domain = flow.remoteHostname ?? lookup?.domain
        guard policy.shouldInspect(bundleID: process.bundleIdentifier, executablePath: process.executablePath, domain: domain, remotePort: remote.port) else {
            return false
        }

        let connection = InspectedConnection(
            app: TakenOver(flow: flow),
            subject: .init(
                process: process,
                endpoint: flow.remoteFlowEndpoint,
                host: remote.host,
                port: remote.port,
                domain: domain,
                aliases: lookup?.cnameChain,
                interface: flow.networkInterface.map { String(cString: nw_interface_get_name($0)) }
            ),
            policy: policy,
            identity: { server.identity(for: $0) },
            outlet: .init(
                event: { event in
                    // The filter sees the same connection. Only one of the two may report it, or it would count twice.
                    if case .flowStarted = event, let filterID { server.filter.isReported(filterID) }
                    server.delivery.add(event)
                },
                willDecrypt: { server.noteDecryption() },
                ended: { [weak self] id, wasReported in
                    if !wasReported, let filterID { server.filter.endedEarly(filterID) }
                    self?.open.withLock { $0[id] = nil }
                }
            )
        )
        open.withLock { $0[connection.id] = connection }
        if let filterID { server.filter.isTakenOver(filterID) }
        connection.start()
        return true
    }
}

/// A connection macOS handed over.
private struct TakenOver: AppSide, @unchecked Sendable {
    let flow: NEAppProxyTCPFlow

    func open(_ done: @escaping @Sendable ((any Error)?) -> Void) { flow.open(withLocalFlowEndpoint: nil) { done($0) } }

    func refuse(_ reason: NWError) {
        let code: NEAppProxyFlowError.Code = switch reason {
        case .posix(.ECONNREFUSED): .refused
        case .posix(.ETIMEDOUT): .timedOut
        case .posix(.ECONNRESET): .peerReset
        default: .hostUnreachable
        }
        flow.closeReadWithError(NEAppProxyFlowError(code))
        flow.closeWriteWithError(NEAppProxyFlowError(code))
    }

    func read(_ done: @escaping @Sendable (Data?, (any Error)?) -> Void) { flow.readData { done($0, $1) } }
    func write(_ data: Data, _ done: @escaping @Sendable ((any Error)?) -> Void) { flow.write(data) { done($0) } }
    func finishWriting() { flow.closeWriteWithError(nil) }
    func close() {
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
    }
}
