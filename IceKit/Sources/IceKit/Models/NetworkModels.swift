import Foundation

public enum IceIdentifiers {
    public static let teamID = "5DSNCS98LH"
    public static let appBundleID = "com.mihaicristian.ice"
    public static let extensionBundleID = "com.mihaicristian.ice.network-extension"
    public static let appGroupID = "5DSNCS98LH.com.mihaicristian.ice"
    public static var machServiceName: String {
        if let ne = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any],
           let name = ne["NEMachServiceName"] as? String, !name.isEmpty {
            return name
        }
        let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "1"
        return "\(appGroupID).xpc.v\(build)"
    }
    public static let keychainService = "com.mihaicristian.ice.ca"
    public static let rootCACommonName = "Ice Local Inspection CA"
}

public enum FlowDirection: String, Codable, Sendable, CaseIterable {
    case inbound
    case outbound

    public var label: String {
        switch self {
        case .inbound: "Coming in"
        case .outbound: "Going out"
        }
    }

    public var symbolName: String {
        switch self {
        case .inbound: "arrow.down.left"
        case .outbound: "arrow.up.right"
        }
    }
}

public enum TransportProtocol: Hashable, Codable, Sendable {
    case tcp
    case udp
    case other(Int32)

    public var label: String {
        switch self {
        case .tcp: "TCP"
        case .udp: "UDP"
        case .other(let proto): "PROTO(\(proto))"
        }
    }
}

public enum FlowState: String, Codable, Sendable {
    case active
    case closed
    case blocked
}

public enum CodeSigningStatus: String, Codable, Sendable {
    case apple
    case developerID
    case adHoc
    case unsigned
    case unknown

    public var label: String {
        switch self {
        case .apple: "Apple Signed"
        case .developerID: "Developer ID"
        case .adHoc: "Ad-Hoc Signed"
        case .unsigned: "Unsigned"
        case .unknown: "Unknown"
        }
    }

    public var isTrusted: Bool {
        switch self {
        case .apple, .developerID: true
        case .adHoc, .unsigned, .unknown: false
        }
    }
}

public struct CodeSigningInfo: Hashable, Codable, Sendable {
    public let status: CodeSigningStatus
    public let teamID: String?
    public let signingIdentifier: String?
    public let cdHash: String?

    public init(
        status: CodeSigningStatus = .unknown,
        teamID: String? = nil,
        signingIdentifier: String? = nil,
        cdHash: String? = nil
    ) {
        self.status = status
        self.teamID = teamID
        self.signingIdentifier = signingIdentifier
        self.cdHash = cdHash
    }
}

public struct ProcessAncestor: Identifiable, Hashable, Codable, Sendable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let name: String
    public let executablePath: String

    public init(pid: Int32, name: String, executablePath: String) {
        self.pid = pid
        self.name = name
        self.executablePath = executablePath
    }
}

public struct ProcessSnapshot: Hashable, Codable, Sendable {
    public let pid: Int32
    public let name: String
    public let executablePath: String
    public let bundleIdentifier: String?
    public let bundleName: String?
    public let arguments: [String]
    public let userID: UInt32?
    public let codeSigning: CodeSigningInfo
    public let ancestry: [ProcessAncestor]
    /// SHA-256 hex digest of the executable on disk (cached by path + mtime).
    public let binarySHA256: String?
    /// Matched macOS LaunchAgent / LaunchDaemon persistence label, if any.
    public let launchPersistence: String?
    /// When a system daemon (e.g. `nsurlsessiond`, `com.apple.WebKit.Networking`, `cloudd`)
    /// opens a socket on behalf of an app, these fields capture the acting process.
    public let actingProcessPID: Int32?
    public let actingProcessName: String?
    public let actingExecutablePath: String?
    /// Last modification time (`mtime`) of the executable on disk (for freshly-dropped binary detection).
    public let binaryModifiedAt: Date?
    /// Parsed macOS `com.apple.quarantine` xattr summary if present on the binary or enclosing `.app`.
    public let quarantineInfo: String?
    /// Live kernel code-signing validity (`csops(CS_OPS_STATUS)` `CS_VALID` bit). `false` on a signed binary indicates runtime tampering.
    public let runtimeCodeSigningValid: Bool?
    /// Live kernel debugger attachment flag (`csops(CS_OPS_STATUS)` `CS_DEBUGGED` bit).
    public let isDebugged: Bool?
    /// Dynamic library injection / override variables (`DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `DYLD_FRAMEWORK_PATH`) read from `KERN_PROCARGS2`.
    public let injectedLibraries: [String]?

    public init(
        pid: Int32,
        name: String,
        executablePath: String,
        bundleIdentifier: String? = nil,
        bundleName: String? = nil,
        arguments: [String] = [],
        userID: UInt32? = nil,
        codeSigning: CodeSigningInfo = CodeSigningInfo(),
        ancestry: [ProcessAncestor] = [],
        binarySHA256: String? = nil,
        launchPersistence: String? = nil,
        actingProcessPID: Int32? = nil,
        actingProcessName: String? = nil,
        actingExecutablePath: String? = nil,
        binaryModifiedAt: Date? = nil,
        quarantineInfo: String? = nil,
        runtimeCodeSigningValid: Bool? = nil,
        isDebugged: Bool? = nil,
        injectedLibraries: [String]? = nil
    ) {
        self.pid = pid
        self.name = name
        self.executablePath = executablePath
        self.bundleIdentifier = bundleIdentifier
        self.bundleName = bundleName
        self.arguments = arguments
        self.userID = userID
        self.codeSigning = codeSigning
        self.ancestry = ancestry
        self.binarySHA256 = binarySHA256
        self.launchPersistence = launchPersistence
        self.actingProcessPID = actingProcessPID
        self.actingProcessName = actingProcessName
        self.actingExecutablePath = actingExecutablePath
        self.binaryModifiedAt = binaryModifiedAt
        self.quarantineInfo = quarantineInfo
        self.runtimeCodeSigningValid = runtimeCodeSigningValid
        self.isDebugged = isDebugged
        self.injectedLibraries = injectedLibraries
    }

    public var displayName: String {
        if let bundleName, !bundleName.isEmpty {
            return bundleName
        }
        if !name.isEmpty {
            return name
        }
        return URL(fileURLWithPath: executablePath).lastPathComponent
    }

    /// Dual-attribution display string when a daemon acts on behalf of an app
    /// (e.g. `"Safari (via com.apple.WebKit.Networking)"`).
    public var attributionLabel: String {
        if let actingProcessName, !actingProcessName.isEmpty, actingProcessName != displayName {
            return "\(displayName) (via \(actingProcessName))"
        }
        return displayName
    }

    public var appKey: String {
        bundleIdentifier ?? executablePath
    }
}

public struct UpstreamCertInfo: Hashable, Codable, Sendable {
    public let subjectCommonName: String?
    public let issuerCommonName: String?
    public let organization: String?
    public let sha256Fingerprint: String
    public let notBefore: Date?
    public let notAfter: Date?
    public let isSelfSigned: Bool
    public let isExpired: Bool
    public let ageDays: Int?

    public init(
        subjectCommonName: String? = nil,
        issuerCommonName: String? = nil,
        organization: String? = nil,
        sha256Fingerprint: String,
        notBefore: Date? = nil,
        notAfter: Date? = nil,
        isSelfSigned: Bool = false,
        isExpired: Bool = false,
        ageDays: Int? = nil
    ) {
        self.subjectCommonName = subjectCommonName
        self.issuerCommonName = issuerCommonName
        self.organization = organization
        self.sha256Fingerprint = sha256Fingerprint
        self.notBefore = notBefore
        self.notAfter = notAfter
        self.isSelfSigned = isSelfSigned
        self.isExpired = isExpired
        self.ageDays = ageDays
    }
}

public struct TLSInfo: Hashable, Codable, Sendable {
    public let sni: String?
    public let alpnProtocols: [String]
    public let tlsVersion: String
    public let cipherSuiteCount: Int
    public let ja4Fingerprint: String?
    public let upstreamCert: UpstreamCertInfo?

    public init(
        sni: String?,
        alpnProtocols: [String] = [],
        tlsVersion: String = "TLS",
        cipherSuiteCount: Int = 0,
        ja4Fingerprint: String? = nil,
        upstreamCert: UpstreamCertInfo? = nil
    ) {
        self.sni = sni
        self.alpnProtocols = alpnProtocols
        self.tlsVersion = tlsVersion
        self.cipherSuiteCount = cipherSuiteCount
        self.ja4Fingerprint = ja4Fingerprint
        self.upstreamCert = upstreamCert
    }
}

public struct DNSAnswer: Hashable, Codable, Sendable {
    public let name: String
    public let type: String
    public let value: String
    public let ttl: UInt32

    public init(name: String, type: String, value: String, ttl: UInt32) {
        self.name = name
        self.type = type
        self.value = value
        self.ttl = ttl
    }
}

public struct DNSInfo: Hashable, Codable, Sendable {
    public let transactionID: UInt16
    public let isResponse: Bool
    public let queryName: String
    public let queryType: String
    public let answers: [DNSAnswer]

    public init(
        transactionID: UInt16,
        isResponse: Bool,
        queryName: String,
        queryType: String,
        answers: [DNSAnswer] = []
    ) {
        self.transactionID = transactionID
        self.isResponse = isResponse
        self.queryName = queryName
        self.queryType = queryType
        self.answers = answers
    }
}

public struct HTTPHeader: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let name: String
    public let value: String

    public init(id: UUID = UUID(), name: String, value: String) {
        self.id = id
        self.name = name
        self.value = value
    }
}

public struct WebSocketFrameInfo: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let isOutbound: Bool
    public let opcode: String
    public let payloadPreview: String
    public let payloadSize: Int

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        isOutbound: Bool,
        opcode: String,
        payloadPreview: String,
        payloadSize: Int
    ) {
        self.id = id
        self.timestamp = timestamp
        self.isOutbound = isOutbound
        self.opcode = opcode
        self.payloadPreview = payloadPreview
        self.payloadSize = payloadSize
    }
}

public struct HTTPExchange: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let method: String
    public let path: String
    public let host: String?
    public let httpVersion: String
    public let requestHeaders: [HTTPHeader]
    public let requestBody: Data
    public let requestBodyTotalBytes: Int
    public var statusCode: Int?
    public var statusReason: String?
    public var responseHeaders: [HTTPHeader]
    public var responseBody: Data
    public var responseBodyTotalBytes: Int
    public let isDecrypted: Bool
    public var durationMs: Double?
    public var webSocketFrames: [WebSocketFrameInfo]

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        method: String,
        path: String,
        host: String? = nil,
        httpVersion: String = "HTTP/1.1",
        requestHeaders: [HTTPHeader] = [],
        requestBody: Data = Data(),
        requestBodyTotalBytes: Int? = nil,
        statusCode: Int? = nil,
        statusReason: String? = nil,
        responseHeaders: [HTTPHeader] = [],
        responseBody: Data = Data(),
        responseBodyTotalBytes: Int? = nil,
        isDecrypted: Bool = false,
        durationMs: Double? = nil,
        webSocketFrames: [WebSocketFrameInfo] = []
    ) {
        self.id = id
        self.timestamp = timestamp
        self.method = method
        self.path = path
        self.host = host
        self.httpVersion = httpVersion
        self.requestHeaders = requestHeaders
        self.requestBody = requestBody
        self.requestBodyTotalBytes = requestBodyTotalBytes ?? requestBody.count
        self.statusCode = statusCode
        self.statusReason = statusReason
        self.responseHeaders = responseHeaders
        self.responseBody = responseBody
        self.responseBodyTotalBytes = responseBodyTotalBytes ?? responseBody.count
        self.isDecrypted = isDecrypted
        self.durationMs = durationMs
        self.webSocketFrames = webSocketFrames
    }

    public var requestContentType: String? {
        requestHeaders.first { $0.name.caseInsensitiveCompare("content-type") == .orderedSame }?.value
    }

    public var responseContentType: String? {
        responseHeaders.first { $0.name.caseInsensitiveCompare("content-type") == .orderedSame }?.value
    }

    public var fullURLString: String {
        let scheme = isDecrypted ? "https" : "http"
        if let host, !host.isEmpty {
            return "\(scheme)://\(host)\(path)"
        }
        return path
    }
}

public struct PayloadChunk: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let isOutbound: Bool
    public let data: Data
    public let isDecrypted: Bool

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        isOutbound: Bool,
        data: Data,
        isDecrypted: Bool = false
    ) {
        self.id = id
        self.timestamp = timestamp
        self.isOutbound = isOutbound
        self.data = data
        self.isDecrypted = isDecrypted
    }
}

public enum AnomalySeverity: Int, Codable, Sendable, Comparable {
    case info = 1
    case warning = 2
    case critical = 3

    public static func < (lhs: AnomalySeverity, rhs: AnomalySeverity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var label: String {
        switch self {
        case .info: "Info"
        case .warning: "Warning"
        case .critical: "Critical"
        }
    }
}

public enum AnomalyKind: String, Codable, Sendable, Hashable {
    case unsignedBinary
    case adHocSigned
    case rawIPWithoutDNS
    case firstTimeDomain
    case highUploadRatio
    case cleartextHTTP
    case unusualPort
    case beaconing
    case knownTracker
    case knownMalicious
    case firewallRuleMatch
    case sensitiveDataLeak
    case encryptedDNSBypass
    case dnsTunneling
    case suspiciousDGA
    case binaryTampered
    case suspiciousJA4
    case suspiciousCertificate
    case suspiciousExecutionPath
    case quarantinedBinary
    case freshlyDroppedBinary
    case cnameCloaking
    case vpnBypassLeak
    case runtimeInjection

    public var displayName: String {
        switch self {
        case .unsignedBinary: "Unsigned Binary"
        case .adHocSigned: "Ad-Hoc Signed"
        case .rawIPWithoutDNS: "Direct IP without DNS"
        case .firstTimeDomain: "New Destination"
        case .highUploadRatio: "High Upload Ratio"
        case .cleartextHTTP: "Unencrypted HTTP"
        case .unusualPort: "Non-Standard Port"
        case .beaconing: "Periodic Beaconing"
        case .knownTracker: "Known Tracker"
        case .knownMalicious: "Known Malicious"
        case .firewallRuleMatch: "Firewall Rule Match"
        case .sensitiveDataLeak: "Sensitive Data Leak"
        case .encryptedDNSBypass: "Encrypted DNS Bypass"
        case .dnsTunneling: "DNS Tunneling"
        case .suspiciousDGA: "Suspicious DGA"
        case .binaryTampered: "Binary Tampered"
        case .suspiciousJA4: "Suspicious JA4"
        case .suspiciousCertificate: "Suspicious Certificate"
        case .suspiciousExecutionPath: "Suspicious Path"
        case .quarantinedBinary: "Quarantined Binary"
        case .freshlyDroppedBinary: "Freshly Dropped Binary"
        case .cnameCloaking: "CNAME Cloaking"
        case .vpnBypassLeak: "VPN Bypass Leak"
        case .runtimeInjection: "Runtime Injection"
        }
    }
}

/// User-defined silence rule suppressing a noisy `AnomalyKind` for a specific application (or `*` globally).
public struct AlertMuteRule: Identifiable, Hashable, Codable, Sendable {
    public var id: String { Self.key(appKey: appKey, kind: anomalyKind) }
    public let appKey: String
    public let appDisplayName: String
    public let anomalyKind: AnomalyKind
    public let createdAt: Date

    public init(
        appKey: String,
        appDisplayName: String,
        anomalyKind: AnomalyKind,
        createdAt: Date = Date()
    ) {
        self.appKey = appKey
        self.appDisplayName = appDisplayName
        self.anomalyKind = anomalyKind
        self.createdAt = createdAt
    }

    public static func key(appKey: String, kind: AnomalyKind) -> String {
        "\(appKey)|\(kind.rawValue)"
    }
}

/// User-pinned SHA-256 integrity record for a local executable.
/// Silences expected `adHocSigned`/`unsigned` noise while raising a Critical tamper alert if the hash changes.
public struct TrustedBinaryPin: Identifiable, Hashable, Codable, Sendable {
    public var id: String { executablePath }
    public let executablePath: String
    public let displayName: String
    public let pinnedSHA256: String
    public let pinnedAt: Date
    public let notes: String

    public init(
        executablePath: String,
        displayName: String,
        pinnedSHA256: String,
        pinnedAt: Date = Date(),
        notes: String = ""
    ) {
        self.executablePath = executablePath
        self.displayName = displayName
        self.pinnedSHA256 = pinnedSHA256
        self.pinnedAt = pinnedAt
        self.notes = notes
    }
}

public struct AnomalyFlag: Identifiable, Hashable, Codable, Sendable {
    public var id: String { kind.rawValue }
    public let kind: AnomalyKind
    public let severity: AnomalySeverity
    public let title: String
    public let detail: String

    public init(kind: AnomalyKind, severity: AnomalySeverity, title: String, detail: String) {
        self.kind = kind
        self.severity = severity
        self.title = title
        self.detail = detail
    }
}

public struct NetworkFlow: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let startedAt: Date
    public var lastActivityAt: Date
    public var endedAt: Date?
    public let direction: FlowDirection
    public let transportProtocol: TransportProtocol
    public internal(set) var localHost: String
    public internal(set) var localPort: UInt16
    public let remoteHost: String
    public let remotePort: UInt16
    public var resolvedDomain: String?
    public internal(set) var process: ProcessSnapshot
    public var bytesOut: UInt64
    public var bytesIn: UInt64
    public var state: FlowState
    public var tlsInfo: TLSInfo?
    public var dnsInfo: DNSInfo?
    public var httpExchanges: [HTTPExchange]
    public var payloadChunks: [PayloadChunk]
    public var isDeepInspected: Bool
    public var anomalies: [AnomalyFlag]
    public var blockedByRuleName: String?
    /// Ice ended this HTTP/3 connection for a reader who turned that on, so that the app goes on over HTTP/2, which Ice can read.
    /// No rule had a part in it, and nothing was kept from the network.
    public var isSwitchedToHTTP2: Bool { state == .blocked && blockedByRuleName == FlowFilter.http3FallbackReason }
    public var isBlocked: Bool { state == .blocked && !isSwitchedToHTTP2 }
    public var ipIntelligence: IPIntelligence?
    /// CNAME redirect chain observed during DNS resolution for this flow's destination IP.
    public var dnsCnameChain: [String]?
    /// Local network interface carrying this socket (e.g. `en0`, `en5`, `utun4`).
    public var interfaceName: String?
    /// True when the flow's local socket is bound to a VPN tunnel interface (`utun*`/`ipsec*`/`ppp*`).
    public var isVPNInterface: Bool?
    /// When the bytes moved. Missing on connections recorded before this was kept.
    public var activity: FlowActivity?
    /// macOS never said how much moved in all. It was at least what the bytes say.
    public var isUncounted: Bool?
    /// What was said on it isn't here. The record has it, if there was anything. Never written down.
    public var isAbridged = false

    private enum CodingKeys: String, CodingKey {
        case id, startedAt, lastActivityAt, endedAt, direction, transportProtocol, localHost, localPort, remoteHost, remotePort
        case resolvedDomain, process, bytesOut, bytesIn, state, tlsInfo, dnsInfo, httpExchanges, payloadChunks, isDeepInspected
        case anomalies, blockedByRuleName, ipIntelligence, dnsCnameChain, interfaceName, isVPNInterface, activity, isUncounted
    }

    public init(
        id: UUID = UUID(),
        startedAt: Date = Date(),
        lastActivityAt: Date? = nil,
        endedAt: Date? = nil,
        direction: FlowDirection,
        transportProtocol: TransportProtocol,
        localHost: String,
        localPort: UInt16,
        remoteHost: String,
        remotePort: UInt16,
        resolvedDomain: String? = nil,
        process: ProcessSnapshot,
        bytesOut: UInt64 = 0,
        bytesIn: UInt64 = 0,
        state: FlowState = .active,
        tlsInfo: TLSInfo? = nil,
        dnsInfo: DNSInfo? = nil,
        httpExchanges: [HTTPExchange] = [],
        payloadChunks: [PayloadChunk] = [],
        isDeepInspected: Bool = false,
        anomalies: [AnomalyFlag] = [],
        blockedByRuleName: String? = nil,
        ipIntelligence: IPIntelligence? = nil,
        dnsCnameChain: [String]? = nil,
        interfaceName: String? = nil,
        isVPNInterface: Bool? = nil,
        activity: FlowActivity? = nil
    ) {
        self.id = id
        self.startedAt = startedAt
        self.lastActivityAt = lastActivityAt ?? startedAt
        self.endedAt = endedAt
        self.direction = direction
        self.transportProtocol = transportProtocol
        self.localHost = localHost
        self.localPort = localPort
        self.remoteHost = remoteHost
        self.remotePort = remotePort
        self.resolvedDomain = resolvedDomain
        self.process = process
        self.bytesOut = bytesOut
        self.bytesIn = bytesIn
        self.state = state
        self.tlsInfo = tlsInfo
        self.dnsInfo = dnsInfo
        self.httpExchanges = httpExchanges
        self.payloadChunks = payloadChunks
        self.isDeepInspected = isDeepInspected
        self.anomalies = anomalies
        self.blockedByRuleName = blockedByRuleName
        self.ipIntelligence = ipIntelligence
        self.dnsCnameChain = dnsCnameChain
        self.interfaceName = interfaceName
        self.isVPNInterface = isVPNInterface
        self.activity = activity
    }

    public var displayDestination: String {
        if let sni = tlsInfo?.sni, !sni.isEmpty {
            return sni
        }
        if let resolvedDomain, !resolvedDomain.isEmpty {
            return resolvedDomain
        }
        return remoteHost
    }

    public var totalBytes: UInt64 {
        bytesIn &+ bytesOut
    }

    public var highestSeverity: AnomalySeverity? {
        anomalies.map(\.severity).max()
    }

    public var applicationProtocolLabel: String {
        if !httpExchanges.isEmpty {
            return isDeepInspected ? "HTTPS" : "HTTP"
        }
        if dnsInfo != nil || remotePort == 53 {
            return "DNS"
        }
        if tlsInfo != nil || remotePort == 443 {
            return transportProtocol == .udp ? "QUIC" : "TLS"
        }
        if remotePort == 80 {
            return "HTTP"
        }
        if remotePort == 22 {
            return "SSH"
        }
        return transportProtocol.label
    }
}

public struct FlowUpdate: Codable, Sendable {
    public let flowID: UUID
    public let timestamp: Date
    public let bytesOutDelta: UInt64
    public let bytesInDelta: UInt64
    public let resolvedDomain: String?
    public let tlsInfo: TLSInfo?
    public let dnsInfo: DNSInfo?
    public let isDeepInspected: Bool?
    public let blockedByRuleName: String?
    /// Where on this Mac it starts, and through which network it goes. macOS often knows only once something moves.
    public let localHost: String?
    public let localPort: UInt16?
    public let interfaceName: String?
    public let isVPNInterface: Bool?

    public init(
        flowID: UUID,
        timestamp: Date = Date(),
        bytesOutDelta: UInt64 = 0,
        bytesInDelta: UInt64 = 0,
        resolvedDomain: String? = nil,
        tlsInfo: TLSInfo? = nil,
        dnsInfo: DNSInfo? = nil,
        isDeepInspected: Bool? = nil,
        blockedByRuleName: String? = nil,
        localHost: String? = nil,
        localPort: UInt16? = nil,
        interfaceName: String? = nil,
        isVPNInterface: Bool? = nil
    ) {
        self.flowID = flowID
        self.timestamp = timestamp
        self.bytesOutDelta = bytesOutDelta
        self.bytesInDelta = bytesInDelta
        self.resolvedDomain = resolvedDomain
        self.tlsInfo = tlsInfo
        self.dnsInfo = dnsInfo
        self.isDeepInspected = isDeepInspected
        self.blockedByRuleName = blockedByRuleName
        self.localHost = localHost
        self.localPort = localPort
        self.interfaceName = interfaceName
        self.isVPNInterface = isVPNInterface
    }
}

public struct FlowClose: Codable, Sendable {
    public let flowID: UUID
    public let endedAt: Date
    public let totalBytesOut: UInt64?
    public let totalBytesIn: UInt64?
    /// The totals are only what was seen. macOS didn't say how much it was.
    public let isUncounted: Bool?
    public let wasBlocked: Bool
    public let blockedByRuleName: String?

    public init(
        flowID: UUID,
        endedAt: Date = Date(),
        totalBytesOut: UInt64? = nil,
        totalBytesIn: UInt64? = nil,
        isUncounted: Bool? = nil,
        wasBlocked: Bool = false,
        blockedByRuleName: String? = nil
    ) {
        self.flowID = flowID
        self.endedAt = endedAt
        self.totalBytesOut = totalBytesOut
        self.totalBytesIn = totalBytesIn
        self.isUncounted = isUncounted
        self.wasBlocked = wasBlocked
        self.blockedByRuleName = blockedByRuleName
    }
}

public enum FlowEvent: Codable, Sendable {
    case flowStarted(NetworkFlow)
    case flowUpdated(FlowUpdate)
    case flowClosed(FlowClose)
    case payloadAppended(flowID: UUID, chunk: PayloadChunk)
    case httpExchangeCaptured(flowID: UUID, exchange: HTTPExchange)
}

public struct TrafficSample: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let bytesInPerSecond: Double
    public let bytesOutPerSecond: Double
    public let activeFlows: Int

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        bytesInPerSecond: Double,
        bytesOutPerSecond: Double,
        activeFlows: Int
    ) {
        self.id = id
        self.timestamp = timestamp
        self.bytesInPerSecond = bytesInPerSecond
        self.bytesOutPerSecond = bytesOutPerSecond
        self.activeFlows = activeFlows
    }
}

public struct DeepInspectPolicy: Hashable, Codable, Sendable {
    public var isEnabled: Bool
    public var inspectedBundleIDs: Set<String>
    public var inspectedExecutablePaths: Set<String>
    public var inspectedDomains: Set<String>
    public var bypassedDomains: Set<String>
    /// Outbound TCP ports routed into the transparent proxy when Deep Inspect has active targets.
    public var inspectedPorts: [UInt16]
    /// Strictly opt-in: drops outbound UDP/443 (HTTP/3 / QUIC) for actively targeted, non-bypassed apps/domains so
    /// clients fall back to TCP/443 HTTP/2 and Ice can read what is sent.
    public var fallbackHTTP3: Bool
    public var capturePlaintextHTTP: Bool
    public var inspectQUICSNI: Bool
    public var alertOnVPNBypass: Bool
    public var maxPayloadBytesPerFlow: Int

    public static let defaultInspectedPorts: [UInt16] = [80, 443, 3000, 5000, 8000, 8080, 8443, 8888]
    public static let maxInspectedPorts = 64

    public static let defaultBypassedDomains: Set<String> = [
        "apple.com",
        "icloud.com",
        "mzstatic.com",
        "cdn-apple.com",
        "push.apple.com",
        "gsa.apple.com",
        "ocsp.apple.com",
        "digicert.com",
        "letsencrypt.org",
        "1password.com",
        "bankofamerica.com",
        "chase.com",
        "stripe.com"
    ]

    public init(
        isEnabled: Bool = false,
        inspectedBundleIDs: Set<String> = [],
        inspectedExecutablePaths: Set<String> = [],
        inspectedDomains: Set<String> = [],
        bypassedDomains: Set<String> = DeepInspectPolicy.defaultBypassedDomains,
        inspectedPorts: [UInt16] = DeepInspectPolicy.defaultInspectedPorts,
        fallbackHTTP3: Bool = false,
        capturePlaintextHTTP: Bool = true,
        inspectQUICSNI: Bool = false,
        alertOnVPNBypass: Bool = false,
        maxPayloadBytesPerFlow: Int = 1_048_576
    ) {
        self.isEnabled = isEnabled
        self.inspectedBundleIDs = inspectedBundleIDs
        self.inspectedExecutablePaths = inspectedExecutablePaths
        self.inspectedDomains = inspectedDomains
        self.bypassedDomains = bypassedDomains
        self.inspectedPorts = inspectedPorts
        self.fallbackHTTP3 = fallbackHTTP3
        self.capturePlaintextHTTP = capturePlaintextHTTP
        self.inspectQUICSNI = inspectQUICSNI
        self.alertOnVPNBypass = alertOnVPNBypass
        self.maxPayloadBytesPerFlow = maxPayloadBytesPerFlow
    }

    private enum CodingKeys: String, CodingKey {
        case isEnabled, inspectedBundleIDs, inspectedExecutablePaths, inspectedDomains
        case bypassedDomains, inspectedPorts, fallbackHTTP3, capturePlaintextHTTP, inspectQUICSNI, alertOnVPNBypass, maxPayloadBytesPerFlow
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.isEnabled = try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? false
        self.inspectedBundleIDs = try c.decodeIfPresent(Set<String>.self, forKey: .inspectedBundleIDs) ?? []
        self.inspectedExecutablePaths = try c.decodeIfPresent(Set<String>.self, forKey: .inspectedExecutablePaths) ?? []
        self.inspectedDomains = try c.decodeIfPresent(Set<String>.self, forKey: .inspectedDomains) ?? []
        self.bypassedDomains = try c.decodeIfPresent(Set<String>.self, forKey: .bypassedDomains) ?? DeepInspectPolicy.defaultBypassedDomains
        self.inspectedPorts = try c.decodeIfPresent([UInt16].self, forKey: .inspectedPorts) ?? DeepInspectPolicy.defaultInspectedPorts
        self.fallbackHTTP3 = try c.decodeIfPresent(Bool.self, forKey: .fallbackHTTP3) ?? false
        self.capturePlaintextHTTP = try c.decodeIfPresent(Bool.self, forKey: .capturePlaintextHTTP) ?? true
        self.inspectQUICSNI = try c.decodeIfPresent(Bool.self, forKey: .inspectQUICSNI) ?? false
        self.alertOnVPNBypass = try c.decodeIfPresent(Bool.self, forKey: .alertOnVPNBypass) ?? false
        self.maxPayloadBytesPerFlow = try c.decodeIfPresent(Int.self, forKey: .maxPayloadBytesPerFlow) ?? 1_048_576
    }

    public var hasActiveTargets: Bool {
        isEnabled && (!inspectedBundleIDs.isEmpty || !inspectedExecutablePaths.isEmpty || !inspectedDomains.isEmpty)
    }

    /// Validated, deduplicated, sorted outbound TCP ports that the transparent proxy intercepts when active.
    public var effectiveInspectedPorts: [UInt16] {
        let valid = Array(Set(inspectedPorts.filter { $0 > 0 }).sorted().prefix(Self.maxInspectedPorts))
        return valid.isEmpty ? Self.defaultInspectedPorts : valid
    }

    public func isDomainBypassed(_ domain: String?) -> Bool {
        guard let domain = domain?.lowercased().trimmingCharacters(in: .whitespacesAndNewlines),
              !domain.isEmpty else {
            return false
        }
        return bypassedDomains.contains { suffix in
            let normalized = suffix.lowercased()
            return domain == normalized || domain.hasSuffix(".\(normalized)")
        }
    }

    private func isDomainTargeted(_ domain: String?) -> Bool {
        guard let domain = domain?.lowercased(), !domain.isEmpty else { return false }
        return inspectedDomains.contains { rule in
            let normalized = rule.lowercased()
            return domain == normalized || domain.hasSuffix(".\(normalized)")
        }
    }

    private func isAppTargeted(bundleID: String?, executablePath: String?) -> Bool {
        if let bundleID, inspectedBundleIDs.contains(bundleID) { return true }
        if let executablePath, inspectedExecutablePaths.contains(executablePath) { return true }
        return false
    }

    public func shouldInspect(
        bundleID: String?,
        executablePath: String?,
        domain: String?,
        remotePort: UInt16
    ) -> Bool {
        guard isEnabled else { return false }
        if isDomainBypassed(domain) { return false }

        if isDomainTargeted(domain) { return true }
        guard effectiveInspectedPorts.contains(remotePort) else { return false }
        return isAppTargeted(bundleID: bundleID, executablePath: executablePath)
    }

    /// Whether an outbound UDP/443 flow might need HTTP/3 fallback once its QUIC SNI is known.
    public func mayFallbackHTTP3(bundleID: String?, executablePath: String?) -> Bool {
        guard hasActiveTargets, fallbackHTTP3 else { return false }
        return !inspectedDomains.isEmpty || isAppTargeted(bundleID: bundleID, executablePath: executablePath)
    }

    /// Whether a known-domain outbound UDP/443 flow should be dropped to trigger HTTP/2 over TCP fallback for reading.
    public func shouldFallbackHTTP3(
        bundleID: String?,
        executablePath: String?,
        domain: String?
    ) -> Bool {
        guard hasActiveTargets, fallbackHTTP3 else { return false }
        if isDomainBypassed(domain) { return false }
        if isDomainTargeted(domain) { return true }
        return isAppTargeted(bundleID: bundleID, executablePath: executablePath)
    }
}

public struct ExtensionRuntimeStatus: Hashable, Codable, Sendable {
    public var filterActive: Bool
    public var proxyActive: Bool
    public var caConfigured: Bool
    public var activeFlowCount: Int
    public var decryptedFlowCount: Int
    public var blockedFlowCount: Int
    public var firewallMode: FirewallMode
    public var lastError: String?
    public var provenanceCacheHits: Int
    public var provenanceCacheMisses: Int
    public var dnsCacheEntries: Int
    public var headlessSpooledEvents: Int
    public var extensionMemoryMB: Double

    public var provenanceCacheHitRate: Double {
        let total = provenanceCacheHits + provenanceCacheMisses
        guard total > 0 else { return 0 }
        return Double(provenanceCacheHits) / Double(total)
    }

    public init(
        filterActive: Bool = false,
        proxyActive: Bool = false,
        caConfigured: Bool = false,
        activeFlowCount: Int = 0,
        decryptedFlowCount: Int = 0,
        blockedFlowCount: Int = 0,
        firewallMode: FirewallMode = .observeOnly,
        lastError: String? = nil,
        provenanceCacheHits: Int = 0,
        provenanceCacheMisses: Int = 0,
        dnsCacheEntries: Int = 0,
        headlessSpooledEvents: Int = 0,
        extensionMemoryMB: Double = 0
    ) {
        self.filterActive = filterActive
        self.proxyActive = proxyActive
        self.caConfigured = caConfigured
        self.activeFlowCount = activeFlowCount
        self.decryptedFlowCount = decryptedFlowCount
        self.blockedFlowCount = blockedFlowCount
        self.firewallMode = firewallMode
        self.lastError = lastError
        self.provenanceCacheHits = provenanceCacheHits
        self.provenanceCacheMisses = provenanceCacheMisses
        self.dnsCacheEntries = dnsCacheEntries
        self.headlessSpooledEvents = headlessSpooledEvents
        self.extensionMemoryMB = extensionMemoryMB
    }

    private enum CodingKeys: String, CodingKey {
        case filterActive, proxyActive, caConfigured, activeFlowCount, decryptedFlowCount, blockedFlowCount
        case firewallMode, lastError, provenanceCacheHits, provenanceCacheMisses, dnsCacheEntries
        case headlessSpooledEvents, extensionMemoryMB
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.filterActive = try c.decodeIfPresent(Bool.self, forKey: .filterActive) ?? false
        self.proxyActive = try c.decodeIfPresent(Bool.self, forKey: .proxyActive) ?? false
        self.caConfigured = try c.decodeIfPresent(Bool.self, forKey: .caConfigured) ?? false
        self.activeFlowCount = try c.decodeIfPresent(Int.self, forKey: .activeFlowCount) ?? 0
        self.decryptedFlowCount = try c.decodeIfPresent(Int.self, forKey: .decryptedFlowCount) ?? 0
        self.blockedFlowCount = try c.decodeIfPresent(Int.self, forKey: .blockedFlowCount) ?? 0
        self.firewallMode = try c.decodeIfPresent(FirewallMode.self, forKey: .firewallMode) ?? .observeOnly
        self.lastError = try c.decodeIfPresent(String.self, forKey: .lastError)
        self.provenanceCacheHits = try c.decodeIfPresent(Int.self, forKey: .provenanceCacheHits) ?? 0
        self.provenanceCacheMisses = try c.decodeIfPresent(Int.self, forKey: .provenanceCacheMisses) ?? 0
        self.dnsCacheEntries = try c.decodeIfPresent(Int.self, forKey: .dnsCacheEntries) ?? 0
        self.headlessSpooledEvents = try c.decodeIfPresent(Int.self, forKey: .headlessSpooledEvents) ?? 0
        self.extensionMemoryMB = try c.decodeIfPresent(Double.self, forKey: .extensionMemoryMB) ?? 0
    }
}
