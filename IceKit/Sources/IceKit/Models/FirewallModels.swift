import Foundation

// MARK: - Firewall & Access Control Models

public enum FirewallMode: String, Codable, Sendable, CaseIterable {
    case observeOnly
    case askOnUnknown
    case enforceRules
    case strictLockdown

    public var label: String {
        switch self {
        case .observeOnly: "Observe Only"
        case .askOnUnknown: "Ask"
        case .enforceRules: "Enforce Rules"
        case .strictLockdown: "Lockdown"
        }
    }

    public var description: String {
        switch self {
        case .observeOnly:
            "Log rule & threat matches without dropping or pausing any packets."
        case .askOnUnknown:
            "Prompt on new outbound external TCP connections without a matching rule (8s auto-allow failsafe; UDP/P2P/LAN never paused)."
        case .enforceRules:
            "Actively block traffic matching enabled Block rules and blocked Threat/Tracker categories."
        case .strictLockdown:
            "Block all external traffic unless explicitly allowed by an Allow rule."
        }
    }
}

extension FirewallMode {
    /// What the mode does, as a person would put it.
    public var words: String {
        switch self {
        case .observeOnly: "Only watch"
        case .askOnUnknown: "Ask about new ones"
        case .enforceRules: "Follow my rules"
        case .strictLockdown: "Lockdown"
        }
    }

    public var meaning: String {
        switch self {
        case .observeOnly: "Nothing is blocked, not even by your rules."
        case .askOnUnknown: "Ice asks when an app goes somewhere new. No answer means yes after 8 seconds."
        case .enforceRules: "What your rules and lists block is blocked. Everything else goes through."
        case .strictLockdown: "Only what a rule allows goes through."
        }
    }
}

public struct PendingConnectionPrompt: Identifiable, Hashable, Codable, Sendable {
    public var id: UUID { flowID }
    public let flowID: UUID
    public var process: ProcessSnapshot
    public let remoteHost: String
    public let remotePort: UInt16
    public let resolvedDomain: String?
    public let ipIntelligence: IPIntelligence?
    public let createdAt: Date
    public let expiresAt: Date

    public var displayDestination: String {
        resolvedDomain ?? remoteHost
    }

    public init(
        flowID: UUID,
        process: ProcessSnapshot,
        remoteHost: String,
        remotePort: UInt16,
        resolvedDomain: String? = nil,
        ipIntelligence: IPIntelligence? = nil,
        createdAt: Date = Date(),
        expiresAt: Date = Date().addingTimeInterval(8)
    ) {
        self.flowID = flowID
        self.process = process
        self.remoteHost = remoteHost
        self.remotePort = remotePort
        self.resolvedDomain = resolvedDomain
        self.ipIntelligence = ipIntelligence
        self.createdAt = createdAt
        self.expiresAt = expiresAt
    }
}

public enum FirewallAction: String, Codable, Sendable, CaseIterable {
    case allow
    case block
    case alertOnly

    public var label: String {
        switch self {
        case .allow: "Allow"
        case .block: "Block"
        case .alertOnly: "Alert Only"
        }
    }
}

public enum RuleDirectionFilter: String, Codable, Sendable, CaseIterable {
    case any
    case outbound
    case inbound

    public var label: String {
        switch self {
        case .any: "Any"
        case .outbound: "Going out"
        case .inbound: "Coming in"
        }
    }

    public func matches(_ direction: FlowDirection) -> Bool {
        switch self {
        case .any: true
        case .outbound: direction == .outbound
        case .inbound: direction == .inbound
        }
    }
}

/// Who signed the program a rule is about. An Allow only counts for a program with this signature, because anybody can claim a
/// bundle ID. A Block holds with or without it (`FirewallRuleEngine`).
public struct CodeSigningMatch: Hashable, Codable, Sendable {
    public enum Authority: Hashable, Codable, Sendable {
        case apple
        case team(String)
    }

    public var authority: Authority
    public var signingIdentifier: String?

    public init(authority: Authority, signingIdentifier: String? = nil) {
        self.authority = authority
        self.signingIdentifier = signingIdentifier
    }

    /// The verified signer of a program, or nil for unsigned and ad-hoc code where only the file path identifies it.
    public static func of(_ process: ProcessSnapshot) -> CodeSigningMatch? {
        of(process.codeSigning)
    }

    public static func of(_ signing: CodeSigningInfo) -> CodeSigningMatch? {
        switch signing.status {
        case .apple:
            CodeSigningMatch(authority: .apple, signingIdentifier: signing.signingIdentifier)
        case .developerID:
            signing.teamID.flatMap { $0.isEmpty ? nil : CodeSigningMatch(authority: .team($0), signingIdentifier: signing.signingIdentifier) }
        case .adHoc, .unsigned, .unknown:
            nil
        }
    }

    public func matches(_ signing: CodeSigningInfo?, runtimeValid: Bool? = nil) -> Bool {
        // Code whose signature became invalid while running never matches a signed identity.
        guard runtimeValid != false, let signing else { return false }
        switch authority {
        case .apple:
            guard signing.status == .apple else { return false }
        case .team(let expected):
            guard signing.status == .developerID, signing.teamID == expected else { return false }
        }
        if let signingIdentifier, !signingIdentifier.isEmpty {
            guard signing.signingIdentifier == signingIdentifier else { return false }
        }
        return true
    }

    public var words: String {
        switch authority {
        case .apple: "signed by Apple"
        case .team(let id): "team \(id)"
        }
    }
}

public struct FirewallRule: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public var name: String
    public var isEnabled: Bool
    public var action: FirewallAction
    public var direction: RuleDirectionFilter
    public var bundleIdentifier: String?
    public var executablePath: String?
    public var codeSigning: CodeSigningMatch?
    public var domainPattern: String?
    public var ipOrCIDR: String?
    public var remotePort: UInt16?
    public var createdAt: Date
    public var expiresAt: Date?
    public var notes: String

    public init(
        id: UUID = UUID(),
        name: String,
        isEnabled: Bool = true,
        action: FirewallAction,
        direction: RuleDirectionFilter = .any,
        bundleIdentifier: String? = nil,
        executablePath: String? = nil,
        codeSigning: CodeSigningMatch? = nil,
        domainPattern: String? = nil,
        ipOrCIDR: String? = nil,
        remotePort: UInt16? = nil,
        createdAt: Date = Date(),
        expiresAt: Date? = nil,
        notes: String = ""
    ) {
        self.id = id
        self.name = name
        self.isEnabled = isEnabled
        self.action = action
        self.direction = direction
        self.bundleIdentifier = bundleIdentifier
        self.executablePath = executablePath
        self.codeSigning = codeSigning
        self.domainPattern = domainPattern
        self.ipOrCIDR = ipOrCIDR
        self.remotePort = remotePort
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.notes = notes
    }

    public func isExpired(at now: Date = Date()) -> Bool {
        guard let expiresAt else { return false }
        return now >= expiresAt
    }

    /// How a new rule finds a program again. A Block goes by the bundle ID, so that it also holds for the helpers of an app and
    /// after an update. An Allow does so only with a signature to check. Without one, the file is all that tells it apart.
    public mutating func concern(bundleID: String?, executablePath: String?, signing: CodeSigningInfo?) {
        let bundleID = bundleID?.isEmpty == false ? bundleID : nil
        codeSigning = signing.flatMap(CodeSigningMatch.of)
        let goesByID = bundleID != nil && (action != .allow || codeSigning != nil)
        bundleIdentifier = goesByID ? bundleID : nil
        // The helpers inside an app have names of their own, and its maker vouches for them. Apple signs too many programs for that:
        // one that sends whatever it is told would only need a folder with Safari's ID around it.
        if action == .allow, goesByID, case .team = codeSigning?.authority { codeSigning?.signingIdentifier = nil }
        self.executablePath = goesByID || executablePath?.isEmpty != false ? nil : executablePath
    }

    public mutating func concern(_ process: ProcessSnapshot) {
        concern(bundleID: process.bundleIdentifier, executablePath: process.executablePath, signing: process.codeSigning)
    }
}

public enum ThreatListCategory: String, Codable, Sendable, CaseIterable, Identifiable {
    case trackers = "trackers"
    case telemetry = "telemetry"
    case ads = "ads"
    case malicious = "malicious"
    case custom = "custom"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .trackers: "Trackers & Analytics"
        case .telemetry: "App Telemetry & Crash Reporters"
        case .ads: "Ad Networks"
        case .malicious: "Malware, Phishing & C2"
        case .custom: "Custom Imported Lists"
        }
    }

    public var summary: String {
        switch self {
        case .trackers: "Cross-app tracking, session replay, and behavioral analytics endpoints."
        case .telemetry: "Background app telemetry, diagnostic beacons, and usage metrics."
        case .ads: "Programmatic advertising, attribution, and retargeting domains."
        case .malicious: "Known malicious infrastructure, phishing hosts, and C2 domains."
        case .custom: "Domains imported from local hosts files or community blocklists."
        }
    }
}

public enum ThreatListAction: String, Codable, Sendable, CaseIterable {
    case off
    case alertOnly
    case block

    public var label: String {
        switch self {
        case .off: "Off"
        case .alertOnly: "Alert"
        case .block: "Block"
        }
    }
}

public struct FirewallPolicy: Hashable, Codable, Sendable {
    public var mode: FirewallMode
    public var rules: [FirewallRule]
    public var threatCategoryActions: [ThreatListCategory: ThreatListAction]
    public var customThreatDomains: Set<String>

    public init(
        mode: FirewallMode = .observeOnly,
        rules: [FirewallRule] = [],
        threatCategoryActions: [ThreatListCategory: ThreatListAction] = [
            .trackers: .alertOnly,
            .telemetry: .alertOnly,
            .ads: .off,
            .malicious: .alertOnly,
            .custom: .alertOnly
        ],
        customThreatDomains: Set<String> = []
    ) {
        self.mode = mode
        self.rules = rules
        self.threatCategoryActions = threatCategoryActions
        self.customThreatDomains = customThreatDomains
    }
}

public struct FirewallDecision: Hashable, Codable, Sendable {
    public let action: FirewallAction
    public let shouldDrop: Bool
    public let matchedRuleID: UUID?
    public let matchedRuleName: String?
    public let matchedThreatCategory: ThreatListCategory?

    public static let allowDefault = FirewallDecision(
        action: .allow,
        shouldDrop: false,
        matchedRuleID: nil,
        matchedRuleName: nil,
        matchedThreatCategory: nil
    )

    public init(
        action: FirewallAction,
        shouldDrop: Bool,
        matchedRuleID: UUID? = nil,
        matchedRuleName: String? = nil,
        matchedThreatCategory: ThreatListCategory? = nil
    ) {
        self.action = action
        self.shouldDrop = shouldDrop
        self.matchedRuleID = matchedRuleID
        self.matchedRuleName = matchedRuleName
        self.matchedThreatCategory = matchedThreatCategory
    }
}

public struct IPIntelligence: Hashable, Codable, Sendable {
    public let organization: String
    public let asn: String?
    public let countryCode: String?
    public let category: String

    public init(organization: String, asn: String? = nil, countryCode: String? = nil, category: String = "External") {
        self.organization = organization
        self.asn = asn
        self.countryCode = countryCode
        self.category = category
    }
}
