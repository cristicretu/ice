import Foundation

/// Which mode goes with the network this Mac is on: a stricter one on Wi-Fi that the reader doesn't trust, and what they
/// had before once it is left.
///
/// It only ever undoes what it did itself. A mode the reader chooses stands, wherever they are.
public struct NetworkTrust: Equatable, Sendable {
    public enum Network: Hashable, Codable, Sendable {
        /// `name` is nil when macOS hides it; `signature` identifies the router (its address and hardware address), so another
        /// network with the same name isn't trusted and trust works even without Location permission.
        case wiFi(name: String?, signature: String? = nil)
        case cable
        /// Neither of them, or not online. Between two networks as well, so nothing changes yet.
        case unknown

        /// Whether two readings describe the same network, even if macOS delivered the Wi-Fi name slightly after the router.
        func samePlace(as other: Network) -> Bool {
            if self == other { return true }
            if case .wiFi(_, let lhs?) = self, case .wiFi(_, let rhs?) = other, !lhs.isEmpty {
                return lhs == rhs
            }
            return false
        }
    }

    /// A Wi-Fi network pinned to its router signature (with its name kept for display and evil-twin rejection).
    public struct TrustedRouter: Hashable, Codable, Sendable {
        public var signature: String
        public var name: String?

        public init(signature: String, name: String? = nil) {
            self.signature = signature
            self.name = name?.isEmpty == true ? nil : name
        }
    }

    public var isOn: Bool
    /// Legacy name-only trusted Wi-Fi names (from before router signatures were recorded, or when no router signature was known).
    public var trusted: Set<String>
    /// Router-signature-pinned trusted Wi-Fi networks. Another Wi-Fi broadcasting the same name with a different router is rejected.
    public var trustedRouters: Set<TrustedRouter>
    public var strictMode: FirewallMode
    /// Kept over a relaunch. Otherwise the stricter mode would stay for good after Ice was quit on such a network.
    public private(set) var held: Held?

    /// What was done about the network this Mac is on.
    public struct Held: Equatable, Codable, Sendable {
        public fileprivate(set) var network: Network
        /// Comes back when the network is left. Nil once the reader chose a mode here.
        public fileprivate(set) var before: FirewallMode?
        fileprivate var set: FirewallMode
        fileprivate var asked: FirewallMode
    }

    public init(
        isOn: Bool = false,
        trusted: Set<String> = [],
        trustedRouters: Set<TrustedRouter> = [],
        strictMode: FirewallMode = .enforceRules,
        held: Held? = nil
    ) {
        self.isOn = isOn
        self.trusted = trusted
        self.trustedRouters = trustedRouters
        self.strictMode = strictMode
        self.held = held
    }

    public var hasTrustedNetworks: Bool {
        !trusted.isEmpty || !trustedRouters.isEmpty
    }

    /// Whether this Wi-Fi network matches a trusted router signature (or a legacy unpinned name when no router is pinned for that name).
    public func isTrusted(_ network: Network) -> Bool {
        guard case .wiFi(let name, let signature) = network else { return false }
        if let signature, !signature.isEmpty {
            if trustedRouters.contains(where: { $0.signature == signature }) { return true }
            // A name already pinned to a real router never trusts a different router claiming the same name.
            if let name, !name.isEmpty {
                if trustedRouters.contains(where: { $0.name == name }) { return false }
                return trusted.contains(name)
            }
            return false
        }
        guard let name, !name.isEmpty else { return false }
        if trustedRouters.contains(where: { $0.name == name }) { return false }
        return trusted.contains(name)
    }

    /// Marks a Wi-Fi network as trusted, pinning it to its router signature whenever available.
    public mutating func trust(_ network: Network) {
        guard case .wiFi(let name, let signature) = network else { return }
        if let signature, !signature.isEmpty {
            let existingName = trustedRouters.first(where: { $0.signature == signature })?.name
            trustedRouters = trustedRouters.filter { $0.signature != signature }
            trustedRouters.insert(TrustedRouter(signature: signature, name: name ?? existingName))
            if let name, !name.isEmpty { trusted.remove(name) }
        } else if let name, !name.isEmpty {
            trusted.insert(name)
        }
    }

    /// Removes trust from a Wi-Fi network.
    public mutating func untrust(_ network: Network) {
        guard case .wiFi(let name, let signature) = network else { return }
        if let signature, !signature.isEmpty {
            trustedRouters = trustedRouters.filter { $0.signature != signature }
        }
        if let name, !name.isEmpty {
            trusted.remove(name)
            if signature == nil || signature?.isEmpty == true {
                trustedRouters = trustedRouters.filter { $0.name != name }
            }
        }
    }

    /// Extracts the router IP address from a macOS `NetworkSignature` string (e.g. `IPv4.Router=192.168.0.1;...`) for display.
    public static func routerAddress(from signature: String?) -> String? {
        guard let signature, !signature.isEmpty else { return nil }
        for part in signature.split(separator: ";") {
            let pair = part.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { continue }
            if pair[0] == "IPv4.Router" || pair[0] == "IPv6.Router" {
                let value = String(pair[1]).trimmingCharacters(in: .whitespacesAndNewlines)
                if !value.isEmpty { return value }
            }
        }
        return nil
    }

    /// As long as nothing is trusted there is nothing to compare with. A Wi-Fi network without a matching router or name
    /// is never trusted.
    public func isUntrusted(_ network: Network) -> Bool {
        guard isOn, hasTrustedNetworks, case .wiFi = network else { return false }
        return !isTrusted(network)
    }

    /// Call it when the network changed, or any of the settings here. Returns the mode to change to, or nil if `mode` is right.
    public mutating func change(on network: Network, from mode: FirewallMode) -> FirewallMode? {
        guard network != .unknown || !isOn else { return nil }
        // Somebody chose another one since. That stands.
        if let held, held.before != nil, held.set != mode { self.held?.before = nil }
        guard isUntrusted(network) else {
            defer { held = nil }
            guard let before = held?.before, before != mode else { return nil }
            return before
        }
        if let held, held.network.samePlace(as: network), held.asked == strictMode { return nil }
        let before = held?.before ?? mode
        // A Mac that is stricter already stays that way.
        let next = strictMode.strictness > before.strictness ? strictMode : before
        held = Held(network: network, before: before, set: next, asked: strictMode)
        return next == mode ? nil : next
    }

    /// The mode that comes back when this network is left. Whoever blocks something here wants it blocked at home as well.
    public var modeElsewhere: FirewallMode? {
        get { held?.before }
        set { if held?.before != nil, let newValue { held?.before = newValue } }
    }
}

extension FirewallMode {
    /// Asking also follows the rules.
    var strictness: Int {
        switch self {
        case .observeOnly: 0
        case .enforceRules: 1
        case .askOnUnknown: 2
        case .strictLockdown: 3
        }
    }
}
