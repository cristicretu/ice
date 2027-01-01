import AppKit
import CoreLocation
import CoreWLAN
import Foundation
import IceKit
import Network
import OSLog
import SystemConfiguration

/// Knows which network this Mac is on, and changes the mode on Wi-Fi the reader doesn't trust. The rules are in `NetworkTrust`.
///
/// It identifies each Wi-Fi network by its router signature (`SCDynamicStore` `NetworkSignature`), so another network with
/// the same SSID is rejected and trust works even without Location permission. It does nothing until turned on or opened in Settings.
@Observable
final class NetworkProfileMonitor: NSObject {
    /// macOS tells the name of a Wi-Fi network only to apps that may know where the Mac is.
    enum NameAccess { case unknown, notAsked, denied, allowed }

    private nonisolated static let logger = Logger(subsystem: IceIdentifiers.appBundleID, category: "NetworkProfile")
    private enum Key {
        static let isOn = "ice_network_profile_autoswitch", strictMode = "ice_network_profile_untrusted_mode"
        static let trusted = "ice_trusted_ssids", trustedRouters = "ice_trusted_routers", held = "ice_network_profile_held"
    }

    private(set) var network = NetworkTrust.Network.unknown
    private(set) var isOnline = true
    private(set) var nameAccess = NameAccess.unknown
    private var trust: NetworkTrust { didSet { if trust != oldValue { save() } } }

    /// The mode now, and how to change it.
    @ObservationIgnored var mode: () -> FirewallMode = { .observeOnly }
    @ObservationIgnored var change: (FirewallMode) -> Void = { _ in }

    @ObservationIgnored private var monitor: NWPathMonitor?
    @ObservationIgnored private var location: CLLocationManager?
    @ObservationIgnored private var dynamicStore: DynamicStoreWatch?
    @ObservationIgnored private let queue = DispatchQueue(label: "com.mihaicristian.ice.netprofile", qos: .utility)
    @ObservationIgnored private var mayChange = false

    deinit {
        monitor?.cancel()
    }

    override init() {
        let defaults = UserDefaults.standard
        let routers = defaults.data(forKey: Key.trustedRouters)
            .flatMap { try? JSONDecoder().decode([NetworkTrust.TrustedRouter].self, from: $0) }
            .map(Set.init) ?? []
        trust = NetworkTrust(
            isOn: defaults.bool(forKey: Key.isOn),
            trusted: Set(defaults.stringArray(forKey: Key.trusted) ?? []),
            trustedRouters: routers,
            strictMode: defaults.string(forKey: Key.strictMode).flatMap(FirewallMode.init) ?? .enforceRules,
            held: defaults.data(forKey: Key.held).flatMap { try? JSONDecoder().decode(NetworkTrust.Held.self, from: $0) }
        )
    }

    // MARK: - The setting

    var isOn: Bool {
        get { trust.isOn }
        set { edit { $0.isOn = newValue } }
    }

    var strictMode: FirewallMode {
        get { trust.strictMode }
        set { edit { $0.strictMode = newValue } }
    }

    var trustsAny: Bool { trust.hasTrustedNetworks }

    /// Nil when this isn't Wi-Fi, or macOS doesn't tell.
    var name: String? { if case .wiFi(let name, _) = network { name } else { nil } }
    var signature: String? { if case .wiFi(_, let signature) = network { signature } else { nil } }
    var isRouterVerified: Bool { signature != nil }
    var routerLabel: String? { NetworkTrust.routerAddress(from: signature) }
    var hidesName: Bool { if case .wiFi(let name, _) = network { name == nil } else { false } }
    var canTrustThis: Bool { if case .wiFi(let name, let signature) = network { name != nil || signature != nil } else { false } }

    var trustsThis: Bool {
        get { trust.isTrusted(network) }
        set {
            guard canTrustThis else { return }
            edit { if newValue { $0.trust(network) } else { $0.untrust(network) } }
        }
    }

    /// The mode is stricter because of this network, and goes back to this one when it is left.
    var modeAfter: FirewallMode? {
        guard let before = trust.modeElsewhere, before != mode() else { return nil }
        return before
    }

    /// See ``NetworkTrust/modeElsewhere``.
    var modeElsewhere: FirewallMode? {
        get { trust.modeElsewhere }
        set { trust.modeElsewhere = newValue }
    }

    private func edit(_ change: (inout NetworkTrust) -> Void) {
        change(&trust)
        if trust.isOn { follow() }
        apply()
    }

    // MARK: - The network

    /// Call it once the saved mode is known.
    func start() {
        mayChange = true
        if trust.isOn { follow() }
    }

    /// Starts to listen. Each source notifies only when something changed.
    func follow() {
        guard monitor == nil else { return }
        #if ICE_DEV
        if let pretended = DemoSetup.network {
            (network, nameAccess) = pretended
            return apply()
        }
        #endif
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in self?.look(at: path) }
        monitor.start(queue: queue)
        self.monitor = monitor

        let location = CLLocationManager()
        location.delegate = self
        self.location = location

        // The router signature arrives in SCDynamicStore once DHCP and ARP resolve after joining Wi-Fi.
        dynamicStore = DynamicStoreWatch(queue: queue) { [weak self] in
            Task { @MainActor [weak self] in self?.lookAgain() }
        }

        // The name can come a moment after the network.
        CWWiFiClient.shared().delegate = self
        do { try CWWiFiClient.shared().startMonitoringEvent(with: .ssidDidChange) } catch {
            Self.logger.error("Can’t hear about new Wi-Fi names: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func lookAgain() {
        guard let monitor else { return }
        queue.async { [weak self] in self?.look(at: monitor.currentPath) }
    }

    /// Asks the Wi-Fi service and SCDynamicStore for the network identity off the main actor.
    private nonisolated func look(at path: NWPath) {
        let network = Self.network(of: path), isOnline = path.status == .satisfied
        Task { @MainActor [weak self] in
            guard let self else { return }
            if self.network != network { self.network = network }
            if self.isOnline != isOnline { self.isOnline = isOnline }
            self.apply()
        }
    }

    /// A VPN comes first in the list, and what it runs over after it. That is the network to trust or not.
    private nonisolated static func network(of path: NWPath) -> NetworkTrust.Network {
        guard path.status == .satisfied else { return .unknown }
        for interface in path.availableInterfaces {
            switch interface.type {
            case .wifi:
                let name = CWWiFiClient.shared().interface(withName: interface.name)?.ssid() ?? ""
                return .wiFi(name: name.isEmpty ? nil : name, signature: routerSignature(forInterface: interface.name))
            case .wiredEthernet: return .cable
            default: continue
            }
        }
        return .unknown
    }

    /// Reads the router fingerprint (`NetworkSignature`) for `interfaceName` from macOS's `SCDynamicStore`.
    /// Works without Location permission and stays stable across mesh Wi-Fi access points sharing one router.
    private nonisolated static func routerSignature(forInterface interfaceName: String) -> String? {
        let store = SCDynamicStoreCreate(nil, "com.mihaicristian.ice.netprofile.read" as CFString, nil, nil)
        if let store {
            for family in ["IPv4", "IPv6"] {
                guard let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/\(family)" as CFString) as? [String] else { continue }
                for key in keys {
                    guard let dict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any] else { continue }
                    let iface = (dict["InterfaceName"] as? String) ?? (dict["ConfirmedInterfaceName"] as? String)
                    guard iface == interfaceName else { continue }
                    if let sig = dict["NetworkSignature"] as? String, !sig.isEmpty, !isRedactedMAC(sig) {
                        return sig
                    }
                    if let routerIP = (dict["ARPResolvedIPAddress"] as? String) ?? (dict["Router"] as? String),
                       let mac = dict["ARPResolvedHardwareAddress"] as? String,
                       !routerIP.isEmpty, !mac.isEmpty, !isRedactedMAC(mac) {
                        return "\(family).Router=\(routerIP);\(family).RouterHardwareAddress=\(mac.lowercased())"
                    }
                }
            }
        }
        // Not the address of the access point instead: it is sent in the clear for everybody near, and a house can have several.
        return nil
    }

    /// macOS redacts link-layer addresses as `02:00:00:00:00:00` or `2:0:0:0:0:0` when withheld.
    private nonisolated static func isRedactedMAC(_ text: String) -> Bool {
        let lower = text.lowercased()
        return lower.contains("02:00:00:00:00:00") || lower.contains("=2:0:0:0:0:0") || lower == "2:0:0:0:0:0"
    }

    private func apply() {
        guard mayChange else { return }
        guard let next = trust.change(on: network, from: mode()) else { return }
        // Never log the name or hardware address of a network.
        Self.logger.notice("The network changed the mode to \(next.rawValue, privacy: .public)")
        change(next)
    }

    private func save() {
        let defaults = UserDefaults.standard
        defaults.set(trust.isOn, forKey: Key.isOn)
        defaults.set(trust.strictMode.rawValue, forKey: Key.strictMode)
        defaults.set(trust.trusted.sorted(), forKey: Key.trusted)
        let sortedRouters = trust.trustedRouters.sorted { $0.signature < $1.signature }
        defaults.set(try? JSONEncoder().encode(sortedRouters), forKey: Key.trustedRouters)
        defaults.set(trust.held.flatMap { try? JSONEncoder().encode($0) }, forKey: Key.held)
    }

    // MARK: - The name

    /// macOS asks the reader once. After a no, only System Settings can change it.
    func askForName() {
        if nameAccess == .denied {
            NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices")!)
        } else {
            // Only the permission. Ice never asks where the Mac is.
            location?.requestWhenInUseAuthorization()
        }
    }
}

extension NetworkProfileMonitor: CLLocationManagerDelegate {
    /// Also called once at the start. Core Location calls on the thread the manager was made on, which is the main one.
    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let access: NameAccess = switch manager.authorizationStatus {
        case .notDetermined: .notAsked
        case .restricted, .denied: .denied
        default: .allowed
        }
        MainActor.assumeIsolated {
            guard nameAccess != access else { return }
            nameAccess = access
            lookAgain()
        }
    }
}

extension NetworkProfileMonitor: CWEventDelegate {
    nonisolated func ssidDidChangeForWiFiInterface(withName interfaceName: String) {
        Task { @MainActor [weak self] in self?.lookAgain() }
    }
}

/// Watches macOS `SCDynamicStore` IPv4/IPv6 service keys for router changes without polling.
/// Protected by `store` being registered only on its single serial `DispatchQueue` and detached in `deinit`.
nonisolated private final class DynamicStoreWatch: @unchecked Sendable {
    private var store: SCDynamicStore?
    private let onChange: @Sendable () -> Void

    init?(queue: DispatchQueue, onChange: @escaping @Sendable () -> Void) {
        self.onChange = onChange
        var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        guard let store = SCDynamicStoreCreate(nil, "com.mihaicristian.ice.netprofile" as CFString, { _, _, info in
            guard let info else { return }
            Unmanaged<DynamicStoreWatch>.fromOpaque(info).takeUnretainedValue().onChange()
        }, &context) else { return nil }
        let patterns = ["State:/Network/Service/[^/]+/IPv4", "State:/Network/Service/[^/]+/IPv6"] as CFArray
        SCDynamicStoreSetNotificationKeys(store, nil, patterns)
        SCDynamicStoreSetDispatchQueue(store, queue)
        self.store = store
    }

    deinit {
        if let store {
            SCDynamicStoreSetNotificationKeys(store, nil, nil)
            SCDynamicStoreSetDispatchQueue(store, nil)
        }
    }
}
