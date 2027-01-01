import Foundation
import Testing
@testable import IceKit

@Suite("Setting Ice up")
struct SetupTests {
    typealias Facts = SetupStage.Facts

    @Test("Each answer from macOS leads to the next step")
    func theWayThrough() {
        var facts = Facts(isInApplications: false), stages: [SetupStage] = []
        func note() { stages.append(SetupStage(facts)) }
        note()
        facts.isInApplications = true; note()
        facts.extension = .asked; note()
        facts.extension = .needsApproval; note()
        facts.extension = .off; facts.filter = .asked; note()
        facts.filter = .on; note()
        facts.isConnected = true; note()
        facts.filterRuns = true; note()
        #expect(stages == [.move, .start, .turningOn, .approve, .allow, .connecting, .connecting, .done])
        // Nobody is ever sent back a stop on the way.
        let stops = stages.map { $0.next?.rawValue ?? 4 }
        #expect(stops == stops.sorted())
    }

    @Test("Whoever said no can be asked again without starting over")
    func refused() {
        #expect(SetupStage(Facts(filter: .refused)) == .refused)
        #expect(SetupStage(Facts(extension: .asked, filter: .refused)) == .allow)
    }

    @Test("A switch that was turned off later is what has to be turned on, not the filter")
    func turnedOffLater() {
        #expect(SetupStage(Facts(extension: .needsApproval, filter: .on)) == .approve)
        #expect(SetupStage(Facts(extension: .needsApproval, filter: .refused)) == .approve)
    }

    @Test("Ice says that the extension doesn’t answer only after it had time to")
    func late() {
        #expect(SetupStage(Facts(filter: .on)) == .connecting)
        #expect(SetupStage(Facts(filter: .on, isLate: true)) == .unreachable)
        #expect(SetupStage(Facts(filter: .off, isLate: true)) == .start)
        #expect(SetupStage(Facts(filter: .on, isConnected: true, filterRuns: true, isLate: true)) == .done)
    }

    @Test("An extension that answers without its filter sees nothing, so setup isn’t done")
    func answersWithoutFilter() {
        #expect(SetupStage(Facts(filter: .off, isConnected: true)) == .start)
        #expect(SetupStage(Facts(filter: .refused, isConnected: true)) == .refused)
    }

    @Test("A filter that is set up but doesn’t run isn’t watching, however late it is", arguments: [false, true])
    func setUpButNotRunning(isLate: Bool) {
        #expect(SetupStage(Facts(filter: .on, isConnected: true, isLate: isLate)) == .connecting)
        #expect(SetupStage(Facts(filter: .on, isConnected: true, filterRuns: false, isLate: isLate)) == .notFiltering)
        #expect(SetupStage.notFiltering.next == .watching)
        // Turned off is something else, and so is an extension that has gone.
        #expect(SetupStage(Facts(filter: .off, isConnected: true, filterRuns: false, isLate: isLate)) == .start)
        #expect(SetupStage(Facts(filter: .on, filterRuns: true, isLate: isLate)) != .done)
    }

    @Test("Trouble is told as it is", arguments: [(Facts.Extension.failed, SetupStage.failed), (.needsRestart, .restart)])
    func trouble(state: Facts.Extension, stage: SetupStage) {
        #expect(SetupStage(Facts(extension: state)) == stage)
        #expect(stage.next == .turnedOn)
    }
}

@Suite("Taking Ice off a Mac")
struct RemovalTests {
    @Test("The extension goes first and the files last, whoever is asked in between")
    func order() async {
        var taken: [RemovalStep] = []
        let kept = await RemovalStep.takeAll { taken.append($0); return .gone }
        #expect(kept == nil)
        #expect(taken == RemovalStep.allCases)
        #expect(taken.first == .extension && taken.last == .files)
    }

    @Test("What somebody says no to stays, with everything after it", arguments: RemovalStep.allCases)
    func refused(at refused: RemovalStep) async throws {
        var taken: [RemovalStep] = []
        let kept = try #require(await RemovalStep.takeAll { step in
            taken.append(step)
            return step == refused ? .kept(because: "no") : .gone
        })
        #expect(kept.step == refused && kept.reason == "no")
        #expect(taken.last == refused && taken.contains(.files) == (refused == .files))
        // The second try asks again, and gets to the end.
        #expect(await RemovalStep.takeAll { _ in .gone } == nil)
    }
}

@Suite("Networks that aren’t trusted")
struct NetworkTrustTests {
    private static let home = NetworkTrust.Network.wiFi(name: "Home"), cafe = NetworkTrust.Network.wiFi(name: "Café")
    private static let station = NetworkTrust.Network.wiFi(name: "Station")

    /// Goes from one network to the next, as the app does it.
    private struct Mac {
        var trust = NetworkTrust(isOn: true, trusted: ["Home"])
        var mode = FirewallMode.observeOnly

        @discardableResult
        mutating func join(_ network: NetworkTrust.Network) -> FirewallMode {
            if let next = trust.change(on: network, from: mode) { mode = next }
            return mode
        }
    }

    @Test("Stricter where nobody is trusted, and back to what it was", arguments: FirewallMode.allCases)
    func thereAndBack(own: FirewallMode) {
        var mac = Mac(mode: own)
        #expect(mac.join(Self.home) == own)
        #expect(mac.join(Self.cafe) == (own == .observeOnly ? .enforceRules : own))
        #expect(mac.join(Self.home) == own)
        #expect(mac.trust.held == nil)
    }

    @Test("A trusted network never turns off what the reader turned on")
    func trustedChangesNothing() {
        var mac = Mac(mode: .strictLockdown)
        for network in [Self.home, .cable, Self.home, .unknown, Self.home] { #expect(mac.join(network) == .strictLockdown) }
    }

    @Test("A stricter mode never becomes a looser one")
    func neverLooser() {
        var mac = Mac(mode: .strictLockdown)
        #expect(mac.join(Self.cafe) == .strictLockdown)
        mac = Mac(mode: .askOnUnknown)
        #expect(mac.join(Self.cafe) == .askOnUnknown)
    }

    @Test("What the reader chooses on such a network stands, there and after it")
    func ownChoice() {
        var mac = Mac()
        mac.join(Self.cafe)
        mac.mode = .strictLockdown
        #expect(mac.join(Self.cafe) == .strictLockdown)
        #expect(mac.join(Self.home) == .strictLockdown)

        mac = Mac()
        mac.join(Self.cafe)
        mac.mode = .observeOnly
        #expect(mac.join(Self.cafe) == .observeOnly)
        #expect(mac.join(Self.home) == .observeOnly)
        // The next one is another network.
        #expect(mac.join(Self.station) == .enforceRules)
    }

    @Test("Between two networks nothing gets looser")
    func between() {
        var mac = Mac()
        mac.join(Self.cafe)
        #expect(mac.join(.unknown) == .enforceRules)
        #expect(mac.join(Self.station) == .enforceRules)
        #expect(mac.join(.cable) == .observeOnly)
    }

    @Test("What is blocked on such a network stays blocked at home")
    func blockedThere() {
        var mac = Mac()
        mac.join(Self.cafe)
        mac.trust.modeElsewhere = .enforceRules
        #expect(mac.join(Self.home) == .enforceRules)
        // At home there is nothing to remember.
        mac.trust.modeElsewhere = .strictLockdown
        #expect(mac.trust.modeElsewhere == nil)
    }

    @Test("Ice can be quit on one network and opened on the next")
    func relaunch() throws {
        var mac = Mac()
        mac.join(Self.cafe)
        let saved = try JSONEncoder().encode(mac.trust.held)
        mac.trust = NetworkTrust(isOn: true, trusted: ["Home"], held: try JSONDecoder().decode(NetworkTrust.Held.self, from: saved))
        #expect(mac.join(Self.cafe) == .enforceRules)
        #expect(mac.join(Self.home) == .observeOnly)
    }

    @Test("A network without a name isn’t trusted, and one that says its name late is")
    func hiddenName() {
        var mac = Mac()
        #expect(mac.join(.wiFi(name: nil)) == .enforceRules)
        #expect(mac.join(Self.home) == .observeOnly)
    }

    @Test("Without a single trusted network, or turned off, nothing changes")
    func nothingToCompareWith() {
        var mac = Mac(trust: NetworkTrust(isOn: true))
        #expect(mac.join(Self.cafe) == .observeOnly)
        mac = Mac(trust: NetworkTrust(trusted: ["Home"]))
        #expect(mac.join(Self.cafe) == .observeOnly)
    }

    @Test("Settings that change on such a network take effect there")
    func settings() {
        var mac = Mac()
        mac.join(Self.cafe)
        mac.trust.strictMode = .strictLockdown
        #expect(mac.join(Self.cafe) == .strictLockdown)
        mac.trust.strictMode = .enforceRules
        #expect(mac.join(Self.cafe) == .enforceRules)
        mac.trust.trusted.insert("Café")
        #expect(mac.join(Self.cafe) == .observeOnly)
        mac.trust.trusted.remove("Café")
        #expect(mac.join(Self.cafe) == .enforceRules)
        mac.trust.isOn = false
        #expect(mac.join(Self.cafe) == .observeOnly)
        // Also while this Mac is offline.
        mac.trust.isOn = true
        mac.join(Self.cafe)
        mac.trust.isOn = false
        #expect(mac.join(.unknown) == .observeOnly)
    }

    @Test("A trusted Wi-Fi pinned to its router rejects an evil twin with the same name")
    func rejectsEvilTwinSameName() {
        let homeRouter = "IPv4.Router=192.168.0.1;IPv4.RouterHardwareAddress=00:00:5e:00:53:01"
        let evilRouter = "IPv4.Router=10.0.0.1;IPv4.RouterHardwareAddress=de:ad:be:ef:00:01"
        let realHome = NetworkTrust.Network.wiFi(name: "Home", signature: homeRouter)
        let evilHome = NetworkTrust.Network.wiFi(name: "Home", signature: evilRouter)
        let unverifiedHome = NetworkTrust.Network.wiFi(name: "Home", signature: nil)

        var mac = Mac(trust: NetworkTrust(isOn: true))
        mac.trust.trust(realHome)
        #expect(mac.trust.isTrusted(realHome))
        #expect(!mac.trust.isTrusted(evilHome))
        #expect(!mac.trust.isTrusted(unverifiedHome))

        #expect(mac.join(realHome) == .observeOnly)
        #expect(mac.join(evilHome) == .enforceRules)
        #expect(mac.join(unverifiedHome) == .enforceRules)
        #expect(mac.join(realHome) == .observeOnly)
    }

    @Test("Router-signature trust works even when macOS hides the Wi-Fi name without Location permission")
    func worksWithoutLocationPermission() {
        let homeRouter = "IPv4.Router=192.168.0.1;IPv4.RouterHardwareAddress=00:00:5e:00:53:01"
        let cafeRouter = "IPv4.Router=172.16.0.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff"
        let homeHidden = NetworkTrust.Network.wiFi(name: nil, signature: homeRouter)
        let cafeHidden = NetworkTrust.Network.wiFi(name: nil, signature: cafeRouter)

        var mac = Mac(trust: NetworkTrust(isOn: true))
        mac.trust.trust(homeHidden)
        #expect(mac.trust.hasTrustedNetworks)
        #expect(mac.join(homeHidden) == .observeOnly)
        #expect(mac.join(cafeHidden) == .enforceRules)
        #expect(mac.join(homeHidden) == .observeOnly)
        #expect(mac.trust.held == nil)
    }

    @Test("Late arrival of the Wi-Fi name on the same router keeps a manual mode choice")
    func lateNameArrivalSameRouter() {
        let homeRouter = "IPv4.Router=192.168.0.1;IPv4.RouterHardwareAddress=00:00:5e:00:53:01"
        let cafeRouter = "IPv4.Router=172.16.0.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff"

        var mac = Mac(trust: NetworkTrust(isOn: true))
        mac.trust.trust(.wiFi(name: "Home", signature: homeRouter))
        #expect(mac.join(.wiFi(name: nil, signature: cafeRouter)) == .enforceRules)
        // Reader explicitly chooses Observe Only on this untrusted café Wi-Fi.
        mac.mode = .observeOnly
        // Moments later macOS delivers the SSID for the exact same router.
        #expect(mac.join(.wiFi(name: "Café", signature: cafeRouter)) == .observeOnly)
    }

    @Test("Trusting a legacy SSID with a router signature upgrades it and older Held JSON decodes cleanly")
    func legacyUpgradeAndCodableCompatibility() throws {
        let homeRouter = "IPv4.Router=192.168.0.1;IPv4.RouterHardwareAddress=00:00:5e:00:53:01"
        let evilRouter = "IPv4.Router=10.0.0.1;IPv4.RouterHardwareAddress=de:ad:be:ef:00:01"

        var trust = NetworkTrust(isOn: true, trusted: ["Home"])
        // Legacy name-only entry works until pinned.
        #expect(trust.isTrusted(.wiFi(name: "Home", signature: homeRouter)))
        // Pinning to the real router removes the unpinned name entry so evil twins are now rejected.
        trust.trust(.wiFi(name: "Home", signature: homeRouter))
        #expect(!trust.trusted.contains("Home"))
        #expect(trust.isTrusted(.wiFi(name: "Home", signature: homeRouter)))
        #expect(!trust.isTrusted(.wiFi(name: "Home", signature: evilRouter)))

        // Untrusting removes the pinned router.
        trust.untrust(.wiFi(name: "Home", signature: homeRouter))
        #expect(!trust.isTrusted(.wiFi(name: "Home", signature: homeRouter)))

        // Router address extraction for UI display.
        #expect(NetworkTrust.routerAddress(from: homeRouter) == "192.168.0.1")
        #expect(NetworkTrust.routerAddress(from: "IPv6.Router=fe80::1;IPv6.RouterHardwareAddress=00:11:22:33:44:55") == "fe80::1")
        #expect(NetworkTrust.routerAddress(from: "WiFi.BSSID=00:11:22:33:44:55") == nil)

        // Legacy encoded Network without `signature` key decodes cleanly.
        let legacyJSON = Data(#"{"wiFi":{"name":"Home"}}"#.utf8)
        let decoded = try JSONDecoder().decode(NetworkTrust.Network.self, from: legacyJSON)
        #expect(decoded == .wiFi(name: "Home", signature: nil))
    }
}
