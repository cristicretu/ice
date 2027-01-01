import AppKit
import IceKit
import SwiftUI

struct SettingsWindow: View {
    @Bindable var store: IceStore

    var body: some View {
        TabView(selection: $store.settingsTab) {
            Tab("General", systemImage: "gearshape", value: SettingsTab.general) { GeneralSettings(store: store).softEdges() }
            Tab("Rules", systemImage: "hand.raised", value: SettingsTab.rules) { RuleSettings(store: store).softEdges() }
            Tab("Reading", systemImage: "lock.open", value: SettingsTab.reading) { ReadingSettings(store: store).softEdges() }
            Tab("Notices", systemImage: "bell", value: SettingsTab.notices) { NoticeSettings(store: store).softEdges() }
        }
        .settingRows()
        .frame(width: Theme.settings.width, height: Theme.settings.height)
    }
}

/// A name, and on the right what it is or what can be done about it.
///
/// macOS lays these rows out by their words. A button is taller, so it stood 6 points under the edge of its box and 10
/// beside it. Here the row is as tall as what is in it, and the distance is the same all around.
struct SettingRowStyle: LabeledContentStyle {
    /// What a grouped form puts around each row. A list in it has less, and needs to be told.
    static let inset: CGFloat = 10

    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.near) {
            configuration.label.frame(maxWidth: .infinity, alignment: .leading)
            configuration.content.multilineTextAlignment(.trailing)
        }
    }
}

/// One of a few, chosen from a menu.
struct Choice<Value: Hashable, Label: View>: View {
    let options: [Value]
    @Binding var selection: Value
    let words: (Value) -> String
    @ViewBuilder let label: Label

    var body: some View {
        LabeledContent {
            Picker(selection: $selection) {
                ForEach(options, id: \.self) { Text(words($0)).tag($0) }
            } label: {
                label
            }
            .labelsHidden()
            .boxed()
        } label: {
            label
        }
    }
}

/// A line to type in.
struct Entry: View {
    let title: String
    @Binding var text: String
    let example: String

    var body: some View {
        LabeledContent(title) {
            TextField(title, text: $text, prompt: Text(example).foregroundStyle(Theme.muted))
                .labelsHidden()
                .multilineTextAlignment(.leading)
                .frame(width: Theme.field)
                .boxed()
        }
    }
}

extension Choice where Label == Text {
    init(_ title: String, options: [Value], selection: Binding<Value>, words: @escaping (Value) -> String) {
        self.init(options: options, selection: selection, words: words) { Text(title) }
    }
}

extension View {
    /// Boxes of rows, each with the same space above its controls as beside them. A sheet doesn't take this over from the
    /// window under it, so it needs its own.
    func settingRows() -> some View { formStyle(.grouped).labeledContentStyle(SettingRowStyle()).buttonStyle(.bordered) }

    /// A menu or a field with the box and the edge of a button.
    ///
    /// In a grouped form macOS draws both without one: the round arrow of a menu ends 3.5 points before the buttons above
    /// and below, and nothing shows where a field is. No style changes that, but in a form of its own each has its box.
    func boxed() -> some View { Form { self }.formStyle(.columns).fixedSize() }

    /// A button at work: what turns stands in its place. The button keeps that place, or the row would be 4 points lower and
    /// everything below it would jump.
    func working(_ isWorking: Bool) -> some View {
        disabled(isWorking).opacity(isWorking ? 0 : 1).overlay(alignment: .trailing) { if isWorking { ProgressView().controlSize(.small) } }
    }
}

/// A setting whose name needs a sentence under it.
struct Explained: View {
    let title: String
    let detail: String
    /// The sentence fades in anew when this changes. Not for each new number in it.
    let state: String

    init(_ title: String, _ detail: String, state: String = "") {
        self.title = title
        self.detail = detail
        self.state = state
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.tight) {
            Text(title)
            Text(detail).font(Theme.small).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true).renewed(on: state)
        }
    }
}

/// A version, and what it brought.
private struct Brought: View {
    let title: String
    let points: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.tight) {
            Text(title)
            ForEach(points, id: \.self) {
                Text($0).font(Theme.small).foregroundStyle(Theme.muted).fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

private struct GeneralSettings: View {
    let store: IceStore
    @Environment(\.openWindow) private var openWindow
    @State private var asksToClear = false
    @State private var asksToRemove = false
    /// What was copied for an agent, for as long as this page is open.
    @State private var copied: AgentSetup?
    @State private var showsEarlier = false

    var body: some View {
        @Bindable var store = store
        @Bindable var network = store.networkProfileMonitor
        ScrollViewReader { page in
            Form {
                setup
                Section {
                    Toggle("Open Ice when you log in", isOn: Binding(
                        get: { store.systemIntegration.isLaunchAtLoginEnabled }, set: { store.systemIntegration.setLaunchAtLogin($0) }
                    ))
                    if let error = store.systemIntegration.launchAtLoginError { Text(error).foregroundStyle(Theme.danger) }
                    Toggle(isOn: $store.showsMenuBarRate) {
                        Explained("Speed in the menu bar", "How much goes through right now, beside the icon.")
                    }
                    Toggle(isOn: $store.isQUICSNIInspectionEnabled) {
                        Explained("Names in HTTP/3", "Reads the first packet of each HTTP/3 connection to learn where it goes.")
                    }
                }
                networks
                updates
                news
                Section("For other tools") {
                    LabeledContent {
                        let system = store.systemIntegration
                        if system.installedCLIPath != nil {
                            Button("Remove") { system.uninstallCLI() }.working(system.isWorkingCLI)
                        } else {
                            Button("Install") { system.installCLI() }.disabled(system.bundledCLIPath == nil).working(system.isWorkingCLI)
                        }
                    } label: {
                        Explained("ice-cli in Terminal", store.systemIntegration.installedCLIPath.map { "Installed at \($0)" } ?? "Ask Ice questions from the command line.")
                    }
                    if let problem = store.systemIntegration.cliProblem { Text(problem).foregroundStyle(Theme.danger) }
                    LabeledContent {
                        Menu("Copy setup") {
                            ForEach(AgentSetup.allCases, id: \.self) { agent in
                                Button(agent.name) {
                                    guard let tool = store.systemIntegration.bundledCLIPath else { return }
                                    NSPasteboard.copy(agent.text(for: tool))
                                    copied = agent
                                    AccessibilityNotification.Announcement(agent.place).post()
                                }
                            }
                        }
                        .boxed()
                        .disabled(store.systemIntegration.bundledCLIPath == nil)
                    } label: {
                        Explained(
                            "AI agents",
                            (copied?.place ?? "Lets yours ask Ice who talks to whom.") + " It can only read, and what it reads goes to whoever runs its model.",
                            state: copied?.rawValue ?? ""
                        )
                    }
                    Toggle(isOn: Binding(get: { store.isTelemetryExporterEnabled }, set: { store.setTelemetryExporterEnabled($0) })) {
                        Explained("Share numbers on this Mac", "Prometheus metrics at 127.0.0.1:\(String(store.telemetryExporterPort))/metrics and live connections at /events. Only this Mac can reach it.")
                    }
                    if let error = store.telemetryExporterError { Text(error).foregroundStyle(Theme.danger) }
                }
                Section {
                    LabeledContent {
                        Button("Let everything through") { store.activateEmergencyPassthrough() }
                    } label: {
                        Explained("If something can’t get online", "Turns off blocking, reading and recording at once.")
                    }
                    LabeledContent {
                        Button("Clear…") { asksToClear = true }
                    } label: {
                        Explained("Recorded connections", "Rules and settings stay.")
                    }
                }
                Section {
                    LabeledContent {
                        HStack(spacing: Theme.near) {
                            Button("Open an issue") { Feedback.openIssue() }
                            Button("Write an email") { Feedback.writeEmail() }
                        }
                    } label: {
                        Explained("Feedback", "Issues on GitHub are public. Your versions of Ice and macOS are filled in.")
                    }
                }
                // macOS lets go of an extension only for an app in the Applications folder.
                if store.extensionCoordinator.isRunningFromApplications {
                    Section {
                        LabeledContent {
                            Button("Remove…") { asksToRemove = true }.working(store.removal.isUnderWay)
                        } label: {
                            // What went wrong stands beside the button. A row below it would be out of sight.
                            Explained(
                                "Remove Ice", store.removal.problem ?? "The extension and the certificate go too. Dragging Ice to the Trash leaves both behind.",
                                state: store.removal.problem ?? ""
                            )
                        }
                    }
                }
            }
            .onChange(of: store.isAskedForNews, initial: true) {
                guard store.isAskedForNews else { return }
                store.isAskedForNews = false
                // At the top, its heading would be under the tabs.
                page.scrollTo(Self.newsPlace, anchor: .center)
            }
        }
        .settles(on: parts)
        .onAppear { store.networkProfileMonitor.follow() }
        .confirmationDialog("Clear every recorded connection?", isPresented: $asksToClear) {
            Button("Clear", role: .destructive) { store.clearFlows() }
        } message: {
            Text("This can’t be undone.")
        }
        .confirmationDialog("Remove Ice from this Mac?", isPresented: $asksToRemove) {
            Button("Remove", role: .destructive) { store.removal.begin() }
        } message: {
            Text("Nothing is watched or blocked after that. Your rules and the record go to the Trash with Ice. macOS asks for your password, maybe more than once.")
        }
    }

    /// Everything that decides which rows there are.
    private var parts: [String?] {
        let system = store.systemIntegration, network = store.networkProfileMonitor
        let update = store.updateManager
        return [
            system.launchAtLoginError, system.cliProblem, system.installedCLIPath, store.telemetryExporterError,
            network.name, network.signature, "\(network.isOn) \(network.hidesName) \(network.canTrustThis) \(system.isWorkingCLI) \(store.setup.isUnfinished)",
            // Not the state itself: how far a download is changes a hundred times.
            updateWords, "\(update.checksAutomatically) \(showsEarlier)"
        ]
    }

    private var updates: some View {
        @Bindable var update = store.updateManager
        return Section("Updates") {
            LabeledContent {
                switch update.state {
                case .downloading(_, let progress):
                    ZStack(alignment: .trailing) {
                        // The row stands on its line and has its height, as in `working`. The first of two lines counts.
                        Button("Check now") {}.hidden()
                        HStack(spacing: Theme.near) {
                            ProgressView(value: progress).frame(width: Theme.cell)
                            // Room for the longest from the start, or the bar would move with every new digit.
                            Text("100%").hidden().overlay(alignment: .trailing) { Text("\(Int((progress * 100).rounded()))%") }
                                .foregroundStyle(Theme.muted).monospacedDigit()
                        }
                        .alignmentGuide(.firstTextBaseline) { $0[.bottom] }
                    }
                case .available(let release):
                    Button("Download") { update.download(release) }
                case .readyToInstall:
                    Button("Install and relaunch") { update.installAndRelaunch() }
                case .idle, .upToDate, .unsupportedOS, .failed:
                    Button("Check now") { update.checkNow() }
                case .checking:
                    Button("Check now") {}.working(true)
                case .installing:
                    Button("Install and relaunch") {}.working(true)
                }
            } label: {
                Explained("Ice \(update.currentVersion) (\(String(update.currentBuild)))", updateWords, state: updateWords)
            }
            // From the offer to the restart, so that nothing below it jumps on the way.
            if let offered = update.offered, !offered.points.isEmpty { Brought(title: "New in Ice \(offered.version)", points: offered.points) }
            Toggle(isOn: $update.checksAutomatically) {
                Explained("Check for updates automatically", "Looks once a day for a newer version of Ice. Nothing about your traffic is sent.")
            }
        }
    }

    /// What this Ice brought, and those before it for whoever asks.
    @ViewBuilder private var news: some View {
        let all = Self.news
        if let newest = all.first {
            Section("What’s new") {
                Brought(title: "Ice \(newest.version)", points: newest.points).id(Self.newsPlace)
                if all.count > 1 {
                    LabeledContent("Earlier versions") {
                        Button(showsEarlier ? "Hide" : "Show") { showsEarlier.toggle() }
                    }
                }
                if showsEarlier {
                    ForEach(all.dropFirst()) { Brought(title: "Ice \($0.version)", points: $0.points) }
                }
            }
        }
    }

    private static let newsPlace = "news"

    /// Read once, when somebody opens this page.
    private static let news = Bundle.main.url(forResource: "CHANGELOG", withExtension: "md")
        .flatMap { try? String(contentsOf: $0, encoding: .utf8) }.map(ReleaseNotes.read) ?? []

    private var updateWords: String {
        let update = store.updateManager
        return switch update.state {
        case .idle:
            update.lastCheckedAt.map { "Last checked \(PlainWords.start($0))." } ?? (update.checksAutomatically ? "Not checked yet." : "Ice only checks when you ask.")
        case .checking:
            "Checking for a newer version…"
        case .upToDate:
            "You have the latest version."
        case .available(let release):
            "Ice \(release.version) is available. Installing replaces the extension, which closes open connections."
        case .downloading(let release, _):
            "Downloading Ice \(release.version) and checking it. Installing replaces the extension, which closes open connections."
        case .readyToInstall(let release, _):
            "Ice \(release.version) is checked and ready. Installing replaces the extension, which closes open connections."
        case .installing(let release):
            "Installing Ice \(release.version). It opens again by itself, and open connections are closed once."
        case .unsupportedOS(let release):
            "Ice \(release.version) is out, but it needs macOS \(release.minimumOS) or later."
        case .failed(let reason):
            reason
        }
    }

    private var networks: some View {
        @Bindable var network = store.networkProfileMonitor
        return Section("Networks") {
            LabeledContent("Now on") { Text(networkWords).foregroundStyle(Theme.muted) }
            if network.canTrustThis {
                Toggle(isOn: $network.trustsThis) {
                    let title = network.name.map { "Trust \($0)" } ?? "Trust this Wi-Fi"
                    if network.isRouterVerified {
                        Explained(title, "Recognized by its router, so another Wi-Fi with the same name isn’t trusted.")
                    } else {
                        Text(title)
                    }
                }
            }
            if network.hidesName {
                LabeledContent {
                    Button(network.nameAccess == .denied ? "Open System Settings" : "Allow…") { network.askForName() }
                } label: {
                    let detail = if network.isRouterVerified {
                        network.nameAccess == .denied
                            ? "Ice still recognizes this router without its name. Turn on Location in System Settings only if you want to see the Wi-Fi name."
                            : "Ice still recognizes this router without its name. Allow location only if you want to see the Wi-Fi name."
                    } else {
                        network.nameAccess == .denied
                            ? "Location is turned off for Ice in System Settings, and the name comes with it. Ice never looks up where you are."
                            : "It tells the name only to apps that may use your location. Ice never looks up where you are."
                    }
                    Explained("macOS hides the name of this Wi-Fi", detail, state: "\(network.nameAccess) \(network.isRouterVerified)")
                }
            }
            Toggle(isOn: $network.isOn) { Explained("Be stricter on Wi-Fi I don’t trust", strictness, state: strictness) }
            if network.isOn {
                Choice("Mode on those networks", options: FirewallMode.allCases, selection: $network.strictMode, words: \.words)
            }
        }
    }

    private var networkWords: String {
        let network = store.networkProfileMonitor
        return switch network.network {
        case .wiFi(let name, _): name ?? network.routerLabel.map { "Wi-Fi (\($0))" } ?? "Wi-Fi"
        case .cable: "Ethernet"
        case .unknown: network.isOnline ? "Another kind of network" : "Not online"
        }
    }

    private var strictness: String {
        let network = store.networkProfileMonitor
        if let mode = network.modeAfter { return "On right now. The mode goes back to “\(mode.words)” when you leave this network." }
        if network.isOn, !network.trustsAny { return "Nothing changes until you trust a network, at home for example." }
        return "Changes the mode under Rules when you join one, and back when you leave."
    }

    @ViewBuilder private var setup: some View {
        let coordinator = store.extensionCoordinator
        Section {
            if !store.setup.isUnfinished {
                let runtime = coordinator.runtimeStatus
                LabeledContent {
                    Text("On").foregroundStyle(Theme.muted)
                } label: {
                    Explained(
                        "Seeing every connection",
                        runtime.extensionMemoryMB > 0
                            ? "Using \(Int(runtime.extensionMemoryMB.rounded())) MB, following \(PlainWords.count(runtime.activeFlowCount, "connection")). Keeps recording while Ice is closed."
                            : "Keeps recording while Ice is closed."
                    )
                }
            } else {
                LabeledContent {
                    Button("Finish setup") {
                        store.setup.show()
                        openWindow(id: IceStore.mainWindow)
                    }
                } label: {
                    if store.setup.stage == .notFiltering {
                        Explained("macOS doesn’t start Ice’s filter", "Until it does, Ice misses connections and can’t block them.")
                    } else {
                        Explained("Ice’s extension isn’t on", "Until it is, Ice only sees which connections are open. With it, Ice sees every one from its first packet.")
                    }
                }
            }
        }
    }
}

private struct ReadingSettings: View {
    let store: IceStore
    @State private var newDomain = ""
    @State private var newPort = ""
    @State private var showsCertificate = false

    var body: some View {
        @Bindable var store = store
        let ca = store.caManager, coordinator = store.extensionCoordinator
        Form {
            Section {
                Toggle(isOn: $store.isDeepInspectEnabled) {
                    Explained("Read encrypted connections", coordinator.readingProblem ?? "Only for what is listed here, only on this Mac. Turn it on for an app from any of its connections.")
                }
                Toggle(isOn: $store.isHTTP3FallbackEnabled) {
                    Explained("Read HTTP/3 as HTTP/2", "Ice can’t read HTTP/3. With this, what is listed here uses HTTP/2 instead. Everything else goes on as it is.")
                }
                certificate
                if let error = ca.lastError ?? coordinator.certificateProblem { Text(error).foregroundStyle(Theme.danger).textSelection(.enabled) }
            }
            Section("Ice reads") {
                let policy = store.deepInspectPolicy
                ForEach(policy.inspectedBundleIDs.sorted(), id: \.self) { id in row(appName(id)) { store.stopReading(bundleID: id) } }
                ForEach(policy.inspectedExecutablePaths.sorted(), id: \.self) { path in
                    row(URL(fileURLWithPath: path).lastPathComponent) { store.stopReading(path: path) }
                }
                ForEach(policy.inspectedDomains.sorted(), id: \.self) { domain in row(domain) { store.toggleDeepInspect(forDomain: domain) } }
                if policy.inspectedBundleIDs.isEmpty, policy.inspectedExecutablePaths.isEmpty, policy.inspectedDomains.isEmpty {
                    Text("Nothing").foregroundStyle(Theme.muted)
                }
            }
            Section {
                let ports = store.deepInspectPolicy.effectiveInspectedPorts
                HStack(spacing: Theme.near) {
                    Entry(title: "Add a port", text: $newPort, example: "9443").onSubmit(addPort)
                    Button("Add", action: addPort).disabled(parsedPort == nil || ports.contains(parsedPort ?? 0))
                }
                ForEach(ports, id: \.self) { port in
                    LabeledContent {
                        Button("Remove") { store.removeInspectedPort(port) }
                            .disabled(ports.count <= 1)
                    } label: {
                        Text(verbatim: String(port))
                    }
                }
            } header: {
                Text("Ports Ice reads")
            } footer: {
                HStack(spacing: Theme.near) {
                    Text("Ice reads only connections to these ports, and only for what is listed above.").foregroundStyle(Theme.muted)
                    Spacer()
                    if store.deepInspectPolicy.effectiveInspectedPorts != DeepInspectPolicy.defaultInspectedPorts {
                        Button("Restore the original list") { store.resetDefaultInspectedPorts() }
                    }
                }
            }
            Section {
                HStack(spacing: Theme.near) {
                    Entry(title: "Add a site", text: $newDomain, example: "bank.example.com").onSubmit(add)
                    Button("Add", action: add).disabled(trimmed.isEmpty)
                }
                ForEach(store.deepInspectPolicy.bypassedDomains.sorted(), id: \.self) { domain in row(domain) { store.toggleBypass(forDomain: domain) } }
            } header: {
                Text("Ice never reads")
            } footer: {
                HStack(spacing: Theme.near) {
                    Text("These check the certificate themselves and would stop working, or are nobody’s business.").foregroundStyle(Theme.muted)
                    Spacer()
                    Button("Restore the original list") { store.resetDefaultBypassedDomains() }
                }
            }
        }
        .onAppear { ca.loadIfMissing() }
        .settles(on: [
            store.deepInspectPolicy.inspectedBundleIDs, store.deepInspectPolicy.inspectedExecutablePaths,
            store.deepInspectPolicy.inspectedDomains, store.deepInspectPolicy.bypassedDomains,
            Set(store.deepInspectPolicy.effectiveInspectedPorts.map(String.init)),
            [ca.lastError ?? "", coordinator.readingProblem ?? "", coordinator.certificateProblem ?? "", "\(showsCertificate) \(ca.isInstallingTrust) \(ca.isTrustedBySystem) \(store.isHTTP3FallbackEnabled)"]
        ])
    }

    @ViewBuilder private var certificate: some View {
        let ca = store.caManager
        LabeledContent {
            if ca.isTrustedBySystem, !ca.isInstallingTrust {
                Text("Trusted").foregroundStyle(Theme.muted)
            } else {
                Button("Trust…") { ca.trustOnThisMac { store.syncCAToExtension() } }.working(ca.isInstallingTrust)
            }
        } label: {
            let trustedWords = ca.isKeyInKeychain
                ? "Made on this Mac, with its key kept in your Keychain."
                : "Made on this Mac and never leaves it."
            Explained("Certificate", ca.isTrustedBySystem ? trustedWords : "Reading needs a certificate that this Mac trusts. It is made here and never leaves.")
        }
        LabeledContent("Certificate details") {
            Button(showsCertificate ? "Hide" : "Show") { showsCertificate.toggle() }
        }
        if showsCertificate {
            Text(ca.fingerprint).font(Theme.code).textSelection(.enabled)
            HStack(spacing: Theme.near) {
                Button("Save as PEM…") { ca.exportRootCAPEM() }
                CopyButton(title: "Copy the Terminal command") { ca.trustTerminalCommand() }
                Button("Check again") {
                    ca.loadIfMissing()
                    ca.refreshTrustStatus()
                    store.syncCAToExtension()
                }
            }
        }
    }

    private func row(_ name: String, remove: @escaping () -> Void) -> some View {
        LabeledContent(name) { Button("Remove", action: remove) }
    }

    private func appName(_ bundleID: String) -> String {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID)?.deletingPathExtension().lastPathComponent ?? bundleID
    }

    private var trimmed: String { newDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
    private var parsedPort: UInt16? {
        guard let port = UInt16(newPort.trimmingCharacters(in: .whitespacesAndNewlines)), port > 0 else { return nil }
        return port
    }

    private func add() {
        guard !trimmed.isEmpty else { return }
        if !store.deepInspectPolicy.bypassedDomains.contains(trimmed) { store.toggleBypass(forDomain: trimmed) }
        newDomain = ""
    }

    private func addPort() {
        guard let port = parsedPort else { return }
        store.addInspectedPort(port)
        newPort = ""
    }
}

/// What Ice points out, and what it no longer does.
private struct NoticeSettings: View {
    let store: IceStore

    var body: some View {
        @Bindable var store = store
        @Bindable var notifications = store.notificationManager
        Form {
            Section {
                Choice(options: NoticeLevel.allCases, selection: $notifications.level, words: \.words) {
                    Explained("Notify me about", notifications.level.meaning, state: notifications.level.words)
                }
                if notifications.isDenied, notifications.level != .nothing {
                    LabeledContent {
                        Button("Open System Settings") { NSWorkspace.shared.open(Self.systemSettings) }
                    } label: {
                        Explained("macOS doesn’t show them", "Notifications from Ice are turned off in System Settings.")
                    }
                    .transition(.appear)
                }
                Toggle(isOn: $store.isVPNBypassAlertEnabled) {
                    Explained("Traffic outside your VPN", "Points out what goes around the VPN while it is on.")
                }
            }
            Section {
                if store.alertMuteRules.isEmpty { Text("Nothing").foregroundStyle(Theme.muted) }
                ForEach(store.alertMuteRules) { rule in
                    LabeledContent {
                        Button("Point it out again") { store.removeMuteRule(id: rule.id) }
                    } label: {
                        Explained(rule.appDisplayName, PlainWords.reason(rule.anomalyKind))
                    }
                }
            } header: {
                Text("You said these are fine")
            } footer: {
                if store.alertMuteRules.count > 1 {
                    HStack {
                        Spacer()
                        Button("Point out everything again") { store.clearAllMuteRules() }
                    }
                }
            }
            Section("Files Ice watches for changes") {
                if store.trustedBinaryPins.isEmpty { Text("None. Choose “Watch this file” where a connection started.").foregroundStyle(Theme.muted) }
                ForEach(store.trustedBinaryPins.values.sorted { $0.displayName < $1.displayName }, id: \.executablePath) { pin in
                    LabeledContent {
                        Button("Stop") { store.toggleBinaryPin(executablePath: pin.executablePath, displayName: pin.displayName, sha256: nil) }
                    } label: {
                        Explained(pin.displayName, pin.executablePath)
                    }
                }
            }
            Section {
                LabeledContent {
                    Button("This is normal") { store.learnCurrentTrafficAsBaseline() }
                } label: {
                    Explained("Everything seen so far", "Ice stops marking these places as first visits.")
                }
            }
        }
        .settles(on: [store.alertMuteRules.count, store.trustedBinaryPins.count, notifications.isDenied ? 1 : 0])
        .task { await notifications.checkPermission() }
    }

    private static let systemSettings = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(Bundle.main.bundleIdentifier ?? "")")!
}

extension NoticeLevel {
    var words: String {
        switch self {
        case .everything: "Everything to look at"
        case .serious: "Only serious things"
        case .nothing: "Nothing"
        }
    }

    var meaning: String {
        switch self {
        case .everything: "Whatever puts the exclamation mark in the menu bar. The same about one app at most once a week, serious things once a day."
        case .serious: "A harmful site, a swapped program, a secret leaving this Mac. The same about one app at most once a day."
        case .nothing: "Only the exclamation mark in the menu bar tells you."
        }
    }
}
