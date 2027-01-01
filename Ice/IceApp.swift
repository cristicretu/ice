import IceKit
import SwiftUI
import UniformTypeIdentifiers

@main
struct IceApp: App {
    @NSApplicationDelegateAdaptor private var launch: Launch
    private var store: IceStore { launch.store }

    var body: some Scene {
        Window(Self.name, id: IceStore.mainWindow) {
            ExplorerView(store: store)
                .frame(minWidth: Theme.smallestWindow.width, minHeight: Theme.smallestWindow.height)
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(Theme.window)
        .commands { MainCommands(store: store) }

        Window("Packets", id: "packets") {
            PacketsWindow(sniffer: store.snifferStore)
                .frame(minWidth: Theme.smallestWindow.width, minHeight: Theme.smallestWindow.height)
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(Theme.window)
        .defaultLaunchBehavior(.suppressed)
        .restorationBehavior(.disabled)
        .keyboardShortcut("0", modifiers: .command)

        Settings { SettingsWindow(store: store) }

        MenuBarExtra {
            MenuBarView(store: store)
        } label: {
            MenuBarLabel(store: store)
        }
        .menuBarExtraStyle(.window)
    }

    static let name = IceSharedContainer.isDevCopy ? "Ice Dev" : "Ice"
}

/// Ice begins to work when it is launched, not when a window opens: after a login, or when it was quit with its window
/// closed, there may be none for days.
private final class Launch: NSObject, NSApplicationDelegate {
    let store = IceStore()

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Whoever opened Ice on its disk image drags it to Applications and opens it there, while the first one still
        // runs: macOS takes the two for different apps. They would share one record and sit in the menu bar twice, so
        // the one opened last goes on alone.
        for other in NSRunningApplication.runningApplications(withBundleIdentifier: Bundle.main.bundleIdentifier ?? "") where other != .current {
            other.terminate()
        }
        store.start()
    }
}

/// Always there while Ice runs, so this is also where a clicked notification finds its window.
private struct MenuBarLabel: View {
    let store: IceStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Image(nsImage: MenuBarMark.image(isWorthALook: store.hasSomethingToLookAt, rate: store.showsMenuBarRate ? store.menuBarRate : nil))
        .accessibilityLabel(store.hasSomethingToLookAt ? "Ice, something to look at" : "Ice")
        .task {
            store.notificationManager.onOpen = { click in
                openWindow(id: IceStore.mainWindow)
                store.explorer.look(at: click.flowID, kind: click.kind, since: click.since)
            }
        }
    }
}

private struct MainCommands: Commands {
    let store: IceStore
    @Environment(\.openSettings) private var openSettings

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            Button("Check for updates…") {
                store.settingsTab = .general
                openSettings()
                store.updateManager.checkNow()
            }
        }
        CommandGroup(replacing: .newItem) {}
        CommandGroup(replacing: .importExport) {
            Menu("Export") {
                Button("What’s shown, as JSON…") { export("connections.json", .json) { try? ForensicExporter.exportFlowsJSON($0) } }
                Button("What’s shown, as CSV…") { export("connections.csv", .commaSeparatedText) { ForensicExporter.exportFlowsCSV($0) } }
                Button("A report of what Ice noticed…") { export("report.md", .plainText) { Data(ForensicExporter.exportAlertsMarkdown($0).utf8) } }
            }
        }
        CommandGroup(after: .toolbar) {
            Button("Back") { store.explorer.back(hurried: true) }
                .keyboardShortcut("[", modifiers: .command)
            Button("All apps") { store.explorer.goHome(filter: .all) }
                .keyboardShortcut("1", modifiers: .command)
            Button("To look at") { store.explorer.goHome(filter: .flagged) }
                .keyboardShortcut("2", modifiers: .command)
            Button("New") { store.explorer.goHome(filter: .new) }
                .keyboardShortcut("3", modifiers: .command)
            Divider()
            Button(store.isCapturePaused ? "Resume" : "Pause") { store.isCapturePaused.toggle() }
                .keyboardShortcut("p", modifiers: [.command, .shift])
            Divider()
        }
        CommandGroup(replacing: .help) {
            Button("What’s new in Ice") {
                store.settingsTab = .general
                store.isAskedForNews = true
                openSettings()
            }
            Button("Send feedback on GitHub") { Feedback.openIssue() }
            Button("Send feedback by email") { Feedback.writeEmail() }
        }
        #if ICE_DEV
        CommandMenu("Dev") {
            Button(DemoTraffic.isOn ? "Use this Mac’s traffic after relaunch" : "Use made-up traffic after relaunch") { DemoTraffic.isOn.toggle() }
            // `-demo-capture <file>` names it.
            if let file = UserDefaults.standard.string(forKey: "demo-capture") {
                Button("Open the made-up capture") { store.snifferStore.importPCAP(from: URL(filePath: file)) }
            }
        }
        #endif
    }

    private func export(_ name: String, _ type: UTType, _ encode: @escaping ([NetworkFlow]) -> Data?) {
        let flows = store.explorer.shownFlows
        guard !flows.isEmpty else { return store.explorer.say("There are no single connections here to save.") }
        Task {
            guard let data = encode(await store.withContents(flows)) else { return }
            IceFileExporter.save(data: data, defaultFilename: name, allowedTypes: [type])
        }
    }
}
