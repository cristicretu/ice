import IceKit
import SwiftUI

/// The window. One gesture runs through it: click a line, it travels to the top, and what is inside appears below.
struct ExplorerView: View {
    let store: IceStore
    @FocusState private var isSearchFocused: Bool
    @State private var hasArrived = false

    /// Where every page's heading begins.
    static let headTop: CGFloat = 54
    /// A title that isn't centred in the heading's height starts a little lower, so it stands where the others do.
    static let titleTop = headTop + (Theme.heading - LineGeometry.titleLine) / 2
    static let listTop: CGFloat = 112
    static let footerHeight: CGFloat = 64

    private var explorer: Explorer { store.explorer }

    var body: some View {
        GeometryReader { proxy in
            let width = max(480, proxy.size.width - 2 * Theme.margin)
            ZStack(alignment: .topLeading) {
                Theme.page
                if store.setup.isShown {
                    SetupPage(store: store, width: width).transition(.appear(Theme.enterAfter))
                } else if store.setup.isDecided {
                    pages(width: width).transition(.appear)
                }
            }
            .animation(Theme.enter, value: store.setup.isShown)
            .overlay(alignment: .bottom) { QuestionCard(store: store) }
        }
        .coordinateSpace(.named("window"))
        .ignoresSafeArea()
        .background(KeyCatcher(handle: handle))
        .task { explorer.loadHistory() }
    }

    private func pages(width: CGFloat) -> some View {
        ZStack(alignment: .topLeading) {
            LineList(store: store, level: 0, width: width)
            HomeHeader(store: store, explorer: explorer, isFocused: $isSearchFocused)
                .opacity(explorer.depth == 0 ? 1 : 0)
                .animation(explorer.depth == 0 ? Theme.enterAfter : Theme.fast, value: explorer.depth == 0)
                .allowsHitTesting(explorer.depth == 0)
                .accessibilityHidden(explorer.depth > 0)
            ForEach(explorer.drawn) { drawn in
                let page = drawn.page
                Group {
                    switch page.kind {
                    case .scope(let scope): ScopePage(store: store, page: page, scope: scope, index: drawn.index, width: width, kept: drawn.kept)
                    case .trace: TracePage(store: store, page: page, index: drawn.index, width: width, kept: drawn.kept)
                    }
                }
                .onAppear { explorer.arrive(page) }
            }
            BackButton(isShown: explorer.depth > 0) { explorer.back() }
            NoticeBar(store: store)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomLeading)
        }
        .onChange(of: explorer.depth) { _, depth in isSearchFocused = depth == 0 }
        // After the setup page the list fades in, and a field that can't be seen at all doesn't take the focus. So this waits
        // for the moment after.
        .onAppear { hasArrived = true }
        .onDisappear { hasArrived = false }
        .onChange(of: hasArrived) { if hasArrived { isSearchFocused = explorer.depth == 0 } }
    }

    private func handle(_ key: KeyCatcher.Key) -> Bool {
        // There, Return is its button.
        guard !store.setup.isShown else { return false }
        switch key {
        case .back:
            withAnimation(Theme.fast) { explorer.back(hurried: true) }
            return true
        case .open:
            guard !explorer.isAtTrace else { return false }
            explorer.openSelection()
            return true
        case .up, .down:
            let delta = key == .up ? -1 : 1
            if !explorer.isAtTrace { explorer.moveSelection(delta) }
            else if explorer.packetNumber != nil { stepPacket(delta) }
            else { explorer.stepConnection(delta) }
            return true
        case .left, .right:
            // In the list these belong to the search field.
            guard explorer.isAtTrace else { return false }
            withAnimation(Theme.fast) { explorer.stepStop(key == .left ? -1 : 1) }
            return true
        }
    }

    private func stepPacket(_ delta: Int) {
        let rows = store.snifferStore.rows
        guard let index = rows.firstIndex(where: { $0.number == explorer.packetNumber }), rows.indices.contains(index + delta) else { return }
        explorer.open(packet: rows[index + delta].number)
    }
}
