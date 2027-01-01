import IceKit
import SwiftUI

/// One quiet line at the bottom: what just happened, or the one thing about Ice itself that matters now.
struct NoticeBar: View {
    let store: IceStore
    @Environment(\.openSettings) private var openSettings

    private var explorer: Explorer { store.explorer }

    var body: some View {
        ZStack(alignment: .bottomLeading) {
            if explorer.depth == 0, let standing {
                HStack(spacing: Theme.near) {
                    Text(standing.text).foregroundStyle(Theme.muted)
                    Button(standing.action, action: standing.run).buttonStyle(.quiet)
                }
                .font(Theme.body)
                .frame(height: ExplorerView.footerHeight)
                .transition(.opacity)
            }
            if let receipt = explorer.receipt {
                HStack(spacing: Theme.apart) {
                    Text(receipt.text).foregroundStyle(Theme.text)
                    if receipt.undo != nil { Button("Undo") { explorer.undoReceipt() }.buttonStyle(.text) }
                }
                .font(Theme.body)
                .padding(.horizontal, Theme.near)
                .frame(height: Theme.control + 2 * Theme.tight)
                .background(Theme.raised, in: .rect(cornerRadius: Theme.corner, style: .continuous))
                .offset(y: -ExplorerView.footerHeight)
                .id(receipt.id)
                .transition(.opacity)
                .onAppear { AccessibilityNotification.Announcement(receipt.text).post() }
            }
        }
        .padding(.horizontal, Theme.margin)
        .animation(Theme.enter, value: explorer.receipt?.id)
        .animation(Theme.enter, value: standing?.text)
    }

    private struct Standing {
        let text: String
        let action: String
        let run: () -> Void
    }

    private var standing: Standing? {
        // A question for the reader comes first.
        guard store.pendingPrompts.isEmpty else { return nil }
        if store.isCapturePaused {
            return Standing(text: "Ice is paused. Nothing new is being recorded.", action: "Resume") { store.isCapturePaused = false }
        }
        if store.firewallMode == .strictLockdown {
            return Standing(text: "Lockdown is on. Only what your rules allow gets through.", action: "Change") { store.settingsTab = .rules; openSettings() }
        }
        if store.setup.isUnfinished, store.setup.stage == .notFiltering {
            return Standing(text: "macOS doesn’t start Ice’s filter, so Ice misses connections and can’t block them.", action: "Try again") {
                store.setup.show()
                store.setup.turnOn()
            }
        }
        if store.setup.isUnfinished {
            return Standing(text: "Ice sees open connections, but not lookups or encryption yet.", action: "Finish setup") { store.setup.show() }
        }
        return nil
    }
}

/// An app wants out and no rule covers it. If nobody answers, it goes through when the line runs out.
struct QuestionCard: View {
    let store: IceStore

    var body: some View {
        ZStack {
            if let prompt = store.pendingPrompts.first {
                Question(prompt: prompt, waiting: store.pendingPrompts.count - 1) { allow, remember in
                    withAnimation(Theme.enter) { store.resolvePrompt(prompt, allow: allow, rememberRule: remember) }
                }
                .id(prompt.id)
                .transition(.opacity.combined(with: .offset(y: store.explorer.reducesMotion ? 0 : Theme.near)))
            }
        }
        .padding(.bottom, store.explorer.depth == 0 ? Theme.apart : ExplorerView.footerHeight + Theme.near)
        .animation(Theme.enter, value: store.pendingPrompts.first?.id)
    }
}

private struct Question: View {
    let prompt: PendingConnectionPrompt
    let waiting: Int
    let answer: (_ allow: Bool, _ remember: Bool) -> Void
    @State private var left: CGFloat = 1

    var body: some View {
        let app = AppParty.of(prompt.process)
        VStack(alignment: .leading, spacing: Theme.near) {
            HStack(spacing: Theme.near) {
                AppMark(app: app)
                VStack(alignment: .leading, spacing: Theme.tight) {
                    Text("\(app.name) wants to reach \(PlainWords.host(prompt.displayDestination))")
                        .font(Theme.name)
                        .foregroundStyle(Theme.text)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(waiting > 0 ? "\(detail) \(waiting) more waiting." : detail)
                        .font(Theme.small)
                        .foregroundStyle(Theme.muted)
                }
            }
            Rectangle().fill(Theme.faint).frame(height: LineGeometry.thickness)
                .scaleEffect(x: left, anchor: .leading)
                .accessibilityHidden(true)
            HStack(spacing: Theme.near) {
                Button("Always block") { answer(false, true) }
                Spacer()
                Button("Allow once") { answer(true, false) }
                Button("Always allow") { answer(true, true) }.buttonStyle(.strong)
            }
            .buttonStyle(.quiet)
        }
        .padding(Theme.apart)
        .frame(width: Theme.question)
        // The shadow belongs to the shape. On the whole card it would fall under every button too.
        .background { RoundedRectangle(cornerRadius: Theme.panelCorner, style: .continuous).fill(Theme.page).floating() }
        .overlay { RoundedRectangle(cornerRadius: Theme.panelCorner, style: .continuous).strokeBorder(Theme.raised) }
        .accessibilityElement(children: .contain)
        .onAppear {
            let remaining = max(0, prompt.expiresAt.timeIntervalSinceNow)
            left = min(1, remaining / max(1, prompt.expiresAt.timeIntervalSince(prompt.createdAt)))
            withAnimation(.linear(duration: remaining)) { left = 0 }
            AccessibilityNotification.Announcement("\(app.name) wants to reach \(prompt.displayDestination)").post()
        }
    }

    private var detail: String {
        let place = prompt.ipIntelligence.map { PlainWords.organization($0.organization) }
        return "\(place.map { "Run by \($0). " } ?? "")Goes through by itself if you don’t answer."
    }
}
