import IceKit
import SwiftUI

/// One line in a list: who, what moved and when, where to.
struct LineRow: View {
    let line: LineBoard.Line
    let axis: BarAxis
    let scope: LineBoard.Scope
    let isSelected: Bool
    /// Its page is open, so the line is drawn there instead.
    let isLifted: Bool
    /// Its list isn't under another page.
    let isShown: Bool
    let open: () -> Void

    var body: some View {
        Button(action: open) {
            HStack(spacing: Theme.near) {
                LineName(line: line, scope: scope)
                    .frame(width: LineGeometry.nameWidth, alignment: .leading)
                Trail(bars: line.bars, axis: axis, isShown: isShown)
                LineHost(line: line, scope: scope)
                    .frame(width: LineGeometry.hostWidth, alignment: .trailing)
            }
            .frame(height: LineGeometry.rowHeight)
            .opacity(isLifted ? 0 : 1)
        }
        .buttonStyle(RowButtonStyle(isSelected: isSelected, isEmpty: isLifted))
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
        .accessibilityLabel(spoken)
        .accessibilityAction(.default, open)
    }

    private var spoken: String {
        var parts = [line.app.name, line.site == .lookups ? line.place : "to \(line.host)"]
        if line.others > 0 { parts.append(LineHost.more(line, scope: scope)) }
        parts.append(PlainWords.bytes(line.bytes))
        if let flag = line.flag { parts.append(PlainWords.reason(flag.kind)) }
        if line.isBlocked { parts.append("some blocked") }
        return parts.joined(separator: ", ")
    }
}

struct LineName: View {
    let line: LineBoard.Line
    let scope: LineBoard.Scope

    /// Inside an app every line starts there, so the start says how much instead of who, once more.
    static func isAmount(_ scope: LineBoard.Scope) -> Bool { if case .app = scope { true } else { false } }

    var body: some View {
        let isAmount = Self.isAmount(scope)
        HStack(spacing: Theme.near) {
            AppMark(app: line.app).opacity(isAmount ? 0 : 1)
            WithDetail(alignment: .leading, detail: line.flag.map { PlainWords.reason($0.kind) }) {
                Text(isAmount ? PlainWords.bytes(line.bytes) : line.app.name)
                    .font(isAmount ? Theme.body : Theme.name)
                    .monospacedDigit()
                    .foregroundStyle(isAmount ? Theme.muted : Theme.text)
            } words: {
                Text($0).foregroundStyle(line.flag?.severity == .critical ? Theme.danger : Theme.attention)
            }
        }
    }
}

/// A name in the middle of its row. It moves up when there is a detail to put under it.
private struct WithDetail<Kind: Hashable, Name: View, Words: View>: View {
    let alignment: Alignment
    /// Another kind of detail replaces the one that was there. The same one can still count on.
    let detail: Kind?
    @ViewBuilder let name: Name
    @ViewBuilder let words: (Kind) -> Words

    var body: some View {
        ZStack(alignment: alignment) {
            name.offset(y: detail == nil ? 0 : -LineGeometry.nameRise)
            if let detail {
                words(detail)
                    .font(Theme.small)
                    .offset(y: LineGeometry.detailDrop)
                    .id(detail)
                    .transition(.appear)
            }
        }
        .lineLimit(1)
        .settles(on: detail)
    }
}

struct LineHost: View {
    let line: LineBoard.Line
    let scope: LineBoard.Scope

    var body: some View {
        let isAmount = Self.isAmount(line, scope: scope)
        WithDetail(alignment: .trailing, detail: detail) {
            Text(isAmount ? PlainWords.bytes(line.bytes) : line.place)
                .font(Theme.body)
                .monospacedDigit()
                .foregroundStyle(isAmount ? Theme.muted : Theme.text)
                .truncationMode(.middle)
        } words: {
            switch $0 {
            case .blocked: Text("Blocked").foregroundStyle(Theme.danger)
            case .someBlocked: Text("Some blocked").foregroundStyle(Theme.danger)
            case .more: Text(Self.more(line, scope: scope)).foregroundStyle(Theme.muted).rolls(line.others)
            }
        }
    }

    private enum Detail { case blocked, someBlocked, more }

    private var detail: Detail? {
        if line.isBlocked { return line.blocked < line.connections ? .someBlocked : .blocked }
        return line.others > 0 ? .more : nil
    }

    /// Inside a site the end is the same everywhere, so it says how much, unless it is a part of the site with its own name.
    static func isAmount(_ line: LineBoard.Line, scope: LineBoard.Scope) -> Bool {
        if case .site = scope { line.host == line.site.name || line.others > 0 } else { false }
    }

    static func more(_ line: LineBoard.Line, scope: LineBoard.Scope) -> String {
        line.id == AppParty.macOS.id
            ? PlainWords.count(line.others, "service")
            : "and \(line.others) more"
    }
}
