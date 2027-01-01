import IceKit
import SwiftUI

/// The lines at one level. They step aside when one of them opens and are back where they were when it closes.
struct LineList: View {
    let store: IceStore
    let level: Int
    let width: CGFloat
    var scope: LineBoard.Scope = .everything

    private var explorer: Explorer { store.explorer }

    var body: some View {
        let isCurrent = explorer.depth == level
        let board = explorer.boards.indices.contains(level) ? explorer.boards[level] : .empty
        let lines = board.lines
        let away = explorer.away(from: level)

        ScrollViewReader { scroller in
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(lines) { line in
                        LineRow(
                            line: line, axis: board.axis, scope: scope, isSelected: isCurrent && explorer.selection[level] == line.id,
                            isLifted: away.contains(line.id), isShown: isCurrent, open: { explorer.open(line, at: level) }
                        )
                        .onGeometryChange(for: CGFloat.self) { $0.frame(in: .named("window")).minY } action: {
                            explorer.rowTops["\(level)|\(line.id)"] = $0
                        }
                        .transition(.asymmetric(insertion: .opacity, removal: .opacity.animation(Theme.fast)))
                    }
                }
                .pageMargins(width: width)
                .padding(.top, Theme.near)
                .padding(.bottom, ExplorerView.footerHeight)
            }
            .scrollIndicators(.automatic)
            .softEdges()
            .onChange(of: explorer.selection[level]) { _, id in
                if let id { scroller.scrollTo(id) }
            }
        }
        .overlay {
            // Once the last row has faded.
            if lines.isEmpty, isCurrent, !explorer.isLoading {
                EmptyWords(explorer: explorer, level: level)
                    .transition(.appear(Theme.enterAfter))
            }
        }
        .padding(.top, ExplorerView.listTop)
        .animation(Theme.enter, value: lines.map(\.id))
        .opacity(isCurrent ? 1 : 0)
        .animation(isCurrent ? Theme.enterAfter : Theme.fast, value: isCurrent)
        .allowsHitTesting(isCurrent)
        .accessibilityHidden(!isCurrent)
    }
}

private struct EmptyWords: View {
    let explorer: Explorer
    let level: Int

    var body: some View {
        Text(words)
            .font(Theme.body)
            .foregroundStyle(Theme.muted)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .padding(.horizontal, Theme.margin)
            .padding(.top, Theme.apart)
    }

    private var words: String {
        let span = explorer.spanWords
        if level > 0 { return "Nothing here \(span)." }
        if explorer.isSearching { return "Nothing \(span) matches “\(explorer.search)”." }
        return switch explorer.filter {
        case .all: "Nothing has gone online \(span)."
        // The rest is older than the span the reader chose.
        case .flagged: explorer.boards[0].flagged > 0 ? "Nothing to look at \(span)." : "Nothing left to look at."
        case .new: "Nothing new \(span)."
        }
    }
}
