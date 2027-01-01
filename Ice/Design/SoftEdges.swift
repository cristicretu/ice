import SwiftUI

/// How much of what scrolls is hidden past each edge: 0 when nothing is, 1 from one fade's length on.
struct HiddenEdges: Equatable {
    var top = 0.0, leading = 0.0, bottom = 0.0, trailing = 0.0

    init() {}

    init(visible: CGRect, content: CGSize, fade: CGFloat) {
        func share(_ hidden: CGFloat) -> Double { min(max(hidden / fade, 0), 1) }
        top = share(visible.minY)
        leading = share(visible.minX)
        bottom = share(content.height - visible.maxY)
        trailing = share(content.width - visible.maxX)
    }
}

extension View {
    /// Everything that scrolls fades where it goes on, and only there. At rest at its start or its end, nothing is dimmed.
    func softEdges(_ fade: CGFloat = Theme.section) -> some View { modifier(ScrollingEdges(fade: fade)) }

    /// The same for a view that keeps track of its own scrolling.
    func softEdges(_ hidden: HiddenEdges, fade: CGFloat) -> some View {
        mask {
            EdgeFade(start: hidden.top, end: hidden.bottom, fade: fade, axis: .vertical)
                .mask { EdgeFade(start: hidden.leading, end: hidden.trailing, fade: fade, axis: .horizontal) }
        }
    }
}

extension View {
    /// The inside of a page that scrolls, as wide as the heading above it. With a mouse, macOS keeps a bar at the edge and
    /// makes the inside narrower by it. The margin has room for that, and without this every line would end before its heading.
    func pageMargins(width: CGFloat) -> some View {
        frame(width: width, alignment: .leading)
            .padding(.leading, Theme.margin)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct ScrollingEdges: ViewModifier {
    let fade: CGFloat
    @State private var hidden = HiddenEdges()

    func body(content: Content) -> some View {
        content
            .onScrollGeometryChange(for: HiddenEdges.self) { HiddenEdges(visible: $0.visibleRect, content: $0.contentSize, fade: fade) } action: { _, now in
                hidden = now
            }
            .softEdges(hidden, fade: fade)
    }
}

private struct EdgeFade: View {
    let start: Double
    let end: Double
    let fade: CGFloat
    let axis: Axis

    var body: some View {
        let isVertical = axis == .vertical
        let layout = isVertical ? AnyLayout(VStackLayout(spacing: 0)) : AnyLayout(HStackLayout(spacing: 0))
        let from: UnitPoint = isVertical ? .top : .leading, to: UnitPoint = isVertical ? .bottom : .trailing
        layout {
            LinearGradient(colors: [.black.opacity(1 - start), .black], startPoint: from, endPoint: to)
                .frame(width: isVertical ? nil : fade, height: isVertical ? fade : nil)
            Color.black
            LinearGradient(colors: [.black, .black.opacity(1 - end)], startPoint: from, endPoint: to)
                .frame(width: isVertical ? nil : fade, height: isVertical ? fade : nil)
        }
    }
}
