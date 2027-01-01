import IceKit
import SwiftUI

/// The same line that was clicked, on its way to being the whole story of one connection.
///
/// `openness` runs from 0, where this matches the row it grew out of, to 1, where the ends sit above the line and
/// the stops stand along it. Everything is a function of that one number, so the motion can turn around anywhere.
struct OpenLine: View, Animatable {
    var openness: CGFloat
    var top: CGFloat
    let width: CGFloat
    let line: LineBoard.Line?
    /// The list it came from has it highlighted.
    let isSelected: Bool
    let scope: LineBoard.Scope
    let trace: Explorer.Trace
    let stop: FlowStory.StopKind?
    let isOpen: Bool
    let pick: (FlowStory.StopKind) -> Void
    let openApp: () -> Void
    let openSite: () -> Void
    /// Only while it is on its way back.
    let turnAround: (() -> Void)?

    nonisolated var animatableData: AnimatablePair<CGFloat, CGFloat> {
        get { AnimatablePair(openness, top) }
        set { (openness, top) = (newValue.first, newValue.second) }
    }

    var body: some View {
        let story = trace.story
        let places = LineGeometry.stops(story.stops, width: width)
        let lineY = LineGeometry.mix(LineGeometry.rowHeight / 2, LineGeometry.traceLine, openness)
        let nameY = LineGeometry.mix(LineGeometry.rowHeight / 2, Theme.heading / 2, openness)
        let height = LineGeometry.mix(LineGeometry.rowHeight, LineGeometry.traceHeight, openness)
        let rowShare = 1 - LineGeometry.ramp(openness, 0, 0.4)
        let ownShare = LineGeometry.ramp(openness, 0.4, 0.8)

        let isSameHost = line.map { $0.place == story.host && $0.others == 0 && !$0.isBlocked && !LineHost.isAmount($0, scope: scope) } ?? false

        ZStack(alignment: .topLeading) {
            TravellingGround(highlight: isSelected ? rowShare : 0)
                .frame(width: width + 2 * Theme.near, height: height)
                .offset(x: -Theme.near)
            Canvas { context, size in draw(context, places: places, lineY: lineY) }
                .frame(width: width, height: LineGeometry.traceHeight)
                .accessibilityHidden(true)

            let isAmount = line != nil && LineName.isAmount(scope)
            if isAmount, let line {
                LineName(line: line, scope: scope)
                    .frame(width: LineGeometry.nameWidth, height: Theme.heading, alignment: .leading)
                    .offset(y: nameY - Theme.heading / 2)
                    .opacity(rowShare)
                    .accessibilityHidden(true)
            }
            DoorButton(help: "Everywhere \(story.app.name) goes", isEnabled: isOpen, action: openApp) { isHovered in
                HStack(spacing: Theme.near) {
                    AppMark(app: story.app)
                    ZStack(alignment: .leading) {
                        Text(story.app.name)
                            .font(Theme.name)
                            .foregroundStyle(isHovered ? Theme.accent : Theme.text)
                            .offset(y: line?.flag == nil ? 0 : -LineGeometry.nameRise * rowShare)
                        if let flag = line?.flag {
                            Text(PlainWords.reason(flag.kind))
                                .font(Theme.small)
                                .foregroundStyle(flag.severity == .critical ? Theme.danger : Theme.attention)
                                .offset(y: LineGeometry.detailDrop)
                                .opacity(rowShare)
                                .accessibilityHidden(true)
                        }
                    }
                    .lineLimit(1)
                }
            }
            .frame(width: LineGeometry.mix(LineGeometry.nameWidth, width / 2 - Theme.near, openness), height: Theme.heading, alignment: .leading)
            .offset(y: nameY - Theme.heading / 2)
            .opacity(isAmount ? ownShare : 1)

            if let line {
                LineHost(line: line, scope: scope)
                    .frame(width: LineGeometry.hostWidth, height: Theme.heading, alignment: .trailing)
                    .offset(x: width - LineGeometry.hostWidth, y: nameY - Theme.heading / 2)
                    .opacity(isSameHost ? 0 : rowShare)
                    .accessibilityHidden(true)
            }
            DoorButton(help: "Everything that goes to \(story.site.name)", isEnabled: isOpen, action: openSite) { isHovered in
                Text(story.host)
                    .font(Theme.name)
                    .fontWeight(openness < 0.5 ? .regular : .medium)
                    .foregroundStyle(isHovered ? Theme.accent : Theme.text)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(width: LineGeometry.mix(LineGeometry.hostWidth, width / 2 - Theme.near, openness), height: Theme.heading, alignment: .trailing)
            .offset(x: width - LineGeometry.mix(LineGeometry.hostWidth, width / 2 - Theme.near, openness), y: nameY - Theme.heading / 2)
            .opacity(isSameHost ? 1 : ownShare)

            if let talk = places.talk {
                // Drawn by the canvas while it opens, and from then on by the system, because it changes every second.
                MovingBars(bars: trace.bars, axis: trace.axis, reach: Self.talkReach, color: stop == .talked ? Theme.accent : Theme.text)
                    .frame(width: max(0, talk.upperBound - talk.lowerBound - 2 * Theme.apart), height: Self.talkHeight)
                    .offset(x: talk.lowerBound + Theme.apart, y: lineY - Self.talkHeight / 2)
                    .opacity(openness == 1 ? 1 : 0)
                    .id(trace.flow.id)
                    .accessibilityHidden(true)
            }
            // A new stop fades in, and the others make room for it.
            ZStack(alignment: .topLeading) {
                ForEach(Array(story.stops.enumerated()), id: \.element.id) { index, item in
                    if item.kind != .talked, let x = places.x[item.kind] {
                        mark(item, x: x, share: share(index), lineY: lineY).transition(.appear)
                    }
                }
                ForEach(Array(story.stops.enumerated()), id: \.element.id) { index, item in
                    stopButton(item, index: index, count: story.stops.count, places: places, lineY: lineY).transition(.appear)
                }
            }
            .settles(on: story.stops.map(\.id))
        }
        .frame(width: width, height: LineGeometry.traceHeight, alignment: .topLeading)
        .allowsHitTesting(isOpen)
        .overlay(alignment: .topLeading) {
            // No taller than the line looks, or it would take the clicks of the row below while it lands.
            if let turnAround { TurnAround(action: turnAround).frame(width: width + 2 * Theme.near, height: height).offset(x: -Theme.near) }
        }
        .offset(y: top)
    }

    /// As far down as the words under the line leave room.
    private static let talkReach: CGFloat = 19
    private static let talkHeight: CGFloat = 56

    /// Stops arrive from left to right, the way the connection did.
    private func share(_ index: Int) -> CGFloat {
        let start = 0.35 + CGFloat(index) * 0.06
        return LineGeometry.ramp(openness, start, start + 0.3)
    }

    private func draw(_ context: GraphicsContext, places: LineGeometry.Stops, lineY: CGFloat) {
        let row = LineGeometry.rowLine(width: width)
        let start = LineGeometry.mix(row.lowerBound, 0, openness), end = LineGeometry.mix(row.upperBound, width, openness)
        let thickness = LineGeometry.mix(LineGeometry.hairline, LineGeometry.thickness, openness)
        context.fill(Path(CGRect(x: start, y: lineY - thickness / 2, width: end - start, height: thickness)), with: .color(Theme.faint))

        if let line {
            let rect = CGRect(x: row.lowerBound, y: lineY - 20, width: row.upperBound - row.lowerBound, height: 40)
            Waveform.draw(line.bars, in: rect, context: context, color: Theme.text, reach: 17, opacity: 1 - LineGeometry.ramp(openness, 0, 0.35))
        }
        if let talk = places.talk, openness != 1 {
            let grown = LineGeometry.ramp(openness, 0.45, 1)
            let rect = CGRect(
                x: talk.lowerBound + Theme.apart, y: lineY - Self.talkHeight / 2,
                width: talk.upperBound - talk.lowerBound - 2 * Theme.apart, height: Self.talkHeight
            )
            Waveform.draw(trace.bars, in: rect, context: context, color: stop == .talked ? Theme.accent : Theme.text, reach: Self.talkReach * grown, opacity: grown)
        }
    }

    private func mark(_ item: FlowStory.Stop, x: CGFloat, share: CGFloat, lineY: CGFloat) -> some View {
        StopMark(color: color(of: item), isCurrent: item.kind == stop, x: x, y: lineY, width: width, share: share)
            .opacity(share > 0 ? 1 : 0)
    }

    private func color(of item: FlowStory.Stop) -> Color {
        if item.kind == stop { return Theme.accent }
        return switch item.tone {
        case .plain: Theme.text
        case .attention: Theme.attention
        case .danger: Theme.danger
        }
    }

    private func stopButton(_ item: FlowStory.Stop, index: Int, count: Int, places: LineGeometry.Stops, lineY: CGFloat) -> some View {
        let x = places.x[item.kind] ?? 0
        let isFirst = index == 0, isLast = index == count - 1
        // Never wider than the room between two stops, so no stop takes its neighbour's click.
        let xs = places.x.values.sorted()
        let gap = zip(xs, xs.dropFirst()).map { $1 - $0 }.min() ?? LineGeometry.stopWidth
        let middle = min(LineGeometry.stopWidth, gap)
        let boxWidth: CGFloat = item.kind == .talked ? (places.talk.map { $0.upperBound - $0.lowerBound - LineGeometry.stopWidth } ?? middle)
            : isFirst || isLast ? min(LineGeometry.stopWidth, gap - middle / 2) : middle
        let left = isFirst ? 0 : isLast ? width - boxWidth : x - boxWidth / 2
        return StopButton(
            item: item, isCurrent: item.kind == stop,
            alignment: isFirst ? .leading : isLast ? .trailing : .center,
            action: { pick(item.kind) }
        )
        .frame(width: max(Theme.section, boxWidth), height: Theme.control + LineGeometry.traceHeight - LineGeometry.traceLine)
        // It begins above the line, so that the mark is a part of it, and ends where its words do.
        .offset(x: left, y: lineY - Theme.control)
        .opacity(share(index))
        .allowsHitTesting(isOpen)
    }
}

private struct StopButton: View {
    let item: FlowStory.Stop
    let isCurrent: Bool
    let alignment: HorizontalAlignment
    let action: () -> Void
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            VStack(alignment: alignment, spacing: Theme.tight) {
                Text(item.label)
                    .font(Theme.name)
                    .foregroundStyle(isCurrent || isHovered ? Theme.text : tone)
                    .renewed(on: item.label)
                Text(item.time ?? " ")
                    .font(Theme.small)
                    .monospacedDigit()
                    .foregroundStyle(Theme.muted)
            }
            .lineLimit(1)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: Alignment(horizontal: alignment, vertical: .bottom))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .pointerStyle(.link)
        .accessibilityLabel([item.label, item.time, item.headline].compactMap(\.self).joined(separator: ", "))
        .accessibilityAddTraits(isCurrent ? .isSelected : [])
    }

    private var tone: Color {
        switch item.tone {
        case .plain: Theme.muted
        case .attention: Theme.attention
        case .danger: Theme.danger
        }
    }
}

/// A name that leads somewhere.
private struct DoorButton<Label: View>: View {
    let help: String
    let isEnabled: Bool
    let action: () -> Void
    @ViewBuilder let label: (Bool) -> Label
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            label(isHovered && isEnabled).contentShape(.rect)
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        // Not `disabled`, which would dim the name while it travels.
        .allowsHitTesting(isEnabled)
        .pointerStyle(.link)
        .help(help)
        .accessibilityHint(help)
    }
}
