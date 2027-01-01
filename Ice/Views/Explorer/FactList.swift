import IceKit
import SwiftUI

/// Names on the left, values on the right. The only way facts are shown.
struct FactList: View {
    let facts: [FlowStory.Fact]
    var labelWidth: CGFloat = 132
    /// More can come while somebody reads. It fades in, and what follows makes room.
    var grows = false

    var body: some View {
        // A packet or a request can have two facts with the same name, so the second one is another.
        var seen: [String: Int] = [:]
        let named = facts.map { fact in
            seen[fact.label, default: 0] += 1
            return (id: "\(fact.label) \(seen[fact.label] ?? 0)", fact: fact)
        }
        VStack(alignment: .leading, spacing: Theme.near) {
            ForEach(named, id: \.id) { _, fact in
                HStack(alignment: .firstTextBaseline, spacing: Theme.apart) {
                    Text(fact.label)
                        .font(Theme.body)
                        .foregroundStyle(Theme.muted)
                        .frame(width: labelWidth, alignment: .leading)
                    Text(fact.value)
                        .font(fact.isCode ? Theme.code : Theme.body)
                        .foregroundStyle(Theme.text)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
                .transition(grows ? .appear : .identity)
            }
        }
        .frame(maxWidth: Theme.column, alignment: .leading)
        .settles(on: grows ? named.map(\.id) : [])
    }
}

/// A headline in the size of the sentence it replaces.
struct PanelTitle: View {
    let text: String

    var body: some View {
        Text(text)
            .font(Theme.title)
            .lineSpacing(Theme.titleLeading)
            .foregroundStyle(Theme.text)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: Theme.column, alignment: .leading)
            .accessibilityAddTraits(.isHeader)
    }
}

/// Something Ice noticed about this stop: what, why it matters, and a way to say it's fine.
struct FlagNote: View {
    let flag: AnomalyFlag
    let app: String
    let isLoud: Bool
    let dismiss: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.near) {
            Circle()
                .fill(flag.severity == .critical ? Theme.danger : isLoud ? Theme.attention : Theme.faint)
                .frame(width: Theme.mark, height: Theme.mark)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.near) {
                VStack(alignment: .leading, spacing: Theme.tight) {
                    Text(PlainWords.reason(flag.kind))
                        .font(Theme.name)
                        .foregroundStyle(Theme.text)
                    Text(PlainWords.explanation(flag, app: app))
                        .font(Theme.body)
                        .foregroundStyle(Theme.muted)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: Theme.measure, alignment: .leading)
                }
                Button("This is fine", action: dismiss)
                    .buttonStyle(.text)
                    .help("Stop pointing this out for \(app)")
            }
        }
    }
}
