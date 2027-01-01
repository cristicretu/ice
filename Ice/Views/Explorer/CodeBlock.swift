import AppKit
import IceKit
import SwiftUI

/// Bytes and bodies. Long ones scroll inside their own box so the page stays where it is.
struct CodeBlock: View {
    let content: ReadableText
    @State private var hidden = HiddenEdges()

    var body: some View {
        CodeText(content: content, hidden: $hidden)
            .softEdges(hidden, fade: CodeText.fade)
            .frame(maxWidth: Theme.column, alignment: .leading)
            .background(Theme.surface, in: .rect(cornerRadius: Theme.corner, style: .continuous))
    }
}

/// A box to paste a long list into. SwiftUI's own doesn't say where it has been scrolled to.
struct PasteField: View {
    @Binding var text: String
    @State private var hidden = HiddenEdges()

    var body: some View {
        PasteText(text: $text, hidden: $hidden)
            .softEdges(hidden, fade: Theme.section)
            .background(Color(nsColor: .textBackgroundColor), in: Self.shape)
            .overlay(Self.shape.strokeBorder(.separator))
    }

    private static let shape = RoundedRectangle(cornerRadius: Theme.corner, style: .continuous)
}

private struct PasteText: NSViewRepresentable {
    @Binding var text: String
    @Binding var hidden: HiddenEdges

    func makeNSView(context: Context) -> CodeScrollView {
        let view = CodeScrollView()
        view.words.font = Theme.codeFont
        view.words.textColor = NSColor(Theme.text)
        view.words.isRichText = false
        view.words.allowsUndo = true
        view.words.isAutomaticQuoteSubstitutionEnabled = false
        view.words.isAutomaticDashSubstitutionEnabled = false
        view.words.isAutomaticTextReplacementEnabled = false
        view.words.isContinuousSpellCheckingEnabled = false
        view.words.delegate = context.coordinator
        return view
    }

    func updateNSView(_ view: CodeScrollView, context: Context) {
        context.coordinator.onEdit = { text = $0 }
        view.onScroll = { if hidden != $0 { hidden = $0 } }
        if view.words.string != text { view.words.string = text }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var onEdit: ((String) -> Void)?

        func textDidChange(_ notification: Notification) {
            guard let words = notification.object as? NSTextView else { return }
            onEdit?(words.string)
        }
    }
}

/// AppKit's text view, for two things SwiftUI's can't do: a line too long for the box goes on under its own start
/// instead of at the edge, and only what can be seen is laid out, however long the text is.
private struct CodeText: NSViewRepresentable {
    let content: ReadableText
    @Binding var hidden: HiddenEdges
    static let fade = Theme.section
    private static let tallest: CGFloat = 320

    func makeNSView(context: Context) -> ReadingScrollView { ReadingScrollView() }

    func updateNSView(_ view: ReadingScrollView, context: Context) {
        view.onScroll = { if hidden != $0 { hidden = $0 } }
        view.show(content)
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView: ReadingScrollView, context: Context) -> CGSize? {
        let width = min(proposal.width ?? Theme.column, Theme.column)
        guard width > 0 else { return nil }
        return CGSize(width: width, height: nsView.height(for: width, upTo: Self.tallest))
    }
}

/// Code in a box that says how much of it is hidden past its edges.
private class CodeScrollView: NSScrollView {
    var onScroll: ((HiddenEdges) -> Void)?
    let words = NSTextView(usingTextLayoutManager: true)

    init() {
        super.init(frame: .zero)
        drawsBackground = false
        hasVerticalScroller = true
        autohidesScrollers = true
        scrollerStyle = .overlay
        documentView = words
        words.drawsBackground = false
        words.textContainerInset = NSSize(width: Theme.near, height: Theme.near)
        words.textContainer?.lineFragmentPadding = 0
        words.textContainer?.widthTracksTextView = true
        words.isVerticallyResizable = true
        words.autoresizingMask = .width
        words.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: .greatestFiniteMagnitude)
        contentView.postsBoundsChangedNotifications = true
        words.postsFrameChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(noteEdges), name: NSView.boundsDidChangeNotification, object: contentView)
        NotificationCenter.default.addObserver(self, selector: #selector(noteEdges), name: NSView.frameDidChangeNotification, object: words)
    }

    @available(*, unavailable) required init?(coder: NSCoder) { fatalError("Made in code only") }

    @objc private func noteEdges() {
        onScroll?(HiddenEdges(visible: contentView.bounds, content: words.frame.size, fade: Theme.section))
    }
}

private final class ReadingScrollView: CodeScrollView {
    private var shown: ReadableText?
    private var measured: (width: CGFloat, height: CGFloat)?
    /// Decided when a scroll starts, so that one movement never jumps from the box to the page.
    private var passesOn = false

    override init() {
        super.init()
        words.isEditable = false
    }

    @available(*, unavailable) required init?(coder: NSCoder) { fatalError("Made in code only") }

    func show(_ content: ReadableText) {
        guard shown != content else { return }
        shown = content
        measured = nil
        words.textStorage?.setAttributedString(Self.styled(content))
        words.scroll(.zero)
    }

    func height(for width: CGFloat, upTo tallest: CGFloat) -> CGFloat {
        if let measured, measured.width == width { return measured.height }
        guard let layout = words.textLayoutManager, let container = words.textContainer else { return tallest }
        container.size = NSSize(width: width - 2 * Theme.near, height: .greatestFiniteMagnitude)
        var bottom: CGFloat = 0
        layout.enumerateTextLayoutFragments(from: layout.documentRange.location, options: .ensuresLayout) { fragment in
            bottom = fragment.layoutFragmentFrame.maxY
            return bottom < tallest
        }
        let height = min((bottom + 2 * Theme.near).rounded(.up), tallest)
        measured = (width, height)
        return height
    }

    /// With nothing more to show that way, the page scrolls instead.
    override func scrollWheel(with event: NSEvent) {
        if event.phase == .began || event.phase == .mayBegin || event.phase.isEmpty && event.momentumPhase.isEmpty {
            let isUp = event.scrollingDeltaY > 0
            let left = isUp ? contentView.bounds.minY : words.frame.height - contentView.bounds.maxY
            passesOn = left < 1 || abs(event.scrollingDeltaX) > abs(event.scrollingDeltaY)
        }
        if passesOn { nextResponder?.scrollWheel(with: event) } else { super.scrollWheel(with: event) }
    }

    private static func styled(_ content: ReadableText) -> NSAttributedString {
        let font = Theme.codeFont, letter = font.maximumAdvancement.width
        let result = NSMutableAttributedString(string: content.text, attributes: [.font: font, .foregroundColor: NSColor(Theme.text)])
        let muted = NSColor(Theme.muted)
        for name in content.names { result.addAttribute(.foregroundColor, value: muted, range: name) }

        // Where a wrapped line goes on: two letters further in than it starts.
        var styles: [Int: NSParagraphStyle] = [:]
        var start = 0
        for line in content.text.split(separator: "\n", omittingEmptySubsequences: false) {
            let length = line.utf16.count
            let indent = line.utf8.prefix { $0 == 0x20 }.count
            let style = styles[indent] ?? {
                let style = NSMutableParagraphStyle()
                style.headIndent = CGFloat(min(indent, 60) + 2) * letter
                styles[indent] = style
                return style
            }()
            result.addAttribute(.paragraphStyle, value: style, range: NSRange(location: start, length: min(length + 1, result.length - start)))
            start += length + 1
        }
        return result
    }
}
