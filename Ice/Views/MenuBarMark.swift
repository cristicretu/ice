import AppKit
import IceKit

/// Ice in the menu bar: its mark, and how fast things move right now.
///
/// It is one picture of one size, whatever it says. Each thing has room of its own for the widest it can get, so
/// neither Ice nor anything beside it ever moves. The menu bar would otherwise make room for every new word. Only the
/// reader changes its width, by turning the number off or on.
enum MenuBarMark {
    /// Without a rate, just the mark.
    static func image(isWorthALook: Bool, rate: PlainWords.Rate?) -> NSImage {
        let mark = isWorthALook ? noteworthy : calm
        let image = NSImage(size: rate == nil ? markSize : size, flipped: false) { _ in
            mark?.draw(in: NSRect(origin: .zero, size: markSize))
            guard let rate else { return true }
            let number = rate.number as NSString, unit = rate.unit as NSString
            let bottom = (size.height - number.size(withAttributes: words).height) / 2
            // The unit stays put and the number grows away from it.
            number.draw(at: NSPoint(x: unitStart - gap - number.size(withAttributes: words).width, y: bottom), withAttributes: words)
            unit.draw(at: NSPoint(x: unitStart, y: bottom), withAttributes: words)
            return true
        }
        image.isTemplate = true
        return image
    }

    /// A line going through ice. When there is something to look at, the ice becomes an exclamation mark.
    private static let calm = NSImage(named: "IceMark"), noteworthy = NSImage(named: "IceMarkNote")

    private static let words: [NSAttributedString.Key: Any] = [.font: NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .medium)]
    private static let markSize = NSSize(width: 18, height: 18)
    private static let gap: CGFloat = 2
    private static let unitStart = markSize.width + Theme.tight + width(of: ["888", "8.8"]) + gap
    private static let size = NSSize(width: unitStart + width(of: PlainWords.Rate.units), height: markSize.height)

    private static func width(of all: [String]) -> CGFloat {
        all.map { ($0 as NSString).size(withAttributes: words).width.rounded(.up) }.max() ?? 0
    }
}
