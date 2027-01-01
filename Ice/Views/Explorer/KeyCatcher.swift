import AppKit
import SwiftUI

/// Arrow keys, Return and Esc for the whole window, wherever focus is. A handler that returns false lets the key through.
struct KeyCatcher: NSViewRepresentable {
    enum Key { case left, right, up, down, open, back }
    let handle: (Key) -> Bool

    func makeNSView(context: Context) -> CatcherView { CatcherView() }
    func updateNSView(_ view: CatcherView, context: Context) { view.handle = handle }

    final class CatcherView: NSView {
        var handle: ((Key) -> Bool)?
        private var monitor: Any?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                guard let self, let window = self.window, event.window === window, window.attachedSheet == nil,
                      event.modifierFlags.isDisjoint(with: [.command, .option, .control, .shift]),
                      let key = Self.keys[event.keyCode], self.handle?(key) == true
                else { return event }
                return nil
            }
        }

        private static let keys: [UInt16: Key] = [123: .left, 124: .right, 125: .down, 126: .up, 36: .open, 76: .open, 53: .back]
    }
}
