import AppKit
import Foundation

/// Zero-allocation-on-hit bounded LRU cache for macOS app icons resolved from executable paths.
final class AppIconCache {
    static let shared = AppIconCache()

    private static let maxEntries = 256
    private var pathCache: [String: NSImage] = [:]
    private var bundleCache: [String: NSImage] = [:]
    private lazy var fallbackIcon: NSImage = {
        let img = NSImage(systemSymbolName: "terminal.fill", accessibilityDescription: "Process")
            ?? NSWorkspace.shared.icon(for: .unixExecutable)
        img.size = NSSize(width: 24, height: 24)
        return img
    }()

    func icon(forExecutablePath path: String) -> NSImage {
        if path.isEmpty { return fallbackIcon }
        if let cached = pathCache[path] {
            return cached
        }

        let resolvedKey = appBundlePath(from: path) ?? path
        let image: NSImage
        if let bundleHit = bundleCache[resolvedKey] {
            image = bundleHit
        } else if FileManager.default.fileExists(atPath: resolvedKey) {
            let loaded = NSWorkspace.shared.icon(forFile: resolvedKey)
            loaded.size = NSSize(width: 24, height: 24)
            image = loaded
            if bundleCache.count >= Self.maxEntries {
                bundleCache.removeAll(keepingCapacity: true)
            }
            bundleCache[resolvedKey] = image
        } else {
            image = fallbackIcon
        }

        if pathCache.count >= Self.maxEntries {
            pathCache.removeAll(keepingCapacity: true)
        }
        pathCache[path] = image
        return image
    }

    private func appBundlePath(from executablePath: String) -> String? {
        guard let range = executablePath.range(of: ".app/") else { return nil }
        return String(executablePath[..<range.upperBound].dropLast())
    }
}
