import AppKit
import UniformTypeIdentifiers

enum IceFileExporter {
    static func save(data: Data, defaultFilename: String, allowedTypes: [UTType]) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = defaultFilename
        panel.allowedContentTypes = allowedTypes
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            try? data.write(to: url, options: .atomic)
        }
    }
}
