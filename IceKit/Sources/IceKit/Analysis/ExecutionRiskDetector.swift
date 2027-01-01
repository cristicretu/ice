import Foundation

public struct ExecutionRiskFinding: Hashable, Sendable {
    public let kind: AnomalyKind
    public let severity: AnomalySeverity
    public let title: String
    public let detail: String
}

/// Detects macOS dropper, staging-path execution, quarantine bypass, and freshly-dropped binary
/// anomalies when a process initiates external network connections.
public enum ExecutionRiskDetector {
    /// Staging / temporary directories where legitimate signed macOS apps do not execute from.
    private static let suspiciousPathPrefixes: [String] = [
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/private/var/tmp/",
        "/dev/shm/",
        "/Users/Shared/"
    ]

    /// Benign developer / toolchain directories excluded from hidden-path & freshly-built alerts.
    private static let benignDevSubstrings: [String] = [
        "/DerivedData/",
        "/.build/",
        "/target/debug/",
        "/target/release/",
        "/opt/homebrew/",
        "/usr/local/Cellar/",
        "/.cargo/",
        "/.rustup/",
        "/.nvm/",
        "/.pyenv/",
        "/.local/",
        "/.gemini/",
        "/.claude/",
        "/.codex/",
        "/.vscode/",
        "/.cursor/",
        "/.antigravity/",
        "/node_modules/"
    ]

    public static func analyze(
        process: ProcessSnapshot,
        flowStartedAt: Date,
        isPinnedTrusted: Bool = false
    ) -> [ExecutionRiskFinding] {
        let path = process.executablePath
        guard !path.isEmpty else { return [] }
        var findings: [ExecutionRiskFinding] = []

        // 1. Execution from temporary / Downloads / staging directory or hidden dotfile
        if !isPinnedTrusted {
            if let reason = suspiciousPathReason(path) {
                findings.append(
                    ExecutionRiskFinding(
                        kind: .suspiciousExecutionPath,
                        severity: .critical,
                        title: "Suspicious execution path",
                        detail: "\(process.displayName) executed from \(reason) (\(path))."
                    )
                )
            }
        }

        // 2. macOS Quarantine xattr still present (downloaded from internet and phoning home)
        if let qInfo = process.quarantineInfo, !qInfo.isEmpty, !isPinnedTrusted {
            findings.append(
                ExecutionRiskFinding(
                    kind: .quarantinedBinary,
                    severity: .warning,
                    title: "Quarantined binary networking",
                    detail: "\(process.displayName) still carries macOS quarantine metadata: \(qInfo)."
                )
            )
        }

        // 3. Freshly dropped unsigned/ad-hoc binary (mtime within 10 minutes of first network call)
        if !isPinnedTrusted,
           !process.codeSigning.status.isTrusted,
           let mtime = process.binaryModifiedAt,
           !isBenignDeveloperPath(path) {
            let ageSeconds = flowStartedAt.timeIntervalSince(mtime)
            if ageSeconds >= 0 && ageSeconds <= 600 {
                let mins = max(1, Int(ageSeconds / 60))
                findings.append(
                    ExecutionRiskFinding(
                        kind: .freshlyDroppedBinary,
                        severity: .warning,
                        title: "Newly created binary networking",
                        detail: "\(process.displayName) was written to disk ~\(mins)m before making an outbound connection (\(path))."
                    )
                )
            }
        }

        return findings
    }

    public static func suspiciousPathReason(_ path: String) -> String? {
        // Fast path: standard macOS system & app install roots are never temp/staging paths
        if path.hasPrefix("/Applications/") || path.hasPrefix("/System/") || path.hasPrefix("/usr/bin/") || path.hasPrefix("/usr/sbin/") || path.hasPrefix("/usr/libexec/") || path.hasPrefix("/Library/") || path.hasPrefix("/opt/homebrew/") {
            return nil
        }

        if isBenignDeveloperPath(path) { return nil }

        for prefix in suspiciousPathPrefixes where path.hasPrefix(prefix) {
            return "temporary/shared directory '\(prefix)'"
        }
        if asciiContains(path, "/Downloads/") {
            return "Downloads folder"
        }
        // Zero-allocation hidden executable filename check (e.g. /Users/alice/.updater)
        let utf8 = path.utf8
        let nameStart: String.UTF8View.Index
        if let lastSlash = utf8.lastIndex(of: 0x2F) {
            nameStart = utf8.index(after: lastSlash)
        } else {
            nameStart = utf8.startIndex
        }
        if nameStart < utf8.endIndex, utf8[nameStart] == 0x2E, utf8.distance(from: nameStart, to: utf8.endIndex) > 1 {
            let hiddenName = String(decoding: utf8[nameStart..<utf8.endIndex], as: UTF8.self)
            return "hidden dotfile binary '\(hiddenName)'"
        }
        return nil
    }

    private static func isBenignDeveloperPath(_ path: String) -> Bool {
        for sub in benignDevSubstrings where asciiContains(path, sub) {
            return true
        }
        return false
    }

    @inline(__always)
    private static func asciiContains(_ haystack: String, _ needle: String) -> Bool {
        let h = haystack.utf8
        let n = needle.utf8
        let nCount = n.count
        let hCount = h.count
        guard nCount > 0, hCount >= nCount else { return false }
        let first = n[n.startIndex]
        var i = h.startIndex
        let limit = h.index(h.endIndex, offsetBy: -nCount)
        while i <= limit {
            if h[i] == first {
                var hi = h.index(after: i)
                var ni = n.index(after: n.startIndex)
                var match = true
                while ni < n.endIndex {
                    if h[hi] != n[ni] {
                        match = false
                        break
                    }
                    hi = h.index(after: hi)
                    ni = n.index(after: ni)
                }
                if match { return true }
            }
            if i == limit { break }
            i = h.index(after: i)
        }
        return false
    }

    /// Parses macOS `com.apple.quarantine` xattr value (`flags;hexUnixTime;agentName;uuid`).
    public static func formatQuarantineAttribute(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: ";", omittingEmptySubsequences: false)
        guard parts.count >= 3 else { return "Quarantined (\(trimmed))" }

        let agent = String(parts[2]).trimmingCharacters(in: .whitespaces)
        var dateLabel = ""
        if let hexTs = UInt64(parts[1], radix: 16), hexTs > 0 {
            let date = Date(timeIntervalSince1970: TimeInterval(hexTs))
            let fmt = ISO8601DateFormatter()
            fmt.formatOptions = [.withFullDate]
            dateLabel = " on \(fmt.string(from: date))"
        }
        if !agent.isEmpty {
            return "Downloaded via \(agent)\(dateLabel)"
        }
        return "Quarantined\(dateLabel)"
    }
}
