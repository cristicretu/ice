import Foundation

public struct SensitiveDataFinding: Hashable, Sendable {
    public let kind: String
    public let redactedPreview: String
    public let location: String

    public init(kind: String, redactedPreview: String, location: String) {
        self.kind = kind
        self.redactedPreview = redactedPreview
        self.location = location
    }
}

/// 100% local outbound secret & credential leak detector (DLP).
/// Scans plaintext HTTP and opt-in decrypted HTTPS request headers/bodies for high-confidence
/// API keys, private key material, and cleartext credentials, emitting redacted previews only.
public enum SensitiveDataScanner {
    private struct Rule {
        let name: String
        let regex: NSRegularExpression
        let cleartextOnly: Bool
    }

    private static let rules: [Rule] = {
        let defs: [(String, String, Bool)] = [
            ("Private Key Material", "-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", false),
            ("AWS Access Key ID", "\\bAKIA[0-9A-Z]{16}\\b", false),
            ("GitHub Token", "\\b(?:ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\\b", false),
            ("Stripe Live Secret Key", "\\bsk_live_[A-Za-z0-9]{24,}\\b", false),
            ("Anthropic / OpenAI API Key", "\\b(?:sk-ant-[A-Za-z0-9\\-_]{20,}|sk-proj-[A-Za-z0-9\\-_]{20,})\\b", false),
            ("Google API Key", "\\bAIza[0-9A-Za-z\\-_]{35}\\b", false),
            ("Slack Token", "\\bxox[baprs]-[0-9A-Za-z\\-]{10,}\\b", false),
            ("Cleartext JWT", "\\beyJ[A-Za-z0-9_\\-]{10,}\\.eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\b", true)
        ]
        return defs.compactMap { name, pattern, cleartextOnly in
            guard let re = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
            return Rule(name: name, regex: re, cleartextOnly: cleartextOnly)
        }
    }()

    /// Everything sent on a connection.
    public static func scan(flow: NetworkFlow) -> [SensitiveDataFinding] {
        guard !flow.httpExchanges.isEmpty || !flow.payloadChunks.isEmpty else { return [] }
        var findings: [SensitiveDataFinding] = []
        for exchange in flow.httpExchanges { findings = scan(exchange, after: findings) }
        var seenKinds = Set(findings.map(\.kind))

        // Scan raw outbound chunks if no parsed exchanges exist
        if flow.httpExchanges.isEmpty {
            for chunk in flow.payloadChunks where chunk.isOutbound {
                guard let text = text(of: chunk.data, upTo: 8_192) else { continue }
                scanText(
                    text,
                    isCleartext: !chunk.isDecrypted,
                    location: "outbound payload",
                    findings: &findings,
                    seenKinds: &seenKinds
                )
            }
        }

        return findings
    }

    /// One more request. Each kind of secret is reported once for a connection, so what was found `before` isn't looked for again.
    public static func scan(_ exchange: HTTPExchange, after before: [SensitiveDataFinding] = []) -> [SensitiveDataFinding] {
        var findings = before, seenKinds = Set(before.map(\.kind))
        let isCleartext = !exchange.isDecrypted
        if isCleartext, let header = exchange.requestHeaders.first(where: {
            $0.name.caseInsensitiveCompare("authorization") == .orderedSame && !$0.value.isEmpty
        }), seenKinds.insert("Cleartext Authorization Header").inserted {
            findings.append(SensitiveDataFinding(
                kind: "Cleartext Authorization Header", redactedPreview: redact(header.value), location: "\(exchange.method) \(exchange.path) header"
            ))
        }
        for header in exchange.requestHeaders {
            scanText(header.value, isCleartext: isCleartext, location: "header \(header.name)", findings: &findings, seenKinds: &seenKinds)
        }
        if !exchange.requestBody.isEmpty, let body = text(of: exchange.requestBody, upTo: 32_768) {
            scanText(body, isCleartext: isCleartext, location: "\(exchange.method) \(exchange.path) body", findings: &findings, seenKinds: &seenKinds)
        }
        return findings
    }

    /// Nil for what isn't text. The cut may go through the middle of a character, which mustn't hide the rest.
    private static func text(of data: Data, upTo length: Int) -> String? {
        let start = data.prefix(length)
        guard start.count < data.count else { return String(data: start, encoding: .utf8) }
        return (0..<4).lazy.compactMap { String(data: start.dropLast($0), encoding: .utf8) }.first
    }

    private static func scanText(
        _ text: String,
        isCleartext: Bool,
        location: String,
        findings: inout [SensitiveDataFinding],
        seenKinds: inout Set<String>
    ) {
        guard text.count >= 12 else { return }
        let nsRange = NSRange(text.startIndex..<text.endIndex, in: text)
        for rule in rules {
            if rule.cleartextOnly && !isCleartext { continue }
            guard !seenKinds.contains(rule.name) else { continue }
            if let match = rule.regex.firstMatch(in: text, options: [], range: nsRange),
               let swiftRange = Range(match.range, in: text) {
                seenKinds.insert(rule.name)
                let matched = String(text[swiftRange])
                findings.append(SensitiveDataFinding(
                    kind: rule.name,
                    redactedPreview: redact(matched),
                    location: location
                ))
            }
        }
    }

    // MARK: Hiding

    private static let named = "[\\w-]{0,40}(?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|authorization|cookie|session[_-]?id|credential|signature)[\\w-]{0,40}"
    private static let hidden: [NSRegularExpression] = [
        // "password": "…", and the same with numbers or without quotes around the name.
        "\"?\\b\(named)\"?\\s{0,4}[:=]\\s{0,4}(\"(?:[^\"\\\\\\n]|\\\\.)*\"?|[^\\s\"&,;}]+)",
        "\\b(?:Bearer|Basic|Digest)\\s{1,4}([A-Za-z0-9._~+/=-]{8,})",
        // A name and a password in front of a host.
        "://([^\\s/@\"]{1,200})@"
    ].compactMap { try? NSRegularExpression(pattern: $0, options: .caseInsensitive) }
    private static let namedHeader = try? NSRegularExpression(pattern: "^\(named)$", options: .caseInsensitive)

    /// The text without what looks like a key, a password or a token. Known kinds only: something nobody has named, in a
    /// form nobody knows, is still in it.
    public static func hidingSecrets(in text: String) -> String {
        var text = text
        func hide(_ regex: NSRegularExpression, group: Int) {
            for match in regex.matches(in: text, range: NSRange(text.startIndex..., in: text)).reversed() {
                guard let range = Range(match.range(at: group), in: text) else { continue }
                text.replaceSubrange(range, with: "••••••")
            }
        }
        for rule in rules { hide(rule.regex, group: 0) }
        for regex in hidden { hide(regex, group: 1) }
        return text
    }

    /// What a header says, unless its name says that it is a secret.
    static func hidingSecrets(in header: HTTPHeader) -> String {
        let isSecret = namedHeader?.firstMatch(in: header.name, range: NSRange(header.name.startIndex..., in: header.name)) != nil
        return isSecret ? "••••••" : hidingSecrets(in: header.value)
    }

    /// How a program was started, for somebody who isn't meant to learn a password from it. What follows an option may be
    /// one, so only the names of the options stay, and words that a person could have typed.
    static func hidingSecrets(in arguments: [String]) -> [String] {
        var isValue = false
        return arguments.enumerated().map { index, argument in
            defer { isValue = index > 0 && argument.hasPrefix("-") && !argument.contains("=") && argument != "--" }
            guard index > 0 else { return argument }
            if argument.hasPrefix("--") { return argument.firstIndex(of: "=").map { argument[...$0] + "…" } ?? argument }
            // -pPassword is one word for some programs.
            if argument.hasPrefix("-") { return argument.count > 2 ? argument.prefix(2) + "…" : argument }
            return isValue || !isPlain(argument) ? "…" : argument
        }
    }

    /// A path, a file or a word, and nothing that looks made by a machine.
    private static func isPlain(_ word: String) -> Bool {
        guard word.count <= 200, word.allSatisfy({ $0.isLetter || $0.isNumber || "/._-+ ~".contains($0) }) else { return false }
        return word.split(whereSeparator: { "/._-+ ~".contains($0) }).allSatisfy { part in
            part.count < 16 || !(part.contains(where: \.isNumber) && part.contains(where: \.isLetter))
        }
    }

    public static func redact(_ secret: String) -> String {
        let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("-----BEGIN") {
            return String(trimmed.prefix(28)) + "…"
        }
        guard trimmed.count > 10 else { return "••••••" }
        let head = trimmed.prefix(5)
        let tail = trimmed.suffix(4)
        return "\(head)••••\(tail)"
    }
}
