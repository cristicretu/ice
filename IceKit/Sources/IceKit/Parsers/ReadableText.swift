import Foundation

/// What went over the wire, laid out to be read: one thing per line, indented by where it belongs.
///
/// Only spaces, line breaks and written-out characters are added. Order, numbers and spelling stay as they were sent,
/// and something that was cut off is laid out as far as it goes.
public struct ReadableText: Equatable, Sendable {
    public private(set) var text = ""
    /// Where the names of things are, in UTF-16 units, so they can be told from what they name.
    public private(set) var names: [NSRange] = []
    /// It stops in the middle, so this is only the beginning.
    public private(set) var isCut = false
    /// These are bytes, because it isn't text. What kind of thing it is, if that shows: "A PNG picture".
    public private(set) var bytes: Bytes?

    public struct Bytes: Equatable, Sendable {
        public let kind: String?
        /// Still packed this way, because Ice can't open it.
        public let packing: String?
    }

    private var length = 0

    private init(plain: String = "") { add(plain) }

    // MARK: What it can be

    /// One body, with what its headers say about it.
    public init(_ data: Data, type: String? = nil, encoding: String? = nil) {
        self = Self.body(data, type: type?.lowercased() ?? "", encoding: encoding?.lowercased(), opensParts: true)
    }

    /// The part of an address after the question mark.
    public init(query: some StringProtocol) {
        self = Self.form(String(query))
    }

    /// As it is, byte by byte.
    public init(bytes data: Data) {
        add(PayloadFormatter.hexDump(data))
        bytes = Bytes(kind: Self.kind(of: data), packing: nil)
    }

    /// One side of a recorded conversation: requests or answers with their headers, or anything else.
    public init(conversation data: Data) {
        var all = Self()
        var rest = data[...]
        while !rest.isEmpty {
            guard HTTPStreamParser.looksLikeHTTPRequest(rest) || HTTPStreamParser.looksLikeHTTPResponse(rest),
                  let end = rest.range(of: Data("\r\n\r\n".utf8)) else {
                all.add(Self.body(Data(rest), type: "", encoding: nil, opensParts: true), apart: true)
                break
            }
            var head = Self()
            var fields: [String: String] = [:]
            for (index, line) in String(decoding: rest[..<end.lowerBound], as: UTF8.self).components(separatedBy: "\r\n").enumerated() {
                if index > 0 { head.add("\n") }
                guard index > 0, let colon = line.firstIndex(of: ":") else { head.add(line); continue }
                head.add(name: String(line[...colon]))
                head.add(String(line[line.index(after: colon)...]))
                fields[line[..<colon].lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
            all.add(head, apart: true)

            // A whole message says where the next one starts. Without its end, what is there is the rest of this one.
            let parsed: (body: Data, count: Int)? = if let request = HTTPStreamParser.parseRequest(from: Data(rest)) {
                (request.body, request.consumedBytes)
            } else if let response = HTTPStreamParser.parseResponse(from: Data(rest)) {
                (response.body, response.consumedBytes)
            } else {
                nil
            }
            let body = parsed?.body ?? Data(rest[end.upperBound...])
            if !body.isEmpty {
                all.add(Self.body(body, type: fields["content-type"]?.lowercased() ?? "", encoding: fields["content-encoding"]?.lowercased(), opensParts: true), apart: true)
            }
            guard let parsed, parsed.count > 0 else { break }
            rest = rest.dropFirst(parsed.count)
        }
        self = all
    }

    private static func body(_ data: Data, type: String, encoding: String?, opensParts: Bool) -> Self {
        guard !data.isEmpty else { return Self() }
        if type.contains("grpc") || type.contains("proto"), let fields = ProtobufWireDecoder.formatPretty(data: data, contentType: type) {
            return numbered(fields)
        }
        if opensParts, type.contains("multipart/"), let parts = parts(data, type: type) { return parts }
        if let words = words(data, type: type) { return laidOut(words, type: type) }

        if let encoding, encoding != "identity" {
            let opened = HTTPStreamParser.decompressIfNeeded(data, encoding: encoding)
            if opened != data { return body(opened, type: type, encoding: nil, opensParts: opensParts) }
        }
        if data.starts(with: Data("bplist00".utf8)),
           let list = try? PropertyListSerialization.propertyList(from: data, format: nil),
           let xml = try? PropertyListSerialization.data(fromPropertyList: list, format: .xml, options: 0) {
            return laidOut(String(decoding: xml, as: UTF8.self), type: "xml")
        }
        if let fields = ProtobufWireDecoder.formatPretty(data: data, contentType: type) { return numbered(fields) }

        var raw = Self(bytes: data)
        if let encoding, encoding != "identity" { raw.bytes = Bytes(kind: nil, packing: encoding) }
        return raw
    }

    private static func laidOut(_ words: String, type: String) -> Self {
        let start = words.utf8.first { $0 > 0x20 }
        if type.contains("json") || start == UInt8(ascii: "{") || start == UInt8(ascii: "[") || words.hasPrefix(")]}'"), let json = json(words) { return json }
        if type.contains("event-stream") || words.hasPrefix("data:") || words.hasPrefix("event:") { return events(words) }
        if type.contains("x-www-form-urlencoded") { return form(words) }
        // Written by a person, with lines of its own: left alone.
        if hasLongLines(words) {
            if type.contains("css") || type.contains("javascript") || type.contains("ecmascript") { return code(words, isStyle: type.contains("css")) }
            if type.contains("html") || type.contains("xml") || (start == UInt8(ascii: "<") && !type.contains("plain")) {
                return markup(words, isPage: type.contains("html") || words.prefix(200).lowercased().contains("<html"))
            }
        }
        return Self(plain: words)
    }

    // MARK: Words or bytes

    /// The text in it, or nothing if it isn't text. The last letter may have been cut in half.
    private static func words(_ data: Data, type: String) -> String? {
        if data.starts(with: [0xFF, 0xFE]) || data.starts(with: [0xFE, 0xFF]) {
            return String(data: data.prefix(data.count & ~1), encoding: .utf16).flatMap { isText($0) ? evenLines($0) : nil }
        }
        var body = data[...]
        if body.starts(with: [0xEF, 0xBB, 0xBF]) { body = body.dropFirst(3) }
        let isWestern = type.contains("8859-1") || type.contains("windows-1252")
        let half = body.suffix(3).lastIndex { $0 >= 0xC0 }
        let text = String(data: body, encoding: .utf8)
            ?? (isWestern ? String(data: body, encoding: .windowsCP1252) : half.flatMap { String(data: body[..<$0], encoding: .utf8) })
        guard let text, !text.isEmpty, isText(text) else { return nil }
        return evenLines(text)
    }

    private static func isText(_ text: String) -> Bool {
        !text.utf8.contains { $0 < 0x20 && $0 != 0x09 && $0 != 0x0A && $0 != 0x0D && $0 != 0x0C && $0 != 0x1E }
    }

    private static func evenLines(_ text: String) -> String {
        text.utf8.contains(0x0D) ? text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n") : text
    }

    private static func hasLongLines(_ text: String) -> Bool {
        var count = 0
        for byte in text.utf8 {
            count = byte == 0x0A ? 0 : count + 1
            if count > 120 { return true }
        }
        return false
    }

    /// What a file says it is in its first bytes.
    private static func kind(of data: Data) -> String? {
        let head = [UInt8](data.prefix(12))
        func has(_ mark: String, at offset: Int = 0) -> Bool { head.dropFirst(offset).starts(with: mark.utf8) }
        if head.starts(with: [0x89, 0x50, 0x4E, 0x47]) { return "A PNG picture" }
        if head.starts(with: [0xFF, 0xD8, 0xFF]) { return "A JPEG picture" }
        if has("GIF8") { return "A GIF picture" }
        if has("RIFF"), has("WEBP", at: 8) { return "A WebP picture" }
        if has("ftypavif", at: 4) { return "An AVIF picture" }
        if has("ftyp", at: 4) { return "A video" }
        if has("wOF2") || has("wOFF") { return "A font" }
        if has("%PDF") { return "A PDF" }
        if head.starts(with: [0x50, 0x4B, 3, 4]) { return "A ZIP archive" }
        if head.starts(with: [0x1F, 0x8B]) { return "A gzip archive" }
        return nil
    }

    // MARK: Writing

    private mutating func add(_ piece: some StringProtocol) {
        text += piece
        length += piece.utf16.count
    }

    private mutating func add(name: some StringProtocol) {
        let start = length
        add(name)
        names.append(NSRange(location: start, length: length - start))
    }

    private mutating func add(_ other: Self, apart: Bool = false) {
        if apart, length > 0 { add(text.hasSuffix("\n") ? "\n" : "\n\n") }
        names += other.names.map { NSRange(location: $0.location + length, length: $0.length) }
        text += other.text
        length += other.length
        isCut = other.isCut
        if other.bytes != nil { bytes = other.bytes }
    }

    /// Something inside something else: every line of it goes as far in as it belongs.
    private mutating func add(_ other: Self, depth: Int) {
        var from = 0, names = other.names[...]
        for line in other.text.split(separator: "\n", omittingEmptySubsequences: false) {
            newLine(depth)
            let end = from + line.utf16.count
            while let name = names.first, name.location < end {
                self.names.append(NSRange(location: name.location - from + length, length: name.length))
                names.removeFirst()
            }
            add(line)
            from = end + 1
        }
        isCut = other.isCut
    }

    /// Deeper than this, everything lines up: a made-up answer could nest a hundred thousand times.
    private static let deepest = 30
    private static let breaks = (0...deepest).map { "\n" + String(repeating: "  ", count: $0) }

    private mutating func newLine(_ depth: Int) { add(Self.breaks[min(max(depth, 0), Self.deepest)]) }

    // MARK: Forms and fields

    /// "city=Example+Town&days=2", one pair per line.
    private static func form(_ words: String) -> Self {
        var out = Self()
        for pair in words.split(whereSeparator: { $0 == "&" || $0.isNewline }) {
            if out.length > 0 { out.add("\n") }
            let sides = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map { side -> String in
                let plain = side.replacingOccurrences(of: "+", with: " ").removingPercentEncoding
                return plain.flatMap { isShowable($0) ? $0 : nil } ?? String(side)
            }
            guard sides.count == 2 else { out.add(sides[0]); continue }
            out.add(name: sides[0] + ":")
            out.add(" ")
            out.add(value: sides[1])
        }
        return out
    }

    /// Server-sent events: "data: {…}", with what they carry laid out too.
    private static func events(_ words: String) -> Self {
        var out = Self()
        for (index, line) in words.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            if index > 0 { out.add("\n") }
            guard let colon = line.firstIndex(of: ":"), colon > line.startIndex else { out.add(line); continue }
            out.add(name: line[...colon])
            out.add(" ")
            out.add(value: line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces))
        }
        return out
    }

    private mutating func add(value: String) {
        if value.hasPrefix("{") || value.hasPrefix("["), let json = Self.json(value) { add(json) } else { add(value) }
    }

    /// Protocol Buffers don't carry names, only numbers.
    private static func numbered(_ words: String) -> Self {
        var out = Self()
        for (index, line) in words.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            if index > 0 { out.add("\n") }
            let indent = line.prefix { $0 == " " }, rest = line.dropFirst(indent.count)
            let number = rest.prefix { $0.isNumber || $0 == ":" }
            out.add(indent)
            if !number.isEmpty { out.add(name: number) }
            out.add(rest.dropFirst(number.count))
        }
        return out
    }

    /// The parts of an upload, each with its headers.
    private static func parts(_ data: Data, type: String) -> Self? {
        guard let mark = type.range(of: "boundary=") else { return nil }
        let boundary = type[mark.upperBound...].prefix { $0 != ";" }.trimmingCharacters(in: CharacterSet(charactersIn: "\" "))
        guard !boundary.isEmpty else { return nil }
        // The type was made lowercase and the boundary is not, so take it from the body, which starts with it.
        guard let lineEnd = data.range(of: Data("\r\n".utf8)), case let line = Data(data[..<lineEnd.lowerBound]),
              String(decoding: line, as: UTF8.self).lowercased() == "--" + boundary else { return nil }
        var out = Self()
        var rest = data[lineEnd.upperBound...]
        while !rest.isEmpty {
            let next = rest.range(of: Data("\r\n".utf8) + line)
            let part = rest[..<(next?.lowerBound ?? rest.endIndex)]
            if let head = part.range(of: Data("\r\n\r\n".utf8)) {
                var fields = Self(), kind = ""
                for (index, field) in String(decoding: part[..<head.lowerBound], as: UTF8.self).components(separatedBy: "\r\n").enumerated() {
                    if index > 0 { fields.add("\n") }
                    guard let colon = field.firstIndex(of: ":") else { fields.add(field); continue }
                    fields.add(name: field[...colon])
                    fields.add(field[field.index(after: colon)...])
                    if field.lowercased().hasPrefix("content-type:") { kind = field[field.index(after: colon)...].lowercased() }
                }
                out.add(fields, apart: true)
                let inside = Data(part[head.upperBound...])
                if let words = words(inside, type: kind) {
                    out.add(laidOut(words, type: kind), apart: true)
                } else {
                    out.add("\n\n\(Self.kind(of: inside) ?? "Not text"), \(PlainWords.bytes(UInt64(inside.count)))")
                }
            }
            guard let next else { out.isCut = true; break }
            rest = rest[next.upperBound...]
            if rest.starts(with: Data("--".utf8)) { break }
            rest = rest.dropFirst(2)
        }
        out.bytes = nil
        return out.length > 0 ? out : nil
    }

    /// Whether these can be shown as they are. Marks that turn text around or hide it stay written as codes.
    private static func isShowable(_ text: String) -> Bool {
        text.unicodeScalars.allSatisfy { $0 == "\n" || $0 == "\t" || isShowable($0) }
    }

    private static func isShowable(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator: false
        case .spaceSeparator: scalar == " "
        default: true
        }
    }
}

// MARK: - JSON

extension ReadableText {
    /// One value, or several after each other. Nothing if it isn't JSON after all.
    fileprivate static func json(_ words: String) -> Self? {
        var layout = JSONLayout(bytes: Array(words.utf8))
        return layout.run() ? layout.out : nil
    }

    private struct JSONLayout {
        let bytes: [UInt8]
        var at = 0
        var out = ReadableText()
        private var inside: [UInt8] = []
        private var next = Next.value
        /// A short list, or one of only numbers, stays on one line up to here.
        private var inlineEnd = 0

        private enum Next { case value, firstValue, name, firstName, colon, comma }

        init(bytes: [UInt8]) { self.bytes = bytes }

        mutating func run() -> Bool {
            // Some sites put this in front so that other sites can't run their answers as a script.
            for guardWord in [")]}',", ")]}'", "while(1);", "for(;;);"] where bytes.starts(with: guardWord.utf8) {
                out.add(guardWord)
                at = guardWord.utf8.count
                break
            }
            while true {
                while at < bytes.count, [0x20, 0x09, 0x0A, 0x1E].contains(bytes[at]) { at += 1 }
                guard at < bytes.count else { break }
                guard step(bytes[at]) else { return false }
            }
            out.isCut = out.isCut || !inside.isEmpty
            return out.length > 0
        }

        private mutating func step(_ byte: UInt8) -> Bool {
            switch (next, byte) {
            case (.firstValue, UInt8(ascii: "]")), (.firstName, UInt8(ascii: "}")):
                close(byte, isEmpty: true)
            case (.comma, UInt8(ascii: "]")), (.comma, UInt8(ascii: "}")):
                guard inside.last == byte else { return false }
                close(byte, isEmpty: false)
            case (.comma, UInt8(ascii: ",")) where !inside.isEmpty:
                out.add(",")
                if at < inlineEnd { out.add(" ") }
                at += 1
                next = inside.last == UInt8(ascii: "}") ? .name : .value
            case (.colon, UInt8(ascii: ":")):
                at += 1
                next = .value
            case (.firstName, UInt8(ascii: "\"")), (.name, UInt8(ascii: "\"")):
                out.newLine(inside.count)
                out.add(name: string() + ":")
                out.add(" ")
                next = .colon
            case (.value, _), (.firstValue, _):
                return value(byte)
            default:
                // After one whole value, another one can follow.
                return next == .comma && inside.isEmpty && value(byte)
            }
            return true
        }

        private mutating func value(_ byte: UInt8) -> Bool {
            if inside.isEmpty {
                if out.length > 0 { out.add("\n") }
            } else if inside.last == UInt8(ascii: "]"), at >= inlineEnd {
                out.newLine(inside.count)
            }
            switch byte {
            case UInt8(ascii: "{"):
                open(UInt8(ascii: "}"), .firstName)
            case UInt8(ascii: "["):
                inlineEnd = max(inlineEnd, endOfShortList())
                open(UInt8(ascii: "]"), .firstValue)
            case UInt8(ascii: "\""):
                out.add(string())
                next = .comma
            default:
                guard let word = word() else { return false }
                out.add(word)
                next = .comma
            }
            return true
        }

        private mutating func open(_ end: UInt8, _ first: Next) {
            out.add(end == UInt8(ascii: "}") ? "{" : "[")
            inside.append(end)
            at += 1
            next = first
        }

        private mutating func close(_ byte: UInt8, isEmpty: Bool) {
            inside.removeLast()
            if !isEmpty, at >= inlineEnd { out.newLine(inside.count) }
            out.add(byte == UInt8(ascii: "}") ? "}" : "]")
            at += 1
            next = .comma
        }

        /// Where the list starting here ends, if it reads better on one line: a few short things, or only numbers.
        private func endOfShortList() -> Int {
            var index = at + 1, isNumbers = true
            while index < bytes.count {
                switch bytes[index] {
                case UInt8(ascii: "["), UInt8(ascii: "{"): return 0
                // Past the bracket, so that the one closing this list still counts as inside.
                case UInt8(ascii: "]"): return isNumbers || index - at <= 72 ? index + 1 : 0
                case UInt8(ascii: "\""):
                    isNumbers = false
                    index += 1
                    while index < bytes.count, bytes[index] != UInt8(ascii: "\"") { index += bytes[index] == UInt8(ascii: "\\") ? 2 : 1 }
                default: break
                }
                if !isNumbers, index - at > 72 { return 0 }
                index += 1
            }
            return isNumbers ? bytes.count + 1 : 0
        }

        /// A number, true, false or null.
        private mutating func word() -> String? {
            let start = at
            while at < bytes.count, ![0x20, 0x09, 0x0A, 0x1E, UInt8(ascii: ","), UInt8(ascii: "]"), UInt8(ascii: "}"), UInt8(ascii: "["), UInt8(ascii: "{")].contains(bytes[at]) { at += 1 }
            let word = String(decoding: bytes[start..<at], as: UTF8.self)
            if ["true", "false", "null", "NaN", "Infinity", "-Infinity"].contains(word) { return word }
            if let first = word.utf8.first, first == UInt8(ascii: "-") || (0x30...0x39).contains(first),
               word.utf8.allSatisfy({ (0x30...0x39).contains($0) || "+-.eE".utf8.contains($0) }) { return word }
            let isHalf = at == bytes.count && !inside.isEmpty && ["true", "false", "null"].contains { $0.hasPrefix(word) }
            return isHalf ? word : nil
        }

        /// With its quotes. Letters written as codes become letters again.
        private mutating func string() -> String {
            let start = at
            var hasCodes = false
            at += 1
            while at < bytes.count, bytes[at] != UInt8(ascii: "\"") {
                if bytes[at] == UInt8(ascii: "\\") {
                    hasCodes = true
                    at += 1
                }
                at += 1
            }
            if at >= bytes.count {
                at = bytes.count
                out.isCut = true
            } else {
                at += 1
            }
            let raw = bytes[start..<at]
            return hasCodes ? Self.spelledOut(raw) : String(decoding: raw, as: UTF8.self)
        }

        private static func spelledOut(_ raw: ArraySlice<UInt8>) -> String {
            var result: [UInt8] = []
            result.reserveCapacity(raw.count)
            var index = raw.startIndex
            func unit(at index: Int) -> UInt32? {
                guard index + 6 <= raw.endIndex, raw[index] == UInt8(ascii: "\\"), raw[index + 1] == UInt8(ascii: "u") else { return nil }
                return UInt32(String(decoding: raw[(index + 2)..<(index + 6)], as: UTF8.self), radix: 16)
            }
            while index < raw.endIndex {
                guard raw[index] == UInt8(ascii: "\\"), index + 1 < raw.endIndex else {
                    result.append(raw[index])
                    index += 1
                    continue
                }
                if raw[index + 1] == UInt8(ascii: "/") {
                    result.append(UInt8(ascii: "/"))
                    index += 2
                } else if var code = unit(at: index) {
                    var size = 6
                    if (0xD800..<0xDC00).contains(code), let low = unit(at: index + 6), (0xDC00..<0xE000).contains(low) {
                        code = 0x10000 + (code - 0xD800) << 10 + (low - 0xDC00)
                        size = 12
                    }
                    if let scalar = Unicode.Scalar(code), scalar != "\"", scalar != "\\", isShowable(scalar) {
                        result.append(contentsOf: String(scalar).utf8)
                    } else {
                        result.append(contentsOf: raw[index..<(index + size)])
                    }
                    index += size
                } else {
                    result.append(contentsOf: raw[index...(index + 1)])
                    index += 2
                }
            }
            return String(decoding: result, as: UTF8.self)
        }
    }
}

// MARK: - Pages and code that were squeezed onto one line

extension ReadableText {
    /// HTML and XML: one tag per line, with short ones and their text together.
    fileprivate static func markup(_ words: String, isPage: Bool) -> Self {
        let bytes = Array(words.utf8)
        var out = Self()
        var open: [String] = []
        var at = 0

        func text(_ range: Range<Int>) -> String { String(decoding: bytes[range], as: UTF8.self) }
        func find(_ mark: String, from start: Int) -> Int? {
            let mark = Array(mark.utf8)
            var index = start
            while index + mark.count <= bytes.count {
                if bytes[index] == mark[0], bytes[index..<(index + mark.count)].elementsEqual(mark, by: { $0 == $1 || $0 | 0x20 == $1 }) { return index }
                index += 1
            }
            return nil
        }
        /// Just past the ">" of the tag starting here. One inside quotes doesn't count.
        func endOfTag(from start: Int) -> Int {
            var index = start, quote: UInt8 = 0
            while index < bytes.count {
                let byte = bytes[index]
                if quote != 0 { if byte == quote { quote = 0 } }
                else if byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "'") { quote = byte }
                else if byte == UInt8(ascii: ">") { return index + 1 }
                index += 1
            }
            return bytes.count
        }
        func name(from start: Int) -> String {
            var index = start
            while index < bytes.count, bytes[index] > 0x20, bytes[index] != UInt8(ascii: ">"), bytes[index] != UInt8(ascii: "/") { index += 1 }
            return text(start..<index).lowercased()
        }
        func startLine() { if out.length > 0 { out.newLine(open.count) } }

        while at < bytes.count {
            let after = at + 1 < bytes.count ? bytes[at + 1] : 0
            guard bytes[at] == UInt8(ascii: "<"), after | 0x20 >= 0x61 && after | 0x20 <= 0x7A || "/!?".utf8.contains(after) else {
                var end = at + 1
                while end < bytes.count, bytes[end] != UInt8(ascii: "<") { end += 1 }
                for line in text(at..<end).split(separator: "\n") {
                    let line = line.trimmingCharacters(in: .whitespaces)
                    if !line.isEmpty { startLine(); out.add(line) }
                }
                at = end
                continue
            }
            if after == UInt8(ascii: "!") || after == UInt8(ascii: "?") {
                let isNote = bytes[at...].starts(with: "<!--".utf8), isText = bytes[at...].starts(with: "<![CDATA[".utf8)
                let mark = isNote ? "-->" : isText ? "]]>" : nil
                let end = mark.map { mark in find(mark, from: at).map { $0 + 3 } ?? bytes.count } ?? endOfTag(from: at)
                startLine()
                if isText { out.add(text(at..<end)) } else { out.add(name: text(at..<end)) }
                at = end
                continue
            }
            let end = endOfTag(from: at)
            if after == UInt8(ascii: "/") {
                // Pages leave tags open. Closing one closes everything still open inside it.
                if let level = open.lastIndex(of: name(from: at + 2)) { open.removeSubrange(level...) }
                startLine()
                out.add(name: text(at..<end))
                at = end
                continue
            }
            let tag = name(from: at + 1)
            if isPage, open.last == tag, ["li", "p", "tr", "td", "th", "option", "dt", "dd"].contains(tag) { open.removeLast() }
            startLine()
            out.add(name: text(at..<end))
            at = end
            if end >= 2, bytes[end - 2] == UInt8(ascii: "/") { continue }
            if isPage, ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"].contains(tag) { continue }

            if isPage, ["script", "style", "pre", "textarea"].contains(tag) {
                let close = find("</" + tag, from: at) ?? bytes.count
                let inside = text(at..<close)
                if !inside.allSatisfy(\.isWhitespace) {
                    if tag == "script" || tag == "style" {
                        let laid = json(inside) ?? (hasLongLines(inside) || !inside.contains("\n") ? code(inside, isStyle: tag == "style") : nil)
                        out.add(laid ?? Self(plain: inside.trimmingCharacters(in: .whitespacesAndNewlines)), depth: open.count + 1)
                    } else {
                        out.add("\n")
                        out.add(inside.trimmingCharacters(in: .newlines))
                    }
                    startLine()
                }
                let last = endOfTag(from: close)
                out.add(name: text(close..<last))
                at = last
                continue
            }
            // Nothing but a few words inside: all on one line.
            var close = at
            while close < bytes.count, bytes[close] != UInt8(ascii: "<"), bytes[close] != 0x0A, close - at <= 90 { close += 1 }
            if close + 1 < bytes.count, bytes[close] == UInt8(ascii: "<"), bytes[close + 1] == UInt8(ascii: "/"), name(from: close + 2) == tag {
                let last = endOfTag(from: close)
                out.add(text(at..<close))
                out.add(name: text(close..<last))
                at = last
                continue
            }
            open.append(tag)
        }
        return out
    }

    /// Scripts and styles: a new line after each statement, and one step in inside braces.
    fileprivate static func code(_ words: String, isStyle: Bool) -> Self {
        let bytes = Array(words.utf8)
        var out = Self()
        // How many round brackets are open inside each pair of braces: "for (;;)" stays on its line.
        var round = [0]
        var at = 0, start = 0
        var last: UInt8 = 0

        func write(to end: Int) {
            if end > start { out.add(String(decoding: bytes[start..<end], as: UTF8.self)) }
            start = end
        }
        func skipSpace() {
            while at < bytes.count, bytes[at] <= 0x20 { at += 1 }
            start = at
        }
        /// Just past the quote that ends what starts here.
        func endOfQuote(_ quote: UInt8) -> Int {
            var index = at + 1, isInSet = false, braces = 0
            while index < bytes.count {
                let byte = bytes[index]
                if byte == UInt8(ascii: "\\") { index += 2; continue }
                if quote == UInt8(ascii: "`") {
                    if byte == UInt8(ascii: "{"), braces > 0 || bytes[index - 1] == UInt8(ascii: "$") { braces += 1 }
                    if byte == UInt8(ascii: "}"), braces > 0 { braces -= 1 }
                } else if byte == 0x0A {
                    return index
                }
                if quote == UInt8(ascii: "/") {
                    if byte == UInt8(ascii: "[") { isInSet = true }
                    if byte == UInt8(ascii: "]") { isInSet = false }
                }
                if byte == quote, !isInSet, braces == 0 { return index + 1 }
                index += 1
            }
            return bytes.count
        }

        while at < bytes.count {
            let byte = bytes[at], after = at + 1 < bytes.count ? bytes[at + 1] : 0
            switch byte {
            case UInt8(ascii: "\""), UInt8(ascii: "'"), UInt8(ascii: "`"):
                at = endOfQuote(byte)
            case UInt8(ascii: "/") where after == UInt8(ascii: "*"):
                at += 2
                while at < bytes.count, !(bytes[at] == UInt8(ascii: "/") && bytes[at - 1] == UInt8(ascii: "*")) { at += 1 }
                at = min(at + 1, bytes.count)
            case UInt8(ascii: "/") where after == UInt8(ascii: "/") && !isStyle:
                while at < bytes.count, bytes[at] != 0x0A { at += 1 }
            // A slash after one of these can't be a division, so it starts a pattern.
            case UInt8(ascii: "/") where !isStyle && (last == 0 || "(,=:[!&|?{};+".utf8.contains(last)):
                at = endOfQuote(byte)
            case UInt8(ascii: "("), UInt8(ascii: ")"):
                round[round.count - 1] = max(0, round[round.count - 1] + (byte == UInt8(ascii: "(") ? 1 : -1))
                at += 1
            case UInt8(ascii: "{"):
                at += 1
                write(to: at)
                skipSpace()
                if at < bytes.count, bytes[at] == UInt8(ascii: "}") {
                    at += 1
                } else {
                    round.append(0)
                    out.newLine(round.count - 1)
                }
            case UInt8(ascii: "}"):
                write(to: at)
                if round.count > 1 { round.removeLast() }
                out.newLine(round.count - 1)
                at += 1
                write(to: at)
                skipSpace()
                let rest = bytes[at...]
                let goesOn = rest.first.map { (isStyle ? ",;)" : ",;).]").utf8.contains($0) } ?? true
                    || ["else", "catch", "finally", "while"].contains { rest.starts(with: $0.utf8) }
                if goesOn { if rest.first.map({ $0 >= 0x61 }) == true { out.add(" ") } } else if rest.first != UInt8(ascii: "}") { out.newLine(round.count - 1) }
            case UInt8(ascii: ";") where round[round.count - 1] == 0, 0x0A:
                if byte != 0x0A { at += 1 }
                write(to: at)
                skipSpace()
                if at < bytes.count, bytes[at] != UInt8(ascii: "}") { out.newLine(round.count - 1) }
            default:
                at += 1
            }
            if byte > 0x20 { last = byte }
        }
        write(to: bytes.count)
        return out
    }
}
