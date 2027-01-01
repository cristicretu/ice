import Foundation

/// JSON whose fields stay in the order they were written in, as short as it can be: whoever reads it pays for every word.
///
/// Names, addresses and contents come from strangers. Written out here, they have lost everything that can't be seen, so
/// that nothing is said to a program that a person looking at the same answer wouldn't notice.
public enum JSON: Hashable, Sendable {
    case null
    case bool(Bool)
    case whole(Int64)
    case number(Double)
    case text(String)
    case list([JSON])
    case object([Field])

    public struct Field: Hashable, Sendable {
        public let name: String
        public let value: JSON
    }

    /// Fields without a value are left out.
    public static func fields(_ fields: KeyValuePairs<String, JSON?>) -> JSON {
        .object(fields.compactMap { name, value in value.map { Field(name: name, value: $0) } })
    }

    public static func amount(_ bytes: UInt64) -> JSON { .whole(Int64(clamping: bytes)) }

    /// Nil when there is nothing in it, so that the field goes.
    public static func texts(_ texts: [String]) -> JSON? { texts.isEmpty ? nil : .list(texts.map(JSON.text)) }

    public subscript(name: String) -> JSON? {
        guard case .object(let fields) = self else { return nil }
        return fields.first { $0.name == name }?.value
    }

    public var string: String? { if case .text(let text) = self { text } else { nil } }
    public var fields: [Field]? { if case .object(let fields) = self { fields } else { nil } }
    public var items: [JSON]? { if case .list(let items) = self { items } else { nil } }

    // MARK: Writing

    /// On one line, as the messages between an agent and its tools have to be.
    public var line: String {
        var out = ""
        write(to: &out, indent: nil)
        return out
    }

    /// One field per line, for people.
    public var page: String {
        var out = ""
        write(to: &out, indent: 0)
        return out
    }

    private func write(to out: inout String, indent: Int?) {
        func all<Item>(_ items: [Item], _ open: Character, _ close: Character, _ write: (Item, inout String) -> Void) {
            out.append(open)
            for (index, item) in items.enumerated() {
                if index > 0 { out.append(",") }
                if let indent { out += "\n" + String(repeating: "  ", count: indent + 1) }
                write(item, &out)
            }
            if let indent, !items.isEmpty { out += "\n" + String(repeating: "  ", count: indent) }
            out.append(close)
        }
        switch self {
        case .null: out += "null"
        case .bool(let value): out += value ? "true" : "false"
        case .whole(let value): out += String(value)
        case .number(let value): out += value.isFinite ? (value == value.rounded() && value.magnitude < 1e15 ? String(Int64(value)) : String(value)) : "null"
        case .text(let text): Self.write(text, to: &out)
        case .list(let items): all(items, "[", "]") { $0.write(to: &$1, indent: indent.map { $0 + 1 }) }
        case .object(let fields): all(fields, "{", "}") {
            Self.write($0.name, to: &$1)
            $1 += indent == nil ? ":" : ": "
            $0.value.write(to: &$1, indent: indent.map { $0 + 1 })
        }
        }
    }

    private static func write(_ text: String, to out: inout String) {
        out.append("\"")
        for scalar in text.visible.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\t": out += "\\t"
            default: out.unicodeScalars.append(scalar)
            }
        }
        out.append("\"")
    }
}

extension JSON: ExpressibleByStringLiteral, ExpressibleByBooleanLiteral, ExpressibleByIntegerLiteral, ExpressibleByArrayLiteral, ExpressibleByDictionaryLiteral {
    public init(stringLiteral value: String) { self = .text(value) }
    public init(booleanLiteral value: Bool) { self = .bool(value) }
    public init(integerLiteral value: Int64) { self = .whole(value) }
    public init(arrayLiteral elements: JSON...) { self = .list(elements) }
    public init(dictionaryLiteral elements: (String, JSON)...) { self = .object(elements.map { Field(name: $0, value: $1) }) }
}

extension JSON: Decodable {
    private struct Name: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
    }

    public init(from decoder: any Decoder) throws {
        if let object = try? decoder.container(keyedBy: Name.self) {
            self = .object(try object.allKeys.map { Field(name: $0.stringValue, value: try object.decode(JSON.self, forKey: $0)) })
        } else if var list = try? decoder.unkeyedContainer() {
            var items: [JSON] = []
            while !list.isAtEnd { items.append(try list.decode(JSON.self)) }
            self = .list(items)
        } else {
            let value = try decoder.singleValueContainer()
            self = if value.decodeNil() { .null }
            else if let bool = try? value.decode(Bool.self) { .bool(bool) }
            else if let whole = try? value.decode(Int64.self) { .whole(whole) }
            else if let number = try? value.decode(Double.self) { .number(number) }
            else { .text(try value.decode(String.self)) }
        }
    }

    public init(parsing data: Data) throws { self = try JSONDecoder().decode(JSON.self, from: data) }
}

extension String {
    /// Without marks that turn the direction of writing, take no room, or tell a terminal what to do.
    public var visible: String {
        guard utf8.contains(where: { $0 < 0x20 || $0 >= 0x7F }) else { return self }
        var out = String.UnicodeScalarView()
        for scalar in unicodeScalars {
            if scalar.properties.isDefaultIgnorableCodePoint { continue }
            switch scalar.properties.generalCategory {
            case .control where scalar != "\n" && scalar != "\t", .format, .privateUse: continue
            case .lineSeparator, .paragraphSeparator: out.append("\n")
            default: out.append(scalar)
            }
        }
        return String(out)
    }

    /// The beginning, and that it is one.
    func shortened(to length: Int) -> String { count > length ? prefix(length) + "…" : self }
}
