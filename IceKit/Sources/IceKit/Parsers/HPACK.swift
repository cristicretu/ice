import Foundation

/// HPACK (RFC 7541): how HTTP/2 writes headers. Most of them only point into a table of the ones sent before, so a
/// single block that is missed or read wrongly makes every later one wrong too.
public enum HPACK {
    /// What one side has sent, newest first.
    public struct Table: Sendable {
        private struct Entry: Sendable {
            let name: String
            let value: String
            let size: Int
        }

        /// The size both sides start with. The sender announces another one inside a block.
        static let standardSize = 4_096
        /// Browsers announce 64 KB. Nobody was seen going further than that.
        static let largestSize = 256 * 1024

        /// Oldest first, so that adding is cheap. What's before `first` has been dropped already.
        private var entries: [Entry] = []
        private var first = 0
        private(set) var size = 0
        private(set) var limit = Table.standardSize

        public init() {}

        public var count: Int { entries.count - first }

        /// `index` counts from 0, the newest.
        func entry(at index: Int) -> (name: String, value: String)? {
            guard index >= 0, index < count else { return nil }
            let entry = entries[entries.count - 1 - index]
            return (entry.name, entry.value)
        }

        /// `length` is what the name and the value took as bytes. The standard adds 32 to each.
        mutating func add(name: String, value: String, length: Int) {
            let size = length + 32
            shrink(to: limit - size)
            // One that is larger than the whole table empties it and isn't kept.
            guard size <= limit else { return }
            entries.append(Entry(name: name, value: value, size: size))
            self.size += size
        }

        mutating func setLimit(_ new: Int) {
            limit = new
            shrink(to: new)
        }

        private mutating func shrink(to target: Int) {
            while size > max(target, 0), first < entries.count {
                size -= entries[first].size
                first += 1
            }
            if first == entries.count {
                entries.removeAll(keepingCapacity: true)
                first = 0
            } else if first > 64, first > entries.count / 2 {
                entries.removeFirst(first)
                first = 0
            }
        }
    }

    /// Enough for what any server accepts. One byte can stand for a header of thousands, so the result needs a limit
    /// of its own. The table is kept up to date past it.
    static let largestList = 256 * 1024

    /// Nil when the block can't be read. The table is of no use from then on.
    public static func decode(_ block: Data, table: inout Table) -> [HTTPHeader]? {
        block.withUnsafeBytes { decode($0, table: &table) }
    }

    static func decode(_ bytes: UnsafeRawBufferPointer, table: inout Table) -> [HTTPHeader]? {
        var reader = Reader(bytes: bytes)
        var headers: [HTTPHeader] = [], length = 0

        func keep(_ name: String, _ value: String) {
            length += name.utf8.count + value.utf8.count + 32
            if length <= largestList { headers.append(HTTPHeader(name: name, value: value)) }
        }

        while let byte = reader.peek {
            if byte & 0x80 != 0 {
                // One that was sent before.
                guard let index = reader.number(bits: 7), let known = lookUp(index, in: table) else { return nil }
                keep(known.name, known.value)
            } else if byte & 0xE0 == 0x20 {
                guard let limit = reader.number(bits: 5), limit <= Table.largestSize else { return nil }
                table.setLimit(limit)
            } else {
                // A new one, which joins the table when its first bits are 01.
                let joins = byte & 0xC0 == 0x40
                guard let index = reader.number(bits: joins ? 6 : 4) else { return nil }
                var name = "", nameLength = 0
                if index == 0 {
                    guard let read = reader.text() else { return nil }
                    (name, nameLength) = read
                } else {
                    guard let known = lookUp(index, in: table) else { return nil }
                    name = known.name
                    nameLength = name.utf8.count
                }
                guard let (value, valueLength) = reader.text() else { return nil }
                keep(name, value)
                if joins { table.add(name: name, value: value, length: nameLength + valueLength) }
            }
        }
        return headers
    }

    private static func lookUp(_ index: Int, in table: Table) -> (name: String, value: String)? {
        guard index > 0 else { return nil }
        return index <= staticTable.count ? staticTable[index - 1] : table.entry(at: index - staticTable.count - 1)
    }

    private struct Reader {
        let bytes: UnsafeRawBufferPointer
        var position = 0

        var peek: UInt8? { position < bytes.count ? bytes[position] : nil }

        /// The first byte holds `bits` of it. When they are all ones, the rest follows seven bits at a time.
        mutating func number(bits: Int) -> Int? {
            guard let byte = peek else { return nil }
            position += 1
            let mask = 1 << bits - 1
            var value = Int(byte) & mask, shift = 0
            guard value == mask else { return value }
            while let next = peek {
                position += 1
                value += Int(next & 0x7F) << shift
                shift += 7
                if next & 0x80 == 0 { return value }
                if shift > 28 { return nil }
            }
            return nil
        }

        /// The length is that of the bytes, which can differ from the text's when they aren't UTF-8.
        mutating func text() -> (String, Int)? {
            guard let byte = peek, let count = number(bits: 7), count <= bytes.count - position else { return nil }
            let part = UnsafeRawBufferPointer(rebasing: bytes[position..<(position + count)])
            position += count
            guard byte & 0x80 != 0 else { return (String(decoding: part, as: UTF8.self), count) }
            guard let plain = Huffman.decode(part) else { return nil }
            return (String(decoding: plain, as: UTF8.self), plain.count)
        }
    }

    // MARK: Writing, for the tests

    /// Every header in full, without the table.
    static func encode(_ headers: [(String, String)]) -> Data {
        var out = Data()
        for (name, value) in headers {
            if let index = staticTable.firstIndex(where: { $0.name == name && $0.value == value }) {
                encode(index + 1, bits: 7, first: 0x80, into: &out)
                continue
            }
            if let index = staticTable.firstIndex(where: { $0.name == name }) {
                encode(index + 1, bits: 4, first: 0x00, into: &out)
            } else {
                out.append(0x00)
                encode(name, into: &out)
            }
            encode(value, into: &out)
        }
        return out
    }

    static func encode(_ value: Int, bits: Int, first: UInt8, into out: inout Data) {
        let mask = 1 << bits - 1
        guard value >= mask else { return out.append(first | UInt8(value)) }
        out.append(first | UInt8(mask))
        var rest = value - mask
        while rest >= 128 {
            out.append(UInt8(rest % 128 + 128))
            rest /= 128
        }
        out.append(UInt8(rest))
    }

    static func encode(_ text: String, into out: inout Data) {
        encode(text.utf8.count, bits: 7, first: 0x00, into: &out)
        out.append(contentsOf: Array(text.utf8))
    }

    // RFC 7541 Appendix A Static Table (indices 1..61)
    static let staticTable: [(name: String, value: String)] = [
        (":authority", ""),
        (":method", "GET"),
        (":method", "POST"),
        (":path", "/"),
        (":path", "/index.html"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "200"),
        (":status", "204"),
        (":status", "206"),
        (":status", "304"),
        (":status", "400"),
        (":status", "404"),
        (":status", "500"),
        ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"),
        ("accept-language", ""),
        ("accept-ranges", ""),
        ("accept", ""),
        ("access-control-allow-origin", ""),
        ("age", ""),
        ("allow", ""),
        ("authorization", ""),
        ("cache-control", ""),
        ("content-disposition", ""),
        ("content-encoding", ""),
        ("content-language", ""),
        ("content-length", ""),
        ("content-location", ""),
        ("content-range", ""),
        ("content-type", ""),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("expect", ""),
        ("expires", ""),
        ("from", ""),
        ("host", ""),
        ("if-match", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("if-range", ""),
        ("if-unmodified-since", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("max-forwards", ""),
        ("proxy-authenticate", ""),
        ("proxy-authorization", ""),
        ("range", ""),
        ("referer", ""),
        ("refresh", ""),
        ("retry-after", ""),
        ("server", ""),
        ("set-cookie", ""),
        ("strict-transport-security", ""),
        ("transfer-encoding", ""),
        ("user-agent", ""),
        ("vary", ""),
        ("via", ""),
        ("www-authenticate", "")
    ]
}

// MARK: - Huffman (RFC 7541 Appendix B)

private enum Huffman {
    private struct Node {
        var next: (Int16, Int16) = (-1, -1)
        var symbol: Int16 = -1
    }

    // Complete RFC 7541 Appendix B (code, bitLength) for symbols 0..255
    private static let codes: [(UInt32, UInt8)] = [
        (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28),(0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28),
        (0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28),(0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28),
        (0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28),(0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28),
        (0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28),(0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28),
        (0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12),(0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11),
        (0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11),(0xfa,8),(0x16,6),(0x17,6),(0x18,6),
        (0x0,5),(0x1,5),(0x2,5),(0x19,6),(0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6),
        (0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8),(0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10),
        (0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7),(0x5f,7),(0x60,7),(0x61,7),(0x62,7),
        (0x63,7),(0x64,7),(0x65,7),(0x66,7),(0x67,7),(0x68,7),(0x69,7),(0x6a,7),
        (0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7),(0x6f,7),(0x70,7),(0x71,7),(0x72,7),
        (0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13),(0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6),
        (0x7ffd,15),(0x3,5),(0x23,6),(0x4,5),(0x24,6),(0x5,5),(0x25,6),(0x26,6),
        (0x27,6),(0x6,5),(0x74,7),(0x75,7),(0x28,6),(0x29,6),(0x2a,6),(0x7,5),
        (0x2b,6),(0x76,7),(0x2c,6),(0x8,5),(0x9,5),(0x2d,6),(0x77,7),(0x78,7),
        (0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15),(0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28),
        (0xfffe6,20),(0x3fffd2,22),(0xfffe7,20),(0xfffe8,20),(0x3fffd3,22),(0x3fffd4,22),(0x3fffd5,22),(0x7fffd9,23),
        (0x3fffd6,22),(0x7fffda,23),(0x7fffdb,23),(0x7fffdc,23),(0x7fffdd,23),(0x7fffde,23),(0xffffeb,24),(0x7fffdf,23),
        (0xffffec,24),(0xffffed,24),(0x3fffd7,22),(0x7fffe0,23),(0xffffee,24),(0x7fffe1,23),(0x7fffe2,23),(0x7fffe3,23),
        (0x7fffe4,23),(0x1fffdc,21),(0x3fffd8,22),(0x7fffe5,23),(0x3fffd9,22),(0x7fffe6,23),(0x7fffe7,23),(0xffffef,24),
        (0x3fffda,22),(0x1fffdd,21),(0xfffe9,20),(0x3fffdb,22),(0x3fffdc,22),(0x7fffe8,23),(0x7fffe9,23),(0x1fffde,21),
        (0x7fffea,23),(0x3fffdd,22),(0x3fffde,22),(0xfffff0,24),(0x1fffdf,21),(0x3fffdf,22),(0x7fffeb,23),(0x7fffec,23),
        (0x1fffe0,21),(0x1fffe1,21),(0x3fffe0,22),(0x1fffe2,21),(0x7fffed,23),(0x3fffe1,22),(0x7fffee,23),(0x7fffef,23),
        (0xfffea,20),(0x3fffe2,22),(0x3fffe3,22),(0x3fffe4,22),(0x7ffff0,23),(0x3fffe5,22),(0x3fffe6,22),(0x7ffff1,23),
        (0x3ffffe0,26),(0x3ffffe1,26),(0xfffeb,20),(0x7fff1,19),(0x3fffe7,22),(0x7ffff2,23),(0x3fffe8,22),(0x1ffffec,25),
        (0x3ffffe2,26),(0x3ffffe3,26),(0x3ffffe4,26),(0x7ffffde,27),(0x7ffffdf,27),(0x3ffffe5,26),(0xfffff1,24),(0x1ffffed,25),
        (0x7fff2,19),(0x1fffe3,21),(0x3ffffe6,26),(0x7ffffe0,27),(0x7ffffe1,27),(0x3ffffe7,26),(0x7ffffe2,27),(0xfffff2,24),
        (0x1fffe4,21),(0x1fffe5,21),(0x3ffffe8,26),(0x3ffffe9,26),(0xffffffd,28),(0x7ffffe3,27),(0x7ffffe4,27),(0x7ffffe5,27),
        (0xfffec,20),(0xfffff3,24),(0xfffed,20),(0x1fffe6,21),(0x3fffe9,22),(0x1fffe7,21),(0x1fffe8,21),(0x7ffff3,23),
        (0x3fffea,22),(0x3fffeb,22),(0x1ffffee,25),(0x1ffffef,25),(0xfffff4,24),(0xfffff5,24),(0x3ffffea,26),(0x7ffff4,23),
        (0x3ffffeb,26),(0x7ffffe6,27),(0x3ffffec,26),(0x3ffffed,26),(0x7ffffe7,27),(0x7ffffe8,27),(0x7ffffe9,27),(0x7ffffea,27),
        (0x7ffffeb,27),(0xffffffe,28),(0x7ffffec,27),(0x7ffffed,27),(0x7ffffee,27),(0x7ffffef,27),(0x7fffff0,27),(0x3ffffee,26)
    ]

    private static let nodes: [Node] = {
        var nodes = [Node()]
        for (symbol, (code, bits)) in codes.enumerated() {
            var at = 0
            for shift in stride(from: Int(bits) - 1, through: 0, by: -1) {
                let isOne = (code >> shift) & 1 == 1
                var next = isOne ? nodes[at].next.1 : nodes[at].next.0
                if next < 0 {
                    next = Int16(nodes.count)
                    nodes.append(Node())
                    if isOne { nodes[at].next.1 = next } else { nodes[at].next.0 = next }
                }
                at = Int(next)
            }
            nodes[at].symbol = Int16(symbol)
        }
        return nodes
    }()

    /// Nil for a sequence that stands for nothing.
    static func decode(_ bytes: UnsafeRawBufferPointer) -> [UInt8]? {
        nodes.withUnsafeBufferPointer { nodes in
            var out: [UInt8] = []
            out.reserveCapacity(bytes.count * 8 / 5)
            var at = 0, unused = 0
            for byte in bytes {
                for shift in stride(from: 7, through: 0, by: -1) {
                    let next = (byte >> shift) & 1 == 1 ? nodes[at].next.1 : nodes[at].next.0
                    guard next >= 0 else { return nil }
                    at = Int(next)
                    unused += 1
                    guard nodes[at].symbol >= 0 else { continue }
                    out.append(UInt8(nodes[at].symbol))
                    (at, unused) = (0, 0)
                }
            }
            // The last byte is filled up with ones.
            return unused < 8 ? out : nil
        }
    }
}
