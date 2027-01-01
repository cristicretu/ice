import Foundation
import Testing
@testable import IceKit

/// The same numbers every time, so a failure can be repeated.
struct Dice: RandomNumberGenerator {
    var state: UInt64
    init(_ seed: UInt64) { state = seed &* 0x9E37_79B9_7F4A_7C15 | 1 }
    mutating func next() -> UInt64 {
        state ^= state << 13
        state ^= state >> 7
        state ^= state << 17
        return state
    }
}

/// What both sides say, in turns.
struct Conversation {
    var turns: [(sent: Bool, bytes: Data)] = []
    func sending(_ text: String) -> Self { sending(Data(text.utf8)) }
    func receiving(_ text: String) -> Self { receiving(Data(text.utf8)) }
    func sending(_ bytes: Data) -> Self { Self(turns: turns + [(true, bytes)]) }
    func receiving(_ bytes: Data) -> Self { Self(turns: turns + [(false, bytes)]) }

    /// Cut into pieces of at most `most` bytes.
    func read(by reader: TrafficReader, most: Int = .max, dice: inout Dice) -> [HTTPExchange] {
        var out: [HTTPExchange] = []
        for turn in turns {
            var rest = turn.bytes[...]
            while !rest.isEmpty {
                let piece = rest.prefix(most == .max ? .max : Int.random(in: 1...most, using: &dice))
                out += reader.feed(piece, sent: turn.sent)
                rest = rest.dropFirst(piece.count)
            }
        }
        return out + reader.finish()
    }
}

/// What a reader can tell apart.
private func summary(_ exchanges: [HTTPExchange]) -> [String] {
    exchanges.map { exchange in
        let frames = exchange.webSocketFrames.map { "\($0.isOutbound) \($0.opcode) \($0.payloadSize) \($0.payloadPreview)" }
        return "\(exchange.method) \(exchange.host ?? "") \(exchange.path) \(exchange.statusCode ?? 0) "
            + "\(exchange.requestBodyTotalBytes) \(exchange.requestBody.base64EncodedString()) \(exchange.responseBodyTotalBytes) \(exchange.responseBody.base64EncodedString()) "
            + "\(exchange.requestHeaders.count) \(exchange.responseHeaders.count) \(frames)"
    }
}

@Suite("Reading decrypted traffic")
struct TrafficReaderTests {
    private func reader(limit: Int = 262_144, room: BodyRoom = .shared) -> TrafficReader {
        TrafficReader(host: "example.com", isDecrypted: true, bodyLimit: limit, room: room)
    }

    /// Reads it in one go, checks that every way of cutting it up gives the same, and that no memory stays taken.
    private func read(_ conversation: Conversation, limit: Int = 262_144, isHTTP2: Bool = false) -> [HTTPExchange] {
        let room = BodyRoom(bytes: 8 * 1024 * 1024), before = room.free
        var dice = Dice(7)
        func once(_ most: Int) -> [HTTPExchange] {
            let reader = reader(limit: limit, room: room)
            if isHTTP2 { reader.expectHTTP2() }
            return conversation.read(by: reader, most: most, dice: &dice)
        }
        let whole = once(.max)
        let isLong = conversation.turns.contains { $0.bytes.count > 500_000 }
        for most in isLong ? [5_000, 70_000] : [1, 2, 3, 7, 64, 1_000, 5_000] {
            #expect(summary(once(most)) == summary(whole), "In pieces of up to \(most)")
        }
        #expect(room.free == before)
        return whole
    }

    // MARK: HTTP/1

    private static let hints = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n"

    @Test func `Several requests on one connection each get their own answer`() {
        let exchanges = read(Conversation()
            .sending("GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n")
            .receiving("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst")
            .sending("POST /two HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
            .receiving("HTTP/1.1 100 Continue\r\n\r\n")
            .sending("body")
            .receiving(Self.hints + "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n6;x=y\r\nsecond\r\n1\r\n!\r\n0\r\nTrailer: yes\r\n\r\n")
            .sending("HEAD /three HTTP/1.1\r\nHost: a.example\r\n\r\n")
            .receiving("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n")
            .sending("GET /four HTTP/1.1\r\nHost: a.example\r\n\r\n")
            .receiving("HTTP/1.1 304 Not Modified\r\nContent-Length: 77\r\n\r\n")
            .sending("PUT /five HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
            .receiving("HTTP/1.1 204 No Content\r\n\r\n"))
        #expect(exchanges.map(\.path) == ["/one", "/two", "/three", "/four", "/five"])
        #expect(exchanges.map(\.statusCode) == [200, 201, 200, 304, 204])
        #expect(exchanges.map { String(decoding: $0.responseBody, as: UTF8.self) } == ["first", "second!", "", "", ""])
        #expect(exchanges.map { String(decoding: $0.requestBody, as: UTF8.self) } == ["", "body", "", "", "abc"])
    }

    @Test func `Requests that were sent together are matched in order`() {
        let exchanges = read(Conversation()
            .sending("GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\nGET /c HTTP/1.1\r\nHost: x\r\n\r\n")
            .receiving("HTTP/1.1 200 A\r\nContent-Length: 1\r\n\r\naHTTP/1.1 404 B\r\nContent-Length: 1\r\n\r\nbHTTP/1.1 500 C\r\nContent-Length: 1\r\n\r\nc"))
        #expect(exchanges.map { "\($0.path) \($0.statusCode ?? 0)" } == ["/a 200", "/b 404", "/c 500"])
    }

    @Test func `A download larger than what is kept doesn’t hide what comes after it`() {
        let long = String(repeating: "x", count: 1_000_000)
        let exchanges = read(Conversation()
            .sending("GET /film HTTP/1.1\r\nHost: x\r\n\r\n")
            .receiving("HTTP/1.1 200 OK\r\nContent-Length: \(long.utf8.count)\r\n\r\n\(long)")
            .sending("GET /next HTTP/1.1\r\nHost: x\r\n\r\n")
            .receiving("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"), limit: 1_000)
        #expect(exchanges.map(\.path) == ["/film", "/next"])
        #expect(exchanges[0].responseBody.count == 1_000)
        #expect(exchanges[0].responseBodyTotalBytes == 1_000_000)
        #expect(exchanges[1].responseBody == Data("hi".utf8))
    }

    @Test func `An answer without a length ends with the connection`() {
        let exchanges = read(Conversation()
            .sending("GET / HTTP/1.0\r\n\r\n")
            .receiving("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\npart one, ")
            .receiving("part two"))
        #expect(exchanges.count == 1)
        #expect(exchanges.first?.responseBody == Data("part one, part two".utf8))
        #expect(exchanges.first?.host == "example.com")
    }

    @Test func `A request that never got an answer is shown without one`() {
        let exchanges = read(Conversation().sending("GET /lost HTTP/1.1\r\nHost: x\r\n\r\nPOST /half HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc"))
        #expect(exchanges.map(\.path) == ["/lost", "/half"])
        #expect(exchanges.allSatisfy { $0.statusCode == nil && $0.durationMs == nil })
        #expect(exchanges[1].requestBody == Data("abc".utf8))
    }

    @Test func `An answer that comes before the request was sent whole belongs to it`() {
        let exchanges = read(Conversation()
            .sending("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 20\r\n\r\n0123456789")
            .receiving("HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n")
            .sending("0123456789GET /after HTTP/1.1\r\nHost: x\r\n\r\n")
            .receiving("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
        #expect(exchanges.map { "\($0.path) \($0.statusCode ?? 0)" } == ["/upload 413", "/after 200"])
    }

    @Test(arguments: ["-1", "+5", "zz", "", "FFFFFFFFFFFFFFFFFFFF", "7FFFFFFFFFFFFFFF"])
    func `A chunk size that makes no sense ends the reading and not the extension`(size: String) {
        let exchanges = read(Conversation()
            .sending("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .receiving("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\(size)\r\nabcdef\r\n0\r\n\r\n"))
        #expect(exchanges.count == 1)
        #expect(exchanges.first?.statusCode == 200)
    }

    @Test func `Traffic that isn’t HTTP is left alone`() {
        #expect(read(Conversation().receiving("SSH-2.0-OpenSSH_9.9\r\n").sending("SSH-2.0-client\r\n").receiving(Data(repeating: 9, count: 50_000))).isEmpty)
        // A head that never ends isn't one either.
        #expect(read(Conversation().sending("GET / HTTP/1.1\r\n" + String(repeating: "X-Fill: 0123456789\r\n", count: 8_000))).isEmpty)
    }

    @Test func `What follows CONNECT is for the other end`() {
        let exchanges = read(Conversation()
            .sending("CONNECT mail.example:993 HTTP/1.1\r\nHost: mail.example:993\r\n\r\n")
            .receiving("HTTP/1.1 200 Connection established\r\n\r\n")
            .sending("GET /not-for-us HTTP/1.1\r\n\r\n").receiving("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
        #expect(exchanges.map(\.method) == ["CONNECT"])
    }

    // MARK: Memory

    @Test func `Bodies are only counted once there is no room for them`() {
        let room = BodyRoom(bytes: 1_000)
        func ask(_ reader: TrafficReader, _ length: Int) {
            _ = reader.feed(Data("GET / HTTP/1.1\r\nHost: x\r\n\r\n".utf8), sent: true)
            _ = reader.feed(Data("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".utf8) + Data(repeating: 1, count: length), sent: false)
        }
        do {
            let first = reader(room: room), second = reader(room: room)
            ask(first, 800)
            ask(second, 800)
            #expect(room.free == 0)
            let cut = second.finish()
            #expect(cut.first?.responseBody.count == 200)
            #expect(cut.first?.responseBodyTotalBytes == 800)
            #expect(room.free == 200)
        }
        // The first one was never finished.
        #expect(room.free == 1_000)
    }

    // MARK: WebSocket

    private static func frame(_ first: UInt8, _ payload: Data, mask: [UInt8]? = nil) -> Data {
        var out = Data([first])
        let marked: UInt8 = mask == nil ? 0 : 0x80
        switch payload.count {
        case ..<126: out.append(marked | UInt8(payload.count))
        case ..<65_536: out += [marked | 126, UInt8(payload.count >> 8), UInt8(payload.count & 0xFF)]
        default: out += [marked | 127] + (0..<8).map { UInt8(truncatingIfNeeded: payload.count >> (56 - 8 * $0)) }
        }
        guard let mask else { return out + payload }
        return out + mask + payload.enumerated().map { $1 ^ mask[$0 & 3] }
    }

    private static func upgrade(_ more: String = "") -> Conversation {
        Conversation()
            .sending("GET /live HTTP/1.1\r\nHost: chat.example\r\nUpgrade: websocket\r\n\r\n")
            .receiving("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\(more)\r\n")
    }

    @Test func `WebSocket messages of any length are read`() {
        let long = Data(repeating: UInt8(ascii: "a"), count: 100_000)
        let exchanges = read(Self.upgrade()
            .sending(Self.frame(0x81, Data(#"{"hello":"there"}"#.utf8), mask: [1, 2, 3, 4]))
            .receiving(Self.frame(0x82, long) + Self.frame(0x89, Data()) + Self.frame(0x81, Data("after".utf8)))
            .sending(Self.frame(0x81, long, mask: [9, 8, 7, 6]) + Self.frame(0x88, Data([3, 232]), mask: [0, 0, 0, 1])))
        #expect(exchanges.map(\.method) == ["GET", "WS", "WS", "WS", "WS", "WS", "WS"])
        let frames = exchanges.flatMap(\.webSocketFrames)
        #expect(frames.map(\.opcode) == ["text", "binary", "ping", "text", "text", "close"])
        #expect(frames.map(\.payloadSize) == [17, 100_000, 0, 5, 100_000, 2])
        #expect(frames[0].payloadPreview == #"{"hello":"there"}"#)
        #expect(frames[3].payloadPreview == "after")
        #expect(frames[4].payloadPreview.count == HTTPStreamParser.shownFrameBytes)
    }

    @Test func `Compressed WebSocket messages can be read, also when they point at earlier ones`() throws {
        func hex(_ text: String) -> Data {
            Data(stride(from: 0, to: text.count, by: 2).map { UInt8(text.dropFirst($0).prefix(2), radix: 16)! })
        }
        // The first two are the RFC's own example.
        let exchanges = read(Self.upgrade("Sec-WebSocket-Extensions: permessage-deflate\r\n")
            .receiving(Self.frame(0xC1, hex("f248cdc9c90700")))
            .receiving(Self.frame(0x81, Data("plain".utf8)))
            .receiving(Self.frame(0xC1, hex("f200110000")))
            .sending(Self.frame(0x41, hex("f248cd"), mask: [5, 6, 7, 8]) + Self.frame(0x89, Data("!".utf8), mask: [5, 6, 7, 8]) + Self.frame(0x80, hex("c9c90700"), mask: [5, 6, 7, 8])))
        let frames = exchanges.flatMap(\.webSocketFrames)
        #expect(frames.filter { $0.opcode == "text" }.map(\.payloadPreview).prefix(3) == ["Hello", "plain", "Hello"])
        #expect(frames.filter { !$0.isOutbound }.map(\.payloadSize) == [5, 5, 5])
        #expect(frames.filter { $0.isOutbound && $0.opcode != "ping" }.map(\.payloadSize).reduce(0, +) == 5)
    }

    @Test func `A compressed message that can’t be opened is shown as bytes`() {
        let exchanges = read(Self.upgrade("Sec-WebSocket-Extensions: permessage-deflate\r\n").receiving(Self.frame(0xC1, Data(repeating: 0xFF, count: 40))))
        let frame = exchanges.last?.webSocketFrames.first
        #expect(frame?.payloadPreview.contains("�") == false)
    }

    // MARK: HTTP/2

    private typealias H2 = HTTP2StreamParser

    private static func headers(_ stream: UInt32, _ list: [(String, String)], end: Bool = false) -> Data {
        H2.buildFrame(type: .headers, flags: end ? 5 : 4, streamID: stream, payload: HPACK.encode(list))
    }

    private static func ask(_ path: String, on stream: UInt32) -> Data {
        headers(stream, [(":method", "GET"), (":path", path), (":authority", "h2.example")], end: true)
    }

    @Test func `HTTP2 is recognised by its greeting`() {
        let exchanges = read(Conversation()
            .sending(Data(H2.clientPreface) + H2.buildFrame(type: .settings, streamID: 0, payload: Data()) + Self.ask("/a", on: 1))
            .receiving(Self.headers(1, [(":status", "200")]) + H2.buildFrame(type: .data, flags: 1, streamID: 1, payload: Data("yes".utf8))))
        #expect(exchanges.map(\.path) == ["/a"])
        #expect(exchanges.first?.responseBody == Data("yes".utf8))
        #expect(exchanges.first?.host == "h2.example")
    }

    @Test func `HTTP2 padding, early hints, split headers and headers after the body`() {
        let block = HPACK.encode([(":status", "200"), ("x-long", String(repeating: "v", count: 300))])
        let hinted = Self.headers(1, [(":status", "103"), ("link", "</a.css>")])
        let start = H2.buildFrame(type: .headers, flags: 0x08, streamID: 1, payload: Data([4]) + block.prefix(100) + Data(count: 4))
        let rest = H2.buildFrame(type: .continuation, flags: 0x04, streamID: 1, payload: block.dropFirst(100))
        let padded = H2.buildFrame(type: .data, flags: 0x08, streamID: 1, payload: Data([200]) + Data("body".utf8) + Data(count: 200))
        let exchanges = read(Conversation()
            .sending(Data(H2.clientPreface) + Self.ask("/a", on: 1))
            .receiving(hinted + start + rest + padded + Self.headers(1, [("grpc-status", "0")], end: true))
            // Headers for a stream that has ended don't begin a new one.
            .sending(Self.headers(1, [("late", "yes")])), isHTTP2: true)
        #expect(exchanges.count == 1)
        #expect(exchanges.first?.statusCode == 200)
        #expect(exchanges.first?.responseBody == Data("body".utf8))
        #expect(exchanges.first?.responseHeaders.map(\.name) == ["x-long", "grpc-status"])
    }

    @Test func `A frame of several megabytes isn’t put together first`() {
        let exchanges = read(Conversation()
            .sending(Data(H2.clientPreface) + Self.ask("/film", on: 1) + Self.ask("/next", on: 3))
            .receiving(Self.headers(1, [(":status", "200")]) + H2.buildFrame(type: .data, flags: 1, streamID: 1, payload: Data(repeating: 1, count: 2_000_000)))
            .receiving(Self.headers(3, [(":status", "404")], end: true)), limit: 2_000, isHTTP2: true)
        #expect(exchanges.map { "\($0.path) \($0.responseBody.count) \($0.responseBodyTotalBytes)" } == ["/film 2000 2000000", "/next 0 0"])
    }

    @Test func `What the server sends unasked is shown with the request it stands for`() {
        let promise = H2.buildFrame(type: .pushPromise, flags: 4, streamID: 1, payload: Data([0, 0, 0, 2]) + HPACK.encode([(":method", "GET"), (":path", "/pushed.css"), (":authority", "h2.example")]))
        let exchanges = read(Conversation()
            .sending(Data(H2.clientPreface) + Self.ask("/", on: 1))
            .receiving(promise + Self.headers(1, [(":status", "200")], end: true) + Self.headers(2, [(":status", "200")], end: true)), isHTTP2: true)
        #expect(exchanges.map(\.path) == ["/", "/pushed.css"])
    }

    @Test func `The header table holds as many bytes as the standard says, not as many entries`() throws {
        // Short ones: 4,096 bytes are enough for a good hundred. A larger table, once announced, for a thousand.
        var table = HPACK.Table()
        func add(_ index: Int) -> Data { Data([0x40]) + Self.text("k\(index)") + Self.text("v") }
        for index in 100..<300 { _ = try #require(HPACK.decode(add(index), table: &table)) }
        #expect(table.count == 4_096 / 37)
        #expect(table.size <= 4_096)

        var limit = Data()
        HPACK.encode(65_536, bits: 5, first: 0x20, into: &limit)
        _ = try #require(HPACK.decode(limit, table: &table))
        for index in 1_000..<2_000 { _ = try #require(HPACK.decode(add(index), table: &table)) }
        #expect(table.count > 1_000)
        var oldest = Data()
        HPACK.encode(61 + 1_000, bits: 7, first: 0x80, into: &oldest)
        #expect(HPACK.decode(oldest, table: &table)?.first?.name == "k1000")

        // One that is larger than the table empties it.
        _ = HPACK.decode(Data([0x3F, 0xE1, 0x1F]) + Data([0x40]) + Self.text("big") + Self.text(String(repeating: "x", count: 5_000)), table: &table)
        #expect(table.count == 0 && table.size == 0)
    }

    private static func text(_ value: String) -> Data {
        var out = Data()
        HPACK.encode(value, into: &out)
        return out
    }

    @Test func `A few bytes can’t stand for gigabytes of headers`() throws {
        var table = HPACK.Table()
        var block = Data([0x40]) + Self.text("bomb") + Self.text(String(repeating: "x", count: 4_000))
        block += Data(repeating: 0x80 | 62, count: 200_000)
        let headers = try #require(HPACK.decode(block, table: &table))
        #expect(headers.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count } <= HPACK.largestList)
    }

    // MARK: Nonsense

    @Test func `Random damage never crashes it and never keeps memory`() {
        let compressed = Self.upgrade("Sec-WebSocket-Extensions: permessage-deflate\r\n")
            .receiving(Self.frame(0xC1, Data([0xF2, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00])) + Self.frame(0x82, Data(count: 300)))
            .sending(Self.frame(0x81, Data("abc".utf8), mask: [1, 2, 3, 4]))
        let plain = Conversation()
            .sending("POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /b HTTP/1.1\r\nHost: b\r\n\r\n")
            .receiving("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Encoding: gzip\r\n\r\nabcHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
        let http2 = Conversation()
            .sending(Data(H2.clientPreface) + Self.ask("/a", on: 1) + Self.ask("/b", on: 3))
            .receiving(Self.headers(1, [(":status", "200"), ("content-encoding", "br")]) + H2.buildFrame(type: .data, flags: 9, streamID: 1, payload: Data([2, 1, 2, 3, 0, 0])))
            .receiving(Data([0, 0, 6, 1, 4, 0, 0, 0, 3, 0x40, 1, 0x61, 1, 0x62, 0xBE]))
        let room = BodyRoom(bytes: 1_000_000)
        var dice = Dice(99)
        for round in 0..<6_000 {
            var damaged = [plain, http2, compressed][round % 3]
            for _ in 0..<Int.random(in: 1...6, using: &dice) {
                let turn = Int.random(in: 0..<damaged.turns.count, using: &dice)
                guard !damaged.turns[turn].bytes.isEmpty else { continue }
                var bytes = [UInt8](damaged.turns[turn].bytes)
                let at = Int.random(in: 0..<bytes.count, using: &dice)
                switch Int.random(in: 0..<4, using: &dice) {
                case 0: bytes[at] = UInt8.random(in: 0...255, using: &dice)
                case 1: bytes.remove(at: at)
                case 2: bytes.insert(contentsOf: (0..<Int.random(in: 1...9, using: &dice)).map { _ in UInt8.random(in: 0...255, using: &dice) }, at: at)
                default: bytes = Array(bytes[..<at])
                }
                damaged.turns[turn].bytes = Data(bytes)
            }
            _ = damaged.read(by: reader(limit: 10_000, room: room), most: round.isMultiple(of: 2) ? .max : 40, dice: &dice)
        }
        #expect(room.free == 1_000_000)
    }
}
