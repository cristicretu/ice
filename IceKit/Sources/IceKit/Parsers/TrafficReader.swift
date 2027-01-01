import Foundation

/// Reads what the two sides of a connection say to each other, as it passes: requests and answers over HTTP/1.1 and
/// HTTP/2, and the messages of a WebSocket.
///
/// Every byte is looked at once. Only the start of a body is kept, however long it is, and what comes after it is
/// still understood. When the two sides speak something else, it stops looking and keeps nothing.
public final class TrafficReader {
    private enum Language {
        case http
        case http2(HTTP2Session)
        case webSocket
        case unknown
    }

    private enum Stage {
        case head
        /// As many bytes as the headers said.
        case body(left: Int)
        case chunkSize
        case chunk(left: Int)
        case chunkEnd
        /// Headers after the last chunk, up to an empty line.
        case trailers
        /// An answer that ends when the connection does.
        case untilClosed
    }

    private struct Message {
        var head: HTTPStreamParser.Head
        var startedAt: Date
        var body = KeptBody()
    }

    /// One direction.
    private struct Side {
        var stage = Stage.head
        /// A head or a line that isn't complete.
        var line = Data()
        var message: Message?
        var frame = Frame()
        var isIgnored = false
    }

    /// One WebSocket frame, as far as it's here.
    private struct Frame {
        var header: [UInt8] = []
        var left = 0
        var length = 0
        var position = 0
        var mask: [UInt8] = []
        var shown = Data()
        var isCompressed = false
        var isReading = false
        /// What the message began as. Its later frames don't repeat it.
        var isMessageCompressed = false
        var opened = 0
        var inflater: Inflater?
    }

    static let longestHead = 64 * 1024
    static let longestLine = 8 * 1024
    /// Nobody asks for this many things without waiting for an answer.
    static let mostRequests = 64

    private let host: String
    private let isDecrypted: Bool
    private let bodyLimit: Int
    private let room: BodyRoom

    private var language = Language.http
    private var sending = Side()
    private var receiving = Side()
    /// Requests that were sent whole and wait for their answer, oldest first.
    private var asked: [Message] = []
    /// The WebSocket's messages are compressed.
    private var compressesFrames = false

    public init(host: String, isDecrypted: Bool, bodyLimit: Int = 262_144, room: BodyRoom = .shared) {
        self.host = host
        self.isDecrypted = isDecrypted
        self.bodyLimit = bodyLimit
        self.room = room
    }

    deinit { forget() }

    /// The two sides agreed on HTTP/2 before the first byte.
    public func expectHTTP2() {
        guard case .http = language else { return }
        language = .http2(HTTP2Session(host: host, isDecrypted: isDecrypted, bodyLimit: bodyLimit, room: room))
    }

    /// Whether the server still has something to say to the app. Also true when Ice can't tell.
    public var isAwaitingAnswer: Bool {
        switch language {
        case .http: !asked.isEmpty || sending.message != nil || receiving.message != nil || sending.isIgnored || receiving.isIgnored
        case .http2(let session): session.isLost || session.isAwaitingAnswer
        case .webSocket: false // Both sides say goodbye before one of them closes it.
        case .unknown: true
        }
    }

    /// Returns what was completed by these bytes.
    public func feed(_ data: Data, sent: Bool, at now: Date = Date()) -> [HTTPExchange] {
        if case .http2(let session) = language { return session.feed(data, sent: sent, at: now) }
        var done: [HTTPExchange] = []
        data.withUnsafeBytes { bytes in
            var rest = bytes[...]
            while !rest.isEmpty {
                switch language {
                case .http:
                    guard !(sent ? sending.isIgnored : receiving.isIgnored) else { return }
                    if sent { readSent(&rest, now) } else { readReceived(&rest, now, into: &done) }
                case .webSocket:
                    let isFrame = sent
                        ? readFrame(&rest, &sending.frame, sent: true, now, into: &done)
                        : readFrame(&rest, &receiving.frame, sent: false, now, into: &done)
                    if !isFrame { forget() }
                case .http2(let session):
                    done += session.feed(Data(rest), sent: sent, at: now)
                    return
                case .unknown:
                    return
                }
            }
        }
        // Nothing that is still open will get an answer Ice can read.
        if case .http = language, receiving.isIgnored { giveUpWaiting(now, into: &done) }
        return done
    }

    /// The connection has closed. Returns what was asked and never answered to the end, as far as it got.
    public func finish(at now: Date = Date()) -> [HTTPExchange] {
        defer { forget() }
        if case .http2(let session) = language { return session.finish(at: now) }
        guard case .http = language else { return [] }
        var done: [HTTPExchange] = []
        giveUpWaiting(now, into: &done)
        if let request = takeUnfinishedRequest() { done.append(exchange(request, nil, now)) }
        return done
    }

    private func giveUpWaiting(_ now: Date, into done: inout [HTTPExchange]) {
        if let answer = receiving.message {
            receiving.message = nil
            done.append(exchange(asked.isEmpty ? takeUnfinishedRequest() : asked.removeFirst(), answer, now))
        }
        while !asked.isEmpty { done.append(exchange(asked.removeFirst(), nil, now)) }
    }

    private func takeUnfinishedRequest() -> Message? {
        defer { sending.message = nil }
        return sending.message
    }

    private func forget() {
        for var message in asked + [sending.message, receiving.message].compactMap(\.self) { _ = message.body.leave(room) }
        asked = []
        (sending, receiving) = (Side(), Side())
        language = .unknown
    }

    // MARK: HTTP/1

    private typealias Bytes = Slice<UnsafeRawBufferPointer>

    private func readSent(_ bytes: inout Bytes, _ now: Date) {
        if case .head = sending.stage {
            guard let head = readHead(&bytes, &sending, isRequest: true) else { return }
            if head.first.0 == "PRI" {
                // The greeting of HTTP/2, on a connection where nobody announced it.
                expectHTTP2()
                if case .http2(let session) = language { _ = session.feed(Data("PRI * HTTP/2.0\r\n\r\n".utf8), sent: true, at: now) }
                return
            }
            guard asked.count < Self.mostRequests else { return forget() }
            sending.message = Message(head: head, startedAt: now)
            sending.stage = stage(for: head, whenUnsaid: .body(left: 0))
        }
        guard readBody(&bytes, &sending) else { return }
        if let request = takeUnfinishedRequest() { asked.append(request) }
    }

    private func readReceived(_ bytes: inout Bytes, _ now: Date, into done: inout [HTTPExchange]) {
        if case .head = receiving.stage {
            guard let head = readHead(&bytes, &receiving, isRequest: false) else { return }
            let status = Int(head.first.1) ?? 0
            // The request it answers can still be on its way, when the server has seen enough of it.
            let request = asked.first ?? sending.message
            let method = request?.head.first.0
            if status != 101, (100...199).contains(status) { return } // "Go on", or "early hints". The answer comes after it.

            receiving.message = Message(head: head, startedAt: now)
            let isWithoutBody = status == 101 || status == 204 || status == 304 || method == "HEAD" || method == "CONNECT" && (200...299).contains(status)
            receiving.stage = isWithoutBody ? .body(left: 0) : stage(for: head, whenUnsaid: .untilClosed)
        }
        guard readBody(&bytes, &receiving), let answer = receiving.message else { return }
        receiving.message = nil

        // An answer that came early goes with what was sent until now. The rest of the request is read and not kept.
        let request = asked.isEmpty ? takeUnfinishedRequest() : asked.removeFirst()
        done.append(exchange(request, answer, now))

        if answer.head.first.1 == "101" {
            changeLanguage(after: answer.head)
        } else if request?.head.first.0 == "CONNECT", answer.head.first.1.hasPrefix("2") {
            forget() // What follows is for somebody else.
        }
    }

    private func changeLanguage(after head: HTTPStreamParser.Head) {
        let upgrade = head.value("upgrade")?.lowercased() ?? "websocket"
        (sending, receiving) = (Side(), Side())
        if upgrade.contains("websocket") {
            compressesFrames = head.value("sec-websocket-extensions")?.lowercased().contains("permessage-deflate") == true
            language = .webSocket
        } else if upgrade.contains("h2c") {
            expectHTTP2()
        } else {
            forget()
        }
    }

    /// Nil until the head is complete. Something that isn't one ends the reading of this side.
    private func readHead(_ bytes: inout Bytes, _ side: inout Side, isRequest: Bool) -> HTTPStreamParser.Head? {
        // Some send an empty line between messages.
        while side.line.isEmpty, let first = bytes.first, first == 0x0D || first == 0x0A { bytes.removeFirst() }

        let known = side.line.count
        let taken = bytes.prefix(Self.longestHead - known)
        side.line.append(contentsOf: taken)
        guard looksRight(side.line, isRequest: isRequest) else {
            ignore(&side)
            return nil
        }
        let from = side.line.startIndex + max(0, known - 3)
        guard let end = side.line.range(of: Data("\r\n\r\n".utf8), in: from..<side.line.endIndex) else {
            bytes = bytes.dropFirst(taken.count)
            if side.line.count >= Self.longestHead { ignore(&side) }
            return nil
        }
        let length = end.upperBound - side.line.startIndex
        bytes = bytes.dropFirst(length - known)
        let head = HTTPStreamParser.parseHead(side.line[..<end.lowerBound], length: length)
        side.line = Data()
        guard let head, isRequest || Int(head.first.1) != nil else {
            ignore(&side)
            return nil
        }
        return head
    }

    /// Whether this can still become a request or an answer.
    private func looksRight(_ line: Data, isRequest: Bool) -> Bool {
        let starts = isRequest ? Self.requestStarts : Self.answerStarts
        return line.isEmpty || starts.contains { line.starts(with: $0.prefix(line.count)) }
    }

    private static let requestStarts = ["GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE ", "PRI * HTTP/2.0\r\n\r\n"].map { Array($0.utf8) }
    private static let answerStarts = [Array("HTTP/".utf8)]

    private func ignore(_ side: inout Side) {
        side.line = Data()
        side.isIgnored = true
    }

    private func stage(for head: HTTPStreamParser.Head, whenUnsaid: Stage) -> Stage {
        if let coding = head.value("transfer-encoding")?.lowercased(), coding.contains("chunked") { return .chunkSize }
        if let text = head.value("content-length"), let length = Int(text.trimmingCharacters(in: .whitespaces)), length >= 0 { return .body(left: length) }
        return whenUnsaid
    }

    /// True once the message is complete.
    private func readBody(_ bytes: inout Bytes, _ side: inout Side) -> Bool {
        while !side.isIgnored {
            switch side.stage {
            case .head:
                return true

            case .body(let left):
                let part = keep(&bytes, left, &side)
                guard part == left else { side.stage = .body(left: left - part); return false }
                side.stage = .head

            case .untilClosed:
                _ = keep(&bytes, bytes.count, &side)
                return false

            case .chunk(let left):
                let part = keep(&bytes, left, &side)
                guard part == left else { side.stage = .chunk(left: left - part); return false }
                side.stage = .chunkEnd

            case .chunkEnd:
                guard let line = readLine(&bytes, &side) else { return false }
                guard line.isEmpty else { ignore(&side); return false }
                side.stage = .chunkSize

            case .chunkSize:
                guard let line = readLine(&bytes, &side) else { return false }
                let digits = line.prefix { $0 != UInt8(ascii: ";") }
                let text = String(decoding: digits, as: UTF8.self).trimmingCharacters(in: .whitespaces)
                // "-1" and "+1" are numbers for Swift, but no chunk has such a size.
                guard let size = Int(text, radix: 16), size >= 0, text.first?.isHexDigit == true else { ignore(&side); return false }
                side.stage = size == 0 ? .trailers : .chunk(left: size)

            case .trailers:
                guard let line = readLine(&bytes, &side) else { return false }
                if line.isEmpty { side.stage = .head }
            }
        }
        return false
    }

    private func keep(_ bytes: inout Bytes, _ count: Int, _ side: inout Side) -> Int {
        let part = bytes.prefix(count)
        side.message?.body.add(UnsafeRawBufferPointer(rebasing: part), limit: bodyLimit, room: room)
        bytes = bytes.dropFirst(part.count)
        return part.count
    }

    /// Nil until the line is complete.
    private func readLine(_ bytes: inout Bytes, _ side: inout Side) -> Data? {
        let end = bytes.firstIndex(of: 0x0A)
        let part = bytes[..<(end ?? bytes.endIndex)]
        guard side.line.count + part.count <= Self.longestLine else {
            ignore(&side)
            return nil
        }
        side.line.append(contentsOf: part)
        bytes = bytes[(end.map { $0 + 1 } ?? bytes.endIndex)...]
        guard end != nil else { return nil }
        defer { side.line = Data() }
        return side.line.last == 0x0D ? side.line.dropLast() : side.line
    }

    private func exchange(_ request: Message?, _ answer: Message?, _ now: Date) -> HTTPExchange {
        func open(_ message: Message?) -> Data {
            guard var message else { return Data() }
            let body = message.body.leave(room)
            return Data(HTTPStreamParser.decompressIfNeeded(body, encoding: message.head.value("content-encoding")?.lowercased()).prefix(bodyLimit))
        }
        let startedAt = request?.startedAt ?? answer?.startedAt ?? now
        return HTTPExchange(
            timestamp: startedAt,
            method: request?.head.first.0 ?? "RESPONSE",
            path: request?.head.first.1 ?? "/",
            host: request?.head.value("host") ?? host,
            httpVersion: request?.head.first.2 ?? answer?.head.first.0 ?? "HTTP/1.1",
            requestHeaders: request?.head.headers ?? [],
            requestBody: open(request),
            requestBodyTotalBytes: request?.body.total ?? 0,
            statusCode: answer.flatMap { Int($0.head.first.1) },
            statusReason: answer?.head.first.2,
            responseHeaders: answer?.head.headers ?? [],
            responseBody: open(answer),
            responseBodyTotalBytes: answer?.body.total ?? 0,
            isDecrypted: isDecrypted,
            durationMs: answer == nil ? nil : max(0, now.timeIntervalSince(startedAt) * 1000)
        )
    }

    // MARK: WebSocket (RFC 6455)

    /// False for something that isn't a frame.
    private func readFrame(_ bytes: inout Bytes, _ frame: inout Frame, sent: Bool, _ now: Date, into done: inout [HTTPExchange]) -> Bool {
        if !frame.isReading {
            while frame.header.count < headerLength(frame.header) {
                guard let byte = bytes.popFirst() else { return true }
                frame.header.append(byte)
            }
            guard begin(&frame) else { return false }
        }

        let part = bytes.prefix(frame.left)
        add(part, to: &frame)
        bytes = bytes.dropFirst(part.count)
        frame.left -= part.count
        guard frame.left == 0 else { return true }

        let opcode = frame.header[0] & 0x0F
        if frame.isCompressed, frame.header[0] & 0x80 != 0, let inflater = frame.inflater {
            // The sender leaves these four bytes out at the end of every message.
            let end: [UInt8] = [0, 0, 0xFF, 0xFF]
            frame.opened += end.withUnsafeBytes { inflater.feed($0, into: &frame.shown, limit: HTTPStreamParser.shownFrameBytes) }
        }
        let info = HTTPStreamParser.describeFrame(
            opcode: opcode, payload: frame.shown, length: frame.isCompressed ? frame.opened : frame.length, isOutbound: sent,
            isReadable: frame.isCompressed || opcode > 2 || !frame.isMessageCompressed
        )
        done.append(HTTPExchange(
            timestamp: now, method: "WS", path: "frame (\(info.opcode))", host: host, isDecrypted: isDecrypted, webSocketFrames: [info]
        ))
        frame.isReading = false
        frame.header.removeAll(keepingCapacity: true)
        frame.shown = Data()
        return true
    }

    /// Two bytes say how many there are.
    private func headerLength(_ header: [UInt8]) -> Int {
        guard header.count >= 2 else { return 2 }
        let length = switch header[1] & 0x7F {
        case 126: 4
        case 127: 10
        default: 2
        }
        return length + (header[1] & 0x80 != 0 ? 4 : 0)
    }

    private func begin(_ frame: inout Frame) -> Bool {
        let header = frame.header
        let short = Int(header[1] & 0x7F)
        let end = short == 126 ? 4 : short == 127 ? 10 : 2
        let length = short < 126 ? UInt64(short) : header[2..<end].reduce(0) { $0 << 8 | UInt64($1) }
        guard let length = Int(exactly: length) else { return false }
        frame.length = length
        frame.left = length
        frame.position = 0
        frame.opened = 0
        frame.mask = Array(header[end...])
        frame.isReading = true

        // Only the first frame of a message says that it's compressed. Pings and the like never are.
        let opcode = header[0] & 0x0F
        if opcode == 1 || opcode == 2 { frame.isMessageCompressed = compressesFrames && header[0] & 0x40 != 0 }
        frame.isCompressed = opcode <= 2 && frame.isMessageCompressed
        if frame.isCompressed, frame.inflater == nil { frame.inflater = Inflater() }
        if frame.inflater == nil || frame.inflater?.hasFailed == true { frame.isCompressed = false }
        return true
    }

    private func add(_ part: Bytes, to frame: inout Frame) {
        let limit = HTTPStreamParser.shownFrameBytes
        defer { frame.position += part.count }
        guard frame.isCompressed, let inflater = frame.inflater else {
            // Nothing past the limit is needed.
            let wanted = UnsafeRawBufferPointer(rebasing: part.prefix(max(0, limit - frame.shown.count)))
            guard !wanted.isEmpty else { return }
            frame.shown.append(contentsOf: unmasked(wanted, frame))
            return
        }
        var plain = unmasked(UnsafeRawBufferPointer(rebasing: part), frame)
        frame.opened += plain.withUnsafeMutableBytes { inflater.feed(UnsafeRawBufferPointer($0), into: &frame.shown, limit: limit) }
    }

    private func unmasked(_ bytes: UnsafeRawBufferPointer, _ frame: Frame) -> [UInt8] {
        var plain = [UInt8](bytes)
        guard frame.mask.count == 4 else { return plain }
        let position = frame.position
        for index in plain.indices { plain[index] ^= frame.mask[(position + index) & 3] }
        return plain
    }
}
