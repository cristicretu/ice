import Foundation

/// Follows one HTTP/2 connection as its bytes pass, and hands out every exchange once its answer has ended.
///
/// Bodies go straight from the frame they come in to the stream they belong to, so a frame of 16 MB costs no more
/// memory than one of 1 KB. Only headers are put together first.
public final class HTTP2Session {
    private struct Stream {
        let startedAt: Date
        var requestHeaders: [HTTPHeader]?
        var method = "UNKNOWN"
        var path = "/"
        var host: String
        var requestBody = KeptBody()

        var responseHeaders: [HTTPHeader] = []
        var status: Int?
        var responseBody = KeptBody()
    }

    /// One direction.
    private struct Side {
        var table = HPACK.Table()
        /// The nine bytes in front of every frame, as far as they are here.
        var header: [UInt8] = []
        var type: HTTP2StreamParser.FrameType?
        var flags: UInt8 = 0
        var stream: UInt32 = 0
        /// Bytes of this frame that are still to come, and how many of them at the end are padding.
        var left = 0
        var padding = 0
        /// The length of the padding is the frame's first byte.
        var paddingIsNext = false
        /// A frame that is only read once all of it is here.
        var frame = Data()
        /// Headers that go on in the next frame, for this stream.
        var block = Data()
        var blockStream: UInt32 = 0
        var blockEndsStream = false
    }

    /// More than any server accepts. Without all of a block, none after it can be read.
    static let largestBlock = 256 * 1024

    private let host: String
    private let isDecrypted: Bool
    private let bodyLimit: Int
    private let room: BodyRoom
    private let mostStreams: Int

    private var sending = Side()
    private var receiving = Side()
    /// Bytes of the client's greeting that are still to come.
    private var greeting = HTTP2StreamParser.clientPreface[...]
    private var streams: [UInt32: Stream] = [:]
    /// Oldest first.
    private var order: [UInt32] = []
    private var highestStream: UInt32 = 0
    /// The two sides said something that makes no sense here. Whatever came after it would be guesswork.
    public private(set) var isLost = false

    public init(host: String, isDecrypted: Bool = true, bodyLimit: Int = 262_144, room: BodyRoom = .shared, mostStreams: Int = 128) {
        self.host = host
        self.isDecrypted = isDecrypted
        self.bodyLimit = bodyLimit
        self.room = room
        self.mostStreams = mostStreams
    }

    deinit {
        for var stream in streams.values {
            _ = stream.requestBody.leave(room)
            _ = stream.responseBody.leave(room)
        }
    }

    public var isAwaitingAnswer: Bool { !streams.isEmpty }

    /// Returns the exchanges that ended with these bytes.
    public func feed(_ data: Data, sent: Bool, at now: Date = Date()) -> [HTTPExchange] {
        var done: [HTTPExchange] = []
        guard !isLost else { return done }
        data.withUnsafeBytes { bytes in
            var bytes = bytes[...]
            if sent {
                skipGreeting(&bytes)
                read(&bytes, &sending, sent: true, now, into: &done)
            } else {
                read(&bytes, &receiving, sent: false, now, into: &done)
            }
        }
        if isLost { (sending, receiving) = (Side(), Side()) }
        return done
    }

    /// The connection has closed. What was asked and never answered to the end is handed out as it is.
    public func finish(at now: Date = Date()) -> [HTTPExchange] {
        defer { order = [] }
        return order.compactMap { id in streams.removeValue(forKey: id).flatMap { exchange(from: $0, now) } }
    }

    private func skipGreeting(_ bytes: inout Slice<UnsafeRawBufferPointer>) {
        while let expected = greeting.first, let byte = bytes.first {
            guard byte == expected else {
                // Reading began after it.
                greeting = []
                return
            }
            greeting.removeFirst()
            bytes.removeFirst()
        }
    }

    private func read(_ bytes: inout Slice<UnsafeRawBufferPointer>, _ side: inout Side, sent: Bool, _ now: Date, into done: inout [HTTPExchange]) {
        while !isLost {
            if side.header.count < 9 {
                let part = bytes.prefix(9 - side.header.count)
                side.header.append(contentsOf: part)
                bytes = bytes.dropFirst(part.count)
                guard side.header.count == 9 else { return }
                begin(&side)
            }

            if side.type == .data {
                if side.paddingIsNext, side.left > 0 {
                    guard let length = bytes.popFirst() else { return }
                    side.left -= 1
                    side.padding = Int(length)
                    side.paddingIsNext = false
                    guard side.padding <= side.left else { return lose() }
                }
                let body = bytes.prefix(max(0, side.left - side.padding))
                add(UnsafeRawBufferPointer(rebasing: body), to: side.stream, sent: sent)
                bytes = bytes.dropFirst(body.count)
                side.left -= body.count
                let padding = bytes.prefix(side.left > side.padding ? 0 : side.left)
                bytes = bytes.dropFirst(padding.count)
                side.left -= padding.count
                side.padding -= padding.count
            } else {
                let part = bytes.prefix(side.left)
                switch side.type {
                case .headers, .continuation, .pushPromise: side.frame.append(contentsOf: part)
                default: break
                }
                bytes = bytes.dropFirst(part.count)
                side.left -= part.count
            }

            guard side.left == 0 else { return }
            end(&side, sent: sent, now, into: &done)
            side.header.removeAll(keepingCapacity: true)
        }
    }

    private func begin(_ side: inout Side) {
        let header = side.header
        side.left = Int(header[0]) << 16 | Int(header[1]) << 8 | Int(header[2])
        side.type = HTTP2StreamParser.FrameType(rawValue: header[3])
        side.flags = header[4]
        side.stream = UInt32(header[5] & 0x7F) << 24 | UInt32(header[6]) << 16 | UInt32(header[7]) << 8 | UInt32(header[8])
        side.padding = 0
        side.paddingIsNext = side.type == .data && side.flags & 0x08 != 0
        side.frame = Data()

        // A block goes on right after its first frame. Nothing may come between them.
        let isMoreOfBlock = side.type == .continuation && side.blockStream != 0 && side.stream == side.blockStream
        guard side.blockStream == 0 || isMoreOfBlock, side.type != .continuation || isMoreOfBlock else { return lose() }
        switch side.type {
        case .headers, .continuation, .pushPromise: if side.left + side.block.count > Self.largestBlock { lose() }
        default: break
        }
    }

    private func end(_ side: inout Side, sent: Bool, _ now: Date, into done: inout [HTTPExchange]) {
        let endsStream = side.flags & 0x01 != 0
        switch side.type {
        case .data:
            if endsStream, !sent { finish(side.stream, now, into: &done) }

        case .rstStream:
            finish(side.stream, now, into: &done)

        case .headers, .continuation, .pushPromise:
            let frame = HTTP2StreamParser.Frame(
                length: side.frame.count, typeRaw: side.header[3], type: side.type, flags: side.flags, streamID: side.stream, payload: side.frame
            )
            side.frame = Data()
            var target = side.stream
            if side.type == .pushPromise {
                // The stream the server is about to open.
                let start = side.flags & 0x08 != 0 ? 1 : 0
                guard frame.payload.count >= start + 4 else { return lose() }
                target = frame.payload.dropFirst(start).prefix(4).reduce(0) { $0 << 8 | UInt32($1) } & 0x7FFF_FFFF
            }
            if side.type != .continuation { side.blockEndsStream = side.type == .headers && endsStream }
            side.block += HTTP2StreamParser.headerBlock(of: frame)
            guard side.flags & 0x04 != 0 else {
                side.blockStream = side.stream
                if side.type == .pushPromise { promised = target }
                return
            }
            if side.type == .continuation, let stream = promised { target = stream }
            let isRequest = sent || side.type == .pushPromise || promised != nil
            promised = nil
            side.blockStream = 0
            let block = side.block
            side.block = Data()
            guard let headers = HPACK.decode(block, table: &side.table) else { return lose() }
            if isRequest { addRequest(headers, to: target, now) } else { addResponse(headers, to: target) }
            if side.blockEndsStream, !isRequest { finish(target, now, into: &done) }

        default:
            break
        }
    }

    /// The stream of a promise whose headers go on in the next frame.
    private var promised: UInt32?

    private func lose() { isLost = true }

    // MARK: Streams

    private func add(_ body: UnsafeRawBufferPointer, to id: UInt32, sent: Bool) {
        guard !body.isEmpty, streams[id] != nil else { return }
        if sent {
            streams[id]?.requestBody.add(body, limit: bodyLimit, room: room)
        } else {
            streams[id]?.responseBody.add(body, limit: bodyLimit, room: room)
        }
    }

    private func addRequest(_ headers: [HTTPHeader], to id: UInt32, _ now: Date) {
        let plain = headers.filter { !$0.name.hasPrefix(":") }
        guard streams[id] == nil else {
            // What comes after the body.
            streams[id]?.requestHeaders?.append(contentsOf: plain)
            return
        }
        // A stream that ended already can still get headers. It must not begin again.
        guard id > highestStream || id.isMultiple(of: 2) else { return }
        if !id.isMultiple(of: 2) { highestStream = id }
        if order.count >= mostStreams { drop(order[0]) }

        var stream = Stream(startedAt: now, requestHeaders: plain, host: host)
        for header in headers where header.name.hasPrefix(":") {
            switch header.name {
            case ":method": stream.method = header.value
            case ":path": stream.path = header.value
            case ":authority" where !header.value.isEmpty: stream.host = header.value
            default: break
            }
        }
        streams[id] = stream
        order.append(id)
    }

    private func addResponse(_ headers: [HTTPHeader], to id: UInt32) {
        guard let known = streams[id] else { return }
        let status = headers.first { $0.name == ":status" }.flatMap { Int($0.value) }
        // "Early hints" and the like come before the answer and aren't part of it.
        if let status, (100...199).contains(status) { return }
        if known.status == nil { streams[id]?.status = status }
        // Those after the body, such as grpc-status, belong to the answer as well.
        streams[id]?.responseHeaders.append(contentsOf: headers.filter { !$0.name.hasPrefix(":") })
    }

    private func drop(_ id: UInt32) {
        order.removeAll { $0 == id }
        guard var stream = streams.removeValue(forKey: id) else { return }
        _ = stream.requestBody.leave(room)
        _ = stream.responseBody.leave(room)
    }

    private func finish(_ id: UInt32, _ now: Date, into done: inout [HTTPExchange]) {
        guard let stream = streams.removeValue(forKey: id) else { return }
        order.removeAll { $0 == id }
        if let exchange = exchange(from: stream, now) { done.append(exchange) }
    }

    private func exchange(from stream: Stream, _ now: Date) -> HTTPExchange? {
        var stream = stream
        let sent = stream.requestBody.leave(room), received = stream.responseBody.leave(room)
        guard let requestHeaders = stream.requestHeaders else { return nil }

        func value(_ name: String, _ headers: [HTTPHeader]) -> String? {
            HTTPStreamParser.headerValue(name, in: headers)?.lowercased()
        }
        let isGRPC = [requestHeaders, stream.responseHeaders].contains { value("content-type", $0)?.contains("application/grpc") == true }
        // gRPC compresses each message by itself, and says so in front of it.
        func open(_ body: Data, _ headers: [HTTPHeader]) -> Data {
            isGRPC ? body : Data(HTTPStreamParser.decompressIfNeeded(body, encoding: value("content-encoding", headers)).prefix(bodyLimit))
        }
        return HTTPExchange(
            timestamp: stream.startedAt,
            method: stream.method,
            path: stream.path,
            host: stream.host,
            httpVersion: isGRPC ? "HTTP/2 (gRPC)" : "HTTP/2",
            requestHeaders: requestHeaders,
            requestBody: open(sent, requestHeaders),
            requestBodyTotalBytes: stream.requestBody.total,
            statusCode: stream.status,
            statusReason: stream.status.map(HTTP2StreamParser.httpStatusReason),
            responseHeaders: stream.responseHeaders,
            responseBody: open(received, stream.responseHeaders),
            responseBodyTotalBytes: stream.responseBody.total,
            isDecrypted: isDecrypted,
            durationMs: stream.status == nil ? nil : max(0, now.timeIntervalSince(stream.startedAt) * 1000)
        )
    }
}
