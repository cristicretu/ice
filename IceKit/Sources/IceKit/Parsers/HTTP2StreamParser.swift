import Foundation

/// Pure-Swift RFC 7540 HTTP/2 frame dissector and RFC 7541 HPACK header decoder (including
/// canonical Huffman decoding and gRPC detection) with zero external dependencies.
public enum HTTP2StreamParser {
    /// RFC 7540 §3.5 24-byte HTTP/2 client connection preface: `"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`.
    public static let clientPreface: [UInt8] = Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)

    public enum FrameType: UInt8, Sendable {
        case data = 0x0
        case headers = 0x1
        case priority = 0x2
        case rstStream = 0x3
        case settings = 0x4
        case pushPromise = 0x5
        case ping = 0x6
        case goaway = 0x7
        case windowUpdate = 0x8
        case continuation = 0x9

        public var label: String {
            switch self {
            case .data: "DATA"
            case .headers: "HEADERS"
            case .priority: "PRIORITY"
            case .rstStream: "RST_STREAM"
            case .settings: "SETTINGS"
            case .pushPromise: "PUSH_PROMISE"
            case .ping: "PING"
            case .goaway: "GOAWAY"
            case .windowUpdate: "WINDOW_UPDATE"
            case .continuation: "CONTINUATION"
            }
        }
    }

    public struct Frame: Sendable {
        public let length: Int
        public let typeRaw: UInt8
        public let type: FrameType?
        public let flags: UInt8
        public let streamID: UInt32
        public let payload: Data

        public var endStream: Bool { (flags & 0x01) != 0 }
        public var endHeaders: Bool { (flags & 0x04) != 0 }
        public var padded: Bool { (flags & 0x08) != 0 }
        public var priority: Bool { (flags & 0x20) != 0 }
    }

    // MARK: - Fast Detection

    public static func looksLikeHTTP2Preface(_ raw: UnsafeRawBufferPointer) -> Bool {
        guard raw.count >= clientPreface.count else { return false }
        for i in 0..<clientPreface.count {
            if raw[i] != clientPreface[i] { return false }
        }
        return true
    }

    public static func looksLikeHTTP2Preface(_ data: Data) -> Bool {
        data.withUnsafeBytes { looksLikeHTTP2Preface($0) }
    }

    /// Fast single-packet summary for `PacketDecoder` on plaintext HTTP/2 / `h2c` / gRPC traffic.
    public static func summarizePacket(_ raw: UnsafeRawBufferPointer) -> String? {
        guard looksLikeHTTP2Preface(raw) else { return nil }
        let frames = parseFrames(Data(raw), skipClientPreface: true, maxFrames: 8)
        var table = HPACK.Table()
        for frame in frames where frame.type == .headers {
            guard let headers = HPACK.decode(headerBlock(of: frame), table: &table) else { break }
            let method = headers.first(where: { $0.name == ":method" })?.value ?? "REQ"
            let path = headers.first(where: { $0.name == ":path" })?.value ?? "/"
            let contentType = headers.first(where: { $0.name.lowercased() == "content-type" })?.value ?? ""
            let isGRPC = contentType.lowercased().contains("application/grpc")
            let protoTag = isGRPC ? "HTTP/2 gRPC" : "HTTP/2"
            return "\(protoTag) \(method) \(path)"
        }
        if let firstType = frames.first?.type?.label {
            return "HTTP/2 Preface + \(firstType)"
        }
        return "HTTP/2 Connection Preface"
    }

    // MARK: - Frame Parsing

    public static func parseFrames(_ data: Data, skipClientPreface: Bool = true, maxFrames: Int = 256) -> [Frame] {
        var offset = 0
        if skipClientPreface, looksLikeHTTP2Preface(data) {
            offset = clientPreface.count
        }
        let bytes = [UInt8](data)
        var frames: [Frame] = []

        while offset + 9 <= bytes.count && frames.count < maxFrames {
            let length = (Int(bytes[offset]) << 16) | (Int(bytes[offset + 1]) << 8) | Int(bytes[offset + 2])
            let typeRaw = bytes[offset + 3]
            let flags = bytes[offset + 4]
            let streamID = ((UInt32(bytes[offset + 5] & 0x7F)) << 24)
                | (UInt32(bytes[offset + 6]) << 16)
                | (UInt32(bytes[offset + 7]) << 8)
                | UInt32(bytes[offset + 8])
            offset += 9

            let payloadEnd = min(offset + length, bytes.count)
            let payload = payloadEnd > offset ? Data(bytes[offset..<payloadEnd]) : Data()
            frames.append(Frame(
                length: length,
                typeRaw: typeRaw,
                type: FrameType(rawValue: typeRaw),
                flags: flags,
                streamID: streamID,
                payload: payload
            ))
            if offset + length > bytes.count { break }
            offset += length
        }
        return frames
    }

    /// Reconstructs HTTP/2 (and gRPC) exchanges by pairing client and server frames by `streamID`.
    public static func parseExchanges(
        clientData: Data,
        serverData: Data = Data(),
        fallbackHost: String,
        isDecrypted: Bool = true,
        maxBodyCapture: Int = 64 * 1024
    ) -> [HTTPExchange] {
        let session = HTTP2Session(
            host: fallbackHost,
            isDecrypted: isDecrypted,
            bodyLimit: maxBodyCapture
        )
        return session.feed(clientData, sent: true) + session.feed(serverData, sent: false) + session.finish()
    }

    /// The headers in a HEADERS or PUSH_PROMISE frame, without the padding and what comes before them.
    static func headerBlock(of frame: Frame) -> Data {
        var block = frame.payload[...]
        if frame.padded, frame.type != .continuation, let padding = block.popFirst() {
            guard Int(padding) <= block.count else { return Data() }
            block = block.dropLast(Int(padding))
        }
        switch frame.type {
        case .headers where frame.priority: block = block.dropFirst(5)
        case .pushPromise: block = block.dropFirst(4)
        default: break
        }
        return Data(block)
    }

    // MARK: - Writing, for the tests

    /// Every header in full, without the table.
    public static func encodeLiteralHeaderBlock(_ headers: [(String, String)]) -> Data { HPACK.encode(headers) }

    /// Builds a valid 9-byte-prefixed HTTP/2 frame (useful for unit tests).
    public static func buildFrame(type: FrameType, flags: UInt8 = 0, streamID: UInt32, payload: Data) -> Data {
        let len = payload.count
        var out = Data(capacity: 9 + len)
        out.append(UInt8((len >> 16) & 0xFF))
        out.append(UInt8((len >> 8) & 0xFF))
        out.append(UInt8(len & 0xFF))
        out.append(type.rawValue)
        out.append(flags)
        let sid = streamID & 0x7FFF_FFFF
        out.append(UInt8((sid >> 24) & 0xFF))
        out.append(UInt8((sid >> 16) & 0xFF))
        out.append(UInt8((sid >> 8) & 0xFF))
        out.append(UInt8(sid & 0xFF))
        out.append(payload)
        return out
    }

    static func httpStatusReason(_ code: Int) -> String {
        switch code {
        case 200: "OK"
        case 201: "Created"
        case 204: "No Content"
        case 301: "Moved Permanently"
        case 302: "Found"
        case 304: "Not Modified"
        case 400: "Bad Request"
        case 401: "Unauthorized"
        case 403: "Forbidden"
        case 404: "Not Found"
        case 429: "Too Many Requests"
        case 500: "Internal Server Error"
        case 502: "Bad Gateway"
        case 503: "Service Unavailable"
        default: ""
        }
    }
}
