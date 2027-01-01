import Compression
import Foundation

/// Stateful HTTP/1.1 & WebSocket stream parser for both plaintext and decrypted TLS flows.
public enum HTTPStreamParser {
    private static let httpMethods: Set<String> = [
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE"
    ]
    private static let crlfData = Data([0x0D, 0x0A])
    private static let headerDelimiterData = Data([0x0D, 0x0A, 0x0D, 0x0A])

    public static func looksLikeHTTPRequest(_ data: Data) -> Bool {
        data.withUnsafeBytes { looksLikeHTTPRequest($0) }
    }

    @inline(__always)
    static func looksLikeHTTPRequest(_ b: UnsafeRawBufferPointer) -> Bool {
        let n = b.count
        guard n >= 4 else { return false }
        switch b[0] {
        case 0x47: // 'G' -> GET 
            return b[1] == 0x45 && b[2] == 0x54 && b[3] == 0x20
        case 0x50: // 'P' -> POST , PUT , PATCH 
            if b[1] == 0x4F {
                return n >= 5 && b[2] == 0x53 && b[3] == 0x54 && b[4] == 0x20
            }
            if b[1] == 0x55 {
                return b[2] == 0x54 && b[3] == 0x20
            }
            if b[1] == 0x41 {
                return n >= 6 && b[2] == 0x54 && b[3] == 0x43 && b[4] == 0x48 && b[5] == 0x20
            }
            return false
        case 0x48: // 'H' -> HEAD 
            return n >= 5 && b[1] == 0x45 && b[2] == 0x41 && b[3] == 0x44 && b[4] == 0x20
        case 0x44: // 'D' -> DELETE 
            return n >= 7 && b[1] == 0x45 && b[2] == 0x4C && b[3] == 0x45 && b[4] == 0x54 && b[5] == 0x45 && b[6] == 0x20
        case 0x4F: // 'O' -> OPTIONS 
            return n >= 8 && b[1] == 0x50 && b[2] == 0x54 && b[3] == 0x49 && b[4] == 0x4F && b[5] == 0x4E && b[6] == 0x53 && b[7] == 0x20
        case 0x43: // 'C' -> CONNECT 
            return n >= 8 && b[1] == 0x4F && b[2] == 0x4E && b[3] == 0x4E && b[4] == 0x45 && b[5] == 0x43 && b[6] == 0x54 && b[7] == 0x20
        case 0x54: // 'T' -> TRACE 
            return n >= 6 && b[1] == 0x52 && b[2] == 0x41 && b[3] == 0x43 && b[4] == 0x45 && b[5] == 0x20
        default:
            return false
        }
    }

    public static func looksLikeHTTPResponse(_ data: Data) -> Bool {
        data.withUnsafeBytes { looksLikeHTTPResponse($0) }
    }

    @inline(__always)
    static func looksLikeHTTPResponse(_ b: UnsafeRawBufferPointer) -> Bool {
        guard b.count >= 5 else { return false }
        return b[0] == 0x48 && b[1] == 0x54 && b[2] == 0x54 && b[3] == 0x50 && b[4] == 0x2F // "HTTP/"
    }

    public struct ParsedRequest: Sendable {
        public let method: String
        public let path: String
        public let httpVersion: String
        public let host: String?
        public let headers: [HTTPHeader]
        public let body: Data
        public let totalBodyBytes: Int
        public let consumedBytes: Int
    }

    public struct ParsedResponse: Sendable {
        public let httpVersion: String
        public let statusCode: Int
        public let statusReason: String
        public let headers: [HTTPHeader]
        public let body: Data
        public let totalBodyBytes: Int
        public let consumedBytes: Int
    }

    /// The first line and the headers of a message, up to the empty line that ends them.
    public struct Head: Sendable {
        /// The first line in its three parts: method, path and version, or version, status and reason.
        public let first: (String, String, String)
        public let headers: [HTTPHeader]
        /// Where the body begins, counted from the start of the buffer.
        public let length: Int

        public func value(_ name: String) -> String? { HTTPStreamParser.headerValue(name, in: headers) }

        /// The name in the Host header, without the port. A rule for `example.com` also means `example.com:8080`.
        public var hostName: String? {
            guard let host = value("host"), !host.isEmpty else { return nil }
            if host.hasPrefix("[") { return host.firstIndex(of: "]").map { String(host[host.index(after: host.startIndex)..<$0]) } }
            guard let colon = host.lastIndex(of: ":"), host[host.index(after: colon)...].utf8.allSatisfy({ (0x30...0x39).contains($0) }),
                  !host[..<colon].contains(":") else { return host }
            return String(host[..<colon])
        }
    }

    public static func parseRequestHead(from buffer: Data) -> Head? {
        guard let head = parseHead(from: buffer), httpMethods.contains(head.first.0), !head.first.2.isEmpty else { return nil }
        return head
    }

    public static func parseResponseHead(from buffer: Data) -> Head? {
        guard let head = parseHead(from: buffer), head.first.0.hasPrefix("HTTP/"), Int(head.first.1) != nil else { return nil }
        return head
    }

    private static func parseHead(from buffer: Data) -> Head? {
        guard let end = buffer.range(of: headerDelimiterData) else { return nil }
        return parseHead(buffer[buffer.startIndex..<end.lowerBound], length: end.upperBound - buffer.startIndex)
    }

    /// Also reads a head that isn't complete, as far as it goes.
    static func parseHead(_ bytes: Data, length: Int) -> Head? {
        guard let text = String(data: bytes, encoding: .utf8) ?? String(data: bytes, encoding: .isoLatin1) else { return nil }
        let lines = text.split(separator: "\r\n", omittingEmptySubsequences: false)
        guard let first = lines.first else { return nil }
        let parts = first.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2 else { return nil }
        return Head(
            first: (String(parts[0]), String(parts[1]), parts.count == 3 ? String(parts[2]) : ""),
            headers: parseHeaders(lines.dropFirst()),
            length: length
        )
    }

    public static func parseRequest(from buffer: Data, maxBodyCapture: Int = 262_144) -> ParsedRequest? {
        guard let head = parseRequestHead(from: buffer),
              let (body, bodyLength, totalBytes) = extractBody(
                  from: buffer[(buffer.startIndex + head.length)...],
                  headers: head.headers,
                  hasDefaultZeroBody: true,
                  maxCapture: maxBodyCapture
              ) else { return nil }
        return ParsedRequest(
            method: head.first.0,
            path: head.first.1,
            httpVersion: head.first.2,
            host: head.value("host"),
            headers: head.headers,
            body: body,
            totalBodyBytes: totalBytes,
            consumedBytes: head.length + bodyLength
        )
    }

    public static func parseResponse(from buffer: Data, maxBodyCapture: Int = 262_144) -> ParsedResponse? {
        guard let head = parseResponseHead(from: buffer), let status = Int(head.first.1) else { return nil }
        let hasNoBody = (100...199).contains(status) || status == 204 || status == 304
        guard let (body, bodyLength, totalBytes) = extractBody(
            from: buffer[(buffer.startIndex + head.length)...],
            headers: head.headers,
            hasDefaultZeroBody: hasNoBody,
            maxCapture: maxBodyCapture
        ) else { return nil }
        return ParsedResponse(
            httpVersion: head.first.0,
            statusCode: status,
            statusReason: head.first.2,
            headers: head.headers,
            body: body,
            totalBodyBytes: totalBytes,
            consumedBytes: head.length + bodyLength
        )
    }

    /// How much of a WebSocket message is kept.
    static let shownFrameBytes = 8_192

    static func describeFrame(opcode: UInt8, payload: Data, length: Int, isOutbound: Bool, isReadable: Bool = true) -> WebSocketFrameInfo {
        let name = switch opcode {
        case 0x0: "continuation"
        case 0x1: "text"
        case 0x2: "binary"
        case 0x8: "close"
        case 0x9: "ping"
        case 0xA: "pong"
        default: String(format: "0x%x", opcode)
        }
        return WebSocketFrameInfo(
            isOutbound: isOutbound,
            opcode: name,
            // The limit can fall inside a letter, which then becomes a replacement mark and not a reason to show bytes.
            payloadPreview: opcode == 0x1 && isReadable ? String(decoding: payload, as: UTF8.self) : PayloadFormatter.hexDump(Data(payload.prefix(256))),
            payloadSize: length
        )
    }

    /// Parses one RFC 6455 WebSocket frame if complete in `buffer`.
    public static func parseWebSocketFrame(from buffer: Data, isOutbound: Bool) -> (WebSocketFrameInfo, Int)? {
        buffer.withUnsafeBytes { bytes -> (WebSocketFrameInfo, Int)? in
            let count = bytes.count
            guard count >= 2 else { return nil }

            let opcodeNum = bytes[0] & 0x0F
            let masked = (bytes[1] & 0x80) != 0
            var payloadLen = Int(bytes[1] & 0x7F)
            var offset = 2

            if payloadLen == 126 {
                guard count >= 4 else { return nil }
                payloadLen = Int((UInt16(bytes[2]) << 8) | UInt16(bytes[3]))
                offset = 4
            } else if payloadLen == 127 {
                guard count >= 10 else { return nil }
                var len64: UInt64 = 0
                for i in 0..<8 {
                    len64 = (len64 << 8) | UInt64(bytes[2 + i])
                }
                guard len64 <= UInt64(Int.max) else { return nil }
                payloadLen = Int(len64)
                offset = 10
            }

            var mask0: UInt8 = 0
            var mask1: UInt8 = 0
            var mask2: UInt8 = 0
            var mask3: UInt8 = 0
            if masked {
                guard count >= offset + 4 else { return nil }
                mask0 = bytes[offset]
                mask1 = bytes[offset + 1]
                mask2 = bytes[offset + 2]
                mask3 = bytes[offset + 3]
                offset += 4
            }

            guard count >= offset + payloadLen else { return nil }

            let captureLen = min(payloadLen, shownFrameBytes)
            var payload = [UInt8](repeating: 0, count: captureLen)
            for i in 0..<captureLen {
                let rawByte = bytes[offset + i]
                if masked {
                    let m: UInt8 = switch i & 3 {
                    case 0: mask0
                    case 1: mask1
                    case 2: mask2
                    default: mask3
                    }
                    payload[i] = rawByte ^ m
                } else {
                    payload[i] = rawByte
                }
            }

            let info = describeFrame(opcode: opcodeNum, payload: Data(payload), length: payloadLen, isOutbound: isOutbound)
            return (info, offset + payloadLen)
        }
    }

    private static func parseHeaders(_ lines: ArraySlice<Substring>) -> [HTTPHeader] {
        var result: [HTTPHeader] = []
        result.reserveCapacity(lines.count)
        for line in lines where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = trimASCIIWhitespace(line[..<colon])
            let value = trimASCIIWhitespace(line[line.index(after: colon)...])
            result.append(HTTPHeader(name: name, value: value))
        }
        return result
    }

    @inline(__always)
    private static func trimASCIIWhitespace(_ sub: Substring) -> String {
        var start = sub.startIndex
        var end = sub.endIndex
        while start < end && (sub[start] == " " || sub[start] == "\t") {
            start = sub.index(after: start)
        }
        while end > start {
            let prev = sub.index(before: end)
            if sub[prev] == " " || sub[prev] == "\t" {
                end = prev
            } else {
                break
            }
        }
        return String(sub[start..<end])
    }

    static func headerValue(_ name: String, in headers: [HTTPHeader]) -> String? {
        headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    private static func extractBody(
        from remaining: Data,
        headers: [HTTPHeader],
        hasDefaultZeroBody: Bool,
        maxCapture: Int
    ) -> (Data, Int, Int)? {
        let encoding = headerValue("content-encoding", in: headers)?.lowercased()

        if let transferEncoding = headerValue("transfer-encoding", in: headers)?.lowercased(),
           transferEncoding.contains("chunked") {
            guard let (rawBody, consumed) = decodeChunked(remaining, maxCapture: maxCapture) else {
                return nil
            }
            let decoded = decompressIfNeeded(rawBody, encoding: encoding)
            return (Data(decoded.prefix(maxCapture)), consumed, rawBody.count)
        }

        if let lengthStr = headerValue("content-length", in: headers),
           let contentLength = Int(lengthStr.trimmingCharacters(in: .whitespaces)),
           contentLength >= 0 {
            guard remaining.count >= contentLength else { return nil }
            let rawBody = Data(remaining.prefix(contentLength))
            let decoded = decompressIfNeeded(rawBody, encoding: encoding)
            return (Data(decoded.prefix(maxCapture)), contentLength, contentLength)
        }

        if hasDefaultZeroBody {
            return (Data(), 0, 0)
        }

        // Response without Content-Length or chunked: capture whatever is currently buffered.
        let decoded = decompressIfNeeded(remaining, encoding: encoding)
        return (Data(decoded.prefix(maxCapture)), remaining.count, remaining.count)
    }

    private static func decodeChunked(_ data: Data, maxCapture: Int) -> (Data, Int)? {
        var cursor = data.startIndex
        var output = Data()

        while cursor < data.endIndex {
            guard let lineEnd = data.range(of: crlfData, in: cursor..<data.endIndex) else {
                return nil
            }
            let sizeLine = String(data: data[cursor..<lineEnd.lowerBound], encoding: .ascii)?
                .split(separator: ";").first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            // A size can also be written as "-1", which Swift reads as a number and no chunk can have.
            guard let chunkSize = Int(sizeLine, radix: 16), chunkSize >= 0 else { return nil }

            let chunkStart = lineEnd.upperBound
            if chunkSize == 0 {
                // Consume trailing CRLF (or trailers ending in CRLFCRLF)
                if data[chunkStart...].starts(with: crlfData) {
                    let consumed = (chunkStart - data.startIndex) + 2
                    return (output, consumed)
                }
                if let trailerEnd = data.range(of: headerDelimiterData, in: chunkStart..<data.endIndex) {
                    return (output, trailerEnd.upperBound - data.startIndex)
                }
                return nil
            }

            guard let chunkEnd = data.index(chunkStart, offsetBy: chunkSize, limitedBy: data.endIndex),
                  let afterCRLF = data.index(chunkEnd, offsetBy: 2, limitedBy: data.endIndex) else {
                return nil
            }
            if output.count < maxCapture {
                let take = min(chunkSize, maxCapture - output.count)
                output.append(data[chunkStart..<data.index(chunkStart, offsetBy: take)])
            }
            cursor = afterCRLF
        }
        return nil
    }

    public static func decompressIfNeeded(_ data: Data, encoding: String?) -> Data {
        guard !data.isEmpty, let encoding else { return data }
        if encoding.contains("gzip") {
            return gunzip(data) ?? data
        }
        if encoding.contains("deflate") {
            // Most servers wrap it in a two-byte header, some don't.
            let hasHeader = data.count > 2 && data[data.startIndex] & 0x0F == 8
                && (Int(data[data.startIndex]) << 8 | Int(data[data.startIndex + 1])) % 31 == 0
            return decompress(hasHeader ? Data(data.dropFirst(2)) : data, algorithm: COMPRESSION_ZLIB) ?? data
        }
        if encoding.contains("br") {
            return decompress(data, algorithm: COMPRESSION_BROTLI) ?? data
        }
        return data
    }

    private static func gunzip(_ data: Data) -> Data? {
        // Minimal RFC 1952 gzip header stripper → raw deflate stream via COMPRESSION_ZLIB.
        let bytes = Array(data)
        guard bytes.count >= 18, bytes[0] == 0x1f, bytes[1] == 0x8b, bytes[2] == 0x08 else {
            return nil
        }
        let flags = bytes[3]
        var offset = 10
        if (flags & 0x04) != 0 { // FEXTRA
            guard offset + 2 <= bytes.count else { return nil }
            let xlen = Int(bytes[offset]) | (Int(bytes[offset + 1]) << 8)
            offset += 2 + xlen
        }
        if (flags & 0x08) != 0 { // FNAME
            while offset < bytes.count && bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        if (flags & 0x10) != 0 { // FCOMMENT
            while offset < bytes.count && bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        if (flags & 0x02) != 0 { // FHCRC
            offset += 2
        }
        guard offset < bytes.count - 8 else { return nil }
        let rawDeflate = Data(bytes[offset..<(bytes.count - 8)])
        return decompress(rawDeflate, algorithm: COMPRESSION_ZLIB)
    }

    /// Opens it piece by piece, because how much will come out isn't known: text often shrinks to less than a tenth.
    /// What was cut off still gives its beginning.
    private static func decompress(_ data: Data, algorithm: compression_algorithm, limit: Int = 2 * 1024 * 1024) -> Data? {
        let piece = 64 * 1024
        return data.withUnsafeBytes { source -> Data? in
            guard let start = source.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return withUnsafeTemporaryAllocation(of: UInt8.self, capacity: piece) { room -> Data? in
                guard let target = room.baseAddress else { return nil }
                var stream = compression_stream(dst_ptr: target, dst_size: piece, src_ptr: start, src_size: source.count, state: nil)
                guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, algorithm) == COMPRESSION_STATUS_OK else { return nil }
                defer { compression_stream_destroy(&stream) }
                stream.src_ptr = start
                stream.src_size = source.count
                var output = Data()
                while output.count < limit {
                    stream.dst_ptr = target
                    stream.dst_size = piece
                    let status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                    let count = piece - stream.dst_size
                    output.append(target, count: count)
                    if status != COMPRESSION_STATUS_OK || count == 0 { break }
                }
                return output.isEmpty ? nil : output
            }
        }
    }
}

/// Bytes in rows, and requests as commands. Everything that can be read as text is laid out by `ReadableText`.
public enum PayloadFormatter {
    public static func hexDump(_ data: Data, maxBytes: Int = 8192) -> String {
        let slice = data.prefix(maxBytes)
        let bytes = Array(slice)
        var lines: [String] = []
        lines.reserveCapacity((bytes.count + 15) / 16)

        for offset in stride(from: 0, to: bytes.count, by: 16) {
            let chunk = bytes[offset..<min(offset + 16, bytes.count)]
            let hexPart = chunk.map { String(format: "%02x", $0) }.joined(separator: " ")
            let paddedHex = hexPart.padding(toLength: 47, withPad: " ", startingAt: 0)
            let asciiPart = chunk.map { b -> Character in
                (0x20...0x7E).contains(b) ? Character(UnicodeScalar(b)) : "."
            }
            lines.append(String(format: "%06x  %@  |%@|", offset, paddedHex, String(asciiPart)))
        }

        if data.count > maxBytes {
            lines.append("and \(PlainWords.bytes(UInt64(data.count - maxBytes))) more")
        }
        return lines.joined(separator: "\n")
    }

    public static func curlCommand(for exchange: HTTPExchange) -> String {
        var parts = ["curl -X \(exchange.method)"]
        for header in exchange.requestHeaders {
            let lower = header.name.lowercased()
            if lower == "host" || lower == "content-length" { continue }
            let escaped = header.value.replacingOccurrences(of: "'", with: "'\\''")
            parts.append("-H '\(header.name): \(escaped)'")
        }
        if !exchange.requestBody.isEmpty,
           let bodyText = String(data: exchange.requestBody, encoding: .utf8) {
            let escaped = bodyText.replacingOccurrences(of: "'", with: "'\\''")
            parts.append("--data-raw '\(escaped)'")
        }
        parts.append("'\(exchange.fullURLString)'")
        return parts.joined(separator: " \\\n  ")
    }
}
