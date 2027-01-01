import Foundation

/// Reads the first bytes an app sends on a TCP connection until they say where it goes: the server name in a TLS
/// ClientHello, or the Host header of a plain HTTP request.
///
/// They usually come in one piece, and that piece is read where it is. An app can also cut them into small ones, across
/// writes or across TLS records. Looking at the first piece alone would let such a connection past a rule for its name.
public struct OpeningReader: Sendable {
    public struct Finding: Sendable {
        public var tls: TLSInfo?
        public var request: HTTPStreamParser.Head?
        /// The request as it was sent, headers and all, as far as one look shows.
        public var start = Data()

        /// The name the app asked for.
        public var host: String? {
            let name = tls?.sni ?? request?.hostName
            return name?.isEmpty == false ? name : nil
        }
    }

    public enum Step: Sendable {
        /// Not enough yet. At most this many bytes after the ones seen so far would complete it.
        case more(Int)
        case done(Finding)
    }

    /// A ClientHello with post-quantum keys has about 1,800 bytes, and the longest a record can carry is 16 KB.
    static let limit = 64 * 1024
    static let headLimit = 16 * 1024

    private var seen = Data()

    public init() {}

    /// How many bytes from the start of the connection have been seen.
    public var count: Int { seen.count }

    /// `offset` counts from the start of the connection. Bytes that were already seen may come again.
    public mutating func feed(_ data: Data, at offset: Int = 0) -> Step {
        guard offset <= seen.count else { return .done(Finding()) } // Something in between was never shown.
        if seen.isEmpty {
            let step = Self.read(data)
            // Only what isn't complete has to be kept.
            if case .more = step { seen = Data(data) }
            return step
        }
        seen.append(data.dropFirst(seen.count - offset))
        return Self.read(seen)
    }

    private static func read(_ bytes: Data) -> Step {
        guard let first = bytes.first else { return .more(limit) }
        if first == 0x16 { return readHello(bytes) }
        return readRequest(bytes)
    }

    // MARK: TLS

    private static func readHello(_ bytes: Data) -> Step {
        bytes.withUnsafeBytes { raw -> Step in
            guard raw.count >= 6 else {
                return raw.count >= 2 && raw[1] != 3 ? .done(Finding()) : .more(limit - raw.count)
            }
            guard TLSClientHelloParser.isTLSClientHello(raw) else { return .done(Finding()) }

            // The handshake message can be spread over several records, each with a header of its own.
            var message = Data(), position = 0, needed = Int.max
            while true {
                guard position + 5 <= raw.count else { break }
                guard raw[position] == 0x16, raw[position + 1] == 3 else { return .done(Finding()) }
                let start = position + 5, length = Int(raw[position + 3]) << 8 | Int(raw[position + 4])
                let end = min(start + length, raw.count)
                if message.count < 4 || needed == Int.max {
                    let header = message + raw[start..<min(end, start + 4)]
                    if header.count >= 4 {
                        needed = 4 + (Int(header[1]) << 16 | Int(header[2]) << 8 | Int(header[3]))
                        if position == 0, needed <= length, end - start >= needed {
                            return .done(Finding(tls: TLSClientHelloParser.parse(raw)))
                        }
                    }
                }
                message.append(contentsOf: raw[start..<end])
                if message.count >= needed { return .done(Finding(tls: TLSClientHelloParser.parse(handshake: message.prefix(needed)))) }
                position = start + length
            }
            guard raw.count < limit, needed == Int.max || needed < limit else {
                return .done(Finding(tls: TLSClientHelloParser.parse(handshake: message)))
            }
            // Later records bring headers of their own, so what's missing may be a little more than the message itself.
            let missing = needed == Int.max ? 4_096 : needed - message.count + 5
            return .more(min(max(missing, 1), limit - raw.count))
        }
    }

    // MARK: HTTP

    private static let methods: [[UInt8]] = ["GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE "].map { Array($0.utf8) }

    private static func readRequest(_ bytes: Data) -> Step {
        guard HTTPStreamParser.looksLikeHTTPRequest(bytes) else {
            // "GE" may still become a request.
            let isBeginning = methods.contains { $0.count > bytes.count && $0.starts(with: bytes) }
            return isBeginning ? .more(headLimit) : .done(Finding())
        }
        if let head = HTTPStreamParser.parseRequestHead(from: bytes) {
            return .done(Finding(request: head, start: Data(bytes.prefix(FlowFilter.firstLook))))
        }
        guard bytes.count < headLimit, bytes.range(of: Data("\r\n\r\n".utf8)) == nil else {
            return .done(Finding(request: HTTPStreamParser.parseHead(bytes, length: bytes.count), start: Data(bytes.prefix(FlowFilter.firstLook))))
        }
        return .more(headLimit - bytes.count)
    }
}
