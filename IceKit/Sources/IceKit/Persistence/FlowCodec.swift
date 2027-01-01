import Compression
import Foundation

/// Turns connections, and what was said on them, into the bytes the database keeps.
///
/// Both are JSON, compressed. Bodies stay out of the JSON: as text in it they would be a third larger and hardly compress.
/// It keeps its working memory between calls, so make one for a batch and let go of it afterwards.
final class FlowCodec {
    /// "ICEZ", then the length before compression.
    private static let mark: [UInt8] = [0x49, 0x43, 0x45, 0x5A]
    /// Nothing the database holds is larger. A damaged length doesn't get to ask for more.
    private static let limit = 64 * 1024 * 1024

    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    private lazy var packing = [UInt8](repeating: 0, count: compression_encode_scratch_buffer_size(COMPRESSION_LZFSE))
    private lazy var unpacking = [UInt8](repeating: 0, count: compression_decode_scratch_buffer_size(COMPRESSION_LZFSE))
    private var room: [UInt8] = []

    // MARK: - Connections

    func encode(_ flow: NetworkFlow) throws -> Data {
        guard !flow.httpExchanges.isEmpty || !flow.payloadChunks.isEmpty else { return packed(try encoder.encode(flow)) }
        var light = flow
        light.dropContent()
        return packed(try encoder.encode(light))
    }

    func flow(from blob: UnsafeRawBufferPointer) -> NetworkFlow? {
        unpacked(blob).flatMap { try? decoder.decode(NetworkFlow.self, from: $0) }
    }

    // MARK: - What was said

    enum Item { case exchange(HTTPExchange), chunk(PayloadChunk) }

    /// What kind it is, the length of each part, and the parts.
    func encode(_ exchange: HTTPExchange) throws -> Data {
        let light = try encoder.encode(exchange.with(requestBody: Data(), responseBody: Data()))
        return packed(Self.joined(0, light, exchange.requestBody, exchange.responseBody))
    }

    func encode(_ chunk: PayloadChunk) throws -> Data {
        let light = PayloadChunk(id: chunk.id, timestamp: chunk.timestamp, isOutbound: chunk.isOutbound, data: Data(), isDecrypted: chunk.isDecrypted)
        return packed(Self.joined(1, try encoder.encode(light), chunk.data, Data()))
    }

    private static func joined(_ kind: UInt8, _ parts: Data...) -> Data {
        var data = Data(capacity: 13 + parts.reduce(0) { $0 + $1.count })
        data.append(kind)
        for part in parts { withUnsafeBytes(of: UInt32(clamping: part.count).littleEndian) { data.append(contentsOf: $0) } }
        for part in parts { data.append(part) }
        return data
    }

    func item(from blob: UnsafeRawBufferPointer) -> Item? {
        guard let data = unpacked(blob), data.count >= 13 else { return nil }
        let lengths = (0..<3).map { part in (0..<4).reduce(0) { $0 | Int(data[data.startIndex + 1 + part * 4 + $1]) << (8 * $1) } }
        guard lengths.reduce(13, +) == data.count else { return nil }
        var start = data.startIndex + 13
        let parts = lengths.map { length in
            defer { start += length }
            return Data(data[start..<(start + length)])
        }
        if data[data.startIndex] == 0 {
            return (try? decoder.decode(HTTPExchange.self, from: parts[0])).map { .exchange($0.with(requestBody: parts[1], responseBody: parts[2])) }
        }
        return (try? decoder.decode(PayloadChunk.self, from: parts[0])).map {
            .chunk(PayloadChunk(id: $0.id, timestamp: $0.timestamp, isOutbound: $0.isOutbound, data: parts[1], isDecrypted: $0.isDecrypted))
        }
    }

    // MARK: - Compression

    /// As it is, when compressing doesn't make it smaller.
    func packed(_ data: Data) -> Data {
        guard data.count >= 256 else { return data }
        if room.count < data.count { room = [UInt8](repeating: 0, count: data.count) }
        let length = data.withUnsafeBytes { from in
            room.withUnsafeMutableBufferPointer { to in
                packing.withUnsafeMutableBytes { scratch in
                    // Room for what would still be smaller. If that isn't enough, nothing comes back.
                    compression_encode_buffer(
                        to.baseAddress!, data.count - 8, from.bindMemory(to: UInt8.self).baseAddress!, data.count, scratch.baseAddress, COMPRESSION_LZFSE
                    )
                }
            }
        }
        guard length > 0 else { return data }
        var result = Data(capacity: length + 8)
        result.append(contentsOf: Self.mark)
        withUnsafeBytes(of: UInt32(data.count).littleEndian) { result.append(contentsOf: $0) }
        result.append(contentsOf: room[..<length])
        return result
    }

    private func unpacked(_ blob: UnsafeRawBufferPointer) -> Data? {
        guard !blob.isEmpty else { return nil }
        guard blob.count > 8, blob.prefix(4).elementsEqual(Self.mark) else { return Data(blob) }
        let length = Int(UInt32(littleEndian: blob.loadUnaligned(fromByteOffset: 4, as: UInt32.self)))
        guard length > 0, length <= Self.limit else { return nil }
        var data = Data(count: length)
        let got = data.withUnsafeMutableBytes { to in
            unpacking.withUnsafeMutableBytes { scratch in
                compression_decode_buffer(
                    to.bindMemory(to: UInt8.self).baseAddress!, length, blob.bindMemory(to: UInt8.self).baseAddress! + 8, blob.count - 8,
                    scratch.baseAddress, COMPRESSION_LZFSE
                )
            }
        }
        return got == length ? data : nil
    }
}

private extension HTTPExchange {
    func with(requestBody: Data, responseBody: Data) -> HTTPExchange {
        HTTPExchange(
            id: id, timestamp: timestamp, method: method, path: path, host: host, httpVersion: httpVersion,
            requestHeaders: requestHeaders, requestBody: requestBody, requestBodyTotalBytes: requestBodyTotalBytes,
            statusCode: statusCode, statusReason: statusReason, responseHeaders: responseHeaders,
            responseBody: responseBody, responseBodyTotalBytes: responseBodyTotalBytes,
            isDecrypted: isDecrypted, durationMs: durationMs, webSocketFrames: webSocketFrames
        )
    }
}
