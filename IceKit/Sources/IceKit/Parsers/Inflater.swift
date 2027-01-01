import Compression
import Foundation

/// Opens a compressed stream as it arrives. What comes later can refer to what came before, so it has to see all of it.
final class Inflater {
    private let stream: UnsafeMutablePointer<compression_stream>
    private let room: UnsafeMutablePointer<UInt8>
    private static let roomSize = 16 * 1024
    private(set) var hasFailed = false

    init?() {
        stream = .allocate(capacity: 1)
        room = .allocate(capacity: Self.roomSize)
        guard Self.begin(stream) else {
            stream.deallocate()
            room.deallocate()
            return nil
        }
    }

    deinit {
        compression_stream_destroy(stream)
        stream.deallocate()
        room.deallocate()
    }

    private static func begin(_ stream: UnsafeMutablePointer<compression_stream>) -> Bool {
        compression_stream_init(stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK
    }

    /// Adds what comes out to `output`, up to `limit` bytes of it. Returns how much came out.
    func feed(_ bytes: UnsafeRawBufferPointer, into output: inout Data, limit: Int) -> Int {
        guard !hasFailed, let start = bytes.bindMemory(to: UInt8.self).baseAddress else { return 0 }
        var produced = 0
        stream.pointee.src_ptr = start
        stream.pointee.src_size = bytes.count
        while true {
            stream.pointee.dst_ptr = room
            stream.pointee.dst_size = Self.roomSize
            let status = compression_stream_process(stream, 0)
            let count = Self.roomSize - stream.pointee.dst_size
            produced += count
            if output.count < limit { output.append(room, count: min(count, limit - output.count)) }
            switch status {
            case COMPRESSION_STATUS_OK:
                // Full means there may be more.
                if stream.pointee.src_size == 0, count < Self.roomSize { return produced }
                if count == 0, stream.pointee.src_size > 0 { hasFailed = true; return produced }
            case COMPRESSION_STATUS_END:
                // The sender closed this stream and begins a new one with the next message.
                let left = stream.pointee.src_size, next = stream.pointee.src_ptr
                compression_stream_destroy(stream)
                guard Self.begin(stream) else { hasFailed = true; return produced }
                guard left > 0 else { return produced }
                stream.pointee.src_ptr = next
                stream.pointee.src_size = left
            default:
                hasFailed = true
                return produced
            }
        }
    }
}
