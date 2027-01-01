import Synchronization
import Foundation

/// How much of the bodies of requests and answers may wait in memory, for all connections together. Past it, bodies
/// are only counted. The apps on this Mac can have hundreds of connections open, and every one of them can carry a video.
public final class BodyRoom: Sendable {
    public static let shared = BodyRoom(bytes: 32 * 1024 * 1024)

    private let left: Atomic<Int>

    public init(bytes: Int) { left = Atomic(bytes) }

    public var free: Int { left.load(ordering: .relaxed) }

    func take(_ wanted: Int) -> Int {
        var current = left.load(ordering: .relaxed)
        while true {
            let got = min(wanted, max(current, 0))
            guard got > 0 else { return 0 }
            let (done, now) = left.weakCompareExchange(expected: current, desired: current - got, ordering: .relaxed)
            if done { return got }
            current = now
        }
    }

    func giveBack(_ count: Int) {
        if count > 0 { left.add(count, ordering: .relaxed) }
    }
}

/// The beginning of a body, and how long all of it was.
struct KeptBody {
    private(set) var data = Data()
    private(set) var total = 0
    /// What comes after a gap would be read as if there were none.
    private var isCut = false

    mutating func add(_ bytes: UnsafeRawBufferPointer, limit: Int, room: BodyRoom) {
        total += bytes.count
        guard !isCut, !bytes.isEmpty else { return }
        let fitting = min(bytes.count, limit - data.count)
        let got = fitting > 0 ? room.take(fitting) : 0
        if got > 0 { data.append(contentsOf: bytes[..<got]) }
        isCut = got < bytes.count
    }

    /// Gives the memory back to the room and the bytes to the caller.
    mutating func leave(_ room: BodyRoom) -> Data {
        room.giveBack(data.count)
        defer { data = Data() }
        return data
    }
}
