import Darwin
import Foundation

/// Lets a thread sleep until a descriptor has something to read, somebody rings, or a time has come. Nothing runs before.
final class Doorbell: Sendable {
    /// Belongs to this object from `init` to `deinit`. The kernel lets several threads use it at once.
    private let queue: Int32
    private static let bell: UInt = 1

    init?(_ descriptor: Int32) {
        guard descriptor >= 0 else { return nil }
        queue = kqueue()
        guard queue >= 0 else { return nil }
        var watched = [
            Darwin.kevent(ident: UInt(descriptor), filter: Int16(EVFILT_READ), flags: UInt16(EV_ADD), fflags: 0, data: 0, udata: nil),
            Darwin.kevent(ident: Self.bell, filter: Int16(EVFILT_USER), flags: UInt16(EV_ADD | EV_CLEAR), fflags: 0, data: 0, udata: nil),
        ]
        guard kevent(queue, &watched, Int32(watched.count), nil, 0, nil) == 0 else {
            Darwin.close(queue)
            return nil
        }
    }

    deinit { Darwin.close(queue) }

    /// Whoever waits, or waits next, wakes up.
    func ring() {
        var event = Darwin.kevent(ident: Self.bell, filter: Int16(EVFILT_USER), flags: 0, fflags: UInt32(NOTE_TRIGGER), data: 0, udata: nil)
        _ = kevent(queue, &event, 1, nil, 0, nil)
    }

    func wait(until deadline: ContinuousClock.Instant?) {
        var event = Darwin.kevent()
        guard let deadline else {
            _ = kevent(queue, nil, 0, &event, 1, nil)
            return
        }
        let left = max(.zero, deadline - .now).components
        var time = timespec(tv_sec: Int(left.seconds), tv_nsec: Int(left.attoseconds / 1_000_000_000))
        _ = kevent(queue, nil, 0, &event, 1, &time)
    }
}
