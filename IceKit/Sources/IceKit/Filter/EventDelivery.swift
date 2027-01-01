import Foundation
import Synchronization

/// Brings everything the extension notices to the app, or keeps it on disk until the app is there.
///
/// - Events travel in batches. A look at live traffic needs one every moment, a hidden app needs one a second.
/// - The app confirms each batch. When it stops doing so, events go to disk instead of piling up in memory.
/// - After a pause it gets what it missed first, in order, and only then what happens now.
/// - Nothing runs while nothing happens. Every timer here fires once, for events that are waiting.
public final class EventDelivery: @unchecked Sendable {
    /// Somebody who takes events. `send` calls the closure once the batch has arrived.
    public struct Receiver: Sendable {
        public var send: @Sendable (Data, @escaping @Sendable () -> Void) -> Void
        public init(send: @escaping @Sendable (Data, @escaping @Sendable () -> Void) -> Void) { self.send = send }
    }

    public struct Pace: Sendable {
        /// While someone is looking.
        public var watched = Duration.milliseconds(60)
        /// While the app runs without a window.
        public var unwatched = Duration.seconds(1)
        /// While the app is closed. Longer means fewer writes, and this much can be lost if the extension is killed.
        public var away = Duration.seconds(10)
        /// So many events are enough for a batch of their own.
        public var full = 512
        /// Batches that may be on their way at once.
        public var unconfirmed = 8
        /// So many events may wait for an app that is too slow. Then they go to disk.
        public var patience = 8_192
        /// Nor is a batch larger than about this many bytes. What was read of a request can be half a megabyte.
        public var heavy = 2 * 1024 * 1024
        /// The same as ``patience``, in bytes.
        public var burden = 24 * 1024 * 1024

        public init() {}
    }

    private enum Mode { case away, catchingUp, live }

    /// Everything here is used on `queue` alone, except for `inbox`.
    private struct Inbox {
        var events: [FlowEvent] = []
        /// Bytes of traffic in them.
        var weight = 0
        /// When the timer fires, if it is set.
        var isTimerSet = false
        var mode = Mode.away
        var isWatched = true
    }

    private let inbox = Mutex(Inbox())
    private let queue: DispatchQueue
    private let timer: DispatchSourceTimer
    private let spool: EventSpool
    private let pace: Pace
    /// Adds to a new connection what takes too long to find out while it waits.
    private let complete: @Sendable (ProcessSnapshot) -> ProcessSnapshot
    private let encoder = JSONEncoder()

    private var receiver: (id: UUID, receiver: Receiver)?
    private var unconfirmed = 0
    /// Something is waiting for the app to confirm what it already has.
    private var isHeldBack = false
    /// Bytes of connections that moved some while the app was away. They would fill the disk one by one.
    private var movedWhileAway: [UUID: FlowUpdate] = [:]
    /// Ice is being removed, so nothing goes to disk any more.
    private var keepsNothing = false
    private let late = Atomic(0)
    /// Called after each batch, on the queue.
    private let afterBatch: @Sendable () -> Void

    public init(
        spoolFile: URL,
        spoolLimit: Int = 16 * 1024 * 1024,
        pace: Pace = Pace(),
        queue: DispatchQueue = DispatchQueue(label: "com.mihaicristian.ice.delivery", qos: .utility),
        complete: @escaping @Sendable (ProcessSnapshot) -> ProcessSnapshot = { $0 },
        afterBatch: @escaping @Sendable () -> Void = {}
    ) {
        spool = EventSpool(file: spoolFile, limit: spoolLimit)
        self.pace = pace
        self.queue = queue
        self.complete = complete
        self.afterBatch = afterBatch
        timer = DispatchSource.makeTimerSource(queue: queue)
        timer.setEventHandler { [weak self] in self?.flush() }
        timer.activate()
    }

    deinit { timer.cancel() }

    /// How many events the app got later than they happened.
    public var deliveredLate: Int { late.load(ordering: .relaxed) }

    // MARK: In

    public func add(_ event: FlowEvent) {
        let delay: Duration? = inbox.withLock { box in
            box.events.append(event)
            let before = box.weight
            box.weight += EventBatch.weight(of: event)
            let isFull = box.events.count.isMultiple(of: pace.full) || box.weight / pace.heavy > before / pace.heavy
            guard !box.isTimerSet || isFull else { return nil }
            box.isTimerSet = true
            if isFull { return .zero }
            return switch box.mode {
            case .live: box.isWatched ? pace.watched : pace.unwatched
            case .catchingUp: pace.watched
            case .away: pace.away
            }
        }
        if let delay { set(delay) }
    }

    private func set(_ delay: Duration) {
        let milliseconds = Int(delay / .milliseconds(1))
        timer.schedule(deadline: .now() + .milliseconds(milliseconds), leeway: .milliseconds(milliseconds / 4))
    }

    /// While nobody looks, events can wait longer and wake both sides less often.
    public func setWatched(_ isWatched: Bool) {
        let hasWaiting = inbox.withLock { box in
            box.isWatched = isWatched
            return isWatched && !box.events.isEmpty
        }
        if hasWaiting { queue.async { self.flush() } }
    }

    // MARK: Out

    public func connect(_ id: UUID, _ receiver: Receiver) {
        queue.async { [self] in
            self.receiver = (id, receiver)
            unconfirmed = 0
            isHeldBack = false
            // What waited until now happened before anything new.
            keep(take())
            inbox.withLock { $0.mode = .catchingUp }
            catchUp()
        }
    }

    public func disconnect(_ id: UUID) {
        queue.async { [self] in
            guard receiver?.id == id else { return }
            goAway()
            receiver = nil
        }
    }

    /// Writes down what is still in memory. Call it before the process ends.
    public func close() {
        queue.sync {
            let events = take()
            inbox.withLock { $0.mode = .away }
            keep(events)
            keepMoves()
        }
    }

    /// Deletes what is on disk, and writes nothing more until ``keepAgain()``.
    public func forget() {
        queue.sync {
            keepsNothing = true
            movedWhileAway = [:]
            spool.removeAll()
        }
    }

    public func keepAgain() { queue.async { self.keepsNothing = false } }

    private func take() -> [FlowEvent] {
        inbox.withLock { box in
            box.isTimerSet = false
            box.weight = 0
            return exchange(&box.events, with: [])
        }
    }

    private func flush() {
        switch inbox.withLock({ $0.mode }) {
        case .away:
            keep(take())
            // The filter was off and is back, and the app has been there all along.
            if receiver != nil, unconfirmed == 0 { inbox.withLock { $0.mode = .catchingUp }; catchUp() }
        case .catchingUp:
            // They come after what is on disk. Too many of them go there as well.
            if isTooMuch { keep(take()) }
        case .live:
            guard unconfirmed < pace.unconfirmed else {
                // The next confirmation brings us back here. Until then no timer runs.
                isHeldBack = true
                if isTooMuch { goAway() }
                return
            }
            isHeldBack = false
            for batch in EventBatch.divided(EventBatch.folded(completed(take())), heavy: pace.heavy) {
                if let message = try? encoder.encode(batch) { send(message) }
            }
        }
        afterBatch()
    }

    private var isTooMuch: Bool { inbox.withLock { $0.events.count > pace.patience || $0.weight > pace.burden } }

    private func send(_ message: Data) {
        guard let (id, receiver) = receiver else { return }
        unconfirmed += 1
        receiver.send(message) { [weak self] in
            guard let self else { return }
            queue.async { self.confirmed(id) }
        }
    }

    private func confirmed(_ id: UUID) {
        guard let receiver, receiver.id == id else { return }
        unconfirmed = max(0, unconfirmed - 1)
        switch inbox.withLock({ $0.mode }) {
        case .live: if isHeldBack { flush() }
        // It had stopped answering, and is back.
        case .away: if unconfirmed == 0 { inbox.withLock { $0.mode = .catchingUp }; catchUp() }
        case .catchingUp: break
        }
    }

    /// Hands over one batch after the other from disk, and goes live when there are none left.
    private func catchUp() {
        guard let (id, receiver) = receiver else { return }
        guard let batch = spool.next() else {
            if isTooMuch { keep(take()); return catchUp() }
            let moves = movedWhileAway.values.map(FlowEvent.flowUpdated)
            movedWhileAway = [:]
            inbox.withLock { box in
                box.mode = .live
                box.events.insert(contentsOf: moves, at: 0)
            }
            return flush()
        }
        receiver.send(batch.message) { [weak self] in
            guard let self else { return }
            queue.async {
                guard self.receiver?.id == id, self.inbox.withLock({ $0.mode }) == .catchingUp else { return }
                self.spool.confirm(batch)
                self.late.add(batch.count, ordering: .relaxed)
                self.catchUp()
            }
        }
    }

    private func goAway() {
        inbox.withLock { $0.mode = .away }
        keep(take())
    }

    private func completed(_ events: [FlowEvent]) -> [FlowEvent] {
        events.map { event in
            guard case .flowStarted(var flow) = event else { return event }
            flow.process = complete(flow.process)
            return .flowStarted(flow)
        }
    }

    private func keep(_ events: [FlowEvent]) {
        var lasting: [FlowEvent] = []
        for event in EventBatch.folded(completed(events)) {
            switch event {
            case .flowUpdated(let update) where update.isOnlyBytes:
                let known = movedWhileAway[update.flowID]
                movedWhileAway[update.flowID] = FlowUpdate(
                    flowID: update.flowID,
                    timestamp: update.timestamp,
                    bytesOutDelta: (known?.bytesOutDelta ?? 0) &+ update.bytesOutDelta,
                    bytesInDelta: (known?.bytesInDelta ?? 0) &+ update.bytesInDelta
                )
            case .flowClosed(let close):
                // It comes with the totals.
                movedWhileAway[close.flowID] = nil
                lasting.append(event)
            default:
                lasting.append(event)
            }
        }
        // Far more connections than can be open at once.
        if movedWhileAway.count > 20_000 { keepMoves() }
        if !keepsNothing { try? spool.add(lasting) }
    }

    private func keepMoves() {
        if !keepsNothing { try? spool.add(movedWhileAway.values.map(FlowEvent.flowUpdated)) }
        movedWhileAway = [:]
    }
}

private func exchange<T>(_ value: inout T, with new: T) -> T {
    let old = value
    value = new
    return old
}
