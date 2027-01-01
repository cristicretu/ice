import Foundation

/// Works through what comes in one after the other, away from the main actor, and hands over the results in the same order.
///
/// A task for each message would be simpler, but tasks may overtake each other: a connection would close before it opened.
nonisolated final class Pipeline<Raw: Sendable, Value: Sendable>: Sendable {
    private let input: AsyncStream<Raw>.Continuation

    init(_ prepare: @escaping @Sendable (Raw) -> Value, use: @escaping @MainActor @Sendable (Value) -> Void) {
        let (stream, input) = AsyncStream<Raw>.makeStream()
        self.input = input
        Task.detached(priority: .utility) {
            for await raw in stream { await use(prepare(raw)) }
        }
    }

    deinit { input.finish() }

    func add(_ raw: Raw) { input.yield(raw) }
}
