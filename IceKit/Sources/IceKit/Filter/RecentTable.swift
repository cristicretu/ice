/// A dictionary that remembers the entries used last, up to a limit.
///
/// Emptying a full cache is simpler, but on a busy Mac that throws away everything at once, again and again, and each
/// time every app has to be looked up from the start. Here the quarter that was used longest ago goes, all in one step,
/// so adding an entry stays cheap on average.
public struct RecentTable<Key: Hashable, Value> {
    private var entries: [Key: (value: Value, used: UInt64)] = [:]
    private var clock: UInt64 = 0
    public let limit: Int

    public init(limit: Int) { self.limit = limit }

    public var count: Int { entries.count }
    var keys: Dictionary<Key, (value: Value, used: UInt64)>.Keys { entries.keys }

    /// Reading counts as use.
    public subscript(key: Key) -> Value? {
        mutating get {
            guard let index = entries.index(forKey: key) else { return nil }
            clock += 1
            entries.values[index].used = clock
            return entries.values[index].value
        }
        set {
            clock += 1
            guard let newValue else { entries[key] = nil; return }
            entries[key] = (newValue, clock)
            if entries.count > limit { dropOldest(limit / 4 + 1) }
        }
    }

    /// Without counting as use.
    public func peek(_ key: Key) -> Value? { entries[key]?.value }

    public mutating func removeAll(where shouldRemove: (Key, Value) -> Bool) {
        entries = entries.filter { !shouldRemove($0.key, $0.value.value) }
    }

    public mutating func removeAll() { entries = [:] }

    public mutating func keepNewest(_ count: Int) {
        if entries.count > count { dropOldest(entries.count - count) }
    }

    private mutating func dropOldest(_ count: Int) {
        let limit = entries.values.map(\.used).sorted()[min(count, entries.count) - 1]
        entries = entries.filter { $0.value.used > limit }
    }
}

extension RecentTable: Sendable where Key: Sendable, Value: Sendable {}
