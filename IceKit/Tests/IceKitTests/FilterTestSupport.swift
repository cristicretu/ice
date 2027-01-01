import Foundation
import Synchronization
@testable import IceKit

/// Bytes as an app would send them.
enum Wire {
    /// The handshake message of a ClientHello. `padding` makes it as long as one with post-quantum keys.
    static func hello(_ name: String, padding: Int = 0) -> Data {
        func u16(_ value: Int) -> [UInt8] { [UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)] }
        let host = Array(name.utf8)
        var extensions: [UInt8] = []
        if padding > 0 { extensions += u16(0x0033) + u16(padding) + [UInt8](repeating: 0xAB, count: padding) }
        extensions += u16(0) + u16(host.count + 5) + u16(host.count + 3) + [0] + u16(host.count) + host
        extensions += u16(16) + u16(5) + u16(3) + [2] + Array("h2".utf8)
        var body: [UInt8] = [3, 3] + [UInt8](repeating: 7, count: 32) + [0] + u16(4) + u16(0x1301) + u16(0x1302) + [1, 0]
        body += u16(extensions.count) + extensions
        return Data([1, UInt8(body.count >> 16), UInt8(body.count >> 8 & 0xFF), UInt8(body.count & 0xFF)] + body)
    }

    /// Wrapped in TLS records of at most `size` bytes.
    static func records(_ message: Data, size: Int = 16_384) -> Data {
        var out = Data(), rest = message
        while !rest.isEmpty {
            let piece = rest.prefix(size)
            out += [0x16, 3, 1, UInt8(piece.count >> 8), UInt8(piece.count & 0xFF)]
            out += piece
            rest = Data(rest.dropFirst(piece.count))
        }
        return out
    }

    static func request(host: String, path: String = "/") -> Data {
        Data("GET \(path) HTTP/1.1\r\nUser-Agent: test\r\nHost: \(host)\r\nAccept: */*\r\n\r\n".utf8)
    }

    static func dnsAnswer(_ name: String, _ address: [UInt8]) -> Data {
        var out = Data([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
        for label in name.split(separator: ".") { out += [UInt8(label.utf8.count)] + Array(label.utf8) }
        out += [0, 0, 1, 0, 1, 0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4] + address
        return out
    }
}

/// A filter with somebody who writes down everything it says.
final class FilterBench: Sendable {
    struct Log {
        var events: [FlowEvent] = []
        var questions: [PendingConnectionPrompt] = []
        var resumed: [(UUID, FlowFilter.OpenVerdict)] = []
        var letGo: [(UUID, FlowFilter.DataVerdict)] = []
        var wake: ContinuousClock.Instant?
    }

    let notes: Notes
    let filter: FlowFilter
    let start = ContinuousClock.now

    init(_ mode: FirewallMode = .observeOnly, rules: [FirewallRule] = [], capturesPlainHTTP: Bool = true, looksIntoQUIC: Bool = false) {
        let notes = Notes()
        self.notes = notes
        filter = FlowFilter(outlet: .init(
            event: { event in notes.log.withLock { $0.events.append(event) } },
            ask: { prompt in notes.log.withLock { $0.questions.append(prompt) } },
            resume: { id, verdict in notes.log.withLock { $0.resumed.append((id, verdict)) } },
            letGo: { id, verdict in notes.log.withLock { $0.letGo.append((id, verdict)) } },
            wakeAt: { time in notes.log.withLock { $0.wake = time } }
        ))
        use(mode, rules: rules, capturesPlainHTTP: capturesPlainHTTP, looksIntoQUIC: looksIntoQUIC)
    }

    final class Notes: Sendable { let log = Mutex(Log()) }

    func use(_ mode: FirewallMode, rules: [FirewallRule] = [], capturesPlainHTTP: Bool = true, looksIntoQUIC: Bool = false, at time: Duration = .zero) {
        filter.use(
            .init(firewall: FirewallPolicy(mode: mode, rules: rules), capturesPlainHTTP: capturesPlainHTTP, looksIntoQUIC: looksIntoQUIC),
            at: start + time
        )
    }

    /// Reads along with the app that ``opening(_:port:_:_:hostname:app:)`` makes up.
    func readAlong(_ mode: FirewallMode = .observeOnly, rules: [FirewallRule] = []) {
        let policy = DeepInspectPolicy(isEnabled: true, inspectedBundleIDs: ["com.example.app"])
        filter.use(.init(firewall: FirewallPolicy(mode: mode, rules: rules), reads: policy), at: start)
    }

    static func app(_ bundleID: String = "com.example.app") -> ProcessSnapshot {
        ProcessSnapshot(pid: 100, name: "app", executablePath: "/Applications/App.app/Contents/MacOS/app", bundleIdentifier: bundleID)
    }

    func opening(
        _ host: String = "93.184.216.34",
        port: UInt16 = 443,
        _ transport: TransportProtocol = .tcp,
        _ direction: FlowDirection = .outbound,
        hostname: String? = nil,
        app: ProcessSnapshot = FilterBench.app()
    ) -> FlowFilter.Opening {
        .init(id: UUID(), direction: direction, transport: transport, localHost: "192.168.1.2", localPort: 50_000, remoteHost: host, remotePort: port, hostname: hostname, process: app)
    }

    /// Sends `bytes` in pieces as the system would: it shows at most what was asked for, starting after what has passed.
    /// Returns the last verdict, and how many bytes left the Mac before the end was known.
    func send(_ bytes: Data, on opening: FlowFilter.Opening, pieces: Int = .max, repeatsHeld: Bool = true) -> (verdict: FlowFilter.DataVerdict, passed: Int) {
        var written = 0, passed = 0, shown = 0, peek = FlowFilter.firstLook
        var last = FlowFilter.DataVerdict.more(pass: 0, peek: peek)
        while written < bytes.count {
            written = min(bytes.count, written + min(pieces, bytes.count))
            while passed + peek > shown, shown < written {
                let from = repeatsHeld ? passed : shown
                let to = min(written, passed + peek)
                guard to > shown else { break }
                last = filter.sent(opening.id, Data(bytes[from..<to]), at: from, now: start)
                shown = to
                switch last {
                case .allow: return (last, bytes.count)
                case .drop: return (last, passed)
                case .more(let pass, let more):
                    passed = pass == 0 ? passed : from + pass
                    peek = more
                }
            }
        }
        return (last, passed)
    }

    var wake: ContinuousClock.Instant? { notes.log.withLock { $0.wake } }
    var events: [FlowEvent] { notes.log.withLock { $0.events } }
    var questions: [PendingConnectionPrompt] { notes.log.withLock { $0.questions } }
    var resumed: [(UUID, FlowFilter.OpenVerdict)] { notes.log.withLock { $0.resumed } }
    var letGo: [(UUID, FlowFilter.DataVerdict)] { notes.log.withLock { $0.letGo } }

    var started: [NetworkFlow] { events.compactMap { if case .flowStarted(let flow) = $0 { flow } else { nil } } }
    var updates: [FlowUpdate] { events.compactMap { if case .flowUpdated(let update) = $0 { update } else { nil } } }
    var closes: [FlowClose] { events.compactMap { if case .flowClosed(let close) = $0 { close } else { nil } } }
    var exchanges: [HTTPExchange] { events.compactMap { if case .httpExchangeCaptured(_, let exchange) = $0 { exchange } else { nil } } }
}

func block(_ domain: String? = nil, app: String? = nil, ip: String? = nil) -> FirewallRule {
    FirewallRule(name: "Block \(domain ?? app ?? ip ?? "all")", action: .block, bundleIdentifier: app, domainPattern: domain, ipOrCIDR: ip)
}

func allow(_ domain: String? = nil, app: String? = nil, ip: String? = nil) -> FirewallRule {
    FirewallRule(name: "Allow \(domain ?? app ?? ip ?? "all")", action: .allow, bundleIdentifier: app, domainPattern: domain, ipOrCIDR: ip)
}
