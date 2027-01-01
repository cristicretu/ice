import Foundation

/// Wireshark-style recursive-descent Display Filter compiler & evaluator for `DecodedPacket` / `PacketSummary`,
/// plus single-pass live Protocol Hierarchy and Top-Talker analytics.
public enum DisplayFilterEngine {
    public struct CompileError: Error, LocalizedError, Equatable, Sendable {
        public let message: String
        public var errorDescription: String? { message }
    }

    public struct PacketContext: Sendable {
        public let decoded: DecodedPacket
        public let summary: PacketSummary
        public let wireLength: UInt32

        public init(decoded: DecodedPacket, summary: PacketSummary, wireLength: UInt32) {
            self.decoded = decoded
            self.summary = summary
            self.wireLength = wireLength
        }
    }

    public enum CompiledFilter: Sendable {
        case matchAll
        case substring(String)
        case expression(Node)

        public func matches(_ ctx: PacketContext) -> Bool {
            switch self {
            case .matchAll:
                return true
            case .substring(let q):
                return DisplayFilterEngine.matchesSubstring(q, ctx: ctx)
            case .expression(let node):
                return DisplayFilterEngine.eval(node, ctx: ctx)
            }
        }
    }

    public enum CompareOp: Sendable, Equatable {
        case eq, neq, gt, gte, lt, lte, contains
    }

    public indirect enum Node: Sendable, Equatable {
        case and(Node, Node)
        case or(Node, Node)
        case not(Node)
        case predicate(String)
        case comparison(field: String, op: CompareOp, value: String)
    }

    // MARK: - Known Grammar Symbols

    private static let barePredicates: Set<String> = [
        "tcp", "udp", "dns", "tls", "quic", "http", "http2", "grpc",
        "icmp", "arp", "wifi", "wlan", "ipv4", "ipv6", "vlan", "badfcs", "pktap",
        "tcp.syn", "tcp.ack", "tcp.fin", "tcp.rst", "tcp.psh", "dns.resp"
    ]

    private static let knownFields: Set<String> = [
        "ip.addr", "ip.src", "ip.dst", "ip.ttl", "ip.proto",
        "tcp.port", "tcp.srcport", "tcp.dstport", "tcp.flags", "tcp.syn", "tcp.ack", "tcp.fin", "tcp.rst", "tcp.psh",
        "udp.port", "udp.srcport", "udp.dstport",
        "dns.qry.name", "dns.qr", "dns.resp",
        "tls.sni", "tls.alpn", "tls.ja4", "tls.version",
        "http.line", "quic.version",
        "wlan.ssid", "wlan.bssid",
        "eth.addr", "eth.src", "eth.dst",
        "proc.name", "proc.pid",
        "frame.len", "proto", "info"
    ]

    // MARK: - Compilation

    /// Compiles a display filter string into a fast evaluator.
    /// Plain single terms that aren't filter expressions (e.g. `github` or `192.168.0.1`)
    /// fall back seamlessly to case-insensitive substring matching.
    public static func compile(_ raw: String) -> Result<CompiledFilter, CompileError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .success(.matchAll) }

        let tokens: [Token]
        switch tokenize(trimmed) {
        case .success(let t): tokens = t
        case .failure(let err): return .failure(err)
        }
        guard !tokens.isEmpty else { return .success(.matchAll) }
        // Parentheses are read one inside the other, which only goes so deep.
        guard tokens.count <= 1_000 else { return .failure(CompileError(message: "This filter is too long")) }

        // Fast-path plain text search if single word/literal is not a protocol predicate or operator expression
        if tokens.count == 1 {
            if case .ident(let word) = tokens[0] {
                let lower = word.lowercased()
                if barePredicates.contains(lower) {
                    return .success(.expression(.predicate(lower)))
                }
                if knownFields.contains(lower) {
                    return .success(.expression(.predicate(lower)))
                }
                return .success(.substring(trimmed))
            }
            if case .string(let s) = tokens[0] {
                return .success(.substring(s))
            }
            if case .number = tokens[0] {
                return .success(.substring(trimmed))
            }
        }

        // Check if expression looks like plain multi-word search (no operators, no parens, no known fields/predicates)
        let hasFilterSyntax = tokens.contains { tok in
            switch tok {
            case .op, .and, .or, .not, .lparen, .rparen:
                return true
            case .ident(let w):
                let l = w.lowercased()
                return barePredicates.contains(l) || knownFields.contains(l)
            case .string, .number:
                return false
            }
        }
        if !hasFilterSyntax {
            return .success(.substring(trimmed))
        }

        var parser = Parser(tokens: tokens)
        switch parser.parse() {
        case .success(let ast):
            return .success(.expression(ast))
        case .failure(let err):
            return .failure(err)
        }
    }

    // MARK: - Lexer

    private enum Token: Equatable {
        case lparen
        case rparen
        case and
        case or
        case not
        case op(CompareOp)
        case ident(String)
        case string(String)
        case number(String)
    }

    private static func tokenize(_ input: String) -> Result<[Token], CompileError> {
        let chars = Array(input)
        var i = 0
        var out: [Token] = []

        while i < chars.count {
            let c = chars[i]
            if c.isWhitespace {
                i += 1
                continue
            }
            if c == "(" { out.append(.lparen); i += 1; continue }
            if c == ")" { out.append(.rparen); i += 1; continue }
            if c == "&", i + 1 < chars.count, chars[i + 1] == "&" {
                out.append(.and); i += 2; continue
            }
            if c == "|", i + 1 < chars.count, chars[i + 1] == "|" {
                out.append(.or); i += 2; continue
            }
            if c == "=", i + 1 < chars.count, chars[i + 1] == "=" {
                out.append(.op(.eq)); i += 2; continue
            }
            if c == "!", i + 1 < chars.count, chars[i + 1] == "=" {
                out.append(.op(.neq)); i += 2; continue
            }
            if c == "!" {
                out.append(.not); i += 1; continue
            }
            if c == ">" {
                if i + 1 < chars.count, chars[i + 1] == "=" {
                    out.append(.op(.gte)); i += 2
                } else {
                    out.append(.op(.gt)); i += 1
                }
                continue
            }
            if c == "<" {
                if i + 1 < chars.count, chars[i + 1] == "=" {
                    out.append(.op(.lte)); i += 2
                } else {
                    out.append(.op(.lt)); i += 1
                }
                continue
            }
            if c == "\"" || c == "'" {
                let quote = c
                i += 1
                var buf = ""
                var closed = false
                while i < chars.count {
                    if chars[i] == "\\" && i + 1 < chars.count {
                        buf.append(chars[i + 1])
                        i += 2
                    } else if chars[i] == quote {
                        closed = true
                        i += 1
                        break
                    } else {
                        buf.append(chars[i])
                        i += 1
                    }
                }
                guard closed else {
                    return .failure(CompileError(message: "Unterminated quoted string"))
                }
                out.append(.string(buf))
                continue
            }

            // Half of an operator, as anyone types it on the way to the whole.
            if c == "=" || c == "&" || c == "|" {
                return .failure(CompileError(message: "Write \(c)\(c) instead of \(c)"))
            }

            // Identifier, IP address, domain, or number
            let start = i
            while i < chars.count {
                let ch = chars[i]
                if ch.isWhitespace || ch == "(" || ch == ")" || ch == "!" || ch == "=" || ch == "<" || ch == ">" || ch == "&" || ch == "|" {
                    break
                }
                i += 1
            }
            let word = String(chars[start..<i])
            let lower = word.lowercased()
            switch lower {
            case "and": out.append(.and)
            case "or": out.append(.or)
            case "not": out.append(.not)
            case "contains": out.append(.op(.contains))
            case "eq": out.append(.op(.eq))
            case "ne": out.append(.op(.neq))
            case "gt": out.append(.op(.gt))
            case "ge": out.append(.op(.gte))
            case "lt": out.append(.op(.lt))
            case "le": out.append(.op(.lte))
            default:
                if word.allSatisfy(\.isNumber) {
                    out.append(.number(word))
                } else {
                    out.append(.ident(word))
                }
            }
        }
        return .success(out)
    }

    // MARK: - Recursive-Descent Parser

    private struct Parser {
        let tokens: [Token]
        var pos = 0

        mutating func parse() -> Result<Node, CompileError> {
            switch parseOr() {
            case .failure(let err):
                return .failure(err)
            case .success(let node):
                if pos < tokens.count {
                    return .failure(CompileError(message: "Unexpected token near '\(describe(tokens[pos]))'"))
                }
                return .success(node)
            }
        }

        private mutating func parseOr() -> Result<Node, CompileError> {
            var left: Node
            switch parseAnd() {
            case .success(let n): left = n
            case .failure(let err): return .failure(err)
            }
            while pos < tokens.count, tokens[pos] == .or {
                pos += 1
                switch parseAnd() {
                case .success(let right): left = .or(left, right)
                case .failure(let err): return .failure(err)
                }
            }
            return .success(left)
        }

        private mutating func parseAnd() -> Result<Node, CompileError> {
            var left: Node
            switch parseNot() {
            case .success(let n): left = n
            case .failure(let err): return .failure(err)
            }
            while pos < tokens.count, tokens[pos] == .and {
                pos += 1
                switch parseNot() {
                case .success(let right): left = .and(left, right)
                case .failure(let err): return .failure(err)
                }
            }
            return .success(left)
        }

        private mutating func parseNot() -> Result<Node, CompileError> {
            if pos < tokens.count, tokens[pos] == .not {
                pos += 1
                switch parseNot() {
                case .success(let inner): return .success(.not(inner))
                case .failure(let err): return .failure(err)
                }
            }
            return parsePrimary()
        }

        private mutating func parsePrimary() -> Result<Node, CompileError> {
            guard pos < tokens.count else {
                return .failure(CompileError(message: "Expected expression"))
            }
            if tokens[pos] == .lparen {
                pos += 1
                let inner: Node
                switch parseOr() {
                case .success(let n): inner = n
                case .failure(let err): return .failure(err)
                }
                guard pos < tokens.count, tokens[pos] == .rparen else {
                    return .failure(CompileError(message: "Missing closing ')'"))
                }
                pos += 1
                return .success(inner)
            }

            guard case .ident(let fieldRaw) = tokens[pos] else {
                return .failure(CompileError(message: "Unexpected '\(describe(tokens[pos]))'"))
            }
            let field = fieldRaw.lowercased()
            pos += 1

            // Optional comparison operator
            if pos < tokens.count, case .op(let cmpOp) = tokens[pos] {
                guard knownFields.contains(field) else {
                    return .failure(CompileError(message: "Unknown field '\(fieldRaw)'"))
                }
                pos += 1
                guard pos < tokens.count else {
                    return .failure(CompileError(message: "Missing value after operator for '\(fieldRaw)'"))
                }
                let val: String
                switch tokens[pos] {
                case .ident(let s), .string(let s), .number(let s):
                    val = s
                    pos += 1
                default:
                    return .failure(CompileError(message: "Expected value after operator, got '\(describe(tokens[pos]))'"))
                }
                return .success(.comparison(field: field, op: cmpOp, value: val))
            }

            guard barePredicates.contains(field) || knownFields.contains(field) else {
                return .failure(CompileError(message: "Unknown filter term '\(fieldRaw)'"))
            }
            return .success(.predicate(field))
        }

        private func describe(_ tok: Token) -> String {
            switch tok {
            case .lparen: "("
            case .rparen: ")"
            case .and: "&&"
            case .or: "||"
            case .not: "!"
            case .op(.eq): "=="
            case .op(.neq): "!="
            case .op(.gt): ">"
            case .op(.gte): ">="
            case .op(.lt): "<"
            case .op(.lte): "<="
            case .op(.contains): "contains"
            case .ident(let s), .string(let s), .number(let s): s
            }
        }
    }

    // MARK: - Evaluator

    private static func eval(_ node: Node, ctx: PacketContext) -> Bool {
        switch node {
        case .and(let l, let r): return eval(l, ctx: ctx) && eval(r, ctx: ctx)
        case .or(let l, let r): return eval(l, ctx: ctx) || eval(r, ctx: ctx)
        case .not(let inner): return !eval(inner, ctx: ctx)
        case .predicate(let name): return evalPredicate(name, ctx: ctx)
        case .comparison(let field, let op, let value): return evalComparison(field: field, op: op, value: value, ctx: ctx)
        }
    }

    private static func evalPredicate(_ name: String, ctx: PacketContext) -> Bool {
        let d = ctx.decoded
        switch name {
        case "tcp":
            if case .tcp = d.transport { return true }
            return false
        case "udp":
            if case .udp = d.transport { return true }
            return false
        case "icmp":
            if case .icmp = d.transport { return true }
            return false
        case "arp":
            if case .arp = d.network { return true }
            return false
        case "ipv4":
            if case .ipv4 = d.network { return true }
            return false
        case "ipv6":
            if case .ipv6 = d.network { return true }
            return false
        case "dns": return d.dns != nil
        case "dns.resp": return d.dns?.isResponse == true
        case "tls": return d.tls != nil
        case "quic": return d.quic != nil
        case "http": return d.isHTTP
        case "http2": return d.httpFirstLine?.hasPrefix("HTTP/2") == true
        case "grpc": return d.httpFirstLine?.contains("gRPC") == true
        case "wifi", "wlan": return d.wifi != nil
        case "vlan": return d.ethernet?.vlan != nil
        case "badfcs": return d.isBadFCS
        case "pktap": return d.pktap != nil
        case "tcp.syn":
            if case .tcp(let t) = d.transport { return (t.flags & 0x002) != 0 }
            return false
        case "tcp.ack":
            if case .tcp(let t) = d.transport { return (t.flags & 0x010) != 0 }
            return false
        case "tcp.fin":
            if case .tcp(let t) = d.transport { return (t.flags & 0x001) != 0 }
            return false
        case "tcp.rst":
            if case .tcp(let t) = d.transport { return (t.flags & 0x004) != 0 }
            return false
        case "tcp.psh":
            if case .tcp(let t) = d.transport { return (t.flags & 0x008) != 0 }
            return false
        default:
            return !stringValues(for: name, ctx: ctx).isEmpty || !intValues(for: name, ctx: ctx).isEmpty
        }
    }

    private static func evalComparison(field: String, op: CompareOp, value: String, ctx: PacketContext) -> Bool {
        let nums = intValues(for: field, ctx: ctx)
        if !nums.isEmpty, let rhs = Int(value) {
            return nums.contains { lhs in
                switch op {
                case .eq: lhs == rhs
                case .neq: lhs != rhs
                case .gt: lhs > rhs
                case .gte: lhs >= rhs
                case .lt: lhs < rhs
                case .lte: lhs <= rhs
                case .contains: "\(lhs)".contains(value)
                }
            }
        }

        let strs = stringValues(for: field, ctx: ctx)
        guard !strs.isEmpty else { return op == .neq }

        switch op {
        case .eq:
            return strs.contains { $0.caseInsensitiveCompare(value) == .orderedSame }
        case .neq:
            return strs.allSatisfy { $0.caseInsensitiveCompare(value) != .orderedSame }
        case .contains:
            return strs.contains { $0.localizedStandardContains(value) }
        case .gt:
            return strs.contains { $0.localizedStandardCompare(value) == .orderedDescending }
        case .gte:
            return strs.contains { $0.localizedStandardCompare(value) != .orderedAscending }
        case .lt:
            return strs.contains { $0.localizedStandardCompare(value) == .orderedAscending }
        case .lte:
            return strs.contains { $0.localizedStandardCompare(value) != .orderedDescending }
        }
    }

    private static func intValues(for field: String, ctx: PacketContext) -> [Int] {
        let d = ctx.decoded
        switch field {
        case "frame.len":
            return [Int(ctx.wireLength)]
        case "ip.ttl":
            switch d.network {
            case .ipv4(let h): return [Int(h.ttl)]
            case .ipv6(let h): return [Int(h.hopLimit)]
            default: return []
            }
        case "ip.proto":
            switch d.network {
            case .ipv4(let h): return [Int(h.protocolNumber)]
            case .ipv6(let h): return [Int(h.upperProtocol)]
            default: return []
            }
        case "tcp.port":
            if case .tcp(let t) = d.transport { return [Int(t.sourcePort), Int(t.destinationPort)] }
            return []
        case "tcp.srcport":
            if case .tcp(let t) = d.transport { return [Int(t.sourcePort)] }
            return []
        case "tcp.dstport":
            if case .tcp(let t) = d.transport { return [Int(t.destinationPort)] }
            return []
        case "tcp.flags":
            if case .tcp(let t) = d.transport { return [Int(t.flags)] }
            return []
        case "udp.port":
            if case .udp(let u) = d.transport { return [Int(u.sourcePort), Int(u.destinationPort)] }
            return []
        case "udp.srcport":
            if case .udp(let u) = d.transport { return [Int(u.sourcePort)] }
            return []
        case "udp.dstport":
            if case .udp(let u) = d.transport { return [Int(u.destinationPort)] }
            return []
        case "proc.pid":
            if let pid = d.pktap?.pid { return [Int(pid)] }
            return []
        case "dns.qr":
            if let dns = d.dns { return [dns.isResponse ? 1 : 0] }
            return []
        default:
            return []
        }
    }

    private static func stringValues(for field: String, ctx: PacketContext) -> [String] {
        let d = ctx.decoded
        switch field {
        case "ip.addr":
            switch d.network {
            case .ipv4(let h): return [h.source, h.destination]
            case .ipv6(let h): return [h.source, h.destination]
            default: return []
            }
        case "ip.src":
            switch d.network {
            case .ipv4(let h): return [h.source]
            case .ipv6(let h): return [h.source]
            default: return []
            }
        case "ip.dst":
            switch d.network {
            case .ipv4(let h): return [h.destination]
            case .ipv6(let h): return [h.destination]
            default: return []
            }
        case "dns.qry.name":
            if let q = d.dns?.queryName, !q.isEmpty { return [q] }
            return []
        case "tls.sni":
            if let sni = d.tls?.sni, !sni.isEmpty { return [sni] }
            return []
        case "tls.alpn":
            return d.tls?.alpnProtocols ?? []
        case "tls.ja4":
            if let ja4 = d.tls?.ja4Fingerprint, !ja4.isEmpty { return [ja4] }
            return []
        case "tls.version":
            if let v = d.tls?.tlsVersion, !v.isEmpty { return [v] }
            return []
        case "http.line":
            if let line = d.httpFirstLine, !line.isEmpty { return [line] }
            return []
        case "quic.version":
            if let v = d.quic?.version { return [String(format: "0x%08x", v), v == 0x0000_0001 ? "v1" : (v == 0x6b33_43cf ? "v2" : "\(v)")] }
            return []
        case "wlan.ssid":
            if let ssid = d.management?.ssid, !ssid.isEmpty { return [ssid] }
            return []
        case "wlan.bssid":
            if let bssid = d.wifi?.bssid { return [OUIRegistry.formatMAC(bssid)] }
            return []
        case "eth.addr":
            if let eth = d.ethernet { return [OUIRegistry.formatMAC(eth.source), OUIRegistry.formatMAC(eth.destination)] }
            return []
        case "eth.src":
            if let eth = d.ethernet { return [OUIRegistry.formatMAC(eth.source)] }
            return []
        case "eth.dst":
            if let eth = d.ethernet { return [OUIRegistry.formatMAC(eth.destination)] }
            return []
        case "proc.name":
            if let p = d.pktap?.processName, !p.isEmpty { return [p] }
            if let p = ctx.summary.processLabel, !p.isEmpty { return [p] }
            return []
        case "proto":
            return [ctx.summary.protocolName]
        case "info":
            return [ctx.summary.info]
        default:
            return []
        }
    }

    private static func matchesSubstring(_ query: String, ctx: PacketContext) -> Bool {
        let s = ctx.summary
        if s.protocolName.localizedStandardContains(query)
            || s.source.localizedStandardContains(query)
            || s.destination.localizedStandardContains(query)
            || s.info.localizedStandardContains(query) {
            return true
        }
        if let proc = s.processLabel, proc.localizedStandardContains(query) {
            return true
        }
        if let sni = ctx.decoded.tls?.sni, sni.localizedStandardContains(query) {
            return true
        }
        if let ssid = ctx.decoded.management?.ssid, ssid.localizedStandardContains(query) {
            return true
        }
        return false
    }
}

// MARK: - Live Packet Protocol Hierarchy & Top-Talkers Analytics

public struct ProtocolHierarchyStat: Identifiable, Hashable, Sendable {
    public var id: String { protocolName }
    public let protocolName: String
    public let packetCount: Int
    public let totalBytes: UInt64
    public let packetShare: Double
}

public struct PacketTalkerStat: Identifiable, Hashable, Sendable {
    public var id: String { label }
    public let label: String
    public let packetCount: Int
    public let totalBytes: UInt64
}

public struct PacketCaptureAnalytics: Hashable, Sendable {
    public let totalPackets: Int
    public let totalBytes: UInt64
    public let protocolHierarchy: [ProtocolHierarchyStat]
    public let topEndpoints: [PacketTalkerStat]
    public let topProcesses: [PacketTalkerStat]

    public static let empty = PacketCaptureAnalytics(
        totalPackets: 0,
        totalBytes: 0,
        protocolHierarchy: [],
        topEndpoints: [],
        topProcesses: []
    )

    public static func compute(from contexts: [DisplayFilterEngine.PacketContext]) -> PacketCaptureAnalytics {
        var tally = PacketTally()
        for context in contexts { tally.add(context) }
        return tally.analytics
    }
}

/// Keeps count while packets come and go, so that a new one doesn't mean counting all of them again.
public struct PacketTally: Sendable {
    private struct Sum: Sendable { var packets = 0, bytes: UInt64 = 0 }

    private var all = Sum()
    private var protocols: [String: Sum] = [:]
    private var endpoints: [String: Sum] = [:]
    private var processes: [String: Sum] = [:]

    public init() {}

    public mutating func add(_ packet: DisplayFilterEngine.PacketContext) { count(packet, 1) }
    public mutating func remove(_ packet: DisplayFilterEngine.PacketContext) { count(packet, -1) }

    private mutating func count(_ packet: DisplayFilterEngine.PacketContext, _ step: Int) {
        func change(_ sum: inout Sum) {
            sum.packets += step
            sum.bytes = step > 0 ? sum.bytes &+ UInt64(packet.wireLength) : sum.bytes &- UInt64(packet.wireLength)
        }
        func change(_ sums: inout [String: Sum], _ name: String?) {
            guard let name, !name.isEmpty else { return }
            change(&sums[name, default: Sum()])
            if sums[name]?.packets == 0 { sums[name] = nil }
        }
        change(&all)
        change(&protocols, packet.summary.protocolName)
        change(&endpoints, packet.summary.destination)
        change(&processes, packet.summary.processLabel)
    }

    public var analytics: PacketCaptureAnalytics {
        guard all.packets > 0 else { return .empty }
        func top(_ sums: [String: Sum]) -> [PacketTalkerStat] {
            sums.map { PacketTalkerStat(label: $0, packetCount: $1.packets, totalBytes: $1.bytes) }
                .sorted { ($0.totalBytes, $1.label) > ($1.totalBytes, $0.label) }
                .prefix(10).map { $0 }
        }
        return PacketCaptureAnalytics(
            totalPackets: all.packets,
            totalBytes: all.bytes,
            protocolHierarchy: protocols.map {
                ProtocolHierarchyStat(protocolName: $0, packetCount: $1.packets, totalBytes: $1.bytes, packetShare: Double($1.packets) / Double(all.packets))
            }.sorted { ($0.packetCount, $0.totalBytes, $1.protocolName) > ($1.packetCount, $1.totalBytes, $0.protocolName) },
            topEndpoints: top(endpoints),
            topProcesses: top(processes)
        )
    }
}
