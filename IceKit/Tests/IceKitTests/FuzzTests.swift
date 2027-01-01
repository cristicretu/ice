import CryptoKit
import Foundation
import Testing
@testable import IceKit

/// Everything here reads bytes that come from strangers, in a filter that all traffic of the Mac goes through, or in the app that
/// shows it. Swift stops a program at an overflow or an index too far, so one bad packet could end either. These tests take real
/// messages, damage them at random, and pass if nothing stops.
///
/// Always the same damage, so a failure can be repeated. For longer runs with other damage:
/// `ICE_FUZZ=200000 ICE_FUZZ_SEED=7 swift test --filter FuzzTests`. The input being read is then kept in /tmp/ice-fuzz-<name>.
@Suite("Damaged input")
struct FuzzTests {
    private static let environment = ProcessInfo.processInfo.environment
    private static let rounds = environment["ICE_FUZZ"].flatMap(Int.init)
    private static let seed = environment["ICE_FUZZ_SEED"].flatMap(UInt64.init) ?? 1

    struct Target: CustomTestStringConvertible, Sendable {
        let name: String
        let samples: [Data]
        let read: @Sendable (Data) -> Void
        var testDescription: String { name }
    }

    private static func damage(_ samples: [Data], _ dice: inout Dice) -> Data {
        var bytes = [UInt8](samples.randomElement(using: &dice)!)
        for _ in 0..<Int.random(in: 1...5, using: &dice) {
            guard !bytes.isEmpty else { break }
            let at = Int.random(in: 0..<bytes.count, using: &dice), length = Int.random(in: 1...8, using: &dice)
            let end = min(bytes.count, at + length)
            switch Int.random(in: 0..<9, using: &dice) {
            case 0: bytes[at] = UInt8.random(in: 0...255, using: &dice)
            case 1: bytes[at] ^= 1 << UInt8.random(in: 0..<8, using: &dice)
            case 2: bytes.replaceSubrange(at..<end, with: repeatElement([0, 0x7F, 0x80, 0xFF].randomElement(using: &dice)!, count: end - at))
            case 3: bytes.removeSubrange(at..<end)
            case 4: bytes.insert(contentsOf: (0..<length).map { _ in UInt8.random(in: 0...255, using: &dice) }, at: at)
            case 5: bytes = Array(bytes[..<at])
            case 6: bytes.insert(contentsOf: bytes[at...].prefix(200), at: at)
            case 7:
                let other = samples.randomElement(using: &dice)!
                bytes = bytes[..<at] + Array(other.suffix(Int.random(in: 0...other.count, using: &dice)))
            default: bytes[at] = bytes[at] &+ (Bool.random(using: &dice) ? 1 : 255)
            }
        }
        return Data(bytes)
    }

    @Test(.timeLimit(.minutes(10)), arguments: targets) func `Nothing stops at it`(_ target: Target) throws {
        // Kept for whoever has to find out what a parser never came back from.
        let log = URL(filePath: "/tmp/ice-fuzz-\(target.name)")
        let clock = ContinuousClock()
        var dice = Dice(Self.seed), slowest = (Duration.zero, 0)
        for sample in target.samples { target.read(sample) }
        for _ in 0..<(Self.rounds ?? 1_500) {
            // Memory that starts in the middle of something else, as it does in the filter.
            let input = (Data([0xEE, 0xEE, 0xEE]) + Self.damage(target.samples, &dice)).dropFirst(3)
            if Self.rounds != nil { try Data(input).write(to: log) }
            let time = clock.measure { target.read(input) }
            if time > slowest.0 { slowest = (time, input.count) }
        }
        if Self.rounds != nil {
            try? FileManager.default.removeItem(at: log)
            print("\(target.name): slowest \(slowest.0) for \(slowest.1) bytes")
        }
        // Nobody should be able to keep Ice busy with something small.
        #expect(slowest.0 < .seconds(2))
    }

    /// An agent may send anything, and part of it was written by whoever the agent listened to.
    @Test(.timeLimit(.minutes(10))) func `the server for agents answers whatever comes`() async throws {
        let meta = #""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#
        let samples = [
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}"#,
            #"{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"summarize_traffic","arguments":{"since":"2026-12-30T14:05:00+02:00","app":"é \u202e","limit":5},\#(meta)}}"#,
            #"{"jsonrpc":"2.0","id":-9223372036854775808,"method":"tools/call","params":{"name":"read_connection","arguments":{"connection":"3F2504E0-4F89","request":99999999999},\#(meta)}}"#,
            #"[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"who_runs_address","arguments":{"address":"2606:4700::1111"}}}]"#
        ].map { Data($0.utf8) }
        let path = FileManager.default.temporaryDirectory.appending(path: "fuzz-\(UUID().uuidString).sqlite").path
        _ = try FlowDatabase(path: path)
        var server = AgentServer(reader: RecordReader(path: path, showsContents: true), version: "1"), dice = Dice(Self.seed)
        for _ in 0..<(Self.rounds ?? 1_500) {
            let line = Self.damage(samples, &dice)
            guard let answer = await server.answer(to: line) else { continue }
            #expect(!answer.contains(10) && (try? JSONSerialization.jsonObject(with: answer)) != nil, "\(String(decoding: line, as: UTF8.self))")
        }
    }

    /// "=" on the way to "==" froze the window that has the filter, and filled the memory.
    @Test(.timeLimit(.minutes(1))) func `half an operator is a mistake, not the end`() {
        for text in ["tcp.port =", "tcp.port = 443", "tls &", "tls & dns", "tls |", "|", "=", "&", "a=b", String(repeating: "(", count: 100_000), String(repeating: "!", count: 100_000)] {
            guard case .failure = DisplayFilterEngine.compile(text) else { Issue.record("\(text.prefix(20))"); continue }
        }
    }

    // MARK: - What is read

    private static let hello = Wire.records(Wire.hello("shop.example"))
    private static let hello13 = Wire.hello("quic.example")
    private static let quic: Data = QUICInitialParser.buildSyntheticInitialPacket(dcid: Data([1, 2, 3, 4, 5, 6, 7, 8]), tlsClientHelloHandshake: hello13, packetNumber: 2)!

    private static let dns: [Data] = [
        Wire.dnsAnswer("shop.example", [93, 184, 216, 34]),
        // A question for HTTPS records, and an answer with one: two names, addresses and what it speaks.
        Data([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0x61, 0, 0, 65, 0, 1]),
        Data([0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 1, 1, 0x61, 0, 0, 65, 0, 1,
              0xC0, 12, 0, 65, 0, 1, 0, 0, 0, 9, 0, 27, 0, 1, 1, 0x62, 0, 0, 1, 0, 3, 2, 0x68, 0x33, 0, 4, 0, 4, 1, 2, 3, 4, 0, 3, 0, 2, 1, 0xBB, 0, 0,
              0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 9, 0, 6, 5, 0x68, 0x65, 0x6C, 0x6C, 0x6F,
              0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]),
        // A name that points at itself.
        Data([0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 5, 0, 1, 0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xC0, 12])
    ]

    private static let http: [Data] = [
        Wire.request(host: "shop.example", path: "/a?b=c%20d&e"),
        Data("POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nffffffff\r\n0\r\n\r\n".utf8),
        Data("HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Type: application/json\r\n\r\n{\"a\":[1,2,3]}HTTP/1.1 204 No Content\r\n\r\n".utf8),
        Data("HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\nContent-Encoding: gzip\r\n\r\n".utf8) + Data([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3, 0x4B, 4, 0, 0x43, 0xBE, 0xB7, 0xE8, 1, 0, 0, 0]),
        Data("GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".utf8) + Data([0x81, 0x85, 1, 2, 3, 4, 0x69, 0x67, 0x6F, 0x68, 0x6E])
    ]

    private static let http2: Data = {
        var out = Data(HTTP2StreamParser.clientPreface)
        out += [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100]
        out += [0, 0, 6, 1, 4, 0, 0, 0, 1, 0x82, 0x86, 0x84, 0x41, 1, 0x61]
        out += [0, 0, 3, 0, 1, 0, 0, 0, 1, 1, 2, 3]
        return out
    }()

    private static func proto() -> Data {
        var inner = Data(), out = Data()
        ProtobufWireDecoder.encodeStringField(fieldNumber: 1, value: "hello", into: &inner)
        ProtobufWireDecoder.encodeVarintField(fieldNumber: 2, value: .max, into: &inner) // -1
        ProtobufWireDecoder.encodeEmbeddedField(fieldNumber: 3, message: inner, into: &out)
        ProtobufWireDecoder.encodeTag(fieldNumber: 4, wireType: .fixed64, into: &out)
        out += [0, 0, 0, 0, 0, 0, 0xF0, 0x7F]
        return out
    }

    private static func frame(_ transport: [UInt8], proto: UInt8) -> Data {
        var ip: [UInt8] = [0x45, 0, UInt8((20 + transport.count) >> 8), UInt8((20 + transport.count) & 0xFF), 0, 1, 0x40, 0, 64, proto, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34]
        let sum = PacketDecoder.internetChecksum(ip)
        ip[10] = UInt8(sum >> 8)
        ip[11] = UInt8(sum & 0xFF)
        return Data([UInt8](repeating: 2, count: 12) + [8, 0] + ip + transport)
    }

    private static func udp(_ port: UInt16, _ payload: Data) -> Data {
        frame([0xC0, 0, UInt8(port >> 8), UInt8(port & 0xFF), UInt8((8 + payload.count) >> 8), UInt8((8 + payload.count) & 0xFF), 0, 0] + payload, proto: 17)
    }

    private static func tcp(_ port: UInt16, _ payload: Data) -> Data {
        frame([0xC0, 0, UInt8(port >> 8), UInt8(port & 0xFF), 0, 0, 0, 1, 0, 0, 0, 1, 0x80, 0x18, 1, 0, 0, 0, 0, 0, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2] + payload, proto: 6)
    }

    private static let ipv6: Data = {
        // Options, then a fragment, then TCP.
        let rest: [UInt8] = [44, 0, 1, 4, 0, 0, 0, 0, 6, 0, 0, 1, 0, 0, 0, 9, 1, 187, 1, 187, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 2, 1, 0, 0, 0, 0, 0]
        return Data([UInt8](repeating: 2, count: 12) + [0x86, 0xDD, 0x60, 0, 0, 0, 0, UInt8(rest.count), 0, 64] + [UInt8](repeating: 0x20, count: 32) + rest)
    }()

    private static func packets() -> [Data] {
        let sniffer = PacketSnifferTests()
        let arp = Data([UInt8](repeating: 2, count: 12) + [8, 6, 0, 1, 8, 0, 6, 4, 0, 1] + [UInt8](repeating: 3, count: 20))
        return [Data(sniffer.makeEthernetIPv4TCPHTTP(vlan: 9)), tcp(443, hello), tcp(80, http2), tcp(53, Data([0, UInt8(dns[0].count)]) + dns[0]),
                udp(53, dns[2]), udp(443, quic), frame([8, 0, 0, 0, 1, 2], proto: 1), ipv6, arp]
    }

    private static func pktap(_ inner: Data) -> Data {
        var head = Data(count: 156)
        func put(_ value: UInt32, _ at: Int) { withUnsafeBytes(of: value.littleEndian) { head.replaceSubrange(at..<(at + 4), with: $0) } }
        put(156, 0)
        put(1, 4)
        put(1, 8)
        head.replaceSubrange(12..<15, with: Data("en0".utf8))
        put(2, 36)
        put(77, 52)
        head.replaceSubrange(56..<60, with: Data("curl".utf8))
        return head + inner
    }

    private static func show(_ link: Int32, _ data: Data) {
        let packet = PacketDecoder.decode(linkType: link, data: data)
        let summary = PacketDescriber.summary(for: packet, data: data)
        for section in PacketDescriber.sections(for: packet, data: data, linkType: link, wireLength: UInt32(data.count)) {
            if let range = section.byteRange { _ = PacketDescriber.asciiText(data, range: range) }
        }
        _ = PacketDescriber.asciiText(data, range: packet.payloadRange)
        _ = PacketDescriber.hexRows(for: data)
        let context = DisplayFilterEngine.PacketContext(decoded: packet, summary: summary, wireLength: UInt32(data.count))
        for filter in filters { _ = filter.matches(context) }
        _ = PacketCaptureAnalytics.compute(from: [context])
        let input = StreamReassembler.PacketInput(number: 1, timestamp: 1, data: data, decoded: packet)
        _ = StreamReassembler.followStream(for: input, in: [input, input])
    }

    private static let filters: [DisplayFilterEngine.CompiledFilter] = ["tcp.port == 443 and not dns", "ip.addr == 10.0.0.0/8 or tls", "frame.len > 90 && http", "curl"].compactMap {
        if case .success(let filter) = DisplayFilterEngine.compile($0) { filter } else { nil }
    }

    private static let bodies: [(String, Data)] = [
        ("application/json", Data(#"{"a":[1,-2.5e9,true,null,{"b":"\u00e9\"\\"}],"":[]}"#.utf8)),
        ("text/html", Data("<!doctype html><p class='a'>one<br>two</p><script>if(a<b){c()}</script><!-- x -->".utf8)),
        ("application/xml", Data(#"<?xml version="1.0"?><a b="c"><![CDATA[<x>]]><d/>text</a>"#.utf8)),
        ("application/x-www-form-urlencoded", Data("a=b+c&d=%E2%82%AC&e&%=%".utf8)),
        ("multipart/form-data; boundary=xx", Data("--xx\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--xx\r\nContent-Type: application/json\r\n\r\n{\"c\":1}\r\n--xx--\r\n".utf8)),
        ("text/event-stream", Data("event: a\ndata: {\"b\":1}\n\ndata: [DONE]\n\n".utf8)),
        ("application/x-ndjson", Data("{\"a\":1}\n{\"a\":2}\n".utf8)),
        ("application/grpc", ProtobufWireDecoder.wrapGRPCFrame(proto()) + ProtobufWireDecoder.wrapGRPCFrame(proto())),
        ("application/x-protobuf", proto()),
        ("text/css", Data("a{b:c;d:url(e)}@media x{f{g:h}}".utf8)),
        ("", Data("bplist00".utf8) + Data([0xA1, 1, 0x51, 0x61, 8, 10] + [UInt8](repeating: 0, count: 6) + [1, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12]))
    ]

    static let targets: [Target] = [
        Target(name: "opening", samples: [hello, http[0], http2]) { data in
            var reader = OpeningReader()
            _ = reader.feed(data)
            var slow = OpeningReader(), offset = 0
            for piece in stride(from: data.startIndex, to: data.endIndex, by: 17) {
                let part = data[piece..<min(piece + 17, data.endIndex)]
                if case .done = slow.feed(part, at: offset) { break }
                offset += part.count
            }
        },
        Target(name: "hello", samples: [hello, hello13]) { data in
            _ = TLSClientHelloParser.parse(data)
        },
        Target(name: "quic", samples: [quic, quic + quic]) { data in
            _ = QUICInitialParser.extractTLSClientHello(from: data)
        },
        Target(name: "dns", samples: dns) { data in
            let info = DNSWireParser.parse(data)
            _ = DNSWireParser.parse(data, isTCP: true)
            let cache = DNSCache()
            if let info { cache.record(dnsInfo: info) }
        },
        Target(name: "http", samples: http) { data in
            _ = HTTPStreamParser.parseRequest(from: data)
            _ = HTTPStreamParser.parseResponse(from: data)
            _ = HTTPStreamParser.parseWebSocketFrame(from: data, isOutbound: true)
            for encoding in ["gzip", "deflate", "br", "zstd"] { _ = HTTPStreamParser.decompressIfNeeded(data, encoding: encoding) }
        },
        Target(name: "http2", samples: [http2, Data(http2.dropFirst(24))]) { data in
            _ = HTTP2StreamParser.parseFrames(data)
            _ = data.withUnsafeBytes { HTTP2StreamParser.summarizePacket($0) }
            var table = HPACK.Table()
            _ = HPACK.decode(data, table: &table)
        },
        Target(name: "ethernet", samples: packets()) { show(PacketLinkType.ethernet, $0) },
        Target(name: "pktap", samples: packets().map(pktap)) { show(PacketLinkType.pktap, $0) },
        Target(name: "raw", samples: packets().map { Data($0.dropFirst(14)) }) { show(PacketLinkType.raw, $0) },
        Target(name: "loopback", samples: packets().map { Data([2, 0, 0, 0]) + $0.dropFirst(14) }) { show(PacketLinkType.null, $0) },
        Target(name: "wifi", samples: {
            let sniffer = PacketSnifferTests()
            let radio = sniffer.makeRadiotapHeader(frequency: 2_437, signal: -50, flags: 0x10)
            let data: [UInt8] = [0x08, 0x01, 0, 0] + [UInt8](repeating: 4, count: 18) + [0, 0, 0xAA, 0xAA, 3, 0, 0, 0, 8, 0]
            return [Data(radio + sniffer.makeBeaconFrame()), Data(radio + data) + tcp(80, http[0]).dropFirst(14)]
        }()) { show(PacketLinkType.radiotap, $0) },
        Target(name: "pcap", samples: {
            let list = packets().map { CapturedPacket(timestamp: 1_700_000_000.25, wireLength: UInt32($0.count), linkType: 1, data: $0) }
            let file = try! PCAPFileCodec.encode(packets: list)
            var big = file
            big.replaceSubrange(0..<4, with: [0xA1, 0xB2, 0x3C, 0x4D])
            return [file, big]
        }()) { data in
            guard let list = try? PCAPFileCodec.decode(data), !list.isEmpty else { return }
            _ = try? PCAPFileCodec.encode(packets: list)
            _ = try? PCAPFileCodec.decode(data, last: 2)
        },
        Target(name: "batch", samples: [PacketBatch.encode(packets().map { CapturedPacket(timestamp: 1, wireLength: 9, linkType: 1, data: $0) })]) { data in
            _ = try? PCAPFileCodec.encode(packets: PacketBatch.decode(data))
        },
        Target(name: "questions", samples: [
            Data(#"POST /a?token=1&b=2 {"password": "a\\"b", "x": "Bearer abcdefghijkl"} https://me:you@example.com -----BEGIN PRIVATE KEY-----"#.utf8),
            Data("2026-12-30T14:05:00+02:00".utf8), Data("1.5h".utf8), Data("--since=24h --json -- name".utf8)
        ]) { data in
            let text = String(decoding: data, as: UTF8.self)
            _ = SensitiveDataScanner.hidingSecrets(in: text)
            _ = SensitiveDataScanner.hidingSecrets(in: text.components(separatedBy: " "))
            _ = try? Question.moment(text)
            _ = try? CommandLineOptions(text.components(separatedBy: " "), values: ["since"], switches: ["json"], words: 0...2)
            _ = (try? JSON(parsing: data))?.page
        },
        Target(name: "protobuf", samples: [proto(), ProtobufWireDecoder.wrapGRPCFrame(proto())]) { data in
            _ = ProtobufWireDecoder.formatPretty(data: data)
            _ = ProtobufWireDecoder.formatPretty(data: data, contentType: "application/grpc")
            _ = ProtobufWireDecoder.formatPretty(data: data, contentType: "application/x-protobuf")
        },
        Target(name: "readable", samples: bodies.map(\.1) + http) { data in
            for type in bodies.map(\.0) { _ = ReadableText(data, type: type) }
            _ = ReadableText(data, encoding: "gzip")
            _ = ReadableText(conversation: data)
            _ = ReadableText(query: String(decoding: data, as: UTF8.self))
        },
        Target(name: "certificate", samples: {
            let ca = try! CertificateAuthority.generateNew()
            return [ca.bundle.rootCertificateDER]
        }()) { data in
            _ = X509CertificateInspector.inspect(derData: data)
        },
        Target(name: "events", samples: {
            let flow = NetworkFlow(direction: .outbound, transportProtocol: .tcp, localHost: "10.0.0.2", localPort: 5, remoteHost: "93.184.216.34", remotePort: 443,
                                   process: ProcessSnapshot(pid: 1, name: "curl", executablePath: "/usr/bin/curl"))
            return [try! JSONEncoder().encode([FlowEvent.flowStarted(flow), .flowUpdated(FlowUpdate(flowID: flow.id, bytesOutDelta: 5))])]
        }()) { data in
            _ = EventBatch.decode(data)
        },
        Target(name: "words", samples: [Data("tcp.port == 443 and (ip.addr != 10.0.0.0/8 or not dns.qry.name contains \"a\")".utf8), Data("a.b.example.".utf8), Data("fe80::1%en0".utf8), Data("*.example.com".utf8)]) { data in
            let text = String(decoding: data, as: UTF8.self)
            _ = DisplayFilterEngine.compile(text)
            _ = DNSTunnelDetector.analyze(domain: text, queryType: "TXT")
            _ = DNSTunnelTracker().record(appKey: "a", domain: text)
            _ = ThreatIntelCatalog.match(domain: text, customDomains: ["example.com"])
            _ = ThreatIntelCatalog.parseDomainList(text: text)
            _ = IPIntelligenceClassifier.classifyFull(ip: text, domain: text)
            _ = AnomalyDetector.isPrivateOrLocalIP(text)
            _ = BeaconDetector.normalizedDestinationKey(text)
            _ = LocalTelemetryExporter.isThisMac(text)
            _ = ExecutionRiskDetector.formatQuarantineAttribute(text)
            _ = ExecutionRiskDetector.suspiciousPathReason(text)
            _ = AppVersion(text)
            _ = NetworkTrust.routerAddress(from: text)
        },
        Target(name: "update", samples: [
            Data(#"{"version":"0.2.0","build":40,"minimumOS":"15.5","url":"https://download.ice.mihaicristian.dev/Ice.dmg","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","size":12345678,"publishedAt":"2026-12-31T00:00:00Z","notes":"Bug fixes"}"#.utf8)
        ]) { data in
            _ = try? AppUpdateFeed.parse(data)
        }
    ]
}
