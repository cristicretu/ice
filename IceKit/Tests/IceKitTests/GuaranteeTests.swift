import Foundation
import Network
import Security
import Synchronization
import Testing
@testable import IceKit

@Suite("Who may talk to whom")
struct PeerIdentityTests {
    @Test func `macOS understands both requirements`() {
        for text in [PeerIdentity.app, PeerIdentity.networkExtension] {
            var requirement: SecRequirement?
            #expect(SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, "\(text)")
            // The team, Apple's certificate, and which of our programs it is.
            #expect(text.contains("anchor apple generic") && text.contains("subject.OU") && text.contains("identifier"))
        }
        #expect(PeerIdentity.app != PeerIdentity.networkExtension)
    }

    private final class Listener: NSObject, NSXPCListenerDelegate, IceExtensionXPCProtocol, @unchecked Sendable {
        let listener = NSXPCListener.anonymous()
        let calls = Atomic(0)

        init(requirement: String?) {
            super.init()
            if let requirement { listener.setConnectionCodeSigningRequirement(requirement) }
            listener.delegate = self
            listener.activate()
        }

        func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
            connection.exportedInterface = IceXPCInterfaces.extensionInterface()
            connection.exportedObject = self
            connection.activate()
            return true
        }

        func registerClient(reply: @escaping @Sendable (Bool) -> Void) { calls.add(1, ordering: .relaxed); reply(true) }
        func setWatched(_ isWatched: Bool) {}
        func updateDeepInspectPolicy(_ encodedPolicy: Data, reply: @escaping @Sendable (Bool) -> Void) {}
        func updateFirewallPolicy(_ encodedPolicy: Data, reply: @escaping @Sendable (Bool) -> Void) {}
        func installCACredentials(_ encodedBundle: Data, reply: @escaping @Sendable (Bool, String?) -> Void) {}
        func fetchRuntimeStatus(reply: @escaping @Sendable (Data?) -> Void) {}
        func startPacketCapture(_ encodedConfig: Data, reply: @escaping @Sendable (Bool, String?) -> Void) {}
        func stopPacketCapture(reply: @escaping @Sendable (Bool) -> Void) {}
        func fetchSnifferStatus(reply: @escaping @Sendable (Data?) -> Void) {}
        func resolveConnectionPrompt(flowID: String, allow: Bool, rememberRule: Bool, reply: @escaping @Sendable (Bool) -> Void) {}
        func forgetEverything(reply: @escaping @Sendable () -> Void) {}
    }

    private func register(with listener: Listener, requirement: String? = nil) async -> Bool {
        let connection = NSXPCConnection(listenerEndpoint: listener.listener.endpoint)
        if let requirement { connection.setCodeSigningRequirement(requirement) }
        connection.remoteObjectInterface = IceXPCInterfaces.extensionInterface()
        connection.activate()
        defer { connection.invalidate() }
        return await withCheckedContinuation { continuation in
            let isDone = Atomic(false)
            let finish = { @Sendable (isIn: Bool) in
                if !isDone.exchange(true, ordering: .relaxed) { continuation.resume(returning: isIn) }
            }
            let remote = connection.remoteObjectProxyWithErrorHandler { _ in finish(false) } as? any IceExtensionXPCProtocol
            remote?.registerClient { finish($0) }
        }
    }

    @Test func `a program that isn't Ice gets nothing from the extension`() async {
        let open = Listener(requirement: nil), closed = Listener(requirement: PeerIdentity.app)
        #expect(await register(with: open))
        #expect(await !register(with: closed))
        #expect(closed.calls.load(ordering: .relaxed) == 0)
    }

    @Test func `Ice sends nothing to a program that only poses as the extension`() async {
        let pretender = Listener(requirement: nil)
        #expect(await !register(with: pretender, requirement: PeerIdentity.networkExtension))
    }
}

@Suite("The certificates Ice makes")
struct CertificateLifetimeTests {
    private func expiry(_ identity: SecIdentity) throws -> Date {
        var certificate: SecCertificate?
        #expect(SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess)
        let date = SecCertificateCopyNotValidAfterDate(try #require(certificate)) as Date?
        return try #require(date)
    }

    @Test func `one is used again, and replaced long before it runs out`() throws {
        let provider = EphemeralIdentityProvider(ca: try .generateNew()), now = Date()
        let first = try expiry(provider.identity(for: "example.com", at: now))
        #expect(try expiry(provider.identity(for: "EXAMPLE.com", at: now.addingTimeInterval(86_400))) == first)
        // The extension can run for months.
        for days in stride(from: 10.0, through: 200, by: 10) {
            let later = now.addingTimeInterval(days * 86_400)
            #expect(try expiry(provider.identity(for: "example.com", at: later)) > later.addingTimeInterval(10 * 86_400))
        }
        // The clock was set back.
        let earlier = now.addingTimeInterval(-40 * 86_400)
        #expect(try expiry(provider.identity(for: "example.com", at: earlier)) < now)
    }

    @Test func `a long name gets a certificate that apps accept`() throws {
        let ca = try CertificateAuthority.generateNew()
        let host = (0..<4).map { String(repeating: "abcdefghij", count: 4) + "\($0)" }.joined(separator: ".") + ".example.com"
        #expect(host.count > 64)
        let certificate = try #require(SecCertificateCreateWithData(nil, try ca.leafCertificateDER(for: host) as CFData))
        var trust: SecTrust?
        SecTrustCreateWithCertificates(certificate, SecPolicyCreateSSL(true, host as CFString), &trust)
        let chain = try #require(trust)
        SecTrustSetAnchorCertificates(chain, [try ca.secRootCertificate()] as CFArray)
        #expect(SecTrustEvaluateWithError(chain, nil))
    }
}

@Suite("Open sockets")
struct OpenSocketsTests {
    @Test func `finds a connection of this program with both of its ends`() async throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(listener); close(client) }
        var address = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                #expect(bind(listener, $0, length) == 0 && listen(listener, 1) == 0 && getsockname(listener, $0, &length) == 0)
                #expect(connect(client, $0, length) == 0)
            }
        }
        let port = UInt16(bigEndian: address.sin_port), own = OpenSockets.connected().filter { $0.pid == getpid() }
        let found = try #require(own.first { $0.remotePort == port })
        #expect(found.transport == .tcp && found.remoteHost == "127.0.0.1" && found.localHost == "127.0.0.1" && found.localPort > 0)
        #expect(!own.contains { $0.localPort == port && $0.remotePort == 0 })
    }
}

@Suite("Packets, one after the other")
struct PacketListTests {
    @Test func `counting along gives the same as counting everything`() {
        func packet(_ name: String, _ to: String, _ length: UInt32) -> DisplayFilterEngine.PacketContext {
            let decoded = PacketDecoder.decode(linkType: 1, data: Data())
            return .init(decoded: decoded, summary: PacketSummary(source: "a", destination: to, protocolName: name, info: ""), wireLength: length)
        }
        let packets = (0..<300).map { packet(["TCP", "UDP", "TLS"][$0 % 3], "10.0.0.\($0 % 17)", UInt32($0 * 7 % 1_400)) }
        var tally = PacketTally()
        for each in packets { tally.add(each) }
        for each in packets[..<120] { tally.remove(each) }
        #expect(tally.analytics == PacketCaptureAnalytics.compute(from: Array(packets[120...])))
        for each in packets[120...] { tally.remove(each) }
        #expect(tally.analytics == .empty)
    }

    /// Two hosts, and packets the way a capture has them: some twice, some too late, some overlapping.
    @Test func `a conversation is put back in order, with every byte once`() throws {
        func packet(_ number: Int, from isClient: Bool, _ sequence: UInt32, _ text: String, flags: UInt8 = 0x18) -> StreamReassembler.PacketInput {
            let ports: [UInt8] = isClient ? [0xC3, 0x50, 0x00, 0x50] : [0x00, 0x50, 0xC3, 0x50]
            let ends: [UInt8] = isClient ? [10, 0, 0, 1, 10, 0, 0, 2] : [10, 0, 0, 2, 10, 0, 0, 1]
            let tcp = ports + withUnsafeBytes(of: sequence.bigEndian, Array.init) + [0, 0, 0, 0, 0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0] + Array(text.utf8)
            let length = UInt16(20 + tcp.count)
            let ip: [UInt8] = [0x45, 0, UInt8(length >> 8), UInt8(length & 255), 0, 0, 0, 0, 64, 6, 0, 0] + ends
            let data = Data([UInt8](repeating: 0, count: 12) + [8, 0] + ip + tcp)
            return .init(number: UInt64(number), timestamp: Double(number), data: data, decoded: PacketDecoder.decode(linkType: 1, data: data))
        }
        // The numbers run over in the middle.
        let start = UInt32.max - 5
        let packets = [
            packet(1, from: true, start, "", flags: 0x02),
            packet(2, from: true, start &+ 1, "GET /"),
            packet(3, from: true, start &+ 12, "third"),
            packet(4, from: true, start &+ 6, "second"),
            packet(5, from: true, start &+ 1, "GET /"),
            packet(6, from: true, start &+ 14, "ird and more"),
            packet(7, from: false, 500, "answer"),
            // One is missing here.
            packet(8, from: true, start &+ 90, "after a gap")
        ]
        let stream = try #require(StreamReassembler.followStream(for: packets[1], in: packets))
        #expect(stream.clientEndpoint == "10.0.0.1:50000")
        let sent = stream.segments.filter(\.isClient).reduce(into: Data()) { $0 += $1.data }
        #expect(String(decoding: sent, as: UTF8.self) == "GET /secondthird and moreafter a gap")
        #expect(stream.segments.filter { !$0.isClient }.map { String(decoding: $0.data, as: UTF8.self) } == ["answer"])
        #expect(stream.clientBytes == sent.count && stream.packetCount == 8)
    }
}
