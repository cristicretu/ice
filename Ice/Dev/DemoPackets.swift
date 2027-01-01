#if ICE_DEV
import Foundation
import IceKit

/// A made-up recording of one connection: it opens, says hello, moves some data and closes.
enum DemoPackets {
    static func recording(of flow: NetworkFlow) -> [CapturedPacket] {
        let here = address(flow.localHost), there = address(flow.remoteHost)
        guard here.count == 4, there.count == 4, flow.transportProtocol == .tcp else { return [] }
        let start = Date().timeIntervalSince1970
        var clock = 0.0, mine: UInt32 = 1_000, theirs: UInt32 = 9_000
        var packets: [CapturedPacket] = []

        func send(_ isMine: Bool, _ flags: UInt8, _ payload: Data = Data(), after wait: Double) {
            clock += wait
            let from = isMine ? here : there, to = isMine ? there : here
            let ports: [UInt16] = isMine ? [flow.localPort, flow.remotePort] : [flow.remotePort, flow.localPort]
            var ip: [UInt8] = [0x45, 0] + bytes(UInt16(40 + payload.count)) + [0, 1, 0x40, 0, 64, 6, 0, 0] + from + to
            let sum = PacketDecoder.internetChecksum(ip[...])
            ip.replaceSubrange(10..<12, with: bytes(sum))
            let tcp = ports.flatMap(bytes) + bytes(isMine ? mine : theirs) + bytes(isMine ? theirs : mine) + [0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]
            let link: [UInt8] = isMine ? [2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2] : [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]
            let data = Data(link + [8, 0] + ip + tcp) + payload
            packets.append(CapturedPacket(timestamp: start + clock, wireLength: UInt32(data.count), linkType: PacketLinkType.ethernet, data: data))
            let step = UInt32(payload.count) + (flags & 0x03 == 0 ? 0 : 1)
            if isMine { mine &+= step } else { theirs &+= step }
        }
        func sealed(_ count: Int) -> Data { Data([0x17, 3, 3] + bytes(UInt16(count))) + Data((0..<count).map { _ in UInt8.random(in: 0...255) }) }

        send(true, 0x02, after: 0)
        send(false, 0x12, after: 0.021)
        send(true, 0x10, after: 0.0002)
        send(true, 0x18, hello(flow.resolvedDomain ?? flow.remoteHost), after: 0.001)
        send(false, 0x18, sealed(1_180), after: 0.023)
        send(true, 0x18, sealed(420), after: 0.004)
        for _ in 0..<6 { send(false, 0x18, sealed(.random(in: 300...1_380)), after: .random(in: 0.002...0.08)) }
        send(true, 0x10, after: 0.001)
        send(true, 0x11, after: 0.3)
        send(false, 0x11, after: 0.02)
        return packets
    }

    private static func address(_ text: String) -> [UInt8] { text.split(separator: ".").compactMap { UInt8($0) } }
    private static func bytes(_ value: UInt16) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xFF)] }
    private static func bytes(_ value: UInt32) -> [UInt8] { bytes(UInt16(value >> 16)) + bytes(UInt16(value & 0xFFFF)) }

    /// The first thing an encrypted connection says, in the clear: which site it wants.
    private static func hello(_ name: String) -> Data {
        func sized(_ content: [UInt8]) -> [UInt8] { bytes(UInt16(content.count)) + content }
        let names = bytes(UInt16(0)) + sized(sized([0] + sized(Array(name.utf8))))
        let protocols = bytes(UInt16(0x10)) + sized(sized(["h2", "http/1.1"].flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) }))
        let versions = bytes(UInt16(0x2B)) + sized([4, 3, 4, 3, 3])
        let ciphers: [UInt16] = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F]
        let body = [3, 3] + [UInt8](repeating: 0xAA, count: 32) + [0] + sized(ciphers.flatMap(bytes)) + [1, 0] + sized(names + protocols + versions)
        return Data([0x16, 3, 1] + sized([1, 0] + sized(body)))
    }
}
#endif
