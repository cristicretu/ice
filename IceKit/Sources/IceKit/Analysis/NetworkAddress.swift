import Foundation

/// An address as numbers. `::ffff:192.0.2.1` is the IPv4 address 192.0.2.1 seen through an IPv6 socket, and counts as such:
/// a rule for the address has to hold however an app opened its socket.
enum NetworkAddress: Equatable {
    case v4(UInt32)
    case v6(UInt64, UInt64)

    init?(_ text: String) {
        if let v4 = FirewallRuleEngine.parseIPv4Fast(text) {
            self = .v4(v4)
        } else if let (high, low) = FirewallRuleEngine.parseIPv6Fast(text) {
            self = high == 0 && low >> 32 == 0xFFFF ? .v4(UInt32(truncatingIfNeeded: low)) : .v6(high, low)
        } else {
            return nil
        }
    }

    var isLoopback: Bool {
        switch self {
        case .v4(let address): address >> 24 == 127
        case .v6(let high, let low): high == 0 && low == 1
        }
    }

    /// This Mac, the local network, a private overlay such as Tailscale, or a group address.
    var isLocal: Bool {
        switch self {
        case .v4(let address):
            let first = address >> 24, second = address >> 16 & 0xFF
            return first == 0 || first == 10 || first == 127 || first >= 224
                || first == 192 && second == 168
                || first == 172 && (16...31).contains(second)
                || first == 169 && second == 254
                || first == 100 && (64...127).contains(second)
        case .v6(let high, let low):
            return high == 0 && low <= 1 // :: and ::1
                || high >> 57 == 0xFC >> 1 // fc00::/7
                || high >> 54 == 0xFE80 >> 6 // fe80::/10
                || high >> 56 == 0xFF // ff00::/8
        }
    }

    func isInside(_ network: NetworkAddress, prefix: Int) -> Bool {
        switch (self, network) {
        case (.v4(let address), .v4(let network)):
            guard (0...32).contains(prefix) else { return false }
            return prefix == 0 || (address ^ network) >> (32 - UInt32(prefix)) == 0
        case (.v6(let high, let low), .v6(let networkHigh, let networkLow)):
            guard (0...128).contains(prefix) else { return false }
            let (maskHigh, maskLow) = FirewallRuleEngine.ipv6PrefixMask(prefix)
            return (high ^ networkHigh) & maskHigh == 0 && (low ^ networkLow) & maskLow == 0
        default:
            return false
        }
    }
}
