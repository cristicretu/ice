import Foundation

public struct CountryGeoInfo: Hashable, Sendable {
    public let code: String
    public let name: String
    public let latitude: Double
    public let longitude: Double
}

/// Offline ISO-3166 alpha-2 country centroids and names for geographic traffic visualization.
public enum CountryGeoCatalog {
    public static func info(for code: String) -> CountryGeoInfo? {
        let upper = code.uppercased()
        guard let entry = table[upper] else { return nil }
        return CountryGeoInfo(code: upper, name: entry.0, latitude: entry.1, longitude: entry.2)
    }

    private static let table: [String: (String, Double, Double)] = [
        "US": ("United States", 39.83, -98.58),
        "CA": ("Canada", 56.13, -106.35),
        "MX": ("Mexico", 23.63, -102.55),
        "BR": ("Brazil", -14.24, -51.93),
        "AR": ("Argentina", -38.42, -63.62),
        "CL": ("Chile", -35.68, -71.54),
        "CO": ("Colombia", 4.57, -74.30),
        "PE": ("Peru", -9.19, -75.02),
        "GB": ("United Kingdom", 55.38, -3.44),
        "IE": ("Ireland", 53.41, -8.24),
        "FR": ("France", 46.23, 2.21),
        "DE": ("Germany", 51.17, 10.45),
        "NL": ("Netherlands", 52.13, 5.29),
        "BE": ("Belgium", 50.50, 4.47),
        "LU": ("Luxembourg", 49.82, 6.13),
        "CH": ("Switzerland", 46.82, 8.23),
        "AT": ("Austria", 47.52, 14.55),
        "IT": ("Italy", 41.87, 12.57),
        "ES": ("Spain", 40.46, -3.75),
        "PT": ("Portugal", 39.40, -8.22),
        "SE": ("Sweden", 60.13, 18.64),
        "NO": ("Norway", 60.47, 8.47),
        "DK": ("Denmark", 56.26, 9.50),
        "FI": ("Finland", 61.92, 25.75),
        "IS": ("Iceland", 64.96, -19.02),
        "PL": ("Poland", 51.92, 19.15),
        "CZ": ("Czechia", 49.82, 15.47),
        "SK": ("Slovakia", 48.67, 19.70),
        "HU": ("Hungary", 47.16, 19.50),
        "RO": ("Romania", 45.94, 24.97),
        "BG": ("Bulgaria", 42.73, 25.49),
        "GR": ("Greece", 39.07, 21.82),
        "HR": ("Croatia", 45.10, 15.20),
        "SI": ("Slovenia", 46.15, 14.99),
        "RS": ("Serbia", 44.02, 21.01),
        "MD": ("Moldova", 47.41, 28.37),
        "UA": ("Ukraine", 48.38, 31.17),
        "EE": ("Estonia", 58.60, 25.01),
        "LV": ("Latvia", 56.88, 24.60),
        "LT": ("Lithuania", 55.17, 23.88),
        "TR": ("Turkey", 38.96, 35.24),
        "RU": ("Russia", 61.52, 105.32),
        "IL": ("Israel", 31.05, 34.85),
        "AE": ("United Arab Emirates", 23.42, 53.85),
        "SA": ("Saudi Arabia", 23.89, 45.08),
        "QA": ("Qatar", 25.35, 51.18),
        "EG": ("Egypt", 26.82, 30.80),
        "ZA": ("South Africa", -30.56, 22.94),
        "NG": ("Nigeria", 9.08, 8.68),
        "KE": ("Kenya", -0.02, 37.91),
        "IN": ("India", 20.59, 78.96),
        "CN": ("China", 35.86, 104.20),
        "HK": ("Hong Kong", 22.32, 114.17),
        "TW": ("Taiwan", 23.70, 120.96),
        "JP": ("Japan", 36.20, 138.25),
        "KR": ("South Korea", 35.91, 127.77),
        "SG": ("Singapore", 1.35, 103.82),
        "MY": ("Malaysia", 4.21, 101.98),
        "TH": ("Thailand", 15.87, 100.99),
        "VN": ("Vietnam", 14.06, 108.28),
        "ID": ("Indonesia", -0.79, 113.92),
        "PH": ("Philippines", 12.88, 121.77),
        "AU": ("Australia", -25.27, 133.78),
        "NZ": ("New Zealand", -40.90, 174.89),
        "EU": ("Europe", 50.11, 8.68)
    ]
}

/// Who runs the network an address belongs to, and in which country. For every address on the internet, without asking anyone.
///
/// The table is a file that is mapped, not loaded: macOS reads the few pages a search needs, and can take them back. So it costs
/// nothing at launch and next to nothing afterwards. `swift run make-networks` writes it from the lists in `Data`.
///
/// All numbers in it are little-endian: a header of 32 bytes (`ICENETS1`, and how many IPv4 ranges, IPv6 ranges, owners and bytes
/// of names there are), then the starts of all IPv4 ranges, their ends, their owners, the same for IPv6, the owners, the names.
/// Ranges are sorted and don't overlap. A search only goes through the starts, which lie close together.
public final class OfflineASNDatabase: Sendable {
    public static let shared = OfflineASNDatabase(Bundle.module.url(forResource: "networks", withExtension: "bin"))

    package enum Layout {
        package static let mark = Array("ICENETS1".utf8)
        package static let header = 32
        /// Number, start of the name, its length, two letters for the country, the kind of owner.
        package static let owner = 16
        package static let kinds = ["ISP / Network", "CDN", "Cloud / Hosting", "Platform", "VPN / Proxy"]
    }

    private let data: Data
    public let rangeCount: Int
    public let ipv6RangeCount: Int
    private let ownerCount: Int
    private let nameBytes: Int

    // Where each part begins.
    private var ends4: Int { Layout.header + 4 * rangeCount }
    private var owners4: Int { ends4 + 4 * rangeCount }
    private var starts6: Int { owners4 + 4 * rangeCount }
    private var ends6: Int { starts6 + 16 * ipv6RangeCount }
    private var owners6: Int { ends6 + 16 * ipv6RangeCount }
    private var owners: Int { owners6 + 4 * ipv6RangeCount }
    private var names: Int { owners + Layout.owner * ownerCount }

    /// Without a file, or with one that isn't whole, every address is unknown.
    package init(_ file: URL?) {
        let data = file.flatMap { try? Data(contentsOf: $0, options: .alwaysMapped) } ?? Data()
        let counts: [Int] = data.count < Layout.header || !data.prefix(8).elementsEqual(Layout.mark) ? [0, 0, 0, 0] : data.withUnsafeBytes { bytes in
            (0..<4).map { Int(UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: 8 + 4 * $0, as: UInt32.self))) }
        }
        let size = Layout.header + 12 * counts[0] + 36 * counts[1] + Layout.owner * counts[2] + counts[3]
        let isWhole = data.count == size
        self.data = isWhole ? data : Data()
        rangeCount = isWhole ? counts[0] : 0
        ipv6RangeCount = isWhole ? counts[1] : 0
        ownerCount = isWhole ? counts[2] : 0
        nameBytes = isWhole ? counts[3] : 0
    }

    public func lookup(ipv4 address: UInt32) -> IPIntelligence? {
        data.withUnsafeBytes { bytes in
            func number(_ part: Int, _ place: Int) -> UInt32 { UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: part + 4 * place, as: UInt32.self)) }
            guard let place = Self.last(of: rangeCount, where: { number(Layout.header, $0) <= address }), number(ends4, place) >= address else { return nil }
            return owner(Int(number(owners4, place)), in: bytes)
        }
    }

    public func lookup(ipv6High high: UInt64, low: UInt64) -> IPIntelligence? {
        data.withUnsafeBytes { bytes in
            func half(_ part: Int, _ place: Int) -> UInt64 { UInt64(littleEndian: bytes.loadUnaligned(fromByteOffset: part + 8 * place, as: UInt64.self)) }
            guard let place = Self.last(of: ipv6RangeCount, where: { (half(starts6, 2 * $0), half(starts6, 2 * $0 + 1)) <= (high, low) }),
                  (half(ends6, 2 * place), half(ends6, 2 * place + 1)) >= (high, low) else { return nil }
            return owner(Int(UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: owners6 + 4 * place, as: UInt32.self))), in: bytes)
        }
    }

    /// The last place at which something holds that holds for all places before it.
    private static func last(of count: Int, where holds: (Int) -> Bool) -> Int? {
        var low = 0, high = count
        while low < high {
            let middle = (low + high) / 2
            if holds(middle) { low = middle + 1 } else { high = middle }
        }
        return low > 0 ? low - 1 : nil
    }

    private func owner(_ index: Int, in bytes: UnsafeRawBufferPointer) -> IPIntelligence? {
        guard index < ownerCount else { return nil }
        let place = owners + Layout.owner * index
        let number = UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: place, as: UInt32.self))
        let start = Int(UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: place + 4, as: UInt32.self)))
        let length = Int(UInt16(littleEndian: bytes.loadUnaligned(fromByteOffset: place + 8, as: UInt16.self)))
        guard start + length <= nameBytes else { return nil }
        let country = bytes[(place + 10)..<(place + 12)], kind = Int(bytes[place + 12])
        return IPIntelligence(
            organization: String(decoding: bytes[(names + start)..<(names + start + length)], as: UTF8.self),
            asn: "AS\(number)",
            countryCode: country.first == 0 ? nil : String(decoding: country, as: UTF8.self),
            category: Layout.kinds[min(kind, Layout.kinds.count - 1)]
        )
    }

    // MARK: - For the program that writes the table

    package static func cleanOrgName(_ raw: String) -> String {
        if let range = raw.range(of: " - ") {
            let after = raw[range.upperBound...].trimmingCharacters(in: .whitespaces)
            if !after.isEmpty { return after }
        }
        return raw.isEmpty ? "External Network" : raw
    }

    package static func categorizeOrg(_ org: String) -> String {
        let lower = org.lowercased()
        if lower.contains("cloudflare") || lower.contains("akamai") || lower.contains("fastly") || lower.contains("cloudfront") {
            return "CDN"
        }
        if lower.contains("amazon") || lower.contains("google") || lower.contains("microsoft") || lower.contains("hetzner") || lower.contains("digitalocean") || lower.contains("oracle") || lower.contains("ovh") || lower.contains("linode") || lower.contains("vultr") {
            return "Cloud / Hosting"
        }
        if lower.contains("apple") || lower.contains("meta") || lower.contains("facebook") || lower.contains("github") {
            return "Platform"
        }
        if lower.contains("mullvad") || lower.contains("nordvpn") || lower.contains("proton") || lower.contains("tailscale") || lower.contains("vpn") {
            return "VPN / Proxy"
        }
        return "ISP / Network"
    }
}
