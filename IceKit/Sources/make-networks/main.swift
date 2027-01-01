import Foundation
import IceKit

// Writes the table of networks that OfflineASNDatabase maps, from the lists of iptoasn.com (public domain).
// Run it in the package's folder: swift run -c release make-networks

typealias Layout = OfflineASNDatabase.Layout

func lines(of name: String) throws -> [Substring] {
    let process = Process(), pipe = Pipe()
    process.executableURL = URL(filePath: "/usr/bin/gunzip")
    process.arguments = ["-c", "Data/\(name)"]
    process.standardOutput = pipe
    try process.run()
    let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { throw CocoaError(.fileReadCorruptFile) }
    return text.split(whereSeparator: \.isNewline)
}

func bytes<T: FixedWidthInteger>(_ value: T) -> [UInt8] { withUnsafeBytes(of: value.littleEndian, Array.init) }

var owners = Data(), names = Data(), ownerCount = 0
var known: [String: UInt32] = [:], knownNames: [String: UInt32] = [:]

/// One entry for each network number and country. The first name wins, as there are a few spellings.
@MainActor func owner(_ number: UInt32, _ country: Substring, _ name: Substring) -> UInt32 {
    let isCountry = country.utf8.count == 2 && country.utf8.allSatisfy { (0x41...0x5A).contains($0) }
    let key = "\(number)|\(isCountry ? country : "")"
    if let index = known[key] { return index }
    let clean = OfflineASNDatabase.cleanOrgName(String(name)), text = Array(clean.utf8)
    let start = knownNames[clean] ?? UInt32(names.count)
    if knownNames[clean] == nil {
        knownNames[clean] = start
        names.append(contentsOf: text)
    }
    let kind = Layout.kinds.firstIndex(of: OfflineASNDatabase.categorizeOrg(clean))!
    owners.append(contentsOf: bytes(number) + bytes(start) + bytes(UInt16(text.count)) + (isCountry ? Array(country.utf8) : [0, 0]) + [UInt8(kind), 0, 0, 0])
    defer { ownerCount += 1 }
    known[key] = UInt32(ownerCount)
    return UInt32(ownerCount)
}

@MainActor func table(_ list: String, addressParts: Int, _ write: ([Substring]) -> [UInt8]) throws -> (count: Int, data: Data) {
    var starts = Data(), ends = Data(), whose = Data(), count = 0
    for line in try lines(of: list) {
        let parts = line.split(separator: "\t", maxSplits: 2 * addressParts + 2, omittingEmptySubsequences: false)
        // Number 0 stands for addresses nobody has announced.
        guard parts.count == 2 * addressParts + 3, let number = UInt32(parts[2 * addressParts]), number > 0 else { continue }
        starts.append(contentsOf: write(Array(parts[..<addressParts])))
        ends.append(contentsOf: write(Array(parts[addressParts..<(2 * addressParts)])))
        whose.append(contentsOf: bytes(owner(number, parts[2 * addressParts + 1], parts[2 * addressParts + 2])))
        count += 1
    }
    return (count, starts + ends + whose)
}

let ipv4 = try table("ip2asn-v4.tsv.gz", addressParts: 1) { bytes(UInt32($0[0])!) }
let ipv6 = try table("ip2asn-v6.tsv.gz", addressParts: 2) { bytes(UInt64($0[0], radix: 16)!) + bytes(UInt64($0[1], radix: 16)!) }
var file = Data(Layout.mark)
for count in [ipv4.count, ipv6.count, ownerCount, names.count] { file.append(contentsOf: bytes(UInt32(count))) }
file.append(Data(count: Layout.header - file.count))
file += ipv4.data + ipv6.data + owners + names
try file.write(to: URL(filePath: "Sources/IceKit/Resources/networks.bin"), options: .atomic)
print("\(ipv4.count) IPv4 ranges, \(ipv6.count) IPv6 ranges, \(ownerCount) owners, \(file.count / 1_024) KB")
