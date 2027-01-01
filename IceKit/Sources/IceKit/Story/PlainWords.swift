import Foundation

/// The app's vocabulary. Every size, time, name and reason a person reads comes from here.
public enum PlainWords {
    // MARK: Sizes and times

    public static func bytes(_ count: UInt64) -> String {
        let units: [(limit: UInt64, size: Double, name: String)] = [
            (1_000_000, 1_000, "KB"), (1_000_000_000, 1_000_000, "MB"), (1_000_000_000_000, 1_000_000_000, "GB")
        ]
        if count < 1_000 { return "\(count) bytes" }
        for unit in units where count < unit.limit {
            return "\(short(Double(count) / unit.size)) \(unit.name)"
        }
        return "\(short(Double(count) / 1_000_000_000_000)) TB"
    }

    /// How fast, in at most three digits and a unit, for a place that can't grow: "0 KB/s", "9.4 MB/s", "120 MB/s".
    public struct Rate: Equatable, Sendable {
        public let number: String
        public let unit: String
        public static let units = ["KB/s", "MB/s", "GB/s"]
        public static let still = Rate(bytesPerSecond: 0)

        public init(bytesPerSecond: UInt64) {
            var value = Double(bytesPerSecond) / 1_000, step = 0
            // What would round to a fourth digit is one of the next unit.
            while value >= 999.5, step < Self.units.count - 1 {
                value /= 1_000
                step += 1
            }
            // Below a megabyte, tenths change every second and say nothing.
            number = step == 0 || value >= 9.95 ? "\(Int(min(value, 999).rounded()))" : short(value)
            unit = Self.units[step]
        }
    }

    /// For the ends of a line, where space is short: "14 ms", "1.2 s", "3 min".
    public static func shortDuration(_ seconds: Double) -> String {
        if seconds < 0.00095 { return "\(short(max(0, seconds) * 1_000)) ms" }
        if seconds < 1 { return "\(Int((seconds * 1_000).rounded())) ms" }
        if seconds < 60 { return "\(short(seconds)) s" }
        if seconds < 3_600 { return "\(Int(seconds / 60)) min" }
        return "\(short(seconds / 3_600)) h"
    }

    /// For sentences: "14 milliseconds", "1.2 seconds", "3 minutes".
    public static func duration(_ seconds: Double) -> String {
        if seconds < 0.00095 { return "less than a millisecond" }
        if seconds < 1 { return count(Int((seconds * 1_000).rounded()), "millisecond") }
        if seconds < 60 {
            let value = short(seconds)
            return value == "1" ? "1 second" : "\(value) seconds"
        }
        if seconds < 3_600 { return count(Int(seconds / 60), "minute") }
        let value = short(seconds / 3_600)
        return value == "1" ? "1 hour" : "\(value) hours"
    }

    public static func count(_ number: Int, _ noun: String, plural: String? = nil) -> String {
        number == 1 ? "1 \(noun)" : "\(self.number(number)) \(plural ?? noun + "s")"
    }

    /// 20,000 rather than 20000. In English, like every word around it.
    public static func number(_ number: Int) -> String {
        number.magnitude < 1_000 ? "\(number)" : number.formatted(.number.locale(Locale(identifier: "en_US")))
    }

    /// Local HH:mm:ss without a formatter, since it runs for every row.
    public static func clock(_ date: Date, seconds: Bool = true) -> String {
        var time = time_t(date.timeIntervalSince1970)
        var parts = tm()
        localtime_r(&time, &parts)
        func two(_ value: Int32) -> String { value < 10 ? "0\(value)" : "\(value)" }
        let short = "\(two(parts.tm_hour)):\(two(parts.tm_min))"
        return seconds ? "\(short):\(two(parts.tm_sec))" : short
    }

    /// A clock time, with the day in front once it isn't today any more.
    public static func moment(_ date: Date, now: Date = Date()) -> String {
        Calendar.current.isDate(date, inSameDayAs: now) ? clock(date) : "\(date.formatted(.dateTime.weekday(.abbreviated))) \(clock(date))"
    }

    /// When something begins, to the minute: a clock time today, with the day in front this week, and the date before that.
    public static func start(_ date: Date, now: Date = Date()) -> String {
        if Calendar.current.isDate(date, inSameDayAs: now) { return clock(date, seconds: false) }
        // A week later it is the same day again.
        return now.timeIntervalSince(date) < 6 * 86_400
            ? date.formatted(.dateTime.weekday(.wide).hour().minute())
            : date.formatted(.dateTime.day().month(.wide).hour().minute())
    }

    private static func short(_ value: Double) -> String {
        if value >= 10 { return "\(Int(value.rounded()))" }
        let tenths = Int((value * 10).rounded())
        return tenths % 10 == 0 ? "\(tenths / 10)" : "\(tenths / 10).\(tenths % 10)"
    }

    // MARK: Names

    public static func organization(_ raw: String) -> String {
        switch raw {
        case "Private LAN (RFC 1918)", "Link-Local", "IPv6 Link-Local", "IPv6 Unique Local": return "your local network"
        case "Loopback (This Mac)": return "this Mac"
        case "CGNAT / Tailscale Overlay": return "your Tailscale network"
        case "GitHub / Microsoft": return "GitHub"
        case "GitHub Pages / Fastly", "Fastly CDN": return "Fastly"
        case "Apple Inc.", "Apple Services": return "Apple"
        case "Amazon.com", "Amazon.com, Inc.", "Amazon AWS": return "Amazon"
        case "Meta Platforms", "Meta Platforms, Inc.": return "Meta"
        case "External Network": return "an unknown network"
        default: break
        }
        var name = raw
        for ending in [", Inc.", ", Inc", " Inc.", ", LLC", " LLC", ", PBC", " Corporation", " Ltd.", " GmbH", ", L.L.C."] where name.hasSuffix(ending) {
            name = String(name.dropLast(ending.count))
        }
        // The registry puts its own code first: "EXAMPLE-AS Example Hosting".
        if let code = name.split(separator: " ").first, code.count < name.count, code.contains("-"), code == code.uppercased()[...] {
            name = String(name.dropFirst(code.count + 1))
        }
        return name
    }

    /// "at Google", but "on your local network" and "on this Mac".
    static func placed(_ network: String) -> String {
        network.hasPrefix("your ") || network.hasPrefix("this ") ? "on \(network)" : "at \(network)"
    }

    /// Without the marks only a resolver needs: the closing dot, and ".local" on nearby devices.
    public static func host(_ raw: String) -> String {
        var name = raw
        while name.count > 1, name.hasSuffix(".") { name.removeLast() }
        if name.lowercased().hasSuffix(".local") { name = String(name.dropLast(6)) }
        return name
    }

    public static func country(_ code: String?) -> String? {
        guard let code, !code.isEmpty else { return nil }
        return Locale(identifier: "en_US").localizedString(forRegionCode: code)
    }

    public static func portName(_ port: UInt16, _ transport: TransportProtocol) -> String? {
        switch port {
        case 443: transport == .udp ? "HTTP/3" : "HTTPS"
        case 80: "HTTP"
        case 53: "DNS"
        case 22: "SSH"
        case 123: "time"
        case 993, 143: "mail"
        case 5223: "push notifications"
        case 5353: "Bonjour"
        case 3478: "calls"
        default: nil
        }
    }

    public static func language(_ alpn: String) -> String {
        switch alpn {
        case "h2": "HTTP/2"
        case "h3": "HTTP/3"
        case "http/1.1": "HTTP/1.1"
        default: alpn
        }
    }

    // MARK: Reasons to look

    /// A few words for a row.
    public static func reason(_ kind: AnomalyKind) -> String {
        switch kind {
        case .unsignedBinary: "Not signed by anyone"
        case .adHocSigned: "No verified developer"
        case .rawIPWithoutDNS: "Went to a bare address"
        case .firstTimeDomain: "First time here"
        case .highUploadRatio: "Sent far more than it got"
        case .cleartextHTTP: "Not encrypted"
        case .unusualPort: "Unusual port"
        case .beaconing: "Calls on a fixed schedule"
        case .knownTracker: "Known tracker"
        case .knownMalicious: "Known to be harmful"
        case .firewallRuleMatch: "Matched your rule"
        case .sensitiveDataLeak: "Sent a secret"
        case .encryptedDNSBypass: "Hides its lookups"
        case .dnsTunneling: "May hide data in lookups"
        case .suspiciousDGA: "Name looks random"
        case .binaryTampered: "Changed since you trusted it"
        case .suspiciousJA4: "Connects like a known tool"
        case .suspiciousCertificate: "Odd certificate"
        case .suspiciousExecutionPath: "Runs from an odd place"
        case .quarantinedBinary: "Downloaded from the internet"
        case .freshlyDroppedBinary: "Brand new on this Mac"
        case .cnameCloaking: "Tracker behind another name"
        case .vpnBypassLeak: "Went around your VPN"
        case .runtimeInjection: "Changed while running"
        }
    }

    /// One sentence that says what was seen and what it usually means.
    public static func explanation(_ flag: AnomalyFlag, app: String) -> String {
        switch flag.kind {
        case .unsignedBinary: "\(app) isn’t signed, so there’s no way to tell who made it."
        case .adHocSigned: "\(app) has no verified developer. That’s normal for tools you build yourself or install with Homebrew."
        case .rawIPWithoutDNS: "\(app) went straight to an address without looking up a name first. Calls and games do this, and so does malware."
        case .firstTimeDomain: "\(app) hasn’t gone here before."
        case .highUploadRatio: "\(app) sent much more than it received. Uploads and backups look like this."
        case .cleartextHTTP: "Anyone on the way could read or change this."
        case .unusualPort: "Most apps don’t use this port."
        case .beaconing: "\(app) connects at very regular intervals. Sync does this, and so do programs that wait for orders."
        case .knownTracker: "This server is on a list of trackers."
        case .knownMalicious: "This server is on a list of harmful sites."
        case .quarantinedBinary: "\(app) was downloaded from the internet."
        case .freshlyDroppedBinary: "\(app) appeared on this Mac only minutes before it went online."
        case .vpnBypassLeak: "Your VPN is on, but this went outside it."
        case .binaryTampered: "The file for \(app) is not the one you trusted."
        case .firewallRuleMatch: "One of your rules decided this."
        case .sensitiveDataLeak: "Something that looks like a password or a key left this Mac here."
        case .encryptedDNSBypass: "\(app) looks names up privately, so nothing on this Mac or your network sees which ones."
        case .dnsTunneling: "The name is unusually long or looks scrambled. Names like this can carry data out, but some ordinary services use them too."
        case .suspiciousDGA: "The name looks made up by a program, not a person. Some ad networks do this, and so does malware."
        case .suspiciousJA4: "\(app) opens encrypted connections in an unusual way."
        case .suspiciousCertificate: certificate(flag.title)
        case .suspiciousExecutionPath: "\(app) runs from a folder where programs don’t normally live."
        case .cnameCloaking: "The name looks like part of the site, but it leads to a tracker."
        case .runtimeInjection: "Something was added or attached to \(app) while it ran. Developer tools do this, and so does malware."
        }
    }

    private static func certificate(_ title: String) -> String {
        if title.hasPrefix("Self-signed") { return "The server vouches for itself. Nobody else confirms who it is." }
        if title.hasPrefix("Expired") { return "The server’s certificate isn’t valid today." }
        return "The server’s certificate is only days old. New sites look like this, and so do fake ones."
    }

    /// Whether a warning should call for attention, or only be told once someone opens the connection.
    ///
    /// On an ordinary Mac, most apps talk to a tracker, came from the internet or were built without a developer
    /// account. A list that holds half of what runs is a list nobody reads, so those stay on the connection itself.
    public static func isWorthALook(_ flag: AnomalyFlag, in flow: NetworkFlow) -> Bool {
        switch flag.kind {
        case .quarantinedBinary, .adHocSigned, .knownTracker, .unusualPort, .rawIPWithoutDNS, .firstTimeDomain,
             .cleartextHTTP, .firewallRuleMatch: flag.severity == .critical
        case .highUploadRatio: flag.severity == .critical || flow.bytesOut >= 100_000_000
        // Parts of macOS call Apple like clockwork, on some Macs every minute. The address decides and not the name, which any
        // program can claim.
        case .beaconing: flag.severity >= .warning
            && !(AppParty.of(flow.process).isSystem && IPIntelligenceClassifier.isApple(flow.remoteHost))
        default: flag.severity >= .warning
        }
    }

    /// Which of several warnings is worth a row's few words.
    static func weight(_ flag: AnomalyFlag) -> Int {
        let rarity = switch flag.kind {
        case .quarantinedBinary: 0
        case .adHocSigned: 1
        case .unusualPort: 2
        case .highUploadRatio: 3
        case .cleartextHTTP: 4
        case .rawIPWithoutDNS: 5
        default: 6
        }
        return flag.severity.rawValue * 10 + rarity
    }
}
