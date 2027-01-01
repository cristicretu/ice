import Foundation

/// Exports flows, security alerts, and forensic session diffs to JSON, RFC 4180 CSV,
/// and Markdown incident reports with zero external dependencies.
public enum ForensicExporter {
    public static func exportFlowsJSON(_ flows: [NetworkFlow]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(flows)
    }

    public static func exportFlowsCSV(_ flows: [NetworkFlow]) -> Data {
        let iso = ISO8601DateFormatter()
        var lines: [String] = [
            "started_at,last_activity_at,app,pid,bundle_id,executable_path,signing,direction,protocol,interface,is_vpn,local_host,local_port,destination,remote_ip,remote_port,asn,organization,country,bytes_out,bytes_in,state,blocked_by,anomalies"
        ]
        lines.reserveCapacity(flows.count + 1)

        for flow in flows {
            let anomaliesText = flow.anomalies.map { "\($0.severity.label):\($0.kind.rawValue)" }.joined(separator: "; ")
            let cols: [String] = [
                iso.string(from: flow.startedAt),
                iso.string(from: flow.lastActivityAt),
                flow.process.displayName,
                String(flow.process.pid),
                flow.process.bundleIdentifier ?? "",
                flow.process.executablePath,
                flow.process.codeSigning.status.rawValue,
                flow.direction.rawValue,
                flow.applicationProtocolLabel,
                flow.interfaceName ?? "",
                flow.isVPNInterface.map { $0 ? "true" : "false" } ?? "",
                flow.localHost,
                String(flow.localPort),
                flow.displayDestination,
                flow.remoteHost,
                String(flow.remotePort),
                flow.ipIntelligence?.asn ?? "",
                flow.ipIntelligence?.organization ?? "",
                flow.ipIntelligence?.countryCode ?? "",
                String(flow.bytesOut),
                String(flow.bytesIn),
                flow.state.rawValue,
                flow.blockedByRuleName ?? "",
                anomaliesText
            ]
            lines.append(cols.map(escapeCSV).joined(separator: ","))
        }
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    /// What Ice noticed, in the words of the window, with what somebody needs to look into it.
    public static func exportAlertsMarkdown(_ flows: [NetworkFlow], generatedAt: Date = Date()) -> String {
        struct Finding: Hashable {
            let app: String, place: String, kinds: [AnomalyKind]
        }
        var found: [Finding: [NetworkFlow]] = [:], order: [Finding] = []
        for flow in flows where !flow.anomalies.isEmpty {
            let finding = Finding(app: flow.process.appKey, place: flow.displayDestination, kinds: flow.anomalies.map(\.kind))
            if found[finding] == nil { order.append(finding) }
            found[finding, default: []].append(flow)
        }

        var out = ["# What Ice noticed", "", "Saved on \(ISO8601DateFormatter().string(from: generatedAt))."]
        guard !order.isEmpty else { return out.joined(separator: "\n") + "\n\nNothing in these connections.\n" }
        for finding in order {
            guard let group = found[finding], let flow = group.first else { continue }
            let app = AppParty.of(flow.process).name
            out += ["", "## \(app) to `\(flow.displayDestination):\(flow.remotePort)`", ""]
            for flag in flow.anomalies {
                out.append("- **\(PlainWords.reason(flag.kind)).** \(PlainWords.explanation(flag, app: app)) \(flag.detail)")
            }
            out.append("- Connections: \(group.count)")
            out.append("- File: `\(flow.process.executablePath)`, \(flow.process.codeSigning.status.label)")
            if let hash = flow.process.binarySHA256 { out.append("- SHA-256: `\(hash)`") }
            if !flow.process.ancestry.isEmpty { out.append("- Started by: \(flow.process.ancestry.map { "`\($0.name)`" }.joined(separator: ", then "))") }
            if let network = flow.interfaceName { out.append("- Network: `\(network)`\(flow.isVPNInterface == true ? " (VPN)" : "")") }
            if let names = flow.dnsCnameChain, !names.isEmpty { out.append("- Its name leads to: \(names.map { "`\($0)`" }.joined(separator: ", then "))") }
        }
        return out.joined(separator: "\n") + "\n"
    }

    private static func escapeCSV(_ field: String) -> String {
        if field.contains(",") || field.contains("\"") || field.contains("\n") || field.contains("\r") {
            return "\"" + field.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        return field
    }
}
