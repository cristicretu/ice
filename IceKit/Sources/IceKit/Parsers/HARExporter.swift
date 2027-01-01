import Foundation

/// Exports captured HTTP/HTTPS exchanges to standards-compliant HAR 1.2 JSON
/// (compatible with Chrome DevTools, Safari Web Inspector, Proxyman, and Charles).
public enum HARExporter {
    /// The version of whoever writes the file.
    public static var version: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev" }

    public static func exportJSON(exchanges: [HTTPExchange], appVersion: String = version) throws -> Data {
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

        let entries: [[String: Any]] = exchanges.map { ex in
            let reqHeaders: [[String: String]] = ex.requestHeaders.map { ["name": $0.name, "value": $0.value] }
            let respHeaders: [[String: String]] = ex.responseHeaders.map { ["name": $0.name, "value": $0.value] }

            var requestDict: [String: Any] = [
                "method": ex.method,
                "url": ex.fullURLString,
                "httpVersion": ex.httpVersion,
                "cookies": [],
                "headers": reqHeaders,
                "queryString": parseQueryItems(from: ex.path),
                "headersSize": -1,
                "bodySize": ex.requestBodyTotalBytes
            ]
            if !ex.requestBody.isEmpty {
                let text = String(data: ex.requestBody, encoding: .utf8) ?? ex.requestBody.base64EncodedString()
                requestDict["postData"] = [
                    "mimeType": ex.requestContentType ?? "application/octet-stream",
                    "text": text
                ]
            }

            var contentDict: [String: Any] = [
                "size": ex.responseBodyTotalBytes,
                "mimeType": ex.responseContentType ?? "application/octet-stream"
            ]
            if !ex.responseBody.isEmpty {
                if let utf8 = String(data: ex.responseBody, encoding: .utf8) {
                    contentDict["text"] = utf8
                } else {
                    contentDict["text"] = ex.responseBody.base64EncodedString()
                    contentDict["encoding"] = "base64"
                }
            }

            let responseDict: [String: Any] = [
                "status": ex.statusCode ?? 0,
                "statusText": ex.statusReason ?? "",
                "httpVersion": ex.httpVersion,
                "cookies": [],
                "headers": respHeaders,
                "content": contentDict,
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": ex.responseBodyTotalBytes
            ]

            let totalTime = ex.durationMs ?? 0
            return [
                "startedDateTime": iso.string(from: ex.timestamp),
                "time": totalTime,
                "request": requestDict,
                "response": responseDict,
                "cache": [:],
                "timings": [
                    "send": 0,
                    "wait": totalTime,
                    "receive": 0
                ]
            ]
        }

        let root: [String: Any] = [
            "log": [
                "version": "1.2",
                "creator": [
                    "name": "Ice Network Observability",
                    "version": appVersion
                ],
                "entries": entries
            ]
        ]

        return try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
    }

    private static func parseQueryItems(from path: String) -> [[String: String]] {
        guard let comps = URLComponents(string: "https://placeholder.local\(path)"),
              let items = comps.queryItems else {
            return []
        }
        return items.map { ["name": $0.name, "value": $0.value ?? ""] }
    }
}
