#if ICE_DEV
import Foundation
import IceKit

/// Requests and answers in the shapes they really come in: on one line, cut off, in a form, one event at a time.
enum DemoBodies {
    static func exchanges(from start: Date) -> [HTTPExchange] {
        let host = "weather.example.dev"
        func made(
            _ after: Double, _ method: String, _ path: String, sent: (type: String, body: String)? = nil, _ status: Int, _ reason: String,
            _ type: String, _ body: Data, total: Int? = nil, frames: [WebSocketFrameInfo] = []
        ) -> HTTPExchange {
            HTTPExchange(
                timestamp: start.addingTimeInterval(after), method: method, path: path, host: host,
                requestHeaders: [HTTPHeader(name: "Accept", value: "*/*"), HTTPHeader(name: "User-Agent", value: "fetchit/1.4")] + (sent.map { [HTTPHeader(name: "Content-Type", value: $0.type)] } ?? []),
                requestBody: Data((sent?.body ?? "").utf8), statusCode: status, statusReason: reason,
                responseHeaders: [HTTPHeader(name: "Content-Type", value: type)], responseBody: body, responseBodyTotalBytes: total,
                isDecrypted: true, durationMs: 40 + after * 60, webSocketFrames: frames
            )
        }
        let days = (0..<40).map { day in
            #"{"day":\#(day + 1),"high":\#(11 - day % 7),"low":\#(4 - day % 3),"sky":"\#(["clear", "rain", "snow"][day % 3])","note":"Caf\u00e9 terraces open from ten, and the harbour ferry runs every half hour unless the wind turns to the north-east before noon.","hours":[\#((0..<24).map { "\(($0 * 7 + day) % 12).5" }.joined(separator: ","))]}"#
        }.joined(separator: ",")
        let forecast = Data(#"{"city":"Example Town","units":{"temperature":"C","wind":"km\/h"},"alerts":[],"days":[\#(days)]}"#.utf8)
        let page = "<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>Example Town</title><style>body{margin:0;color:#222}.day{padding:12px;border-radius:8px}</style></head><body><main class=\"days\"><h1>Example Town</h1><ul><li class=day>Clear, 11 degrees</li><li class=day>Rain, <b>9</b> degrees</li></ul></main><script>const days=document.querySelectorAll('.day');days.forEach(function(day){day.addEventListener('click',function(){day.classList.toggle('open');})})</script></body></html>"
        let events = (1...4).map { "event: update\ndata: {\"id\":\($0),\"wind\":{\"speed\":\($0 * 3),\"from\":\"north-east\"}}\n\n" }.joined()
        let messages = [
            WebSocketFrameInfo(isOutbound: true, opcode: "text", payloadPreview: #"{"type":"subscribe","places":["home","harbour"],"every":60}"#, payloadSize: 59),
            WebSocketFrameInfo(isOutbound: false, opcode: "text", payloadPreview: #"{"type":"wind","place":"harbour","now":{"speed":14,"from":"north-east","gusts":[18,21,19]},"since":"2026-01-01T08:00:00Z"}"#, payloadSize: 121),
            WebSocketFrameInfo(isOutbound: false, opcode: "binary", payloadPreview: PayloadFormatter.hexDump(Data((0..<96).map { UInt8($0 * 5 % 256) })), payloadSize: 96)
        ]
        return [
            made(0.1, "GET", "/v1/forecast?city=Example+Town&days=40&fields=high%2Clow%2Csky&lang=en", 200, "OK", "application/json; charset=utf-8", forecast),
            made(0.6, "POST", "/v1/places", sent: ("application/json", #"{"name":"Home","near":{"lat":44.4268,"lon":26.1025},"tags":["mine","daily"]}"#), 403, "Forbidden", "text/plain", Data("No".utf8)),
            made(0.7, "GET", "/v1/history", 200, "OK", "application/json", forecast.prefix(4_000), total: forecast.count),
            made(0.8, "POST", "/login", sent: ("application/x-www-form-urlencoded", "user=someone%40example.com&remember=on&from=%2Fplaces%2Fhome&extra=%7B%22theme%22%3A%22dark%22%7D"), 200, "OK", "text/html; charset=utf-8", Data(page.utf8)),
            made(1.0, "GET", "/v1/wind", 200, "OK", "text/event-stream", Data(events.utf8)),
            made(1.1, "GET", "/v1/map.png", 200, "OK", "image/png", Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] + (0..<900).map { UInt8($0 * 37 % 256) })),
            made(1.2, "GET", "/v1/live", 101, "Switching Protocols", "", Data(), frames: messages)
        ]
    }
}
#endif
