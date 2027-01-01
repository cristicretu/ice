import Foundation

/// An answer from the record: as JSON for a program, and as lines for a person.
public protocol Answer: Sendable {
    var json: JSON { get }
    var text: String { get }
}

/// What everybody did in some time, folded the way the window folds it.
public struct Overview: Answer {
    let board: LineBoard
    let lines: [LineBoard.Line]
    /// What each connection is called.
    let names: [UUID: String]
    /// How many there are, before `lines` was cut to what was asked for.
    let total: Int
    let from: Date
    let to: Date
    let knowsNew: Bool
    /// Then it is known in which hour something happened, and not when.
    let isByHour: Bool
    let notes: [String]

    public var json: JSON {
        let programs = Dictionary(lines.map { ($0.app.name, Set([$0.app.id])) }) { $0.union($1) }
        return .fields([
            "from": .moment(from), "to": .moment(to), "notes": .texts(notes),
            "sent": .amount(board.whole.sent), "received": .amount(board.whole.bytes &- board.whole.sent), "connections": .whole(Int64(board.whole.connections)),
            "apps": .whole(Int64(board.whole.apps)), "sites": .whole(Int64(board.whole.sites)),
            "appsToLookAt": .whole(Int64(board.flagged)), "linesWithSomethingNew": knowsNew ? .whole(Int64(board.new)) : nil,
            "linesInAll": .whole(Int64(total)),
            "lines": .list(lines.map { line in
                let isFold = line.id == AppParty.macOS.id
                return .fields([
                    "app": .text(line.app.name),
                    // Two programs of the same name aren't the same program.
                    "path": programs[line.app.name]?.count == 1 || line.app.path.isEmpty ? nil : .text(line.app.path),
                    "services": isFold ? .whole(Int64(line.others)) : nil,
                    "site": .text(line.site.name),
                    "host": line.host == line.site.name || isFold ? nil : .text(line.host),
                    "otherSites": isFold || line.others == 0 ? nil : .whole(Int64(line.others)),
                    "sent": .amount(line.sent), "received": .amount(line.bytes &- line.sent), "connections": .whole(Int64(line.connections)),
                    "blocked": line.isBlocked ? .whole(Int64(line.blocked)) : nil,
                    "first": isByHour ? nil : .moment(line.firstAt), "last": isByHour ? nil : .moment(line.lastAt),
                    "firstHour": isByHour ? .moment(line.firstAt) : nil, "lastHour": isByHour ? .moment(line.lastAt) : nil,
                    "isNew": line.isNew ? true : nil,
                    "toLookAt": line.flag.map { .text(PlainWords.reason($0.kind)) },
                    "connection": line.flaggedFlowID.flatMap { names[$0] }.map(JSON.text)
                ])
            })
        ])
    }

    public var text: String {
        var out = "\(PlainWords.moment(from)) to \(PlainWords.moment(to)): \(PlainWords.count(board.whole.connections, "connection")), "
            + "\(PlainWords.bytes(board.whole.sent)) sent, \(PlainWords.bytes(board.whole.bytes &- board.whole.sent)) received\n"
        out += notes.map { $0 + "\n" }.joined()
        guard !lines.isEmpty else { return out + "\nNothing.\n" }
        out += "\n" + Self.table(["APP", "SITE", "SENT", "RECEIVED", "CONNECTIONS", isByHour ? "LAST HOUR" : "LAST", ""], lines.map { line in
            [
                line.app.name, line.place + (line.others > 0 ? " and \(line.others) more" : ""), PlainWords.bytes(line.sent), PlainWords.bytes(line.bytes &- line.sent),
                String(line.connections), PlainWords.moment(line.lastAt),
                [line.isNew ? "New" : nil, line.isBlocked ? "\(line.blocked) blocked" : nil, line.flag.map { PlainWords.reason($0.kind) }].compactMap { $0 }.joined(separator: ", ")
            ]
        })
        return out + (total > lines.count ? "\n\(total - lines.count) more. Use --limit to see them.\n" : "")
    }

    static func table(_ head: [String], _ rows: [[String]], widest: [Int] = [28, 38, 12, 12, 11, 20, 60]) -> String {
        let rows = ([head] + rows).map { $0.enumerated().map { $1.visible.replacing("\n", with: " ").shortened(to: widest[min($0, widest.count - 1)]) } }
        let widths = head.indices.map { column in rows.map { $0[column].count }.max() ?? 0 }
        return rows.map { row in
            var line = zip(row, widths).map { $0 + String(repeating: " ", count: $1 - $0.count) }.joined(separator: "  ")
            while line.last == " " { line.removeLast() }
            return line + "\n"
        }.joined()
    }
}

/// Single connections, a line for each.
public struct ConnectionList: Answer {
    let flows: [NetworkFlow]
    /// What each of them is called.
    let names: [UUID: String]
    let flags: [UUID: [AnomalyFlag]]
    let total: Int
    let from: Date
    let to: Date
    let notes: [String]

    private func name(_ flow: NetworkFlow) -> String { names[flow.id] ?? flow.id.uuidString }

    public var json: JSON {
        .fields([
            "from": .moment(from), "to": .moment(to), "notes": .texts(notes), "connectionsInAll": .whole(Int64(total)),
            "connections": .list(flows.map { flow in
                let app = AppParty.of(flow.process), site = SiteParty.of(flow)
                let host = PlainWords.host(flow.displayDestination)
                let toLookAt = (flags[flow.id] ?? []).map { PlainWords.reason($0.kind) }
                return .fields([
                    "id": .text(name(flow)), "began": .moment(flow.startedAt), "seconds": .number(flow.length),
                    "app": .text(app.name), "site": site.name == host ? nil : .text(site.name), "host": .text(host),
                    "address": host == flow.remoteHost ? nil : .text(flow.remoteHost), "port": .whole(Int64(flow.remotePort)), "protocol": .text(flow.applicationProtocolLabel),
                    "network": flow.ipIntelligence.map { .text(PlainWords.organization($0.organization)) }, "country": flow.ipIntelligence?.countryCode.map(JSON.text),
                    "isIncoming": flow.direction == .inbound ? true : nil, "state": .text(flow.stateWord),
                    "sent": .amount(flow.bytesOut), "received": .amount(flow.bytesIn), "isAtLeast": flow.isUncounted == true ? true : nil,
                    "toLookAt": .texts(toLookAt.uniqued()),
                    "alsoNoted": .texts(flow.anomalies.map { PlainWords.reason($0.kind) }.filter { !toLookAt.contains($0) }.uniqued())
                ])
            })
        ])
    }

    public var text: String {
        var out = "\(PlainWords.moment(from)) to \(PlainWords.moment(to)): \(PlainWords.count(total, "connection"))\n" + notes.map { $0 + "\n" }.joined()
        guard !flows.isEmpty else { return out }
        out += "\n" + Overview.table(["ID", "APP TO HOST", "SENT", "RECEIVED", "STATE", "BEGAN", ""], flows.map { flow in
            [
                name(flow), "\(AppParty.of(flow.process).name) \(flow.direction == .inbound ? "from" : "to") \(PlainWords.host(flow.displayDestination)):\(flow.remotePort)",
                flow.words(for: flow.bytesOut), flow.words(for: flow.bytesIn), flow.stateWord, PlainWords.moment(flow.startedAt),
                (flags[flow.id] ?? []).map { PlainWords.reason($0.kind) }.uniqued().joined(separator: ", ")
            ]
        }, widest: [36, 44, 18, 18, 11, 20, 60])
        return out + (total > flows.count ? "\n\(total - flows.count) more. Use --limit or --until to see them.\n" : "")
    }
}

/// One connection from start to finish.
public struct OpenedConnection: Answer {
    /// What was said on it, as far as this reader may tell.
    enum Said: Sendable {
        case nothing
        /// There is something, and whoever started this didn't ask for it.
        case kept(Int)
        case requests([HTTPExchange], total: Int)
        case request(HTTPExchange, number: Int)
        case conversation(sent: Data, received: Data)
    }

    let flow: NetworkFlow
    let name: String
    let story: FlowStory
    let said: Said
    let notes: [String]

    /// The most of one body, or of one side of a conversation.
    static let mostText = 12_000

    public var json: JSON {
        func warnings(_ isWorthALook: Bool) -> JSON? {
            let flags = story.flags.filter { PlainWords.isWorthALook($0, in: flow) == isWorthALook }
            return flags.isEmpty ? nil : .list(flags.map { flag in
                .fields([
                    "what": .text(PlainWords.reason(flag.kind)), "means": .text(PlainWords.explanation(flag, app: story.app.name)),
                    "isSerious": flag.severity == .critical ? true : nil, "saw": flag.detail.isEmpty ? nil : .text(detail(flag))
                ])
            })
        }
        return .fields([
            "id": .text(name), "story": .text(story.plainSentence), "notes": .texts(notes),
            "began": .moment(flow.startedAt), "state": .text(flow.stateWord), "sent": .amount(flow.bytesOut), "received": .amount(flow.bytesIn),
            "isAtLeast": flow.isUncounted == true ? true : nil,
            "toLookAt": warnings(true), "alsoNoted": warnings(false),
            "steps": .list(story.stops.map { stop in
                .fields([
                    "step": .text(stop.label), "time": stop.time.map(JSON.text), "what": .text(stop.headline),
                    "facts": .texts(facts(stop).map { "\($0.label): \($0.value)" })
                ])
            }),
            "said": saidJSON
        ])
    }

    private func facts(_ stop: FlowStory.Stop) -> [FlowStory.Fact] { stop.facts + stop.details.filter { $0.label != FlowStory.sawLabel } }

    /// Where a secret was found names the request it was in, which is something that was said.
    private func detail(_ flag: AnomalyFlag) -> String {
        switch said {
        case .nothing, .kept: flag.kind == .sensitiveDataLeak ? flag.title : flag.detail
        default: SensitiveDataScanner.hidingSecrets(in: flag.detail)
        }
    }

    private var saidJSON: JSON? {
        switch said {
        case .nothing: nil
        case .kept(let count): .text("Ice read along and kept \(PlainWords.count(count, "piece")) of it. This program was started without --contents, so it doesn’t show them. Only the person at this Mac can change that.")
        case .requests(let requests, let total): .fields([
            "requestsInAll": .whole(Int64(total)),
            "requests": .list(requests.enumerated().map { index, one in
                .fields([
                    "request": .whole(Int64(index + 1)), "at": .moment(one.timestamp), "asked": .text(Self.line(one)), "status": one.statusCode.map { .whole(Int64($0)) },
                    "sent": .whole(Int64(one.requestBodyTotalBytes)), "received": .whole(Int64(one.responseBodyTotalBytes)), "type": one.responseContentType.map(JSON.text)
                ])
            })
        ])
        case .request(let one, let number): .fields([
            "request": .whole(Int64(number)), "at": .moment(one.timestamp), "asked": .text(Self.line(one)), "status": one.statusCode.map { .whole(Int64($0)) },
            "sentHeaders": Self.headers(one.requestHeaders), "sentBody": Self.body(one.requestBody, one.requestHeaders).map(JSON.text),
            "receivedHeaders": Self.headers(one.responseHeaders), "receivedBody": Self.body(one.responseBody, one.responseHeaders).map(JSON.text)
        ])
        case .conversation(let sent, let received): .fields([
            "sent": Self.shown(ReadableText(conversation: sent)).map(JSON.text), "received": Self.shown(ReadableText(conversation: received)).map(JSON.text)
        ])
        }
    }

    private static func line(_ one: HTTPExchange) -> String {
        SensitiveDataScanner.hidingSecrets(in: "\(one.method) \(one.fullURLString)").shortened(to: 500)
    }

    private static func headers(_ headers: [HTTPHeader]) -> JSON? {
        .texts(headers.prefix(60).map { "\($0.name): \(SensitiveDataScanner.hidingSecrets(in: $0).shortened(to: 500))" })
    }

    private static func body(_ data: Data, _ headers: [HTTPHeader]) -> String? {
        func value(_ name: String) -> String? { headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value }
        return shown(ReadableText(data, type: value("content-type"), encoding: value("content-encoding")), length: data.count)
    }

    /// Secrets go before it is cut, or half of one could stay without looking like one.
    private static func shown(_ readable: ReadableText, length: Int? = nil) -> String? {
        if let bytes = readable.bytes { return "\(bytes.kind ?? "Not text")\(length.map { ", \(PlainWords.bytes(UInt64($0)))" } ?? "")" }
        guard !readable.text.isEmpty else { return nil }
        let some = String(readable.text.prefix(mostText * 2))
        return SensitiveDataScanner.hidingSecrets(in: some).shortened(to: mostText)
    }

    public var text: String {
        var out = story.plainSentence + "\n" + notes.map { $0 + "\n" }.joined()
        for flag in story.flags {
            out += "\n\(PlainWords.isWorthALook(flag, in: flow) ? "To look at" : "Noted"): \(PlainWords.reason(flag.kind)). \(PlainWords.explanation(flag, app: story.app.name))\n"
            if !flag.detail.isEmpty { out += "  \(detail(flag))\n" }
        }
        for stop in story.stops {
            out += "\n\(stop.label)\(stop.time.map { " (\($0))" } ?? "")\n  \(stop.headline)\n"
            out += facts(stop).map { "  \($0.label): \($0.value)\n" }.joined()
        }
        if let said = saidJSON { out += "\nSaid\n\(said.string.map { "  " + $0 } ?? said.page)\n" }
        return out.visible
    }
}

/// How Ice is doing, and how far its record goes.
public struct Status: Answer {
    let version: String
    let recorder: Recorder
    let isFilterMissing: Bool
    let extent: FlowDatabase.Extent
    let keptSince: Date?
    let firewall: FirewallPolicy
    let readsAlong: Bool
    let toLookAt: [(app: String, why: [String])]
    let showsContents: Bool

    public var json: JSON {
        .fields([
            "version": .text(version), "isRecording": isRecording, "notes": .texts(recorder.notes(last: extent.last, isFilterMissing: isFilterMissing)),
            "lastSeen": extent.last.map(JSON.moment),
            "connections": .whole(Int64(extent.connections)), "connectionsSince": (keptSince ?? extent.first).map(JSON.moment), "totalsSince": extent.totalsSince.map(JSON.moment),
            "mode": .text(firewall.mode.words), "modeMeans": .text(firewall.mode.meaning), "rules": .whole(Int64(firewall.rules.count { $0.isEnabled })),
            "readsContents": .bool(readsAlong), "showsContentsHere": .bool(showsContents),
            "toLookAtInLastDay": .list(toLookAt.map { .fields(["app": .text($0.app), "why": .texts($0.why)]) })
        ])
    }

    private var isRecording: JSON? {
        switch recorder {
        case .running: true
        case .stopped: false
        case .unknown: nil
        }
    }

    public var text: String {
        let state = switch recorder {
        case .running(let since): "running since \(PlainWords.moment(since))"
        case .stopped: "not running"
        case .unknown: "there, and macOS doesn’t say whether it is running"
        }
        var out = "Ice \(version) is \(state).\n"
        if recorder != .stopped { out += recorder.notes(last: nil, isFilterMissing: isFilterMissing).map { $0 + "\n" }.joined() }
        if let last = extent.last { out += "Last seen: \(PlainWords.moment(last))\n" }
        out += "Record: \(PlainWords.count(extent.connections, "connection"))\((keptSince ?? extent.first).map { " since \(PlainWords.moment($0))" } ?? "")"
            + "\(extent.totalsSince.map { ", totals since \(PlainWords.moment($0))" } ?? "")\n"
        out += "Mode: \(firewall.mode.words). \(firewall.mode.meaning)\n"
        out += "Reading along: \(readsAlong ? "On" : "Off")\n"
        out += "To look at in the last day: \(toLookAt.isEmpty ? "Nothing" : "")\n"
        return (out + toLookAt.map { "  \($0.app): \($0.why.joined(separator: ", "))\n" }.joined()).visible
    }
}

/// Who runs an address, from the lists that come with Ice.
public struct AddressOwner: Answer {
    let address: String
    let site: SiteParty
    let known: IPIntelligence

    /// Never asks anybody: the answer is in a file.
    public init(of text: String) throws(QuestionError) {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard AnomalyDetector.isIPLiteral(text) else { throw .notAnAddress(text) }
        address = text
        known = IPIntelligenceClassifier.classifyFull(ip: text)
        site = SiteParty.of(destination: text)
    }

    private var isNear: Bool { AnomalyDetector.isPrivateOrLocalIP(address) }
    private var isKnown: Bool { known.organization != "External Network" }

    public var json: JSON {
        .fields([
            "address": .text(address), "network": .text(isNear ? site.name : isKnown ? PlainWords.organization(known.organization) : "Unknown"),
            "number": known.asn.map(JSON.text), "country": known.countryCode.map(JSON.text), "kind": isKnown ? .text(known.category) : nil
        ])
    }

    public var text: String {
        let network = isNear ? site.name : isKnown ? PlainWords.organization(known.organization) : "Unknown"
        return "\(address): \(network)\(known.asn.map { ", \($0)" } ?? "")\(PlainWords.country(known.countryCode).map { ", registered in \($0)" } ?? "")\n"
    }
}

// MARK: -

extension JSON {
    /// In this Mac's time, with how far that is from everybody else's.
    static func moment(_ date: Date) -> JSON { .text(date.formatted(Date.ISO8601FormatStyle(timeZoneSeparator: .colon, timeZone: .current))) }
}

extension Recorder {
    func notes(last: Date?, isFilterMissing: Bool = false) -> [String] {
        guard self == .stopped else {
            return isFilterMissing ? ["Ice’s filter isn’t running, so Ice misses connections and can’t block them. The window of Ice says what to do."] : []
        }
        return ["Ice isn’t running, so nothing is seen now." + (last.map { " The last thing it saw was at \(PlainWords.moment($0))." } ?? "")]
    }
}

extension NetworkFlow {
    /// What became of it, in one word: the tables cut a longer one. “Switched” is from HTTP/3 to HTTP/2.
    public var stateWord: String {
        switch state {
        case .active: "open"
        case .closed: "closed"
        case .blocked: isSwitchedToHTTP2 ? "switched" : "blocked"
        }
    }
}

private extension NetworkFlow {
    /// Nothing is only said when macOS counted.
    func words(for bytes: UInt64) -> String {
        guard isUncounted == true else { return PlainWords.bytes(bytes) }
        return bytes == 0 ? "not counted" : "at least \(PlainWords.bytes(bytes))"
    }

    /// In seconds, as exact as anybody needs.
    var length: Double { (max(0, endOrLastActivity.timeIntervalSince(startedAt)) * 10).rounded() / 10 }
}

private extension [String] {
    /// The same words once, where they were first.
    func uniqued() -> [String] {
        var seen: Set<String> = []
        return filter { seen.insert($0).inserted }
    }
}
