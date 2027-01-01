import Foundation

/// One connection from start to finish: the stops along its line, and the same thing as a sentence.
///
/// Only what was seen is told. A time that wasn't recorded is left out rather than guessed.
public struct FlowStory: Hashable, Sendable {
    public enum StopKind: String, Hashable, Sendable, CaseIterable {
        case started, lookedUp, connected, secured, talked, ended
    }

    public enum Tone: Hashable, Sendable { case plain, attention, danger }

    public struct Fact: Identifiable, Hashable, Sendable {
        public var id: String { label }
        public let label: String
        public let value: String
        /// Paths, hashes and commands, set in a fixed-width face.
        public let isCode: Bool

        public init(_ label: String, _ value: String, code: Bool = false) {
            self.label = label
            self.value = value
            self.isCode = code
        }
    }

    public struct Stop: Identifiable, Hashable, Sendable {
        public var id: StopKind { kind }
        public let kind: StopKind
        /// One or two words, under the line.
        public let label: String
        /// "17:01:02" on the first stop, "+14 ms" on the others. Nil when it wasn't recorded.
        public let time: String?
        public let headline: String
        public let facts: [Fact]
        public let details: [Fact]
        public let flags: [AnomalyFlag]
        public let tone: Tone
    }

    public struct Phrase: Hashable, Sendable {
        public let text: String
        public let stop: StopKind?

        public init(text: String, stop: StopKind?) {
            self.text = text
            self.stop = stop
        }
    }

    public let flowID: UUID
    public let app: AppParty
    public let site: SiteParty
    public let host: String
    public let stops: [Stop]
    public let sentence: [Phrase]
    public let flags: [AnomalyFlag]

    public var plainSentence: String { sentence.map(\.text).joined() }

    public func stop(_ kind: StopKind) -> Stop? { stops.first { $0.kind == kind } }

    /// The stop a warning belongs to.
    public func stop(for flag: AnomalyFlag) -> StopKind {
        let wanted = Self.home(of: flag.kind)
        return stops.contains { $0.kind == wanted } ? wanted : .connected
    }

    static let sawLabel = "What Ice saw"

    static func home(of kind: AnomalyKind) -> StopKind {
        switch kind {
        case .unsignedBinary, .adHocSigned, .binaryTampered, .suspiciousExecutionPath, .quarantinedBinary,
             .freshlyDroppedBinary, .runtimeInjection: .started
        case .encryptedDNSBypass, .dnsTunneling, .suspiciousDGA, .cnameCloaking: .lookedUp
        case .suspiciousJA4, .suspiciousCertificate, .cleartextHTTP: .secured
        case .highUploadRatio, .sensitiveDataLeak, .beaconing: .talked
        case .rawIPWithoutDNS, .firstTimeDomain, .unusualPort, .knownTracker, .knownMalicious, .vpnBypassLeak: .connected
        case .firewallRuleMatch: .ended
        }
    }

    // MARK: - Building

    /// `seesLookups` is false while Ice only knows which connections are open. Then a missing lookup means nothing.
    public init(flow: NetworkFlow, lookup: NetworkFlow? = nil, seesLookups: Bool = true, now: Date = Date()) {
        var flow = flow
        if !seesLookups { flow.anomalies.removeAll { $0.kind == .rawIPWithoutDNS } }
        let builder = Builder(flow: flow, lookup: lookup, seesLookups: seesLookups, now: now)
        flowID = flow.id
        app = builder.app
        site = SiteParty.of(flow)
        host = builder.host
        flags = flow.anomalies.sorted { PlainWords.weight($0) > PlainWords.weight($1) }
        stops = builder.stops()
        sentence = builder.sentence()
    }

    private struct Builder {
        let flow: NetworkFlow
        let lookup: NetworkFlow?
        let seesLookups: Bool
        let now: Date
        let app: AppParty
        let start: Date
        let host: String
        /// The lookup happened for this connection, rather than its answer being reused from earlier.
        let isFreshLookup: Bool

        init(flow: NetworkFlow, lookup: NetworkFlow?, seesLookups: Bool, now: Date) {
            self.flow = flow
            self.lookup = lookup
            self.seesLookups = seesLookups
            self.now = now
            app = AppParty.of(flow.process)
            isFreshLookup = lookup.map { flow.startedAt.timeIntervalSince($0.startedAt) < 2 } ?? false
            start = isFreshLookup ? min(flow.startedAt, lookup?.startedAt ?? flow.startedAt) : flow.startedAt
            host = PlainWords.host(flow.displayDestination)
        }

        var isBlocked: Bool { flow.state == .blocked }
        var isInbound: Bool { flow.direction == .inbound }
        var isSilent: Bool { flow.totalBytes == 0 && flow.httpExchanges.isEmpty }
        var isUncounted: Bool { flow.isUncounted == true }
        /// Nothing shows that it got there. macOS doesn't tell Ice whether a connection came about, only what moved on it.
        var isAttempt: Bool { !isInbound && !flow.isLookup && (isBlocked || isSilent && !isUncounted && flow.tlsInfo == nil) }
        var hasName: Bool { !AnomalyDetector.isIPLiteral(flow.displayDestination) && !flow.displayDestination.isEmpty }
        var isHere: Bool { ["127.0.0.1", "::1"].contains(flow.remoteHost) }
        var network: String { PlainWords.organization(flow.ipIntelligence?.organization ?? "External Network") }

        enum Privacy { case encrypted, open, unknown }
        var privacy: Privacy {
            if flow.tlsInfo != nil || flow.isDeepInspected { return .encrypted }
            if flow.anomalies.contains(where: { $0.kind == .cleartextHTTP }) || flow.httpExchanges.contains(where: { !$0.isDecrypted }) { return .open }
            if [443, 22, 993, 853, 5223].contains(flow.remotePort), !isSilent { return .encrypted }
            return .unknown
        }

        /// The program that started this one, skipping launchd, which starts everything.
        var parent: String? {
            let own = Set([flow.process.name, app.name].map { $0.lowercased() })
            return flow.process.ancestry.reversed().first {
                $0.pid > 1 && $0.name != "launchd" && !own.contains($0.name.lowercased())
            }.map { AppParty.tidy($0.name) }
        }

        func offset(_ date: Date) -> String { "+\(PlainWords.shortDuration(max(0, date.timeIntervalSince(start))))" }

        func stop(_ kind: StopKind, _ label: String, time: String?, _ headline: String, _ facts: [Fact?], _ details: [Fact?] = [], tone: Tone = .plain) -> Stop {
            let shown: Set<StopKind> = Set(kinds)
            let flags = flow.anomalies.filter { flag in
                let home = FlowStory.home(of: flag.kind)
                return (shown.contains(home) ? home : .connected) == kind
            }
            let worst = flags.filter { PlainWords.isWorthALook($0, in: flow) }.map(\.severity).max() ?? .info
            let flagTone: Tone = worst == .critical ? .danger : worst == .warning ? .attention : .plain
            return Stop(
                kind: kind, label: label, time: time, headline: headline,
                facts: facts.compactMap { $0 },
                // The warning says it plainly. The exact finding is here for whoever wants to check it.
                details: details.compactMap { $0 } + (flags.isEmpty ? [] : [Fact(FlowStory.sawLabel, flags.map(\.detail).joined(separator: "\n"))]),
                flags: flags, tone: tone == .plain ? flagTone : tone
            )
        }

        var kinds: [StopKind] {
            if flow.isLookup { return [.started, .connected, .lookedUp, .ended] }
            var kinds: [StopKind] = [.started]
            if !isInbound, hasLookupStop { kinds.append(.lookedUp) }
            kinds.append(.connected)
            if privacy != .unknown, !isBlocked || flow.tlsInfo != nil { kinds.append(.secured) }
            if !isBlocked { kinds.append(.talked) }
            kinds.append(.ended)
            return kinds
        }

        var hasLookupStop: Bool { lookup != nil || flow.dnsCnameChain?.isEmpty == false }

        func stops() -> [Stop] {
            var list = kinds.map(make)
            // Someone else started an incoming connection, so arriving comes first.
            if isInbound, let first = list.first, let second = list.dropFirst().first, second.kind == .connected {
                list.replaceSubrange(0...1, with: [second, first])
            }
            return list
        }

        func make(_ kind: StopKind) -> Stop {
            switch kind {
            case .started: started()
            case .lookedUp: lookedUp()
            case .connected: connected()
            case .secured: secured()
            case .talked: talked()
            case .ended: ended()
            }
        }

        // MARK: Stops

        func started() -> Stop {
            let process = flow.process
            let chain = process.ancestry.filter { $0.pid > 1 }.map { AppParty.tidy($0.name) }
            let maker: String = switch process.codeSigning.status {
            case .apple: "Apple"
            case .developerID: process.codeSigning.teamID.map { "A verified developer (team \($0))" } ?? "A verified developer"
            case .adHoc: "No verified developer"
            case .unsigned: "Unknown, it isn’t signed"
            case .unknown: "Not checked"
            }
            let integrity: Fact? = if process.runtimeCodeSigningValid == false {
                Fact("While running", "The code in memory no longer matches its signature")
            } else if process.isDebugged == true {
                Fact("While running", "A debugger is attached")
            } else { nil }
            let command = process.arguments.joined(separator: " ")
            return stop(
                .started, isInbound ? "Answered" : "Started", time: isInbound ? nil : PlainWords.moment(start, now: now),
                isInbound ? "\(app.name) answered" : parent.map { "\($0) started \(app.name)" } ?? app.name,
                [
                    chain.isEmpty ? nil : Fact("Started by", chain.reversed().joined(separator: ", started by ")),
                    process.arguments.count > 1 ? Fact("Command", String(command.prefix(600)), code: true) : nil,
                    Fact("Made by", maker),
                    process.launchPersistence.map { Fact("Starts by itself", $0) },
                    process.quarantineInfo.map { Fact("Downloaded", $0) },
                    process.injectedLibraries.flatMap { $0.isEmpty ? nil : Fact("Loads extra code", $0.joined(separator: ", "), code: true) },
                    integrity,
                    Fact("Location", process.executablePath, code: true)
                ],
                [
                    Fact("Process ID", String(process.pid)),
                    process.name == app.name ? nil : Fact("Process name", process.name),
                    process.bundleIdentifier.map { Fact("Bundle ID", $0, code: true) },
                    process.codeSigning.signingIdentifier.map { Fact("Signing ID", $0, code: true) },
                    process.binaryModifiedAt.map { Fact("File changed", $0.formatted(date: .abbreviated, time: .shortened)) },
                    process.binarySHA256.map { Fact("SHA-256", $0, code: true) },
                    process.codeSigning.cdHash.map { Fact("CDHash", $0, code: true) }
                ]
            )
        }

        func lookedUp() -> Stop {
            let source = flow.isLookup ? flow : lookup
            let info = source?.dnsInfo
            let addresses = (info?.answers ?? []).filter { $0.type == "A" || $0.type == "AAAA" }.map(\.value)
            let asker = lookup.map { AppParty.of($0.process) }
            let name = PlainWords.host(info?.queryName ?? (hasName ? host : "a name"))
            let chain = flow.dnsCnameChain ?? (info?.answers ?? []).filter { $0.type == "CNAME" }.map(\.value)
            let took = source.map { $0.lastActivityAt.timeIntervalSince($0.startedAt) } ?? 0
            let headline: String = if let first = addresses.first {
                addresses.count > 1 ? "\(name) is at \(addresses.count) addresses" : "\(name) is at \(first)"
            } else if info != nil {
                "Asked where \(name) is"
            } else {
                "\(name) goes by another name"
            }
            let time: String? = if let source, flow.isLookup || isFreshLookup {
                offset(source.lastActivityAt)
            } else {
                source.map { "\(PlainWords.shortDuration(flow.startedAt.timeIntervalSince($0.startedAt))) earlier" }
            }
            return stop(
                .lookedUp, !flow.isLookup ? "Looked up" : addresses.isEmpty ? "No answer" : "Answered", time: addresses.isEmpty && flow.isLookup ? nil : time, headline,
                [
                    asker.flatMap { $0.id == app.id ? nil : Fact("Asked by", "\($0.name), for \(app.name)") },
                    source.map { Fact("Asked", "\($0.remoteHost)\($0.ipIntelligence.map { ", \(PlainWords.organization($0.organization))" } ?? "")") },
                    addresses.isEmpty ? nil : Fact("Answer", addresses.prefix(4).joined(separator: ", ") + (addresses.count > 4 ? " and \(addresses.count - 4) more" : "")),
                    chain.isEmpty ? nil : Fact("Really goes to", chain.joined(separator: ", then "), code: true),
                    took > 0.0005 && !addresses.isEmpty ? Fact("Took", PlainWords.duration(took)) : nil
                ],
                [
                    info.map { Fact("Record type", $0.queryType) },
                    info?.answers.first.map { Fact("Good for", PlainWords.duration(Double($0.ttl))) }
                ]
            )
        }

        func connected() -> Stop {
            let port = PlainWords.portName(flow.remotePort, flow.transportProtocol)
            let place = PlainWords.country(flow.ipIntelligence?.countryCode)
            let who = network
            let headline: String = if isInbound {
                "\(flow.remoteHost) reached this Mac"
            } else if isAttempt {
                isHere ? "Tried to reach port \(flow.remotePort) on this Mac" : "Tried to reach \(host)"
            } else if who == "an unknown network" {
                "Reached \(host)"
            } else if isHere {
                "Reached port \(flow.remotePort) on this Mac"
            } else if hasName {
                "Reached \(host) \(PlainWords.placed(who))"
            } else {
                "Reached an address \(PlainWords.placed(who))"
            }
            return stop(
                .connected, isInbound ? "Arrived" : flow.isLookup ? "Asked" : isAttempt ? "Tried" : "Connected",
                time: isInbound ? PlainWords.moment(start, now: now) : flow.startedAt > start ? offset(flow.startedAt) : nil, headline,
                [
                    Fact("Address", "\(flow.remoteHost), port \(flow.remotePort)\(port.map { " (\($0))" } ?? "")"),
                    Fact("Network", who.prefix(1).uppercased() + who.dropFirst() + (flow.ipIntelligence?.asn.map { ", \($0)" } ?? "")),
                    place.map { Fact("Registered in", $0) },
                    flow.interfaceName.map { Fact("Through", flow.isVPNInterface == true ? "Your VPN (\($0))" : $0) }
                ],
                [
                    Fact("Protocol", flow.transportProtocol.label),
                    flow.localHost.isEmpty || flow.localHost == "0.0.0.0" || flow.localPort == 0 ? nil : Fact("From", "\(flow.localHost), port \(flow.localPort)")
                ]
            )
        }

        func secured() -> Stop {
            let seen = flow.activity?.securedAt.map { offset(flow.startedAt.addingTimeInterval($0)) }
            guard privacy == .encrypted else {
                return stop(.secured, "Not encrypted", time: seen, "Nothing protects this connection", [
                    Fact("Means", "Networks on the way can read what is sent")
                ], tone: .attention)
            }
            let tls = flow.tlsInfo
            let cert = tls?.upstreamCert
            let version = tls.map { $0.tlsVersion == "TLS" ? "TLS" : $0.tlsVersion }
            let match = tls?.ja4Fingerprint.flatMap { JA4FingerprintCatalog.classify(ja4: $0) }
            return stop(
                .secured, "Secured", time: seen,
                version.map { "Encrypted with \($0)" } ?? "Encrypted",
                [
                    tls == nil && !flow.isDeepInspected ? Fact("Known from", "The port. Ice didn’t see the handshake") : nil,
                    tls?.sni.map { Fact("Asked for", $0) },
                    (tls?.alpnProtocols).flatMap { $0.isEmpty ? nil : Fact("Speaks", $0.map(PlainWords.language).joined(separator: " or ")) },
                    match.map { Fact("Connects like", $0.label) },
                    cert.map { Fact("Certificate", "\($0.subjectCommonName ?? "Unnamed"), from \($0.issuerCommonName ?? "an unknown issuer")") },
                    cert?.ageDays.map { Fact("Issued", "\(PlainWords.count($0, "day")) ago") }
                ],
                [
                    tls?.ja4Fingerprint.map { Fact("JA4", $0, code: true) },
                    tls.map { Fact("Ciphers offered", String($0.cipherSuiteCount)) },
                    cert.map { Fact("Certificate SHA-256", $0.sha256Fingerprint, code: true) }
                ]
            )
        }

        func talked() -> Stop {
            stop(
                .talked, isSilent && !isUncounted ? "Silent" : "Talked", time: nil,
                isSilent ? silence : exchanged.prefix(1).uppercased() + exchanged.dropFirst(), []
            )
        }

        func ended() -> Stop {
            let length = flow.endOrLastActivity.timeIntervalSince(start)
            if flow.isSwitchedToHTTP2 {
                return stop(.ended, "Switched", time: offset(flow.endOrLastActivity), "Ice switched this to HTTP/2", [
                    Fact("Because", "Ice can’t read HTTP/3, and you chose to read this")
                ])
            }
            if isBlocked {
                return stop(.ended, "Blocked", time: offset(flow.endOrLastActivity), "Ice blocked this", [
                    flow.blockedByRuleName.map { Fact("Because of", $0) },
                    Fact("Got through", isSilent ? "Nothing" : PlainWords.bytes(flow.totalBytes))
                ], tone: .danger)
            }
            if flow.state == .active {
                let open = now.timeIntervalSince(start)
                let quiet = now.timeIntervalSince(flow.lastActivityAt)
                return stop(.ended, "Open", time: "+\(PlainWords.shortDuration(open))", "Still open after \(PlainWords.duration(open))", [
                    quiet > 10 ? Fact("Last heard from", "\(PlainWords.duration(quiet)) ago") : nil
                ])
            }
            return stop(.ended, "Closed", time: offset(flow.endOrLastActivity), "Closed after \(PlainWords.duration(length))", [
                Fact("At", PlainWords.moment(flow.endOrLastActivity, now: now)),
                isSilent ? nil : Fact("In total", (isUncounted ? "At least " : "") + PlainWords.bytes(flow.totalBytes))
            ])
        }

        // MARK: Sentence

        var silence: String { isUncounted ? "macOS didn’t say how much was sent or received" : "Nothing was sent or received" }

        var exchanged: String {
            if isUncounted {
                return switch (flow.bytesOut, flow.bytesIn) {
                case (let out, 0): "sent at least \(PlainWords.bytes(out)), and macOS didn’t say how much came back"
                case (0, let received): "received at least \(PlainWords.bytes(received))"
                case (let out, let received): "sent at least \(PlainWords.bytes(out)) and got at least \(PlainWords.bytes(received)) back"
                }
            }
            return switch (flow.bytesOut, flow.bytesIn) {
            case (0, 0): "sent nothing"
            case (let out, 0): "sent \(PlainWords.bytes(out)) and got nothing back"
            case (0, let received): "received \(PlainWords.bytes(received))"
            case (let out, let received): "sent \(PlainWords.bytes(out)) and got \(PlainWords.bytes(received)) back"
            }
        }

        func sentence() -> [Phrase] {
            var out: [Phrase] = []
            func say(_ text: String, _ stop: StopKind? = nil) { out.append(Phrase(text: text, stop: stop)) }

            if isInbound {
                say(flow.remoteHost, .connected)
                say(network == "an unknown network" ? " reached " : ", on \(network), reached ")
                say(app.name, .started)
                say(" on this Mac")
            } else {
                say(parent.map { "\($0) started \(app.name)" } ?? app.name, .started)
                let joiner = parent == nil ? " " : ", which "
                if flow.isLookup {
                    say("\(joiner)asked ")
                    say(PlainWords.portName(flow.remotePort, flow.transportProtocol) == "Bonjour" ? "nearby devices" : flow.remoteHost, .connected)
                    if let name = flow.dnsInfo?.queryName ?? (hasName ? host : nil), !name.isEmpty {
                        say(" where ")
                        say(PlainWords.host(name), .lookedUp)
                        say(" is")
                    } else {
                        say(" to ")
                        say("look up a name", .lookedUp)
                    }
                } else if isBlocked {
                    say("\(joiner)tried to reach ")
                    say(host, .connected)
                } else {
                    let reached = isAttempt ? "tried to reach" : "reached"
                    say(joiner)
                    if hasLookupStop {
                        say("looked up \(host)", .lookedUp)
                        say(" and ")
                        say(network == "an unknown network" ? "\(reached) it" : "\(reached) it \(PlainWords.placed(network))", .connected)
                    } else if isHere {
                        say("\(reached) port \(flow.remotePort) on this Mac", .connected)
                    } else if hasName {
                        say("\(reached) \(host)\(network == "an unknown network" ? "" : " \(PlainWords.placed(network))")", .connected)
                    } else {
                        say("\(seesLookups && !isAttempt ? "went straight to" : reached) \(flow.remoteHost)", .connected)
                        if network != "an unknown network" { say(", an address \(PlainWords.placed(network))") }
                    }
                }
            }

            if flow.isLookup, !isBlocked, !isInbound {
                let answers = (flow.dnsInfo?.answers ?? []).filter { $0.type == "A" || $0.type == "AAAA" }.map(\.value)
                let took = PlainWords.duration(flow.endOrLastActivity.timeIntervalSince(flow.startedAt))
                say(". ")
                if let first = answers.first {
                    say(answers.count == 1 ? "The answer was \(first)" : "The answer was \(answers.count) addresses", .lookedUp)
                    say(", ")
                    say("after \(took)", .ended)
                } else {
                    say("No address came back", .lookedUp)
                }
                say(".")
                return out
            }
            if isBlocked {
                say(". ")
                say(flow.isSwitchedToHTTP2 ? "Ice switched it to HTTP/2" : "Ice blocked it", .ended)
                say(flow.isSwitchedToHTTP2 ? ", which it can read." : isSilent ? " before anything was sent." : ".")
                return out
            }
            if isSilent {
                say(". ")
                say(silence, .talked)
            } else {
                switch privacy {
                case .encrypted:
                    say(". Over ")
                    say("an encrypted connection", .secured)
                    say(" it ")
                case .open:
                    say(". ")
                    say("Without encryption", .secured)
                    say(", it ")
                case .unknown:
                    say(". It ")
                }
                say(exchanged, .talked)
            }
            if flow.state == .active {
                say(", and ")
                say("it’s still open", .ended)
            } else {
                say(isSilent ? ", and it " : ", then it ")
                say("closed after \(PlainWords.duration(flow.endOrLastActivity.timeIntervalSince(start)))", .ended)
            }
            say(".")
            return out
        }
    }
}
