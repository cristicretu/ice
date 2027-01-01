import Foundation
import IceKit

// Asks Ice's record questions: for people in Terminal, for scripts, and for agents, which can also speak to it through `ice-cli mcp`.

/// Something that isn't there, unlike a command that can't be understood.
struct Failure: LocalizedError {
    let words: String
    var errorDescription: String? { words }
}

struct Command {
    /// An option, what comes after it, and what it does. Without a value it stands alone.
    typealias Option = (name: String, value: String?, meaning: String)

    let name: String
    /// What may come without an option, and whether it has to.
    var words: (names: [String], needed: Int) = ([], 0)
    let summary: String
    var options: [Option] = []
    let run: (CommandLineOptions, _ record: String) async throws -> Void

    var usage: String { "ice-cli \(name)\(words.names.enumerated().map { $0 < words.needed ? " \($1)" : " [\($1)]" }.joined())" }
    var allOptions: [Option] { options + (name == "mcp" ? [] : [("json", nil, "Answer in JSON.")]) + (name == "who" || name == "asn" ? [] : [("db", "FILE", "Another record than the one of this Mac’s Ice.")]) }

    var help: String {
        let options = allOptions.map { ("--\($0.name)\($0.value.map { " \($0)" } ?? "")", $0.meaning) }, width = options.map(\.0.count).max() ?? 0
        return "\(usage)\(allOptions.isEmpty ? "" : " [options]")\n\n\(summary)\n\n"
            + options.map { "  \($0)\(String(repeating: " ", count: width - $0.count))  \($1)\n" }.joined()
    }
}

let time: [Command.Option] = [
    ("since", "TIME", "How far back: 15m, 24h, 7d or 2w. Or a moment: 2026-12-30T14:05. Usually 24h."),
    ("until", "TIME", "The end, if not now."),
    ("app", "NAME", "Only this program: its name, bundle ID or path."),
    ("site", "NAME", "Only what went to this site, such as github.com."),
    ("search", "WORDS", "Words that all have to be in the names.")
]
let since: Command.Option = ("since", "TIME", "How far back: 15m, 24h or 7d. Usually 24h.")
let contents: Command.Option = ("contents", nil, "Also what was said on them, in the JSON. Bodies are Base64, and nothing is hidden.")
func limit(_ usual: Int) -> Command.Option { ("limit", "NUMBER", "How many lines at most. Usually \(usual).") }

func say(_ answer: any Answer, _ options: CommandLineOptions) {
    print(options.has("json") ? answer.json.page : answer.text, terminator: options.has("json") ? "\n" : "")
}

/// Ice's own. Terminal starts a link to this file, and the app is around the file itself.
let version = (Bundle.main.executableURL?.resolvingSymlinksInPath().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent())
    .flatMap(Bundle.init(url:))?.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev"

let questions: [Command] = [
    Command(name: "status", summary: "Whether Ice is running, how far back its record goes, and what there is to look at.") { options, record in
        say(try await RecordReader(path: record, version: version).status(), options)
    },
    Command(
        name: "summary", summary: "Who talked to whom. One line per app, with --app one per site it went to, with --site one per app that went there.",
        options: time + [
            ("show", "WHAT", "all, to-look-at, new or blocked."), ("order", "HOW", "total, sent or received."), limit(30)
        ]
    ) { options, record in
        say(try await RecordReader(path: record).overview(try options.question(show: Question.Show.allCases, order: [.total, .sent, .received])), options)
    },
    Command(
        name: "connections", summary: "Single connections, newest first. Ice keeps them for about a day.",
        options: time + [
            ("show", "WHAT", "all, to-look-at or blocked."), ("order", "HOW", "newest, total, sent or received."),
            ("lookups", nil, "Also list the name lookups (DNS)."), limit(30)
        ]
    ) { options, record in
        say(try await RecordReader(path: record).connections(try options.question(show: [.all, .toLookAt, .blocked], order: [.newest, .total, .sent, .received])), options)
    },
    Command(
        name: "connection", words: (["ID"], 1), summary: "One connection from start to finish. The ID is in the other answers.",
        options: [("contents", nil, "Also what was said on it, if Ice read along. Known kinds of secrets are hidden."), ("request", "NUMBER", "With --contents: this request in full.")]
    ) { options, record in
        guard !options.has("request") || options.has("contents") else { throw CommandLineOptions.Mistake("--request needs --contents.") }
        let reader = RecordReader(path: record, showsContents: options.has("contents"))
        say(try await reader.connection(options.words[0], request: options.has("request") ? try options.whole("request", or: 1) : nil), options)
    },
    Command(name: "who", words: (["ADDRESS"], 1), summary: "Who runs an IP address. Nobody is asked, the list is on this Mac.") { options, _ in
        say(try AddressOwner(of: options.words[0]), options)
    },
    Command(
        name: "mcp", summary: """
        Lets an AI agent ask the same questions, through the Model Context Protocol. The agent starts this itself:

          claude mcp add --scope user ice -- ice-cli mcp
          codex mcp add ice -- ice-cli mcp

        It can only read. What the agent reads goes to whoever runs its model.
        """,
        options: [("contents", nil, "Lets it also read what was said on connections, if Ice read along. Known kinds of secrets are hidden.")]
    ) { options, record in
        await serve(RecordReader(path: record, showsContents: options.has("contents"), version: version))
    }
]

let records: [Command] = [
    Command(name: "flows", summary: "Raw connections that began in some time.", options: [since, ("search", "WORDS", "Beginnings of words to look for."), limit(50), contents], run: Records.flows),
    Command(name: "top", summary: "Programs by how much they moved.", options: [since, limit(15)], run: Records.top),
    Command(name: "alerts", summary: "Raw connections with a warning of any kind.", options: [since, ("critical", nil, "Only critical ones."), limit(50), contents], run: Records.alerts),
    Command(name: "rollups", summary: "Totals for each hour, app and place.", options: [("days", "NUMBER", "How far back, up to 90. Usually 7."), limit(50)], run: Records.rollups),
    Command(
        name: "snapshot", words: (["save|list|delete", "NAME"], 1), summary: "Remembers which programs and places are known now, to compare with later.",
        options: [since], run: Records.snapshot
    ),
    Command(
        name: "diff", words: (["NAME"], 0), summary: "What is different since a snapshot, or in the last minutes compared to before.",
        options: [("since", "TIME", "Compare from then on with what was before."), ("baseline", "TIME", "How much before that. Usually 24h.")], run: Records.diff
    ),
    Command(name: "pins", summary: "Programs whose file is watched for changes.", run: Records.pins),
    Command(name: "pin", words: (["FILE"], 1), summary: "Watches the file of a program for changes.", run: Records.pin),
    Command(name: "unpin", words: (["FILE"], 1), summary: "Stops watching it.", run: Records.unpin),
    Command(name: "asn", words: (["ADDRESS"], 1), summary: "The raw entry behind who.") { options, _ in try Records.asn(options) }
]

let commands = questions + records

@MainActor func overview() -> String {
    func list(_ commands: [Command]) -> String {
        commands.map { command in
            let usage = command.usage.dropFirst("ice-cli ".count)
            return "  \(usage)\(String(repeating: " ", count: max(1, 34 - usage.count)))\(command.summary.prefix { $0 != "." && $0 != ":" })\n"
        }.joined()
    }
    return """
    Asks what Ice recorded on this Mac.

    Questions
    \(list(questions))
    Records
    \(list(records))
    ice-cli help COMMAND says more about one. All of them take --json, and only snapshot, pin and unpin change anything.
    It ends with 1 when there is no answer, and with 2 when the question can’t be understood.

    """
}

func complain(_ error: any Error, after command: Command? = nil) -> Never {
    let isMistake = error is CommandLineOptions.Mistake || (error as? QuestionError)?.isUnclear == true
    FileHandle.standardError.write(Data((error.localizedDescription.visible + (isMistake ? "\nTry: ice-cli help\(command.map { " \($0.name)" } ?? "")" : "") + "\n").utf8))
    exit(isMistake ? 2 : 1)
}

var arguments = Array(CommandLine.arguments.dropFirst())
let wantsHelp = arguments.isEmpty || arguments.first == "help" || arguments.contains("--help") || arguments.contains("-h")
if arguments.first == "help" { arguments.removeFirst() }
let name = arguments.first { !$0.hasPrefix("-") }
if arguments.first == "--version" {
    print(version)
    exit(0)
}
guard let name else {
    if !wantsHelp { complain(CommandLineOptions.Mistake("What is the question?")) }
    print(overview(), terminator: "")
    exit(0)
}
guard let command = commands.first(where: { $0.name == name }) else { complain(CommandLineOptions.Mistake("There is no command “\(name)”.")) }
if wantsHelp {
    print(command.help, terminator: "")
    exit(0)
}
do {
    let options = try CommandLineOptions(
        Array(arguments.dropFirst()), values: Set(command.allOptions.filter { $0.value != nil }.map(\.name)), switches: Set(command.allOptions.filter { $0.value == nil }.map(\.name)),
        words: command.words.needed...command.words.names.count, called: command.words.names.first ?? ""
    )
    try await command.run(options, options["db"] ?? IceSharedContainer.databaseURL.path)
} catch {
    complain(error, after: command)
}
