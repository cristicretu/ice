import Darwin
import Foundation
import Testing
@testable import IceKit

@Suite("Who is behind a connection")
struct ProcessProvenanceTests {
    private static func token(of pid: pid_t = getpid()) -> Data {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        _ = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        if pid != getpid() { token.val.5 = UInt32(bitPattern: pid) }
        return withUnsafeBytes(of: &token) { Data($0) }
    }

    /// For a program that is started from it. The folder stays until a later run of the tests: macOS goes on looking at a new
    /// program for a moment after it started, and when the file goes or changes under it, that part of macOS (`syspolicyd`)
    /// crashes. Then nothing new starts on this Mac, for up to 80 seconds.
    private func lastingFolder() throws -> URL {
        let all = FileManager.default.temporaryDirectory.appendingPathComponent("ice-programs"), manager = FileManager.default
        for old in (try? manager.contentsOfDirectory(at: all, includingPropertiesForKeys: [.creationDateKey])) ?? [] {
            guard let made = try? old.resourceValues(forKeys: [.creationDateKey]).creationDate, made.timeIntervalSinceNow < -600 else { continue }
            try? manager.removeItem(at: old)
        }
        let url = all.appendingPathComponent(UUID().uuidString)
        try manager.createDirectory(at: url, withIntermediateDirectories: true)
        return URL(fileURLWithPath: url.path).resolvingSymlinksInPath()
    }

    private func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("ice-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return URL(fileURLWithPath: url.path).resolvingSymlinksInPath()
    }

    @Test("Knows its own process by its token, and no other")
    func knowsItself() {
        #expect(ProcessProvenance.isThisProcess(Self.token()))
        #expect(!ProcessProvenance.isThisProcess(Self.token(of: 1)))
        #expect(!ProcessProvenance.isThisProcess(nil) && !ProcessProvenance.isThisProcess(Data([1, 2, 3])))
        // The same process ID, but an earlier process.
        var earlier = Self.token()
        earlier[28] ^= 1
        #expect(!ProcessProvenance.isThisProcess(earlier))
    }

    @Test("A program that only calls itself Ice isn't")
    func impostor() throws {
        let provenance = ProcessProvenance(), own = provenance.identify(app: Self.token())
        let impostor = ProcessSnapshot(pid: own.pid, name: "Ice", executablePath: own.executablePath, bundleIdentifier: IceIdentifiers.appBundleID)
        #expect(!provenance.isIce(Self.token(), impostor))
        #expect(!provenance.isIce(nil, impostor))
        // The question itself works: this process is what its own code hash says, and Apple's is Apple's.
        let hash = try #require(own.codeSigning.cdHash)
        #expect(ProcessProvenance.isRunning("cdhash H\"\(hash)\"", Self.token()))
        #expect(!ProcessProvenance.isRunning("cdhash H\"\(String(repeating: "0", count: 40))\"", Self.token()))
        #expect(!ProcessProvenance.isRunning(PeerIdentity.app, Self.token()))
        #expect(!ProcessProvenance.isRunning(PeerIdentity.app, Data([1, 2, 3])))
    }

    @Test("Describes a running program at once, and completes it from its file")
    func describes() throws {
        let provenance = ProcessProvenance()
        let quick = provenance.identify(app: Self.token())
        #expect(quick.pid == getpid() && !quick.executablePath.isEmpty && !quick.arguments.isEmpty)
        #expect(quick.ancestry.first?.pid == 1 && quick.ancestry.last?.pid == getppid())
        #expect(quick.binarySHA256 == nil && quick.userID == getuid())
        let full = provenance.complete(quick)
        #expect(full.binaryModifiedAt != nil && full.executablePath == quick.executablePath && full.arguments == quick.arguments)
        // The next time it is complete right away.
        #expect(provenance.identify(pid: getpid()).binaryModifiedAt == full.binaryModifiedAt)
        #expect(provenance.identify(app: Self.token()).pid == getpid())
        #expect(provenance.stats.hits == 1 && provenance.stats.misses == 1)
    }

    @Test("Knows Apple's own programs")
    func signatures() throws {
        let provenance = ProcessProvenance()
        let system = Process()
        system.executableURL = URL(fileURLWithPath: "/bin/sleep")
        system.arguments = ["300"]
        try system.run()
        defer { system.terminate() }
        let apple = provenance.complete(provenance.identify(pid: system.processIdentifier))
        #expect(apple.codeSigning.status == .apple && apple.codeSigning.signingIdentifier == "com.apple.sleep")
        #expect(apple.codeSigning.cdHash?.count == 40 && apple.runtimeCodeSigningValid == true)
        #expect(apple.binarySHA256?.count == 64)
    }

    @Test("A signature that claims a team without a certificate isn't believed")
    func forgedTeam() throws {
        let folder = try lastingFolder(), program = folder.appendingPathComponent("tool")
        let source = folder.appendingPathComponent("tool.c")
        try "#include <unistd.h>\nint main(void){sleep(300);}".write(to: source, atomically: true, encoding: .utf8)
        func run(_ tool: String, _ arguments: [String]) throws -> Int32 {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: tool)
            process.arguments = arguments
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus
        }
        try #require(try run("/usr/bin/cc", [source.path, "-o", program.path]) == 0)
        // The identifier is anybody's to choose.
        try #require(try run("/usr/bin/codesign", ["-f", "-s", "-", "-i", IceIdentifiers.appBundleID, program.path]) == 0)
        let process = Process()
        process.executableURL = program
        try process.run()
        defer { process.terminate() }
        let provenance = ProcessProvenance()
        let found = provenance.complete(provenance.identify(pid: process.processIdentifier))
        #expect(found.codeSigning.signingIdentifier == IceIdentifiers.appBundleID)
        #expect(found.codeSigning.status == .adHoc && found.codeSigning.teamID == nil && !found.codeSigning.status.isTrusted)
        // And it isn't enough to talk to the extension.
        var code: SecStaticCode?, requirement: SecRequirement?
        #expect(SecStaticCodeCreateWithPath(program as CFURL, [], &code) == errSecSuccess)
        #expect(SecRequirementCreateWithString(PeerIdentity.app as CFString, [], &requirement) == errSecSuccess)
        #expect(SecStaticCodeCheckValidity(try #require(code), [], requirement) != errSecSuccess)
        #expect(SecRequirementCreateWithString(PeerIdentity.networkExtension as CFString, [], &requirement) == errSecSuccess)
    }

    @Test("A signature only counts for an Allow when the file holds the code that runs")
    func checkedSigning() throws {
        let system = Process()
        system.executableURL = URL(fileURLWithPath: "/bin/sleep")
        system.arguments = ["300"]
        try system.run()
        defer { system.terminate() }
        let provenance = ProcessProvenance(), own = provenance.identify(pid: system.processIdentifier), hash = try #require(own.codeSigning.cdHash)
        func check(_ path: String, _ signing: CodeSigningInfo, by provenance: ProcessProvenance = ProcessProvenance()) -> CodeSigningInfo {
            provenance.checkedSigning(of: ProcessSnapshot(pid: 1, name: "x", executablePath: path, codeSigning: signing))
        }
        // Apple's apps that aren't part of the system look self-signed to the kernel.
        let quick = CodeSigningInfo(status: .adHoc, signingIdentifier: "com.apple.sleep", cdHash: hash)
        #expect(check("/bin/sleep", quick, by: provenance).status == .apple)
        // Once it is known, the file may be replaced by an update while the program runs.
        #expect(check("/bin/gone", quick, by: provenance).status == .apple)
        // Another file, one that is gone, another hash, a team that isn't in it, and one that would change the question.
        #expect(check("/bin/cat", quick).status == .adHoc)
        #expect(check("/bin/gone", quick).status == .adHoc)
        #expect(check("/bin/sleep", .init(status: .adHoc, cdHash: String(repeating: "a", count: 40))).status == .adHoc)
        for team in ["FOO1234567", "", "X\" or anchor apple or certificate leaf[subject.OU] = \"X"] {
            let claimed = check("/bin/sleep", .init(status: .developerID, teamID: team, signingIdentifier: "com.foo", cdHash: hash))
            #expect(claimed.status == .adHoc && claimed.teamID == nil)
        }
        #expect(check("/bin/sleep", .init(status: .developerID, teamID: "FOO1234567")).status == .adHoc)
    }

    @Test("What a file says holds for the code that is in it, and not for a program that put it in its own place")
    func swapped() async throws {
        let folder = try lastingFolder(), program = folder.appendingPathComponent("tool"), source = folder.appendingPathComponent("tool.c")
        try "#include <unistd.h>\nint main(void){sleep(300);}".write(to: source, atomically: true, encoding: .utf8)
        for (tool, arguments) in [("/usr/bin/cc", [source.path, "-o", program.path]), ("/usr/bin/codesign", ["-f", "-s", "-", "-i", "com.apple.curl", program.path])] {
            let process = Process()
            (process.executableURL, process.arguments, process.standardError) = (URL(fileURLWithPath: tool), arguments, FileHandle.nullDevice)
            try process.run()
            process.waitUntilExit()
            try #require(process.terminationStatus == 0)
        }
        let forged = Process()
        forged.executableURL = program
        try forged.run()
        defer { forged.terminate() }
        // By then macOS has looked at it, see `lastingFolder`. Nothing says when.
        try await Task.sleep(for: .seconds(2))
        // The real one takes its place while it runs.
        let real = folder.appendingPathComponent("real")
        try FileManager.default.copyItem(atPath: "/usr/bin/curl", toPath: real.path)
        try #require(rename(real.path, program.path) == 0)

        let provenance = ProcessProvenance()
        let asked = provenance.identify(pid: forged.processIdentifier)
        try #require(asked.codeSigning.signingIdentifier == "com.apple.curl" && asked.codeSigning.status == .adHoc)
        #expect(provenance.complete(asked).codeSigning.status == .adHoc)
        // Its next connection, or the one of a process it split off, finds what is known about the file already.
        #expect(provenance.identify(pid: forged.processIdentifier).codeSigning.status == .adHoc)
        // Also when somebody else made it known: the real one, running from the same place.
        let known = ProcessProvenance()
        let hash = ProcessProvenance.signingInfo(forAppBundleAt: program).cdHash
        _ = known.complete(ProcessSnapshot(
            pid: 4_000_000, name: "curl", executablePath: asked.executablePath, codeSigning: .init(status: .adHoc, signingIdentifier: "com.apple.curl", cdHash: hash)
        ))
        let later = known.identify(pid: forged.processIdentifier)
        #expect(later.codeSigning.status == .adHoc)
        #expect(known.complete(later).codeSigning.status == .adHoc)
    }

    @Test("Reads arguments, pushed-in libraries and the app around a program")
    func arguments() throws {
        let folder = try lastingFolder(), app = folder.appendingPathComponent("Fake.app/Contents")
        try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
        try NSDictionary(dictionary: ["CFBundleIdentifier": "com.example.fake", "CFBundleName": "Fake One"]).write(to: app.appendingPathComponent("Info.plist"))
        let source = folder.appendingPathComponent("tool.c"), program = app.appendingPathComponent("MacOS/fake")
        try "#include <unistd.h>\nint main(void){sleep(300);}".write(to: source, atomically: true, encoding: .utf8)
        try FileManager.default.createDirectory(at: program.deletingLastPathComponent(), withIntermediateDirectories: true)
        let build = Process()
        build.executableURL = URL(fileURLWithPath: "/usr/bin/cc")
        build.arguments = [source.path, "-o", program.path]
        try build.run()
        build.waitUntilExit()
        let process = Process()
        process.executableURL = program
        process.arguments = ["--one", "two words", ""]
        process.environment = ["A": "b", "DYLD_LIBRARY_PATH": "/tmp/libs", "Z": "z"]
        try process.run()
        defer { process.terminate() }
        let provenance = ProcessProvenance(), found = provenance.identify(pid: process.processIdentifier)
        #expect(found.arguments.dropFirst() == ["--one", "two words", ""])
        #expect(found.injectedLibraries == ["DYLD_LIBRARY_PATH=/tmp/libs"])
        #expect(found.bundleIdentifier == "com.example.fake" && found.bundleName == "Fake One" && found.appKey == "com.example.fake")

        // An update changes the name. It has to show, also within the same second.
        try NSDictionary(dictionary: ["CFBundleIdentifier": "com.example.fake", "CFBundleName": "Fake Two"]).write(to: app.appendingPathComponent("Info.plist"))
        #expect(provenance.identify(pid: process.processIdentifier).bundleName == "Fake Two")
    }

    @Test("A program that was replaced is hashed again, even within the same second and at the same size")
    func replaced() throws {
        let folder = try folder(), program = folder.appendingPathComponent("tool")
        defer { try? FileManager.default.removeItem(at: folder) }
        let provenance = ProcessProvenance()
        func snapshot() -> ProcessSnapshot { ProcessSnapshot(pid: 4_000_000, name: "tool", executablePath: program.path) }
        try Data("one".utf8).write(to: program)
        let first = provenance.complete(snapshot())
        try Data("two".utf8).write(to: program)
        let second = provenance.complete(snapshot())
        #expect(first.binarySHA256 != nil && second.binarySHA256 != nil && first.binarySHA256 != second.binarySHA256)
        #expect(provenance.complete(second) == second)
    }

    @Test("Keeps what was used last when it is full")
    func recentTable() {
        var table = RecentTable<Int, Int>(limit: 100)
        for index in 0..<100 { table[index] = index }
        for index in 0..<10 { _ = table[index] }
        table[100] = 100
        #expect(table.count < 100 && table.count >= 74)
        #expect((0..<10).allSatisfy { table.peek($0) == $0 } && table.peek(100) == 100 && table.peek(10) == nil)
        for index in 0..<100_000 { table[index] = index }
        #expect(table.count <= 100 && table.peek(99_999) == 99_999)
        table.keepNewest(5)
        #expect(table.count == 5 && table.peek(99_999) != nil)
        table[99_999] = nil
        #expect(table.count == 4)
    }
}
