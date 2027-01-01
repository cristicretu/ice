import CryptoKit
import Darwin
import Foundation
import Security
import Synchronization

@_silgen_name("csops")
private func csops(_ pid: pid_t, _ operation: UInt32, _ buffer: UnsafeMutableRawPointer?, _ size: Int) -> Int32

@_silgen_name("csops_audittoken")
private func csops_audittoken(
    _ pid: pid_t,
    _ operation: UInt32,
    _ buffer: UnsafeMutableRawPointer?,
    _ size: Int,
    _ token: UnsafeMutablePointer<audit_token_t>?
) -> Int32

/// Finds out which program is behind a connection.
///
/// It takes two steps, because the connection waits for the first one:
///
/// 1. ``identify(app:acting:)`` asks the kernel, which takes well under a millisecond: path, arguments, parents, bundle
///    and what the kernel knows about the running code. That is everything a rule needs. It has to happen while the
///    program still runs.
/// 2. ``complete(_:)`` reads files: the hash of the program, whether its signature is genuine, where it was downloaded
///    from, and whether something starts it at login. The connection doesn't wait for that.
///
/// The kernel's audit token names one process for good, even after its ID is used again, so the first step is kept per
/// token. The second is kept per file, and a file that was replaced is a new file: its inode, size and times say so.
public final class ProcessProvenance: Sendable {
    public static let shared = ProcessProvenance()

    /// Hashing more than this takes too long, and hardly any program is larger.
    static let largestHashed: Int64 = 64 * 1024 * 1024

    private struct Tokens: Hashable {
        let app: Data
        let acting: Data?
    }

    /// Tells one version of a file from the next. Seconds aren't enough: a build or an update can replace a file twice in one.
    struct FileID: Hashable {
        let device: Int32, inode: UInt64, size: Int64
        let modified: Int64, changed: Int64

        init?(_ path: String) {
            var info = stat()
            guard !path.isEmpty, stat(path, &info) == 0 else { return nil }
            device = info.st_dev
            inode = info.st_ino
            size = info.st_size
            modified = Int64(info.st_mtimespec.tv_sec) * 1_000_000_000 + Int64(info.st_mtimespec.tv_nsec)
            changed = Int64(info.st_ctimespec.tv_sec) * 1_000_000_000 + Int64(info.st_ctimespec.tv_nsec)
        }

        var modifiedAt: Date { Date(timeIntervalSince1970: (Double(modified) / 1_000_000_000).rounded(.down)) }
    }

    private struct BundleFacts {
        let file: FileID?
        let identifier: String?
        let name: String?
    }

    private struct FileFacts {
        let file: FileID?
        let signing: CodeSigningInfo
        let hash: String?
        let startedBy: String?
        let quarantine: String?

        /// What the file says about its signer holds for the code that is in it. A program may be running from here that isn't any
        /// more: after an update, or because it put a genuine file in its own place.
        func isAbout(_ program: ProcessSnapshot) -> Bool { signing.cdHash == program.codeSigning.cdHash }
    }

    /// Code that runs from a file which has another one in it.
    private struct OtherCode: Hashable {
        let file: FileID?
        let hash: String?
    }

    private struct State {
        var processes = RecentTable<Tokens, ProcessSnapshot>(limit: 512)
        var bundles = RecentTable<String, BundleFacts>(limit: 512)
        var files = RecentTable<String, FileFacts>(limit: 512)
        var others = RecentTable<OtherCode, CodeSigningInfo>(limit: 64)
        /// By the hash of the running code, which stays true when the file changes under it.
        var checked = RecentTable<String, CodeSigningInfo>(limit: 512)
        /// And when one of them wasn't what it claimed.
        var refused = RecentTable<String, ContinuousClock.Instant>(limit: 64)
        var apps = RecentTable<Data, Bool>(limit: 32)
        var hits = 0
        var misses = 0
    }

    private let state = Mutex(State())
    private let startItems = StartItems()

    public init() {}

    public var stats: (hits: Int, misses: Int) { state.withLock { ($0.hits, $0.misses) } }

    /// Lets go of what can be found out again.
    public func trim() {
        state.withLock { s in
            s.processes.keepNewest(64)
            s.bundles.keepNewest(64)
            s.files.keepNewest(64)
            s.checked.keepNewest(64)
            s.refused.removeAll()
            s.others.removeAll()
            s.apps.removeAll()
        }
    }

    // MARK: Step one

    /// Whether the token belongs to this very process. A name or a bundle identifier could be anybody's.
    public static func isThisProcess(_ token: Data?) -> Bool {
        guard let token = token.flatMap(auditToken), let own = ownToken else { return false }
        return token.val.5 == own.val.5 && token.val.7 == own.val.7
    }

    /// Whether this is the Ice app and not a program that calls itself that. Anybody can write its identifier into an
    /// Info.plist, and would then be left out of what Ice shows and reads. So the signature decides.
    public func isIce(_ token: Data?, _ process: ProcessSnapshot) -> Bool {
        guard process.bundleIdentifier == IceIdentifiers.appBundleID, let token else { return false }
        if let known = state.withLock({ $0.apps[token] }) { return known }
        let isIce = Self.isRunning(PeerIdentity.app, token)
        state.withLock { $0.apps[token] = isIce }
        return isIce
    }

    /// Asks the system about the running code behind a token, which can't be exchanged like a file or a process ID.
    static func isRunning(_ requirement: String, _ token: Data) -> Bool {
        var code: SecCode?, parsed: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &parsed) == errSecSuccess,
              SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: token] as CFDictionary, [], &code) == errSecSuccess,
              let code else { return false }
        return SecCodeCheckValidity(code, SecCSFlags(rawValue: noNetworkAccess), parsed) == errSecSuccess
    }

    /// kSecCSNoNetworkAccess, which Swift doesn't see. Asking about a program must not cause traffic of its own.
    private static let noNetworkAccess: UInt32 = 1 << 29

    private static let ownToken: audit_token_t? = {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? token : nil
    }()

    private static func auditToken(_ data: Data) -> audit_token_t? {
        guard data.count == MemoryLayout<audit_token_t>.size else { return nil }
        return data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
    }

    /// `app` is the program the connection is for, `acting` the one that opened it. They differ when a system service
    /// connects on behalf of an app.
    public func identify(app: Data?, acting: Data? = nil) -> ProcessSnapshot {
        guard let main = app ?? acting, let token = Self.auditToken(main) else {
            return ProcessSnapshot(pid: 0, name: "Unknown Process", executablePath: "")
        }
        let helper = acting == main ? nil : acting.flatMap(Self.auditToken)
        let key = Tokens(app: main, acting: helper == nil ? nil : acting)
        let known = state.withLock { s -> ProcessSnapshot? in
            guard let known = s.processes[key] else { s.misses += 1; return nil }
            s.hits += 1
            return known
        }
        if let known { return known }

        let found = look(at: pid_t(bitPattern: token.val.5), token: token, userID: token.val.1, helper: helper.map { pid_t(bitPattern: $0.val.5) })
        state.withLock { $0.processes[key] = found }
        return found
    }

    /// When there is no token to ask for, only a process ID.
    public func identify(pid: pid_t, named name: String? = nil) -> ProcessSnapshot {
        look(at: pid, token: nil, userID: nil, helper: nil, name: name)
    }

    private func look(at pid: pid_t, token: audit_token_t?, userID: UInt32?, helper: pid_t?, name: String? = nil) -> ProcessSnapshot {
        guard pid > 0 else {
            return ProcessSnapshot(pid: 0, name: "kernel_task", executablePath: "/System/Library/Kernels/kernel")
        }
        let path = Self.path(of: pid)
        let bundle = bundleFacts(for: path)
        let (arguments, injected) = Self.arguments(of: pid)
        let code = KernelCode(pid: pid, token: token)
        let helperPID = helper.flatMap { $0 > 0 && $0 != pid ? $0 : nil }
        let helperPath = helperPID.map(Self.path)

        let quick = ProcessSnapshot(
            pid: pid,
            name: name ?? Self.name(of: pid, path: path),
            executablePath: path,
            bundleIdentifier: bundle.identifier,
            bundleName: bundle.name,
            arguments: arguments,
            userID: userID,
            codeSigning: code?.signing ?? CodeSigningInfo(status: .unsigned),
            ancestry: Self.ancestors(of: pid),
            actingProcessPID: helperPID,
            actingProcessName: helperPID.map { Self.name(of: $0, path: helperPath ?? "") },
            actingExecutablePath: helperPath.flatMap { $0.isEmpty ? nil : $0 },
            runtimeCodeSigningValid: code?.isValid,
            isDebugged: code?.isDebugged,
            injectedLibraries: injected.isEmpty ? nil : injected
        )
        // A program that was seen before is complete right away.
        let file = FileID(path)
        guard let facts = state.withLock({ $0.files[path] }), facts.file == file, file != nil, facts.isAbout(quick) else { return quick }
        return Self.merge(quick, facts)
    }

    // MARK: Step two

    /// Whether the signature of a running program is what it claims, for an Allow that depends on it. A connection may wait for
    /// this: it reads the signature and not the file, takes a few milliseconds the first time and nothing after that.
    ///
    /// The file has to be the one that runs. Otherwise a program could claim any team and then put a genuine file in its place,
    /// or take its own away.
    public func checkedSigning(of snapshot: ProcessSnapshot) -> CodeSigningInfo {
        let claimed = snapshot.codeSigning, nobody = CodeSigningInfo(status: .adHoc, signingIdentifier: claimed.signingIdentifier, cdHash: claimed.cdHash)
        guard let hash = claimed.cdHash, !snapshot.executablePath.isEmpty else { return nobody }
        // A no holds for a moment only: the file may be back right away, in the middle of an update. But a program that keeps trying
        // mustn't make everybody else wait.
        let now = ContinuousClock.now
        let known = state.withLock { s -> CodeSigningInfo? in
            s.checked[hash] ?? s.refused[hash].flatMap { now - $0 < .seconds(5) ? nobody : nil }
        }
        if let known { return known }
        let isIt = Self.requirement(for: claimed).map { Self.isFile(snapshot.executablePath, code: hash, $0) } ?? false
        guard isIt else {
            state.withLock { $0.refused[hash] = now }
            return nobody
        }
        let checked = CodeSigningInfo(
            status: claimed.status == .developerID ? .developerID : .apple, teamID: claimed.teamID,
            signingIdentifier: claimed.signingIdentifier, cdHash: hash
        )
        state.withLock { $0.checked[hash] = checked }
        return checked
    }

    /// What has to be true of a program that claims this.
    private static func requirement(for claimed: CodeSigningInfo) -> String? {
        switch claimed.status {
        case .developerID: claimed.teamID.flatMap(teamRequirement)
        case .adHoc, .apple: claimed.teamID == nil ? "anchor apple" : nil
        case .unsigned, .unknown: nil
        }
    }

    /// The App Store signs with a certificate of its own, so there the team isn't in the certificate.
    private static func teamRequirement(_ team: String) -> String? {
        guard !team.isEmpty, team.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) }) else { return nil }
        return "anchor apple generic and (certificate leaf[subject.OU] = \"\(team)\" or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"
    }

    /// Whether the code with this hash is in the file, and meets a requirement. A file for two kinds of processor has two hashes.
    private static func isFile(_ path: String, code hash: String, _ requirement: String) -> Bool {
        guard hash.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }) else { return false }
        return [CPU_TYPE_ARM64, CPU_TYPE_X86_64].contains { processor in
            var found: SecStaticCode?
            let attributes = [kSecCodeAttributeArchitecture: Int(processor)] as CFDictionary
            guard SecStaticCodeCreateWithPathAndAttributes(URL(fileURLWithPath: path) as CFURL, [], attributes, &found) == errSecSuccess,
                  let code = found else { return false }
            return holds("(\(requirement)) and cdhash H\"\(hash)\"", code)
        }
    }

    /// Who signed an app that isn't running, for a rule made in Settings.
    public static func signingInfo(forAppBundleAt url: URL) -> CodeSigningInfo {
        var found: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &found) == errSecSuccess, let code = found else {
            return CodeSigningInfo(status: .unsigned)
        }
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any] else {
            return CodeSigningInfo(status: .unsigned)
        }
        let flags = (info[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        let identifier = info[kSecCodeInfoIdentifier as String] as? String
        let team = info[kSecCodeInfoTeamIdentifier as String] as? String
        let cdHash = (info[kSecCodeInfoUnique as String] as? Data).map(hex)
        if flags & 0x2 != 0 {
            return CodeSigningInfo(status: .adHoc, teamID: nil, signingIdentifier: identifier, cdHash: cdHash)
        }
        if holds("anchor apple", code) {
            return CodeSigningInfo(status: .apple, teamID: nil, signingIdentifier: identifier, cdHash: cdHash)
        }
        if let requirement = team.flatMap(teamRequirement), holds(requirement, code) {
            return CodeSigningInfo(status: .developerID, teamID: team, signingIdentifier: identifier, cdHash: cdHash)
        }
        return CodeSigningInfo(status: identifier != nil ? .adHoc : .unsigned, teamID: nil, signingIdentifier: identifier, cdHash: cdHash)
    }

    /// Adds what can only be learned from files. Slow the first time a program is seen, so never call it while a connection waits.
    public func complete(_ snapshot: ProcessSnapshot) -> ProcessSnapshot {
        let path = snapshot.executablePath
        guard snapshot.pid > 0, !path.isEmpty, snapshot.binaryModifiedAt == nil else { return snapshot }
        let file = FileID(path)
        if let known = state.withLock({ $0.files[path] }), known.file == file {
            guard !known.isAbout(snapshot) else { return Self.merge(snapshot, known) }
            // Only the signature is about the code. An app that goes on after its update may do so for days, with a connection every second.
            let code = OtherCode(file: file, hash: snapshot.codeSigning.cdHash)
            let signing = state.withLock { $0.others[code] } ?? Self.verify(snapshot.codeSigning, path: path)
            state.withLock { $0.others[code] = signing }
            return Self.merge(snapshot, FileFacts(file: file, signing: signing, hash: known.hash, startedBy: known.startedBy, quarantine: known.quarantine))
        }
        let facts = FileFacts(
            file: file,
            signing: Self.verify(snapshot.codeSigning, path: path),
            hash: file.flatMap { $0.size > 0 && $0.size <= Self.largestHashed ? Self.hash(path) : nil },
            startedBy: startItems.label(for: path),
            quarantine: Self.quarantine(of: path)
        )
        state.withLock { $0.files[path] = facts }
        return Self.merge(snapshot, facts)
    }

    private static func merge(_ snapshot: ProcessSnapshot, _ facts: FileFacts) -> ProcessSnapshot {
        ProcessSnapshot(
            pid: snapshot.pid,
            name: snapshot.name,
            executablePath: snapshot.executablePath,
            bundleIdentifier: snapshot.bundleIdentifier,
            bundleName: snapshot.bundleName,
            arguments: snapshot.arguments,
            userID: snapshot.userID,
            codeSigning: CodeSigningInfo(
                status: facts.signing.status,
                teamID: facts.signing.teamID,
                signingIdentifier: snapshot.codeSigning.signingIdentifier ?? facts.signing.signingIdentifier,
                cdHash: snapshot.codeSigning.cdHash ?? facts.signing.cdHash
            ),
            ancestry: snapshot.ancestry,
            binarySHA256: facts.hash,
            launchPersistence: facts.startedBy,
            actingProcessPID: snapshot.actingProcessPID,
            actingProcessName: snapshot.actingProcessName,
            actingExecutablePath: snapshot.actingExecutablePath,
            binaryModifiedAt: facts.file?.modifiedAt,
            quarantineInfo: facts.quarantine,
            runtimeCodeSigningValid: snapshot.runtimeCodeSigningValid,
            isDebugged: snapshot.isDebugged,
            injectedLibraries: snapshot.injectedLibraries
        )
    }

    // MARK: Signature

    /// What the kernel knows about code that is running. It can't be out of date, and asking takes microseconds.
    private struct KernelCode {
        let signing: CodeSigningInfo
        let isValid: Bool
        let isDebugged: Bool

        init?(pid: pid_t, token: audit_token_t?) {
            var flags: UInt32 = 0
            guard withUnsafeMutableBytes(of: &flags, { Self.ask(pid, 0, $0, token) }) else { return nil }
            isValid = flags & 0x1 != 0
            isDebugged = flags & 0x1000_0000 != 0

            let identifier = Self.text(pid, 11, token), team = Self.text(pid, 14, token)
            var hash = [UInt8](repeating: 0, count: 20)
            let hasHash = hash.withUnsafeMutableBytes { Self.ask(pid, 5, $0, token) }
            let status: CodeSigningStatus = if flags & 0x2000_0000 == 0 {
                .unsigned
            } else if flags & 0x2 != 0 {
                .adHoc
            } else if team != nil {
                .developerID
            } else if flags & 0x400_0000 != 0 {
                .apple
            } else {
                .adHoc
            }
            signing = CodeSigningInfo(status: status, teamID: team, signingIdentifier: identifier, cdHash: hasHash ? hex(hash) : nil)
        }

        private static func ask(_ pid: pid_t, _ operation: UInt32, _ buffer: UnsafeMutableRawBufferPointer, _ token: audit_token_t?) -> Bool {
            guard var token else { return csops(pid, operation, buffer.baseAddress, buffer.count) == 0 }
            return csops_audittoken(pid, operation, buffer.baseAddress, buffer.count, &token) == 0
        }

        /// Text comes with 8 bytes in front, the last 4 of them its whole length.
        private static func text(_ pid: pid_t, _ operation: UInt32, _ token: audit_token_t?) -> String? {
            var buffer = [UInt8](repeating: 0, count: 1_024)
            guard buffer.withUnsafeMutableBytes({ ask(pid, operation, $0, token) }) else { return nil }
            let end = buffer[8...].firstIndex(of: 0) ?? buffer.endIndex
            return end > 8 ? String(decoding: buffer[8..<end], as: UTF8.self) : nil
        }
    }

    /// Anybody can write a team into a signature. Only Apple's certificates show that it's true, so that is checked here.
    /// A signature that doesn't hold counts like one the maker gave themselves.
    private static func verify(_ claimed: CodeSigningInfo, path: String) -> CodeSigningInfo {
        var found: SecStaticCode?
        guard claimed.status != .adHoc, claimed.status != .unsigned, claimed.status != .apple || claimed.teamID != nil else {
            // Signed by Apple but not part of the system, which the kernel can't tell from self-signed.
            guard claimed.status == .adHoc, claimed.teamID == nil, let hash = claimed.cdHash, isFile(path, code: hash, "anchor apple") else { return claimed }
            return CodeSigningInfo(status: .apple, signingIdentifier: claimed.signingIdentifier, cdHash: claimed.cdHash)
        }
        guard let team = claimed.teamID else { return claimed }
        // Gone or replaced since it was started. The kernel's word is all there is.
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &found) == errSecSuccess, let code = found else { return claimed }
        let isGenuine = teamRequirement(team).map { holds($0, code) } == true || holds("anchor apple", code)
        return isGenuine ? claimed : CodeSigningInfo(status: .adHoc, signingIdentifier: claimed.signingIdentifier, cdHash: claimed.cdHash)
    }

    /// Checks the certificates and not every file of the bundle, which can take seconds for a large app.
    private static func holds(_ requirement: String, _ code: SecStaticCode) -> Bool {
        var parsed: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &parsed) == errSecSuccess else { return false }
        let flags = SecCSFlags(rawValue: kSecCSDoNotValidateExecutable | kSecCSDoNotValidateResources | noNetworkAccess)
        return SecStaticCodeCheckValidity(code, flags, parsed) == errSecSuccess
    }

    // MARK: Files

    private static func hash(_ path: String) -> String? {
        let file = open(path, O_RDONLY | O_CLOEXEC)
        guard file >= 0 else { return nil }
        defer { close(file) }
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 256 * 1024, alignment: 16)
        defer { buffer.deallocate() }
        var hasher = SHA256()
        while true {
            let count = read(file, buffer.baseAddress, buffer.count)
            if count < 0 { return nil }
            if count == 0 { return hex(hasher.finalize()) }
            hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: buffer[..<count]))
        }
    }

    private static func quarantine(of path: String) -> String? {
        func attribute(_ path: String) -> String? {
            var buffer = [UInt8](repeating: 0, count: 512)
            let count = getxattr(path, "com.apple.quarantine", &buffer, buffer.count, 0, 0)
            return count > 0 ? String(decoding: buffer.prefix(count), as: UTF8.self) : nil
        }
        if let own = attribute(path) { return ExecutionRiskDetector.formatQuarantineAttribute(own) }
        guard let app = path.range(of: ".app/"), let raw = attribute(String(path[..<path.index(before: app.upperBound)])) else { return nil }
        return ExecutionRiskDetector.formatQuarantineAttribute(raw)
    }

    /// The app a program belongs to: the nearest folder above it that ends in `.app`.
    private func bundleFacts(for path: String) -> BundleFacts {
        var folder = path[...], found: Substring?
        for _ in 0..<6 {
            guard let slash = folder.lastIndex(of: "/"), slash != folder.startIndex else { break }
            folder = folder[..<slash]
            if folder.hasSuffix(".app") { found = folder; break }
        }
        guard let found else { return BundleFacts(file: nil, identifier: nil, name: nil) }
        let app = String(found), info = FileID("\(app)/Contents/Info.plist")
        if let known = state.withLock({ $0.bundles[app] }), known.file == info { return known }
        // Not through `Bundle`, which keeps every app it ever opened, and its old name after an update.
        let plist = CFBundleCopyInfoDictionaryInDirectory(URL(fileURLWithPath: app) as CFURL) as? [String: Any]
        let facts = BundleFacts(
            file: info,
            identifier: plist?["CFBundleIdentifier"] as? String,
            name: plist?["CFBundleDisplayName"] as? String ?? plist?["CFBundleName"] as? String
                ?? URL(fileURLWithPath: app).deletingPathExtension().lastPathComponent
        )
        state.withLock { $0.bundles[app] = facts }
        return facts
    }

    // MARK: The kernel's process table

    private static func path(of pid: pid_t) -> String {
        withUnsafeTemporaryAllocation(byteCount: Int(MAXPATHLEN) * 4, alignment: 1) { buffer in
            let count = proc_pidpath(pid, buffer.baseAddress, UInt32(buffer.count))
            return count > 0 ? String(decoding: buffer[..<Int(count)], as: UTF8.self) : ""
        }
    }

    private static func info(of pid: pid_t) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size ? info : nil
    }

    private static func name(of pid: pid_t, path: String, info: proc_bsdinfo? = nil) -> String {
        if let info = info ?? self.info(of: pid) {
            let name = withUnsafeBytes(of: info.pbi_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            if !name.isEmpty { return name }
        }
        return path.isEmpty ? "pid \(pid)" : path[(path.lastIndex(of: "/").map(path.index(after:)) ?? path.startIndex)...].description
    }

    /// From the first process of the system down to the direct parent.
    private static func ancestors(of pid: pid_t) -> [ProcessAncestor] {
        var chain: [ProcessAncestor] = [], seen: Set<pid_t> = [pid]
        var current = info(of: pid).map { pid_t(bitPattern: $0.pbi_ppid) } ?? 0
        while current > 0, chain.count < 12, seen.insert(current).inserted {
            let info = info(of: current), path = path(of: current)
            chain.append(ProcessAncestor(pid: current, name: name(of: current, path: path, info: info), executablePath: path))
            current = info.map { pid_t(bitPattern: $0.pbi_ppid) } ?? 0
        }
        return chain.reversed()
    }

    /// The command line, and libraries that were pushed into the program through its environment.
    private static func arguments(of pid: pid_t) -> (arguments: [String], injected: [String]) {
        var query: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
        guard sysctl(&query, 3, nil, &size, nil, 0) == 0, size > 4 else { return ([], []) }
        var buffer = [UInt8](repeating: 0, count: min(size, 65_536))
        size = buffer.count
        guard sysctl(&query, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return ([], []) }
        let count = buffer.withUnsafeBytes { Int($0.load(as: Int32.self)) }
        guard (1..<256).contains(count) else { return ([], []) }

        /// The text from `position` up to the next zero.
        func next(_ position: inout Int) -> ArraySlice<UInt8>? {
            guard position < size else { return nil }
            let start = position
            while position < size, buffer[position] != 0 { position += 1 }
            defer { position += 1 }
            return buffer[start..<position]
        }

        // The program's path comes first, padded with zeros.
        var position = 4
        _ = next(&position)
        while position < size, buffer[position] == 0 { position += 1 }

        var arguments: [String] = []
        for index in 0..<count {
            guard let argument = next(&position) else { break }
            if index < 32 { arguments.append(String(String(decoding: argument.prefix(2_048), as: UTF8.self).prefix(512))) }
        }
        var injected: [String] = []
        while injected.count < 16, let entry = next(&position), !entry.isEmpty {
            guard entry.starts(with: "DYLD_".utf8) else { continue }
            let parts = String(decoding: entry, as: UTF8.self).split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            switch parts[0] {
            case "DYLD_INSERT_LIBRARIES": injected += parts[1].split(separator: ":").map { String($0.prefix(256)) }
            case "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH": injected.append("\(parts[0])=\(parts[1].prefix(256))")
            default: break
            }
        }
        return (arguments, Array(injected.prefix(16)))
    }
}

private let hexDigits = Array("0123456789abcdef".utf8)

private func hex(_ bytes: some Sequence<UInt8>) -> String {
    String(decoding: bytes.flatMap { [hexDigits[Int($0 >> 4)], hexDigits[Int($0 & 0xF)]] }, as: UTF8.self)
}

/// What macOS starts by itself: at login, at boot, or because an app asked for it.
///
/// The folders are read again when one of them has changed, which their own times say. A changed file inside one doesn't
/// show that way, so once an hour they are read in any case.
final class StartItems: Sendable {
    private struct Folder: Hashable {
        let path: String, kind: String
        /// Programs of an app are given relative to it.
        let app: String?
    }

    private struct State {
        var labels: [String: String] = [:]
        var changed: [Folder: Int64] = [:]
        var readAt: ContinuousClock.Instant?
    }

    private let state = Mutex(State())

    func label(for path: String, now: ContinuousClock.Instant = .now) -> String? {
        let folders = Self.folders()
        let labels = state.withLock { s -> [String: String] in
            if let readAt = s.readAt, s.changed == folders, now - readAt < .seconds(3_600) { return s.labels }
            s.labels = Self.read(folders.keys)
            s.changed = folders
            s.readAt = now
            return s.labels
        }
        if let label = labels[path] { return label }
        let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        if real != path, let label = labels[real] { return label }
        // A helper counts for the whole app.
        guard let app = path.range(of: ".app/") else { return nil }
        let prefix = path[..<app.upperBound]
        return labels.filter { $0.key.hasPrefix(prefix) }.min { $0.key < $1.key }?.value
    }

    private static func folders() -> [Folder: Int64] {
        let files = FileManager.default
        var folders = [
            Folder(path: "/Library/LaunchDaemons", kind: "LaunchDaemon", app: nil),
            Folder(path: "/Library/LaunchAgents", kind: "LaunchAgent", app: nil)
        ]
        for user in (try? files.contentsOfDirectory(atPath: "/Users")) ?? [] where !user.hasPrefix(".") && user != "Shared" {
            folders.append(Folder(path: "/Users/\(user)/Library/LaunchAgents", kind: "LaunchAgent", app: nil))
        }
        for entry in (try? files.contentsOfDirectory(atPath: "/Applications")) ?? [] where entry.hasSuffix(".app") {
            let app = "/Applications/\(entry)"
            folders.append(Folder(path: "\(app)/Contents/Library/LaunchAgents", kind: "App LaunchAgent", app: app))
            folders.append(Folder(path: "\(app)/Contents/Library/LaunchDaemons", kind: "App LaunchDaemon", app: app))
        }
        return Dictionary(uniqueKeysWithValues: folders.compactMap { folder in
            ProcessProvenance.FileID(folder.path).map { (folder, $0.changed) }
        })
    }

    private static func read(_ folders: some Sequence<Folder>) -> [String: String] {
        var labels: [String: String] = [:]
        for folder in folders {
            for item in (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? [] where item.hasSuffix(".plist") {
                guard let data = FileManager.default.contents(atPath: "\(folder.path)/\(item)"),
                      let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { continue }
                let program = [plist["BundleProgram"] as? String, plist["Program"] as? String, (plist["ProgramArguments"] as? [String])?.first]
                    .compactMap { $0 }.first { !$0.isEmpty }
                guard var program else { continue }
                if !program.hasPrefix("/"), let app = folder.app { program = "\(app)/\(program)" }
                let label = "\(folder.kind): \(plist["Label"] as? String ?? String(item.dropLast(6)))"
                labels[program] = label
                // Homebrew points at a link, and the kernel reports the file behind it.
                labels[URL(fileURLWithPath: program).resolvingSymlinksInPath().path] = label
            }
        }
        return labels
    }
}
