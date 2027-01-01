import Darwin
import Foundation

/// Files that hold what Ice saw, its rules or its certificate. Only their owner can read them, from the first byte on:
/// a file that is written first and locked afterwards can be opened by somebody in between.
public enum PrivateFile {
    public struct Failure: Error, CustomStringConvertible {
        public let step: String
        public let code: Int32
        public var description: String { "\(step): \(String(cString: strerror(code)))" }
    }

    /// Creates the folder for its owner alone, and closes an older one that others could look into.
    public static func makeFolder(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        close(url, to: 0o700)
    }

    /// Replaces the file in one step, so a reader sees the old contents or the new ones, and never half of them.
    public static func write(_ data: Data, to url: URL) throws {
        try makeFolder(url.deletingLastPathComponent())
        let draft = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString)")
        let file = open(draft.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw Failure(step: "create", code: errno) }
        do {
            defer { Darwin.close(file) }
            try writeAll(data, to: file)
            // The rename can reach the disk before the contents do. A power cut would then leave an empty file.
            guard fsync(file) == 0 else { throw Failure(step: "sync", code: errno) }
        } catch {
            unlink(draft.path)
            throw error
        }
        guard rename(draft.path, url.path) == 0 else {
            let code = errno
            unlink(draft.path)
            throw Failure(step: "replace", code: code)
        }
    }

    /// Adds to the end, in one write where the system allows it.
    public static func append(_ data: Data, to url: URL) throws {
        guard !data.isEmpty else { return }
        var file = open(url.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if file < 0, errno == ENOENT {
            try makeFolder(url.deletingLastPathComponent())
            file = open(url.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        }
        guard file >= 0 else { throw Failure(step: "open", code: errno) }
        defer { Darwin.close(file) }
        try writeAll(data, to: file)
    }

    /// Closes files that an earlier version left open to others.
    public static func close(_ url: URL, to mode: mode_t = 0o600) {
        var info = stat()
        guard lstat(url.path, &info) == 0, info.st_mode & S_IFMT != S_IFLNK, info.st_uid == geteuid() else { return }
        if info.st_mode & 0o777 != mode { chmod(url.path, mode) }
    }

    public static func size(of url: URL) -> Int {
        var info = stat()
        return stat(url.path, &info) == 0 ? Int(info.st_size) : 0
    }

    private static func writeAll(_ data: Data, to file: Int32) throws {
        try data.withUnsafeBytes { bytes in
            var done = 0
            while done < bytes.count {
                let count = Darwin.write(file, bytes.baseAddress! + done, bytes.count - done)
                if count < 0 {
                    if errno == EINTR { continue }
                    throw Failure(step: "write", code: errno)
                }
                done += count
            }
        }
    }
}
