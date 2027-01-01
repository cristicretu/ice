import Darwin
import Foundation
import IceKit

/// Answers an agent until it closes the line. In between it waits for input, and does nothing at all.
///
/// Only answers go to standard output: the agent takes everything there for one.
func serve(_ reader: RecordReader) async {
    if isatty(STDIN_FILENO) == 1 {
        FileHandle.standardError.write(Data("This is for AI agents, which start it themselves. ice-cli help mcp says how. Control-C ends it.\n".utf8))
    }
    var server = AgentServer(reader: reader, version: version)
    var waiting = Data(), isTooLong = false
    var room = [UInt8](repeating: 0, count: 65_536)

    while true {
        let count = read(STDIN_FILENO, &room, room.count)
        if count < 0, errno == EINTR { continue }
        guard count > 0 else { return }
        waiting.append(contentsOf: room[..<count])
        while let end = waiting.firstIndex(of: UInt8(ascii: "\n")) {
            let line = Data(waiting[..<end])
            waiting = Data(waiting[(end + 1)...])
            if isTooLong {
                // The rest of a line that was given up on.
                isTooLong = false
            } else if line.contains(where: { $0 > 0x20 }), let answer = await server.answer(to: line) {
                guard send(answer) else { return }
                // A day of connections was in memory a moment ago, and the next question may be hours away.
                malloc_zone_pressure_relief(nil, 0)
            }
        }
        if waiting.count > AgentServer.longestLine {
            waiting = Data()
            if !isTooLong, !send(AgentServer.tooLong) { return }
            isTooLong = true
        }
    }
}

private func send(_ answer: Data) -> Bool {
    (answer + [UInt8(ascii: "\n")]).withUnsafeBytes { bytes in
        var done = 0
        while done < bytes.count {
            let count = write(STDOUT_FILENO, bytes.baseAddress! + done, bytes.count - done)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return false }
            done += count
        }
        return true
    }
}
