import Foundation
import IceKit
import Testing

@Suite("Starting the part that reads along")
struct ReaderStartTests {
    private let noon = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("Wanted from two places at once, it is saved and started once")
    func once() {
        var start = ReaderStart()
        let answer0 = start.begins(isRunning: false)
        #expect(answer0)
        let answer1 = start.begins(isRunning: false)
        #expect(!answer1)
        start.runs(at: noon)
        let answer2 = start.begins(isRunning: true)
        #expect(!answer2)
    }

    @Test("What runs already isn’t touched when Ice is opened again")
    func reopened() {
        var start = ReaderStart()
        let answer3 = start.begins(isRunning: true)
        #expect(!answer3)
    }

    @Test("When it fails it is started again, each time a little later, and then Ice says so")
    func failing() {
        var start = ReaderStart(), said: [ReaderStart.Next] = []
        for _ in 0..<4 {
            let answer4 = start.begins(isRunning: false)
            #expect(answer4)
            said.append(start.ended(withError: true, at: noon))
        }
        #expect(said == [.again(after: .seconds(1)), .again(after: .seconds(5)), .again(after: .seconds(30)), .givesUp])
    }

    @Test("Turned off in System Settings, it stays off")
    func turnedOff() {
        var start = ReaderStart()
        _ = start.begins(isRunning: false)
        start.runs(at: noon)
        let answer5 = start.ended(withError: false, at: noon)
        #expect(answer5 == .nothing)
    }

    @Test("Ended before it ran, without a reason, it is started again")
    func swallowed() {
        var start = ReaderStart()
        _ = start.begins(isRunning: false)
        let answer6 = start.ended(withError: false, at: noon)
        #expect(answer6 == .again(after: .seconds(1)))
    }

    @Test("One that keeps ending right after its start isn’t started for ever")
    func looping() {
        var start = ReaderStart(), last = ReaderStart.Next.nothing
        for second in 0..<10 {
            _ = start.begins(isRunning: false)
            start.runs(at: noon.addingTimeInterval(Double(second)))
            last = start.ended(withError: true, at: noon.addingTimeInterval(Double(second) + 0.5))
        }
        #expect(last == .givesUp)
    }

    @Test("Days later, a fault is a new one")
    func later() {
        var start = ReaderStart()
        for _ in 0..<4 { _ = start.begins(isRunning: false); _ = start.ended(withError: true, at: noon) }
        _ = start.begins(isRunning: false)
        start.runs(at: noon)
        let answer7 = start.ended(withError: true, at: noon.addingTimeInterval(86_400))
        #expect(answer7 == .again(after: .seconds(1)))
    }

    @Test("Turned off and on by the reader, it starts from the beginning")
    func offAndOn() {
        var start = ReaderStart()
        for _ in 0..<4 { _ = start.begins(isRunning: false); _ = start.ended(withError: true, at: noon) }
        start.isOff()
        let answer8 = start.begins(isRunning: false)
        #expect(answer8)
        let answer9 = start.ended(withError: true, at: noon)
        #expect(answer9 == .again(after: .seconds(1)))
    }
}
