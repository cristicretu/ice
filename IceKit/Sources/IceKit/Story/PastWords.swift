import Foundation

extension LineBoard.Line {
    /// A line of which only the hourly totals are left, as a sentence. Nothing in it is more exact than those are.
    public func pastSentence(now: Date = Date(), calendar: Calendar = .current) -> String {
        let place = ["lan", "tailnet", "here"].contains(site.id) && host == site.name ? host.prefix(1).lowercased() + host.dropFirst() : host
        let isAllBlocked = blocked > 0 && blocked >= connections
        // One connection that went on for days, or that began before this span did.
        let isOneLong = !isAllBlocked && site != .lookups && (connections == 0 || connections == 1 && !calendar.isDate(firstAt, inSameDayAs: lastAt))
        let did = if site == .lookups {
            "looked up names \(Self.times(connections))"
        } else if isOneLong {
            "was connected to \(place)"
        } else {
            "\(isAllBlocked ? "tried to reach" : "reached") \(place) \(Self.times(connections))"
        }
        let ending = if isAllBlocked {
            blocked == 1 ? " Ice blocked it." : " Ice blocked it every time."
        } else {
            blocked > 0 ? " Ice blocked it \(Self.times(blocked))." : ""
        }
        return "\(app.name) \(did) \(time(now, calendar)).\(ending)"
    }

    private func time(_ now: Date, _ calendar: Calendar) -> String {
        func day(_ date: Date) -> String {
            if calendar.isDate(date, inSameDayAs: now) { return "today" }
            if let yesterday = calendar.date(byAdding: .day, value: -1, to: now), calendar.isDate(date, inSameDayAs: yesterday) { return "yesterday" }
            let name = date.formatted(.dateTime.weekday(.wide))
            return calendar.component(.weekday, from: date) == calendar.component(.weekday, from: now) ? "last \(name)" : "on \(name)"
        }
        func hour(_ date: Date) -> String {
            let clock = PlainWords.clock(date, seconds: false)
            return clock == "00:00" ? "midnight" : clock
        }
        // A total covers its whole hour, and the current hour isn't over.
        let end = lastAt.addingTimeInterval(3_600), isGoingOn = end > now
        if calendar.isDate(firstAt, inSameDayAs: lastAt) {
            return "\(day(firstAt)) between \(hour(firstAt)) and \(isGoingOn ? "now" : hour(end))"
        }
        return "between \(hour(firstAt)) \(day(firstAt)) and \(isGoingOn ? "now" : "\(hour(end)) \(day(lastAt))")"
    }

    private static func times(_ count: Int) -> String { count == 1 ? "once" : count == 2 ? "twice" : "\(PlainWords.number(count)) times" }
}
