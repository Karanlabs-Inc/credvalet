import Foundation

/// What the dates of a record say that a person should look at.
///
/// A key that is past its date, about to be, or has not been used in
/// months is a key to replace or to delete. Nothing here refuses anything:
/// whether a key still works is for its service to say, and
/// `ServiceProbe` is how to ask it.
public enum LifecycleNote: Equatable, Sendable {
    /// The date noted for the secret has passed.
    case expired(Date)
    /// That date is near.
    case expiresSoon(Date)
    /// The secret was last put to work on this date, a long time ago.
    case unused(since: Date)
    /// The secret was never put to work, and the record is not new.
    case neverUsed(added: Date)

    /// Most urgent first.
    var rank: Int {
        switch self {
        case .expired: return 0
        case .expiresSoon: return 1
        case .unused: return 2
        case .neverUsed: return 3
        }
    }

    /// The date the note is about.
    public var date: Date {
        switch self {
        case .expired(let date), .expiresSoon(let date), .unused(let date), .neverUsed(let date): return date
        }
    }

    /// One word or two, for a column: `expired`, `expires soon`, `unused`,
    /// `never used`.
    public var title: String {
        switch self {
        case .expired: return "expired"
        case .expiresSoon: return "expires soon"
        case .unused: return "unused"
        case .neverUsed: return "never used"
        }
    }

    /// The note as a sentence part: `expired 3 days ago (2026-12-17)`.
    public func summary(now: Date = Date(), timeZone: TimeZone = .current) -> String {
        let day = Timestamp.day(date, timeZone: timeZone)
        switch self {
        case .expired(let date):
            return "expired \(Lifecycle.ago(date, now: now, timeZone: timeZone)) (\(day))"
        case .expiresSoon(let date):
            return "expires \(Lifecycle.ahead(date, now: now, timeZone: timeZone)) (\(day))"
        case .unused(let date):
            return "last used \(Lifecycle.ago(date, now: now, timeZone: timeZone)) (\(day))"
        case .neverUsed(let date):
            return "never used, added \(Lifecycle.ago(date, now: now, timeZone: timeZone)) (\(day))"
        }
    }
}

/// Reads the dates of records.
public struct Lifecycle: Sendable, Equatable {
    public static let day: TimeInterval = 24 * 60 * 60

    /// How long before its date a secret is said to expire soon.
    public var soon: TimeInterval
    /// How long a secret may go unused before that is worth saying.
    public var idle: TimeInterval

    public static let standard = Lifecycle()

    public init(soon: TimeInterval = 30 * Lifecycle.day, idle: TimeInterval = 90 * Lifecycle.day) {
        self.soon = soon
        self.idle = idle
    }

    /// The kinds an unused secret is worth pointing out for: the ones made
    /// to be used by programs. Recovery codes that nobody has needed are
    /// good news, and a server record is used through its key.
    static let kindsMeantForUse: Set<RecordKind> = [.apiKey, .token, .database, .sshKey, .privateKey]

    /// What to say about one record, most urgent first. Empty for most.
    public func notes(for record: RecordInfo, now: Date = Date()) -> [LifecycleNote] {
        var notes: [LifecycleNote] = []
        if let expires = record.expiresAt {
            if expires <= now {
                notes.append(.expired(expires))
            } else if expires.timeIntervalSince(now) <= soon {
                notes.append(.expiresSoon(expires))
            }
        }
        if Self.kindsMeantForUse.contains(record.kind), record.fields.contains(where: \.secret) {
            if let used = record.lastUsedAt {
                if now.timeIntervalSince(used) >= idle { notes.append(.unused(since: used)) }
            } else if now.timeIntervalSince(record.createdAt) >= idle {
                notes.append(.neverUsed(added: record.createdAt))
            }
        }
        return notes
    }

    /// The records that have something said about them, the most urgent
    /// first: expired, then by how soon they expire, then by how long they
    /// have been left alone.
    public func review(_ records: [RecordInfo], now: Date = Date()) -> [(record: RecordInfo, notes: [LifecycleNote])] {
        records
            .map { (record: $0, notes: notes(for: $0, now: now)) }
            .filter { !$0.notes.isEmpty }
            .sorted { left, right in
                let (first, second) = (left.notes[0], right.notes[0])
                if first.rank != second.rank { return first.rank < second.rank }
                if first.date != second.date { return first.date < second.date }
                return left.record.ref < right.record.ref
            }
    }

    // MARK: Words

    /// How many days lie between the days two moments fall on, as a
    /// calendar counts them: from late on the 1st to early on the 3rd is
    /// two days. Negative if `date` is before `now`.
    static func days(to date: Date, from now: Date, timeZone: TimeZone = .current) -> Int {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        let start = calendar.startOfDay(for: now)
        let end = calendar.startOfDay(for: date)
        return calendar.dateComponents([.day], from: start, to: end).day ?? 0
    }

    /// A number of days in the largest unit that fits: `1 day`, `12 days`,
    /// `3 months`, `2 years`. Nil for none.
    static func span(days: Int) -> String? {
        let days = abs(days)
        func counted(_ count: Int, _ unit: String) -> String { "\(count) \(unit)\(count == 1 ? "" : "s")" }
        if days == 0 { return nil }
        if days < 60 { return counted(days, "day") }
        if days < 730 { return counted(days / 30, "month") }
        return counted(days / 365, "year")
    }

    /// `3 days ago`, or `today`.
    public static func ago(_ date: Date, now: Date = Date(), timeZone: TimeZone = .current) -> String {
        span(days: days(to: date, from: now, timeZone: timeZone)).map { "\($0) ago" } ?? "today"
    }

    /// `in 12 days`, or `today`.
    public static func ahead(_ date: Date, now: Date = Date(), timeZone: TimeZone = .current) -> String {
        span(days: days(to: date, from: now, timeZone: timeZone)).map { "in \($0)" } ?? "today"
    }

    /// A date in either direction: `in 12 days`, `3 days ago`, `today`.
    public static func relative(_ date: Date, now: Date = Date(), timeZone: TimeZone = .current) -> String {
        date > now ? ahead(date, now: now, timeZone: timeZone) : ago(date, now: now, timeZone: timeZone)
    }

    // MARK: What a person types

    /// Reads an expiry date as a person writes it: a day (`2027-01-31`), a
    /// timestamp, or a length of time from now (`90d`, `12w`, `6m`, `1y`).
    /// A day stands for its first moment in `timeZone`, so that a key is
    /// pointed out on the day it ends and not the day after.
    public static func parseExpiry(_ text: String, now: Date = Date(), timeZone: TimeZone = .current) throws -> Date {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        if let unit = trimmed.last, let count = Int(trimmed.dropLast()), count > 0, count <= 100_000 {
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = timeZone
            let component: Calendar.Component?
            switch unit {
            case "d", "D": component = .day
            case "w", "W": component = .weekOfYear
            case "m", "M": component = .month
            case "y", "Y": component = .year
            default: component = nil
            }
            if let component, let date = calendar.date(byAdding: component, value: count, to: now) { return date }
        }
        if let date = Timestamp.lenient(trimmed, timeZone: timeZone) { return date }
        throw CredValetError.invalid(
            "'\(text)' is not a date: write a day such as 2027-01-31, or a time from now such as 90d, 6m or 1y")
    }
}
