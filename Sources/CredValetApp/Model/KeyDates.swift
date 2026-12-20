import Foundation
import CredValetCore

/// What the app says about the two dates of a record's secret: when its
/// service stops taking it, and when it was last put to work.
///
/// The words are the command line's (`credvalet show`, `credvalet review`), so
/// that the two never tell a person different things about one record.
enum KeyDates {
    /// One row of the record's page.
    struct Line: Equatable {
        /// The short word on the chip: `In 12 days`, `Never`.
        var chip: String
        /// The sentence under the row's title.
        var explanation: String
        var tone: Tone
    }

    /// The mark a record carries in a list.
    struct Mark: Equatable {
        var icon: Icon
        var tone: Tone
        /// A few words for a chip: `Expired`, `Expires in 12 days`.
        var chip: String
        /// What the mark means, for the pointer and for VoiceOver.
        var help: String
    }

    static func expiry(of record: RecordInfo, now: Date = Date(), timeZone: TimeZone = .current) -> Line {
        guard let expires = record.expiresAt else {
            return Line(chip: "No date", explanation: "No date is noted for this secret. Edit the record to add one.", tone: .neutral)
        }
        let day = Timestamp.day(expires, timeZone: timeZone)
        if expires <= now {
            return Line(
                chip: "Expired",
                explanation: "Its service stopped taking this secret on \(day), \(Lifecycle.ago(expires, now: now, timeZone: timeZone)).",
                tone: .danger)
        }
        let soon = expires.timeIntervalSince(now) <= Lifecycle.standard.soon
        return Line(
            chip: capitalized(Lifecycle.ahead(expires, now: now, timeZone: timeZone)),
            explanation: "Its service stops taking this secret on \(day).", tone: soon ? .caution : .neutral)
    }

    static func lastUse(of record: RecordInfo, now: Date = Date(), timeZone: TimeZone = .current) -> Line {
        let notes = Lifecycle.standard.notes(for: record, now: now)
        let idle = notes.contains { note in
            switch note {
            case .unused, .neverUsed: return true
            case .expired, .expiresSoon: return false
            }
        }
        guard let used = record.lastUsedAt else {
            return Line(
                chip: "Never",
                explanation: idle
                    ? "Nothing has used this secret since it was added. A key nobody needs is one to delete."
                    : "Nothing has used this secret yet.",
                tone: idle ? .caution : .neutral)
        }
        let day = Timestamp.day(used, timeZone: timeZone)
        return Line(
            chip: capitalized(Lifecycle.ago(used, now: now, timeZone: timeZone)),
            explanation: idle
                ? "Last used on \(day). A key nobody needs is one to delete."
                : "Last used on \(day), by an agent, a command or a look at the value here.",
            tone: idle ? .caution : .neutral)
    }

    /// The mark for a list: only for a date that has passed or is near.
    /// A key that is merely unused is said on its page, not in every list.
    static func mark(for record: RecordInfo, now: Date = Date(), timeZone: TimeZone = .current) -> Mark? {
        for note in Lifecycle.standard.notes(for: record, now: now) {
            switch note {
            case .expired:
                return Mark(
                    icon: .warningTriangle, tone: .danger, chip: "Expired",
                    help: capitalized(note.summary(now: now, timeZone: timeZone)))
            case .expiresSoon(let date):
                return Mark(
                    icon: .hourglass, tone: .caution, chip: "Expires \(Lifecycle.ahead(date, now: now, timeZone: timeZone))",
                    help: capitalized(note.summary(now: now, timeZone: timeZone)))
            case .unused, .neverUsed:
                continue
            }
        }
        return nil
    }

    /// The date as the edit form shows it, and as it takes it back.
    static func field(_ date: Date?, timeZone: TimeZone = .current) -> String {
        date.map { Timestamp.day($0, timeZone: timeZone) } ?? ""
    }

    /// Whether a field holds the secret the record's date is about: the
    /// one named after the record's kind, or else its first secret.
    static func isMainSecret(_ field: String, of record: RecordInfo) -> Bool {
        let secrets = record.fields.filter(\.secret).map(\.name)
        let main = secrets.contains(record.kind.primarySecretName) ? record.kind.primarySecretName : secrets.first
        return field == main
    }

    static let fieldHint = "A day such as 2027-01-31, or a time from now such as 90d, 6m or 1y. Empty if the secret has no end."

    private static func capitalized(_ text: String) -> String {
        text.prefix(1).uppercased() + text.dropFirst()
    }
}
