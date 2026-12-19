import Foundation
import CredValetCore

/// Numbers and dates as the app writes them.
enum Formatting {
    /// A length of time in words: `4 hours`, `30 minutes`,
    /// `1 hour 30 minutes`, `45 seconds`.
    static func duration(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds.rounded()))
        guard total >= 60 else { return count(total, "second") }
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let rest = total % 60
        var parts: [String] = []
        if hours > 0 { parts.append(count(hours, "hour")) }
        if minutes > 0 { parts.append(count(minutes, "minute")) }
        // Seconds only matter next to minutes. "2 hours 5 seconds" is noise.
        if hours == 0, rest > 0 { parts.append(count(rest, "second")) }
        return parts.joined(separator: " ")
    }

    /// `1 record`, `3 records`.
    static func count(_ number: Int, _ noun: String, plural: String? = nil) -> String {
        "\(number) \(number == 1 ? noun : (plural ?? noun + "s"))"
    }

    /// How far away a moment is: `in 3 h 12 min`, `5 min ago`, `now`.
    static func relative(_ date: Date, to now: Date = Date()) -> String {
        let seconds = Int(date.timeIntervalSince(now).rounded())
        let magnitude = abs(seconds)
        let text: String
        if magnitude < 5 {
            return "now"
        } else if magnitude < 60 {
            text = "\(magnitude) s"
        } else if magnitude < 3600 {
            text = "\(magnitude / 60) min"
        } else if magnitude < 86400 {
            let minutes = (magnitude % 3600) / 60
            text = minutes == 0 ? "\(magnitude / 3600) h" : "\(magnitude / 3600) h \(minutes) min"
        } else {
            text = count(magnitude / 86400, "day")
        }
        return seconds >= 0 ? "in \(text)" : "\(text) ago"
    }

    /// A moment with its date and time to the second, in the person's own
    /// time zone. The audit log stores UTC; nobody reads their day in UTC.
    static func timestamp(_ date: Date, timeZone: TimeZone = .current, locale: Locale = .current) -> String {
        var style = Date.FormatStyle(date: .abbreviated, time: .standard)
        style.timeZone = timeZone
        style.locale = locale
        return date.formatted(style)
    }

    /// The time of a log entry, as short as it can be said without leaving
    /// a doubt: the year is named only when it is not this one. A table of
    /// entries has better uses for the width than the same year in every
    /// row.
    static func logTime(
        _ date: Date, now: Date = Date(), timeZone: TimeZone = .current, locale: Locale = .current
    ) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        guard calendar.component(.year, from: date) == calendar.component(.year, from: now) else {
            return timestamp(date, timeZone: timeZone, locale: locale)
        }
        var style = Date.FormatStyle.dateTime.month(.abbreviated).day().hour().minute().second()
        style.timeZone = timeZone
        style.locale = locale
        return date.formatted(style)
    }

    /// A day and a time to the minute, for "created" and "changed".
    static func day(_ date: Date, timeZone: TimeZone = .current, locale: Locale = .current) -> String {
        var style = Date.FormatStyle(date: .abbreviated, time: .shortened)
        style.timeZone = timeZone
        style.locale = locale
        return date.formatted(style)
    }
}

/// Text that came from somewhere else, made safe to put on screen.
///
/// Almost everything the app shows was written by a client at some point:
/// a command line, a record's title, the name of the program that asked.
/// Views show such text with `Text(verbatim:)`, so none of it is read as
/// markup or looked up as a translation, and pass it through here first,
/// so it cannot hide part of itself or reverse the reading direction.
enum Shown {
    /// One line. Control and direction characters become visible escapes.
    static func line(_ text: String, limit: Int = 400) -> String {
        Printable.clean(text, limit: limit)
    }

    /// Several lines, as in a record's notes: line breaks are kept,
    /// everything else is treated as in `line`.
    static func block(_ text: String, limit: Int = 16_384) -> String {
        // To Swift a carriage return and a line feed together are one
        // character, so splitting a `String` at "\n" would step over the
        // line ends of a Windows file. The scalars are what is looked at.
        var lines: [String] = []
        var line = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            switch scalar {
            case "\n":
                lines.append(String(line))
                line = String.UnicodeScalarView()
            case "\r":
                continue
            default:
                line.append(scalar)
            }
        }
        lines.append(String(line))
        return lines.map { Printable.clean($0, limit: limit) }.joined(separator: "\n")
    }
}
