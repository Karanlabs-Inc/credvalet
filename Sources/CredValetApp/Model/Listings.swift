import Foundation
import CredValetCore
import SwiftUI

/// One line of the activity table.
struct ActivityRow: Identifiable, Equatable {
    let id: String
    /// When it happened, as short as the table can say it.
    var time: String
    /// The same moment with nothing left out, for the entry read in full.
    var moment: String
    var outcome: AuditEntry.Outcome
    var operation: String
    var who: String
    var records: String
    /// The command or request, and what the daemon noted about it.
    var what: String
}

/// The audit log as the Activity page shows it.
enum ActivityListing {
    /// The most entries the page loads.
    static let limit = 500

    /// Rows for the table, newest first. `entries` are oldest first, as
    /// the daemon returns them.
    static func rows(
        _ entries: [AuditEntry], now: Date = Date(), timeZone: TimeZone = .current, locale: Locale = .current
    ) -> [ActivityRow] {
        entries.enumerated().reversed().map { index, entry in
            // A time that cannot be read as one is shown as it was written.
            let written = Shown.line(entry.time, limit: 40)
            return ActivityRow(
                // The position keeps rows apart even in a log someone
                // tampered with, where a sequence number may repeat.
                id: "\(entry.sequence)-\(index)",
                time: entry.date.map { Formatting.logTime($0, now: now, timeZone: timeZone, locale: locale) }
                    ?? written,
                moment: entry.date.map { Formatting.timestamp($0, timeZone: timeZone, locale: locale) } ?? written,
                outcome: entry.outcome,
                operation: Shown.line(entry.operation, limit: 40),
                who: Shown.line(entry.requester, limit: 80),
                records: entry.records.map { Shown.line($0, limit: 200) }.joined(separator: ", "),
                what: [entry.target, entry.detail].compactMap { $0 }.map { Shown.line($0, limit: 600) }
                    .joined(separator: " — "))
        }
    }

    static func title(_ outcome: AuditEntry.Outcome) -> String {
        switch outcome {
        case .allowed: return "Allowed"
        case .approved: return "Approved"
        case .denied: return "Denied"
        case .failed: return "Failed"
        case .changed: return "Changed"
        case .masked: return "Masked"
        }
    }

    static func icon(_ outcome: AuditEntry.Outcome) -> Icon {
        switch outcome {
        case .allowed: return .checkCircle
        case .approved: return .userBadgeCheck
        case .denied: return .prohibition
        case .failed: return .warningTriangle
        case .changed: return .editPencil
        case .masked: return .eyeClosed
        }
    }

    /// Refusals and failures stand out, and so does an answer that held
    /// a secret: nothing went wrong, and it is still something to look
    /// at. The rest is the ordinary run of things and is written as text
    /// is.
    static func color(_ outcome: AuditEntry.Outcome) -> Color {
        switch outcome {
        case .allowed, .approved, .changed: return Theme.textPrimary
        case .denied: return Theme.danger
        case .failed, .masked: return Theme.caution
        }
    }

    /// What the tag of an outcome says with its colour.
    static func tone(_ outcome: AuditEntry.Outcome) -> Tone {
        switch outcome {
        case .approved: return .good
        case .allowed: return .accent
        case .changed: return .neutral
        case .denied: return .danger
        case .failed, .masked: return .caution
        }
    }

    /// Whether the log's chain holds, in a sentence.
    static func verificationLine(_ verification: AuditVerification) -> String {
        if verification.intact {
            return verification.entries == 0
                ? "The log is empty."
                : "The log is intact: \(Formatting.count(verification.entries, "entry", plural: "entries")), none changed or removed."
        }
        return "The log has been altered: \(Shown.line(verification.problem ?? "unknown problem", limit: 300))"
    }
}

/// Approvals in effect, as the Approvals page and the menu show them.
enum GrantListing {
    /// What the approval covers, in the few words a table has room for.
    ///
    /// An approval limited to one purpose names it, as `credvalet grants` does:
    /// an SSH key approved for logging in as one user is approved for
    /// nothing else. Between the other two the difference matters as
    /// much: only "and programs" lets a program hold the secret.
    static func covers(_ grant: Grant) -> String {
        if let purpose = grant.purpose, !purpose.isEmpty {
            let shown = Shown.line(purpose, limit: 120)
            return shown.prefix(1).uppercased() + shown.dropFirst()
        }
        return grant.handsOver ? "Requests and programs" : "Requests only"
    }

    /// The same in a sentence, for the one who wants to know what the
    /// few words stand for.
    static func coversExplanation(_ grant: Grant) -> String {
        if let purpose = grant.purpose, !purpose.isEmpty {
            return "Only \(Shown.line(purpose, limit: 120)). The approval covers no other use of the record."
        }
        return grant.handsOver
            ? "Requests \(Brand.displayName) sends, and programs the requester starts. "
                + "Such a program gets the value itself and can pass it on."
            : "Requests \(Brand.displayName) sends itself. No program gets the value."
    }

    /// Who has the approval, how far it reaches and how much it was used,
    /// on one line: `claude-code (pid 4242) · Requests and programs · Used once`.
    static func line(_ grant: Grant) -> String {
        [Shown.line(grant.requesterLabel, limit: 80), covers(grant), uses(grant)].joined(separator: " · ")
    }

    static func uses(_ grant: Grant) -> String {
        switch grant.uses {
        case ..<1: return "Not used yet"
        case 1: return "Used once"
        default: return "Used \(grant.uses) times"
        }
    }

    /// `1 approval in effect`.
    static func summary(count: Int) -> String {
        switch count {
        case ..<1: return "No approvals in effect"
        case 1: return "1 approval in effect"
        default: return "\(count) approvals in effect"
        }
    }

    /// What ending approvals did, in the words `credvalet grants revoke` uses.
    static func ended(_ count: Int) -> String {
        "Ended \(Formatting.count(count, "approval"))."
    }

    /// The lengths "a while" can be set to, in seconds.
    static let durationChoices: [TimeInterval] = [
        5 * 60, 15 * 60, 30 * 60, 3600, 2 * 3600, 4 * 3600, 8 * 3600, 12 * 3600, 24 * 3600,
    ]

    /// The choices to offer, with the current length among them even if
    /// it was set to something else from the command line.
    static func durationChoices(including current: TimeInterval) -> [TimeInterval] {
        durationChoices.contains(current) ? durationChoices : (durationChoices + [current]).sorted()
    }
}
