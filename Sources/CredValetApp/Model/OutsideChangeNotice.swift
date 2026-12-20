import Foundation
import CredValetCore
import CredValetDaemon

/// The words of the notice that stays on screen after the vault file or
/// its key was changed from outside while the app ran: what was changed,
/// when, and that the app put its own back.
///
/// Kept apart from the view so the wording can be tested. The daemon says
/// the same in its log and in the audit log, in its own words; these are
/// the words for a person who opens a window and was not expecting this.
struct OutsideChangeNotice: Equatable {
    /// How many changes are written out. A program that swaps the file in
    /// a loop must not push everything else off the window: the rest is
    /// counted here and listed on the Activity page.
    static let spelledOut = 3

    /// What the menu bar item says to someone who cannot see its picture.
    static let menuBarLabel = "\(Brand.displayName): the vault or its key was changed from outside"

    var title: String
    /// One line a change, the newest first.
    var lines: [String]
    /// How many more there were, or nil if all are written out.
    var earlier: String?
    var advice: String
    /// False while something is still not the app's own.
    var isPutBack: Bool

    /// Nil if nothing was changed.
    init?(
        _ changes: [OutsideChange], now: Date = Date(), timeZone: TimeZone = .current, locale: Locale = .current
    ) {
        guard !changes.isEmpty else { return nil }
        // What counts is how each of the two stands now. A file that
        // could not be written and was written half a minute later is
        // back.
        var latest: [OutsideChange.Subject: OutsideChange] = [:]
        for change in changes { latest[change.subject] = change }
        isPutBack = latest.values.allSatisfy(\.isPutBack)
        title = isPutBack
            ? "Changed from outside. \(Brand.displayName) put its own back."
            : "Changed from outside. \(Brand.displayName) could not put its own back."
        lines = changes.suffix(Self.spelledOut).reversed().map {
            Self.line($0, now: now, timeZone: timeZone, locale: locale)
        }
        let rest = changes.count - lines.count
        earlier = rest > 0
            ? "And \(Formatting.count(rest, "change")) before \(lines.count == 1 ? "this" : "these"). "
                + "The Activity page lists them all."
            : nil
        advice = Self.advice
    }

    /// What a person is to make of it. The app cannot know who did it,
    /// so it says what follows either way: it was not the app, and it
    /// was something that runs as them. Deleting and swapping give no
    /// secret away, and saying so keeps a person from thinking that all
    /// their keys must be changed over a deleted file.
    static let advice =
        "If you did not do this yourself, a program running as you did. No secret was given to it by this."

    /// When, what, and what the app did about it.
    static func line(
        _ change: OutsideChange, now: Date = Date(), timeZone: TimeZone = .current, locale: Locale = .current
    ) -> String {
        let time = Formatting.logTime(change.time, now: now, timeZone: timeZone, locale: locale)
        return "\(time): \(what(change)) \(outcome(change))"
    }

    /// What was found. It does not say who did it.
    static func what(_ change: OutsideChange) -> String {
        switch (change.subject, change.keyStore, change.finding) {
        case (.vault, _, .deleted): return "The vault file was deleted."
        case (.vault, _, _): return "The vault file was replaced."
        case (.key, "file"?, .deleted): return "The key file was deleted."
        case (.key, "file"?, _): return "The key file was replaced."
        case (.key, _, .deleted): return "The vault's key was deleted from the keychain."
        case (.key, _, .replaced): return "The vault's key in the keychain was replaced."
        case (.key, _, .placeTaken):
            return "An item that is not \(Brand.displayName)'s was found in the place of the vault's key in the "
                + "keychain."
        case (.key, _, .unreadable):
            return "The vault's key in the keychain was changed, so that macOS would ask you before giving it "
                + "to \(Brand.displayName)."
        }
    }

    /// What the app did about it.
    static func outcome(_ change: OutsideChange) -> String {
        if let problem = change.problem {
            // The daemon's own words, which may quote the system.
            var reason = Shown.line(problem, limit: 300)
            if !reason.hasSuffix(".") { reason += "." }
            return "\(Brand.displayName) could not put its own back: \(reason)"
        }
        if let kept = change.kept, change.subject == .key {
            // An item another program made is not the app's to remove:
            // the keychain would ask the person, and the app never has
            // it ask by itself. The person can remove it, and is told
            // which of the two it is.
            //
            // The app's key was either stored beside it just now, or it
            // was there from before and what changed is the other item.
            let own = change.finding == .placeTaken
                ? "\(Brand.displayName)'s own key is untouched, in a second item beside it."
                : "\(Brand.displayName) put its own key back, in a second item beside it."
            return own + " The item it found "
                + "is another program's and still there, because removing it takes you: in Keychain Access, "
                + "delete the item whose account is exactly \"\(Shown.line(kept, limit: 200))\"."
        }
        if change.finding == .placeTaken {
            return "\(Brand.displayName) removed it and put its own key back."
        }
        if let kept = change.kept {
            return "\(Brand.displayName) put its own back and kept what it found as \(Shown.line(kept, limit: 120))."
        }
        return "\(Brand.displayName) put its own back."
    }
}
