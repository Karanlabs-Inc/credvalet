import Foundation
import CredValetCore
import CredValetDaemon

/// The words of an approval request: what the buttons say, what a yes
/// covers, and what the system is told when it asks for a fingerprint.
///
/// Kept apart from the views so the wording can be tested, and so the one
/// thing that must not drift, what "allow for a while" covers, is written
/// in one place.
enum ApprovalWording {
    /// Why a request was refused, as the daemon logs it.
    static let declined = "declined"
    static let unanswered = "nobody answered the approval request"
    static let quitting = "\(Brand.displayName) was quit before the request was answered"
    /// For a request the daemon took back. Nobody waits for this answer:
    /// the daemon has given its own, and logged why.
    static let withdrawn = "the request was withdrawn"

    /// Whether the daemon recognized the program as an agent.
    static func requesterKind(_ requester: Requester) -> String {
        requester.isAgent ? "Agent" : "Not a known agent"
    }

    /// What the one asking wants, under their name at the top of the
    /// panel. A change to the vault is not a use of a secret, and is not
    /// announced as one.
    static func headline(for request: ApprovalRequest) -> String {
        switch request.kind {
        case .use:
            return request.handsOver
                ? "Wants a secret handed to a program it starts"
                : "Wants permission to use a secret"
        case .change: return "Wants to change what is in your vault"
        case .session: return "Wants to use secrets for a while without asking"
        }
    }

    /// What stands above the daemon's words when a request can only be
    /// dismissed (`ApprovalRequest.notice`), and when a prompt takes no
    /// value (`SecretPrompt.notice`).
    static let noticeTitle = "This cannot be approved"
    static let secretNoticeTitle = "No value will be stored"

    /// The button that says yes to this request and nothing after it.
    ///
    /// A session is the exception: it is a request for a period of time, so
    /// its yes is named after what it grants.
    static func allowTitle(for request: ApprovalRequest) -> String {
        switch request.kind {
        case .use, .change: return "Allow once"
        case .session: return "Allow for \(Formatting.duration(request.duration))"
        }
    }

    /// The button that says yes for a while. Nil unless the daemon offers
    /// that, which it does not for a change or a record set to ask every time.
    static func rememberTitle(for request: ApprovalRequest) -> String? {
        guard request.rememberable else { return nil }
        return "Allow for \(Formatting.duration(request.duration))"
    }

    /// What "for a while" covers, in the daemon's own words, which are the
    /// words the terminal prompt uses: "for any program it starts", "for
    /// requests made through credvalet", "for SSH logins as 'deploy'".
    ///
    /// The daemon keeps the approval, so only it knows how far one
    /// reaches. An approval for SSH logins as one user covers nothing
    /// else, and the panel must not promise more or less than that.
    static func rememberScope(for request: ApprovalRequest) -> String? {
        guard request.rememberable else { return nil }
        return Shown.line(request.rememberScope, limit: 200)
    }

    /// The sentence under the buttons that spells the longer choice out.
    ///
    /// Its end is the part that must not be missed. A request the daemon
    /// makes itself never gives the secret away. A program that is handed
    /// the secret can read it and send it anywhere.
    static func rememberExplanation(for request: ApprovalRequest) -> String? {
        guard let title = rememberTitle(for: request), let scope = rememberScope(for: request) else { return nil }
        let who = Shown.line(request.requester.label, limit: 40)
        let what = request.records.count == 1 ? "this record" : "these records"
        let consequence = request.handsOver
            ? "Such a program gets the value itself and can pass it on."
            : "It never gets the value itself."
        return "“\(title)” lets \(who) use \(what) again without asking, \(scope). \(consequence)"
    }

    /// Completes the sentence the system shows when it asks for a
    /// fingerprint or the password: "CredValet is trying to …".
    ///
    /// Built from the requester's name and record names only. The action
    /// text comes from a client and has no place in a system dialog.
    static func presenceReason(for request: ApprovalRequest, remember: Bool) -> String {
        let who = Shown.line(request.requester.summary, limit: 60)
        let records = recordList(request.records)
        switch request.kind {
        case .use:
            guard !records.isEmpty else { return "approve a request from \(who)" }
            let period = remember && request.rememberable ? " for \(Formatting.duration(request.duration))" : ""
            // The weaker kind of use is named for what it is. The panel
            // can be covered or clicked by a program. This sentence is in
            // the system's own dialog.
            if request.handsOver {
                return "let \(who) hand \(records) to a program it starts\(period)"
            }
            return "let \(who) use \(records)\(period)"
        case .change:
            return records.isEmpty
                ? "approve a change asked for by \(who)"
                : "approve a change to \(records) asked for by \(who)"
        case .session:
            return "let \(who) use \(records.isEmpty ? "records" : records) for \(Formatting.duration(request.duration))"
        }
    }

    /// What the system's dialog says is being confirmed when a value was
    /// entered at a prompt. It says where the value came from, so a click
    /// on the wrong button shows up as the wrong sentence.
    static func presenceReason(for prompt: SecretPrompt, fromClipboard: Bool) -> String {
        let field = Shown.line(prompt.field, limit: 40)
        let source = fromClipboard ? "what is on the clipboard" : "the value you typed"
        return "store \(source) as '\(field)' of \(prompt.ref.path)"
    }

    /// `a/b`, `a/b, c/d`, `a/b, c/d and 3 more`.
    static func recordList(_ refs: [Ref], limit: Int = 2) -> String {
        guard !refs.isEmpty else { return "" }
        let shown = refs.prefix(limit).map(\.path).joined(separator: ", ")
        return refs.count > limit ? "\(shown) and \(refs.count - limit) more" : shown
    }

    /// The line that says how many requests are queued behind this one.
    static func waitingLine(_ count: Int) -> String? {
        switch count {
        case ..<1: return nil
        case 1: return "1 more request is waiting"
        default: return "\(count) more requests are waiting"
        }
    }

    /// Shown when the fingerprint or password was not given.
    ///
    /// - Parameter storing: the answer was a value to store, not a yes.
    static func presenceFailure(_ message: String, storing: Bool = false) -> String {
        // The system's own messages end in a full stop. This sentence
        // brings its own.
        var reason = Shown.line(message, limit: 200)
        while reason.hasSuffix(".") { reason.removeLast() }
        return storing
            ? "Nothing was stored: \(reason). You can try again or cancel."
            : "Nothing was approved: \(reason). You can try again or deny."
    }
}

/// Turns what a person entered for a secret into the bytes to store.
enum SecretEntry {
    /// What was typed or pasted into the field. Spaces and line breaks
    /// around a value are an accident of copying, never part of a key.
    static func bytes(typed text: String) -> Data? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : Data(trimmed.utf8)
    }

    /// The clipboard's text, for values with several lines such as a
    /// private key. Only the line breaks at the ends are dropped, as the
    /// daemon does when it reads the clipboard itself.
    static func bytes(clipboard text: String?) -> Data? {
        guard let text else { return nil }
        let trimmed = text.trimmingCharacters(in: .newlines)
        return trimmed.isEmpty ? nil : Data(trimmed.utf8)
    }
}
