import Foundation
import CredValetCore
import CredValetDaemon

/// What the app says to a person who is typing a value that could be
/// found by trying, into a record whose secret is sent in requests.
///
/// A note next to the field, there for as long as it is true of what is in
/// the field. It does not stand in the way of saving: a short password may
/// be all a service offers, and the person is the one to decide. The rule
/// and the words are `GuessableValue`'s, the same wherever they are shown.
///
/// It is on the person's screen and nowhere else. No requester is told.
enum GuessableNote {
    /// For a value typed into one of the app's own forms.
    ///
    /// - Parameter sentInRequests: whether the record names hosts its
    ///   secret goes to. A value that is only handed to programs is held
    ///   by them, and there is nothing left to guess.
    static func text(typed: String, sentInRequests: Bool) -> String? {
        guard sentInRequests, let bytes = SecretEntry.bytes(typed: typed), GuessableValue.isGuessable(bytes) else {
            return nil
        }
        return GuessableValue.note
    }

    /// For a value that replaces one of a record's.
    static func text(typed: String, replacingIn record: RecordInfo) -> String? {
        text(typed: typed, sentInRequests: record.kind.isSentInRequests && !record.hosts.isEmpty)
    }

    /// For a value typed at the prompt a requester asked for. The daemon
    /// could say nothing about it when it built the prompt: the value was
    /// not there yet.
    static func text(typed: String, for prompt: SecretPrompt) -> String? {
        SecretEntry.bytes(typed: typed).flatMap { prompt.note(about: $0) }
    }
}
