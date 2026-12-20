import Foundation
import CredValetCore

// A value short enough to be found by trying, in a record whose secret is
// sent in requests, is something the person who stores it should hear
// about: see `GuessableValue`. They hear it where they are asked, in the
// prompt for the change. Nothing here goes into a reply, an error or the
// audit log, which a requester reads. To an agent the length of a secret
// is unknown, and it stays so.

extension Daemon {
    /// Whether a record's secret is sent in requests: through `http` or
    /// the proxy, to the hosts it names. A value that is only ever handed
    /// to a program is held by that program, and there is nothing left to
    /// guess.
    static func isSentInRequests(_ record: Record) -> Bool {
        record.kind.isSentInRequests && !record.hosts.isEmpty
    }

    /// The line a prompt carries for a value that can be guessed.
    ///
    /// - Parameter field: the field the value is for, nil for the
    ///   record's secret.
    static func guessableNote(field: String?) -> String {
        "note: " + GuessableValue.sentence(about: field.map { "the value of '\($0)' is" } ?? "this value is")
    }

    /// The line a prompt for several records carries, naming those whose
    /// values can be guessed.
    static func guessableNote(records refs: [Ref]) -> String {
        var names = refs.prefix(5).map(\.path).joined(separator: ", ")
        if refs.count > 5 { names += " and \(refs.count - 5) more" }
        return "note: " + GuessableValue.sentence(
            about: refs.count == 1 ? "the value of \(names) is" : "the values of \(names) are")
    }

    /// The lines a prompt has to have room for, for values that are in
    /// hand before the person is asked: one for each, weak or not.
    ///
    /// Whether a prompt fits is something the requester is told, since a
    /// prompt that cannot be shown in full is refused. If the room were
    /// taken only when a value is weak, that refusal would tell a
    /// requester that had the value taken from the clipboard which kind
    /// it was. So the room is taken for every such value, and the answer
    /// does not depend on what the value is.
    static func roomForGuessableNotes(_ inputs: [SecretInput], in record: Record) -> [String] {
        guard isSentInRequests(record) else { return [] }
        return inputs.filter { !$0.isTyped && $0.source != .generateSSHKey }.map { guessableNote(field: $0.field) }
    }

    /// The lines for the values that are weak, among those in hand.
    ///
    /// - Parameter fields: the fields whose values were found to be weak,
    ///   as `fill` names them, nil for the record's secret.
    static func guessableNotes(fields: [String?], in record: Record) -> [String] {
        guard isSentInRequests(record) else { return [] }
        return fields.map { guessableNote(field: $0) }
    }

    /// The names of the record's secret fields whose values can be
    /// guessed, for a record that is about to get its first host.
    func guessableFields(of record: Record) -> [String] {
        record.fields.filter(\.isSecret).map(\.name).filter { name in
            guard let value = try? state.read({ try $0.revealValue(of: record, field: name) }) else { return false }
            return GuessableValue.isGuessable(value)
        }
    }
}
