import Foundation
import CredValetCore

// A program that uses a secret through `http` or the proxy never holds it.
// It can still test a guess of it, where the record's host sends back what
// it is sent: the program puts its guess in the request, and the answer
// comes back with the guess replaced by the marker if it was right. Many
// guesses fit in one request.
//
// Masking cannot be done without saying that there was something to mask,
// so this is not closed. What is done here is the rest: every answer that
// held the secret is written to the audit log, and an approval that was
// given before the person knew about it does not let it go on unattended.
// What "ended" and "told" mean is in SECURITY.md, under "Known limits".

/// What the daemon remembers about answers that held the secret they were
/// asked for with: whose approval ended because of one, and who has been
/// told since.
///
/// Kept in memory, as approvals are. Both are gone when the daemon stops.
final class MaskedAnswers: @unchecked Sendable {
    /// What an approval is about: one requester and one record.
    private struct Key: Hashable {
        var scope: String
        var recordID: UUID
    }

    /// An approval that ended, and what the person knows of it.
    private struct Ended {
        /// The host whose answer ended it.
        var host: String
        /// A prompt has been built with the line about it.
        var shown = false
    }

    private let lock = NSLock()
    /// The approvals that ended. Each stays until the person has approved
    /// something that lasts with the line about it in view.
    private var pending: [Key: Ended] = [:]
    /// The hosts the person has been told about, and until when that
    /// counts for what they approved then.
    private var told: [Key: [String: Date]] = [:]

    /// Whether the person approved this requester's use of the record with
    /// the line about this host in view, and that approval's time is not
    /// up.
    func isTold(scope: String, recordID: UUID, host: String, now: Date = Date()) -> Bool {
        lock.withLock {
            let key = Key(scope: scope, recordID: recordID)
            guard var hosts = told[key] else { return false }
            hosts = hosts.filter { $0.value > now }
            told[key] = hosts.isEmpty ? nil : hosts
            return hosts[host] != nil
        }
    }

    /// The host the next prompt has to name, if an approval of this
    /// requester for the record ended and the person has not been told.
    func pendingHost(scope: String, recordID: UUID) -> String? {
        lock.withLock { pending[Key(scope: scope, recordID: recordID)]?.host }
    }

    /// The same, for a prompt that is about to say so.
    func hostToShow(scope: String, recordID: UUID) -> String? {
        lock.withLock {
            let key = Key(scope: scope, recordID: recordID)
            pending[key]?.shown = true
            return pending[key]?.host
        }
    }

    /// Notes that an approval ended because of an answer from `host`. The
    /// first host stays the one that is named: it is what ended the
    /// approval.
    func setPending(scope: String, recordID: UUID, host: String) {
        lock.withLock {
            let key = Key(scope: scope, recordID: recordID)
            if pending[key] == nil { pending[key] = Ended(host: host) }
        }
    }

    /// The person approved something that lasts, with the line in view.
    /// An approval that ended while they were looking at a prompt without
    /// the line is not one they have been told about.
    func settle(scope: String, recordID: UUID, until: Date) {
        lock.withLock {
            let key = Key(scope: scope, recordID: recordID)
            guard let ended = pending[key], ended.shown else { return }
            pending[key] = nil
            told[key, default: [:]][ended.host] = until
        }
    }
}

extension Daemon {
    /// A host as an entry and a prompt name it: with its port when that
    /// is not the usual one for the scheme.
    static func hostLabel(scheme: String, host: String, port: Int?) -> String {
        guard let port, port != HostPattern.defaultPort(for: scheme) else { return host }
        return "\(host):\(port)"
    }

    /// Writes down that the answer to a request held the secret of
    /// `record`, and ends what was approved without knowing it.
    ///
    /// Called once for a request, however many places were masked. The
    /// answer may still be on its way to the requester: this cannot take
    /// it back, and the mask in it has told what it tells. What it stops
    /// is the next request going out unasked.
    ///
    /// Nothing ends for a record at level `open`, which is never asked
    /// about, nor where nothing was remembered: a request approved once
    /// was that request. The entry is then all there is.
    ///
    /// - Parameter underCommand: the request was made by a command that
    ///   was approved once for all its requests. That approval counts as
    ///   a remembered one, since it lets requests go on unasked.
    func answerHeldSecret(
        of record: Record, requester: Requester, operation: String, target: String, host: String, underCommand: Bool
    ) {
        var ended = false
        if record.level != .open,
           !maskedAnswers.isTold(scope: requester.scope, recordID: record.id, host: host) {
            // A command whose approval already ended is asked about one
            // request at a time. There is nothing of it left to end.
            let standing = underCommand
                && maskedAnswers.pendingHost(scope: requester.scope, recordID: record.id) == nil
            let grants = state.endGrants(recordID: record.id, scope: requester.scope)
            ended = standing || !grants.isEmpty
            if ended {
                maskedAnswers.setPending(scope: requester.scope, recordID: record.id, host: host)
            }
        }
        // The use has its own entry, written before the request went out.
        // This one is about what came back.
        state.record(AuditEntry(
            requester: requester.summary, processID: requester.processID, operation: operation,
            records: [record.ref.path], target: target, outcome: .masked,
            detail: "the answer from \(host) contained the secret, and it was masked"
                + (ended ? ". The approval this requester had for the record has ended." : "")),
            about: [record])
    }

    /// Whether what a command was approved for at its start is not to be
    /// relied on for these uses: an answer held the secret of one of
    /// them, and the person has not approved anything lasting since.
    func standingApprovalEnded(for uses: [IntendedUse], requester: Requester) -> Bool {
        uses.contains { maskedAnswers.pendingHost(scope: requester.scope, recordID: $0.record.id) != nil }
    }

    /// The lines a prompt about these records begins with when an approval
    /// for one of them ended because an answer held its secret.
    ///
    /// The person gave that approval before they could know. This is
    /// where they are told, in the prompt that asks for it again, and a
    /// prompt these lines do not fit in is not shown, like any other.
    func maskedAnswerLines(for records: [Record], requester: Requester) -> [String] {
        var seen = Set<UUID>()
        return records.filter { seen.insert($0.id).inserted }.compactMap { record in
            guard let host = maskedAnswers.hostToShow(scope: requester.scope, recordID: record.id) else { return nil }
            return "An answer from \(host) contained the secret of \(record.ref), and \(Brand.name) masked it. "
                + "A service that sends a key back can be used to try guesses of it, "
                + "so the approval you gave has ended and you are asked again."
        }
    }

    /// Notes a yes to a prompt that carried those lines.
    ///
    /// A yes to something that lasts, be it an approval for a while, a
    /// command or a session, was given knowing what the host does. Masked
    /// answers from that host do not end it again, for as long as an
    /// approval lasts. A yes to one request is a yes to that request, and
    /// the next one is asked about with the same lines.
    ///
    /// - Parameter lasting: whether the yes covers more than one request.
    func approvedAfterMaskedAnswer(
        _ records: [Record], lasting: Bool, requester: Requester, duration: TimeInterval
    ) {
        // A requester that cannot be told from the next one holds no
        // approval, and is not excused from anything either.
        guard lasting, requester.canHoldApprovals else { return }
        for record in records {
            maskedAnswers.settle(
                scope: requester.scope, recordID: record.id, until: Date().addingTimeInterval(duration))
        }
    }
}
