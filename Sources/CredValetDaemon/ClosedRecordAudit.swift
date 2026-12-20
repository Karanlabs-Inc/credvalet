import Foundation
import CredValetCore

// What the audit log says about records that are closed to agents, and
// who gets to read it.
//
// A record that is off limits does not exist as far as a client can tell.
// The log names every record that is added, changed or used, so it has to
// keep that up in two places:
//
// - In the file, which any program running as the person can read. An
//   entry about a closed record is sealed when it is written: see
//   `AuditEntry.sealed`. `mark` decides which entries those are.
// - In what the daemon answers. A client is shown the log without those
//   entries, numbered as if they had never been written: see
//   `AuditLog.view`. `ClosedRecords.hides` decides which entries those are.
//
// A client is whatever talks to the socket, a person at a terminal
// included. That is the line `find` and `show` draw, and the log draws the
// same one: a log that told the terminal more would tell it to any program
// that calls `credvalet` from a shell. The person reads all of it in the
// app, which does not go through the socket.

/// The records that are closed to agents at one moment, for deciding what
/// of the log a client is shown.
struct ClosedRecords {
    private let ids: Set<UUID>
    private let names: Set<String>

    init(in vault: Vault) {
        let closed = vault.records.filter { $0.level == .offLimits }
        ids = Set(closed.map(\.id))
        names = Set(closed.map(\.ref.path))
    }

    func contains(_ id: UUID) -> Bool { ids.contains(id) }

    /// Whether an entry is kept from a client.
    ///
    /// A sealed entry always is: it was about a closed record when it was
    /// written. The rest are read against the records as they are now.
    ///
    /// An entry that carries the ids of its records goes by them. So a
    /// record that is closed later takes along what was written while it
    /// was open, under whatever name it had then, and a record that gets
    /// the name of another does not take along what was written about
    /// that one. A client's own refused attempt to add a record under a
    /// closed name is not about the closed record. It carries the id the
    /// new record would have had, and is shown like an attempt at any
    /// other name: left out, it would tell the client what the refusal
    /// took care not to.
    ///
    /// An entry from before ids were kept goes by name: it is about a
    /// closed record if a record that is closed now has a name it gives.
    /// That is a guess in both directions. See `SECURITY.md` for what it
    /// misses.
    func hides(_ entry: AuditEntry) -> Bool {
        if entry.sealed != nil { return true }
        if let recorded = entry.ids { return recorded.contains(where: ids.contains) }
        guard entry.records.contains(where: names.contains) else { return false }
        // A refused request to add a record names what the requester
        // asked for, and nothing about a record that is there. From a
        // client, that is its own words. From the app it is the person
        // adding a record, and the one they went on to add may be closed.
        let refusedAddition = (entry.operation == "add" || entry.operation == "import") && entry.outcome == .denied
        return !refusedAddition || entry.requester.hasPrefix("\(OwnerAccess.requester.label) (pid ")
    }

    /// Readies an entry for the log: gives it the ids of the records it is
    /// about, and says whether it is to be sealed.
    ///
    /// - Parameters:
    ///   - subjects: the records the entry is about, as the one writing
    ///     it has them. Whoever has them passes them: a name can go to
    ///     another record while a person is deciding, and some entries are
    ///     about a record that is not in the vault under its name at all,
    ///     because it was just removed, or was never added. Nil means the
    ///     records that have the entry's names now.
    /// - Returns: the entry, and true if any of its records is closed to
    ///   agents, as it was handed in or as the vault has it now.
    static func mark(_ entry: AuditEntry, about subjects: [Record]?, in vault: Vault) -> (entry: AuditEntry, closed: Bool) {
        let records = subjects ?? entry.records.compactMap { name in vault.records.first { $0.ref.path == name } }
        var entry = entry
        entry.ids = records.map(\.id)
        let closed = records.contains { $0.level == .offLimits || vault.record(id: $0.id)?.level == .offLimits }
        return (entry, closed)
    }
}

extension VaultState {
    /// The latest entries a client may see, oldest first.
    func auditEntriesForClients(limit: Int, ref: String?) -> [AuditEntry] {
        withAudit { audit, vault, _ in
            audit.view(limit: limit, matching: ref, hiding: ClosedRecords(in: vault).hides).entries
        }
    }

    /// Checks the chain, and answers in terms of the log a client is
    /// shown.
    ///
    /// The whole chain is checked, the sealed entries with it: whether the
    /// log was altered is for anyone to know. How many entries there are
    /// is not, and neither is where in the file something is wrong, so
    /// the count is of the entries a client may see, and what is wrong is
    /// placed after the last of those that checks out.
    func verifyAuditForClients() -> AuditVerification {
        withAudit { audit, vault, missing in
            let (checked, damage) = audit.examine()
            let shown = audit.view(limit: 0, upTo: checked, hiding: ClosedRecords(in: vault).hides).count
            var result = AuditVerification(
                intact: damage == nil, entries: shown, firstBadLine: damage?.line == nil ? nil : shown + 1,
                problem: damage?.withoutNumbers)
            if let missing, result.intact {
                result.intact = false
                result.problem = missing
            }
            return result
        }
    }

    /// Approvals in effect now, for a client. An approval names its
    /// record. One for a closed record should not exist: closing a record
    /// takes its approvals back. If one does, it is not listed.
    func activeGrantsForClients() -> [Grant] {
        read { vault in
            let closed = ClosedRecords(in: vault)
            return activeGrants().filter { !closed.contains($0.recordID) }
        }
    }
}
