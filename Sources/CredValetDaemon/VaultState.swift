import Foundation
import CredValetCore

/// The daemon's shared state: the vault, the audit log, current grants and
/// rate-limit counters, behind one lock.
///
/// Critical sections are short. Nothing that waits on a person, the network
/// or a child process runs while the lock is held.
final class VaultState: @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let vault: Vault
    private let audit: AuditLog
    private var grants: [Grant] = []
    private var rates = RateWindow()
    /// Audit entries that could not be written, and the time of the first.
    private var unwritten: (count: Int, since: String)?
    /// The same for entries about records that are closed to agents. They
    /// are counted apart: a client is told of the others only.
    private var unwrittenClosed: (count: Int, since: String)?
    private let log: @Sendable (String) -> Void
    /// Called after records, approvals or the audit log change. Set once,
    /// before the daemon starts serving.
    var onChange: @Sendable () -> Void = {}

    init(vault: Vault, audit: AuditLog, log: @escaping @Sendable (String) -> Void) {
        self.vault = vault
        self.audit = audit
        self.log = log
    }

    /// Reads from the vault.
    func read<T>(_ body: (Vault) throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body(vault)
    }

    /// Changes the vault and writes it to disk. If the body throws, the
    /// in-memory state is restored and nothing is written.
    func write<T>(_ body: (Vault) throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        let before = vault.contents
        do {
            let result = try body(vault)
            try vault.save()
            onChange()
            return result
        } catch {
            vault.restore(before)
            throw error
        }
    }

    // MARK: Audit

    /// Appends an entry about something that is over: a refusal, a change
    /// that was made, a request that failed. If it cannot be written, that
    /// is reported and not thrown. What the entry says has happened either
    /// way, and a refusal stays a refusal.
    ///
    /// - Parameter subjects: the records the entry is about, if the names
    ///   in it do not say. See `ClosedRecords.mark`.
    func record(_ entry: AuditEntry, about subjects: [Record]? = nil) {
        lock.lock()
        defer { lock.unlock() }
        do {
            try append(entry, about: subjects)
        } catch {
            log("audit log: \(error)")
        }
        onChange()
    }

    /// Appends the entry that stands before a use, and throws if it cannot
    /// be written.
    ///
    /// The use has not happened yet, so it can still be refused, and it is:
    /// whoever can make the log unwritable for a while would otherwise use
    /// a secret and leave a log that looks whole. Call this last, right
    /// before the use.
    ///
    /// - Parameter used: the records whose secrets the use puts to work.
    ///   Each has the time noted as its last use.
    /// - Parameter subjects: as for `record`.
    func recordBeforeUse(_ entry: AuditEntry, of used: [UUID] = [], about subjects: [Record]? = nil) throws {
        lock.lock()
        defer { lock.unlock() }
        do {
            try append(entry, about: subjects)
        } catch {
            log("audit log: \(error)")
            throw CredValetError.storage(
                "\(CredValetError.wrap(error).message). Nothing is used while a use cannot be recorded.")
        }
        noteUse(of: used)
        onChange()
    }

    /// Keeps the time of the last use with the records. The log is what
    /// says a use happened, and it has been written by now. This is the
    /// convenience of seeing it on the record, so a vault that cannot be
    /// written does not stop the use.
    private func noteUse(of ids: [UUID]) {
        guard !ids.isEmpty, vault.noteUse(of: ids) else { return }
        do {
            try vault.save()
        } catch {
            log("the time of the last use was not stored: \(error)")
        }
    }

    /// Gives records written before they kept their last use the time the
    /// audit log has for them. Does nothing the second time.
    func fillInLastUses() {
        lock.lock()
        defer { lock.unlock() }
        guard !vault.contents.settings.lastUsesFilledIn else { return }
        let before = vault.contents
        vault.fillInLastUses(audit.lastUses())
        do {
            try vault.save()
        } catch {
            // Tried again the next time the daemon starts.
            vault.restore(before)
            log("the times of last use were not stored: \(error)")
        }
    }

    /// Writes an entry. One that cannot be written is counted, and a note
    /// of how many are missing goes into the log as soon as the log takes
    /// it again: before the next entry, or when someone looks at the log.
    /// A log that was put out of reach for a while says so itself.
    ///
    /// The count is kept in memory. It does not outlive the daemon.
    ///
    /// An entry about a record that is closed to agents is sealed in the
    /// file, and so is the note that one is missing.
    private func append(_ entry: AuditEntry, about subjects: [Record]? = nil) throws {
        let (entry, closed) = ClosedRecords.mark(entry, about: subjects, in: vault)
        do {
            try noteWhatIsMissing()
            try audit.append(entry, closed: closed)
        } catch {
            if closed {
                unwrittenClosed = ((unwrittenClosed?.count ?? 0) + 1, unwrittenClosed?.since ?? entry.time)
            } else {
                unwritten = ((unwritten?.count ?? 0) + 1, unwritten?.since ?? entry.time)
            }
            throw error
        }
    }

    private func noteWhatIsMissing() throws {
        func note(_ detail: String, closed: Bool) throws {
            try audit.append(
                AuditEntry(
                    requester: Brand.name, processID: getpid(), operation: "audit", outcome: .failed, detail: detail,
                    ids: []),
                closed: closed)
        }
        if let gap = unwritten {
            try note(Self.describe(gap), closed: false)
            unwritten = nil
        }
        if let gap = unwrittenClosed {
            try note(Self.describe(gap, closed: true), closed: true)
            unwrittenClosed = nil
        }
    }

    private static func describe(_ gap: (count: Int, since: String), closed: Bool = false) -> String {
        let what = closed ? " about a record that is closed to agents" : ""
        let which = closed ? " about records that are closed to agents" : ""
        return "the log could not be written: "
            + (gap.count == 1 ? "1 entry\(what) is" : "\(gap.count) entries\(which) are")
            + " missing from \(gap.since) on"
    }

    /// Everything the daemon could not write, as the person is told of it.
    private var everythingUnwritten: (count: Int, since: String)? {
        guard let first = [unwritten, unwrittenClosed].compactMap({ $0 }).min(by: { $0.since < $1.since }) else {
            return nil
        }
        return ((unwritten?.count ?? 0) + (unwrittenClosed?.count ?? 0), first.since)
    }

    /// The log and the vault under one lock, for what a client is shown of
    /// the log: see ClosedRecordAudit.swift.
    ///
    /// - Parameter body: also gets what there is to say about entries that
    ///   could not be written, as far as a client is told.
    func withAudit<T>(_ body: (AuditLog, Vault, _ missing: String?) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        try? noteWhatIsMissing()
        return body(audit, vault, unwritten.map { Self.describe($0) })
    }

    /// The latest entries, all of them, as the person in the app reads
    /// them. A client gets `auditEntriesForClients`.
    func auditEntries(limit: Int, ref: String?) -> [AuditEntry] {
        lock.lock()
        defer { lock.unlock() }
        try? noteWhatIsMissing()
        return (try? audit.entries(limit: limit, matching: ref)) ?? []
    }

    /// Checks the chain. A log that is whole on disk is still not intact
    /// while the daemon holds entries it could not write to it.
    ///
    /// For the person in the app. A client gets `verifyAuditForClients`.
    func verifyAudit() -> AuditVerification {
        lock.lock()
        defer { lock.unlock() }
        try? noteWhatIsMissing()
        var result = audit.verify()
        if let gap = everythingUnwritten, result.intact {
            result.intact = false
            result.problem = Self.describe(gap)
        }
        return result
    }

    // MARK: Grants

    func activeGrants(now: Date = Date()) -> [Grant] {
        lock.lock()
        defer { lock.unlock() }
        grants.removeAll { !$0.isActive(at: now) }
        return grants
    }

    func hasGrant(recordID: UUID, scope: String, use: SecretUse, purpose: String? = nil, now: Date = Date()) -> Bool {
        activeGrants(now: now).contains {
            $0.recordID == recordID && $0.requesterScope == scope && $0.covers(use, purpose: purpose)
        }
    }

    func noteUse(recordID: UUID, scope: String) {
        lock.lock()
        defer { lock.unlock() }
        for index in grants.indices where grants[index].recordID == recordID && grants[index].requesterScope == scope {
            grants[index].uses += 1
        }
    }

    /// Adds a grant, replacing an earlier one for the same record,
    /// requester and purpose.
    @discardableResult
    func addGrant(
        record: Record, requester: Requester, duration: TimeInterval, session: String? = nil, handsOver: Bool,
        purpose: String? = nil
    ) -> Grant {
        lock.lock()
        defer { lock.unlock() }
        grants.removeAll {
            $0.recordID == record.id && $0.requesterScope == requester.scope && $0.purpose == purpose
        }
        let grant = Grant(
            recordID: record.id, ref: record.ref, requesterScope: requester.scope,
            requesterLabel: requester.summary, expiresAt: Date().addingTimeInterval(duration), session: session,
            handsOver: handsOver, purpose: purpose)
        grants.append(grant)
        onChange()
        return grant
    }

    /// Removes grants by grant id or session id; all of them if `id` is nil.
    func revokeGrants(id: String?) -> Int {
        lock.lock()
        defer { lock.unlock() }
        let before = grants.count
        if let id {
            grants.removeAll { $0.id == id || $0.session == id }
        } else {
            grants.removeAll()
        }
        if grants.count != before { onChange() }
        return before - grants.count
    }

    func revokeGrants(recordID: UUID) {
        lock.lock()
        defer { lock.unlock() }
        let before = grants.count
        grants.removeAll { $0.recordID == recordID }
        if grants.count != before { onChange() }
    }

    /// Keeps grants pointing at the right name after a record is renamed.
    func renameGrants(recordID: UUID, to ref: Ref) {
        lock.lock()
        defer { lock.unlock() }
        for index in grants.indices where grants[index].recordID == recordID {
            grants[index].ref = ref
        }
    }

    // MARK: Rate limits

    func isOverLimit(_ key: String, limit: Int) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return rates.count(key) >= limit
    }

    /// Takes a place under a limit for a request that is being decided,
    /// or returns nil if the limit is used up. Looking and taking are one
    /// step, so requests made at the same moment cannot all find room.
    /// The place has to be settled or released.
    func holdRate(_ key: String, limit: Int) -> UUID? {
        lock.lock()
        defer { lock.unlock() }
        return rates.hold(key, limit: limit)
    }

    /// The requests went ahead: their places count for the next minute.
    func settleRates(_ places: [String: UUID]) {
        lock.lock()
        defer { lock.unlock() }
        for (key, place) in places { rates.settle(key, place: place) }
    }

    /// The requests did not go ahead: their places are free again.
    func releaseRates(_ places: [String: UUID]) {
        lock.lock()
        defer { lock.unlock() }
        for (key, place) in places { rates.release(key, place: place) }
    }
}
