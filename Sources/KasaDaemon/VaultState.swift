import Foundation
import KasaCore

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

    /// Appends to the audit log. A failure to log is reported, not thrown:
    /// by the time an entry is written the decision it records has been made.
    func record(_ entry: AuditEntry) {
        lock.lock()
        defer { lock.unlock() }
        do {
            try audit.append(entry)
        } catch {
            log("audit log: \(error)")
        }
        onChange()
    }

    func auditEntries(limit: Int, ref: String?) -> [AuditEntry] {
        lock.lock()
        defer { lock.unlock() }
        return (try? audit.entries(limit: limit, matching: ref)) ?? []
    }

    func verifyAudit() -> AuditVerification {
        lock.lock()
        defer { lock.unlock() }
        return audit.verify()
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

    func noteRateEvent(_ key: String) {
        lock.lock()
        defer { lock.unlock() }
        rates.record(key)
    }
}
