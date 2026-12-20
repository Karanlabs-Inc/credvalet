import Foundation
import CredValetCore

/// Where a change to the vault comes from.
enum ChangeOrigin {
    /// A client on the socket. A person is asked before anything changes.
    case client
    /// The app's windows. Nobody is asked, and the person confirms that
    /// they are there before anything changes.
    case owner
}

extension Daemon {
    /// What the app does for the person in front of it.
    public var owner: OwnerAccess { OwnerAccess(daemon: self) }

    /// Posted when records, approvals or the audit log change, on no
    /// particular thread. The app refreshes what it shows.
    public static let didChangeNotification = Notification.Name("\(Brand.bundleIdentifier).didChange")
}

/// The vault as its owner sees it, for the app.
///
/// Nothing here can be reached from the socket, and that is the point of
/// keeping it apart. This is the one place where
///
/// - a secret's value leaves the daemon as itself (`reveal`, `copy`), and
/// - the vault changes without an approval prompt, because the person
///   making the change is the one who would be asked.
///
/// Both happen only after the person has shown that they are there. The
/// app's windows are not proof of that: a program that is allowed to
/// control the screen can click a button and fill in a form. So a value
/// is not shown, and a record does not get another host, a lower level or
/// a different secret, until a fingerprint or the password says a person
/// wants it. Taking approvals away is the one thing that needs neither.
///
/// Records that are off limits to agents are visible here like any other.
/// Everything done here is written to the audit log.
public struct OwnerAccess: Sendable {
    let daemon: Daemon

    /// How the audit log names the person working in the app.
    static var requester: Requester {
        Requester(label: "\(Brand.name)-app", isAgent: false, processID: getpid(), rootProcessID: getpid())
    }

    // MARK: Records

    /// Every record, by name.
    public func records() -> [RecordInfo] {
        daemon.state.read { $0.records }.sorted { $0.ref.path < $1.ref.path }.map(RecordInfo.init)
    }

    public func record(_ ref: Ref) throws -> RecordInfo {
        RecordInfo(try daemon.visibleRecord(ref, origin: .owner))
    }

    // Every change waits for the person to confirm that they are there,
    // which can take as long as a person takes. So each one is `async` and
    // does its waiting on a thread of its own, never on the caller's: the
    // caller is usually the main thread of the app.

    /// Creates a record. Values are passed along, taken from the clipboard,
    /// or generated; asking for them at a prompt makes no sense here.
    @discardableResult
    public func add(_ draft: RecordDraft, secrets: [SecretInput] = []) async throws -> RecordInfo {
        try Self.refuseTyped(secrets)
        return try await change { daemon in
            try daemon.add(Add(record: draft, secrets: secrets), requester: Self.requester, origin: .owner)
        }
    }

    /// Sets or replaces one secret field.
    ///
    /// - Parameter expiresAt: when the service stops taking the new value.
    ///   A new main secret does not keep the date of the one it replaces.
    @discardableResult
    public func setSecret(_ ref: Ref, _ secret: SecretInput, expiresAt: Date? = nil) async throws -> RecordInfo {
        try Self.refuseTyped([secret])
        return try await change { daemon in
            try daemon.setSecret(
                SetSecret(ref: ref, secret: secret, expiresAt: expiresAt), requester: Self.requester, origin: .owner)
        }
    }

    @discardableResult
    public func edit(_ ref: Ref, _ changes: RecordChanges) async throws -> RecordInfo {
        try await change { daemon in
            try daemon.edit(Edit(ref: ref, changes: changes), requester: Self.requester, origin: .owner)
        }
    }

    public func remove(_ ref: Ref) async throws {
        try await change { daemon in
            _ = try daemon.remove(Remove(ref: ref), requester: Self.requester, origin: .owner)
        }
    }

    /// Creates many records at once, as from an environment file.
    public func importRecords(_ items: [Add], overwrite: Bool = false) async throws -> ImportRecords.Reply {
        try await change { daemon in
            try daemon.importRecords(
                ImportRecords(items: items, overwrite: overwrite), requester: Self.requester, origin: .owner)
        }
    }

    private static func refuseTyped(_ secrets: [SecretInput]) throws {
        if secrets.contains(where: \.isTyped) {
            throw CredValetError.invalid("the app passes a value itself; it does not ask for one at a prompt")
        }
    }

    /// Runs a change away from the caller's thread and hands back what it
    /// gives.
    private func change<Value: Sendable>(_ work: @escaping @Sendable (Daemon) throws -> Value) async throws -> Value {
        let daemon = self.daemon
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result { try work(daemon) })
            }
        }
    }

    // MARK: Values

    /// The value of a secret field, for showing to the person.
    ///
    /// Asks the person to confirm they are there first. A record marked
    /// write-once never gives its value back, here or anywhere.
    public func reveal(_ ref: Ref, field: String? = nil) async throws -> Data {
        try await value(of: ref, field: field, operation: "reveal", reason: "show the value of \(ref.path)")
    }

    /// Puts the value of a secret field on the clipboard, marked as
    /// sensitive, and takes it off again after `lifetime` seconds.
    public func copy(_ ref: Ref, field: String? = nil, lifetime: TimeInterval = 30) async throws {
        let data = try await value(of: ref, field: field, operation: "copy", reason: "copy the value of \(ref.path)")
        guard let text = String(data: data, encoding: .utf8) else {
            throw CredValetError.failed("the value of \(ref) is not text and cannot be copied")
        }
        await MainActor.run { Clipboard.copyConcealed(text, lifetime: lifetime) }
    }

    /// The value behind `reveal` and `copy`, with the entry in the log
    /// that goes with it. Not private, so that a test can take the path
    /// of `copy` without putting anything on the clipboard.
    func value(of ref: Ref, field: String?, operation: String, reason: String) async throws -> Data {
        let record = try daemon.visibleRecord(ref, origin: .owner)
        let name = field ?? record.kind.primarySecretName
        func note(_ outcome: AuditEntry.Outcome, _ detail: String) {
            daemon.state.record(
                AuditEntry(
                    requester: Self.requester.summary, processID: Self.requester.processID, operation: operation,
                    records: [record.ref.path], outcome: outcome, detail: detail),
                about: [record])
        }
        guard !record.writeOnce else {
            note(.denied, "field \(name): the record is write-once")
            throw CredValetError.denied("\(ref) is write-once: its value can be used, but not shown or copied")
        }
        do {
            try await daemon.configuration.presence.confirm(reason: reason)
        } catch {
            note(.denied, "field \(name): presence not confirmed")
            throw error
        }
        // The record as it is now: the person may have taken a while.
        let current = try daemon.visibleRecord(ref, origin: .owner)
        guard current.id == record.id, !current.writeOnce else {
            throw CredValetError.failed("\(ref) was changed while this was waiting. Try again.")
        }
        let value = try daemon.state.read { try $0.revealValue(of: current, field: field) }
        // Showing or copying a value is a use like any other: without its
        // entry in the log, the value stays where it is.
        try daemon.state.recordBeforeUse(
            AuditEntry(
                requester: Self.requester.summary, processID: Self.requester.processID, operation: operation,
                records: [record.ref.path], outcome: .approved, detail: "field \(name)"),
            of: [record.id], about: [current])
        return value
    }

    // MARK: Approvals

    /// Approvals in effect now.
    public func grants() -> [Grant] {
        daemon.state.activeGrants()
    }

    /// Ends approvals early: one by grant or session id, or all of them.
    ///
    /// The one change that does not wait for a fingerprint. It only takes
    /// access away, and that should never be the slow thing to do.
    @discardableResult
    public func revokeGrants(id: String? = nil) -> Int {
        let count = daemon.revokeApprovals(id: id)
        daemon.recordChange(requester: Self.requester, operation: "revokeGrants", records: [], detail: "\(count) revoked")
        return count
    }

    // MARK: Rules and settings

    /// The rules that apply to every record.
    public func rules() -> [GlobalRule] {
        daemon.state.read { $0.contents.settings.rules }
    }

    @discardableResult
    public func addRule(host: String, rule: AccessRule) async throws -> [GlobalRule] {
        try await change { daemon in
            try daemon.addRule(AddRule(host: host, rule: rule), requester: Self.requester, origin: .owner).rules
        }
    }

    @discardableResult
    public func removeRule(id: String) async throws -> [GlobalRule] {
        try await change { daemon in
            try daemon.removeRule(RemoveRule(id: id), requester: Self.requester, origin: .owner).rules
        }
    }

    /// How long "allow for a while" lasts, in seconds.
    public var grantDuration: TimeInterval {
        daemon.state.read { $0.contents.settings.grantDuration }
    }

    public func setGrantDuration(_ seconds: TimeInterval) async throws {
        guard seconds >= 60, seconds <= 24 * 60 * 60 else {
            throw CredValetError.invalid("an approval lasts between one minute and 24 hours")
        }
        try await change { daemon in
            let minutes = Int((seconds / 60).rounded())
            try daemon.approveChange(
                requester: Self.requester, operation: "settings",
                action: "make approvals last \(minutes) minute\(minutes == 1 ? "" : "s")", records: [],
                origin: .owner)
            try daemon.state.write { $0.updateSettings { $0.grantDuration = seconds } }
            daemon.recordChange(
                requester: Self.requester, operation: "settings", records: [],
                detail: "approvals last \(Int(seconds)) s")
        }
    }

    // MARK: Changes from outside

    /// What happened to the vault file and the stored key while the
    /// daemon ran, and what the daemon did about it: oldest first, and
    /// for as long as the person has not dismissed it.
    public func outsideChanges() -> [OutsideChange] {
        daemon.state.outsideChanges()
    }

    /// Takes the notices about changes from outside away.
    ///
    /// Waits for the person to confirm that they are there. The notices
    /// are how a person learns that something tampered with their vault,
    /// and whatever did that may be able to click a button too. The
    /// audit log keeps what happened either way.
    ///
    /// Only what is on the list now goes. A change that is found while
    /// the person is at the sensor is one they have not read.
    public func dismissOutsideChanges() async throws {
        let shown = Set(daemon.state.outsideChanges().map(\.id))
        guard !shown.isEmpty else { return }
        let what = shown.count == 1
            ? "the notice about a change from outside" : "\(shown.count) notices about changes from outside"
        try await change { daemon in
            try daemon.approveChange(
                requester: Self.requester, operation: "notice", action: "dismiss \(what)", records: [],
                origin: .owner)
            daemon.state.dismissOutsideChanges(shown)
            daemon.recordChange(requester: Self.requester, operation: "notice", records: [], detail: "dismissed \(what)")
        }
    }

    // MARK: Audit log

    /// The latest entries, oldest first.
    public func auditEntries(limit: Int = 200, ref: Ref? = nil) -> [AuditEntry] {
        daemon.state.auditEntries(limit: min(max(limit, 1), 10_000), ref: ref?.path)
    }

    public func verifyAudit() -> AuditVerification {
        daemon.state.verifyAudit()
    }

    // MARK: Status

    /// What the daemon is serving, as `credvalet status` shows it.
    public func status() -> Status.Reply {
        var status = daemon.status(for: Self.requester)
        status.records = daemon.state.read { $0.records.count }
        return status
    }
}

// MARK: For the app's windows

extension OwnerAccess {
    /// Records that match every word of `query`, best match first, ranked
    /// the way `find` ranks them for a client. Unlike `find`, records that
    /// are off limits to agents are included.
    public func search(_ query: String) -> [RecordInfo] {
        RecordSearch.rank(daemon.state.read { $0.records }, query: query).map(RecordInfo.init)
    }

    /// How long the daemon waits for an approver before it treats a request
    /// as refused. An approver that puts something on screen takes it down
    /// before then, so nothing is left asking a question nobody waits on.
    public static var approvalTimeout: TimeInterval { Daemon.approvalTimeout }
}
