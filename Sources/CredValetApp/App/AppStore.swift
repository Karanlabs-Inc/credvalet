import AppKit
import Foundation
import CredValetCore
import CredValetDaemon
import Observation

/// What the windows show: a copy of the vault's metadata, kept current.
///
/// The daemon is the owner of all of it. The store reads from the daemon
/// whenever the daemon says something changed, and every action goes to the
/// daemon and comes back as a new reading. No secret value is ever kept
/// here.
@MainActor
@Observable
final class AppStore {
    enum Phase: Equatable {
        /// The vault is being opened.
        case starting
        case running
        /// The daemon could not start. The text is the daemon's own.
        case failed(String)
    }

    /// Something the app just did, said once and then taken away.
    struct Flash: Equatable, Identifiable {
        enum Kind: Equatable {
            case done
            case failed
        }

        let id = UUID()
        var kind: Kind
        var text: String
    }

    let options: LaunchOptions
    private(set) var phase: Phase = .starting
    /// Every record, by name. Records that are off limits to agents too.
    private(set) var records: [RecordInfo] = []
    /// Approvals in effect.
    private(set) var grants: [Grant] = []
    /// Rules for all records.
    private(set) var rules: [GlobalRule] = []
    /// How long "allow for a while" lasts, in seconds.
    private(set) var grantDuration: TimeInterval = VaultSettings.defaultGrantDuration
    private(set) var status: Status.Reply?
    /// Where the daemon keeps its files.
    private(set) var paths: CredValetPaths?
    /// Goes up each time the daemon reports a change. Pages that read the
    /// audit log reload when it does.
    private(set) var revision = 0
    /// The names of the records used last, newest first. Read from the
    /// audit log away from the main thread, so a moment behind.
    private(set) var recentlyUsed: [String] = []
    /// What happened to the vault file or its key from outside while the
    /// daemon ran, oldest first, until the person puts it away. Every
    /// window shows it: see `OutsideChangeBanner`.
    private(set) var outsideChanges: [OutsideChange] = []
    private(set) var flash: Flash?

    @ObservationIgnored private(set) var owner: OwnerAccess?
    @ObservationIgnored private var observer: NSObjectProtocol?
    @ObservationIgnored private var grantTimer: Timer?
    @ObservationIgnored private var flashTimer: Task<Void, Never>?
    @ObservationIgnored private var recentReading: Task<Void, Never>?

    init(options: LaunchOptions = LaunchOptions()) {
        self.options = options
    }

    // MARK: Following the daemon

    /// Starts showing what `daemon` holds.
    func attach(_ daemon: Daemon) {
        owner = daemon.owner
        paths = daemon.paths
        phase = .running

        // The notification arrives on a background thread, often several
        // times for one change.
        let coalescer = Coalescer { [weak self] in self?.refresh() }
        observer = NotificationCenter.default.addObserver(
            forName: Daemon.didChangeNotification, object: nil, queue: nil
        ) { _ in coalescer.signal() }

        // An approval that runs out is not announced. Look now and then.
        grantTimer = Timer.scheduledTimer(withTimeInterval: 20, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refreshGrants() }
        }
        refresh()
    }

    func detach() {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        observer = nil
        grantTimer?.invalidate()
        grantTimer = nil
        recentReading?.cancel()
        recentReading = nil
        owner = nil
    }

    func fail(_ message: String) {
        phase = .failed(message)
    }

    /// Reads everything again.
    func refresh() {
        guard let owner else { return }
        let records = owner.records()
        if records != self.records { self.records = records }
        let rules = owner.rules()
        if rules != self.rules { self.rules = rules }
        let duration = owner.grantDuration
        if duration != grantDuration { grantDuration = duration }
        status = owner.status()
        let outside = owner.outsideChanges()
        if outside != outsideChanges { outsideChanges = outside }
        refreshGrants()
        refreshRecentlyUsed()
        revision += 1
    }

    /// The log is a file, and reading it can take a moment that the main
    /// thread does not have while a panel is coming up.
    private func refreshRecentlyUsed() {
        guard let owner else { return }
        recentReading?.cancel()
        recentReading = Task { [weak self] in
            let names = await Task.detached {
                RecentRecords.names(in: owner.auditEntries(limit: RecentRecords.window))
            }.value
            guard !Task.isCancelled, let self, self.owner != nil else { return }
            if names != self.recentlyUsed { self.recentlyUsed = names }
        }
    }

    private func refreshGrants() {
        guard let owner else { return }
        let grants = owner.grants().sorted {
            $0.expiresAt != $1.expiresAt ? $0.expiresAt < $1.expiresAt : $0.id < $1.id
        }
        if grants != self.grants { self.grants = grants }
    }

    // MARK: Reading

    func record(_ ref: Ref?) -> RecordInfo? {
        guard let ref else { return nil }
        return records.first { $0.ref == ref }
    }

    /// The records that match a query, best first. All of them, by name,
    /// if the query is empty.
    func search(_ query: String) -> [RecordInfo] {
        let all = records
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let owner else { return all }
        return owner.search(trimmed)
    }

    private func requireOwner() throws -> OwnerAccess {
        guard let owner else { throw CredValetError.unavailable("the vault is not open") }
        return owner
    }

    // MARK: Changing records

    // The daemon asks the person to confirm they are there before it makes
    // any of these changes, so each one can take as long as a person does.
    // `isChanging` is true meanwhile, and the forms keep their buttons off:
    // one change, one fingerprint.

    /// True while a change waits for the person or is being made.
    private(set) var isChanging = false

    private func change<Value>(_ work: (OwnerAccess) async throws -> Value) async throws -> Value {
        let owner = try requireOwner()
        guard !isChanging else {
            throw CredValetError.unavailable("another change is waiting for you to confirm it")
        }
        isChanging = true
        defer {
            isChanging = false
            refresh()
        }
        return try await work(owner)
    }

    @discardableResult
    func add(_ submission: AddRecordForm.Submission) async throws -> RecordInfo {
        try await change { try await $0.add(submission.draft, secrets: submission.secrets) }
    }

    @discardableResult
    func edit(_ ref: Ref, _ changes: RecordChanges) async throws -> RecordInfo {
        try await change { try await $0.edit(ref, changes) }
    }

    func remove(_ ref: Ref) async throws {
        try await change { try await $0.remove(ref) }
    }

    func setSecret(_ ref: Ref, _ secret: SecretInput, expiresAt: Date? = nil) async throws {
        try await change { _ = try await $0.setSecret(ref, secret, expiresAt: expiresAt) }
    }

    // MARK: Values

    /// Fetches a value for showing. The daemon asks the person to confirm
    /// they are there before it answers.
    func reveal(_ ref: Ref, field: String) async throws -> Data {
        try await requireOwner().reveal(ref, field: field)
    }

    /// Puts a value on the clipboard. The daemon asks the person to
    /// confirm they are there, marks the clipboard as sensitive and clears
    /// it again after half a minute.
    @discardableResult
    func copyValue(of ref: Ref, field: String? = nil) async -> Bool {
        do {
            try await requireOwner().copy(ref, field: field)
            say(.done, "Copied the value of \(ref.path). The clipboard is cleared in 30 seconds.")
            return true
        } catch {
            say(.failed, CredValetError.wrap(error).message)
            return false
        }
    }

    /// Copies text that is not a secret: a reference, a command line.
    func copyText(_ text: String, saying message: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
        say(.done, message)
    }

    // MARK: Approvals, rules, settings

    func revokeGrant(id: String) {
        guard let owner else { return }
        say(.done, GrantListing.ended(owner.revokeGrants(id: id)))
        refresh()
    }

    func revokeAllGrants() {
        guard let owner else { return }
        say(.done, GrantListing.ended(owner.revokeGrants()))
        refresh()
    }

    func addRule(_ form: RuleForm) async throws {
        let (host, rule) = try form.rule()
        try await change { _ = try await $0.addRule(host: host, rule: rule) }
    }

    func removeRule(id: String) async throws {
        try await change { _ = try await $0.removeRule(id: id) }
    }

    func setGrantDuration(_ seconds: TimeInterval) async throws {
        try await change { try await $0.setGrantDuration(seconds) }
    }

    // MARK: Changes from outside

    /// Puts the notice about changes from outside away. The daemon asks
    /// the person to confirm they are there first: whatever changed the
    /// file may be able to press a button as well. The audit log keeps
    /// what happened.
    func dismissOutsideChanges() async {
        guard owner != nil else { return }
        do {
            try await change { try await $0.dismissOutsideChanges() }
        } catch {
            say(.failed, CredValetError.wrap(error).message)
        }
    }

    // MARK: Feedback

    func say(_ kind: Flash.Kind, _ text: String) {
        let flash = Flash(kind: kind, text: text)
        self.flash = flash
        flashTimer?.cancel()
        flashTimer = Task { [weak self] in
            try? await Task.sleep(for: .seconds(kind == .done ? 4 : 8))
            guard !Task.isCancelled, self?.flash?.id == flash.id else { return }
            self?.flash = nil
        }
    }

    func clearFlash() {
        flashTimer?.cancel()
        flash = nil
    }
}

/// Runs an action on the main actor shortly after it is signalled, once,
/// however often it is signalled in between.
final class Coalescer: @unchecked Sendable {
    private let lock = NSLock()
    private var pending = false
    private let delay: Duration
    private let action: @MainActor () -> Void

    init(delay: Duration = .milliseconds(40), action: @escaping @MainActor () -> Void) {
        self.delay = delay
        self.action = action
    }

    /// May be called from any thread.
    func signal() {
        let alreadyPending = lock.withLock { () -> Bool in
            defer { pending = true }
            return pending
        }
        guard !alreadyPending else { return }
        let delay = self.delay
        Task { @MainActor in
            try? await Task.sleep(for: delay)
            self.lock.withLock { self.pending = false }
            self.action()
        }
    }
}
