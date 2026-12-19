import Foundation
import CredValetCore
import Observation

/// A record's details while a person edits them in place.
///
/// The draft starts as a copy of the record. `changes(from:)` compares it
/// with the record and names only what differs, so saving an untouched
/// draft changes nothing and saving one field does not rewrite the rest.
struct RecordEditDraft: Equatable {
    var name: String
    var kind: RecordKind
    var title: String
    var service: String
    var environment: String
    /// Separated by commas.
    var tags: String
    /// Host patterns, separated by commas or spaces.
    var hosts: String
    var auth: AuthSetting
    var envName: String
    var level: SecurityLevel
    var allowEnvironment: Bool
    var writeOnce: Bool
    /// One rule per line, in the short form.
    var rules: String
    var notes: String
    /// When the secret ends, as a day or a time from now. Empty for never.
    var expires: String
    var fields: [PlainFieldDraft]

    init(_ record: RecordInfo) {
        name = record.ref.path
        kind = record.kind
        title = record.title ?? ""
        service = record.service ?? ""
        environment = record.environment ?? ""
        tags = record.tags.joined(separator: ", ")
        hosts = record.hosts.joined(separator: ", ")
        auth = AuthSetting(record.auth)
        envName = record.envName ?? ""
        level = record.level
        allowEnvironment = record.allowEnvironment
        writeOnce = record.writeOnce
        rules = record.rules.map(\.summary).joined(separator: "\n")
        notes = record.notes ?? ""
        expires = KeyDates.field(record.expiresAt)
        fields = record.fields.filter { !$0.secret }.map { PlainFieldDraft(name: $0.name, value: $0.value ?? "") }
    }

    mutating func addField() {
        fields.append(PlainFieldDraft(name: ""))
    }

    mutating func removeField(id: UUID) {
        fields.removeAll { $0.id == id }
    }

    /// What saving would change. Empty if nothing differs.
    ///
    /// - Throws: `CredValetError` with a message for the person, if something
    ///   typed does not make sense.
    func changes(from record: RecordInfo) throws -> RecordChanges {
        var changes = RecordChanges()

        let ref = try Ref(name)
        if ref != record.ref { changes.ref = ref }
        if kind != record.kind { changes.kind = kind }

        // An empty string clears an optional text, so "no change" has to
        // be told apart from "now empty".
        func text(_ new: String, _ old: String?) -> String? {
            let trimmed = new.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed == (old ?? "") ? nil : trimmed
        }
        changes.title = text(title, record.title)
        changes.service = text(service, record.service)
        changes.environment = text(environment, record.environment)
        changes.notes = text(notes, record.notes)
        if let envName = text(self.envName, record.envName) {
            if !envName.isEmpty { try Record.validateEnvironmentName(envName) }
            changes.envName = envName
        }

        // Compared as it is shown, so that a date nobody touched is not
        // sent back with its time of day cut off.
        let expires = self.expires.trimmingCharacters(in: .whitespacesAndNewlines)
        if expires != KeyDates.field(record.expiresAt) {
            if expires.isEmpty {
                changes.clearExpiry = true
            } else {
                changes.expiresAt = try Lifecycle.parseExpiry(expires)
            }
        }

        let tags = FormParsing.tags(self.tags)
        if tags != record.tags { changes.tags = tags }

        // A record of a kind that is never sent in a request has no hosts
        // and no recipe. The editor says so in their place, and saving
        // takes away the ones the record had as another kind.
        let hosts = kind.isSentInRequests ? try FormParsing.hosts(self.hosts) : []
        if hosts != record.hosts { changes.hosts = hosts }

        let recipe = kind.isSentInRequests ? try auth.recipe() : nil
        if recipe != record.auth {
            if let recipe {
                changes.auth = recipe
            } else {
                changes.clearAuth = true
            }
        }

        if level != record.level { changes.level = level }
        if allowEnvironment != record.allowEnvironment { changes.allowEnvironment = allowEnvironment }
        if writeOnce != record.writeOnce {
            // Write once is a promise that the value is never shown
            // again. The app does not offer to break it.
            guard writeOnce else {
                throw CredValetError.invalid("write once cannot be switched off: the value was promised never to be shown again")
            }
            changes.writeOnce = true
        }

        // Rules are compared as text. Parsing an untouched rule and
        // sending it back would drop the note stored with it.
        let ruleLines = FormParsing.lines(self.rules)
        if ruleLines != record.rules.map(\.summary) {
            changes.rules = try FormParsing.rules(self.rules)
        }

        let wanted = try plainFields(record)
        let current = Dictionary(
            record.fields.filter { !$0.secret }.map { ($0.name, $0.value ?? "") },
            uniquingKeysWith: { first, _ in first })
        let set = wanted.filter { current[$0.key] != $0.value }
        if !set.isEmpty { changes.setFields = set }
        let removed = current.keys.filter { wanted[$0] == nil }.sorted()
        if !removed.isEmpty { changes.removeFields = removed }

        return changes
    }

    /// The plain fields as typed, checked.
    private func plainFields(_ record: RecordInfo) throws -> [String: String] {
        let secretNames = Set(record.fields.filter(\.secret).map(\.name))
        var result: [String: String] = [:]
        for draft in fields {
            let name = draft.name.trimmingCharacters(in: .whitespaces)
            if name.isEmpty, draft.value.isEmpty { continue }
            guard !name.isEmpty else { throw CredValetError.invalid("a field with a value needs a name") }
            try Field.validateName(name)
            guard result[name] == nil else { throw CredValetError.invalid("there are two fields named '\(name)'") }
            // Storing a plain value under this name would replace the secret.
            guard !secretNames.contains(name) else {
                throw CredValetError.invalid("'\(name)' is already the name of a secret field of this record")
            }
            result[name] = draft.value
        }
        return result
    }
}

/// The secret values a person has asked to see, and when to hide them.
///
/// A value is on screen for a short time only: it goes away by itself
/// after `hideDelay`, when the person looks at another record, and when
/// the window stops being the one they work in.
@MainActor
@Observable
final class RevealState {
    /// What is shown for a field.
    enum Shown: Equatable {
        case text(String)
        /// The value is not text. Its size is all there is to show.
        case binary(Int)
    }

    /// Revealed values by field name.
    private(set) var values: [String: Shown] = [:]
    /// The field whose value is being fetched, while the person confirms
    /// they are there.
    private(set) var loading: String?
    private(set) var error: String?

    nonisolated static let standardHideDelay: TimeInterval = 30

    @ObservationIgnored private let hideDelay: TimeInterval
    @ObservationIgnored private var timers: [String: Task<Void, Never>] = [:]
    /// Goes up on `reset`, so a value that arrives late for something the
    /// person has left is dropped.
    @ObservationIgnored private var generation = 0

    init(hideDelay: TimeInterval = RevealState.standardHideDelay) {
        self.hideDelay = hideDelay
    }

    var isRevealing: Bool { !values.isEmpty }

    func isRevealed(_ field: String) -> Bool { values[field] != nil }

    /// Fetches a value and shows it.
    ///
    /// - Parameter fetch: gets the value. In the app this is the daemon,
    ///   which asks for Touch ID or the password first.
    func reveal(_ field: String, fetch: @Sendable () async throws -> Data) async {
        guard loading == nil else { return }
        loading = field
        error = nil
        let started = generation
        defer { loading = nil }
        do {
            let data = try await fetch()
            // Reset while the person was confirming: they moved on.
            guard started == generation else { return }
            values[field] = String(data: data, encoding: .utf8).map(Shown.text) ?? .binary(data.count)
            scheduleHide(field)
        } catch {
            guard started == generation else { return }
            self.error = CredValetError.wrap(error).message
        }
    }

    func hide(_ field: String) {
        values[field] = nil
        timers.removeValue(forKey: field)?.cancel()
    }

    /// Hides every value on screen. A value still being fetched is shown
    /// when it arrives: the system's own dialog takes the focus away from
    /// the window, and that must not cancel what the dialog is for.
    func hideAll() {
        values = [:]
        for timer in timers.values { timer.cancel() }
        timers = [:]
    }

    /// Hides everything and drops a value that is still being fetched.
    /// For when the person has moved on to something else.
    func reset() {
        generation += 1
        error = nil
        hideAll()
    }

    private func scheduleHide(_ field: String) {
        timers[field]?.cancel()
        let delay = hideDelay
        timers[field] = Task { [weak self] in
            try? await Task.sleep(for: .seconds(delay))
            guard !Task.isCancelled else { return }
            self?.hide(field)
        }
    }
}
