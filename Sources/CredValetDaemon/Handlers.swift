import Foundation
import CredValetCore

// The operations that read and change the vault. `run` and `http`, which
// use secrets, live in RunBroker.swift and HTTPBroker.swift.

extension Daemon {
    // MARK: Read metadata

    func status(for requester: Requester) -> Status.Reply {
        Status.Reply(
            version: Brand.version, processID: getpid(), home: paths.home.path,
            records: state.read { $0.records.filter { $0.level != .offLimits }.count },
            requester: requester, approver: configuration.approver.name,
            keyProvider: configuration.keyProvider.name,
            sshAgentSocket: sshAgent?.socketPath, proxyPort: proxy?.port)
    }

    func find(_ request: Find) throws -> Find.Reply {
        var records = state.read { $0.records }.filter { $0.level != .offLimits }
        if let service = request.service?.lowercased() {
            records = records.filter { $0.service?.lowercased() == service }
        }
        if let environment = request.environment?.lowercased() {
            records = records.filter { $0.environment?.lowercased() == environment }
        }
        if let kind = request.kind {
            records = records.filter { $0.kind == kind }
        }
        if let tag = request.tag?.lowercased() {
            records = records.filter { $0.tags.contains { $0.lowercased() == tag } }
        }
        let ranked = RecordSearch.rank(records, query: request.query)
        let limit = min(max(request.limit ?? 200, 1), 1000)
        return Find.Reply(records: ranked.prefix(limit).map(RecordInfo.init))
    }

    // MARK: Send in

    // Nothing enters or changes in the vault without a person saying yes.
    // A record an agent could add on its own would be a way to put its own
    // key under a name a person trusts, and have their requests go to
    // someone else's account.
    //
    // There is one prompt per change. When the person types the value
    // themselves, that prompt is the consent and carries the same details.

    func add(_ request: Add, requester: Requester, origin: ChangeOrigin = .client) throws -> RecordInfo {
        var planned = try plan(request, origin: origin)
        // A name that is taken is said to be taken, unless it belongs to a
        // record the requester may not know about. For that one, all that
        // follows is what follows for a free name, up to the person: what
        // is checked, which values are taken, whether anyone is asked and
        // how. The person is told, and whatever they answer, the requester
        // hears a no.
        let notice = try takenByClosedRecord(planned.record.ref, origin: origin)
            ? Self.closedNameNotice([planned.record.ref], "Nothing will be added.") : nil
        // Values that already exist (clipboard, sent along, generated) are
        // taken before asking, so they are the ones the request was made
        // with. Values a person types come after.
        if origin == .client {
            // Before a value is taken from anywhere: a record that cannot
            // be shown in full is not one to ask about, at a prompt for a
            // yes or at one for the value.
            // With room for a line about each value in hand, whether or
            // not it will be there. See `roomForGuessableNotes`.
            _ = try Self.promptDetails(
                planned.details + Self.sourceDetails(request.secrets)
                    + Self.roomForGuessableNotes(request.secrets, in: planned.record))
        }
        var weak: [String?] = []
        var cleanups = try fill(
            &planned.record, from: request.secrets.filter { !$0.isTyped }, details: [], requester: requester,
            operation: "add", weak: &weak)
        let typed = request.secrets.filter(\.isTyped)
        let action = "add the record \(planned.record.ref)"
        if typed.isEmpty || typed.count < request.secrets.count {
            // What the log gets from a no is about the record that was to
            // be added, and not about one that has its name: see
            // `ClosedRecords.mark`.
            try approveChange(
                requester: requester, operation: "add", action: action,
                details: planned.details + Self.sourceDetails(request.secrets)
                    + Self.guessableNotes(fields: weak, in: planned.record),
                records: [planned.record.ref],
                origin: origin, ownerReason: Self.ownerReason(adding: planned.record), notice: notice,
                about: [planned.record])
        }
        // A value typed at the daemon's own prompt is looked at there.
        cleanups += try fill(
            &planned.record, from: typed, details: planned.details, requester: requester, operation: "add",
            notice: notice, weak: &weak)
        // Neither a yes nor a value comes back from a prompt with a
        // notice, so this is not reached with one. It holds if that ever
        // stops being so.
        guard notice == nil else { throw Self.refusedLikeANo }
        try planned.record.validate()

        let record = planned.record
        let info = try writeApproved(
            requester: requester, operation: "add", action: action, records: [record.ref], about: [record]
        ) { vault -> RecordInfo in
            try Self.refuseNameClosedMeanwhile(record.ref, in: vault, origin: origin)
            try vault.insert(record)
            return RecordInfo(record)
        }
        cleanups.forEach { $0() }
        recordChange(requester: requester, operation: "add", records: [info.ref])
        return info
    }

    // MARK: Names of records closed to agents
    //
    // A record that is off limits does not exist as far as a client can
    // tell, and "that name is taken" would say that it does. So would a
    // request that ends sooner for such a name, or one a person is not
    // asked about.

    /// Whether `ref` is the name of a record the one asking may not know
    /// about.
    ///
    /// - Returns: false if the name is free.
    /// - Throws: `CredValetError.exists` if it is taken by a record the one
    ///   asking may know: any record for the person in the app, and for a
    ///   client any record that is not closed to agents.
    func takenByClosedRecord(_ ref: Ref, origin: ChangeOrigin) throws -> Bool {
        guard let existing = state.read({ $0.record(ref) }) else { return false }
        guard existing.level == .offLimits, origin == .client else {
            throw CredValetError.exists("a record named \(ref) already exists")
        }
        return true
    }

    /// What a person reads when a client asks for names that records
    /// closed to agents have.
    ///
    /// - Parameter outcome: what will come of the request: "Nothing will
    ///   be added."
    static func closedNameNotice(_ refs: [Ref], _ outcome: String) -> String {
        var names = refs.prefix(3).map(\.path).joined(separator: ", ")
        if refs.count > 3 { names += " and \(refs.count - 3) more" }
        let subject = refs.count == 1
            ? "A record named \(names) already exists, and it is closed to agents."
            : "Records named \(names) already exist, and they are closed to agents."
        return "\(subject) \(outcome) The requester is not told why: it gets the answer a no gets."
    }

    /// What a client is told when a change cannot be made because of a
    /// record it may not know about: what it is told when a person says
    /// no.
    static var refusedLikeANo: CredValetError { .denied("not approved: \(declined)") }

    /// Refuses, inside a write, to store under a name that a record
    /// closed to agents took while a person was deciding.
    ///
    /// The store would fail with "already exists" a moment later, and
    /// tell a client about that record. Call it inside `writeApproved`,
    /// which turns the refusal into what a no leaves behind.
    static func refuseNameClosedMeanwhile(_ ref: Ref, in vault: Vault, origin: ChangeOrigin) throws {
        guard origin == .client, let taken = vault.record(ref), taken.level == .offLimits else { return }
        throw NameClosedMeanwhile()
    }

    /// What `refuseNameClosedMeanwhile` throws. It does not leave the
    /// daemon: `writeApproved` answers it with `refusedLikeANo`.
    struct NameClosedMeanwhile: Error {}

    /// Makes a change to the vault that a person said yes to.
    ///
    /// If a name in it went to a record closed to agents while they were
    /// deciding, the requester hears a no, and the log gets the entry a no
    /// leaves. A client can read the log: an attempt that ended in "not
    /// approved" and left nothing there would be one that was not turned
    /// down by a person, which is the thing it is not to learn.
    ///
    /// - Parameters:
    ///   - action: as it was put to the person. See `approveChange`.
    ///   - subjects: the records the change is about. See
    ///     `ClosedRecords.mark`.
    func writeApproved<T>(
        requester: Requester, operation: String, action: String, records: [Ref], about subjects: [Record]? = nil,
        _ body: (Vault) throws -> T
    ) throws -> T {
        do {
            return try state.write(body)
        } catch is NameClosedMeanwhile {
            state.record(
                AuditEntry(
                    requester: requester.summary, processID: requester.processID, operation: operation,
                    records: records.map(\.path), target: action, outcome: .denied, detail: Self.declined),
                about: subjects)
            throw Self.refusedLikeANo
        }
    }

    /// A record built from a draft, before its secrets are in.
    struct PlannedRecord {
        var record: Record
        /// What a person is told before this is stored.
        var details: [String]
        /// True if the requester chose nothing for the record but its
        /// name, kind and service: where its secret may go and how is
        /// what the catalog says, or nowhere, and it carries no text of
        /// the requester's. A long import may sum such records up.
        var plain: Bool
    }

    /// What the system's dialog says when a record is added in the app.
    ///
    /// The form can be typed into by a program. Where the new secret may
    /// be sent, and a level that lets agents use it unasked, are named
    /// here, in the one text a program cannot write over.
    static func ownerReason(adding record: Record) -> String {
        var reason = "add the record \(record.ref)"
        if !record.hosts.isEmpty {
            let hosts = record.hosts.map(\.description)
            reason += ", sent to \(hosts.prefix(2).joined(separator: ", "))"
            if hosts.count > 2 { reason += " and \(hosts.count - 2) more" }
        }
        if record.level == .open { reason += ", open to agents" }
        return reason
    }

    /// Refuses text a client would later be given back if it has the look
    /// of a secret.
    ///
    /// A plain field, a title, a tag and notes are shown to every agent
    /// that looks the record up. A password put in one of them by mistake
    /// (`--field password=…`) would be handed out as readily as a host
    /// name. The value belongs in a secret field.
    static func refuseSecretLooking(_ text: String, as what: String) throws {
        guard let finding = SecretDetector.scan(text, limit: 1).first else { return }
        throw CredValetError.invalid(
            "\(what) looks like a secret (\(finding.kind)), and plain text in a record is shown to agents. "
            + "Store it as a secret field instead: add it with `--secret-field`, or set it with `\(Brand.cli) set`.")
    }

    /// Field names that say the value is a secret, whatever it looks like.
    static let secretFieldNames: Set<String> = [
        "password", "passwd", "pass", "secret", "token", "apikey", "api_key", "api-key",
        "privatekey", "private_key", "private-key", "passphrase", "credential", "credentials",
    ]

    static func refuseSecretField(_ name: String, value: String, in kind: RecordKind) throws {
        // A reference to another record is what a server's `key` field
        // holds, and is no secret.
        if SecretPointer.looksLikeReference(value), (try? SecretPointer(value)) != nil { return }
        if secretFieldNames.contains(name.lowercased()) {
            throw CredValetError.invalid(
                "'\(name)' is the name of a secret, and a plain field is shown to agents. "
                + "Store it as a secret field instead: add it with `--secret-field \(name)`, or set it with `\(Brand.cli) set --field \(name)`.")
        }
        // With its name in front, so that a name that says credential
        // counts against a value that looks generated.
        guard SecretDetector.scan("\(name)=\(value)", limit: 1).isEmpty else {
            throw CredValetError.invalid(
                "the value of the field '\(name)' looks like a secret, and a plain field is shown to agents. "
                + "Store it as a secret field instead: add it with `--secret-field \(name)`, or set it with `\(Brand.cli) set --field \(name)`.")
        }
    }

    /// The text of a record that is not a field: its title, tags and notes.
    static func refuseSecretLooking(title: String?, tags: [String]?, notes: String?) throws {
        if let title { try refuseSecretLooking(title, as: "the title") }
        for tag in tags ?? [] { try refuseSecretLooking(tag, as: "a tag") }
        if let notes { try refuseSecretLooking(notes, as: "the text of the notes") }
    }

    /// Builds a record from a draft, filling in from the service catalog.
    func plan(_ request: Add, origin: ChangeOrigin = .client) throws -> PlannedRecord {
        let draft = request.record
        var details: [String] = []
        // Set once the requester has chosen something a person has to
        // read before saying yes.
        var plain = true

        var definition = draft.service.flatMap { ServiceCatalog.lookup($0) }
        if definition == nil, draft.service == nil, draft.hosts == nil, draft.auth == nil {
            // `credvalet add myapp/anthropic` should just work.
            definition = draft.ref.segments.reversed().lazy.compactMap { ServiceCatalog.definition(id: $0) }.first
        }

        // A key generated here is an SSH key, whatever else the draft says.
        let generatesKey = request.secrets.contains { $0.source == .generateSSHKey }
        let kind = generatesKey ? .sshKey : draft.kind ?? definition?.kind ?? .apiKey
        let service = definition?.id ?? Self.nonEmpty(draft.service)

        // For a record of another kind than the catalog entry is about,
        // the service is a name to group it under and nothing more.
        let recipe = definition.flatMap { $0.describes(kind) ? $0 : nil }

        var hosts = try (draft.hosts ?? []).map { try HostPattern($0) }
        var auth = draft.auth
        if let recipe {
            if draft.hosts == nil { hosts = recipe.defaultHostPatterns }
            if draft.auth == nil { auth = recipe.auth }
        }
        // An empty recipe in the draft explicitly asks for none, rather
        // than leaving the catalog to fill one in.
        if auth?.isEmpty == true { auth = nil }
        try HostPattern.refuseSharedDomains(hosts)
        try auth?.validate()
        details.append("kind: \(kind.displayName)" + (service.map { ", service: \($0)" } ?? ""))
        if kind == .sshKey {
            details.append("an SSH key: it signs logins and git commits")
            if draft.allowEnvironment == true {
                plain = false
                details.append("it may also be handed to programs, which can then read it (asked for by the requester)")
            } else {
                details.append("it stays in the vault and is not handed to programs")
            }
        } else if hosts.isEmpty {
            if draft.hosts == nil, let recipe, let example = recipe.hostToName {
                // Every customer of this service has a host of their own,
                // and the catalog cannot know which one this key is for.
                details.append(
                    "no hosts yet: a \(recipe.name) key goes to one host, such as \(example). Until it is added "
                    + "(`\(Brand.cli) edit \(draft.ref) --host …`), the key is not sent in requests")
            } else if !request.secrets.isEmpty {
                details.append("no hosts: its secret can be handed to programs, not sent in requests")
            }
        } else {
            let chosen = hosts != (recipe?.defaultHostPatterns ?? [])
            if chosen { plain = false }
            let named = hosts.map(\.description).joined(separator: ", ")
                + (chosen ? " (chosen by the requester, not from the catalog)" : "")
            if auth == nil, kind.isSentInRequests {
                // Hosts and no recipe: the record says where its secret
                // may go and not how it is attached. Nothing sends it
                // until that is said too, and the person is not told
                // that something does.
                details.append(
                    "hosts: \(named). Nothing says how the secret is attached, so it is not sent in requests "
                    + "until that is added (`\(Brand.cli) edit \(draft.ref) --auth …`)")
            } else {
                details.append("its secret may be sent to: \(named)")
            }
        }
        if let auth, auth != recipe?.auth {
            plain = false
            details.append("it is attached as: \(auth.summary) (chosen by the requester)")
        }
        // A record that says where its secret goes and how can be used
        // without any program holding the value. Handing it to one is
        // the weaker way: the program can read it and pass it on, and
        // the record's hosts and rules do not bind the requests it then
        // makes itself. So that is not on unless somebody asks for it,
        // and the person is told that somebody did.
        let brokered = kind.isSentInRequests && !hosts.isEmpty && auth != nil
        let handedToPrograms = draft.allowEnvironment ?? Record.handsOverByDefault(kind: kind, sentInRequests: brokered)
        if brokered, handedToPrograms {
            plain = false
            details.append(
                "it may also be handed to programs, which can then read it and are not bound by its hosts and rules "
                + "(asked for by the requester)")
        }
        let level = draft.level ?? .standard
        if level != .standard { plain = false }
        switch level {
        case .open: details.append("level: open (agents may use it without asking)")
        case .strict: details.append("level: strict (ask every time)")
        case .offLimits: details.append("level: off limits to agents")
        case .standard: break
        }

        var record = Record(
            ref: draft.ref, kind: kind, title: Self.nonEmpty(draft.title), service: service,
            environment: Self.nonEmpty(draft.environment), tags: draft.tags ?? [],
            hosts: hosts, auth: auth, envName: Self.nonEmpty(draft.envName) ?? recipe?.environmentNames.first,
            level: level, rules: draft.rules ?? [], writeOnce: draft.writeOnce ?? false,
            // An SSH key is used by signing with it, and a key that is
            // sent in requests by sending it. Unless someone asks for
            // it, neither is something to hand to a program.
            allowEnvironment: handedToPrograms, notes: Self.nonEmpty(draft.notes),
            expiresAt: draft.expiresAt)
        if let expires = draft.expiresAt {
            // A date somebody chose is shown, also in a long import.
            plain = false
            details.append("expires: \(Timestamp.day(expires))")
        }
        if !record.rules.isEmpty {
            plain = false
            details.append("access rules: \(record.rules.map(\.summary).joined(separator: "; "))")
            if record.allowEnvironment { details.append(Self.rulesDoNotBindPrograms) }
        }
        if record.writeOnce { details.append("write once: its value is never shown again, in the app either") }
        for (name, value) in (draft.fields ?? [:]).sorted(by: { $0.key < $1.key }) {
            try Field.validateName(name)
            if origin == .client { try Self.refuseSecretField(name, value: value, in: kind) }
            record.setField(Field(name: name, value: .plain(value)))
            plain = false
            details.append("field \(name): \(value)")
        }
        // What is written here is read by every agent that looks the
        // record up later. The person sees it before it is stored, so a
        // line addressed to those agents does not get in unseen.
        if origin == .client {
            try Self.refuseSecretLooking(title: record.title, tags: record.tags, notes: record.notes)
        }
        if let title = record.title { details.append("title: \(title)") }
        if let environment = record.environment { details.append("environment: \(environment)") }
        if !record.tags.isEmpty { details.append("tags: \(record.tags.joined(separator: ", "))") }
        if let notes = record.notes { details.append("notes: \(notes)") }
        if record.title != nil || record.environment != nil || !record.tags.isEmpty || record.notes != nil {
            plain = false
        }
        return PlannedRecord(record: record, details: details, plain: plain)
    }

    /// For a record that has rules and is handed to programs all the same.
    static let rulesDoNotBindPrograms =
        "note: its rules do not bind a program that is handed the value, which makes its requests itself"

    /// Says where the values come from, for the prompt.
    static func sourceDetails(_ secrets: [SecretInput]) -> [String] {
        secrets.compactMap { input in
            let name = input.field.map { "'\($0)'" } ?? "the secret"
            if input.value != nil { return "\(name): a value sent by the requester" }
            switch input.source {
            case .clipboard: return "\(name): what is on the clipboard now (the clipboard is cleared afterwards)"
            case .generateSSHKey: return "\(name): a new SSH key, generated here"
            case .prompt, .none: return nil
            }
        }
    }

    /// Obtains the values of the given inputs, seals them into the record
    /// and returns what to run once the record is stored.
    ///
    /// - Parameters:
    ///   - operation: what the values are for, as the audit log names it.
    ///   - notice: for values a person types: why none will be stored. See
    ///     `SecretPrompt.notice`.
    ///   - weak: the inputs whose values can be guessed are added here, by
    ///     the field they named. For the prompt and nothing else.
    private func fill(
        _ record: inout Record, from inputs: [SecretInput], details: [String], requester: Requester,
        operation: String, notice: String? = nil, weak: inout [String?]
    ) throws -> [() -> Void] {
        var cleanups: [() -> Void] = []
        for input in inputs {
            let name = input.field ?? record.kind.primarySecretName
            try Field.validateName(name)
            let resolved = try resolve(
                input, ref: record.ref, field: name, details: details, requester: requester, operation: operation,
                notice: notice, into: &record)
            if input.source != .generateSSHKey, GuessableValue.isGuessable(resolved.value) { weak.append(input.field) }
            if record.kind == .sshKey, name == SSHKeys.privateField {
                try SSHKeys.adopt(resolved.value, into: &record)
            }
            let sealed = try state.read { try $0.seal(resolved.value, recordID: record.id, field: name) }
            record.setField(Field(name: name, value: .secret(sealed)))
            if let cleanup = resolved.cleanup { cleanups.append(cleanup) }
        }
        return cleanups
    }

    /// Obtains the value for a secret input from wherever it is to come.
    ///
    /// - Parameter operation: what the value is for, as the audit log
    ///   names it. A prompt the daemon gave up on is noted there under it.
    private func resolve(
        _ input: SecretInput, ref: Ref, field: String, details: [String], requester: Requester,
        operation: String, notice: String? = nil, into record: inout Record
    ) throws -> (value: Data, cleanup: (() -> Void)?) {
        if let value = input.value {
            return (value, nil)
        }
        switch input.source {
        case .clipboard:
            guard let text = Clipboard.readString(), !text.isEmpty else {
                throw CredValetError.failed("the clipboard is empty or does not hold text")
            }
            // The value is about to live in the vault. Leaving a copy on
            // the clipboard would keep it readable by any program.
            return (Data(text.trimmingCharacters(in: .newlines).utf8), { Clipboard.clear(ifStillContains: text) })
        case .prompt:
            let prompt = SecretPrompt(
                requester: requester, ref: ref, field: field, details: details, notice: notice,
                sentInRequests: Self.isSentInRequests(record))
            switch promptForSecret(prompt) {
            case .value(let value):
                return (value, nil)
            case .nothing:
                throw CredValetError.denied("nobody entered a value")
            case .refused(let reason):
                // The person did not decline: the daemon did not ask, or
                // stopped asking. That is said, and noted like a question
                // that ended the same way.
                state.record(AuditEntry(
                    requester: requester.summary, processID: requester.processID, operation: operation,
                    records: [ref.path], target: "enter '\(field)' of \(ref)", outcome: .denied, detail: reason))
                throw CredValetError.denied("not approved: \(reason)")
            }
        case .generateSSHKey:
            guard field == SSHKeys.privateField else {
                throw CredValetError.invalid("a generated SSH key goes in the field '\(SSHKeys.privateField)'")
            }
            let key = SSHKeys.generate(comment: "\(Brand.name):\(ref.path)")
            // A key made here has never been anywhere else. Keep it so.
            record.kind = .sshKey
            record.allowEnvironment = false
            return (key, nil)
        case .none:
            throw CredValetError.invalid("a secret needs a value or a source")
        }
    }

    func setSecret(_ request: SetSecret, requester: Requester, origin: ChangeOrigin = .client) throws -> RecordInfo {
        var record = try visibleRecord(request.ref, origin: origin)
        let name = request.secret.field ?? record.kind.primarySecretName
        try Field.validateName(name)

        // Replacing a value changes what later requests are signed with: a
        // swapped key sends a person's data to someone else's account. A
        // new field can do the same, if the record's recipe refers to it.
        var details = [record.field(name) == nil ? "adds the field '\(name)'" : "replaces the current value of '\(name)'"]
        if !record.hosts.isEmpty {
            details.append("its secret may be sent to: \(record.hosts.map(\.description).joined(separator: ", "))")
        }
        // An expiry date was noted for the value that is on its way out,
        // so the new value brings its own or has none.
        let isMainSecret = name == (record.primarySecretField?.name ?? record.kind.primarySecretName)
        let replacesValue = record.field(name)?.isSecret == true
        var expiry: Date??
        if isMainSecret, replacesValue || request.expiresAt != nil {
            expiry = .some(request.expiresAt)
            switch (record.expiresAt, request.expiresAt) {
            case (let old?, nil):
                details.append("clears the expiry date, \(Timestamp.day(old)), which was the old value's")
            case (let old, let new?) where old != new:
                details.append("expires: \(Timestamp.day(new))")
            default:
                break
            }
        }
        if origin == .client {
            // With room for the line about a value that can be guessed,
            // whether or not it will be there. See `roomForGuessableNotes`.
            _ = try Self.promptDetails(
                details + Self.sourceDetails([request.secret]) + Self.roomForGuessableNotes([request.secret], in: record))
        }
        if !request.secret.isTyped {
            // Taken before asking, so it is the value the request was made with.
            let early = try resolve(
                request.secret, ref: record.ref, field: name, details: [], requester: requester, operation: "setSecret",
                into: &record)
            if record.kind == .sshKey, name == SSHKeys.privateField {
                try SSHKeys.adopt(early.value, into: &record)
            }
            let weak = GuessableValue.isGuessable(early.value) ? [request.secret.field] : []
            try approveChange(
                requester: requester, operation: "setSecret", action: "set '\(name)' of \(record.ref)",
                details: details + Self.sourceDetails([request.secret]) + Self.guessableNotes(fields: weak, in: record),
                records: [record.ref], origin: origin, about: [record])
            return try store(
                early.value, cleanup: early.cleanup, field: name, in: record, expiry: expiry, requester: requester)
        }
        let typed = try resolve(
            request.secret, ref: record.ref, field: name, details: details, requester: requester, operation: "setSecret",
            into: &record)
        if record.kind == .sshKey, name == SSHKeys.privateField {
            try SSHKeys.adopt(typed.value, into: &record)
        }
        return try store(typed.value, cleanup: nil, field: name, in: record, expiry: expiry, requester: requester)
    }

    /// - Parameter expiry: the expiry date the record gets with the new
    ///   value, where nil inside means none. Nil leaves the date alone.
    private func store(
        _ value: Data, cleanup: (() -> Void)?, field name: String, in record: Record, expiry: Date??,
        requester: Requester
    ) throws -> RecordInfo {
        let info = try state.write { vault -> RecordInfo in
            guard var current = vault.record(id: record.id) else {
                throw CredValetError.notFound("record \(record.ref) no longer exists")
            }
            // Fields set while resolving (a generated key's public half).
            for field in record.fields where current.field(field.name) != field && !field.isSecret {
                current.setField(field)
            }
            current.kind = record.kind
            // Resolving can close a record to programs (a key generated
            // here). It never opens one.
            current.allowEnvironment = current.allowEnvironment && record.allowEnvironment
            let sealed = try vault.seal(value, recordID: current.id, field: name)
            current.setField(Field(name: name, value: .secret(sealed)))
            if let expiry { current.expiresAt = expiry }
            current.updatedAt = Date()
            try vault.update(current)
            return RecordInfo(current)
        }
        cleanup?()
        recordChange(requester: requester, operation: "setSecret", records: [info.ref], detail: "field \(name)")
        return info
    }

    func importRecords(
        _ request: ImportRecords, requester: Requester, origin: ChangeOrigin = .client
    ) throws -> ImportRecords.Reply {
        guard request.items.count <= 2000 else { throw CredValetError.invalid("too many records in one import") }
        var planned: [PlannedRecord] = []
        var replacements: [(record: Record, input: SecretInput)] = []
        var skipped: [ImportRecords.Reply.Skipped] = []
        var seen = Set<Ref>()
        let addOnly = Set(request.addOnly ?? [])
        // Names in the batch that records closed to agents have. Skipping
        // them as "exists" would name those records, and so would bringing
        // in the rest: the one that stayed out is the one that is taken.
        // With any of them in it, the whole batch is put to the person to
        // be dismissed, and the requester hears a no.
        var closed: [Ref] = []
        // The records whose new values can be guessed, for the prompt.
        var guessable: [Ref] = []

        for item in request.items {
            let ref = item.record.ref
            guard seen.insert(ref).inserted else {
                skipped.append(.init(ref: ref, reason: "listed twice"))
                continue
            }
            // An import carries its values. It cannot ask for each one.
            guard item.secrets.allSatisfy({ $0.value != nil }) else {
                skipped.append(.init(ref: ref, reason: "an imported record must carry its values"))
                continue
            }
            // A record the requester may not know about is, for now, no
            // record: the item goes the way of one with a free name.
            let existing = state.read { $0.record(ref) }
            if let existing, existing.level != .offLimits || origin == .owner {
                if request.overwrite, !addOnly.contains(ref), let input = item.secrets.first {
                    // A new private key brings a new public half. What is
                    // not a key at all is turned away here, before anyone
                    // is asked, and not halfway through storing.
                    var probe = existing
                    if existing.kind == .sshKey, (input.field ?? existing.kind.primarySecretName) == SSHKeys.privateField,
                       let value = input.value, (try? SSHKeys.adopt(value, into: &probe)) == nil {
                        skipped.append(.init(ref: ref, reason: "the new value is not an SSH private key that can be used"))
                    } else {
                        replacements.append((existing, input))
                        if Self.isSentInRequests(existing), let value = input.value, GuessableValue.isGuessable(value) {
                            guessable.append(ref)
                        }
                    }
                } else {
                    skipped.append(.init(ref: ref, reason: "exists"))
                }
                continue
            }
            do {
                var record = try plan(item, origin: origin)
                var weak: [String?] = []
                _ = try fill(
                    &record.record, from: item.secrets, details: [], requester: requester, operation: "import",
                    weak: &weak)
                try record.record.validate()
                planned.append(record)
                if existing != nil { closed.append(ref) }
                if !weak.isEmpty, Self.isSentInRequests(record.record) { guessable.append(ref) }
            } catch let error as CredValetError {
                skipped.append(.init(ref: ref, reason: error.message))
            }
        }
        guard !planned.isEmpty || !replacements.isEmpty else {
            return ImportRecords.Reply(added: [], replaced: [], skipped: skipped)
        }

        // One prompt for the whole batch, with what matters most first:
        // a value that replaces one, then every record the requester
        // chose something for. Those lines are shown in full or the
        // import is refused. The rest are new records with nothing chosen
        // but a name and a value. In a long import they are summed up in
        // one line, and their names are in the list of records all the
        // same.
        func line(_ item: PlannedRecord) -> String { "\(item.record.ref): \(item.details.joined(separator: "; "))" }
        var details = replacements.map { existing, input -> String in
            // The date goes with the value it was noted for, as it does
            // when a value is set, and the person is told here too.
            let name = input.field ?? existing.kind.primarySecretName
            guard let old = existing.expiresAt, name == existing.primarySecretField?.name else {
                return "\(existing.ref): replaces the current value"
            }
            return "\(existing.ref): replaces the current value, and clears the expiry date, "
                + "\(Timestamp.day(old)), which was the old value's"
        }
        details += planned.filter { !$0.plain }.map(line)
        let ordinary = planned.filter(\.plain)
        // The values came with the request, so its sender knows them, and
        // a line that is there for weak ones tells it nothing.
        let notes = guessable.isEmpty ? [] : [Self.guessableNote(records: guessable)]
        if (try? Self.promptDetails(details + ordinary.map(line) + notes)) != nil {
            details += ordinary.map(line)
        } else if !ordinary.isEmpty {
            details.append(
                "\(ordinary.count) new record\(ordinary.count == 1 ? "" : "s") with nothing chosen but a name and a value: "
                + "each may be sent where the catalog says its service is, or nowhere. They are listed with the records.")
        }
        details += notes
        let count = planned.count + replacements.count
        let action = "import \(count) record\(count == 1 ? "" : "s")" + (origin == .client ? " with values it sent" : "")
        let named = planned.map(\.record.ref) + replacements.map(\.record.ref)
        // The records that were to come in, and not the ones that have
        // their names: see `add`.
        let subjects = planned.map(\.record) + replacements.map(\.record)
        try approveChange(
            requester: requester, operation: "import", action: action,
            details: details, records: named, origin: origin,
            notice: closed.isEmpty ? nil : Self.closedNameNotice(closed, "Nothing will be imported."),
            about: subjects)
        // Not reached with a notice. See `add`.
        guard closed.isEmpty else { throw Self.refusedLikeANo }

        var replaced: [Ref] = []
        let added = try writeApproved(
            requester: requester, operation: "import", action: action, records: named, about: subjects
        ) { vault -> [Ref] in
            for item in planned {
                try Self.refuseNameClosedMeanwhile(item.record.ref, in: vault, origin: origin)
                try vault.insert(item.record)
            }
            for (record, input) in replacements {
                guard let value = input.value, var current = vault.record(id: record.id) else { continue }
                let name = input.field ?? current.kind.primarySecretName
                try Field.validateName(name)
                if current.kind == .sshKey, name == SSHKeys.privateField {
                    try SSHKeys.adopt(value, into: &current)
                }
                let sealed = try vault.seal(value, recordID: current.id, field: name)
                current.setField(Field(name: name, value: .secret(sealed)))
                // The date was the old value's.
                if name == current.primarySecretField?.name { current.expiresAt = nil }
                current.updatedAt = Date()
                try vault.update(current)
                replaced.append(current.ref)
            }
            return planned.map(\.record.ref)
        }
        recordChange(
            requester: requester, operation: "import", records: added + replaced,
            detail: "\(added.count) added, \(replaced.count) replaced")
        return ImportRecords.Reply(added: added, replaced: replaced, skipped: skipped)
    }

    // MARK: Manage

    func edit(_ request: Edit, requester: Requester, origin: ChangeOrigin = .client) throws -> RecordInfo {
        let record = try visibleRecord(request.ref, origin: origin)
        let changes = request.changes
        guard !changes.isEmpty else { return RecordInfo(record) }
        let (updated, summary, policy) = try Self.apply(changes, to: record, origin: origin)
        try updated.validate()
        guard !summary.isEmpty else { return RecordInfo(record) }
        // A new name that is taken is refused here, before anyone is
        // asked to approve what cannot be done. One that a record closed
        // to agents has is dealt with as in `add`.
        var notice: String?
        if updated.ref != record.ref, try takenByClosedRecord(updated.ref, origin: origin) {
            notice = Self.closedNameNotice([updated.ref], "Nothing will be changed.")
        }

        // In the app nobody reads a prompt: the person made the change in
        // a form, and a form can be typed into by a program. The system's
        // dialog names what the change does to where the secret may go
        // and who may use it.
        let action = "change the record \(record.ref)"
        // A value stored where nothing is sent starts being sent with its
        // first host, and this is when the person hears that it is one
        // that can be guessed. The line is for the prompt only: `summary`
        // goes into the log. Room for it is checked whatever the value
        // is, so that a refusal does not say what it is.
        var shown = summary
        if origin == .client, !Self.isSentInRequests(record), Self.isSentInRequests(updated) {
            let fields = record.fields.filter(\.isSecret).map(\.name)
            _ = try Self.promptDetails(summary + fields.map { Self.guessableNote(field: $0) })
            let primary = record.primarySecretField?.name
            shown += guessableFields(of: record).map { Self.guessableNote(field: $0 == primary ? nil : $0) }
        }
        try approveChange(
            requester: requester, operation: "edit", action: action,
            details: shown, records: [record.ref], origin: origin,
            ownerReason: policy.isEmpty ? action : "\(action): \(policy.joined(separator: ", "))", notice: notice,
            about: [record])
        // Not reached with a notice. See `add`.
        guard notice == nil else { throw Self.refusedLikeANo }

        let info = try writeApproved(
            requester: requester, operation: "edit", action: action, records: [record.ref], about: [record]
        ) { vault -> RecordInfo in
            guard let current = vault.record(id: record.id) else {
                throw CredValetError.notFound("record \(record.ref) no longer exists")
            }
            // Apply to the record as it is now, in case it changed while
            // the person was deciding.
            var (latest, _, _) = try Self.apply(changes, to: current, origin: origin)
            try latest.validate()
            if latest.ref != current.ref { try Self.refuseNameClosedMeanwhile(latest.ref, in: vault, origin: origin) }
            latest.updatedAt = Date()
            try vault.update(latest)
            return RecordInfo(latest)
        }
        if info.ref != record.ref { state.renameGrants(recordID: record.id, to: info.ref) }
        if changes.touchesPolicy {
            // An approval was given for the record as it was.
            revokeApprovals(recordID: record.id)
        }
        recordChange(requester: requester, operation: "edit", records: [info.ref], detail: summary.joined(separator: "; "))
        return info
    }

    /// Applies changes and describes each one for the approval prompt.
    ///
    /// What decides where a secret may go and who may use it comes first
    /// in the description: a rename, the kind, hosts, the recipe, the
    /// level, rules, and whether the value may be shown or handed out.
    /// Nothing is left out of a prompt, but the top is what is read.
    ///
    /// - Returns: the changed record, one line per change, and the names
    ///   of the changed things of that first sort.
    static func apply(
        _ changes: RecordChanges, to original: Record, origin: ChangeOrigin = .client
    ) throws -> (Record, [String], [String]) {
        var record = original
        var first: [String] = []
        var policy: [String] = []
        var rest: [String] = []

        func describe(_ value: String?) -> String { value ?? "(none)" }

        if let ref = changes.ref, ref != record.ref {
            first.append("rename to \(ref)")
            policy.append("renamed to \(ref)")
            record.ref = ref
        }
        if let kind = changes.kind, kind != record.kind {
            first.append("kind: \(record.kind.displayName) → \(kind.displayName)")
            policy.append("kind")
            record.kind = kind
        }
        if let hosts = changes.hosts {
            let patterns = try hosts.map { try HostPattern($0) }
            if patterns != record.hosts {
                // A pattern the record already has is not held against an
                // edit that leaves it there, so that the record can still
                // be changed. A new one of the kind is refused.
                try HostPattern.refuseSharedDomains(patterns.filter { !record.hosts.contains($0) })
                let before = record.hosts.map(\.description).joined(separator: ", ")
                let after = patterns.map(\.description).joined(separator: ", ")
                first.append("hosts: \(before.isEmpty ? "(none)" : before) → \(after.isEmpty ? "(none)" : after)")
                policy.append(patterns.isEmpty ? "no hosts" : "sent to \(after)")
                record.hosts = patterns
            }
        }
        if changes.clearAuth == true, record.auth != nil {
            first.append("remove the auth recipe")
            policy.append("auth recipe")
            record.auth = nil
        }
        if let auth = changes.auth, auth != record.auth {
            // The recipe decides where in a request the secret is put, so
            // the person sees the new one in full.
            first.append("auth recipe: \(record.auth?.summary ?? "(none)") → \(auth.summary)")
            if !policy.contains("auth recipe") { policy.append("auth recipe") }
            record.auth = auth
        }
        if let level = changes.level, level != record.level {
            first.append("level: \(record.level.rawValue) → \(level.rawValue)")
            policy.append("level \(level.rawValue)")
            record.level = level
        }
        if let rules = changes.rules, rules != record.rules {
            first.append("rules: \(rules.isEmpty ? "(none)" : rules.map(\.summary).joined(separator: "; "))")
            policy.append("rules")
            record.rules = rules
        }
        if let writeOnce = changes.writeOnce, writeOnce != record.writeOnce {
            // The app says of this switch that it cannot be taken back.
            // If an edit could, the value of a record a person had closed
            // for good would be one approval away from the screen again.
            guard writeOnce else {
                throw CredValetError.invalid(
                    "\(record.ref) is write once, and that cannot be taken back. "
                    + "To see a value again, replace it with one you have.")
            }
            first.append("write once: \(writeOnce)")
            policy.append("write once")
            record.writeOnce = writeOnce
        }
        if let allow = changes.allowEnvironment, allow != record.allowEnvironment {
            first.append(
                "may be handed to programs: \(allow)"
                + (allow && record.supportsBrokeredHTTP
                    ? " (a program that holds the value can read it, and is not bound by the record's hosts and rules)" : ""))
            policy.append(allow ? "may be handed to programs" : "not handed to programs")
            record.allowEnvironment = allow
        }
        // A record that this change makes usable in requests no longer
        // has to be handed to programs to be of any use, and what holds
        // for a new record holds for it: it is not, unless somebody says
        // so. Said in the prompt, as every change is. In the app the
        // switch is on the form the person saves, and stays as they
        // left it.
        if origin == .client, changes.allowEnvironment == nil, record.allowEnvironment,
           !original.supportsBrokeredHTTP, record.supportsBrokeredHTTP
        {
            first.append(
                "may be handed to programs: false. It can be used in requests now, where no program holds it "
                + "(`\(Brand.cli) edit \(record.ref) --allow-env true` goes on handing it over)")
            policy.append("not handed to programs")
            record.allowEnvironment = false
        }
        // Rules are about requests the daemon sends or lets through.
        // Whoever writes them should know which requests those are not.
        if record.allowEnvironment, !record.rules.isEmpty,
           record.rules != original.rules || !original.allowEnvironment
        {
            first.append(Self.rulesDoNotBindPrograms)
        }

        for (name, value) in (changes.setFields ?? [:]).sorted(by: { $0.key < $1.key }) {
            try Field.validateName(name)
            let field = Field(name: name, value: .plain(value))
            guard record.field(name) != field else { continue }
            if origin == .client { try refuseSecretField(name, value: value, in: record.kind) }
            if record.field(name)?.isSecret == true {
                first.append("field \(name): secret replaced by a plain value")
            } else {
                rest.append("field \(name): \(describe(record.field(name)?.plainValue)) → \(value)")
            }
            record.setField(field)
        }
        for name in changes.removeFields ?? [] where record.field(name) != nil {
            rest.append("remove field \(name)")
            record.removeField(name)
        }
        func text(_ name: String, _ new: String?, _ path: WritableKeyPath<Record, String?>) {
            guard let new else { return }
            let value = nonEmpty(new)
            guard value != record[keyPath: path] else { return }
            rest.append("\(name): \(describe(record[keyPath: path])) → \(describe(value))")
            record[keyPath: path] = value
        }
        if origin == .client {
            try refuseSecretLooking(
                title: changes.title.flatMap(nonEmpty), tags: changes.tags, notes: changes.notes.flatMap(nonEmpty))
        }
        text("title", changes.title, \.title)
        text("service", changes.service, \.service)
        text("environment", changes.environment, \.environment)
        text("env name", changes.envName, \.envName)
        text("notes", changes.notes, \.notes)
        if let tags = changes.tags, tags != record.tags {
            rest.append("tags: \(tags.joined(separator: ", "))")
            record.tags = tags
        }
        if changes.clearExpiry == true, let old = record.expiresAt {
            rest.append("expires: \(Timestamp.day(old)) → (never)")
            record.expiresAt = nil
        }
        if let expires = changes.expiresAt, expires != record.expiresAt {
            rest.append("expires: \(record.expiresAt.map { Timestamp.day($0) } ?? "(never)") → \(Timestamp.day(expires))")
            record.expiresAt = expires
        }
        return (record, first + rest, policy)
    }

    func remove(_ request: Remove, requester: Requester, origin: ChangeOrigin = .client) throws -> Empty {
        let record = try visibleRecord(request.ref, origin: origin)
        try approveChange(
            requester: requester, operation: "remove", action: "delete the record \(record.ref)",
            records: [record.ref], origin: origin, about: [record])
        // The record as it was when it went: by the time the log is
        // written there is no record of that name to say whether it was
        // closed to agents.
        let removed = try state.write { vault -> Record in
            let last = vault.record(id: record.id) ?? record
            try vault.remove(record.ref)
            return last
        }
        revokeApprovals(recordID: record.id)
        recordChange(requester: requester, operation: "remove", records: [record.ref], about: [removed])
        return Empty()
    }

    func startSession(_ request: StartSession, requester: Requester) throws -> ListGrants.Reply {
        guard !request.refs.isEmpty else { throw CredValetError.invalid("name at least one record") }
        guard request.duration >= 60, request.duration <= 24 * 60 * 60 else {
            throw CredValetError.invalid("a session lasts between one minute and 24 hours")
        }
        guard requester.canHoldApprovals else {
            throw CredValetError.denied("\(Brand.name) cannot tell who is asking, so it cannot remember an approval for it")
        }
        let records = try request.refs.map { try visibleRecord($0) }
        if let strict = records.first(where: { $0.level == .strict }) {
            throw CredValetError.invalid("\(strict.ref) is set to ask every time, so a session cannot cover it")
        }
        let session = request.session ?? Grant.makeID()
        // Say what a yes covers for the records that were asked for, and
        // nothing that does not apply to them.
        var details: [String] = []
        let handedOver = records.filter(\.allowEnvironment)
        let handed = !handedOver.isEmpty
        if records.contains(where: { $0.kind != .sshKey }) || handed {
            // A record that may not be handed to programs is not handed
            // over under a session either, and the line says which is which.
            var line = "This covers requests made through \(Brand.name)"
            if handedOver.count == records.count {
                line += " and handing the secrets to programs it starts."
            } else if handed {
                line += ", and handing \(handedOver.map(\.ref.path).joined(separator: ", ")) to programs it starts. The others are not handed over."
            } else {
                line += "."
            }
            details.append(line)
        }
        if records.contains(where: { $0.kind == .sshKey }) {
            details.append("For SSH keys it covers every login and every signature made with them.")
        }
        // An approval for one of these that ended because an answer held
        // its secret is asked for again here, so this says why.
        details.insert(contentsOf: maskedAnswerLines(for: records, requester: requester), at: 0)
        // A record may go to a plain-http port on this machine, which is
        // whichever program holds it. The ones that listen now are named,
        // and the session covers requests to them. It does not cover a
        // program that takes such a port later: that one is asked about.
        let listening = records.map { record in
            (record: record, destinations: listeners(of: record, requester: requester))
        }
        var named: [String] = []
        for item in listening {
            for destination in item.destinations {
                for line in promptLines(for: destination, record: item.record, use: .http, requester: requester)
                where !named.contains(line) { named.append(line) }
            }
        }
        // Named in full, or not covered.
        let namesListeners = !named.isEmpty && (try? Self.promptDetails(details + named)) != nil
        if namesListeners { details += named }
        let decision = ask(ApprovalRequest(
            kind: .session, requester: requester,
            action: "use \(records.count) record\(records.count == 1 ? "" : "s") for \(TerminalApprover.describe(request.duration)) without asking again",
            details: details,
            records: records.map(\.ref), rememberable: false, duration: request.duration, handsOver: handed))
        if case .denied(let reason) = decision {
            state.record(AuditEntry(
                requester: requester.summary, processID: requester.processID, operation: "startSession",
                records: records.map(\.ref.path), outcome: .denied, detail: reason), about: records)
            throw CredValetError.denied("not approved: \(reason)")
        }
        // Recorded first: a session that cannot be recorded is not given.
        try state.recordBeforeUse(
            AuditEntry(
                requester: requester.summary, processID: requester.processID, operation: "startSession",
                records: records.map(\.ref.path), outcome: .approved,
                detail: "session \(session), \(Int(request.duration)) s"),
            about: records)
        let grants = listening.map { item in
            var approved: [String: ApprovedListener] = [:]
            if namesListeners {
                for destination in item.destinations {
                    approved[destination.endpoint.description] = destination.program?.approved
                }
            }
            // Handing over is part of the session for the records the
            // person was told it is, and for no other.
            return state.addGrant(
                record: item.record, requester: requester, duration: request.duration, session: session,
                handsOver: item.record.allowEnvironment, listeners: approved)
        }
        approvedAfterMaskedAnswer(records, lasting: true, requester: requester, duration: request.duration)
        return ListGrants.Reply(grants: grants)
    }

    func addRule(_ request: AddRule, requester: Requester, origin: ChangeOrigin = .client) throws -> ListRules.Reply {
        let rule = GlobalRule(host: request.host, rule: request.rule)
        try rule.validate()
        // A rule can only take access away, but it still changes how the
        // vault behaves for everyone, and "deny everything" is a way to
        // get in a person's way.
        try approveChange(
            requester: requester, operation: "addRule", action: "add the rule '\(rule.summary)' for all records",
            records: [], origin: origin)
        let rules = try state.write { vault -> [GlobalRule] in
            guard vault.contents.settings.rules.count < 200 else {
                throw CredValetError.invalid("too many rules")
            }
            vault.updateSettings { $0.rules.append(rule) }
            return vault.contents.settings.rules
        }
        recordChange(requester: requester, operation: "addRule", records: [], detail: rule.summary)
        return ListRules.Reply(rules: rules)
    }

    func removeRule(
        _ request: RemoveRule, requester: Requester, origin: ChangeOrigin = .client
    ) throws -> ListRules.Reply {
        guard let rule = state.read({ $0.contents.settings.rules.first { $0.id == request.id } }) else {
            throw CredValetError.notFound("no rule with id \(request.id)")
        }
        // Removing a rule gives access back.
        try approveChange(
            requester: requester, operation: "removeRule", action: "remove the rule '\(rule.summary)'",
            records: [], origin: origin)
        let rules = try state.write { vault -> [GlobalRule] in
            vault.updateSettings { $0.rules.removeAll { $0.id == request.id } }
            return vault.contents.settings.rules
        }
        recordChange(requester: requester, operation: "removeRule", records: [], detail: rule.summary)
        return ListRules.Reply(rules: rules)
    }

    // MARK: Use (without using)

    func check(_ request: Check, requester: Requester) throws -> Check.Reply {
        var shape: RequestShape?
        if let url = request.url {
            shape = try HTTPBroker.parse(url: url, method: request.method ?? "GET").shape
        }
        let record: Record
        if let ref = request.ref {
            record = try visibleRecord(ref)
        } else if let shape {
            record = try HTTPBroker(daemon: self).recordCovering(shape)
        } else {
            throw CredValetError.invalid("name a record or a URL to check")
        }
        func refused(_ reason: String) -> Check.Reply {
            Check.Reply(decision: "deny", reason: reason, ref: record.ref)
        }
        // Whether the record can be used this way at all comes first. The
        // use itself stops there, before anybody is asked, so "ask" or
        // "allow" would promise something that is not going to happen.
        var decided = record
        switch request.use {
        case .http, .proxy:
            guard record.kind.isSentInRequests else {
                return refused(
                    "\(record.ref) is a record of kind '\(record.kind.displayName)', which is never sent in a request")
            }
            guard record.supportsBrokeredHTTP else {
                let how = request.use == .http ? "for HTTP requests" : "through the proxy"
                return refused(
                    "\(record.ref) cannot be used \(how): it needs hosts and an auth recipe "
                    + "(`\(Brand.cli) edit \(record.ref) --host … --auth …`)")
            }
            if request.use == .proxy, proxy == nil { return refused("the proxy is not running") }
        case .environment:
            guard record.primarySecretField != nil else { return refused("record \(record.ref) has no secret") }
            // A command that is handed the value makes its requests
            // itself. No URL is looked at for it, here or when it runs.
            shape = nil
        case .field:
            // A field that is not a secret, in a variable of a command.
            // Nothing of the record is sent anywhere for it.
            shape = nil
        case .ssh:
            guard record.kind == .server || record.kind == .sshKey else {
                return refused("\(record.ref) is not a server or an SSH key")
            }
            guard sshAgent != nil else { return refused("the SSH agent is not running") }
            // What signs for a server is the key its `key` field names,
            // and that is the record a person is asked about.
            if record.kind == .server, let pointer = record.field("key")?.plainValue {
                guard let ref = try? SecretPointer(pointer).ref, let key = try? visibleRecord(ref) else {
                    return refused("the 'key' field of \(record.ref) does not name a record")
                }
                decided = key
            }
            shape = nil
        }
        // A request to a plain-http host on this machine depends on who
        // holds the port, as the request itself would.
        var local: LocalDestination?
        if let shape, record.allowsHost(scheme: shape.scheme, host: shape.host, port: shape.port) {
            do {
                local = try LocalListener.look(at: shape, requester: requester, commands: commands)
            } catch let error as CredValetError {
                return Check.Reply(decision: "deny", reason: error.message, ref: record.ref)
            }
        }
        let decision = Policy.decide(
            record: decided, use: request.use, request: shape,
            hasGrant: hasApproval(for: decided, use: request.use, local: local, requester: requester),
            globalRules: state.read { $0.contents.settings.rules },
            overLimit: { self.state.isOverLimit($0, limit: $1) })
        switch decision {
        case .allow: return Check.Reply(decision: "allow", reason: nil, ref: record.ref)
        case .ask(_, let reason): return Check.Reply(decision: "ask", reason: reason, ref: record.ref)
        case .deny(let reason): return Check.Reply(decision: "deny", reason: reason, ref: record.ref)
        }
    }

    func sshInfo(_ request: SSHInfo) throws -> SSHInfo.Reply {
        let record = try visibleRecord(request.ref)
        guard record.kind == .server || record.kind == .sshKey else {
            throw CredValetError.invalid("\(record.ref) is not a server or an SSH key")
        }
        guard let agent = sshAgent else {
            throw CredValetError.unavailable("the SSH agent is not running")
        }
        // A server record points at its key with a `key` field holding a
        // ref. A key record can be used on its own; the caller then says
        // where to connect.
        var keyRecord: Record? = record.kind == .sshKey ? record : nil
        if let pointer = record.field("key")?.plainValue {
            guard let ref = try? SecretPointer(pointer).ref else {
                throw CredValetError.invalid("the 'key' field of \(record.ref) does not name a record")
            }
            keyRecord = try visibleRecord(ref)
        }
        let host = record.field("host")?.plainValue ?? ""
        guard !host.isEmpty || record.kind == .sshKey else {
            throw CredValetError.invalid("record \(record.ref) has no 'host' field")
        }
        // These two become arguments of `ssh`. One that starts with a
        // dash would be read as an option, and `-oProxyCommand=…` is an
        // option that runs a program.
        let user = record.field("user")?.plainValue
        for (name, value) in [("host", host), ("user", user ?? "")] where !Self.isSafeDestinationPart(value) {
            throw CredValetError.invalid(
                "the '\(name)' field of \(record.ref) cannot be used with ssh: "
                + "it starts with '-' or has a space or a control character in it")
        }
        return SSHInfo.Reply(
            host: host, port: record.field("port")?.plainValue.flatMap { Int($0) },
            user: user, agentSocket: agent.socketPath,
            publicKey: keyRecord.flatMap { SSHKeys.publicKey(of: $0)?.authorizedKey }, keyRef: keyRecord?.ref)
    }

    /// Whether a host or user name can be given to `ssh` as it is.
    static func isSafeDestinationPart(_ text: String) -> Bool {
        !text.hasPrefix("-") && text.unicodeScalars.allSatisfy { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .spaceSeparator: return false
            default: return true
            }
        }
    }

    static func nonEmpty(_ text: String?) -> String? {
        guard let text else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
