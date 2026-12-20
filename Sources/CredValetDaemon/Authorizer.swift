import Foundation
import CredValetCore

/// One intended use of one record's secret.
struct IntendedUse {
    var record: Record
    var use: SecretUse
    var request: RequestShape?
    /// What the use is for, when an approval should reach no further than
    /// that. See `Grant.purpose`.
    var purpose: String?
    /// False if "allow for a while" must not be offered for this use,
    /// whatever the record's level says.
    var rememberable = true
    /// Where the secret is about to go, when that is a plain-http host on
    /// this machine: the one address, and the program that was found
    /// listening on it.
    ///
    /// Such a use is for that program. The prompt names it, an approval
    /// that is remembered is kept for it, and an earlier approval counts
    /// only if it was given for the same program.
    var local: LocalDestination?
    /// The program the larger thing this use is part of was approved for,
    /// if that is known and is not kept with the approvals: a command
    /// that was allowed once.
    var approvedBefore: ApprovedListener?
    /// Programs that listen where the secret may go later, for a use that
    /// is not a request yet: a command that gets a placeholder. They are
    /// named in the prompt, and a yes is a yes to them too.
    var listening: [LocalDestination] = []
}

/// How a set of uses was let through.
struct Authorization {
    var outcome: AuditEntry.Outcome
    /// The programs a person was shown as listening and said yes to, by
    /// record.
    var listeners: [(record: UUID, destination: LocalDestination)] = []
}

extension Daemon {
    /// Decides whether the uses may go ahead, asking a person if policy
    /// says so, and writes the outcome to the audit log.
    ///
    /// All uses belong to one action (one command, one request), so they
    /// are approved or refused together and a person sees one prompt.
    ///
    /// - Returns: `.allowed` or `.approved`, for the caller's own logging.
    /// - Throws: `CredValetError.denied` if policy or the person refuses, and
    ///   `CredValetError.storage` if the yes could not be written to the audit
    ///   log. Either way the caller does not use the secret.
    @discardableResult
    func authorize(
        _ uses: [IntendedUse], requester: Requester, operation: String,
        action: String, details: [String] = [], handedNames: [String] = [], target: String?,
        levelSatisfied: Bool = false
    ) throws -> AuditEntry.Outcome {
        try authorization(
            for: uses, requester: requester, operation: operation, action: action, details: details,
            handedNames: handedNames, target: target, levelSatisfied: { _ in levelSatisfied }
        ).outcome
    }

    /// `authorize`, for a caller that needs to know what the person was
    /// shown.
    ///
    /// - Parameter levelSatisfied: asked for each use. See `Policy.decide`.
    func authorization(
        for uses: [IntendedUse], requester: Requester, operation: String,
        action: String, details: [String] = [], handedNames: [String] = [], target: String?,
        levelSatisfied: (IntendedUse) -> Bool = { _ in false }
    ) throws -> Authorization {
        let settings = state.read { $0.contents.settings }
        let refs = uses.map(\.record.ref.path)
        // For the log: the records themselves, and not whichever records
        // have these names by the time an entry is written.
        let subjects = uses.map(\.record)
        // A place under each limit the uses fall under, taken when the
        // limit is looked at and given back unless the uses go ahead.
        // One action counts once against a limit, whatever the number of
        // records in it.
        var places: [String: UUID] = [:]
        var wentAhead = false
        defer { if !wentAhead { state.releaseRates(places) } }
        var toAsk: [(use: IntendedUse, rememberable: Bool)] = []
        // What a command was approved for at its start ends with an
        // answer that held a secret of its records. See MaskedAnswers.
        let standingEnded = standingApprovalEnded(for: uses, requester: requester)

        for use in uses {
            let decision = Policy.decide(
                record: use.record, use: use.use, request: use.request,
                hasGrant: hasApproval(
                    for: use.record, use: use.use, purpose: use.purpose, local: use.local, requester: requester),
                levelSatisfied: !standingEnded && levelSatisfied(use),
                globalRules: settings.rules,
                overLimit: { key, limit in
                    if places[key] != nil { return false }
                    guard let place = self.state.holdRate(key, limit: limit) else { return true }
                    places[key] = place
                    return false
                })
            switch decision {
            case .allow:
                continue
            case .ask(let rememberable, _):
                // What is remembered is remembered for a program. One
                // that cannot be looked at is asked about every time.
                let known = use.local == nil || use.local?.program != nil
                toAsk.append((use, rememberable && use.rememberable && known))
            case .deny(let reason):
                state.record(AuditEntry(
                    requester: requester.summary, processID: requester.processID, operation: operation,
                    records: refs, target: target, outcome: .denied, detail: reason), about: subjects)
                throw CredValetError.denied(reason)
            }
        }

        var outcome = AuditEntry.Outcome.allowed
        var remembered: [IntendedUse] = []
        var shown: [(record: UUID, destination: LocalDestination)] = []
        if !toAsk.isEmpty {
            // "Allow for a while" is offered only if it would mean something
            // for every record in the prompt, and only to a requester that
            // can be told apart from the next one.
            let rememberable = toAsk.allSatisfy(\.rememberable) && requester.canHoldApprovals
            var details = details
            // Who gets the secret comes before everything else.
            func lines(_ destination: LocalDestination, for use: IntendedUse) -> [String] {
                promptLines(
                    for: destination, record: use.record, use: use.use, purpose: use.purpose, requester: requester,
                    approvedBefore: use.approvedBefore)
            }
            details = toAsk.flatMap { item in item.use.local.map { lines($0, for: item.use) } ?? [] } + details
            // Why an approval that was given is asked for again, before
            // anything a client had a hand in.
            let afterMaskedAnswer = maskedAnswerLines(for: toAsk.map(\.use.record), requester: requester)
            details.insert(contentsOf: afterMaskedAnswer, at: 0)
            if let note = toAsk.compactMap({ $0.use.request?.pathNote }).first { details.append(note) }
            // A command has made no request yet. The programs that listen
            // where its secrets may go are named if the prompt has room
            // for all of them. If it has not, the yes is not for them, and
            // each is asked about when a request is on its way to it.
            let ahead = toAsk.flatMap { item in
                item.use.listening.map { (record: item.use.record.id, destination: $0, lines: lines($0, for: item.use)) }
            }
            // Two records that go to one port name one program.
            var aheadLines: [String] = []
            for line in ahead.flatMap(\.lines) where !aheadLines.contains(line) { aheadLines.append(line) }
            if !ahead.isEmpty, (try? Self.promptDetails(details + aheadLines)) != nil {
                details += aheadLines
                shown = ahead.map { ($0.record, $0.destination) }
            }
            shown += toAsk.compactMap { item in item.use.local.map { (item.use.record.id, $0) } }
            // A purpose narrows what is remembered only if every use in
            // the prompt shares it.
            let purposes = Set(toAsk.map(\.use.purpose))
            let purpose = purposes.count == 1 ? purposes.first ?? nil : nil
            let decision = ask(ApprovalRequest(
                kind: .use, requester: requester, action: action, details: details,
                records: toAsk.map(\.use.record.ref), rememberable: rememberable,
                duration: settings.grantDuration, handsOver: toAsk.contains { $0.use.use.handsOver },
                handedNames: handedNames, rememberScope: purpose.map { "for \($0)" }))
            switch decision {
            case .approved(let remember):
                outcome = .approved
                if remember, rememberable { remembered = toAsk.map(\.use) }
            case .denied(let reason):
                state.record(AuditEntry(
                    requester: requester.summary, processID: requester.processID, operation: operation,
                    records: refs, target: target, outcome: .denied, detail: reason), about: subjects)
                throw CredValetError.denied("not approved: \(reason)")
            }
        }

        // Which program the secret is on its way to belongs in the log
        // whether or not anyone was asked.
        let receivers = uses.compactMap { use in
            use.local.map { "to \($0.program?.name ?? LocalListener.hiddenName), listening on \($0.endpoint)" }
        }
        // The entry comes first, and the rest depends on it. A use that
        // cannot be recorded does not happen, and a yes that led to none is
        // not remembered either.
        try state.recordBeforeUse(
            AuditEntry(
                requester: requester.summary, processID: requester.processID, operation: operation,
                records: refs, target: target, outcome: outcome,
                detail: receivers.isEmpty ? nil : receivers.joined(separator: "; ")),
            of: uses.map(\.record.id), about: subjects)
        for use in remembered {
            // The approval covers what was asked for and no more: saying
            // yes to a request the daemon sends is not saying yes to
            // handing the secret out. And where the secret goes to a
            // program on this machine, it covers that program.
            var listeners: [String: ApprovedListener] = [:]
            for item in shown where item.record == use.record.id {
                if let program = item.destination.program {
                    listeners[item.destination.endpoint.description] = program.approved
                }
            }
            // An approval that already covers everything but the program
            // gets the program noted on it. A new one would replace it.
            if !listeners.isEmpty, state.noteListeners(
                listeners, record: use.record, requester: requester, use: use.use, purpose: use.purpose) {
                continue
            }
            state.addGrant(
                record: use.record, requester: requester, duration: settings.grantDuration,
                handsOver: use.use.handsOver, purpose: use.purpose, listeners: listeners)
        }
        state.settleRates(places)
        wentAhead = true
        // A yes that lasts, given with the line about a masked answer in
        // view: for a while, or to a command and not to one request.
        approvedAfterMaskedAnswer(
            toAsk.filter { !remembered.isEmpty || $0.use.request == nil }.map(\.use.record),
            lasting: true, requester: requester, duration: settings.grantDuration)
        for use in uses { state.noteUse(recordID: use.record.id, scope: requester.scope) }
        return Authorization(outcome: outcome, listeners: outcome == .approved ? shown : [])
    }

    /// Whether an approval that is in effect covers a use.
    ///
    /// An approval reaches a port on this machine only if it was given
    /// for the program that holds the port now. A listener that cannot be
    /// looked at cannot be told from the next one, so no approval reaches
    /// it.
    func hasApproval(
        for record: Record, use: SecretUse, purpose: String? = nil, local: LocalDestination?, requester: Requester
    ) -> Bool {
        guard state.hasGrant(recordID: record.id, scope: requester.scope, use: use, purpose: purpose) else {
            return false
        }
        guard let local else { return true }
        let approved = state.approvedListener(
            recordID: record.id, scope: requester.scope, use: use, purpose: purpose, at: local.endpoint.description)
        return approved.map { local.program?.isSame(as: $0) == true } ?? false
    }

    /// The lines of a prompt that name a program a secret goes to.
    ///
    /// Who gets the secret, and, if that is not who got it the last time
    /// the person said yes, that too: a yes given from habit is what a
    /// program that took the port is waiting for.
    ///
    /// - Parameter approvedBefore: the program an approval that is not
    ///   kept with the others was given for. See `IntendedUse`.
    func promptLines(
        for destination: LocalDestination, record: Record, use: SecretUse, purpose: String? = nil,
        requester: Requester, approvedBefore: ApprovedListener? = nil
    ) -> [String] {
        var lines = [destination.line]
        let before = approvedBefore ?? state.approvedListener(
            recordID: record.id, scope: requester.scope, use: use, purpose: purpose,
            at: destination.endpoint.description)
        if let before, destination.program?.isSame(as: before) != true {
            lines.append("this is not the program the earlier approval was for: that was \(before.summary)")
        }
        return lines
    }

    /// The programs that listen now where a record's secret may be sent
    /// on this machine, for a prompt that is about more than one request:
    /// a command, a session. Left out are the ports nobody holds yet and
    /// the ones where it is not clear who does. Those are asked about
    /// when a request goes there.
    func listeners(of record: Record, requester: Requester) -> [LocalDestination] {
        record.hosts.filter { $0.scheme == "http" }.compactMap { pattern in
            let host = pattern.host.contains(":") ? "[\(pattern.host)]" : pattern.host
            let shape = RequestShape(scheme: "http", host: host, port: pattern.port, method: "GET", path: "/")
            let found = try? LocalListener.look(at: shape, requester: requester, commands: commands)
            return found?.program == nil ? nil : found
        }
    }

    /// Asks a person to approve a change to the vault. Changes are never
    /// remembered: each one is its own decision.
    ///
    /// A change made in the app is not put to the approver: the one who
    /// would answer is the one making it. It is not taken on trust either.
    /// A window can be clicked and typed into by a program, so the person
    /// confirms that they are there, and the system's dialog names the
    /// change. Without that, the app would be a way to give a record a
    /// new host or a lower level that the socket does not offer.
    ///
    /// - Parameters:
    ///   - ownerReason: what the system's dialog says is being confirmed
    ///     for a change made in the app, if `action` alone leaves out
    ///     something the person should see there.
    ///   - notice: why the change will not be made whatever the person
    ///     says, for a client's request. With it this always throws, in
    ///     the words of a no. See `ApprovalRequest.notice`.
    ///   - subjects: the records the change is about, for the log, where
    ///     they are not the ones that have the names in `records` now: a
    ///     record that is about to be added. See `ClosedRecords.mark`.
    func approveChange(
        requester: Requester, operation: String, action: String, details: [String] = [], records: [Ref],
        origin: ChangeOrigin = .client, ownerReason: String? = nil, notice: String? = nil,
        about subjects: [Record]? = nil
    ) throws {
        func refused(_ reason: String) {
            state.record(
                AuditEntry(
                    requester: requester.summary, processID: requester.processID, operation: operation,
                    records: records.map(\.path), target: action, outcome: .denied, detail: reason),
                about: subjects)
        }
        switch origin {
        case .client:
            // A change is asked about in full or not at all. A prompt
            // with lines left out is how a new host gets a yes that was
            // meant for something else.
            _ = try Self.promptAction(action)
            _ = try Self.promptDetails(details)
            let decision = ask(ApprovalRequest(
                kind: .change, requester: requester, action: action, details: details,
                records: records, rememberable: false, duration: 0, notice: notice))
            if case .denied(let reason) = decision {
                refused(reason)
                throw CredValetError.denied("not approved: \(reason)")
            }
        case .owner:
            do {
                try confirmPresence(reason: ownerReason ?? action)
            } catch {
                refused("presence not confirmed")
                throw error
            }
        }
    }

    /// Notes a change that was made.
    ///
    /// - Parameter subjects: as for `approveChange`: a record that was
    ///   just removed.
    func recordChange(
        requester: Requester, operation: String, records: [Ref], detail: String? = nil, about subjects: [Record]? = nil
    ) {
        state.record(
            AuditEntry(
                requester: requester.summary, processID: requester.processID, operation: operation,
                records: records.map(\.path), outcome: .changed, detail: detail),
            about: subjects)
    }

    /// The record as it is now, for use after a person was asked.
    ///
    /// A person may take a while to answer. A record that was deleted or
    /// closed to agents in the meantime is not handed out on the strength
    /// of an old copy, and an approval given for one set of hosts and rules
    /// does not carry over to another.
    func current(_ record: Record) throws -> Record {
        guard let now = state.read({ $0.record(id: record.id) }), now.level != .offLimits else {
            throw CredValetError.notFound("no record named \(record.ref)")
        }
        guard now.hosts == record.hosts, now.auth == record.auth, now.level == record.level,
              now.rules == record.rules, now.allowEnvironment == record.allowEnvironment else {
            throw CredValetError.failed("\(record.ref) was changed while this request was waiting. Try again.")
        }
        return now
    }

    /// A record a client may know about. Off-limits records are reported as
    /// missing, so their existence is not revealed either. The person in
    /// the app sees all of them.
    func visibleRecord(_ ref: Ref, origin: ChangeOrigin = .client) throws -> Record {
        guard let record = state.read({ $0.record(ref) }), record.level != .offLimits || origin == .owner else {
            throw CredValetError.notFound("no record named \(ref)")
        }
        return record
    }
}
