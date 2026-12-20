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

        for use in uses {
            let decision = Policy.decide(
                record: use.record, use: use.use, request: use.request,
                hasGrant: state.hasGrant(
                    recordID: use.record.id, scope: requester.scope, use: use.use, purpose: use.purpose),
                levelSatisfied: levelSatisfied,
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
                toAsk.append((use, rememberable && use.rememberable))
            case .deny(let reason):
                state.record(AuditEntry(
                    requester: requester.summary, processID: requester.processID, operation: operation,
                    records: refs, target: target, outcome: .denied, detail: reason), about: subjects)
                throw CredValetError.denied(reason)
            }
        }

        var outcome = AuditEntry.Outcome.allowed
        var remembered: [IntendedUse] = []
        if !toAsk.isEmpty {
            // "Allow for a while" is offered only if it would mean something
            // for every record in the prompt, and only to a requester that
            // can be told apart from the next one.
            let rememberable = toAsk.allSatisfy(\.rememberable) && requester.canHoldApprovals
            var details = details
            if let note = toAsk.compactMap({ $0.use.request?.pathNote }).first { details.append(note) }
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

        // The entry comes first, and the rest depends on it. A use that
        // cannot be recorded does not happen, and a yes that led to none is
        // not remembered either.
        try state.recordBeforeUse(
            AuditEntry(
                requester: requester.summary, processID: requester.processID, operation: operation,
                records: refs, target: target, outcome: outcome),
            of: uses.map(\.record.id), about: subjects)
        for use in remembered {
            // The approval covers what was asked for and no more: saying
            // yes to a request the daemon sends is not saying yes to
            // handing the secret out.
            state.addGrant(
                record: use.record, requester: requester, duration: settings.grantDuration,
                handsOver: use.use.handsOver, purpose: use.purpose)
        }
        state.settleRates(places)
        wentAhead = true
        for use in uses { state.noteUse(recordID: use.record.id, scope: requester.scope) }
        return outcome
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
