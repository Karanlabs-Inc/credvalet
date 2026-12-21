import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// The app's approver in the place it works: a daemon that asks it, and
/// clients on the socket that wait for the answer.
@MainActor
final class AppApproverTests: XCTestCase {
    private func decision(_ center: ApprovalCenter) -> ApprovalRequest? {
        guard case .decision(let request) = center.current?.content else { return nil }
        return request
    }

    private func addStripe(_ vault: TestVault, secret: String = TestVault.madeUpSecret()) -> Task<RecordInfo, Error> {
        inBackground {
            try vault.call(Add(
                record: RecordDraft(ref: try Ref("myapp/stripe")),
                secrets: [SecretInput(value: Data(secret.utf8))]))
        }
    }

    func testTheDaemonReportsTheAppAsItsApprover() throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }

        XCTAssertEqual(vault.owner.status().approver, "app")
        XCTAssertEqual(try vault.call(Status()).approver, "app")
    }

    func testTheAppsYesIsAsGoodAsItsPresenceCheck() {
        // The daemon asks its approver whether a yes was confirmed by
        // something a program cannot produce, and serves a vault whose key
        // is in the keychain only if it was. The app answers for the check
        // it was started with.
        let real = ApprovalCenter(presence: ScriptedPresence(asksPerson: true), timeout: 30)
        XCTAssertTrue(real.confirmsPresence)
        XCTAssertTrue(AppApprover(center: real).confirmsPresence)

        let standIn = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        XCTAssertFalse(standIn.confirmsPresence)
        XCTAssertFalse(AppApprover(center: standIn).confirmsPresence)
    }

    func testAChangeAskedByAClientWaitsForThePersonAndIsStoredOnceAllowed() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let log = Lines()
        let vault = try TestVault(approver: AppApprover(center: center, log: { log.add($0) }))
        defer { vault.stop() }

        let adding = addStripe(vault)
        await eventually("the request reaches the panel") { center.current != nil }
        let request = try XCTUnwrap(decision(center))

        XCTAssertEqual(request.kind, .change)
        XCTAssertEqual(request.action, "add the record myapp/stripe")
        XCTAssertEqual(request.records.map(\.path), ["myapp/stripe"])
        XCTAssertFalse(request.requester.label.isEmpty)
        XCTAssertTrue(
            request.details.contains("its secret may be sent to: api.stripe.com, files.stripe.com"), "\(request.details)")
        XCTAssertFalse(request.rememberable)
        XCTAssertNil(ApprovalWording.rememberTitle(for: request), "a change is approved once or not at all")
        XCTAssertTrue(vault.owner.records().isEmpty, "nothing is stored before the answer")

        center.allowShown(remember: true)
        let record = try await adding.value

        XCTAssertEqual(record.ref.path, "myapp/stripe")
        XCTAssertEqual(vault.owner.records().map(\.ref.path), ["myapp/stripe"])
        XCTAssertTrue(vault.owner.grants().isEmpty)
        XCTAssertNil(center.current)

        XCTAssertEqual(log.all.count, 2, "\(log.all)")
        XCTAssertTrue(log.all[0].hasPrefix("approval asked: change by "), log.all[0])
        XCTAssertTrue(log.all[0].hasSuffix(" for myapp/stripe"), log.all[0])
        XCTAssertTrue(log.all[1].hasPrefix("approval answered: approved (change by "), log.all[1])
        XCTAssertFalse(log.all.contains { $0.contains("add the record") }, "what a client wrote is not logged")
    }

    func testADeniedChangeStoresNothingAndTheClientIsToldWhy() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }

        let adding = addStripe(vault)
        await eventually { center.current != nil }
        center.denyShown()

        do {
            _ = try await adding.value
            XCTFail("a denied change must fail")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
            XCTAssertEqual(error.message, "not approved: declined")
        }
        XCTAssertTrue(vault.owner.records().isEmpty)
    }

    func testANameThatIsClosedToAgentsIsShownToBeDismissedAndTheClientHearsANo() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let log = Lines()
        let vault = try TestVault(approver: AppApprover(center: center, log: { log.add($0) }))
        defer { vault.stop() }
        // The person's own record, added in the app.
        let closed = try Ref("vault/root-password")
        try vault.add(closed.path, kind: .login, level: .offLimits)
        let before = try vault.owner.record(closed)

        // A client asks for that name. It is not told the name is taken:
        // the person is, in the panel.
        let adding = inBackground {
            try vault.call(Add(
                record: RecordDraft(ref: closed), secrets: [SecretInput(value: Data(TestVault.madeUpSecret("ffff").utf8))]))
        }
        await eventually("the request reaches the panel") { center.current != nil }
        let request = try XCTUnwrap(decision(center))
        XCTAssertEqual(request.action, "add the record vault/root-password")
        let notice = try XCTUnwrap(request.notice)
        XCTAssertTrue(notice.contains("vault/root-password") && notice.contains("closed to agents"), notice)

        // There is nothing to allow.
        center.allowShown(remember: false)
        try? await Task.sleep(for: .milliseconds(60))
        XCTAssertNotNil(center.current, "a click on allow, if one could be made, does not answer it")

        center.denyShown()
        do {
            _ = try await adding.value
            XCTFail("nothing can be added under a name that is taken")
        } catch let error as CredValetError {
            // Word for word what a no gets.
            XCTAssertEqual(error.code, .denied)
            XCTAssertEqual(error.message, "not approved: declined")
        }
        XCTAssertEqual(try vault.owner.record(closed), before)
        // And the app's log reads as it does for a no.
        XCTAssertEqual(log.all.count, 2, "\(log.all)")
        XCTAssertTrue(log.all[1].hasPrefix("approval answered: denied, declined (change by "), log.all[1])
        XCTAssertFalse(log.all.contains { $0.contains("closed to agents") }, "\(log.all)")
    }

    func testAClickWithoutAPassedPresenceCheckChangesNothing() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: false), timeout: 30)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }

        let adding = addStripe(vault)
        await eventually { center.current != nil }
        center.allowShown(remember: false)
        await eventually("the check fails") { center.notice != nil }

        XCTAssertTrue(vault.owner.records().isEmpty, "allowed in the panel, but the person was not confirmed")
        XCTAssertNotNil(center.current, "the client is still waiting")

        center.denyShown()
        do {
            _ = try await adding.value
            XCTFail("the change must fail")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
        }
        XCTAssertTrue(vault.owner.records().isEmpty)
    }

    func testARequestNobodyAnswersIsRefusedForTheClient() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 0.2)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }

        let adding = addStripe(vault)
        do {
            _ = try await adding.value
            XCTFail("an unanswered change must fail")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
            XCTAssertEqual(error.message, "not approved: nobody answered the approval request")
        }
        XCTAssertNil(center.current)
        XCTAssertTrue(vault.owner.records().isEmpty)
    }

    func testQuittingAnswersAClientThatIsStillWaiting() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }

        let adding = addStripe(vault)
        await eventually { center.current != nil }
        center.shutDown()

        do {
            _ = try await adding.value
            XCTFail("the change must fail")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
            XCTAssertEqual(error.message, "not approved: CredValet was quit before the request was answered")
        }
    }

    /// What the app does when it quits, in the order it does it.
    func testTheDaemonStopsOnlyAfterAWaitingClientWasTold() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let log = Lines()
        let vault = try TestVault(approver: AppApprover(center: center, log: { log.add($0) }))
        defer { vault.stop() }

        let adding = addStripe(vault)
        await eventually { center.current != nil }

        center.shutDown()
        await DaemonHost.stop(vault.daemon, grace: 10)

        // The refusal went through the approver before the daemon stopped.
        // Had this actor been held while the daemon was waited for, the
        // refusal would still be on its way and the client would be told
        // nothing but that the connection closed.
        XCTAssertTrue(
            log.all.contains { $0.hasPrefix("approval answered: denied, CredValet was quit") }, "\(log.all)")
        XCTAssertFalse(FileManager.default.fileExists(atPath: vault.paths.socket.path))
        do {
            _ = try await adding.value
            XCTFail("the change must fail")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
            XCTAssertEqual(error.message, "not approved: CredValet was quit before the request was answered")
        }
        XCTAssertTrue(vault.owner.records().isEmpty)
    }

    // MARK: A client that goes away

    /// Sends one request and hands back the connection without waiting
    /// for the answer, the way a program does that is killed in the
    /// meantime.
    private func send<Op: Request>(_ operation: Op, to vault: TestVault) throws -> Int32 {
        let connection = try UnixSocket.connect(to: vault.paths.socket.path)
        try Wire.send(try CredValetJSON.encode(RequestEnvelope(operation)), on: connection)
        return connection
    }

    func testThePanelDoesNotStayForAClientThatWentAway() async throws {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let log = Lines()
        let vault = try TestVault(approver: AppApprover(center: center, log: { log.add($0) }))
        defer { vault.stop() }

        let gone = try send(
            Add(record: RecordDraft(ref: try Ref("myapp/gone")), secrets: [SecretInput(value: Data(TestVault.madeUpSecret().utf8))]),
            to: vault)
        await eventually("the request reaches the panel") { center.current != nil }
        XCTAssertEqual(decision(center)?.records.map(\.path), ["myapp/gone"])
        let staying = addStripe(vault)
        await eventually("the second request waits behind it") { center.waitingCount == 1 }

        // The person says yes, and the system asks for a fingerprint. In
        // that moment the program that asked is killed.
        center.allowShown(remember: false)
        await eventually { presence.reasons.count == 1 }
        close(gone)

        await eventually("the next request is shown", timeout: 3) {
            self.decision(center)?.records.map(\.path) == ["myapp/stripe"]
        }
        XCTAssertEqual(center.waitingCount, 0)
        XCTAssertEqual(center.stage, .asking)
        XCTAssertEqual(presence.cancellations, 1, "the system's dialog is taken down")
        await eventually("the app's log says so") { log.all.contains { $0.hasPrefix("approval withdrawn: change by ") } }
        XCTAssertTrue(log.all.contains { $0.hasPrefix("approval withdrawn: ") && $0.hasSuffix(" for myapp/gone") }, "\(log.all)")
        XCTAssertFalse(log.all.contains { $0.hasPrefix("approval answered: ") }, "\(log.all)")

        // The fingerprint arrives all the same. It stores nothing.
        presence.release()
        try? await Task.sleep(for: .milliseconds(300))
        XCTAssertTrue(vault.owner.records().isEmpty, "a record was added for a client that had gone")
        XCTAssertEqual(decision(center)?.records.map(\.path), ["myapp/stripe"], "and the next request was not answered by it")

        // The client that stayed is asked and answered as ever.
        center.allowShown(remember: false)
        let record = try await staying.value
        XCTAssertEqual(record.ref.path, "myapp/stripe")
        XCTAssertEqual(vault.owner.records().map(\.ref.path), ["myapp/stripe"])
        XCTAssertNil(center.current)

        await eventually("the refusal is in the audit log", timeout: 3) {
            vault.owner.auditEntries(limit: 50).contains { $0.outcome == .denied }
        }
        let refused = vault.owner.auditEntries(limit: 50).filter { $0.outcome == .denied }
        XCTAssertEqual(refused.map(\.operation), ["add"])
        XCTAssertEqual(refused.first?.records, ["myapp/gone"])
        XCTAssertEqual(refused.first?.detail, "the requester went away")
    }

    func testAPromptForAValueDoesNotStayForAClientThatWentAway() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let log = Lines()
        let vault = try TestVault(approver: AppApprover(center: center, log: { log.add($0) }))
        defer { vault.stop() }

        let gone = try send(
            Add(record: RecordDraft(ref: try Ref("myapp/gone")), secrets: [SecretInput(source: .prompt)]), to: vault)
        await eventually("the prompt reaches the panel") { center.current != nil }
        guard case .secret = center.current?.content else { return XCTFail("a prompt for a value should be on screen") }

        close(gone)

        await eventually("the prompt is taken down", timeout: 3) { center.current == nil }
        await eventually("the app's log says so") { log.all.contains { $0.hasPrefix("value prompt withdrawn: ") } }
        XCTAssertFalse(log.all.contains { $0.hasPrefix("value entered") || $0.hasPrefix("value not entered") }, "\(log.all)")
        XCTAssertTrue(vault.owner.records().isEmpty)
        await eventually("the refusal is in the audit log", timeout: 3) {
            vault.owner.auditEntries(limit: 50).contains { $0.outcome == .denied }
        }
        let refused = vault.owner.auditEntries(limit: 50).filter { $0.outcome == .denied }
        XCTAssertEqual(refused.map(\.detail), ["the requester went away"])
    }

    // MARK: Using a secret

    func testAllowingARunForAWhileLeavesAnApprovalInEffect() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }
        try vault.add("myapp/stripe", allowEnvironment: true)
        XCTAssertTrue(vault.owner.grants().isEmpty)

        let running = inBackground { try vault.run(["/usr/bin/true"], binding: "STRIPE_SECRET_KEY", to: "myapp/stripe") }
        await eventually("the request reaches the panel") { center.current != nil }
        let request = try XCTUnwrap(decision(center))

        XCTAssertEqual(request.kind, .use)
        XCTAssertEqual(request.action, "run `/usr/bin/true`")
        XCTAssertEqual(request.records.map(\.path), ["myapp/stripe"])
        XCTAssertTrue(request.rememberable)
        XCTAssertTrue(request.handsOver, "a program started with the secret holds it")
        XCTAssertEqual(request.duration, vault.owner.grantDuration)
        XCTAssertEqual(ApprovalWording.rememberTitle(for: request), "Allow for 4 hours")
        XCTAssertEqual(ApprovalWording.rememberScope(for: request), "for any program it starts")

        center.allowShown(remember: true)
        let status = try await running.value
        XCTAssertEqual(status, 0)

        let grants = vault.owner.grants()
        XCTAssertEqual(grants.map(\.ref.path), ["myapp/stripe"])
        XCTAssertEqual(grants.first?.handsOver, true)

        // The approval is in effect: the same requester is not asked again.
        let again = try await inBackground {
            try vault.run(["/usr/bin/true"], binding: "STRIPE_SECRET_KEY", to: "myapp/stripe")
        }.value
        XCTAssertEqual(again, 0)
        XCTAssertNil(center.current)
    }

    func testAllowingARunOnceLeavesNoApprovalBehind() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }
        try vault.add("myapp/stripe", allowEnvironment: true)

        let running = inBackground { try vault.run(["/usr/bin/true"], binding: "KEY", to: "myapp/stripe") }
        await eventually { center.current != nil }
        center.allowShown(remember: false)
        let status = try await running.value

        XCTAssertEqual(status, 0)
        XCTAssertTrue(vault.owner.grants().isEmpty)

        // So the next use asks again.
        let next = inBackground { try vault.run(["/usr/bin/true"], binding: "KEY", to: "myapp/stripe") }
        await eventually("the second use asks too") { center.current != nil }
        center.denyShown()
        do {
            _ = try await next.value
            XCTFail("a denied run must fail")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
        }
    }

    func testARecordThatAsksEveryTimeOffersNothingLonger() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }
        try vault.add("myapp/stripe", level: .strict, allowEnvironment: true)

        let running = inBackground { try vault.run(["/usr/bin/true"], binding: "KEY", to: "myapp/stripe") }
        await eventually { center.current != nil }
        let request = try XCTUnwrap(decision(center))

        XCTAssertFalse(request.rememberable)
        XCTAssertEqual(ApprovalWording.allowTitle(for: request), "Allow once")
        XCTAssertNil(ApprovalWording.rememberTitle(for: request))

        // Even if something asked the center to remember, it would not.
        center.allowShown(remember: true)
        let status = try await running.value
        XCTAssertEqual(status, 0)
        XCTAssertTrue(vault.owner.grants().isEmpty)
    }

    // MARK: Typing a value

    func testAValueTypedIntoThePanelReachesTheVaultWithoutPassingTheClient() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let log = Lines()
        let vault = try TestVault(approver: AppApprover(center: center, log: { log.add($0) }))
        defer { vault.stop() }
        let typed = TestVault.madeUpSecret("typed-by-a-person")

        let adding = inBackground {
            try vault.call(Add(record: RecordDraft(ref: try Ref("myapp/openai")), secrets: [SecretInput(source: .prompt)]))
        }
        await eventually("the prompt reaches the panel") { center.current != nil }
        guard case .secret(let prompt) = center.current?.content else {
            return XCTFail("expected a prompt for a value")
        }
        XCTAssertEqual(prompt.ref.path, "myapp/openai")
        XCTAssertEqual(prompt.field, "key")
        XCTAssertTrue(prompt.details.contains("its secret may be sent to: api.openai.com"), "\(prompt.details)")

        center.submitShown(Data(typed.utf8))
        let record = try await adding.value

        XCTAssertEqual(record.fields.filter(\.secret).map(\.name), ["key"])
        XCTAssertNil(record.fields.first { $0.secret }?.value, "the client is not sent the value back")
        let stored = try await vault.owner.reveal(try Ref("myapp/openai"))
        XCTAssertEqual(String(decoding: stored, as: UTF8.self), typed)
        XCTAssertFalse(log.all.contains { $0.contains(typed) })
        XCTAssertEqual(log.all.count, 2, "\(log.all)")
        XCTAssertTrue(log.all[0].hasPrefix("value asked: 'key' of myapp/openai by "), log.all[0])
        XCTAssertTrue(log.all[1].hasPrefix("value entered: 'key' of myapp/openai by "), log.all[1])
    }

    func testCancellingThePromptStoresNothing() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }

        let adding = inBackground {
            try vault.call(Add(record: RecordDraft(ref: try Ref("myapp/openai")), secrets: [SecretInput(source: .prompt)]))
        }
        await eventually { center.current != nil }
        center.denyShown()

        do {
            _ = try await adding.value
            XCTFail("the add must fail")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
            XCTAssertEqual(error.message, "nobody entered a value")
        }
        XCTAssertTrue(vault.owner.records().isEmpty)
    }
}
