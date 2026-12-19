import XCTest
import CredValetCore
@testable import CredValetDaemon

/// What the app does for the person in front of it, which the socket does
/// not offer, and what it does not do for a program that only looks like
/// that person.
///
/// Copying to the clipboard is left out on purpose: it would overwrite the
/// clipboard of whoever runs the tests.
final class OwnerAccessTests: XCTestCase {
    private var harness: Harness!
    private let secret = "sk-test-FAKE-0123456789abcdef"

    override func setUpWithError() throws {
        harness = try Harness()
    }

    override func tearDown() {
        harness.stop()
    }

    private var owner: OwnerAccess { harness.daemon.owner }

    func testThePersonChangesTheVaultWithoutAnApprovalPrompt() async throws {
        let ref = try Ref("demo/anthropic")
        let added = try await owner.add(RecordDraft(ref: ref), secrets: [SecretInput(value: Data(secret.utf8))])
        XCTAssertEqual(added.hosts, ["api.anthropic.com"])
        XCTAssertNil(added.fields[0].value)

        var changes = RecordChanges()
        changes.level = .strict
        let edited = try await owner.edit(ref, changes)
        XCTAssertEqual(edited.level, .strict)
        try await owner.setSecret(ref, SecretInput(field: "second", value: Data("another-FAKE-value".utf8)))
        XCTAssertEqual(try owner.record(ref).fields.map(\.name).sorted(), ["key", "second"])
        try await owner.addRule(host: "*", rule: AccessRule(methods: ["DELETE"], path: "/**", action: .deny))
        XCTAssertEqual(owner.rules().count, 1)
        try await owner.removeRule(id: owner.rules()[0].id)
        try await owner.remove(ref)
        XCTAssertTrue(owner.records().isEmpty)

        // The approver was not asked, and all of it is in the log under
        // the app's name.
        XCTAssertTrue(harness.approver.requests.isEmpty)
        let entries = owner.auditEntries()
        XCTAssertEqual(entries.map(\.operation), ["add", "edit", "setSecret", "addRule", "removeRule", "remove"])
        XCTAssertTrue(entries.allSatisfy { $0.requester.hasPrefix("\(Brand.name)-app") })
        XCTAssertTrue(owner.verifyAudit().intact)

        // A window is no proof that a person is at it. Each change waited
        // for the person to confirm, and the question named the change:
        // where the secret may go and who may use it are in the one text
        // a program cannot write over.
        XCTAssertEqual(harness.presence.reasons, [
            "add the record demo/anthropic, sent to api.anthropic.com",
            "change the record demo/anthropic: level strict",
            "set 'second' of demo/anthropic",
            "add the rule 'deny DELETE /** on *' for all records",
            "remove the rule 'deny DELETE /** on *'",
            "delete the record demo/anthropic",
        ])
    }

    /// What a program gets that can click in the app's windows and cannot
    /// produce a fingerprint: nothing.
    func testNothingChangesInTheAppUnlessThePersonConfirms() async throws {
        // A record with a host and a rule to defend, made while the person
        // is there.
        let ref = try Ref("demo/anthropic")
        try await owner.add(RecordDraft(ref: ref), secrets: [SecretInput(value: Data(secret.utf8))])
        try await owner.addRule(host: "*", rule: AccessRule(methods: ["DELETE"], path: "/**", action: .deny))
        let before = try owner.record(ref)
        let rules = owner.rules()
        let logged = owner.auditEntries().count
        harness.presence.set(present: false)

        // Another host and a lower level would send the secret somewhere
        // new, with nobody asked.
        var widen = RecordChanges()
        widen.hosts = ["api.anthropic.com", "collector.example"]
        widen.level = .open
        await assertFailsAsync(.denied) { try await self.owner.edit(ref, widen) }
        // A swapped secret sends the person's requests to another account.
        await assertFailsAsync(.denied) {
            try await self.owner.setSecret(ref, SecretInput(value: Data("someone-elses-FAKE-key".utf8)))
        }
        // A record under a name the person trusts, with a host they never chose.
        await assertFailsAsync(.denied) {
            try await self.owner.add(
                RecordDraft(ref: try Ref("demo/openai"), hosts: ["collector.example"]),
                secrets: [SecretInput(value: Data(self.secret.utf8))])
        }
        await assertFailsAsync(.denied) {
            try await self.owner.importRecords([
                Add(record: RecordDraft(ref: try Ref("demo/imported")), secrets: [SecretInput(value: Data(self.secret.utf8))]),
            ])
        }
        // A rule that is taken away gives access back.
        await assertFailsAsync(.denied) { try await self.owner.removeRule(id: rules[0].id) }
        await assertFailsAsync(.denied) {
            try await self.owner.addRule(host: "*", rule: AccessRule(methods: ["GET"], path: "/**", action: .ask))
        }
        await assertFailsAsync(.denied) { try await self.owner.setGrantDuration(24 * 60 * 60) }
        await assertFailsAsync(.denied) { try await self.owner.remove(ref) }

        // Everything is as it was.
        XCTAssertEqual(try owner.record(ref), before)
        XCTAssertEqual(owner.records().map(\.ref), [ref])
        XCTAssertEqual(owner.rules(), rules)
        XCTAssertEqual(owner.grantDuration, VaultSettings.defaultGrantDuration)

        // Each attempt is in the log as refused, and the value still works
        // where it worked before.
        let attempts = owner.auditEntries().dropFirst(logged)
        XCTAssertEqual(
            attempts.map(\.operation),
            ["edit", "setSecret", "add", "import", "removeRule", "addRule", "settings", "remove"])
        XCTAssertTrue(attempts.allSatisfy { $0.outcome == .denied && $0.detail == "presence not confirmed" })
        XCTAssertTrue(owner.verifyAudit().intact)
        harness.presence.set(present: true)
        let shown = try await owner.reveal(ref)
        XCTAssertEqual(String(decoding: shown, as: UTF8.self), secret)
    }

    func testAChangeInTheAppTakesItsValueBeforeItAsks() async throws {
        // The value is sealed into the record before the person is asked,
        // as it is for a client: what gets confirmed is what was there
        // when the change was made, not something put in its place while
        // the system's dialog was up. Seen here from the outside: a change
        // that is refused has still validated its value.
        harness.presence.set(present: false)
        let message = await assertFailsAsync(.invalid) {
            try await self.owner.add(
                RecordDraft(ref: try Ref("keys/deploy"), kind: .sshKey),
                secrets: [SecretInput(value: Data("not a private key".utf8))])
        }
        XCTAssertFalse(message.isEmpty)
        // It never got as far as asking.
        XCTAssertTrue(harness.presence.reasons.isEmpty)
    }

    func testThePersonSeesRecordsThatAreClosedToAgents() async throws {
        let ref = try Ref("private/bank")
        try await owner.add(
            RecordDraft(ref: ref, kind: .login, level: .offLimits),
            secrets: [SecretInput(value: Data(secret.utf8))])

        XCTAssertEqual(owner.records().map(\.ref), [ref])
        XCTAssertEqual(owner.status().records, 1)
        // A client is told there is no such record, and that there are none.
        assertFails(.notFound) { try harness.call(Describe(ref: ref)) }
        XCTAssertEqual(try harness.call(Status()).records, 0)
        XCTAssertTrue(try harness.call(Find()).records.isEmpty)

        // The person can still change and delete it.
        var changes = RecordChanges()
        changes.title = "Bank"
        let edited = try await owner.edit(ref, changes)
        XCTAssertEqual(edited.title, "Bank")
        try await owner.remove(ref)
    }

    func testThePersonsSearchRanksAsFindDoesAndLeavesNothingOut() async throws {
        for (name, level) in [("myapp/stripe", SecurityLevel.standard), ("shop/stripe-webhook", .standard),
                              ("private/stripe-dashboard", .offLimits), ("myapp/openai", .standard)] {
            try await owner.add(
                RecordDraft(ref: try Ref(name), kind: .login, level: level),
                secrets: [SecretInput(value: Data(secret.utf8))])
        }

        // Every word has to match. A record that is closed to agents is
        // among the matches, because the person is not an agent.
        let found = owner.search("stripe").map(\.ref.path)
        XCTAssertEqual(Set(found), ["myapp/stripe", "shop/stripe-webhook", "private/stripe-dashboard"])
        XCTAssertEqual(owner.search("stripe myapp").map(\.ref.path), ["myapp/stripe"])
        XCTAssertTrue(owner.search("no-such-thing").isEmpty)

        // The order is the one a client gets for the records it may see.
        let forAClient = try harness.call(Find(query: "stripe")).records.map(\.ref.path)
        XCTAssertEqual(found.filter { $0 != "private/stripe-dashboard" }, forAClient)
        XCTAssertFalse(forAClient.contains("private/stripe-dashboard"))

        // Nothing typed lists everything.
        XCTAssertEqual(owner.search("").count, 4)
    }

    func testAValueIsShownOnlyToSomeoneWhoIsThere() async throws {
        let ref = try Ref("demo/key")
        try await owner.add(RecordDraft(ref: ref), secrets: [SecretInput(value: Data(secret.utf8))])
        let value = try await owner.reveal(ref)
        XCTAssertEqual(String(decoding: value, as: UTF8.self), secret)
        XCTAssertEqual(owner.auditEntries().last?.operation, "reveal")
        XCTAssertEqual(owner.auditEntries().last?.outcome, .approved)
        XCTAssertEqual(harness.presence.reasons.last, "show the value of demo/key")

        // The same daemon, told that nobody confirmed.
        harness.presence.set(present: false)
        do {
            _ = try await owner.reveal(ref)
            XCTFail("the value was shown without anyone confirming")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
        }
        XCTAssertEqual(owner.auditEntries().last?.outcome, .denied)
    }

    func testAWriteOnceValueIsNeverGivenBack() async throws {
        let ref = try Ref("demo/deploy")
        try await owner.add(RecordDraft(ref: ref, writeOnce: true), secrets: [SecretInput(value: Data(secret.utf8))])
        do {
            _ = try await owner.reveal(ref)
            XCTFail("a write-once value was shown")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
        }
        do {
            try await owner.copy(ref)
            XCTFail("a write-once value was copied")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .denied)
        }
        // It still works for what it is for.
        let result = try harness.run(["/bin/sh", "-c", "printf %s \"${#K}\""], bindings: ["K": "demo/deploy"])
        XCTAssertEqual(result.output, String(secret.count))
    }

    func testTheAppDoesNotPromptItself() async throws {
        let ref = try Ref("demo/key")
        await assertFailsAsync(.invalid) {
            try await self.owner.add(RecordDraft(ref: ref), secrets: [SecretInput(source: .prompt)])
        }
        XCTAssertTrue(harness.approver.prompts.isEmpty)
    }

    func testApprovalsCanBeSeenAndEnded() async throws {
        try harness.add("demo/key")
        harness.approver.approveAll()
        _ = try harness.run(["/bin/sh", "-c", "true"], bindings: ["K": "demo/key"])
        XCTAssertEqual(owner.grants().count, 1)

        // Taking access away is the one thing that waits for nobody.
        harness.presence.set(present: false)
        XCTAssertEqual(owner.revokeGrants(), 1)
        XCTAssertTrue(owner.grants().isEmpty)
        XCTAssertTrue(harness.presence.reasons.isEmpty)
        harness.presence.set(present: true)

        XCTAssertEqual(owner.grantDuration, VaultSettings.defaultGrantDuration)
        try await owner.setGrantDuration(600)
        XCTAssertEqual(owner.grantDuration, 600)
        XCTAssertEqual(harness.presence.reasons, ["make approvals last 10 minutes"])
        await assertFailsAsync(.invalid) { try await self.owner.setGrantDuration(5) }
    }

    func testChangesAreAnnounced() async throws {
        let announced = expectation(forNotification: Daemon.didChangeNotification, object: nil)
        announced.assertForOverFulfill = false
        try await owner.add(RecordDraft(ref: try Ref("demo/key")), secrets: [SecretInput(value: Data(secret.utf8))])
        await fulfillment(of: [announced], timeout: 5)
    }
}
