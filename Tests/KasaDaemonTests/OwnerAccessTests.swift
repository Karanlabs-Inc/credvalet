import XCTest
import KasaCore
@testable import KasaDaemon

/// What the app does for the person in front of it, which the socket does
/// not offer.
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

    func testThePersonChangesTheVaultWithoutBeingAsked() throws {
        let ref = try Ref("demo/anthropic")
        let added = try owner.add(RecordDraft(ref: ref), secrets: [SecretInput(value: Data(secret.utf8))])
        XCTAssertEqual(added.hosts, ["api.anthropic.com"])
        XCTAssertNil(added.fields[0].value)

        var changes = RecordChanges()
        changes.level = .strict
        XCTAssertEqual(try owner.edit(ref, changes).level, .strict)
        try owner.setSecret(ref, SecretInput(field: "second", value: Data("another-FAKE-value".utf8)))
        XCTAssertEqual(try owner.record(ref).fields.map(\.name).sorted(), ["key", "second"])
        try owner.addRule(host: "*", rule: AccessRule(methods: ["DELETE"], path: "/**", action: .deny))
        XCTAssertEqual(owner.rules().count, 1)
        try owner.removeRule(id: owner.rules()[0].id)
        try owner.remove(ref)
        XCTAssertTrue(owner.records().isEmpty)

        // Nobody was asked, and all of it is in the log under the app's name.
        XCTAssertTrue(harness.approver.requests.isEmpty)
        let entries = owner.auditEntries()
        XCTAssertEqual(entries.map(\.operation), ["add", "edit", "setSecret", "addRule", "removeRule", "remove"])
        XCTAssertTrue(entries.allSatisfy { $0.requester.hasPrefix("\(Brand.name)-app") })
        XCTAssertTrue(owner.verifyAudit().intact)
    }

    func testThePersonSeesRecordsThatAreClosedToAgents() throws {
        let ref = try Ref("private/bank")
        try owner.add(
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
        XCTAssertEqual(try owner.edit(ref, changes).title, "Bank")
        try owner.remove(ref)
    }

    func testThePersonsSearchRanksAsFindDoesAndLeavesNothingOut() throws {
        for (name, level) in [("myapp/stripe", SecurityLevel.standard), ("shop/stripe-webhook", .standard),
                              ("private/stripe-dashboard", .offLimits), ("myapp/openai", .standard)] {
            try owner.add(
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
        try owner.add(RecordDraft(ref: ref), secrets: [SecretInput(value: Data(secret.utf8))])
        let value = try await owner.reveal(ref)
        XCTAssertEqual(String(decoding: value, as: UTF8.self), secret)
        XCTAssertEqual(owner.auditEntries().last?.operation, "reveal")
        XCTAssertEqual(owner.auditEntries().last?.outcome, .approved)

        // The same daemon code, told that nobody confirmed.
        harness.stop()
        harness = try Harness(present: false)
        try owner.add(RecordDraft(ref: ref), secrets: [SecretInput(value: Data(secret.utf8))])
        do {
            _ = try await owner.reveal(ref)
            XCTFail("the value was shown without anyone confirming")
        } catch let error as KasaError {
            XCTAssertEqual(error.code, .denied)
        }
        XCTAssertEqual(owner.auditEntries().last?.outcome, .denied)
    }

    func testAWriteOnceValueIsNeverGivenBack() async throws {
        let ref = try Ref("demo/deploy")
        try owner.add(RecordDraft(ref: ref, writeOnce: true), secrets: [SecretInput(value: Data(secret.utf8))])
        do {
            _ = try await owner.reveal(ref)
            XCTFail("a write-once value was shown")
        } catch let error as KasaError {
            XCTAssertEqual(error.code, .denied)
        }
        do {
            try await owner.copy(ref)
            XCTFail("a write-once value was copied")
        } catch let error as KasaError {
            XCTAssertEqual(error.code, .denied)
        }
        // It still works for what it is for.
        let result = try harness.run(["/bin/sh", "-c", "printf %s \"${#K}\""], bindings: ["K": "demo/deploy"])
        XCTAssertEqual(result.output, String(secret.count))
    }

    func testTheAppDoesNotPromptItself() throws {
        let ref = try Ref("demo/key")
        assertFails(.invalid) { try owner.add(RecordDraft(ref: ref), secrets: [SecretInput(source: .prompt)]) }
        XCTAssertTrue(harness.approver.prompts.isEmpty)
    }

    func testApprovalsCanBeSeenAndEnded() throws {
        try harness.add("demo/key")
        harness.approver.approveAll()
        _ = try harness.run(["/bin/sh", "-c", "true"], bindings: ["K": "demo/key"])
        XCTAssertEqual(owner.grants().count, 1)
        XCTAssertEqual(owner.revokeGrants(), 1)
        XCTAssertTrue(owner.grants().isEmpty)

        XCTAssertEqual(owner.grantDuration, VaultSettings.defaultGrantDuration)
        try owner.setGrantDuration(600)
        XCTAssertEqual(owner.grantDuration, 600)
        assertFails(.invalid) { try owner.setGrantDuration(5) }
    }

    func testChangesAreAnnounced() throws {
        let announced = expectation(forNotification: Daemon.didChangeNotification, object: nil)
        announced.assertForOverFulfill = false
        try owner.add(RecordDraft(ref: try Ref("demo/key")), secrets: [SecretInput(value: Data(secret.utf8))])
        wait(for: [announced], timeout: 5)
    }
}
