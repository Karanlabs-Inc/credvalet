import XCTest
import CredValetCore
@testable import CredValetDaemon

// The two dates a record keeps about its secret: when it was last put to
// work, which the daemon notes, and when it ends, which a person says.

final class LastUseDaemonTests: XCTestCase {
    private var harness: Harness!
    private var server: EchoServer!
    private let secret = "sk-test-FAKE-0123456789abcdef"

    override func setUpWithError() throws {
        harness = try Harness()
        server = try EchoServer()
        try harness.add("demo/local", secret: secret, hosts: [server.origin], auth: .bearer, envName: "LOCAL_KEY")
        try harness.add("demo/other", secret: secret, envName: "OTHER_KEY")
        harness.approver.forget()
    }

    override func tearDown() {
        server.stop()
        harness.stop()
    }

    private func lastUse(_ ref: String) throws -> Date? {
        try harness.call(Describe(ref: try Ref(ref))).lastUsedAt
    }

    /// The record as the vault file has it, read with the vault's key.
    private func stored(_ ref: String) throws -> Record? {
        let key = try XCTUnwrap(try FileKeyProvider(file: harness.paths.keyFile).load())
        return try Vault(file: harness.paths.vaultFile, masterKey: key).record(try Ref(ref))
    }

    func testARequestIsNotedOnTheRecordItUsed() throws {
        XCTAssertNil(try lastUse("demo/local"))
        let before = Date()
        _ = try harness.call(HTTPCall(ref: try Ref("demo/local"), url: server.origin + "/v1/me"))

        let noted = try XCTUnwrap(try lastUse("demo/local"))
        XCTAssertGreaterThanOrEqual(noted.timeIntervalSince(before), -1)
        XCTAssertLessThanOrEqual(noted.timeIntervalSinceNow, 1)
        // The other record was not used, and says so.
        XCTAssertNil(try lastUse("demo/other"))
        // Listed the same way.
        let found = try harness.call(Find()).records
        XCTAssertEqual(found.map { $0.lastUsedAt != nil }, [true, false])
        // And kept: the next daemon to open this vault knows it too.
        XCTAssertEqual(try stored("demo/local")?.lastUsedAt.map(Timestamp.string(from:)), Timestamp.string(from: noted))
    }

    func testACommandAndALookAtTheValueAreUsesToo() async throws {
        let result = try harness.run(["/usr/bin/true"], bindings: ["OTHER_KEY": "demo/other"])
        XCTAssertEqual(result.exitCode, 0, result.error)
        XCTAssertNotNil(try lastUse("demo/other"))
        XCTAssertNil(try lastUse("demo/local"))

        // The person looking at a value in the app.
        _ = try await harness.daemon.owner.reveal(try Ref("demo/local"))
        XCTAssertNotNil(try lastUse("demo/local"))
    }

    func testAskingAboutARecordOrChangingItIsNotAUse() async throws {
        let ref = try Ref("demo/local")
        _ = try harness.call(Describe(ref: ref))
        _ = try harness.call(Find(query: "demo"))
        _ = try harness.call(Check(ref: ref, use: .environment))
        // An approval given ahead of any use.
        _ = try harness.call(StartSession(refs: [ref], duration: 60))
        var changes = RecordChanges()
        changes.notes = "looked at"
        _ = try harness.call(Edit(ref: ref, changes: changes))
        _ = try harness.call(SetSecret(ref: ref, secret: SecretInput(value: Data("another-FAKE-value-123".utf8))))
        XCTAssertNil(try lastUse("demo/local"))
        XCTAssertNil(try stored("demo/local")?.lastUsedAt)
    }

    func testAUseThatWasRefusedIsNotAUse() async throws {
        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(HTTPCall(ref: try Ref("demo/local"), url: server.origin + "/v1/me")) }
        assertFails(.denied) { try harness.run(["/usr/bin/true"], bindings: ["OTHER_KEY": "demo/other"]) }
        // Nor is a look at the value by someone who is not there.
        harness.presence.set(present: false)
        await assertFailsAsync(.denied) { try await harness.daemon.owner.reveal(try Ref("demo/local")) }
        XCTAssertTrue(server.received.isEmpty)
        XCTAssertNil(try lastUse("demo/local"))
        XCTAssertNil(try lastUse("demo/other"))
    }

    func testAVaultFromBeforeGetsItsLastUsesFromTheLogOnce() throws {
        _ = try harness.call(HTTPCall(ref: try Ref("demo/local"), url: server.origin + "/v1/me"))
        let used = try XCTUnwrap(try lastUse("demo/local"))
        harness.daemon.stop(grace: 2)

        // The vault as an earlier version left it: records that keep no
        // time of their own, and a log that has the uses in it.
        let key = try XCTUnwrap(try FileKeyProvider(file: harness.paths.keyFile).load())
        let vault = try Vault(file: harness.paths.vaultFile, masterKey: key)
        for var record in vault.records {
            record.lastUsedAt = nil
            try vault.update(record)
        }
        vault.updateSettings { $0.lastUsesFilledIn = false }
        try vault.save()

        func start() throws -> Daemon {
            let daemon = try Daemon(configuration: DaemonConfiguration(
                paths: harness.paths, keyProvider: FileKeyProvider(file: harness.paths.keyFile), approver: harness.approver,
                presence: harness.presence, trampolineExecutable: Harness.trampoline, enableSSHAgent: false, enableProxy: false))
            try daemon.start()
            return daemon
        }
        var daemon = try start()
        // The time the log has for the use, which was written a moment
        // before the record was marked.
        let filledIn = try XCTUnwrap(try lastUse("demo/local"))
        XCTAssertEqual(filledIn.timeIntervalSince(used), 0, accuracy: 1)
        XCTAssertNil(try lastUse("demo/other"))
        daemon.stop(grace: 2)

        // Only once. A record whose time is taken away afterwards is not
        // given it back from a log that may have been cut since.
        let again = try Vault(file: harness.paths.vaultFile, masterKey: key)
        XCTAssertTrue(again.contents.settings.lastUsesFilledIn)
        var record = try XCTUnwrap(again.record(try Ref("demo/local")))
        record.lastUsedAt = nil
        try again.update(record)
        try again.save()
        daemon = try start()
        XCTAssertNil(try lastUse("demo/local"))
        daemon.stop(grace: 2)
    }
}

final class ExpiryDaemonTests: XCTestCase {
    private var harness: Harness!
    private let secret = "sk-test-FAKE-0123456789abcdef"
    private let ref = "demo/anthropic"
    /// Noon, so that it is the same day in every time zone a test runs in
    /// that is not at the far ends of the map.
    private let june = Date(timeIntervalSince1970: 1_812_888_000)
    private let july = Date(timeIntervalSince1970: 1_815_480_000)

    override func setUpWithError() throws {
        harness = try Harness()
    }

    override func tearDown() {
        harness.stop()
    }

    private var owner: OwnerAccess { harness.daemon.owner }

    /// - Parameter handed: whether the record may be handed to programs.
    ///   Left to the daemon if nil.
    private func add(expires: Date?, handed: Bool? = nil) throws -> RecordInfo {
        try harness.call(Add(
            record: RecordDraft(ref: try Ref(ref), allowEnvironment: handed, expiresAt: expires),
            secrets: [SecretInput(value: Data(secret.utf8))]))
    }

    private func expiry() throws -> Date? {
        try harness.call(Describe(ref: try Ref(ref))).expiresAt
    }

    func testANewRecordCanSayWhenItsSecretEnds() throws {
        let added = try add(expires: june)
        XCTAssertEqual(added.expiresAt, june)
        XCTAssertNil(added.lastUsedAt)
        // The person who allowed it was told.
        let details = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(details.contains("expires: \(Timestamp.day(june))"), "\(details)")
        XCTAssertEqual(try expiry(), june)
        XCTAssertEqual(try harness.call(Find()).records.first?.expiresAt, june)
    }

    func testARecordWithoutADateHasNone() throws {
        XCTAssertNil(try add(expires: nil).expiresAt)
        XCTAssertFalse(try XCTUnwrap(harness.approver.requests.first).details.contains { $0.hasPrefix("expires") })
    }

    func testChangingTheDateAsksAndSaysWhatChanges() throws {
        _ = try add(expires: nil)
        harness.approver.forget()
        var changes = RecordChanges()
        changes.expiresAt = june

        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(Edit(ref: try Ref(ref), changes: changes)) }
        XCTAssertEqual(harness.approver.requests.first?.details, ["expires: (never) → \(Timestamp.day(june))"])
        XCTAssertNil(try expiry(), "a refused change changes nothing")

        harness.approver.approveAll()
        XCTAssertEqual(try harness.call(Edit(ref: try Ref(ref), changes: changes)).expiresAt, june)
        // The same date again is no change, and nobody is asked.
        harness.approver.forget()
        XCTAssertEqual(try harness.call(Edit(ref: try Ref(ref), changes: changes)).expiresAt, june)
        XCTAssertTrue(harness.approver.requests.isEmpty)

        changes.expiresAt = july
        XCTAssertEqual(try harness.call(Edit(ref: try Ref(ref), changes: changes)).expiresAt, july)
        XCTAssertEqual(harness.approver.requests.last?.details, ["expires: \(Timestamp.day(june)) → \(Timestamp.day(july))"])

        // Taking the date away.
        var clearing = RecordChanges()
        clearing.clearExpiry = true
        harness.approver.forget()
        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(Edit(ref: try Ref(ref), changes: clearing)) }
        XCTAssertEqual(try expiry(), july)
        harness.approver.approveAll()
        XCTAssertNil(try harness.call(Edit(ref: try Ref(ref), changes: clearing)).expiresAt)
        XCTAssertEqual(harness.approver.requests.last?.details, ["expires: \(Timestamp.day(july)) → (never)"])
        // Nothing to take away: nothing to ask.
        harness.approver.forget()
        XCTAssertNil(try harness.call(Edit(ref: try Ref(ref), changes: clearing)).expiresAt)
        XCTAssertTrue(harness.approver.requests.isEmpty)

        // The log has each change that was made, and each that was refused.
        let log = try harness.call(ReadAudit()).entries.filter { $0.operation == "edit" }
        XCTAssertEqual(log.map(\.outcome), [.denied, .changed, .changed, .denied, .changed])
    }

    func testADateIsNotWhatAnApprovalWasGivenFor() throws {
        _ = try add(expires: nil, handed: true)
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": ref])
        XCTAssertEqual(try harness.call(ListGrants()).grants.count, 1)
        var changes = RecordChanges()
        changes.expiresAt = june
        _ = try harness.call(Edit(ref: try Ref(ref), changes: changes))
        // Where the secret may go is as it was, so the approval stands.
        XCTAssertEqual(try harness.call(ListGrants()).grants.count, 1)
        XCTAssertFalse(changes.touchesPolicy)
        XCTAssertFalse(changes.isEmpty)
        XCTAssertTrue(RecordChanges().isEmpty)
    }

    func testANewValueDoesNotKeepTheDateOfTheOldOne() throws {
        _ = try add(expires: june)
        harness.approver.forget()
        let replacement = SecretInput(value: Data("sk-test-FAKE-another-value-1".utf8))

        // Refused: the value and its date stay.
        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(SetSecret(ref: try Ref(ref), secret: replacement)) }
        let asked = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(asked.contains("clears the expiry date, \(Timestamp.day(june)), which was the old value's"), "\(asked)")
        XCTAssertEqual(try expiry(), june)

        harness.approver.approveAll()
        XCTAssertNil(try harness.call(SetSecret(ref: try Ref(ref), secret: replacement)).expiresAt)

        // A new value that comes with its date.
        harness.approver.forget()
        XCTAssertEqual(try harness.call(SetSecret(ref: try Ref(ref), secret: replacement, expiresAt: july)).expiresAt, july)
        XCTAssertTrue(try XCTUnwrap(harness.approver.requests.first).details.contains("expires: \(Timestamp.day(july))"))

        // Another field of the record is not what the date is about.
        harness.approver.forget()
        let extra = SecretInput(field: "extra", value: Data("another-FAKE-value-2".utf8))
        XCTAssertEqual(try harness.call(SetSecret(ref: try Ref(ref), secret: extra)).expiresAt, july)
        XCTAssertFalse(try XCTUnwrap(harness.approver.requests.first).details.contains { $0.contains("expir") })
    }

    func testAnImportThatReplacesAValueTakesItsDateAway() throws {
        _ = try add(expires: june)
        let item = Add(record: RecordDraft(ref: try Ref(ref)), secrets: [SecretInput(value: Data("sk-test-FAKE-imported-1".utf8))])
        // Left alone, the record keeps what it has.
        XCTAssertEqual(try harness.call(ImportRecords(items: [item])).skipped.map(\.reason), ["exists"])
        XCTAssertEqual(try expiry(), june)
        XCTAssertEqual(try harness.call(ImportRecords(items: [item], overwrite: true)).replaced.map(\.path), [ref])
        XCTAssertNil(try expiry())

        // An imported record brings its own date.
        let dated = Add(
            record: RecordDraft(ref: try Ref("demo/dated"), expiresAt: july), secrets: [SecretInput(value: Data(secret.utf8))])
        harness.approver.forget()
        _ = try harness.call(ImportRecords(items: [dated]))
        XCTAssertEqual(try harness.call(Describe(ref: try Ref("demo/dated"))).expiresAt, july)
        XCTAssertTrue(try XCTUnwrap(harness.approver.requests.first?.details.first).contains("expires: \(Timestamp.day(july))"))
    }

    func testInTheAppTheDateChangesOnlyForSomeoneWhoIsThere() async throws {
        _ = try add(expires: nil)
        harness.approver.forget()
        var changes = RecordChanges()
        changes.expiresAt = june

        harness.presence.set(present: false)
        await assertFailsAsync(.denied) { try await owner.edit(try Ref(ref), changes) }
        await assertFailsAsync(.denied) {
            try await owner.setSecret(try Ref(ref), SecretInput(value: Data("sk-test-FAKE-app-value-1".utf8)), expiresAt: june)
        }
        XCTAssertNil(try owner.record(try Ref(ref)).expiresAt)

        harness.presence.set(present: true)
        let edited = try await owner.edit(try Ref(ref), changes)
        XCTAssertEqual(edited.expiresAt, june)
        let replaced = try await owner.setSecret(try Ref(ref), SecretInput(value: Data("sk-test-FAKE-app-value-1".utf8)), expiresAt: july)
        XCTAssertEqual(replaced.expiresAt, july)
        let bare = try await owner.setSecret(try Ref(ref), SecretInput(value: Data("sk-test-FAKE-app-value-2".utf8)))
        XCTAssertNil(bare.expiresAt)
        // The person was asked to be there, not asked for an approval.
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertEqual(harness.presence.reasons.count, 5)
    }
}
