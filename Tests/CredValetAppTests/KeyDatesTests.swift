import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// What the app says about when a secret ends and when it was last used,
/// and what its forms make of a date a person types.
final class KeyDatesTests: XCTestCase {
    private let utc = TimeZone(secondsFromGMT: 0) ?? .current
    private let now = Date(timeIntervalSince1970: 1_797_768_000) // 2026-12-20 12:00 UTC

    private func days(_ count: Double) -> Date { now.addingTimeInterval(count * Lifecycle.day) }

    private func record(
        kind: RecordKind = .apiKey, fields: [String] = ["key"], created: Date? = nil, expires: Date? = nil, used: Date? = nil
    ) throws -> RecordInfo {
        let sealed = SealedSecret(salt: Data(), box: Data(), updatedAt: now)
        return RecordInfo(Record(
            ref: try Ref("myapp/service"), kind: kind, fields: fields.map { Field(name: $0, value: .secret(sealed)) },
            createdAt: created ?? days(-3), updatedAt: created ?? days(-3), expiresAt: expires, lastUsedAt: used))
    }

    func testWhenASecretEnds() throws {
        func expiry(_ date: Date?) throws -> KeyDates.Line {
            KeyDates.expiry(of: try record(expires: date), now: now, timeZone: utc)
        }
        XCTAssertEqual(try expiry(nil), KeyDates.Line(
            chip: "No date", explanation: "No date is noted for this secret. Edit the record to add one.", tone: .neutral))
        XCTAssertEqual(try expiry(days(200)), KeyDates.Line(
            chip: "In 6 months", explanation: "Its service stops taking this secret on 2027-07-08.", tone: .neutral))
        // Within a month it is worth a colour.
        XCTAssertEqual(try expiry(days(12)), KeyDates.Line(
            chip: "In 12 days", explanation: "Its service stops taking this secret on 2027-01-01.", tone: .caution))
        XCTAssertEqual(try expiry(days(-10)), KeyDates.Line(
            chip: "Expired", explanation: "Its service stopped taking this secret on 2026-12-10, 10 days ago.", tone: .danger))
        XCTAssertEqual(try expiry(now.addingTimeInterval(-3600)).explanation, "Its service stopped taking this secret on 2026-12-20, today.")
    }

    func testWhenASecretWasLastUsed() throws {
        func lastUse(created: Double, used: Double?, kind: RecordKind = .apiKey) throws -> KeyDates.Line {
            KeyDates.lastUse(of: try record(kind: kind, created: days(created), used: used.map(days)), now: now, timeZone: utc)
        }
        XCTAssertEqual(try lastUse(created: -3, used: nil), KeyDates.Line(
            chip: "Never", explanation: "Nothing has used this secret yet.", tone: .neutral))
        XCTAssertEqual(try lastUse(created: -3, used: -0.1), KeyDates.Line(
            chip: "Today", explanation: "Last used on 2026-12-20, by an agent, a command or a look at the value here.", tone: .neutral))
        XCTAssertEqual(try lastUse(created: -400, used: -5).chip, "5 days ago")
        // Left alone for three months, used or never.
        XCTAssertEqual(try lastUse(created: -400, used: -120), KeyDates.Line(
            chip: "4 months ago", explanation: "Last used on 2026-08-22. A key nobody needs is one to delete.", tone: .caution))
        XCTAssertEqual(try lastUse(created: -400, used: nil), KeyDates.Line(
            chip: "Never", explanation: "Nothing has used this secret since it was added. A key nobody needs is one to delete.",
            tone: .caution))
        // A password nobody has looked at in a year is nothing to remark on.
        XCTAssertEqual(try lastUse(created: -400, used: nil, kind: .login).tone, .neutral)
    }

    func testOnlyADateGetsAMarkInTheList() throws {
        XCTAssertNil(KeyDates.mark(for: try record(), now: now, timeZone: utc))
        XCTAssertNil(KeyDates.mark(for: try record(expires: days(200)), now: now, timeZone: utc))
        // Unused is said on the record's page, not in every list.
        XCTAssertNil(KeyDates.mark(for: try record(created: days(-400)), now: now, timeZone: utc))
        XCTAssertEqual(
            KeyDates.mark(for: try record(expires: days(12)), now: now, timeZone: utc),
            KeyDates.Mark(icon: .hourglass, tone: .caution, chip: "Expires in 12 days", help: "Expires in 12 days (2027-01-01)"))
        XCTAssertEqual(
            KeyDates.mark(for: try record(created: days(-400), expires: days(-10)), now: now, timeZone: utc),
            KeyDates.Mark(icon: .warningTriangle, tone: .danger, chip: "Expired", help: "Expired 10 days ago (2026-12-10)"))
    }

    func testWhichFieldTheDateIsAbout() throws {
        XCTAssertTrue(KeyDates.isMainSecret("key", of: try record(fields: ["extra", "key"])))
        XCTAssertFalse(KeyDates.isMainSecret("extra", of: try record(fields: ["extra", "key"])))
        // Without one named after the kind, the first secret is it.
        XCTAssertTrue(KeyDates.isMainSecret("token", of: try record(fields: ["token", "other"])))
        XCTAssertFalse(KeyDates.isMainSecret("other", of: try record(fields: ["token", "other"])))
        XCTAssertFalse(KeyDates.isMainSecret("key", of: try record(fields: [])))
    }

    // MARK: Forms

    func testTheEditFormSendsOnlyADateThatChanged() throws {
        let dated = try record(expires: now.addingTimeInterval(4000))
        var draft = RecordEditDraft(dated)
        XCTAssertEqual(draft.expires, Timestamp.day(now.addingTimeInterval(4000)))
        // Untouched: nothing is sent, and the time of day stays as it was.
        XCTAssertTrue(try draft.changes(from: dated).isEmpty)

        draft.expires = "2027-03-01"
        var changes = try draft.changes(from: dated)
        XCTAssertEqual(changes.expiresAt, try Lifecycle.parseExpiry("2027-03-01"))
        XCTAssertNil(changes.clearExpiry)

        draft.expires = "  "
        changes = try draft.changes(from: dated)
        XCTAssertNil(changes.expiresAt)
        XCTAssertEqual(changes.clearExpiry, true)

        draft.expires = "90d"
        let later = try XCTUnwrap(try draft.changes(from: dated).expiresAt)
        XCTAssertEqual(later.timeIntervalSinceNow, 90 * Lifecycle.day, accuracy: 2 * 3600 + 60)

        draft.expires = "next spring"
        XCTAssertThrowsError(try draft.changes(from: dated)) { error in
            XCTAssertTrue(CredValetError.wrap(error).message.contains("is not a date"))
        }

        // A record without a date starts empty and stays unchanged.
        let plain = try record()
        XCTAssertEqual(RecordEditDraft(plain).expires, "")
        XCTAssertTrue(try RecordEditDraft(plain).changes(from: plain).isEmpty)
    }

    func testTheAddFormTakesADate() throws {
        var form = AddRecordForm()
        form.name = "myapp/stripe"
        form.nameChanged()
        form.value = TestVault.madeUpSecret()
        XCTAssertNil(try form.submission(existing: []).draft.expiresAt)

        form.expires = "2027-01-31"
        XCTAssertEqual(try form.submission(existing: []).draft.expiresAt, try Lifecycle.parseExpiry("2027-01-31"))
        form.expires = "whenever"
        XCTAssertThrowsError(try form.submission(existing: []))
    }
}

/// The dates through the app's store, against a vault.
@MainActor
final class KeyDatesStoreTests: XCTestCase {
    private var vault: TestVault!
    private var store: AppStore!

    override func setUp() async throws {
        vault = try TestVault(approver: FixedApprover(.all))
        store = AppStore(options: LaunchOptions(insecureFileKey: true, noPresence: true))
        store.attach(vault.daemon)
    }

    override func tearDown() async throws {
        store.detach()
        vault.stop()
        store = nil
        vault = nil
    }

    func testADateIsSetChangedAndTakenAwayInTheApp() async throws {
        var form = AddRecordForm()
        form.name = "myapp/stripe"
        form.nameChanged()
        form.value = TestVault.madeUpSecret("added-with-a-date")
        form.expires = "2027-01-31"
        let added = try await store.add(try form.submission(existing: []))
        XCTAssertEqual(added.expiresAt, try Lifecycle.parseExpiry("2027-01-31"))
        XCTAssertNil(added.lastUsedAt)

        var draft = RecordEditDraft(added)
        draft.expires = "2027-06-30"
        let edited = try await store.edit(added.ref, try draft.changes(from: added))
        XCTAssertEqual(edited.expiresAt, try Lifecycle.parseExpiry("2027-06-30"))
        XCTAssertTrue(try RecordEditDraft(edited).changes(from: edited).isEmpty, "what was saved reads back the same")

        // A new value with its own date, then one without.
        let next = try Lifecycle.parseExpiry("2028-01-01")
        try await store.setSecret(added.ref, SecretInput(value: Data(TestVault.madeUpSecret("rotated-once").utf8)), expiresAt: next)
        XCTAssertEqual(store.record(added.ref)?.expiresAt, next)
        try await store.setSecret(added.ref, SecretInput(value: Data(TestVault.madeUpSecret("rotated-twice").utf8)))
        XCTAssertNil(store.record(added.ref)?.expiresAt)

        // Looking at the value is a use, and the page says so.
        _ = try await store.reveal(added.ref, field: "key")
        // The store hears of it the way it hears of every change.
        await eventually("the use shows on the record") { store.record(added.ref)?.lastUsedAt != nil }
        let shown = try XCTUnwrap(store.record(added.ref))
        XCTAssertEqual(KeyDates.lastUse(of: shown).chip, "Today")
    }
}
