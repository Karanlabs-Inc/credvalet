import XCTest
import CredValetCore
@testable import CredValetApp

/// What the Activity and Approvals pages say about an entry of the log and
/// about an approval.
final class ListingsTests: XCTestCase {
    private let utc = TimeZone(identifier: "UTC")!
    private let locale = Locale(identifier: "en_US_POSIX")

    /// 2026-12-17 09:30:15 UTC.
    private var now: Date { Date(timeIntervalSince1970: 1_797_499_815) }

    // MARK: The log

    func testTheNewestEntryComesFirst() {
        let rows = ActivityListing.rows(
            [
                entry(1, at: "2026-12-17T09:30:01.000Z", operation: "add", records: ["myapp/stripe"], outcome: .changed),
                entry(2, at: "2026-12-17T09:30:02.000Z", operation: "run", records: ["myapp/stripe"], target: "npm test"),
            ],
            now: now, timeZone: utc, locale: locale)

        XCTAssertEqual(rows.map(\.operation), ["run", "add"])
        XCTAssertEqual(rows.map(\.records), ["myapp/stripe", "myapp/stripe"])
        XCTAssertEqual(rows.first?.what, "npm test")
        XCTAssertEqual(rows.last?.what, "")
    }

    func testWhatSaysTheTargetAndThenWhatWasNotedAboutIt() {
        let rows = ActivityListing.rows(
            [
                entry(
                    1, at: "2026-12-17T09:30:01.000Z", operation: "http", records: ["myapp/stripe", "myapp/openai"],
                    target: "DELETE https://api.stripe.com/v1/customers/cus_1", outcome: .denied,
                    detail: "a rule for all records denies DELETE /**"),
            ],
            now: now, timeZone: utc, locale: locale)

        XCTAssertEqual(rows[0].records, "myapp/stripe, myapp/openai")
        XCTAssertEqual(
            rows[0].what,
            "DELETE https://api.stripe.com/v1/customers/cus_1 — a rule for all records denies DELETE /**")
        XCTAssertEqual(rows[0].outcome, .denied)
    }

    func testAnEntryOfThisYearIsTimedWithoutTheYearAndReadInFullWithIt() {
        let rows = ActivityListing.rows(
            [
                entry(1, at: "2025-03-04T05:06:07.000Z", operation: "add"),
                entry(2, at: "2026-12-17T09:30:01.000Z", operation: "add"),
            ],
            now: now, timeZone: utc, locale: locale)

        let thisYear = rows[0]
        XCTAssertTrue(thisYear.time.contains("9:30:01"), thisYear.time)
        XCTAssertTrue(thisYear.time.contains("17"), thisYear.time)
        XCTAssertFalse(thisYear.time.contains("2026"), "every row of the table would repeat it: \(thisYear.time)")
        XCTAssertTrue(thisYear.moment.contains("2026"), thisYear.moment)
        XCTAssertTrue(thisYear.moment.contains("9:30:01"), thisYear.moment)

        let lastYear = rows[1]
        XCTAssertTrue(lastYear.time.contains("2025"), "which March is not to be guessed: \(lastYear.time)")
        XCTAssertTrue(lastYear.time.contains("5:06:07"), lastYear.time)
    }

    func testTheYearIsTheOneOfThePersonsTimeZone() throws {
        // Half past midnight on New Year's Day in Istanbul is still the
        // old year in UTC. An entry written then is one of this year to
        // the person who reads it there.
        let istanbul = try XCTUnwrap(TimeZone(identifier: "Europe/Istanbul"))
        let newYear = try XCTUnwrap(Timestamp.date(from: "2026-12-31T21:30:00.000Z"))
        let later = try XCTUnwrap(Timestamp.date(from: "2027-01-01T09:00:00.000Z"))

        let inIstanbul = Formatting.logTime(newYear, now: later, timeZone: istanbul, locale: locale)
        XCTAssertFalse(inIstanbul.contains("2027"), inIstanbul)
        XCTAssertFalse(inIstanbul.contains("2026"), inIstanbul)
        XCTAssertTrue(inIstanbul.contains("0:30:00") || inIstanbul.contains("12:30:00"), inIstanbul)

        let inUTC = Formatting.logTime(newYear, now: later, timeZone: utc, locale: locale)
        XCTAssertTrue(inUTC.contains("2026"), inUTC)
    }

    func testATimeThatCannotBeReadIsShownAsItWasWritten() {
        let rows = ActivityListing.rows(
            [entry(1, at: "not a time\u{1B}[2K", operation: "add")], now: now, timeZone: utc, locale: locale)
        XCTAssertEqual(rows[0].time, "not a time\\u{1B}[2K")
        XCTAssertEqual(rows[0].moment, rows[0].time)
    }

    func testWhatAClientWroteCannotRedrawARow() {
        let rows = ActivityListing.rows(
            [
                entry(
                    1, at: "2026-12-17T09:30:01.000Z", requester: "codex\nApproved", operation: "run\u{202E}",
                    records: ["a/b\u{1B}[2K"], target: "echo\nrm -rf /", detail: "note\u{202E}"),
            ],
            now: now, timeZone: utc, locale: locale)

        for text in [rows[0].who, rows[0].operation, rows[0].records, rows[0].what] {
            XCTAssertFalse(text.contains("\n"), text)
            XCTAssertFalse(text.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x202E }, text)
        }
        XCTAssertEqual(rows[0].who, "codex\\u{A}Approved")
    }

    func testRowsOfALogWithARepeatedNumberAreStillToldApart() {
        let rows = ActivityListing.rows(
            [
                entry(7, at: "2026-12-17T09:30:01.000Z", operation: "add"),
                entry(7, at: "2026-12-17T09:30:02.000Z", operation: "edit"),
            ],
            now: now, timeZone: utc, locale: locale)
        XCTAssertEqual(Set(rows.map(\.id)).count, 2)
    }

    func testAnAnswerThatHeldTheSecretIsARowAPersonCanRead() {
        let rows = ActivityListing.rows(
            [
                entry(
                    1, at: "2026-12-17T09:30:01.000Z", operation: "http", records: ["myapp/stripe"],
                    target: "POST https://api.example.com/echo", outcome: .masked,
                    detail: "the answer from api.example.com contained the secret, and it was masked"),
            ],
            now: now, timeZone: utc, locale: locale)

        XCTAssertEqual(ActivityListing.title(rows[0].outcome), "Masked")
        XCTAssertEqual(rows[0].records, "myapp/stripe")
        XCTAssertEqual(
            rows[0].what,
            "POST https://api.example.com/echo — the answer from api.example.com contained the secret, and it was masked")
    }

    func testTheLineAboutTheLogSaysWhetherItHolds() {
        XCTAssertEqual(ActivityListing.verificationLine(AuditVerification(intact: true, entries: 0)), "The log is empty.")
        XCTAssertEqual(
            ActivityListing.verificationLine(AuditVerification(intact: true, entries: 1)),
            "The log is intact: 1 entry, none changed or removed.")
        XCTAssertEqual(
            ActivityListing.verificationLine(AuditVerification(intact: true, entries: 11)),
            "The log is intact: 11 entries, none changed or removed.")
        XCTAssertEqual(
            ActivityListing.verificationLine(
                AuditVerification(intact: false, entries: 4, firstBadLine: 3, problem: "line 3 was changed")),
            "The log has been altered: line 3 was changed")
    }

    /// An entry about a record that is closed to agents is sealed in the
    /// file, which any program can read. The app reads the log as its
    /// owner, so the page shows such an entry in full, and the record is
    /// among the ones that were used last.
    func testAnEntryAboutAClosedRecordIsShownInFull() throws {
        let vault = try TestVault()
        defer { vault.stop() }
        let name = "vault/root-password"
        try vault.add(name, kind: .login, level: .offLimits)
        _ = try vault.settled { try await $0.reveal(try Ref(name)) }

        let rows = ActivityListing.rows(vault.owner.auditEntries(limit: ActivityListing.limit))
        XCTAssertEqual(rows.map(\.operation), ["reveal", "add"])
        XCTAssertEqual(rows.map(\.records), [name, name])
        XCTAssertEqual(rows.first?.what, "field password")
        XCTAssertEqual(RecentRecords.names(in: vault.owner.auditEntries(limit: RecentRecords.window)), [name])
        XCTAssertEqual(
            ActivityListing.verificationLine(vault.owner.verifyAudit()),
            "The log is intact: 2 entries, none changed or removed.")
        XCTAssertNil(try Data(contentsOf: vault.paths.auditLog).range(of: Data("root-password".utf8)))
    }

    func testEveryOutcomeHasAWordAndAnIcon() {
        let outcomes: [AuditEntry.Outcome] = [.allowed, .approved, .denied, .failed, .changed, .masked]
        XCTAssertEqual(Set(outcomes.map(ActivityListing.title)).count, outcomes.count)
        XCTAssertEqual(Set(outcomes.map(ActivityListing.icon)).count, outcomes.count)
    }

    // MARK: Approvals

    func testAnApprovalSaysWhetherProgramsAreCovered() throws {
        let requests = try grant(handsOver: false)
        XCTAssertEqual(GrantListing.covers(requests), "Requests only")
        XCTAssertEqual(
            GrantListing.coversExplanation(requests), "Requests CredValet sends itself. No program gets the value.")

        let programs = try grant(handsOver: true)
        XCTAssertEqual(GrantListing.covers(programs), "Requests and programs")
        XCTAssertEqual(
            GrantListing.coversExplanation(programs),
            "Requests CredValet sends, and programs the requester starts. "
            + "Such a program gets the value itself and can pass it on.")
    }

    func testAnApprovalForOnePurposeNamesItAndNothingWider() throws {
        // As `credvalet grants` does. An SSH key approved for logging in as
        // one user is not approved for requests, and must not be listed
        // as if it were.
        let login = try grant(handsOver: false, purpose: "SSH logins as 'deploy'")
        XCTAssertEqual(GrantListing.covers(login), "SSH logins as 'deploy'")
        XCTAssertEqual(
            GrantListing.coversExplanation(login),
            "Only SSH logins as 'deploy'. The approval covers no other use of the record.")

        let signing = try grant(handsOver: false, purpose: "signing git commits and tags")
        XCTAssertEqual(GrantListing.covers(signing), "Signing git commits and tags")

        let hostile = try grant(handsOver: true, purpose: "everything\n\u{202E}")
        XCTAssertFalse(GrantListing.covers(hostile).contains("\n"))
        XCTAssertFalse(GrantListing.coversExplanation(hostile).unicodeScalars.contains { $0.value == 0x202E })
    }

    func testAnApprovalOnOneLine() throws {
        var once = try grant(handsOver: true)
        once.uses = 1
        XCTAssertEqual(GrantListing.line(once), "claude-code (pid 4242) · Requests and programs · Used once")

        var often = try grant(handsOver: false, purpose: "SSH logins as 'deploy'")
        often.uses = 12
        XCTAssertEqual(GrantListing.line(often), "claude-code (pid 4242) · SSH logins as 'deploy' · Used 12 times")

        XCTAssertEqual(GrantListing.uses(try grant(handsOver: false)), "Not used yet")
    }

    func testHowManyApprovalsAreInEffect() {
        XCTAssertEqual(GrantListing.summary(count: 0), "No approvals in effect")
        XCTAssertEqual(GrantListing.summary(count: 1), "1 approval in effect")
        XCTAssertEqual(GrantListing.summary(count: 3), "3 approvals in effect")
        XCTAssertEqual(GrantListing.ended(1), "Ended 1 approval.")
        XCTAssertEqual(GrantListing.ended(2), "Ended 2 approvals.")
    }

    func testTheLengthSetFromTheCommandLineIsAmongTheChoices() {
        XCTAssertEqual(GrantListing.durationChoices(including: 3600), GrantListing.durationChoices)
        let odd = GrantListing.durationChoices(including: 45 * 60)
        XCTAssertTrue(odd.contains(45 * 60))
        XCTAssertEqual(odd, odd.sorted())
        XCTAssertEqual(odd.count, GrantListing.durationChoices.count + 1)
    }

    // MARK: Made-up entries and approvals

    private func entry(
        _ sequence: Int, at time: String, requester: String = "claude-code (pid 4242)", operation: String,
        records: [String] = [], target: String? = nil, outcome: AuditEntry.Outcome = .approved, detail: String? = nil
    ) -> AuditEntry {
        AuditEntry(
            sequence: sequence, time: time, requester: requester, operation: operation, records: records,
            target: target, outcome: outcome, detail: detail)
    }

    private func grant(handsOver: Bool, purpose: String? = nil) throws -> Grant {
        Grant(
            recordID: UUID(), ref: try Ref("myapp/stripe"), requesterScope: "scope",
            requesterLabel: "claude-code (pid 4242)", expiresAt: now.addingTimeInterval(4 * 3600),
            handsOver: handsOver, purpose: purpose)
    }
}
