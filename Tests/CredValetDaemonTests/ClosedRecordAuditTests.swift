import XCTest
import CredValetCore
@testable import CredValetDaemon

/// What the audit log tells a client about a record that is closed to
/// agents: nothing, asked of the daemon or read from the file.
///
/// A client is whatever talks to the socket. The daemon hides closed
/// records from all of them alike, a person at a terminal included: `find`
/// and `show` do, and the log follows them. The person in the app reads
/// the whole log.
///
/// Leaving an entry out is not enough. What is left must not show that
/// something is missing, where, or when: so the tests compare everything a
/// client is told before and after the person works on a closed record,
/// and what it is told about a closed name with what it is told about a
/// name nobody uses.
final class ClosedRecordAuditTests: XCTestCase {
    private var harness: Harness!
    private var server: EchoServer!
    private let closed = "vault/root-password"
    private let free = "vault/nothing-here"
    private let open = "demo/local"
    private let title = "The one that opens everything"

    override func setUpWithError() throws {
        harness = try Harness()
        server = try EchoServer()
        // An answer that holds the credential gets an entry of its own
        // (`MaskedAnswerTests`). These tests count the entries of the
        // requests themselves.
        server.isQuiet = true
        try harness.add(open, hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
    }

    override func tearDown() {
        server?.stop()
        harness?.stop()
    }

    private var owner: OwnerAccess { harness.daemon.owner }

    /// The person adds a record in the app, closed to agents.
    @discardableResult
    private func ownerAdds(_ name: String) async throws -> RecordInfo {
        try await owner.add(
            RecordDraft(ref: try Ref(name), kind: .login, title: title, level: .offLimits),
            secrets: [SecretInput(value: Data("hunter2-FAKE-not-a-real-one".utf8))])
    }

    /// The path of `copy` up to the clipboard, which no test touches.
    private func ownerCopies(_ name: String) async throws {
        _ = try await owner.value(
            of: try Ref(name), field: nil, operation: "copy", reason: "copy the value of \(name)")
    }

    private func told(limit: Int = 10_000, about name: String? = nil) throws -> [AuditEntry] {
        try harness.call(ReadAudit(limit: limit, ref: try name.map { try Ref($0) })).entries
    }

    /// Everything a client can ask that has to do with the log, or with
    /// which records there are, as one text.
    private func everythingAClientIsTold() throws -> String {
        try [
            CredValetJSON.pretty(try told()),
            CredValetJSON.pretty(try told(limit: 2)),
            CredValetJSON.pretty(try told(about: closed)),
            CredValetJSON.pretty(try harness.call(VerifyAudit())),
            CredValetJSON.pretty(try harness.call(Status())),
            CredValetJSON.pretty(try harness.call(Find()).records),
            CredValetJSON.pretty(try harness.call(ListGrants()).grants),
        ].joined(separator: "\n")
    }

    private func fileLines() throws -> [String] {
        try String(contentsOf: harness.paths.auditLog, encoding: .utf8).split(separator: "\n").map(String.init)
    }

    private func writeFile(_ lines: [String]) throws {
        try (lines.joined(separator: "\n") + "\n").write(to: harness.paths.auditLog, atomically: true, encoding: .utf8)
    }

    private func send() throws -> HTTPCall.Reply {
        try harness.call(HTTPCall(ref: try Ref(open), method: "GET", url: server.origin + "/v1/things"))
    }

    // MARK: What the daemon tells

    func testNothingAClientIsToldChangesWhileThePersonWorksOnAClosedRecord() async throws {
        let ref = try Ref(closed)
        let before = try everythingAClientIsTold()

        try await ownerAdds(closed)
        XCTAssertEqual(try everythingAClientIsTold(), before, "after the record was added")
        var changes = RecordChanges()
        changes.notes = "kept behind the painting"
        try await owner.edit(ref, changes)
        try await owner.setSecret(ref, SecretInput(value: Data("another-FAKE-not-a-real-one".utf8)))
        XCTAssertEqual(try everythingAClientIsTold(), before, "after it was changed")
        _ = try await owner.reveal(ref)
        try await ownerCopies(closed)
        XCTAssertEqual(try everythingAClientIsTold(), before, "after its value was shown and copied")

        // What the person began and did not confirm is in the log too.
        harness.presence.set(present: false)
        await assertFailsAsync(.denied) { _ = try await self.owner.reveal(ref) }
        changes.notes = "moved"
        await assertFailsAsync(.denied) { _ = try await self.owner.edit(ref, changes) }
        harness.presence.set(present: true)
        XCTAssertEqual(try everythingAClientIsTold(), before, "after what was not confirmed")

        var rename = RecordChanges()
        rename.ref = try Ref("vault/the-root")
        try await owner.edit(ref, rename)
        XCTAssertEqual(try everythingAClientIsTold(), before, "after it got another name")
        try await owner.remove(try Ref("vault/the-root"))
        XCTAssertEqual(try everythingAClientIsTold(), before, "after it was removed")

        // The person has all of it: what was done, to which record, and
        // that it checks out.
        let theirs = owner.auditEntries(limit: 10_000)
        XCTAssertEqual(theirs.map { "\($0.operation) \($0.outcome.rawValue) \($0.records.joined())" }, [
            "add changed demo/local",
            "add changed vault/root-password", "edit changed vault/root-password",
            "setSecret changed vault/root-password", "reveal approved vault/root-password",
            "copy approved vault/root-password", "reveal denied vault/root-password",
            "edit denied vault/root-password", "edit changed vault/the-root", "remove changed vault/the-root",
        ])
        XCTAssertEqual(theirs.map(\.sequence), Array(1...10))
        XCTAssertEqual(theirs.map { $0.sealed != nil }, [false] + Array(repeating: true, count: 9))
        XCTAssertEqual(theirs[7].target, "change the record vault/root-password")
        XCTAssertEqual(theirs[4].detail, "field password")
        XCTAssertEqual(
            owner.auditEntries(ref: ref).map(\.operation),
            ["add", "edit", "setSecret", "reveal", "copy", "reveal", "edit"])
        XCTAssertEqual(owner.verifyAudit(), AuditVerification(intact: true, entries: 10))

        // For a client the log is one entry long, and whole.
        XCTAssertEqual(try told().map(\.operation), ["add"])
        XCTAssertEqual(try harness.call(VerifyAudit()), AuditVerification(intact: true, entries: 1))
    }

    /// What is shown reads as a log of its own: numbered without gaps, and
    /// without the MACs, which were made for the numbers of the file.
    func testWhatIsShownIsNumberedAsIfNothingWereLeftOut() async throws {
        try await ownerAdds(closed)
        try harness.add("demo/other")
        _ = try await owner.reveal(try Ref(closed))
        _ = try send()
        try await ownerCopies(closed)

        let entries = try told()
        XCTAssertEqual(entries.map(\.operation), ["add", "add", "http"])
        XCTAssertEqual(entries.map(\.sequence), [1, 2, 3])
        XCTAssertTrue(entries.allSatisfy { $0.mac == nil && $0.sealed == nil })
        // The newest two of what a client may see, not of what the file has.
        let newest = try told(limit: 2)
        XCTAssertEqual(newest.map(\.operation), ["add", "http"])
        XCTAssertEqual(newest.map(\.sequence), [2, 3])
        XCTAssertEqual(try told(about: open).map(\.sequence), [1, 3])
        // In the file they are the first, third and fifth of six.
        XCTAssertEqual(owner.auditEntries().map(\.sequence), Array(1...6))
    }

    func testAskingForOneClosedRecordAnswersAsForANameNobodyUses() async throws {
        try await ownerAdds(closed)
        _ = try await owner.reveal(try Ref(closed))

        let onClosed = try harness.call(ReadAudit(ref: try Ref(closed)))
        let onFree = try harness.call(ReadAudit(ref: try Ref(free)))
        XCTAssertTrue(onClosed.entries.isEmpty)
        XCTAssertEqual(try CredValetJSON.pretty(onClosed), try CredValetJSON.pretty(onFree))
    }

    // MARK: A client's own attempts

    /// An entry as a client is shown it, with the name taken out, and
    /// without its number and time: two requests are never made at the
    /// same moment.
    private func shown(_ entries: [AuditEntry], name: String) -> [String] {
        entries.map { entry in
            ("\(entry.operation) \(entry.records) \(entry.target ?? "-") \(entry.outcome.rawValue) "
                + "\(entry.detail ?? "-") ids:\(entry.ids?.count ?? -1) mac:\(entry.mac ?? "-") "
                + "sealed:\(entry.sealed ?? "-")").replacingOccurrences(of: name, with: "<name>")
        }
    }

    /// A line of the file, without what differs from any entry to the
    /// next: its number, its time and its MAC, and which ids it has.
    private func shape(_ line: String, name: String) throws -> String {
        var object = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any])
        for key in ["mac", "sequence", "time"] { XCTAssertNotNil(object.removeValue(forKey: key), key) }
        if let ids = object["ids"] as? [String] { object["ids"] = ids.count }
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        return String(decoding: data, as: UTF8.self).replacingOccurrences(of: name, with: "<name>")
    }

    private func draft(_ name: String) throws -> Add {
        Add(record: RecordDraft(ref: try Ref(name)), secrets: [SecretInput(value: Data("sk-test-FAKE-0123456789abcdef".utf8))])
    }

    /// A client that is refused under a name finds its attempt in the log.
    /// If the attempt at a closed name were kept from it, or sealed in the
    /// file, the log would say what the answer took care not to.
    func testAClientsOwnRefusedAttemptsReadTheSameForAClosedNameAndAFreeOne() async throws {
        try await ownerAdds(closed)
        harness.approver.denyAll()

        var entries: [String: [String]] = [:]
        var asked: [String: [String]] = [:]
        var written: [String: [String]] = [:]
        for name in [free, closed] {
            let count = try told().count
            let lines = try fileLines().count
            assertFails(.denied) { try harness.call(try draft(name)) }
            assertFails(.denied) { try harness.call(ImportRecords(items: [try draft("proj/stripe"), try draft(name)])) }
            var rename = RecordChanges()
            rename.ref = try Ref(name)
            assertFails(.denied) { try harness.call(Edit(ref: try Ref(open), changes: rename)) }
            // These leave nothing in the log, whichever name it is.
            assertFails(.notFound) { try harness.call(Describe(ref: try Ref(name))) }
            assertFails(.notFound) { try harness.call(Remove(ref: try Ref(name))) }

            entries[name] = shown(Array(try told().dropFirst(count)), name: name)
            asked[name] = shown(try told(about: name), name: name)
            written[name] = try fileLines().dropFirst(lines).map { try shape($0, name: name) }
        }

        XCTAssertEqual(entries[free], [
            "add [\"<name>\"] add the record <name> denied declined ids:1 mac:- sealed:-",
            "import [\"proj/stripe\", \"<name>\"] import 2 records with values it sent denied declined ids:2 mac:- sealed:-",
            "edit [\"demo/local\"] change the record demo/local denied declined ids:1 mac:- sealed:-",
        ])
        XCTAssertEqual(entries[closed], entries[free])
        // Asked about that one name, the daemon answers with the two
        // attempts that name it, for either name.
        XCTAssertEqual(asked[free]?.count, 2)
        XCTAssertEqual(asked[closed], asked[free])
        // And the file got the same lines, none of them sealed.
        XCTAssertEqual(written[free]?.count, 3)
        XCTAssertEqual(written[closed], written[free])
        XCTAssertFalse(try XCTUnwrap(written[closed]).contains { $0.contains("sealed") })
        // One log, numbered through.
        XCTAssertEqual(try told().map(\.sequence), Array(1...7))
    }

    /// A name can go to a closed record while the person is deciding. The
    /// client then hears a no, whatever the person said. A no leaves an
    /// entry in the log, so this one does too: an attempt that ended in
    /// "not approved" and is not in the log would be no ordinary no.
    func testANameThatWasClosedWhileAPersonDecidedLeavesWhatANoLeaves() throws {
        harness.approver.denyAll()
        var count = try told().count
        assertFails(.denied) { try harness.call(try draft(free)) }
        var rename = RecordChanges()
        rename.ref = try Ref(free)
        assertFails(.denied) { try harness.call(Edit(ref: try Ref(open), changes: rename)) }
        let afterANo = shown(Array(try told().dropFirst(count)), name: free)
        XCTAssertEqual(afterANo.count, 2)

        // The person adds a closed record under the name in the app while
        // the prompt is up, and then says yes to the prompt.
        let daemon = harness.daemon
        func closeMeanwhile(_ name: String) throws {
            let ref = try Ref(name)
            harness.approver.answer { _ in
                _ = try? daemon.add(
                    Add(
                        record: RecordDraft(ref: ref, kind: .login, level: .offLimits),
                        secrets: [SecretInput(value: Data("pw-FAKE-not-a-real-one".utf8))]),
                    requester: OwnerAccess.requester, origin: .owner)
                return .approved(remember: false)
            }
        }
        count = try told().count
        var afterAYes: [String] = []
        try closeMeanwhile("vault/taken-meanwhile")
        XCTAssertEqual(
            assertFails(.denied) { try harness.call(try draft("vault/taken-meanwhile")) }, "not approved: declined")
        afterAYes += shown(Array(try told().dropFirst(count)), name: "vault/taken-meanwhile")
        count = try told().count
        try closeMeanwhile("vault/renamed-meanwhile")
        rename.ref = try Ref("vault/renamed-meanwhile")
        XCTAssertEqual(
            assertFails(.denied) { try harness.call(Edit(ref: try Ref(open), changes: rename)) },
            "not approved: declined")
        afterAYes += shown(Array(try told().dropFirst(count)), name: "vault/renamed-meanwhile")
        XCTAssertEqual(afterAYes, afterANo)
        XCTAssertEqual(owner.records().map(\.ref.path).sorted(), [open, "vault/renamed-meanwhile", "vault/taken-meanwhile"])
    }

    /// A client may ask for a record that is closed from the start. What
    /// the log says of that is as closed as the record, whether the person
    /// said yes or no, and whether the name was free or not.
    func testARecordAClientAskedToAddAsClosedIsNotInWhatItReads() async throws {
        try await ownerAdds(closed)
        let before = try everythingAClientIsTold()
        try harness.add("vault/made-closed", level: .offLimits)
        harness.approver.denyAll()
        for name in ["vault/asked-closed", closed] {
            assertFails(.denied) { try harness.add(name, level: .offLimits) }
        }
        XCTAssertEqual(try everythingAClientIsTold(), before)
        XCTAssertEqual(
            owner.auditEntries().suffix(3).map { "\($0.operation) \($0.outcome.rawValue) \($0.records.joined())" },
            ["add changed vault/made-closed", "add denied vault/asked-closed", "add denied vault/root-password"])
        let file = try String(contentsOf: harness.paths.auditLog, encoding: .utf8)
        XCTAssertFalse(file.contains("made-closed") || file.contains("asked-closed"))
    }

    // MARK: A record that is closed later

    /// Entries go by the record, not by what it is called: closing a
    /// record takes what the log says about it out of a client's sight,
    /// under whatever name. The file is another matter. What was written
    /// while the record was open stays as it was written.
    func testARecordThatIsClosedLaterTakesItsEntriesOutOfSight() async throws {
        let ref = try Ref(open)
        _ = try send()
        try harness.add("demo/other")
        XCTAssertEqual(try told().map(\.operation), ["add", "http", "add"])
        let fileBefore = try Data(contentsOf: harness.paths.auditLog)

        var close = RecordChanges()
        close.level = .offLimits
        try await owner.edit(ref, close)

        var entries = try told()
        XCTAssertEqual(entries.map { "\($0.sequence) \($0.operation) \($0.records.joined())" }, ["1 add demo/other"])
        XCTAssertTrue(try told(about: open).isEmpty)
        XCTAssertEqual(try harness.call(VerifyAudit()), AuditVerification(intact: true, entries: 1))
        XCTAssertEqual(owner.auditEntries().map(\.operation), ["add", "http", "add", "edit"])

        // History is not written again: the lines from before are there
        // byte for byte, and only the entry that closed the record is
        // sealed.
        let fileAfter = try Data(contentsOf: harness.paths.auditLog)
        XCTAssertEqual(fileAfter.prefix(fileBefore.count), fileBefore)
        let last = try XCTUnwrap(try fileLines().last)
        XCTAssertTrue(last.contains("\"sealed\""), last)
        XCTAssertFalse(last.contains(open), last)
        XCTAssertEqual(owner.verifyAudit(), AuditVerification(intact: true, entries: 4))

        // Under another name they stay out of sight, and a record that
        // takes the old name later has only its own entries.
        var rename = RecordChanges()
        rename.ref = try Ref("vault/moved")
        try await owner.edit(ref, rename)
        try harness.add(open, hosts: [server.origin], auth: .bearer)
        entries = try told()
        XCTAssertEqual(entries.map { "\($0.sequence) \($0.operation) \($0.records.joined())" }, [
            "1 add demo/other", "2 add demo/local",
        ])
        XCTAssertEqual(try told(about: open).map(\.sequence), [2])
        XCTAssertTrue(try told(about: "vault/moved").isEmpty)

        // Opened to agents again, it is theirs to see with what was
        // written while it was open, the change that opened it included.
        // What was written while it was closed stays sealed.
        var reopen = RecordChanges()
        reopen.level = .standard
        try await owner.edit(try Ref("vault/moved"), reopen)
        XCTAssertEqual(try told().map { "\($0.sequence) \($0.operation) \($0.records.joined())" }, [
            "1 add demo/local", "2 http demo/local", "3 add demo/other", "4 add demo/local", "5 edit vault/moved",
        ])
        XCTAssertEqual(owner.auditEntries().map(\.operation), ["add", "http", "add", "edit", "edit", "add", "edit"])
    }

    /// A record can get another name while a person is deciding about a
    /// request that named it. The entry of that request is still about
    /// the record, and goes out of sight with it.
    func testAnEntryGoesWithItsRecordWhenTheNameChangedWhileAPersonDecided() async throws {
        let daemon = harness.daemon
        let ref = try Ref(open)
        let moved = try Ref("vault/moved")
        harness.approver.answer { _ in
            var rename = RecordChanges()
            rename.ref = moved
            _ = try? daemon.edit(Edit(ref: ref, changes: rename), requester: OwnerAccess.requester, origin: .owner)
            return .approved(remember: false)
        }
        _ = try send()
        XCTAssertEqual(try told().map { "\($0.operation) \($0.records.joined())" }, [
            "add demo/local", "edit vault/moved", "http demo/local",
        ])

        var close = RecordChanges()
        close.level = .offLimits
        try await owner.edit(moved, close)
        XCTAssertTrue(try told().isEmpty)
        XCTAssertEqual(try harness.call(VerifyAudit()), AuditVerification(intact: true, entries: 0))
        XCTAssertEqual(owner.auditEntries().map(\.operation), ["add", "edit", "http", "edit"])
    }

    // MARK: A log from before

    /// A log as the build before this one wrote it has no ids and nothing
    /// sealed. It is read by name: an entry that names a record that is
    /// closed now is not for a client. A client's own refused attempt to
    /// add under that name is, as it is for any other name.
    func testALogFromBeforeIsReadByTheNamesOfTheRecordsThatAreClosedNow() async throws {
        try await ownerAdds(closed)
        let home = harness.home
        let paths = harness.paths
        harness.daemon.stop(grace: 2)

        try FileManager.default.removeItem(at: paths.auditLog)
        try FileManager.default.removeItem(at: paths.auditHead)
        let key = try XCTUnwrap(try FileKeyProvider(file: paths.keyFile).load())
        let old = try AuditLog(file: paths.auditLog, headFile: paths.auditHead, masterKey: key)
        let app = OwnerAccess.requester.summary
        let agent = "test-agent (pid 42)"
        func entry(
            _ requester: String, _ operation: String, _ record: String, _ outcome: AuditEntry.Outcome,
            target: String? = nil, detail: String? = nil
        ) -> AuditEntry {
            AuditEntry(
                requester: requester, operation: operation, records: [record], target: target, outcome: outcome,
                detail: detail)
        }
        try old.append(entry(agent, "add", open, .changed))
        try old.append(entry(app, "add", closed, .denied, target: "add the record \(closed)", detail: "presence not confirmed"))
        try old.append(entry(app, "add", closed, .changed))
        try old.append(entry(agent, "http", open, .approved, target: "GET https://api.example.com/v1"))
        try old.append(entry(app, "reveal", closed, .approved, detail: "field password"))
        try old.append(entry(agent, "add", closed, .denied, target: "add the record \(closed)", detail: "declined"))
        try old.append(entry(agent, "add", free, .denied, target: "add the record \(free)", detail: "declined"))
        try old.append(entry(app, "edit", closed, .changed, detail: "title: (none) → Root"))
        let file = try Data(contentsOf: paths.auditLog)
        XCTAssertNil(file.range(of: Data("\"ids\"".utf8)))
        XCTAssertNil(file.range(of: Data("\"sealed\"".utf8)))

        harness = try Harness(home: home)
        XCTAssertEqual(try told().map { "\($0.sequence) \($0.operation) \($0.records.joined()) \($0.outcome.rawValue)" }, [
            "1 add demo/local changed", "2 http demo/local approved",
            "3 add vault/root-password denied", "4 add vault/nothing-here denied",
        ])
        XCTAssertEqual(
            shown(try told(about: closed), name: closed), shown(try told(about: free), name: free))
        XCTAssertEqual(try harness.call(VerifyAudit()), AuditVerification(intact: true, entries: 4))
        XCTAssertEqual(owner.auditEntries().count, 8)
        XCTAssertEqual(owner.auditEntries(ref: try Ref(closed)).count, 5)
        XCTAssertEqual(owner.verifyAudit(), AuditVerification(intact: true, entries: 8))
        // Nothing of the old log was written again to get there.
        XCTAssertEqual(try Data(contentsOf: paths.auditLog), file)

        // What this does not cover, and SECURITY.md says so: an old entry
        // is known to be about a closed record by the record that has its
        // name now. With the record gone, nothing says so anymore.
        try await owner.remove(try Ref(closed))
        XCTAssertEqual(try told().count, 8)
    }

    // MARK: A log that does not check out

    /// A client is told that the log does not check out, and what kind of
    /// thing is wrong. Where, it is told by its own count: a line number
    /// of the file would count the entries it is not shown.
    func testWhatIsWrongWithTheLogIsSaidWithoutTheNumbersOfTheFile() async throws {
        try await ownerAdds(closed)
        try harness.add("demo/other")
        _ = try await owner.reveal(try Ref(closed))
        try harness.add("demo/third")
        XCTAssertEqual(try harness.call(VerifyAudit()), AuditVerification(intact: true, entries: 3))
        XCTAssertEqual(owner.verifyAudit(), AuditVerification(intact: true, entries: 5))
        let whole = try fileLines()
        let changed = "an entry was changed, or the log was written with a different key"

        // An entry a client is shown: its third, the fifth of the file.
        var lines = whole
        lines[4] = lines[4].replacingOccurrences(of: "\"changed\"", with: "\"allowed\"")
        try writeFile(lines)
        XCTAssertEqual(
            try harness.call(VerifyAudit()),
            AuditVerification(intact: false, entries: 2, firstBadLine: 3, problem: changed))
        XCTAssertEqual(
            owner.verifyAudit(),
            AuditVerification(intact: false, entries: 4, firstBadLine: 5, problem: "line 5 was changed, or the log was written with a different key"))

        // A sealed one, the second of the file. For a client what is
        // wrong comes after the one entry it has that checks out.
        lines = whole
        lines[1] = lines[1].replacingOccurrences(of: "\"changed\"", with: "\"allowed\"")
        try writeFile(lines)
        XCTAssertEqual(
            try harness.call(VerifyAudit()),
            AuditVerification(intact: false, entries: 1, firstBadLine: 2, problem: changed))
        XCTAssertEqual(owner.verifyAudit().firstBadLine, 2)

        // The end cut off.
        try writeFile(Array(whole.prefix(3)))
        XCTAssertEqual(
            try harness.call(VerifyAudit()),
            AuditVerification(intact: false, entries: 2, problem: "entries were removed from the end of the log"))
        XCTAssertEqual(
            owner.verifyAudit(),
            AuditVerification(
                intact: false, entries: 3,
                problem: "the log has 3 entries but 5 were written: entries were removed from the end"))
    }

    /// The daemon counts the entries it could not write, and says so until
    /// the log takes them again. An entry about a closed record is not
    /// counted for a client: the count would say that something was done.
    func testAnEntryAboutAClosedRecordThatCouldNotBeWrittenIsNotCountedForAClient() async throws {
        try XCTSkipIf(getuid() == 0, "nothing is out of reach for root")
        try await ownerAdds(closed)
        let before = try everythingAClientIsTold()
        let log = harness.paths.auditLog
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: log.path)
        let missing = "the log could not be written: "

        // The person asks for the value. It cannot be recorded, so it is
        // not shown, and the daemon has one entry it could not write.
        await assertFailsAsync(.storage) { _ = try await self.owner.reveal(try Ref(self.closed)) }
        XCTAssertEqual(try everythingAClientIsTold(), before)
        var theirs = owner.verifyAudit()
        XCTAssertFalse(theirs.intact)
        XCTAssertTrue(theirs.problem?.hasPrefix(missing + "1 entry is missing from ") == true, theirs.problem ?? "")

        // An entry about a record a client may see is counted for it, and
        // only that one.
        harness.approver.denyAll()
        assertFails(.denied) { try send() }
        let told = try harness.call(VerifyAudit())
        XCTAssertFalse(told.intact)
        XCTAssertEqual(told.entries, 1)
        XCTAssertTrue(told.problem?.hasPrefix(missing + "1 entry is missing from ") == true, told.problem ?? "")
        theirs = owner.verifyAudit()
        XCTAssertTrue(theirs.problem?.hasPrefix(missing + "2 entries are missing from ") == true, theirs.problem ?? "")

        // With the log back, each of the two is noted where the other
        // entries of its kind are: one for everyone to read, one sealed.
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: log.path)
        XCTAssertTrue(try harness.call(VerifyAudit()).intact)
        let entries = try self.told()
        XCTAssertEqual(entries.map(\.operation), ["add", "audit"])
        XCTAssertTrue(entries[1].detail?.hasPrefix(missing + "1 entry is missing from ") == true, entries[1].detail ?? "")
        let all = owner.auditEntries()
        XCTAssertEqual(all.map(\.operation), ["add", "add", "audit", "audit"])
        let sealed = try XCTUnwrap(all.last { $0.sealed != nil && $0.operation == "audit" })
        XCTAssertTrue(
            sealed.detail?.hasPrefix(missing + "1 entry about a record that is closed to agents is missing from ") == true,
            sealed.detail ?? "")
        XCTAssertEqual(owner.verifyAudit(), AuditVerification(intact: true, entries: 4))
    }

    // MARK: Next to the log

    /// An approval is taken back when a record is closed, so there should
    /// be none to list. If one is ever left, a client is not shown it: it
    /// names the record.
    func testAnApprovalForAClosedRecordIsNotListed() async throws {
        try await ownerAdds(closed)
        let record = try XCTUnwrap(harness.daemon.state.read { vault in vault.records.first { $0.ref.path == closed } })
        harness.daemon.state.addGrant(record: record, requester: OwnerAccess.requester, duration: 600, handsOver: false)
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty)
        XCTAssertEqual(owner.grants().map(\.ref.path), [closed])
    }

    /// `credvalet audit` asks the daemon like any client, so a person at a
    /// terminal is shown what an agent is shown.
    func testTheCommandLineShowsWhatTheDaemonTells() async throws {
        try await ownerAdds(closed)
        _ = try await owner.reveal(try Ref(closed))
        let scratch = harness.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        let tool = CommandLineTool(vault: harness.home, directory: scratch)

        for arguments in [["audit", "--limit", "1000"], ["audit", "--json"]] {
            let result = try tool.run(arguments)
            XCTAssertEqual(result.status, 0, result.error)
            XCTAssertTrue(result.output.contains(open), result.output)
            for word in ["root-password", "reveal", "sealed", "\"mac\""] {
                XCTAssertFalse(result.output.contains(word), "\(arguments): \(result.output)")
            }
        }
        let onClosed = try tool.run(["audit", "--ref", closed])
        let onFree = try tool.run(["audit", "--ref", free])
        XCTAssertEqual(onClosed.status, onFree.status)
        XCTAssertEqual(onClosed.output, onFree.output)
        XCTAssertEqual(onClosed.error, onFree.error)
        XCTAssertEqual(try tool.run(["audit", "verify"]).output, "Intact: 1 entry.\n")
    }

    // MARK: What is on disk

    /// Any program running as the person can read the vault's folder. So
    /// nothing in it holds the name of a closed record in the open, or
    /// what an entry says was done to it.
    func testNoFileInTheVaultFolderHoldsTheNameOfAClosedRecord() async throws {
        let ref = try Ref(closed)
        try await ownerAdds(closed)
        let id = try XCTUnwrap(harness.daemon.state.read { vault in vault.record(ref)?.id })
        var changes = RecordChanges()
        changes.notes = "kept behind the painting"
        try await owner.edit(ref, changes)
        try await owner.setSecret(ref, SecretInput(value: Data("another-FAKE-not-a-real-one".utf8)))
        _ = try await owner.reveal(ref)
        try await ownerCopies(closed)
        harness.presence.set(present: false)
        await assertFailsAsync(.denied) { _ = try await self.owner.reveal(ref) }
        await assertFailsAsync(.denied) { _ = try await self.owner.remove(ref) }
        harness.presence.set(present: true)
        var rename = RecordChanges()
        rename.ref = try Ref("vault/the-root")
        try await owner.edit(ref, rename)

        func assertNothingIsNamed(_ when: String) throws {
            var needles = [
                closed, "root-password", "vault/the-root", "the-root", title, "opens everything",
                "behind the painting", "field password",
                id.uuidString, id.uuidString.lowercased(),
            ]
            needles += [closed, "vault/the-root"].flatMap { name in
                [Data(name.utf8).base64EncodedString(), Data(name.utf8).hexString]
            }
            let files = try XCTUnwrap(FileManager.default.enumerator(at: harness.home, includingPropertiesForKeys: [.isRegularFileKey]))
            var read = 0
            for case let file as URL in files where try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true {
                let bytes = try Data(contentsOf: file)
                read += 1
                for needle in needles {
                    XCTAssertNil(bytes.range(of: Data(needle.utf8)), "\(when): \(file.lastPathComponent) holds '\(needle)'")
                }
            }
            XCTAssertGreaterThanOrEqual(read, 4, "the vault, its key, the log and its head")
        }
        try assertNothingIsNamed("while the record is there")
        try await owner.remove(try Ref("vault/the-root"))
        try assertNothingIsNamed("after it was removed")

        // The log is all there for the person all the same, and a daemon
        // that starts later reads it as well as the one that wrote it.
        let home = harness.home
        harness.daemon.stop(grace: 2)
        harness = try Harness(home: home)
        let theirs = owner.auditEntries()
        XCTAssertEqual(theirs.map(\.operation), [
            "add", "add", "edit", "setSecret", "reveal", "copy", "reveal", "remove", "edit", "remove",
        ])
        XCTAssertEqual(theirs[1].records, [closed])
        XCTAssertEqual(theirs[8].detail, "rename to vault/the-root")
        XCTAssertEqual(theirs[9].records, ["vault/the-root"])
        XCTAssertEqual(owner.verifyAudit(), AuditVerification(intact: true, entries: 10))
        XCTAssertEqual(try told().map(\.operation), ["add"])
    }
}
