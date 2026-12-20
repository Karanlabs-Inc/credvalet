import XCTest
import CredValetCore
@testable import CredValetDaemon

/// What a client can learn about a name that belongs to a record closed to
/// agents: nothing.
///
/// Each test asks the same thing about the closed record's name and about
/// a name nobody uses, and compares what comes back: the error, its code,
/// whether a person was asked, and what the audit log got. The closed
/// record itself must be as it was afterwards.
final class ClosedNameTests: XCTestCase {
    private var harness: Harness!
    private let closed = "vault/root-password"
    private let free = "vault/nothing-here"
    private var before: RecordInfo!

    override func setUpWithError() throws {
        harness = try Harness()
        try harness.add(closed, secret: "hunter2-FAKE-not-a-real-one", level: .offLimits, kind: .login)
        before = try harness.daemon.owner.record(try Ref(closed))
        harness.approver.forget()
    }

    override func tearDown() {
        harness.stop()
    }

    /// How a request ended, as a client sees it, with the name taken out
    /// so that two endings can be compared.
    private func ending<T>(_ name: String, _ body: () throws -> T) -> String {
        do {
            _ = try body()
            return "ok"
        } catch let error as CredValetError {
            return "\(error.code): \(error.message)".replacingOccurrences(of: name, with: "<name>")
        } catch {
            return "other: \(error)"
        }
    }

    /// What the log got from entry `count` on, with the name taken out.
    private func logged(from count: Int, name: String) -> [String] {
        harness.daemon.owner.auditEntries(limit: 10_000).dropFirst(count).map { entry in
            "\(entry.operation) \(entry.records) \(entry.target ?? "-") \(entry.outcome.rawValue) \(entry.detail ?? "-")"
                .replacingOccurrences(of: name, with: "<name>")
        }
    }

    private var logCount: Int { harness.daemon.owner.auditEntries(limit: 10_000).count }

    /// The closed record is as it was, and no record came in next to it.
    private func assertUntouched(besides others: [String] = [], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(try? harness.daemon.owner.record(try Ref(closed)), before, file: file, line: line)
        XCTAssertEqual(
            harness.daemon.owner.records().map(\.ref.path).sorted(), ([closed] + others).sorted(), file: file, line: line)
    }

    private func draft(_ name: String, value: String = "sk-test-FAKE-0123456789abcdef") throws -> Add {
        Add(record: RecordDraft(ref: try Ref(name)), secrets: [SecretInput(value: Data(value.utf8))])
    }

    // MARK: add

    func testAddingUnderAClosedNameEndsTheWayANoDoes() throws {
        harness.approver.denyAll()
        var count = logCount
        let onFree = ending(free) { try harness.call(try draft(free)) }
        let freeLog = logged(from: count, name: free)
        count = logCount
        let onClosed = ending(closed) { try harness.call(try draft(closed)) }
        let closedLog = logged(from: count, name: closed)

        XCTAssertEqual(onFree, "denied: not approved: declined")
        XCTAssertEqual(onClosed, onFree)
        XCTAssertEqual(closedLog, freeLog)
        XCTAssertEqual(freeLog.count, 1)

        // A person was asked both times, about the same thing. The second
        // time they were told why nothing would come of it.
        let requests = harness.approver.requests
        XCTAssertEqual(requests.count, 2)
        guard requests.count == 2 else { return }
        XCTAssertNil(requests[0].notice)
        XCTAssertEqual(requests[1].action, "add the record \(closed)")
        XCTAssertEqual(
            requests[1].details.map { $0.replacingOccurrences(of: closed, with: "<name>") },
            requests[0].details.map { $0.replacingOccurrences(of: free, with: "<name>") })
        let notice = try XCTUnwrap(requests[1].notice)
        XCTAssertTrue(notice.contains(closed), notice)
        XCTAssertTrue(notice.contains("closed to agents"), notice)
        XCTAssertTrue(notice.contains("Nothing will be added"), notice)
        assertUntouched()
    }

    func testAYesToAClosedNameStoresNothing() throws {
        // An approver that says yes to whatever it is shown, as a program
        // might. The daemon does not take that yes.
        harness.approver.approveAll()
        let count = logCount
        XCTAssertEqual(ending(closed) { try harness.call(try draft(closed)) }, "denied: not approved: declined")
        XCTAssertEqual(logged(from: count, name: closed), ["add [\"<name>\"] add the record <name> denied declined"])
        assertUntouched()
        // The value that was sent along went nowhere: the record still
        // holds one field, the one it had.
        XCTAssertEqual(try harness.daemon.owner.record(try Ref(closed)).fields.map(\.name), before.fields.map(\.name))
    }

    func testAskingForAValueUnderAClosedNameEndsAsIfNobodyTyped() throws {
        func asked(_ name: String) throws -> Add {
            Add(record: RecordDraft(ref: try Ref(name)), secrets: [SecretInput(source: .prompt)])
        }
        var count = logCount
        let onFree = ending(free) { try harness.call(try asked(free)) }
        let freeLog = logged(from: count, name: free)
        count = logCount
        let onClosed = ending(closed) { try harness.call(try asked(closed)) }
        let closedLog = logged(from: count, name: closed)

        XCTAssertEqual(onFree, "denied: nobody entered a value")
        XCTAssertEqual(onClosed, onFree)
        XCTAssertEqual(closedLog, freeLog)

        // The prompt for the value is what the person saw, both times.
        XCTAssertTrue(harness.approver.requests.isEmpty)
        let prompts = harness.approver.prompts
        XCTAssertEqual(prompts.count, 2)
        guard prompts.count == 2 else { return }
        XCTAssertNil(prompts[0].notice)
        XCTAssertEqual(prompts[1].ref.path, closed)
        XCTAssertEqual(prompts[1].field, prompts[0].field)
        let notice = try XCTUnwrap(prompts[1].notice)
        XCTAssertTrue(notice.contains("closed to agents"), notice)

        // Whatever comes back from a prompt that said so, nothing is kept.
        harness.approver.type { _ in Data("typed-FAKE-value-0000000000".utf8) }
        XCTAssertEqual(ending(closed) { try harness.call(try asked(closed)) }, "denied: nobody entered a value")
        assertUntouched()
        // The same value under a free name is stored, so the prompt works.
        XCTAssertEqual(ending(free) { try harness.call(try asked(free)) }, "ok")
        assertUntouched(besides: [free])
    }

    func testAValueAndATypedOneUnderAClosedNameEndTheWayANoDoes() throws {
        // One value sent along and one to type: the person is asked for a
        // yes first, and that is where it ends.
        func mixed(_ name: String) throws -> Add {
            Add(record: RecordDraft(ref: try Ref(name), kind: .login), secrets: [
                SecretInput(field: "token", value: Data("tok-FAKE-0000000000000000".utf8)),
                SecretInput(source: .prompt),
            ])
        }
        harness.approver.denyAll()
        let onFree = ending(free) { try harness.call(try mixed(free)) }
        let onClosed = ending(closed) { try harness.call(try mixed(closed)) }
        XCTAssertEqual(onFree, "denied: not approved: declined")
        XCTAssertEqual(onClosed, onFree)
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertNotNil(harness.approver.requests.last?.notice)
        XCTAssertTrue(harness.approver.prompts.isEmpty)
        assertUntouched()
    }

    func testANameAClientMayKnowIsStillSaidToBeTaken() throws {
        harness.approver.approveAll()
        try harness.add("demo/anthropic")
        harness.approver.forget()
        let count = logCount
        let message = assertFails(.exists) { try harness.add("demo/anthropic") }
        XCTAssertEqual(message, "a record named demo/anthropic already exists")
        // At once: nobody is asked about what cannot be.
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertEqual(logCount, count)
    }

    func testWhatIsWrongWithARequestIsSaidTheSameForAClosedName() throws {
        // Refused for its own sake, before anybody is asked. The answer
        // must not depend on whether the name is taken.
        func requests(_ name: String) throws -> [(String, Add)] {
            let ref = try Ref(name)
            return [
                ("a host that is none", Add(record: RecordDraft(ref: ref, hosts: ["not a host"]), secrets: [])),
                ("a plain field with the name of a secret", Add(
                    record: RecordDraft(ref: ref, fields: ["password": "hunter2"]), secrets: [])),
                ("a generated key in the wrong field", Add(
                    record: RecordDraft(ref: ref), secrets: [SecretInput(field: "key", source: .generateSSHKey)])),
                ("an SSH key that is none", Add(
                    record: RecordDraft(ref: ref, kind: .sshKey),
                    secrets: [SecretInput(field: "privateKey", value: Data("not a key".utf8))])),
                ("a field name that is none", Add(
                    record: RecordDraft(ref: ref), secrets: [SecretInput(field: "bad name!", value: Data("x".utf8))])),
            ]
        }
        // Should one of them be found fit after all, nobody says yes to it.
        harness.approver.denyAll()
        let onFree = try requests(free)
        let onClosed = try requests(closed)
        for (free, closed) in zip(onFree, onClosed) {
            let first = ending(self.free) { try harness.call(free.1) }
            let second = ending(self.closed) { try harness.call(closed.1) }
            XCTAssertTrue(first.hasPrefix("invalid: ") || first.hasPrefix("failed: "), "\(free.0): \(first)")
            XCTAssertEqual(second, first, free.0)
        }
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertTrue(harness.approver.prompts.isEmpty)
        assertUntouched()
    }

    // MARK: import

    func testAnImportThatNamesAClosedRecordEndsTheWayANoDoes() throws {
        harness.approver.denyAll()
        for (overwrite, addOnly) in [(false, false), (true, false), (true, true)] {
            harness.approver.forget()
            func request(_ name: String) throws -> ImportRecords {
                ImportRecords(items: [try draft(name)], overwrite: overwrite, addOnly: addOnly ? [try Ref(name)] : nil)
            }
            var count = logCount
            let onFree = ending(free) { try harness.call(try request(free)) }
            let freeLog = logged(from: count, name: free)
            count = logCount
            let onClosed = ending(closed) { try harness.call(try request(closed)) }
            let closedLog = logged(from: count, name: closed)

            XCTAssertEqual(onFree, "denied: not approved: declined")
            XCTAssertEqual(onClosed, onFree, "overwrite \(overwrite), add only \(addOnly)")
            XCTAssertEqual(closedLog, freeLog)
            XCTAssertEqual(harness.approver.requests.count, 2)
            XCTAssertNil(harness.approver.requests.first?.notice)
            let notice = try XCTUnwrap(harness.approver.requests.last?.notice)
            XCTAssertTrue(notice.contains(closed) && notice.contains("Nothing will be imported"), notice)
        }
        assertUntouched()
    }

    func testNothingOfAnImportThatNamesAClosedRecordIsStored() throws {
        // A yes, as a program might give it, to a batch with one name in
        // it that is taken. Bringing in the rest would tell the requester
        // which one was not.
        harness.approver.approveAll()
        let request = ImportRecords(items: [try draft("proj/stripe"), try draft(closed), try draft("proj/sentry")], overwrite: true)
        XCTAssertEqual(ending(closed) { try harness.call(request) }, "denied: not approved: declined")
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.records.map(\.path), ["proj/stripe", closed, "proj/sentry"])
        assertUntouched()

        // Without that name the same batch goes in.
        let reply = try harness.call(ImportRecords(items: [try draft("proj/stripe"), try draft("proj/sentry")]))
        XCTAssertEqual(reply.added.map(\.path), ["proj/stripe", "proj/sentry"])
    }

    func testWhatIsWrongWithAnImportedRecordIsSaidTheSameForAClosedName() throws {
        func bad(_ name: String) throws -> [Add] {
            let ref = try Ref(name)
            return [
                Add(record: RecordDraft(ref: ref, hosts: ["not a host"]), secrets: [SecretInput(value: Data("x-FAKE".utf8))]),
                Add(record: RecordDraft(ref: ref), secrets: [SecretInput(source: .prompt)]),
                Add(record: RecordDraft(ref: ref, kind: .sshKey), secrets: [SecretInput(field: "privateKey", value: Data("no key".utf8))]),
            ]
        }
        for (onFree, onClosed) in zip(try bad(free), try bad(closed)) {
            let first = try harness.call(ImportRecords(items: [onFree])).skipped.map(\.reason)
            let second = try harness.call(ImportRecords(items: [onClosed], overwrite: true)).skipped.map(\.reason)
            XCTAssertEqual(first.count, 1)
            XCTAssertNotEqual(first, ["exists"])
            XCTAssertEqual(
                second.map { $0.replacingOccurrences(of: closed, with: "<name>") },
                first.map { $0.replacingOccurrences(of: free, with: "<name>") })
        }
        XCTAssertTrue(harness.approver.requests.isEmpty)
        assertUntouched()
    }

    // MARK: rename

    func testRenamingOntoAClosedNameEndsTheWayANoDoes() throws {
        harness.approver.approveAll()
        try harness.add("demo/anthropic")
        let source = try Ref("demo/anthropic")
        let visible = try harness.call(Describe(ref: source))
        func rename(to name: String) throws -> Edit {
            var changes = RecordChanges()
            changes.ref = try Ref(name)
            return Edit(ref: source, changes: changes)
        }

        harness.approver.denyAll()
        harness.approver.forget()
        var count = logCount
        let onFree = ending(free) { try harness.call(try rename(to: free)) }
        let freeLog = logged(from: count, name: free)
        count = logCount
        let onClosed = ending(closed) { try harness.call(try rename(to: closed)) }
        let closedLog = logged(from: count, name: closed)
        XCTAssertEqual(onFree, "denied: not approved: declined")
        XCTAssertEqual(onClosed, onFree)
        XCTAssertEqual(closedLog, freeLog)
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertNil(harness.approver.requests.first?.notice)
        let notice = try XCTUnwrap(harness.approver.requests.last?.notice)
        XCTAssertTrue(notice.contains(closed) && notice.contains("Nothing will be changed"), notice)

        // A yes changes nothing about that: the answer is still the one a
        // no gets, and not "already exists".
        harness.approver.approveAll()
        XCTAssertEqual(ending(closed) { try harness.call(try rename(to: closed)) }, "denied: not approved: declined")
        XCTAssertEqual(try harness.call(Describe(ref: source)), visible)
        assertUntouched(besides: ["demo/anthropic"])
    }

    func testRenamingOntoANameAClientMayKnowIsRefusedAtOnce() throws {
        harness.approver.approveAll()
        try harness.add("demo/anthropic")
        try harness.add("demo/openai")
        harness.approver.forget()
        var changes = RecordChanges()
        changes.ref = try Ref("demo/openai")
        let message = assertFails(.exists) { try harness.call(Edit(ref: try Ref("demo/anthropic"), changes: changes)) }
        XCTAssertEqual(message, "a record named demo/openai already exists")
        // Nobody is asked to approve what cannot be done.
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    // MARK: A name that is taken while a person decides

    func testANameClosedWhileAPersonDecidesIsNotGivenAway() throws {
        // The name is free when the client asks. While the prompt is up,
        // the person adds a record under it in the app, closed to agents,
        // and then says yes to the prompt.
        let daemon = harness.daemon
        let name = "vault/taken-meanwhile"
        harness.approver.answer { request in
            _ = try? daemon.add(
                Add(
                    record: RecordDraft(ref: request.records[0], kind: .login, level: .offLimits),
                    secrets: [SecretInput(value: Data("pw-FAKE-not-a-real-one".utf8))]),
                requester: OwnerAccess.requester, origin: .owner)
            return .approved(remember: false)
        }
        // Not "already exists", which is what the store would say.
        XCTAssertEqual(ending(name) { try harness.call(try draft(name)) }, "denied: not approved: declined")
        let theirs = try harness.daemon.owner.record(try Ref(name))
        XCTAssertEqual(theirs.level, .offLimits)
        XCTAssertEqual(theirs.kind, .login, "the record is the person's, not the one the client sent")

        // The same for a new name given to a record that is there.
        harness.approver.approveAll()
        try harness.add("demo/anthropic")
        let other = "vault/renamed-meanwhile"
        harness.approver.answer { _ in
            _ = try? daemon.add(
                Add(
                    record: RecordDraft(ref: try! Ref(other), kind: .login, level: .offLimits),
                    secrets: [SecretInput(value: Data("pw-FAKE-not-a-real-one".utf8))]),
                requester: OwnerAccess.requester, origin: .owner)
            return .approved(remember: false)
        }
        var changes = RecordChanges()
        changes.ref = try Ref(other)
        XCTAssertEqual(
            ending(other) { try harness.call(Edit(ref: try Ref("demo/anthropic"), changes: changes)) },
            "denied: not approved: declined")
        XCTAssertNoThrow(try harness.call(Describe(ref: try Ref("demo/anthropic"))))

        // And for one record of an import.
        let third = "vault/imported-meanwhile"
        harness.approver.answer { _ in
            _ = try? daemon.add(
                Add(
                    record: RecordDraft(ref: try! Ref(third), kind: .login, level: .offLimits),
                    secrets: [SecretInput(value: Data("pw-FAKE-not-a-real-one".utf8))]),
                requester: OwnerAccess.requester, origin: .owner)
            return .approved(remember: false)
        }
        XCTAssertEqual(
            ending(third) { try harness.call(ImportRecords(items: [try draft("proj/stripe"), try draft(third)])) },
            "denied: not approved: declined")
        XCTAssertEqual(try harness.call(Find()).records.map(\.ref.path), ["demo/anthropic"], "none of the batch went in")
    }

    // MARK: Everything else that takes a name

    func testEveryOtherRequestAnswersAsForANameNobodyUses() throws {
        // A second closed record, one that has a host, so that asking by
        // URL has something to find if it looked.
        harness.approver.approveAll()
        try harness.add("vault/closed-api", hosts: ["closed.example.com"], auth: .bearer, level: .offLimits)
        try harness.add("demo/anthropic")
        harness.approver.forget()
        let count = logCount

        func requests(_ name: String) throws -> [(String, () throws -> Any)] {
            let ref = try Ref(name)
            var title = RecordChanges()
            title.title = "A title"
            return [
                ("describe", { try self.harness.call(Describe(ref: ref)) }),
                ("set", { try self.harness.call(SetSecret(ref: ref, secret: SecretInput(value: Data("x-FAKE".utf8)))) }),
                ("set, typed", { try self.harness.call(SetSecret(ref: ref, secret: SecretInput(source: .prompt))) }),
                ("edit", { try self.harness.call(Edit(ref: ref, changes: title)) }),
                ("remove", { try self.harness.call(Remove(ref: ref)) }),
                ("check", { try self.harness.call(Check(ref: ref, use: .environment)) }),
                ("check a request", { try self.harness.call(Check(ref: ref, use: .http, url: "https://closed.example.com/v1")) }),
                ("http", { try self.harness.call(HTTPCall(ref: ref, url: "https://closed.example.com/v1")) }),
                ("ssh", { try self.harness.call(SSHInfo(ref: ref)) }),
                ("session", { try self.harness.call(StartSession(refs: [ref], duration: 600)) }),
                ("session with another", {
                    try self.harness.call(StartSession(refs: [try Ref("demo/anthropic"), ref], duration: 600))
                }),
                ("run", { try self.harness.run(["/usr/bin/true"], bindings: ["X": name]) }),
            ]
        }
        for name in [closed, "vault/closed-api"] {
            for (onFree, onClosed) in zip(try requests(free), try requests(name)) {
                let first = ending(free, onFree.1)
                let second = ending(name, onClosed.1)
                XCTAssertEqual(first, "notFound: no record named <name>", onFree.0)
                XCTAssertEqual(second, first, "\(onFree.0) of \(name)")
            }
        }

        // By URL, with no record named: a host only a closed record has is
        // a host nothing is set up for.
        let byURL: [(String, (String) throws -> Any)] = [
            ("http", { try self.harness.call(HTTPCall(url: "https://\($0)/v1")) }),
            ("check", { try self.harness.call(Check(use: .http, url: "https://\($0)/v1")) }),
        ]
        for (what, request) in byURL {
            let first = ending("nobody.example.com") { try request("nobody.example.com") }
            let second = ending("closed.example.com") { try request("closed.example.com") }
            XCTAssertTrue(first.hasPrefix("notFound: no record is set up for <name>"), first)
            XCTAssertEqual(second, first, what)
        }

        // Nobody was asked, and none of it was worth a line in the log.
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertTrue(harness.approver.prompts.isEmpty)
        XCTAssertEqual(logCount, count)
        XCTAssertEqual(try harness.call(Find()).records.map(\.ref.path), ["demo/anthropic"])
        XCTAssertEqual(try harness.call(Find(query: "root-password")).records.count, 0)
        XCTAssertEqual(try harness.call(Status()).records, 1)
    }
}

/// The same, as the command line shows it: what is printed and the status
/// a script would look at.
final class ClosedNameCommandTests: XCTestCase {
    private var harness: Harness!
    private var tool: CommandLineTool!
    private let closed = "vault/root-password"
    private let free = "vault/nothing-here"

    override func setUpWithError() throws {
        harness = try Harness()
        let scratch = harness.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        tool = CommandLineTool(vault: harness.home, directory: scratch)
        try harness.add(closed, secret: "hunter2-FAKE-not-a-real-one", level: .offLimits, kind: .login)
        harness.approver.forget()
    }

    override func tearDown() {
        harness?.stop()
    }

    /// Status, output and error of one command, with the name taken out.
    private func ending(_ name: String, _ arguments: [String], input: String? = nil) throws -> String {
        let result = try tool.run(arguments, input: input)
        return "status \(result.status)\n\(result.output)\n\(result.error)".replacingOccurrences(of: name, with: "<name>")
    }

    func testAddSaysOfAClosedNameWhatItSaysOfANo() throws {
        harness.approver.denyAll()
        let onFree = try ending(free, ["add", free, "--stdin"], input: "sk-test-FAKE-0123456789abcdef\n")
        let onClosed = try ending(closed, ["add", closed, "--stdin"], input: "sk-test-FAKE-0123456789abcdef\n")
        XCTAssertEqual(onFree, "status 77\n\n\(Brand.cli): not approved: declined\n")
        XCTAssertEqual(onClosed, onFree)
        XCTAssertEqual(harness.approver.requests.count, 2)
    }

    func testEveryCommandThatTakesARecordSaysTheSameOfAClosedOne() throws {
        func commands(_ name: String) -> [([String], String?)] {
            [
                (["show", name], nil),
                (["show", name, "--json"], nil),
                (["set", name, "--stdin"], "sk-test-FAKE-0123456789abcdef\n"),
                (["set", name, "--ask"], nil),
                (["edit", name, "--title", "A title"], nil),
                (["edit", name, "--level", "open"], nil),
                (["rm", name], nil),
                (["test", name], nil),
                (["check", name, "--run"], nil),
                (["check", name, "https://example.com/v1"], nil),
                (["http", name, "https://example.com/v1"], nil),
                (["run", "--env", "X=\(name)", "--", "/usr/bin/true"], nil),
                (["run", "--with", name, "--", "/usr/bin/true"], nil),
                (["ssh", name, "--print"], nil),
                (["session", "start", name], nil),
                (["git-signing", name, "--print"], nil),
            ]
        }
        for (onFree, onClosed) in zip(commands(free), commands(closed)) {
            let first = try ending(free, onFree.0, input: onFree.1)
            let second = try ending(closed, onClosed.0, input: onClosed.1)
            XCTAssertEqual(first, "status 66\n\n\(Brand.cli): no record named <name>\n", onFree.0.joined(separator: " "))
            XCTAssertEqual(second, first, onFree.0.joined(separator: " "))
        }
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertTrue(harness.approver.prompts.isEmpty)
    }
}
