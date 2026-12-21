import XCTest
import CredValetCore
@testable import CredValetDaemon

/// Which records are handed to programs.
///
/// A program that holds a value makes its requests itself. Nothing of the
/// record's hosts, rules or limits applies to them, and it can print the
/// value in a form the mask does not know. A record the daemon can send in
/// requests is therefore not handed to programs unless that was asked for
/// in front of the person, and nothing an agent does later changes that
/// without the person reading it.
final class HandOverTests: XCTestCase {
    private var harness: Harness!
    private var server: EchoServer!
    private let secret = "sk-test-FAKE-0123456789abcdef"
    private static let asked =
        "it may also be handed to programs, which can then read it and are not bound by its hosts and rules "
        + "(asked for by the requester)"

    override func setUpWithError() throws {
        harness = try Harness()
        server = try EchoServer()
    }

    override func tearDown() {
        server.stop()
        harness.stop()
    }

    private func edit(_ ref: String, _ change: (inout RecordChanges) throws -> Void) throws -> RecordInfo {
        var changes = RecordChanges()
        try change(&changes)
        return try harness.call(Edit(ref: try Ref(ref), changes: changes))
    }

    private func printed(_ ref: String, mode: RunMode = .auto) throws -> String {
        try harness.run(["/bin/sh", "-c", #"printf %s "$VALUE""#], bindings: ["VALUE": ref], mode: mode).output
    }

    // MARK: - New records

    func testARecordThatIsSentInRequestsIsNotHandedToProgramsUnlessAsked() throws {
        // From the catalog: hosts and the way it is sent are known.
        let catalog = try harness.add("demo/anthropic")
        XCTAssertFalse(catalog.allowEnvironment)
        XCTAssertEqual(catalog.uses, ["http", "proxy"])
        XCTAssertFalse(harness.approver.requests.last?.details.contains { $0.contains("handed to programs") } ?? true)

        // Said by whoever adds it.
        let own = try harness.add("demo/own", hosts: [server.origin], auth: .bearer)
        XCTAssertFalse(own.allowEnvironment)

        // A record nothing can send is used by handing it over, as before.
        XCTAssertTrue(try harness.add("demo/plain").allowEnvironment)
        let hostsOnly = try harness.add("demo/hosts-only", hosts: [server.origin])
        XCTAssertTrue(hostsOnly.allowEnvironment, "hosts without a recipe send nothing")
        XCTAssertEqual(hostsOnly.uses, ["run"])

        // Asked for: the person reads what that means before saying yes.
        harness.approver.forget()
        let both = try harness.add("demo/both", hosts: [server.origin], auth: .bearer, allowEnvironment: true)
        XCTAssertTrue(both.allowEnvironment)
        XCTAssertTrue(harness.approver.requests.last?.details.contains(Self.asked) ?? false, "\(harness.approver.requests.last?.details ?? [])")

        // With rules, it is said that they are not what holds a program.
        _ = try harness.add(
            "demo/ruled", hosts: [server.origin], auth: .bearer,
            rules: [try AccessRule(parsing: "deny DELETE /**")], allowEnvironment: true)
        var details = harness.approver.requests.last?.details ?? []
        XCTAssertTrue(details.contains(Daemon.rulesDoNotBindPrograms), "\(details)")
        _ = try harness.add("demo/ruled-only", hosts: [server.origin], auth: .bearer, rules: [try AccessRule(parsing: "deny DELETE /**")])
        details = harness.approver.requests.last?.details ?? []
        XCTAssertFalse(details.contains(Daemon.rulesDoNotBindPrograms), "\(details)")
    }

    func testARecordThatIsNotHandedOverIsRefusedBeforeAnyoneIsAsked() throws {
        _ = try harness.add("demo/own", hosts: [server.origin], auth: .bearer)
        harness.approver.forget()

        let refusal = assertFails(.denied) { try printed("demo/own", mode: .environment) }
        XCTAssertTrue(refusal.contains("demo/own may not be handed to a program"), refusal)
        XCTAssertTrue(refusal.contains("credvalet http"), refusal)
        XCTAssertTrue(refusal.contains("credvalet edit demo/own --allow-env true"), refusal)
        // This daemon runs no proxy, so there is no other way for a
        // command, and it is not started with the value for want of one.
        assertFails(.denied) { try printed("demo/own") }
        XCTAssertTrue(harness.approver.requests.isEmpty, "the person is not asked for what the record does not allow")
        XCTAssertEqual(try harness.call(Check(ref: try Ref("demo/own"), use: .environment)).decision, "deny")

        // The daemon still sends it.
        let reply = try harness.call(HTTPCall(ref: try Ref("demo/own"), method: "GET", url: server.origin + "/v1/x"))
        XCTAssertEqual(reply.status, 200)
        XCTAssertEqual(server.received.last?.headers["authorization"], "Bearer \(secret)")

        // A person allows it, reading what it means.
        harness.approver.forget()
        XCTAssertTrue(try edit("demo/own") { $0.allowEnvironment = true }.allowEnvironment)
        let line = try XCTUnwrap(harness.approver.requests.last?.details.first { $0.hasPrefix("may be handed to programs: true") })
        XCTAssertTrue(line.contains("hosts and rules"), line)
        XCTAssertEqual(try printed("demo/own", mode: .environment), "[redacted by credvalet]")
    }

    // MARK: - Edits

    func testAnEditThatMakesARecordSendableStopsHandingItOver() throws {
        _ = try harness.add("demo/plain")
        _ = try harness.add("demo/kept")
        _ = try harness.add("demo/mine")
        harness.approver.forget()

        // Asked for through the socket, as an agent's command line would:
        // the record becomes one for requests and stops being handed over,
        // and the person reads both.
        var edited = try edit("demo/plain") {
            $0.hosts = [self.server.origin]
            $0.auth = .bearer
        }
        XCTAssertFalse(edited.allowEnvironment)
        XCTAssertEqual(edited.uses, ["http", "proxy"])
        var details = harness.approver.requests.last?.details ?? []
        let line = try XCTUnwrap(details.first { $0.hasPrefix("may be handed to programs: false") }, "\(details)")
        XCTAssertTrue(line.contains("credvalet edit demo/plain --allow-env true"), line)
        assertFails(.denied) { try printed("demo/plain", mode: .environment) }

        // An edit that asks for both gets both, said in the prompt.
        edited = try edit("demo/kept") {
            $0.hosts = [self.server.origin]
            $0.auth = .bearer
            $0.allowEnvironment = true
        }
        XCTAssertTrue(edited.allowEnvironment)
        details = harness.approver.requests.last?.details ?? []
        XCTAssertFalse(details.contains { $0.hasPrefix("may be handed to programs: false") }, "\(details)")

        // Any other edit of a record that is both leaves it as it is.
        XCTAssertTrue(try edit("demo/kept") { $0.title = "Kept" }.allowEnvironment)
        XCTAssertTrue(try edit("demo/kept") { $0.hosts = [self.server.origin, "api.example.com"] }.allowEnvironment)
    }

    func testThePersonsOwnEditLeavesTheChoiceToThem() async throws {
        _ = try harness.add("demo/mine")
        var changes = RecordChanges()
        changes.hosts = [server.origin]
        changes.auth = .bearer
        // In the app the switch is in front of the person who edits.
        let edited = try await harness.daemon.owner.edit(try Ref("demo/mine"), changes)
        XCTAssertTrue(edited.allowEnvironment)
        XCTAssertEqual(edited.uses, ["http", "proxy", "run"])
    }

    // MARK: - Sessions

    func testASessionHandsOverOnlyWhatMayBeHandedOver() throws {
        _ = try harness.add("demo/key")
        _ = try harness.add("demo/local", hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
        server.isQuiet = true

        let refs = [try Ref("demo/key"), try Ref("demo/local")]
        XCTAssertEqual(try harness.call(StartSession(refs: refs, duration: 600)).grants.count, 2)
        let prompt = try XCTUnwrap(harness.approver.requests.first)
        XCTAssertTrue(prompt.handsOver)
        XCTAssertEqual(
            prompt.details.first,
            "This covers requests made through credvalet, and handing demo/key to programs it starts. The others are not handed over.")
        harness.approver.forget()

        // What the person was told is what happens.
        XCTAssertEqual(try printed("demo/key"), "[redacted by credvalet]")
        XCTAssertEqual(try harness.call(HTTPCall(ref: refs[1], method: "GET", url: server.origin + "/v1/x")).status, 200)
        let refusal = assertFails(.denied) { try printed("demo/local", mode: .environment) }
        XCTAssertTrue(refusal.contains("may not be handed to a program"), refusal)
        XCTAssertTrue(harness.approver.requests.isEmpty)

        // The person allows it. That is a change of what a yes means, so
        // the session no longer speaks for the record: the next use asks,
        // and says that the value is handed over.
        _ = try edit("demo/local") { $0.allowEnvironment = true }
        harness.approver.forget()
        XCTAssertEqual(try printed("demo/local", mode: .environment), "[redacted by credvalet]")
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.handsOver, true)
    }

    func testASessionForRecordsThatStayInTheVaultSaysSo() throws {
        _ = try harness.add("demo/local", hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
        _ = try harness.call(StartSession(refs: [try Ref("demo/local")], duration: 600))
        XCTAssertEqual(harness.approver.requests.first?.handsOver, false)
        XCTAssertEqual(harness.approver.requests.first?.details.first, "This covers requests made through credvalet.")
    }

    // MARK: - Fields that are not secrets

    func testAFieldThatIsNotASecretIsNotHandingTheSecretOver() throws {
        _ = try harness.call(Add(
            record: RecordDraft(
                ref: try Ref("demo/account"), fields: ["account_id": "acct-000123"],
                hosts: [server.origin], auth: .bearer),
            secrets: [SecretInput(value: Data(secret.utf8))]))
        XCTAssertFalse(try harness.call(Describe(ref: try Ref("demo/account"))).allowEnvironment)
        harness.approver.forget()

        // The command is asked about as any other, and the person is not
        // told that a secret is handed over, because none is.
        XCTAssertEqual(try printed("demo/account#account_id"), "acct-000123")
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.handsOver, false)
        XCTAssertEqual(harness.approver.requests.first?.handedNames, [])
        XCTAssertEqual(try harness.call(ReadAudit(limit: 1)).entries.last?.operation, "run")

        // A person who says no is heard.
        _ = try harness.call(RevokeGrants())
        harness.approver.denyAll()
        assertFails(.denied) { try printed("demo/account#account_id") }

        // The secret of the same record is another matter.
        harness.approver.approveAll()
        harness.approver.forget()
        let refusal = assertFails(.denied) {
            try harness.run(
                ["/usr/bin/true"], bindings: ["ID": "demo/account#account_id", "KEY": "demo/account"], mode: .environment)
        }
        XCTAssertTrue(refusal.contains("may not be handed to a program"), refusal)
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    /// What the person is asked about is what the command gets. A field
    /// that holds no secret when the prompt comes up and holds one when it
    /// is answered is not put in the command's hands: nobody said yes to
    /// that, and the record may not be handed to programs.
    func testAFieldThatBecomesASecretWhileThePersonIsAskedIsNotHandedOver() throws {
        let ref = try Ref("demo/account")
        _ = try harness.call(Add(
            record: RecordDraft(ref: ref, fields: ["account_id": "acct-000123"], hosts: [server.origin], auth: .bearer),
            secrets: [SecretInput(value: Data(secret.utf8))]))
        harness.approver.forget()

        let later = "later-FAKE-value-000000000002"
        let daemon = harness.daemon
        harness.approver.answer { request in
            // While the prompt for the command is up, the field is given
            // a value that is a secret.
            _ = try? daemon.setSecret(
                SetSecret(ref: ref, secret: SecretInput(field: "account_id", value: Data(later.utf8))),
                requester: OwnerAccess.requester, origin: .owner)
            return .approved(remember: request.rememberable)
        }
        let message = assertFails(.failed) { try printed("demo/account#account_id") }
        XCTAssertTrue(message.contains("was changed while this request was waiting"), message)
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.handsOver, false)

        // Asked again, it is the secret that is asked for, and the record
        // does not hand that over.
        harness.approver.approveAll()
        harness.approver.forget()
        let refusal = assertFails(.denied) { try printed("demo/account#account_id") }
        XCTAssertTrue(refusal.contains("may not be handed to a program"), refusal)
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }
}
