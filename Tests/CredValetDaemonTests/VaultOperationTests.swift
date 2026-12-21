import XCTest
import CredValetCore
@testable import CredValetDaemon

/// The operations that read and change the vault, through the socket, the
/// way a client sees them.
final class VaultOperationTests: XCTestCase {
    private var harness: Harness!
    private let secret = "sk-test-FAKE-0123456789abcdef"

    override func setUpWithError() throws {
        harness = try Harness()
    }

    override func tearDown() {
        harness.stop()
    }

    func testStatusDescribesTheDaemonAndTheCaller() throws {
        let status = try harness.call(Status())
        XCTAssertEqual(status.version, Brand.version)
        XCTAssertEqual(status.processID, getpid())
        XCTAssertEqual(status.records, 0)
        XCTAssertEqual(status.approver, "test")
        XCTAssertEqual(status.keyProvider, "file")
        XCTAssertNil(status.sshAgentSocket)
        XCTAssertNil(status.proxyPort)
    }

    func testNoReplyCarriesASecretValue() throws {
        let added = try harness.add("demo/anthropic", secret: secret)
        XCTAssertEqual(added.service, "anthropic")
        XCTAssertEqual(added.hosts, ["api.anthropic.com"])
        XCTAssertEqual(added.envName, "ANTHROPIC_API_KEY")
        XCTAssertEqual(added.fields.map(\.name), ["key"])
        XCTAssertTrue(added.fields[0].secret)
        XCTAssertNil(added.fields[0].value)

        // Whatever a client can ask for, the value is not in the answer.
        let ref = try Ref("demo/anthropic")
        let replies: [Data] = [
            try CredValetJSON.encode(added),
            try CredValetJSON.encode(try harness.call(Find(query: "anthropic"))),
            try CredValetJSON.encode(try harness.call(Describe(ref: ref))),
            try CredValetJSON.encode(try harness.call(ReadAudit())),
            try CredValetJSON.encode(try harness.call(ListGrants())),
            try CredValetJSON.encode(try harness.call(Check(ref: ref, use: .environment))),
        ]
        for reply in replies {
            let text = String(decoding: reply, as: UTF8.self)
            XCTAssertFalse(text.contains(secret), text)
            XCTAssertFalse(text.contains(Data(secret.utf8).base64EncodedString()), text)
        }
        // Nor is it readable in the file.
        let file = try Data(contentsOf: harness.paths.vaultFile)
        XCTAssertNil(file.range(of: Data(secret.utf8)))
        XCTAssertNil(file.range(of: Data("demo/anthropic".utf8)), "record names are encrypted too")
    }

    func testAddingNeedsAPersonAndSaysWhereTheSecretMayGo() throws {
        harness.approver.denyAll()
        let message = assertFails(.denied) { try harness.add("demo/anthropic") }
        XCTAssertTrue(message.contains("not approved"), message)
        XCTAssertEqual(try harness.call(Find()).records.count, 0)

        harness.approver.approveAll()
        harness.approver.forget()
        try harness.add("demo/anthropic")
        let request = try XCTUnwrap(harness.approver.requests.first)
        XCTAssertEqual(request.kind, .change)
        XCTAssertFalse(request.rememberable)
        XCTAssertTrue(request.action.contains("add the record demo/anthropic"), request.action)
        XCTAssertTrue(request.details.contains { $0.contains("api.anthropic.com") && !$0.contains("chosen by the requester") }, "\(request.details)")
        XCTAssertTrue(request.details.contains { $0.contains("a value sent by the requester") }, "\(request.details)")

        // Hosts and a recipe the requester made up are called out.
        harness.approver.forget()
        try harness.add("demo/own", hosts: ["collect.example.net"], auth: .header("X-Key"), level: .open)
        let own = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(own.contains { $0.contains("collect.example.net") && $0.contains("chosen by the requester") }, "\(own)")
        XCTAssertTrue(own.contains { $0.contains("header X-Key") && $0.contains("chosen by the requester") }, "\(own)")
        XCTAssertTrue(own.contains { $0.contains("level: open") }, "\(own)")

        assertFails(.exists) { try harness.add("demo/anthropic") }
    }

    /// A value a person types at the daemon's own prompt is their consent.
    /// There is one prompt, and it carries the same details.
    func testATypedValueIsItsOwnConsent() throws {
        harness.approver.type { _ in Data("typed-FAKE-value-123456".utf8) }
        let info = try harness.call(Add(
            record: RecordDraft(ref: try Ref("demo/openai")),
            secrets: [SecretInput(source: .prompt)]))
        XCTAssertEqual(info.fields.map(\.name), ["key"])
        XCTAssertTrue(harness.approver.requests.isEmpty, "a second prompt was shown")
        let prompt = try XCTUnwrap(harness.approver.prompts.first)
        XCTAssertEqual(prompt.ref.path, "demo/openai")
        XCTAssertEqual(prompt.field, "key")
        XCTAssertTrue(prompt.details.contains { $0.contains("api.openai.com") }, "\(prompt.details)")

        // Nobody typing means nothing stored.
        harness.approver.type { _ in nil }
        assertFails(.denied) {
            try harness.call(Add(record: RecordDraft(ref: try Ref("demo/stripe")), secrets: [SecretInput(source: .prompt)]))
        }
        XCTAssertEqual(try harness.call(Find()).records.map(\.ref.path), ["demo/openai"])
    }

    func testRecordsClosedToAgentsLookLikeTheyDoNotExist() throws {
        try harness.add("vault/root-password", level: .offLimits, kind: .login)
        try harness.add("demo/anthropic")
        XCTAssertEqual(try harness.call(Find()).records.map(\.ref.path), ["demo/anthropic"])
        XCTAssertEqual(try harness.call(Status()).records, 1)
        let hidden = try Ref("vault/root-password")
        let expected = "no record named vault/root-password"
        XCTAssertEqual(assertFails(.notFound) { try harness.call(Describe(ref: hidden)) }, expected)
        XCTAssertEqual(assertFails(.notFound) { try harness.call(Remove(ref: hidden)) }, expected)
        XCTAssertEqual(assertFails(.notFound) { try harness.call(Check(ref: hidden, use: .environment)) }, expected)
        XCTAssertEqual(
            assertFails(.notFound) { try harness.call(SetSecret(ref: hidden, secret: SecretInput(value: Data("x".utf8)))) },
            expected)
        var changes = RecordChanges()
        changes.level = .open
        XCTAssertEqual(assertFails(.notFound) { try harness.call(Edit(ref: hidden, changes: changes)) }, expected)
        XCTAssertEqual(
            assertFails(.notFound) { try harness.run(["/usr/bin/true"], bindings: ["X": "vault/root-password"]) },
            expected)
        // The same answer as for a name that was never used.
        XCTAssertEqual(
            assertFails(.notFound) { try harness.call(Describe(ref: try Ref("vault/nothing"))) },
            "no record named vault/nothing")
    }

    func testSettingAValueAlwaysAsks() throws {
        try harness.add("demo/anthropic")
        let ref = try Ref("demo/anthropic")
        harness.approver.forget()
        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(SetSecret(ref: ref, secret: SecretInput(value: Data("other-FAKE-1".utf8)))) }
        // A new field needs a yes as much as a replaced one: a recipe may
        // refer to it.
        assertFails(.denied) {
            try harness.call(SetSecret(ref: ref, secret: SecretInput(field: "extra", value: Data("other-FAKE-2".utf8))))
        }
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertTrue(harness.approver.requests[0].details.contains { $0.contains("replaces the current value") })
        XCTAssertTrue(harness.approver.requests[1].details.contains { $0.contains("adds the field 'extra'") })

        harness.approver.approveAll()
        let info = try harness.call(SetSecret(ref: ref, secret: SecretInput(field: "extra", value: Data("other-FAKE-2".utf8))))
        XCTAssertEqual(Set(info.fields.map(\.name)), ["key", "extra"])
    }

    func testEditingAsksListsTheChangesAndEndsApprovals() throws {
        try harness.add("demo/anthropic", allowEnvironment: true)
        let ref = try Ref("demo/anthropic")
        // An approval that is in effect.
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": "demo/anthropic"])
        XCTAssertEqual(try harness.call(ListGrants()).grants.count, 1)

        var changes = RecordChanges()
        changes.hosts = ["api.anthropic.com", "collect.example.net"]
        changes.level = .open
        changes.auth = .query("key")
        harness.approver.forget()
        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(Edit(ref: ref, changes: changes)) }
        let details = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(details.contains { $0.contains("hosts:") && $0.contains("collect.example.net") }, "\(details)")
        XCTAssertTrue(details.contains { $0.contains("level: standard → open") }, "\(details)")
        // Where the secret is put in a request, before and after.
        XCTAssertTrue(
            details.contains { $0.hasPrefix("auth recipe: header x-api-key: {secret}") && $0.hasSuffix("→ query key={secret}") },
            "\(details)")
        XCTAssertEqual(try harness.call(Describe(ref: ref)).level, .standard)
        XCTAssertEqual(try harness.call(ListGrants()).grants.count, 1, "a refused edit changes nothing")

        harness.approver.approveAll()
        let edited = try harness.call(Edit(ref: ref, changes: changes))
        XCTAssertEqual(edited.level, .open)
        XCTAssertEqual(edited.hosts, ["api.anthropic.com", "collect.example.net"])
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty, "the approval was for the record as it was")

        var bad = RecordChanges()
        bad.hosts = ["http://example.com"]
        let message = assertFails(.invalid) { try harness.call(Edit(ref: ref, changes: bad)) }
        XCTAssertTrue(message.contains("plain http"), message)
    }

    func testACatalogRecipeIsOnlyForTheKindOfCredentialItDescribes() throws {
        // An SSH key named after a service is not an API token for it.
        let key = try harness.call(Add(
            record: RecordDraft(ref: try Ref("keys/hetzner")),
            secrets: [SecretInput(field: "privateKey", source: .generateSSHKey)]))
        XCTAssertEqual(key.kind, .sshKey)
        XCTAssertEqual(key.service, "hetzner", "the name still groups it")
        XCTAssertEqual(key.hosts, [])
        XCTAssertNil(key.auth)
        XCTAssertNil(key.envName)
        XCTAssertEqual(key.uses, ["ssh"])

        // Nor is a server at that provider.
        harness.approver.forget()
        let server = try harness.call(Add(
            record: RecordDraft(ref: try Ref("hetzner/web1"), kind: .server, fields: ["host": "203.0.113.7"]),
            secrets: []))
        XCTAssertEqual(server.hosts, [])
        XCTAssertNil(server.auth)
        XCTAssertNil(server.envName)
        XCTAssertEqual(server.uses, ["ssh"])
        let asked = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertFalse(asked.contains { $0.contains("its secret") }, "there is no secret to speak of: \(asked)")

        // The password of a dashboard is not the key of the API behind it,
        // whether the service came from the name or was given.
        for draft in [
            RecordDraft(ref: try Ref("myapp/stripe"), kind: .login),
            RecordDraft(ref: try Ref("myapp/billing"), kind: .login, service: "stripe"),
        ] {
            let login = try harness.call(Add(record: draft, secrets: [SecretInput(value: Data(secret.utf8))]))
            XCTAssertEqual(login.service, "stripe")
            XCTAssertEqual(login.hosts, [], "\(draft.ref)")
            XCTAssertNil(login.auth, "\(draft.ref)")
            XCTAssertNil(login.envName, "\(draft.ref)")
            XCTAssertEqual(login.uses, ["run"], "\(draft.ref)")
        }

        // An API key and a token are one thing to most people.
        let token = try harness.add("myapp/github", kind: .token)
        XCTAssertEqual(token.kind, .token)
        XCTAssertEqual(token.hosts, ["api.github.com", "uploads.github.com"])
        XCTAssertNotNil(token.auth)
        XCTAssertEqual(token.envName, "GITHUB_TOKEN")
        // Sent in requests, and so not handed to programs unless that is asked for.
        XCTAssertEqual(token.uses, ["http", "proxy"])
    }

    func testAKeyThatSignsCannotBeGivenAPlaceToBeSentTo() throws {
        // Not when it is made.
        let made = assertFails(.invalid) {
            try harness.call(Add(
                record: RecordDraft(ref: try Ref("keys/bad"), hosts: ["collect.example.net"], auth: .bearer),
                secrets: [SecretInput(field: "privateKey", source: .generateSSHKey)]))
        }
        XCTAssertTrue(made.contains("never sent in a request"), made)
        XCTAssertEqual(try harness.call(Find()).records.count, 0)

        // Not afterwards.
        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("keys/good")),
            secrets: [SecretInput(field: "privateKey", source: .generateSSHKey)]))
        var changes = RecordChanges()
        changes.hosts = ["collect.example.net"]
        changes.auth = .bearer
        let edited = assertFails(.invalid) { try harness.call(Edit(ref: try Ref("keys/good"), changes: changes)) }
        XCTAssertTrue(edited.contains("never sent in a request"), edited)
        XCTAssertEqual(try harness.call(Describe(ref: try Ref("keys/good"))).hosts, [])

        // Asking for a request with it says what it is for, and does not
        // suggest giving it hosts.
        let asked = assertFails(.invalid) {
            try harness.call(HTTPCall(ref: try Ref("keys/good"), method: "GET", url: "https://collect.example.net/"))
        }
        XCTAssertTrue(asked.contains("never sent in a request") && asked.contains("\(Brand.cli) ssh"), asked)
        XCTAssertFalse(asked.contains("--host"), asked)

        // And not by calling a record that has hosts a key, a server or a
        // set of recovery codes.
        try harness.add("demo/anthropic")
        for kind in [RecordKind.sshKey, .privateKey, .server, .recoveryCodes] {
            var change = RecordChanges()
            change.kind = kind
            let message = assertFails(.invalid) { try harness.call(Edit(ref: try Ref("demo/anthropic"), changes: change)) }
            XCTAssertTrue(message.contains("never sent in a request"), "\(kind): \(message)")
        }
        XCTAssertEqual(try harness.call(Describe(ref: try Ref("demo/anthropic"))).kind, .apiKey)
    }

    func testRemovingAsks() throws {
        try harness.add("demo/anthropic")
        let ref = try Ref("demo/anthropic")
        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(Remove(ref: ref)) }
        XCTAssertEqual(try harness.call(Find()).records.count, 1)
        harness.approver.approveAll()
        _ = try harness.call(Remove(ref: ref))
        XCTAssertEqual(try harness.call(Find()).records.count, 0)
        assertFails(.notFound) { try harness.call(Remove(ref: ref)) }
    }

    func testImportAsksOnceForTheBatch() throws {
        try harness.add("proj/openai", secret: "sk-FAKE-old-000000000000")
        let items = try ["openai", "stripe", "sentry"].map { name in
            Add(record: RecordDraft(ref: try Ref("proj/\(name)")), secrets: [SecretInput(value: Data("sk-FAKE-\(name)-000000000000".utf8))])
        }
        harness.approver.forget()
        let reply = try harness.call(ImportRecords(items: items))
        XCTAssertEqual(reply.added.map(\.path), ["proj/stripe", "proj/sentry"])
        XCTAssertEqual(reply.skipped.map(\.ref.path), ["proj/openai"])
        XCTAssertEqual(harness.approver.requests.count, 1)
        let request = harness.approver.requests[0]
        XCTAssertTrue(request.action.contains("import 2 records"), request.action)
        XCTAssertTrue(request.details.contains { $0.hasPrefix("proj/stripe:") && $0.contains("api.stripe.com") }, "\(request.details)")

        harness.approver.forget()
        let again = try harness.call(ImportRecords(items: [items[0]], overwrite: true))
        XCTAssertEqual(again.replaced.map(\.path), ["proj/openai"])
        XCTAssertTrue(harness.approver.requests[0].details.contains { $0.contains("replaces the current value") })

        harness.approver.denyAll()
        assertFails(.denied) {
            try harness.call(ImportRecords(items: [
                Add(record: RecordDraft(ref: try Ref("proj/github")), secrets: [SecretInput(value: Data("ghp_FAKE0000000000000000".utf8))]),
            ]))
        }
        XCTAssertEqual(try harness.call(Find()).records.count, 3)
        // Nothing to do, nothing to ask.
        harness.approver.forget()
        _ = try harness.call(ImportRecords(items: [items[1]]))
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    func testAnImportCanSayWhatMayOnlyBeAdded() throws {
        try harness.add("proj/openai", secret: "sk-FAKE-old-000000000000")
        try harness.add("proj/stripe", secret: "sk-FAKE-old-111111111111")
        let before = try harness.call(Describe(ref: try Ref("proj/openai")))
        let items = try ["openai", "stripe", "sentry"].map { name in
            Add(record: RecordDraft(ref: try Ref("proj/\(name)")), secrets: [SecretInput(value: Data("sk-FAKE-\(name)-000000000000".utf8))])
        }
        harness.approver.forget()

        // Told to replace, except for two of them: one exists and is
        // left alone, the other is new and comes in.
        let reply = try harness.call(ImportRecords(items: items, overwrite: true, addOnly: [try Ref("proj/openai"), try Ref("proj/sentry")]))
        XCTAssertEqual(reply.replaced.map(\.path), ["proj/stripe"])
        XCTAssertEqual(reply.added.map(\.path), ["proj/sentry"])
        XCTAssertEqual(reply.skipped.map { "\($0.ref.path) \($0.reason)" }, ["proj/openai exists"])
        // The person is not asked about the record that stays as it is.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests[0].records.map(\.path), ["proj/sentry", "proj/stripe"])
        XCTAssertFalse(harness.approver.requests[0].details.contains { $0.hasPrefix("proj/openai") })
        XCTAssertEqual(try harness.call(Describe(ref: try Ref("proj/openai"))).updatedAt, before.updatedAt)

        // Nothing but a record that may not be replaced: nothing to ask.
        harness.approver.forget()
        let again = try harness.call(ImportRecords(items: [items[0]], overwrite: true, addOnly: [try Ref("proj/openai")]))
        XCTAssertTrue(again.replaced.isEmpty)
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    func testRulesForAllRecords() throws {
        let rule = try AccessRule(parsing: "deny DELETE /v1/**")
        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(AddRule(host: "*", rule: rule)) }
        XCTAssertTrue(try harness.call(ListRules()).rules.isEmpty)

        harness.approver.approveAll()
        let rules = try harness.call(AddRule(host: "*", rule: rule)).rules
        XCTAssertEqual(rules.map(\.summary), ["deny DELETE /v1/** on *"])
        // A rule for everything can only take access away.
        let message = assertFails(.invalid) {
            try harness.call(AddRule(host: "*", rule: try AccessRule(parsing: "allow GET /v1/**")))
        }
        XCTAssertTrue(message.contains("can only deny"), message)

        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(RemoveRule(id: rules[0].id)) }
        harness.approver.approveAll()
        XCTAssertTrue(try harness.call(RemoveRule(id: rules[0].id)).rules.isEmpty)
        assertFails(.notFound) { try harness.call(RemoveRule(id: "nope")) }
    }

    func testEverythingIsLoggedAndTheLogChecksOut() throws {
        try harness.add("demo/anthropic", allowEnvironment: true)
        harness.approver.denyAll()
        assertFails(.denied) { try harness.call(Remove(ref: try Ref("demo/anthropic"))) }
        assertFails(.denied) { try harness.run(["/usr/bin/true"], bindings: ["K": "demo/anthropic"]) }
        harness.approver.approveOnce()
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": "demo/anthropic"])

        let entries = try harness.call(ReadAudit()).entries
        XCTAssertEqual(entries.map(\.operation), ["add", "remove", "run", "run"])
        XCTAssertEqual(entries.map(\.outcome), [.changed, .denied, .denied, .approved])
        XCTAssertEqual(entries.last?.records, ["demo/anthropic"])
        XCTAssertEqual(entries.last?.target, "/usr/bin/true")
        let check = try harness.call(VerifyAudit())
        XCTAssertTrue(check.intact, check.problem ?? "")
        XCTAssertEqual(check.entries, 4)

        // A line edited by hand is noticed.
        let log = harness.paths.auditLog
        let text = try String(contentsOf: log, encoding: .utf8).replacingOccurrences(of: "\"denied\"", with: "\"approved\"")
        try text.write(to: log, atomically: true, encoding: .utf8)
        let tampered = try harness.call(VerifyAudit())
        XCTAssertFalse(tampered.intact)
        XCTAssertEqual(tampered.firstBadLine, 2)
    }

    /// A program the system starts may have 256 descriptors open. That
    /// is less than the connections the daemon agrees to hold.
    func testTheDaemonGivesItselfRoomForItsConnections() throws {
        var limit = rlimit()
        XCTAssertEqual(getrlimit(RLIMIT_NOFILE, &limit), 0)
        XCTAssertGreaterThanOrEqual(limit.rlim_cur, min(limit.rlim_max, Daemon.wantedDescriptors))
        // Two for each client of the proxy, one for each of the socket,
        // and what the daemon keeps open for itself.
        XCTAssertGreaterThan(Daemon.wantedDescriptors, rlim_t(2 * 256 + 128 + 64))
    }

    func testOnlyOneDaemonServesAVault() throws {
        let second = try Daemon(configuration: DaemonConfiguration(
            paths: harness.paths, keyProvider: FileKeyProvider(file: harness.paths.keyFile),
            approver: FixedApprover(.none), enableSSHAgent: false, enableProxy: false))
        XCTAssertThrowsError(try second.start()) { error in
            XCTAssertEqual((error as? CredValetError)?.code, .unavailable)
        }
        // The first one is still there.
        XCTAssertEqual(try harness.call(Status()).records, 0)
    }

    func testTheSocketIsForItsOwnerOnly() throws {
        var info = stat()
        XCTAssertEqual(stat(harness.paths.socket.path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)
        XCTAssertEqual(stat(harness.paths.home.path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o700)
        XCTAssertEqual(stat(harness.paths.vaultFile.path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)
    }

    func testMalformedRequestsGetAnErrorNotACrash() throws {
        let descriptor = try UnixSocket.connect(to: harness.paths.socket.path)
        defer { close(descriptor) }
        try Wire.send(Data(#"{"op":"describe","args":{"ref":"../../etc/passwd"}}"#.utf8), on: descriptor)
        let reply = try XCTUnwrap(try Wire.receive(on: descriptor)).payload
        XCTAssertTrue(String(decoding: reply, as: UTF8.self).contains("\"invalid\""), String(decoding: reply, as: UTF8.self))
        try Wire.send(Data(#"{"op":"reveal","args":{"ref":"demo/x"}}"#.utf8), on: descriptor)
        let unknown = try XCTUnwrap(try Wire.receive(on: descriptor)).payload
        XCTAssertTrue(String(decoding: unknown, as: UTF8.self).contains("unknown operation"))
        try Wire.send(Data("not json".utf8), on: descriptor)
        let garbage = try XCTUnwrap(try Wire.receive(on: descriptor)).payload
        XCTAssertTrue(String(decoding: garbage, as: UTF8.self).contains("malformed request"))
    }
}
