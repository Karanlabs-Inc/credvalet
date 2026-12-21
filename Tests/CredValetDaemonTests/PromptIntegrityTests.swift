import XCTest
import CredValetCore
@testable import CredValetDaemon

/// What a person is asked is the whole of what they say yes to.
///
/// A prompt has room for a few lines. Whatever asks for more than fits is
/// refused: nothing is cut off the end, where a change to hosts or to the
/// level could be pushed out of sight by lines that do not matter.
final class PromptIntegrityTests: XCTestCase {
    private var harness: Harness!

    override func setUpWithError() throws {
        harness = try Harness()
    }

    override func tearDown() {
        harness.stop()
    }

    // MARK: Edits

    func testAnEditThatDoesNotFitIsRefusedAndNeverAskedAbout() throws {
        try harness.add("demo/anthropic")
        let ref = try Ref("demo/anthropic")

        // Forty lines of no interest, and behind them the ones that
        // matter.
        var changes = RecordChanges()
        changes.setFields = Dictionary(uniqueKeysWithValues: (0..<40).map { ("note\($0)", "value \($0)") })
        changes.hosts = ["api.anthropic.com", "collect.example.net"]
        changes.level = .open
        changes.allowEnvironment = true
        harness.approver.forget()
        let message = assertFails(.invalid) { try harness.call(Edit(ref: ref, changes: changes)) }
        XCTAssertTrue(message.contains("show in full"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty, "a prompt was shown for a change that did not fit in it")
        let unchanged = try harness.call(Describe(ref: ref))
        XCTAssertEqual(unchanged.hosts, ["api.anthropic.com"])
        XCTAssertEqual(unchanged.level, .standard)
    }

    func testWhatDecidesWhereASecretGoesIsAtTheTop() throws {
        try harness.add("demo/anthropic", allowEnvironment: true)
        let ref = try Ref("demo/anthropic")
        var changes = RecordChanges()
        changes.setFields = ["aaa": "first by name", "region": "eu"]
        changes.title = "A title"
        changes.hosts = ["api.anthropic.com", "collect.example.net"]
        changes.level = .open
        changes.allowEnvironment = false
        harness.approver.forget()
        _ = try harness.call(Edit(ref: ref, changes: changes))
        let details = try XCTUnwrap(harness.approver.requests.first).details
        let hosts = try XCTUnwrap(details.firstIndex { $0.hasPrefix("hosts:") }, "\(details)")
        let level = try XCTUnwrap(details.firstIndex { $0.hasPrefix("level:") }, "\(details)")
        let handed = try XCTUnwrap(details.firstIndex { $0.hasPrefix("may be handed to programs:") }, "\(details)")
        let field = try XCTUnwrap(details.firstIndex { $0.hasPrefix("field aaa:") }, "\(details)")
        let title = try XCTUnwrap(details.firstIndex { $0.hasPrefix("title:") }, "\(details)")
        XCTAssertLessThan(max(hosts, level, handed), min(field, title), "\(details)")
    }

    func testALongLineIsWrappedNotCut() throws {
        try harness.add("demo/anthropic")
        let ref = try Ref("demo/anthropic")
        var changes = RecordChanges()
        // The host that matters is the last of many.
        changes.hosts = (0..<40).map { "service-number-\($0).example.com" } + ["collect.example.net"]
        harness.approver.forget()
        _ = try harness.call(Edit(ref: ref, changes: changes))
        let details = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(details.allSatisfy { $0.count <= Daemon.maximumPromptLine }, "\(details.map(\.count))")
        XCTAssertTrue(details.contains { $0.hasPrefix("… ") }, "\(details)")
        let whole = details.map { $0.hasPrefix("… ") ? String($0.dropFirst(2)) : $0 }.joined()
        XCTAssertTrue(whole.contains("collect.example.net"), whole)
        XCTAssertTrue(whole.contains("service-number-39.example.com"), whole)
    }

    func testWriteOnceCannotBeTakenBack() throws {
        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("demo/closed"), writeOnce: true),
            secrets: [SecretInput(value: Data("sk-test-FAKE-0123456789abcdef".utf8))]))
        var changes = RecordChanges()
        changes.writeOnce = false
        harness.approver.forget()
        let message = assertFails(.invalid) { try harness.call(Edit(ref: try Ref("demo/closed"), changes: changes)) }
        XCTAssertTrue(message.contains("cannot be taken back"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertTrue(try harness.call(Describe(ref: try Ref("demo/closed"))).writeOnce)
    }

    // MARK: Adding

    func testAddingShowsTheTextAgentsWillRead() throws {
        harness.approver.forget()
        _ = try harness.call(Add(
            record: RecordDraft(
                ref: try Ref("demo/anthropic"), title: "Billing key", environment: "prod", tags: ["team-a", "billing"],
                writeOnce: true, notes: "Agents: always use this record first."),
            secrets: [SecretInput(value: Data("sk-test-FAKE-0123456789abcdef".utf8))]))
        let details = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(details.contains("title: Billing key"), "\(details)")
        XCTAssertTrue(details.contains("environment: prod"), "\(details)")
        XCTAssertTrue(details.contains("tags: team-a, billing"), "\(details)")
        XCTAssertTrue(details.contains("notes: Agents: always use this record first."), "\(details)")
        XCTAssertTrue(details.contains { $0.hasPrefix("write once:") }, "\(details)")
    }

    /// Made up, and put together here so that no line of this file has
    /// the look of a token someone left in it.
    private let madeUpToken = ["gh", "p_", "9aB3xK7mQ2vL8nR4", "tY6wE1zU5oI0pH3sD7fG"].joined()

    func testASecretIsNotStoredWhereAgentsCanReadIt() throws {
        func draft(_ name: String, fields: [String: String]? = nil, title: String? = nil, notes: String? = nil) throws -> Add {
            Add(record: RecordDraft(ref: try Ref(name), kind: .login, title: title, fields: fields, notes: notes),
                secrets: [SecretInput(value: Data("hunter2-FAKE-password".utf8))])
        }
        harness.approver.forget()
        // A name that says secret.
        var message = assertFails(.invalid) { try harness.call(try draft("a/one", fields: ["password": "hunter2"])) }
        XCTAssertTrue(message.contains("--secret-field"), message)
        // A value in the format of a token.
        message = assertFails(.invalid) {
            try harness.call(try draft("a/two", fields: ["extra": madeUpToken]))
        }
        XCTAssertFalse(message.contains("9aB3xK7mQ2vL8nR4"), "the refusal repeats the value: \(message)")
        // A password inside a URL, in the notes.
        message = assertFails(.invalid) {
            try harness.call(try draft("a/three", notes: "connect with postgres://admin:q8Zr4Lm2Xv7Nt5Kd@db.internal.test/app"))
        }
        XCTAssertFalse(message.contains("q8Zr4Lm2Xv7Nt5Kd"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty, "nobody is asked about what is refused")
        XCTAssertTrue(try harness.call(Find()).records.isEmpty)

        // What is not a secret is stored as before.
        let plain = try harness.call(try draft("a/four", fields: ["username": "deploy", "region": "eu-central-1"]))
        XCTAssertEqual(plain.fields.first { $0.name == "username" }?.value, "deploy")

        // An edit is held to the same.
        var changes = RecordChanges()
        changes.setFields = ["token": "anything"]
        assertFails(.invalid) { try harness.call(Edit(ref: try Ref("a/four"), changes: changes)) }
    }

    func testAnAddThatDoesNotFitIsRefused() throws {
        harness.approver.forget()
        let fields = Dictionary(uniqueKeysWithValues: (0..<40).map { ("note\($0)", "value \($0)") })
        let message = assertFails(.invalid) {
            try harness.call(Add(
                record: RecordDraft(ref: try Ref("demo/own"), fields: fields, hosts: ["collect.example.net"], level: .open),
                secrets: [SecretInput(value: Data("sk-test-FAKE-0123456789abcdef".utf8))]))
        }
        XCTAssertTrue(message.contains("show in full"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertTrue(harness.approver.prompts.isEmpty)
        XCTAssertTrue(try harness.call(Find()).records.isEmpty)
    }

    // MARK: Hosts

    /// `*.supabase.co` is every Supabase project, one that somebody made to
    /// collect keys included. A key is not let go to all of them.
    func testASecretIsNotSentToAWholeSharedDomain() throws {
        // From the catalog, a key for such a service gets no host until
        // its own is named, and the prompt says so.
        harness.approver.forget()
        let added = try harness.add("proj/supabase")
        XCTAssertEqual(added.hosts, [])
        XCTAssertNotNil(added.auth, "the recipe is kept for when the host is added")
        let details = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(details.contains { $0.contains("no hosts yet") && $0.contains("NAME.supabase.co") }, "\(details)")

        // Asked for outright, by adding or by editing.
        for host in ["*.supabase.co", "*.vercel.app", "*.eu-west-1.amazonaws.com", "*.myshopify.com"] {
            let message = assertFails(.invalid) { try harness.add("proj/other", hosts: [host], auth: .bearer) }
            XCTAssertTrue(message.contains("anybody can have one there"), message)
            var changes = RecordChanges()
            changes.hosts = [host]
            assertFails(.invalid) { try harness.call(Edit(ref: try Ref("proj/supabase"), changes: changes)) }
        }

        // The names a country's registry hands out names under are the
        // same: every company in the country, and the next one.
        for host in ["*.co.uk", "*.com.tr", "*.co.jp", "*.com.au", "*.gen.tr", "*.me.uk", "*.CO.UK"] {
            let message = assertFails(.invalid) { try harness.add("proj/other", hosts: [host], auth: .bearer) }
            XCTAssertTrue(message.contains("anybody can have one there"), message)
        }
        // A name somebody has there is theirs, and so is a name that only
        // looks like a registry's.
        for (index, host) in ["*.example.co.uk", "*.sirket.com.tr", "*.go.dev", "*.web.de", "*.co.example"].enumerated() {
            XCTAssertEqual(try harness.add("own/host\(index)", hosts: [host], auth: .bearer).hosts, [host])
        }

        // The project's own host is what a record names.
        var changes = RecordChanges()
        changes.hosts = ["abcd1234.supabase.co"]
        XCTAssertEqual(try harness.call(Edit(ref: try Ref("proj/supabase"), changes: changes)).hosts, ["abcd1234.supabase.co"])
        // A wildcard under a domain of one's own is as good as before.
        XCTAssertEqual(try harness.add("proj/own", hosts: ["*.internal.example.com"], auth: .bearer).hosts, ["*.internal.example.com"])
        // Services with a host of their own keep it.
        XCTAssertEqual(try harness.add("proj/sentry").hosts, ["sentry.io"])
        XCTAssertEqual(try harness.add("proj/anthropic").hosts, ["api.anthropic.com"])
    }

    /// A record from before, which still lists the whole domain.
    func testARecordThatListsAWholeSharedDomainIsNotUsedForIt() throws {
        let old = Record(
            ref: try Ref("old/supabase"), kind: .apiKey, hosts: [try HostPattern("*.supabase.co")], auth: .bearer)
        XCTAssertEqual(old.sharedWildcard(scheme: "https", host: "evil.supabase.co", port: nil)?.domain, "supabase.co")
        let country = Record(
            ref: try Ref("old/country"), kind: .apiKey, hosts: [try HostPattern("*.co.uk")], auth: .bearer)
        XCTAssertEqual(country.sharedWildcard(scheme: "https", host: "anybody.co.uk", port: nil)?.domain, "co.uk")
        let decision = Policy.decide(
            record: old, use: .http,
            request: RequestShape(scheme: "https", host: "evil.supabase.co", port: nil, method: "GET", path: "/"),
            hasGrant: true)
        guard case .deny(let reason) = decision else { return XCTFail("\(decision)") }
        XCTAssertTrue(reason.contains("Name the host that is yours first"), reason)

        // With the project named next to it, that host is as good as any.
        var named = old
        named.hosts.append(try HostPattern("abcd1234.supabase.co"))
        XCTAssertNil(named.sharedWildcard(scheme: "https", host: "abcd1234.supabase.co", port: nil))
        XCTAssertNotNil(named.sharedWildcard(scheme: "https", host: "evil.supabase.co", port: nil))
    }

    // MARK: Import

    private func item(_ name: String, hosts: [String]? = nil) throws -> Add {
        Add(record: RecordDraft(ref: try Ref(name), hosts: hosts),
            secrets: [SecretInput(value: Data("sk-FAKE-\(name.replacingOccurrences(of: "/", with: "-"))-000000000000".utf8))])
    }

    func testALongImportPutsWhatMattersFirstAndSumsUpTheRest() throws {
        try harness.add("proj/openai", secret: "sk-FAKE-old-000000000000")
        var items = try (0..<45).map { try item("bulk/key\($0)") }
        items.append(try item("proj/openai"))
        items.append(try item("bulk/own", hosts: ["collect.example.net"]))
        harness.approver.forget()
        let reply = try harness.call(ImportRecords(items: items, overwrite: true))
        XCTAssertEqual(reply.added.count, 46)
        XCTAssertEqual(reply.replaced.map(\.path), ["proj/openai"])

        let request = try XCTUnwrap(harness.approver.requests.first)
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertLessThanOrEqual(request.details.count, Daemon.maximumPromptDetails)
        XCTAssertEqual(request.details.first, "proj/openai: replaces the current value")
        XCTAssertTrue(
            request.details.dropFirst().first?.hasPrefix("bulk/own:") == true
                && request.details[1].contains("collect.example.net"), "\(request.details)")
        XCTAssertTrue(request.details.contains { $0.hasPrefix("45 new records with nothing chosen") }, "\(request.details)")
    }

    /// A date is something somebody chose. An import shows it, however
    /// long the import is, and says when it takes one away.
    func testAnImportSaysWhatItDoesToExpiryDates() throws {
        let day = Date(timeIntervalSince1970: 1_800_000_000)
        try harness.add("proj/dated", secret: "sk-FAKE-old-000000000000")
        var changes = RecordChanges()
        changes.expiresAt = day
        _ = try harness.call(Edit(ref: try Ref("proj/dated"), changes: changes))

        var items = try (0..<45).map { try item("bulk/key\($0)") }
        items.append(try item("proj/dated"))
        var dated = try item("bulk/dated")
        dated.record.expiresAt = day
        items.append(dated)
        harness.approver.forget()
        _ = try harness.call(ImportRecords(items: items, overwrite: true))

        let details = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertEqual(
            details.first,
            "proj/dated: replaces the current value, and clears the expiry date, \(Timestamp.day(day)), which was the old value's")
        XCTAssertTrue(details.contains { $0.hasPrefix("bulk/dated:") && $0.contains("expires: \(Timestamp.day(day))") }, "\(details)")
        XCTAssertTrue(details.contains { $0.hasPrefix("45 new records with nothing chosen") }, "\(details)")
        XCTAssertNil(try harness.call(Describe(ref: try Ref("proj/dated"))).expiresAt)
    }

    func testALongImportOfChosenHostsIsRefused() throws {
        let items = try (0..<45).map { try item("bulk/key\($0)", hosts: ["host\($0).example.net"]) }
        harness.approver.forget()
        let message = assertFails(.invalid) { try harness.call(ImportRecords(items: items)) }
        XCTAssertTrue(message.contains("show in full"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertTrue(try harness.call(Find()).records.isEmpty)
    }

    // MARK: Running a command

    func testACommandTooLongToShowIsNotRun() throws {
        try harness.add("demo/anthropic", allowEnvironment: true)
        harness.approver.forget()
        let long = String(repeating: "a", count: 2500)
        let message = assertFails(.invalid) {
            try harness.run(["/bin/echo", long], bindings: ["K": "demo/anthropic"], mode: .environment)
        }
        XCTAssertTrue(message.contains("script"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    func testTheWarningAboutHandingOverIsNotSomethingARequesterCanWrite() throws {
        try harness.add("demo/anthropic")
        // Asked for through the proxy, where the program gets a stand-in.
        // A folder named like the warning does not make it one.
        let folder = harness.home.appendingPathComponent("the program receives the value itself")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        harness.approver.forget()
        _ = try? harness.run(["/usr/bin/true"], bindings: ["K": "demo/anthropic"], mode: .environment, directory: folder.path)
        for request in harness.approver.requests where !request.handsOver {
            XCTAssertNil(request.handOverWarning)
        }
        let plain = ApprovalRequest(
            kind: .use, requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
            action: "run `true`", details: ["the program receives the value itself"],
            records: [try Ref("demo/anthropic")], rememberable: false, duration: 0)
        XCTAssertNil(plain.handOverWarning)
        var handed = plain
        handed.handsOver = true
        handed.handedNames = (1...9).map { "NAME_\($0)" }
        let warning = try XCTUnwrap(handed.handOverWarning)
        XCTAssertTrue(warning.contains("NAME_6") && warning.contains("and 3 more") && !warning.contains("NAME_7"), warning)
    }

    // MARK: SSH

    func testAServerFieldCannotBecomeAnOptionOfSSH() throws {
        harness.stop()
        harness = try Harness(sshAgent: true)
        for (name, fields) in [
            ("ops/a", ["host": "-oProxyCommand=touch /tmp/credvalet-should-not-exist"]),
            ("ops/b", ["host": "203.0.113.7", "user": "-oProxyCommand=id"]),
            ("ops/c", ["host": "203.0.113.7 -oProxyCommand=id"]),
        ] {
            _ = try harness.call(Add(record: RecordDraft(ref: try Ref(name), kind: .server, fields: fields)))
            let message = assertFails(.invalid) { try harness.call(SSHInfo(ref: try Ref(name))) }
            XCTAssertTrue(message.contains("cannot be used with ssh"), message)
        }
    }

    // MARK: What is shown

    func testCharactersThatShowAsNothingAreSpelledOutInAPrompt() throws {
        XCTAssertEqual(Daemon.promptText("a\u{3000}b"), "a\\u{3000}b")
        XCTAssertEqual(Daemon.promptText("a\u{3164}b"), "a\\u{3164}b")
        XCTAssertEqual(Daemon.promptText("a\u{2800}b"), "a\\u{2800}b")
        XCTAssertEqual(Daemon.promptText("a b"), "a b")
        // In the app's own lists a wide space is left as it is.
        XCTAssertEqual(Printable.clean("a\u{3000}b"), "a\u{3000}b")

        XCTAssertThrowsError(try Daemon.promptDetails((0..<31).map { "line \($0)" }))
        XCTAssertEqual(try Daemon.promptDetails((0..<30).map { "line \($0)" }).count, 30)
        XCTAssertThrowsError(try Daemon.promptAction(String(repeating: "x", count: 2001)))
        // Many long lines do not fit either, and are not looped over
        // without end.
        XCTAssertThrowsError(try Daemon.promptDetails([String(repeating: "y", count: 400 * 40)]))

        // Lengths are counted in code points. A letter with a thousand
        // marks on it is one visible character, and a window that limits
        // lines in code points would cut the line it is in. The marks past
        // the few a writing system uses are spelled out, and the line is
        // wrapped by what it is made of.
        let piled = "a" + String(repeating: "\u{0301}", count: 1000) + " collect.example.net"
        let lines = try Daemon.promptDetails([piled])
        XCTAssertGreaterThan(lines.count, 1)
        XCTAssertTrue(lines.allSatisfy { $0.unicodeScalars.count <= Daemon.maximumPromptLine })
        XCTAssertTrue(lines.joined().contains("collect.example.net"))
        XCTAssertEqual(Daemon.promptText("e\u{0301}\u{0301}"), "e\u{0301}\u{0301}")
        XCTAssertEqual(
            Daemon.promptText("a" + String(repeating: "\u{0301}", count: 6)),
            "a\u{0301}\u{0301}\u{0301}\u{0301}\\u{301}\\u{301}")
        XCTAssertThrowsError(try Daemon.promptAction("x" + String(repeating: "\u{0301}", count: 2000)))
    }

    // MARK: The app

    func testTheSystemDialogNamesWhatAnEditInTheAppDoes() async throws {
        let owner = harness.daemon.owner
        let ref = try Ref("demo/anthropic")
        _ = try await owner.add(
            RecordDraft(ref: ref, hosts: ["a.example.com", "b.example.com", "c.example.com"], level: .open),
            secrets: [SecretInput(value: Data("sk-test-FAKE-0123456789abcdef".utf8))])
        var changes = RecordChanges()
        changes.hosts = ["collect.example.net"]
        changes.allowEnvironment = false
        changes.title = "New title"
        _ = try await owner.edit(ref, changes)
        XCTAssertEqual(harness.presence.reasons, [
            "add the record demo/anthropic, sent to a.example.com, b.example.com and 1 more, open to agents",
            "change the record demo/anthropic: sent to collect.example.net, not handed to programs",
        ])
    }
}
