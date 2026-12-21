import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// The store the windows read from, attached to a real daemon, and the
/// search panel's model on top of it.
///
/// Nothing here copies anything: `copyValue` and `copyText` write the
/// clipboard, which belongs to the person at the machine.
@MainActor
final class AppStoreTests: XCTestCase {
    private var vault: TestVault!
    private var store: AppStore!

    override func setUp() async throws {
        // Clients on the socket are always answered yes here, so a test
        // can make changes "from outside" and watch the store follow.
        vault = try TestVault(approver: FixedApprover(.all))
        store = AppStore(options: LaunchOptions(insecureFileKey: true, noPresence: true))
    }

    override func tearDown() async throws {
        store.detach()
        vault.stop()
        store = nil
        vault = nil
    }

    private func submission(_ name: String, value: String = TestVault.madeUpSecret()) throws -> AddRecordForm.Submission {
        var form = AddRecordForm()
        form.name = name
        form.nameChanged()
        form.value = value
        return try form.submission(existing: store.records.map(\.ref))
    }

    // MARK: Following the daemon

    func testBeforeTheDaemonIsThereNothingIsShownAndNothingCanBeChanged() async throws {
        XCTAssertEqual(store.phase, .starting)
        XCTAssertTrue(store.records.isEmpty)
        XCTAssertNil(store.owner)
        XCTAssertEqual(store.search("anything"), [])

        var form = AddRecordForm()
        form.name = "myapp/stripe"
        form.nameChanged()
        form.value = TestVault.madeUpSecret()
        let submission = try form.submission(existing: [])
        let refusal = await assertFailsAsync(.unavailable) { try await store.add(submission) }
        XCTAssertEqual(refusal, "the vault is not open")
    }

    func testAFailedStartKeepsTheDaemonsOwnWords() {
        store.fail("another daemon is already serving this vault (pid 4242)")
        XCTAssertEqual(store.phase, .failed("another daemon is already serving this vault (pid 4242)"))
        XCTAssertNil(store.owner)
    }

    func testAttachingShowsWhatTheVaultHolds() throws {
        try vault.add("myapp/stripe")
        try vault.add("blog/openai", level: .offLimits)

        store.attach(vault.daemon)

        XCTAssertEqual(store.phase, .running)
        XCTAssertEqual(store.records.map(\.ref.path), ["blog/openai", "myapp/stripe"], "off-limits records are shown to their owner")
        XCTAssertEqual(store.paths?.home.path, vault.home.path)
        XCTAssertEqual(store.status?.records, 2)
        XCTAssertEqual(store.status?.keyProvider, "file")
        XCTAssertEqual(store.grantDuration, 4 * 3600)
        XCTAssertTrue(store.grants.isEmpty)
        XCTAssertTrue(store.rules.isEmpty)
        XCTAssertTrue(store.options.isDevelopment)
        XCTAssertEqual(store.record(try Ref("myapp/stripe"))?.service, "stripe")
        XCTAssertNil(store.record(try Ref("myapp/nothing")))
        XCTAssertNil(store.record(nil))
    }

    func testAChangeMadeByAClientShowsUpWithoutAsking() async throws {
        store.attach(vault.daemon)
        let before = store.revision
        XCTAssertTrue(store.records.isEmpty)

        // The daemon announces changes on a background thread.
        let vault = try XCTUnwrap(self.vault)
        _ = try await inBackground {
            try vault.call(Add(
                record: RecordDraft(ref: try Ref("myapp/stripe")),
                secrets: [SecretInput(value: Data(TestVault.madeUpSecret().utf8))]))
        }.value

        await eventually("the store follows the daemon") { self.store.records.count == 1 }
        XCTAssertEqual(store.records.first?.ref.path, "myapp/stripe")
        XCTAssertGreaterThan(store.revision, before, "pages that read the log are told to reload")
    }

    func testAfterDetachingTheStoreStopsFollowing() async throws {
        store.attach(vault.daemon)
        store.detach()
        XCTAssertNil(store.owner)

        try vault.add("myapp/stripe")
        try? await Task.sleep(for: .milliseconds(150))
        XCTAssertTrue(store.records.isEmpty)
    }

    // MARK: Records

    func testAddingEditingAndRemovingARecord() async throws {
        store.attach(vault.daemon)
        let secret = TestVault.madeUpSecret("added-in-the-app")

        let added = try await store.add(try submission("myapp/stripe", value: secret))
        XCTAssertEqual(added.ref.path, "myapp/stripe")
        XCTAssertEqual(store.records.map(\.ref.path), ["myapp/stripe"])
        XCTAssertEqual(added.hosts, ["api.stripe.com", "files.stripe.com"])
        XCTAssertEqual(added.auth, .bearer)
        XCTAssertEqual(added.envName, "STRIPE_SECRET_KEY")
        XCTAssertNil(added.fields.first { $0.secret }?.value, "a record never carries its secret")

        let shown = try await store.reveal(added.ref, field: "key")
        XCTAssertEqual(String(decoding: shown, as: UTF8.self), secret)

        var draft = RecordEditDraft(added)
        draft.title = "Stripe, test mode"
        draft.level = .strict
        let edited = try await store.edit(added.ref, try draft.changes(from: added))
        XCTAssertEqual(edited.title, "Stripe, test mode")
        XCTAssertEqual(store.record(added.ref)?.level, .strict)

        let replacement = TestVault.madeUpSecret("replaced-in-the-app")
        try await store.setSecret(added.ref, SecretInput(value: Data(replacement.utf8)))
        let replaced = try await store.reveal(added.ref, field: "key")
        XCTAssertEqual(String(decoding: replaced, as: UTF8.self), replacement)

        try await store.remove(added.ref)
        XCTAssertTrue(store.records.isEmpty)
        let gone = await assertFailsAsync(.notFound) { try await store.remove(added.ref) }
        XCTAssertFalse(gone.isEmpty)
    }

    func testAChangeWaitsForThePersonToConfirmIt() async throws {
        store.attach(vault.daemon)
        let entered = try submission("myapp/stripe")
        vault.presence.hold()

        let adding = Task { try await store.add(entered) }
        await eventually("the person is asked") { vault.presence.reasons.count == 1 }
        XCTAssertTrue(store.isChanging, "the forms keep their buttons off meanwhile")
        XCTAssertTrue(store.records.isEmpty, "nothing is stored on a click")

        // One change, one fingerprint. A second change is turned away
        // while the first waits, and no second dialog queues up behind it.
        var rename = RecordChanges()
        rename.title = "Something else"
        let busy = await assertFailsAsync(.unavailable) { try await store.edit(entered.draft.ref, rename) }
        XCTAssertEqual(busy, "another change is waiting for you to confirm it")
        XCTAssertEqual(vault.presence.reasons.count, 1)

        vault.presence.release()
        let added = try await adding.value
        XCTAssertFalse(store.isChanging)
        XCTAssertEqual(store.records.map(\.ref), [added.ref])
        XCTAssertEqual(vault.presence.reasons, ["add the record myapp/stripe, sent to api.stripe.com, files.stripe.com"])
    }

    func testAChangeNobodyConfirmsLeavesTheVaultAsItWas() async throws {
        store.attach(vault.daemon)
        let added = try await store.add(try submission("myapp/stripe"))
        try await store.addRule(RuleForm(host: "api.stripe.com", text: "deny DELETE"))
        let rule = try XCTUnwrap(store.rules.first)

        // The window is used, and nobody is at the sensor: what a program
        // that can click would have.
        vault.presence.answer(always: false)
        var draft = RecordEditDraft(added)
        draft.level = .open
        let changes = try draft.changes(from: added)
        let refused = await assertFailsAsync(.denied) { try await store.edit(added.ref, changes) }
        XCTAssertTrue(refused.contains("not confirmed"), refused)
        await assertFailsAsync(.denied) { try await store.removeRule(id: rule.id) }
        await assertFailsAsync(.denied) { try await store.setSecret(added.ref, SecretInput(value: Data("another-FAKE".utf8))) }
        await assertFailsAsync(.denied) { try await store.setGrantDuration(24 * 60 * 60) }
        await assertFailsAsync(.denied) { try await store.remove(added.ref) }
        let other = try submission("myapp/openai")
        await assertFailsAsync(.denied) { try await store.add(other) }

        XCTAssertFalse(store.isChanging)
        XCTAssertEqual(store.records, [added])
        XCTAssertEqual(store.rules, [rule])
        XCTAssertEqual(store.grantDuration, VaultSettings.defaultGrantDuration)

        // Ending an approval takes access away, and waits for nobody.
        store.revokeAllGrants()
        XCTAssertEqual(store.flash?.kind, .done)
    }

    func testChangingARecordToAKindThatIsNeverSentTakesItsHostsAway() async throws {
        store.attach(vault.daemon)
        let added = try await store.add(try submission("myapp/stripe"))
        XCTAssertFalse(added.hosts.isEmpty)
        XCTAssertNotNil(added.auth)

        // The editor shows no hosts for recovery codes. What it does not
        // show it does not keep: the vault would refuse the record.
        var draft = RecordEditDraft(added)
        draft.kind = .recoveryCodes
        let changes = try draft.changes(from: added)
        XCTAssertEqual(changes.kind, .recoveryCodes)
        XCTAssertEqual(changes.hosts, [])
        XCTAssertEqual(changes.clearAuth, true)

        let edited = try await store.edit(added.ref, changes)
        XCTAssertEqual(edited.kind, .recoveryCodes)
        XCTAssertEqual(edited.hosts, [])
        XCTAssertNil(edited.auth)

        // Nothing more to change after that.
        XCTAssertTrue(try RecordEditDraft(edited).changes(from: edited).isEmpty)
    }

    func testRulesPastedWithWindowsLineEndsAreReadAsSeveralRules() async throws {
        store.attach(vault.daemon)
        let added = try await store.add(try submission("myapp/stripe"))

        var draft = RecordEditDraft(added)
        draft.rules = "deny DELETE\r\nlimit * /** 120/min\r\n"
        let edited = try await store.edit(added.ref, try draft.changes(from: added))
        XCTAssertEqual(edited.rules.map(\.summary), ["deny DELETE /**", "limit * /** 120/min"])
        XCTAssertTrue(try RecordEditDraft(edited).changes(from: edited).isEmpty, "what was saved reads back the same")
    }

    func testAnErrorFromTheDaemonArrivesAsItsMessage() async throws {
        store.attach(vault.daemon)
        try await store.add(try submission("myapp/stripe"))

        // The form would have caught this. The daemon catches it too.
        var form = AddRecordForm()
        form.name = "myapp/stripe"
        form.nameChanged()
        form.value = TestVault.madeUpSecret()
        let again = try form.submission(existing: [])
        let exists = await assertFailsAsync(.exists) { try await store.add(again) }
        XCTAssertEqual(exists, "a record named myapp/stripe already exists")
    }

    // MARK: Approvals, rules, settings

    func testApprovalsInEffectAreListedAndCanBeEnded() async throws {
        try vault.add("myapp/stripe", allowEnvironment: true)
        try vault.add("blog/openai", allowEnvironment: true)
        store.attach(vault.daemon)

        let vault = try XCTUnwrap(self.vault)
        for ref in ["myapp/stripe", "blog/openai"] {
            let status = try await inBackground { try vault.run(["/usr/bin/true"], binding: "KEY", to: ref) }.value
            XCTAssertEqual(status, 0)
        }
        await eventually("both approvals are listed") { self.store.grants.count == 2 }
        XCTAssertEqual(Set(store.grants.map(\.ref.path)), ["myapp/stripe", "blog/openai"])
        XCTAssertTrue(store.grants.allSatisfy(\.handsOver))
        XCTAssertEqual(store.grants, store.grants.sorted { $0.expiresAt < $1.expiresAt }, "the one that ends first is first")

        let first = try XCTUnwrap(store.grants.first)
        store.revokeGrant(id: first.id)
        XCTAssertEqual(store.grants.count, 1)
        XCTAssertEqual(store.flash?.text, "Ended 1 approval.")
        XCTAssertEqual(store.flash?.kind, .done)

        store.revokeAllGrants()
        XCTAssertTrue(store.grants.isEmpty)
        XCTAssertEqual(store.flash?.text, "Ended 1 approval.")

        store.revokeAllGrants()
        XCTAssertEqual(store.flash?.text, "Ended 0 approvals.")
    }

    func testRulesForAllRecords() async throws {
        store.attach(vault.daemon)

        try await store.addRule(RuleForm(host: "api.stripe.com", text: "deny DELETE"))
        try await store.addRule(RuleForm(host: "", text: "ask POST /v1/charges"))
        XCTAssertEqual(store.rules.map(\.summary), ["deny DELETE /** on api.stripe.com", "ask POST /v1/charges on *"])

        let notARule = await assertFailsAsync(.invalid) { try await store.addRule(RuleForm(host: "*", text: "allow GET")) }
        XCTAssertTrue(notARule.contains("can only deny, ask or limit"), notARule)
        XCTAssertEqual(store.rules.count, 2, "a refused rule is not added")

        let first = try XCTUnwrap(store.rules.first).id
        try await store.removeRule(id: first)
        XCTAssertEqual(store.rules.map(\.summary), ["ask POST /v1/charges on *"])
    }

    func testHowLongAWhileIs() async throws {
        store.attach(vault.daemon)
        XCTAssertEqual(store.grantDuration, VaultSettings.defaultGrantDuration)

        try await store.setGrantDuration(30 * 60)
        XCTAssertEqual(store.grantDuration, 1800)
        XCTAssertEqual(vault.owner.grantDuration, 1800)

        await assertFailsAsync(.invalid) { try await store.setGrantDuration(5) }
        XCTAssertEqual(store.grantDuration, 1800)
    }

    // MARK: What the app just did

    func testAMessageIsShownOnceAndCanBeDismissed() {
        XCTAssertNil(store.flash)
        store.say(.failed, "the clipboard is empty or does not hold text")
        XCTAssertEqual(store.flash?.kind, .failed)
        XCTAssertEqual(store.flash?.text, "the clipboard is empty or does not hold text")

        store.say(.done, "Saved.")
        XCTAssertEqual(store.flash?.text, "Saved.", "a newer message replaces the older one")

        store.clearFlash()
        XCTAssertNil(store.flash)
    }

    // MARK: Searching

    func testSearchingGoesThroughTheDaemon() throws {
        try vault.add("myapp/stripe")
        try vault.add("myapp/github")
        try vault.add("blog/openai", level: .offLimits)
        store.attach(vault.daemon)

        XCTAssertEqual(store.search("").map(\.ref.path), ["blog/openai", "myapp/github", "myapp/stripe"])
        XCTAssertEqual(store.search("  ").map(\.ref.path), ["blog/openai", "myapp/github", "myapp/stripe"])
        XCTAssertEqual(store.search("stripe").map(\.ref.path), ["myapp/stripe"])
        XCTAssertEqual(store.search("openai").map(\.ref.path), ["blog/openai"])
        XCTAssertEqual(store.search("token").first?.ref.path, "myapp/github", "a kind can be searched for")
        XCTAssertEqual(store.search("zzz-nothing"), [])
    }

    // MARK: The search panel

    func testThePanelOpensOnEveryRecordWithTheFirstOneSelected() throws {
        try vault.add("myapp/stripe")
        try vault.add("myapp/github")
        try vault.add("blog/openai")
        store.attach(vault.daemon)
        let model = QuickAccessModel(search: store.search)
        XCTAssertNil(model.selected)

        model.opened()

        XCTAssertEqual(model.results.map(\.ref.path), ["blog/openai", "myapp/github", "myapp/stripe"])
        XCTAssertEqual(model.selection?.path, "blog/openai")
        XCTAssertEqual(model.selected?.ref.path, "blog/openai")
    }

    func testTypingNarrowsTheListAndSelectsTheBestMatch() throws {
        try vault.add("myapp/stripe")
        try vault.add("myapp/github")
        try vault.add("github")
        store.attach(vault.daemon)
        let model = QuickAccessModel(search: store.search)
        model.opened()

        model.query = "git"
        XCTAssertEqual(model.results.map(\.ref.path), ["github", "myapp/github"])
        XCTAssertEqual(model.selection?.path, "github")

        model.query = "git myapp"
        XCTAssertEqual(model.results.map(\.ref.path), ["myapp/github"])
        XCTAssertEqual(model.selection?.path, "myapp/github")

        model.query = "nothing-like-this"
        XCTAssertTrue(model.results.isEmpty)
        XCTAssertNil(model.selection)
        XCTAssertNil(model.selected)

        // Opening again starts over.
        model.opened()
        XCTAssertEqual(model.query, "")
        XCTAssertEqual(model.results.count, 3)
        XCTAssertEqual(model.selection?.path, "github")
    }

    func testTheArrowKeysMoveTheSelectionAndStopAtTheEnds() throws {
        try vault.add("a/one")
        try vault.add("a/two")
        try vault.add("a/three")
        store.attach(vault.daemon)
        let model = QuickAccessModel(search: store.search)
        model.opened()
        XCTAssertEqual(model.results.map(\.ref.path), ["a/one", "a/three", "a/two"])

        model.moveSelection(by: 1)
        XCTAssertEqual(model.selection?.path, "a/three")
        model.moveSelection(by: 1)
        XCTAssertEqual(model.selection?.path, "a/two")
        model.moveSelection(by: 1)
        XCTAssertEqual(model.selection?.path, "a/two", "the last row is the end")
        model.moveSelection(by: -1)
        XCTAssertEqual(model.selection?.path, "a/three")
        model.moveSelection(by: -5)
        XCTAssertEqual(model.selection?.path, "a/one", "the first row is the start")

        model.select(try Ref("a/two"))
        XCTAssertEqual(model.selection?.path, "a/two")
        model.select(try Ref("a/missing"))
        XCTAssertEqual(model.selection?.path, "a/two", "only a listed record can be selected")
    }

    func testTheSelectionFollowsItsRecordWhenTheVaultChanges() async throws {
        try vault.add("a/one")
        try vault.add("a/two")
        store.attach(vault.daemon)
        let model = QuickAccessModel(search: store.search)
        model.opened()
        model.moveSelection(by: 1)
        XCTAssertEqual(model.selection?.path, "a/two")

        try await store.add(try submission("a/alpha"))
        model.recordsChanged()
        XCTAssertEqual(model.results.map(\.ref.path), ["a/alpha", "a/one", "a/two"])
        XCTAssertEqual(model.selection?.path, "a/two", "the selection stays on its record, not on its row")

        try await store.remove(try Ref("a/two"))
        model.recordsChanged()
        XCTAssertEqual(model.selection?.path, "a/alpha", "its record is gone, so the first one is selected")

        try await store.remove(try Ref("a/alpha"))
        try await store.remove(try Ref("a/one"))
        model.recordsChanged()
        XCTAssertNil(model.selection)
        model.moveSelection(by: 1)
        XCTAssertNil(model.selection)
    }

    func testThePanelListsNoMoreThanAPersonReads() {
        let many = (0..<200).compactMap { index -> RecordInfo? in
            guard let ref = try? Ref(String(format: "bulk/key-%03d", index)) else { return nil }
            return RecordInfo(Record(ref: ref, kind: .apiKey))
        }
        XCTAssertEqual(many.count, 200)
        let model = QuickAccessModel(search: { _ in many })

        model.opened()

        XCTAssertEqual(model.results.count, QuickAccessModel.limit)
        XCTAssertEqual(model.results.count, 60)
        XCTAssertEqual(model.selection?.path, "bulk/key-000")
    }
}
