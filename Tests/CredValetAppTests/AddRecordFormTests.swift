import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// The form for a new record: what it fills in, what it refuses, and what
/// it sends to the vault.
final class AddRecordFormTests: XCTestCase {
    private func form(_ name: String, value: String? = TestVault.madeUpSecret()) -> AddRecordForm {
        var form = AddRecordForm()
        form.name = name
        form.nameChanged()
        if let value { form.value = value }
        return form
    }

    private func problem(_ form: AddRecordForm, existing: [String] = []) -> String? {
        form.problem(existing: existing.compactMap { try? Ref($0) })
    }

    // MARK: Filling in from the name

    func testANameThatEndsInAKnownServiceFillsTheFormIn() {
        let form = form("myapp/stripe")

        XCTAssertEqual(form.serviceID, "stripe")
        XCTAssertEqual(form.service?.name, "Stripe")
        XCTAssertEqual(form.kind, .apiKey)
        XCTAssertEqual(form.hosts, "api.stripe.com, files.stripe.com")
        XCTAssertEqual(form.auth.form, .bearer)
        XCTAssertEqual(form.envName, "STRIPE_SECRET_KEY")
        XCTAssertEqual(form.level, .standard)
        XCTAssertTrue(form.followsName)
    }

    func testTheServiceIsTheLastPartOfTheNameThatTheCatalogKnows() {
        XCTAssertEqual(AddRecordForm.service(inferredFrom: "myapp/stripe")?.id, "stripe")
        XCTAssertEqual(AddRecordForm.service(inferredFrom: "myapp/stripe/prod")?.id, "stripe")
        XCTAssertEqual(AddRecordForm.service(inferredFrom: "github/stripe")?.id, "stripe")
        XCTAssertEqual(AddRecordForm.service(inferredFrom: "MyApp/OpenAI")?.id, "openai")
        XCTAssertEqual(AddRecordForm.service(inferredFrom: "github")?.id, "github")
        XCTAssertNil(AddRecordForm.service(inferredFrom: "myapp/internal-api"))
        XCTAssertNil(AddRecordForm.service(inferredFrom: "myapp/stripes"), "a part has to be the service's name, not contain it")
        XCTAssertNil(AddRecordForm.service(inferredFrom: ""))
    }

    func testTheFormFollowsTheNameWhileItIsBeingTyped() {
        var form = AddRecordForm()
        for (typed, service) in [("m", nil), ("myapp/", nil), ("myapp/git", nil), ("myapp/github", "github"), ("myapp/githubx", nil)]
            as [(String, String?)] {
            form.name = typed
            form.nameChanged()
            XCTAssertEqual(form.serviceID, service, typed)
        }
        // What GitHub filled in is taken back with it.
        XCTAssertEqual(form.kind, .apiKey)
        XCTAssertEqual(form.hosts, "")
        XCTAssertEqual(form.auth.form, AuthSetting.Form.none)
        XCTAssertEqual(form.envName, "")
    }

    func testAKnownServiceBringsTheFieldsItsRecipeNeeds() {
        let form = form("myapp/twilio")

        XCTAssertEqual(form.kind, .token)
        XCTAssertEqual(form.auth.form, .preset, "a recipe built from another field is kept as it is")
        XCTAssertEqual(form.fields.map(\.name), ["accountSid"])
        XCTAssertEqual(form.fields.first?.required, true)

        // A required field cannot be removed.
        var copy = form
        copy.removeField(id: form.fields[0].id)
        XCTAssertEqual(copy.fields.map(\.name), ["accountSid"])
    }

    // MARK: When the person decides

    func testPickingAServiceStopsFollowingTheName() {
        var form = form("myapp/stripe")
        form.choose(serviceID: "openai")
        XCTAssertFalse(form.followsName)
        XCTAssertEqual(form.serviceID, "openai")
        XCTAssertEqual(form.hosts, "api.openai.com")
        XCTAssertEqual(form.envName, "OPENAI_API_KEY")
        XCTAssertEqual(form.name, "myapp/stripe", "a finished name is kept")

        form.name = "myapp/github"
        form.nameChanged()
        XCTAssertEqual(form.serviceID, "openai", "the person chose, the name no longer decides")
    }

    func testPickingAServiceCompletesANameThatWaitsForOne() {
        var form = AddRecordForm()
        form.name = "myapp/"
        form.nameChanged()
        form.choose(serviceID: "anthropic")
        XCTAssertEqual(form.name, "myapp/anthropic")
        XCTAssertEqual(form.auth.form, .header)
        XCTAssertEqual(form.auth.headerName, "x-api-key")
    }

    func testChoosingNoneOfTheseClearsWhatAServiceFilledIn() {
        var form = form("myapp/stripe")
        form.choose(serviceID: nil)

        XCTAssertNil(form.serviceID)
        XCTAssertEqual(form.hosts, "")
        XCTAssertEqual(form.auth.form, AuthSetting.Form.none)
        XCTAssertEqual(form.envName, "")
        XCTAssertFalse(form.followsName)
        form.nameChanged()
        XCTAssertNil(form.serviceID, "the name does not bring Stripe back")
    }

    func testChangingWhatAServiceFilledInIsNotOverwrittenByTheName() {
        var form = form("myapp/stripe")
        form.edit(\.hosts, to: "api.stripe.com")
        form.name = "myapp/stripe-test"
        form.nameChanged()

        XCTAssertEqual(form.hosts, "api.stripe.com")
        XCTAssertEqual(form.serviceID, "stripe")
    }

    func testAKindSuggestsTheFieldsItUsuallyHas() {
        var form = form("ops/web")
        form.choose(kind: .server)
        XCTAssertEqual(form.fields.map(\.name), ["host", "port", "user"])
        XCTAssertTrue(form.fields.allSatisfy(\.suggested))
        XCTAssertTrue(form.availableSources.contains(.none), "a server may have no secret of its own")

        form.fields[0].value = "203.0.113.7"
        form.choose(kind: .login)
        XCTAssertEqual(form.fields.map(\.name), ["host", "username", "url"], "a suggestion with a value is kept, empty ones go")
        XCTAssertFalse(form.availableSources.contains(.none))
    }

    func testChoosingNoSecretOnlyLastsWhileTheKindAllowsIt() {
        var form = form("ops/web", value: nil)
        form.choose(kind: .server)
        form.choose(source: .none)
        XCTAssertEqual(form.valueSource, .none)

        form.choose(kind: .apiKey)
        XCTAssertEqual(form.valueSource, .typed)
    }

    // MARK: What is refused

    func testANameIsNeeded() {
        XCTAssertEqual(problem(form("")), "give the record a name, such as myapp/stripe")
        XCTAssertEqual(problem(form("   ")), "give the record a name, such as myapp/stripe")
        XCTAssertNotNil(problem(form("my app/stripe key")), "a name cannot contain spaces")
        XCTAssertNotNil(problem(form("myapp//stripe")))
        XCTAssertNil(problem(form("myapp/stripe")))
        XCTAssertNil(problem(form("  MyApp/Stripe  ")), "case and surrounding space are forgiven, as the vault forgives them")
    }

    func testANameThatIsTakenIsRefusedBeforeAnythingIsSent() {
        let form = form("myapp/stripe")
        XCTAssertEqual(problem(form, existing: ["myapp/stripe"]), "a record named myapp/stripe already exists")
        XCTAssertEqual(problem(self.form("MyApp/Stripe"), existing: ["myapp/stripe"]), "a record named myapp/stripe already exists")
        XCTAssertNil(problem(form, existing: ["myapp/stripe-live", "other/stripe"]))
    }

    func testAValueIsNeeded() {
        XCTAssertEqual(problem(form("myapp/stripe", value: nil)), "enter the value, or choose another way to provide it")
        XCTAssertEqual(problem(form("myapp/stripe", value: "  \n ")), "enter the value, or choose another way to provide it")

        var withoutSecret = form("myapp/stripe", value: nil)
        withoutSecret.valueSource = .none
        XCTAssertEqual(problem(withoutSecret), "a record of this kind needs a secret")
    }

    func testHostsAndTheWayTheSecretIsSentAreBothOptional() throws {
        var noHosts = form("myapp/internal")
        noHosts.auth.form = .bearer
        XCTAssertNil(problem(noHosts))
        let noHostsDraft = try noHosts.submission(existing: []).draft
        XCTAssertEqual(noHostsDraft.hosts, [])
        XCTAssertEqual(noHostsDraft.auth, .bearer)

        var pathOnly = form("myapp/bot")
        pathOnly.auth.form = .pathPrefix
        pathOnly.auth.pathPrefix = "/bot"
        XCTAssertNil(problem(pathOnly))
        let pathOnlyDraft = try pathOnly.submission(existing: []).draft
        XCTAssertEqual(pathOnlyDraft.hosts, [])
        XCTAssertEqual(pathOnlyDraft.auth, AuthRecipe(pathPrefix: "/bot{secret}"))

        var noRecipe = form("myapp/internal")
        noRecipe.hosts = "api.internal.example"
        XCTAssertNil(problem(noRecipe))
        let noRecipeDraft = try noRecipe.submission(existing: []).draft
        XCTAssertEqual(noRecipeDraft.hosts, ["api.internal.example"])
        XCTAssertNil(noRecipeDraft.auth)

        var both = form("myapp/internal")
        both.hosts = "api.internal.example"
        both.auth.form = .bearer
        XCTAssertNil(problem(both))

        var neither = form("myapp/internal")
        neither.hosts = "  "
        XCTAssertNil(problem(neither), "a secret that is only handed to programs needs neither")

        // A catalog service where every customer has a host of their own
        // can also be added without naming a host yet.
        let supabase = form("myapp/supabase")
        XCTAssertEqual(supabase.hosts, "")
        XCTAssertNil(problem(supabase))
        XCTAssertTrue(supabase.hostsHint.contains("NAME.supabase.co"), supabase.hostsHint)
    }

    func testAKnownServiceCanOptOutOfSendingInRequests() throws {
        var form = form("myapp/stripe")
        form.auth.form = .none
        XCTAssertNil(problem(form))
        let draft = try form.submission(existing: []).draft
        XCTAssertEqual(draft.auth, AuthRecipe(), "an empty recipe tells the daemon not to fill in the catalog's recipe")
    }

    func testAServiceNamedByHandCannotBeOneTheCatalogKnows() {
        // The daemon would recognize the name and add that service's
        // recipe to a record the form showed without one.
        for typed in ["Stripe", "stripe", "STRIPE_SECRET_KEY", " Hugging Face "] {
            var form = form("myapp/payments")
            form.customService = typed
            XCTAssertTrue(
                problem(form)?.hasSuffix("is in the list of services. Pick it there, or give this one another name.") == true,
                "\(typed): \(problem(form) ?? "accepted")")
        }

        var form = form("myapp/payments")
        form.customService = "Our billing gateway"
        XCTAssertNil(problem(form))
    }

    func testWhatIsTypedIsChecked() {
        var badHost = form("myapp/stripe")
        badHost.hosts = "http://api.stripe.com"
        XCTAssertTrue(problem(badHost)?.contains("plain http is only allowed for localhost") == true, problem(badHost) ?? "")

        var broadHost = form("myapp/stripe")
        broadHost.hosts = "*.com"
        XCTAssertTrue(problem(broadHost)?.contains("too broad") == true, problem(broadHost) ?? "")

        var badVariable = form("myapp/stripe")
        badVariable.envName = "STRIPE KEY"
        XCTAssertEqual(problem(badVariable), "'STRIPE KEY' is not a valid environment variable name")

        var badHeader = form("myapp/internal")
        badHeader.hosts = "api.internal.example"
        badHeader.auth.form = .header
        badHeader.auth.headerName = "Host"
        XCTAssertEqual(problem(badHeader), "an auth recipe cannot set the 'Host' header")
    }

    func testListsPastedFromAWindowsFileAreSplitAtTheirLineEnds() throws {
        // A carriage return and a line feed together are one character,
        // equal to neither of the two.
        XCTAssertEqual(FormParsing.words("a.example.com\r\nb.example.com"), ["a.example.com", "b.example.com"])
        XCTAssertEqual(try FormParsing.hosts("a.example.com\r\nb.example.com\n"), ["a.example.com", "b.example.com"])
        XCTAssertEqual(FormParsing.tags("billing\r\nlive, eu"), ["billing", "live", "eu"])
        XCTAssertEqual(
            FormParsing.lines("deny DELETE\r\n\r\n  ask POST /v1/charges \r\n"), ["deny DELETE", "ask POST /v1/charges"])
        XCTAssertEqual(
            try FormParsing.rules("deny DELETE\r\nlimit * /** 120/min").map(\.summary),
            ["deny DELETE /**", "limit * /** 120/min"])
    }

    func testTheExamplesShownForRulesAreRulesTheVaultTakes() throws {
        for example in RuleForm.examples {
            XCTAssertNoThrow(try RuleForm(host: "*", text: example).rule(), example)
            XCTAssertTrue(RuleForm.help.contains(example), example)
        }
        for example in RuleForm.recordExamples {
            XCTAssertNoThrow(try FormParsing.rules(example), example)
            XCTAssertTrue(RuleForm.recordHelp.contains(example), example)
        }
        // A rate on a deny rule is the mistake the examples must not teach.
        XCTAssertThrowsError(try RuleForm(host: "*", text: "deny * /** 120/min").rule())
    }

    func testPlainFieldsAreChecked() {
        var missing = form("myapp/twilio")
        XCTAssertEqual(problem(missing), "Twilio needs a value for 'accountSid'")
        missing.fields[0].value = "AC" + String(repeating: "0", count: 8)
        XCTAssertNil(problem(missing))

        var unnamed = form("myapp/internal")
        unnamed.addField()
        unnamed.fields[0].value = "orphan"
        XCTAssertEqual(problem(unnamed), "a field with a value needs a name")

        var twice = form("myapp/internal")
        twice.fields = [PlainFieldDraft(name: "region", value: "eu"), PlainFieldDraft(name: "region", value: "us")]
        XCTAssertEqual(problem(twice), "there are two fields named 'region'")

        var shadow = form("myapp/internal")
        shadow.fields = [PlainFieldDraft(name: "key", value: "not the secret")]
        XCTAssertEqual(problem(shadow), "'key' is the name of the secret itself. Give the plain field another name.")

        var empty = form("myapp/internal")
        empty.addField()
        empty.fields = [PlainFieldDraft(name: "", value: ""), PlainFieldDraft(name: "region", value: " ")]
        XCTAssertNil(problem(empty), "fields left empty are simply not sent")
    }

    // MARK: Handing the value to programs

    /// The switch starts where the daemon would put it for `credvalet add`:
    /// off for a record that can be used in requests, on for one that
    /// can only be handed over. Once the person sets it, it stays.
    func testTheHandOverSwitchFollowsTheFormUntilThePersonSetsIt() throws {
        // A service the catalog knows: hosts and a recipe.
        var stripe = form("myapp/stripe")
        XCTAssertFalse(stripe.allowEnvironment)
        XCTAssertEqual(try stripe.submission(existing: []).draft.allowEnvironment, false)

        // Nothing says where the secret goes: handing it over is all there is.
        var plain = form("myapp/internal")
        XCTAssertTrue(plain.allowEnvironment)
        XCTAssertEqual(try plain.submission(existing: []).draft.allowEnvironment, true)
        // A host alone does not say how, a host and a recipe do.
        plain.edit(\.hosts, to: "api.internal.example")
        XCTAssertTrue(plain.allowEnvironment)
        plain.edit(\.auth, to: AuthSetting(AuthRecipe.bearer))
        XCTAssertFalse(plain.allowEnvironment)
        plain.edit(\.hosts, to: "  ")
        XCTAssertTrue(plain.allowEnvironment)

        // What the person chose is not taken back by the rest of the form.
        stripe.allowEnvironment = true
        stripe.edit(\.hosts, to: "api.stripe.com")
        XCTAssertTrue(stripe.allowEnvironment)
        XCTAssertEqual(try stripe.submission(existing: []).draft.allowEnvironment, true)
        plain.allowEnvironment = false
        XCTAssertFalse(plain.allowEnvironment)

        // A key that signs is not handed over.
        var key = form("keys/box")
        key.choose(source: .generateSSHKey)
        XCTAssertFalse(key.allowEnvironment)
    }

    // MARK: What is sent

    func testATypedValueIsSentWithEverythingTheFormShows() throws {
        var form = form("MyApp/Stripe", value: "  " + TestVault.madeUpSecret() + "\n")
        form.level = .strict
        form.allowEnvironment = false
        form.title = " Stripe, test mode "
        form.notes = "rotates every quarter\n"
        form.fields = [PlainFieldDraft(name: "account", value: " acct_demo ")]

        let submission = try form.submission(existing: [])
        let draft = submission.draft

        XCTAssertEqual(draft.ref.path, "myapp/stripe")
        XCTAssertEqual(draft.kind, .apiKey)
        XCTAssertEqual(draft.service, "stripe")
        XCTAssertEqual(draft.hosts, ["api.stripe.com", "files.stripe.com"])
        XCTAssertEqual(draft.auth, .bearer)
        XCTAssertEqual(draft.envName, "STRIPE_SECRET_KEY")
        XCTAssertEqual(draft.level, .strict)
        XCTAssertEqual(draft.allowEnvironment, false)
        XCTAssertEqual(draft.writeOnce, false)
        XCTAssertEqual(draft.title, "Stripe, test mode")
        XCTAssertEqual(draft.notes, "rotates every quarter")
        XCTAssertEqual(draft.fields, ["account": "acct_demo"])

        XCTAssertEqual(submission.secrets.count, 1)
        XCTAssertNil(submission.secrets[0].field, "the kind's own secret field")
        XCTAssertNil(submission.secrets[0].source)
        XCTAssertEqual(submission.secrets[0].value, Data(TestVault.madeUpSecret().utf8), "space around a pasted key is dropped")
    }

    func testHostsAreAlwaysSentSoTheDaemonNeverPicksThemUnseen() throws {
        // The person looked at `myapp/stripe`, chose "None of these" and
        // wants a secret that goes nowhere by itself.
        var form = form("myapp/stripe")
        form.choose(serviceID: nil)
        form.customService = "Stripe sandbox dashboard"

        let draft = try form.submission(existing: []).draft

        XCTAssertEqual(draft.hosts, [], "an empty list, not a missing one")
        XCTAssertNil(draft.auth)
        XCTAssertEqual(draft.service, "Stripe sandbox dashboard")
        XCTAssertNil(draft.envName)
        XCTAssertNil(draft.fields)
        XCTAssertNil(draft.title)
        XCTAssertNil(draft.notes)
    }

    func testTheClipboardIsReadByTheDaemonNotByTheForm() throws {
        var form = form("myapp/stripe", value: "typed before changing my mind")
        form.choose(source: .clipboard)
        XCTAssertEqual(form.value, "", "a typed value is dropped when another source is chosen")

        let submission = try form.submission(existing: [])

        XCTAssertEqual(submission.secrets.count, 1)
        XCTAssertEqual(submission.secrets[0].source, .clipboard)
        XCTAssertNil(submission.secrets[0].value, "the form never holds what is on the clipboard")
        XCTAssertEqual(submission.draft.hosts, ["api.stripe.com", "files.stripe.com"])
    }

    func testGeneratingAnSSHKeyAsksTheDaemonForOne() throws {
        var form = form("myapp/stripe", value: "leftover")
        form.choose(source: .generateSSHKey)

        XCTAssertEqual(form.kind, .sshKey)
        XCTAssertNil(form.serviceID, "an SSH key signs logins, it is not sent to Stripe")
        XCTAssertEqual(form.hosts, "")
        XCTAssertEqual(form.fields.map(\.name), [], "the key brings its public half and fingerprint itself")

        let submission = try form.submission(existing: [])
        XCTAssertEqual(submission.draft.kind, .sshKey)
        XCTAssertEqual(submission.draft.hosts, [])
        XCTAssertNil(submission.draft.auth)
        XCTAssertNil(submission.draft.service)
        XCTAssertNil(submission.draft.envName)
        XCTAssertEqual(submission.secrets.count, 1)
        XCTAssertEqual(submission.secrets[0].field, "privateKey")
        XCTAssertEqual(submission.secrets[0].source, .generateSSHKey)
        XCTAssertNil(submission.secrets[0].value)
    }

    func testAServerCanBeAddedWithoutASecret() throws {
        var form = form("ops/web", value: nil)
        form.choose(kind: .server)
        form.choose(source: .none)
        form.fields[0].value = "203.0.113.7"

        let submission = try form.submission(existing: [])
        XCTAssertEqual(submission.draft.kind, .server)
        XCTAssertEqual(submission.draft.fields, ["host": "203.0.113.7"])
        XCTAssertTrue(submission.secrets.isEmpty)
    }

    // MARK: Kinds that are never sent in a request

    func testAKindThatIsNeverSentHasNoHostsAndNoRecipe() throws {
        let stripe = try XCTUnwrap(ServiceCatalog.definition(id: "stripe"))
        // The name fills the form in for a Stripe API key. Then the person
        // says that the record is something else.
        for kind in [RecordKind.sshKey, .privateKey, .recoveryCodes, .server] {
            var form = form("myapp/stripe")
            XCTAssertTrue(form.isSentInRequests)
            form.choose(kind: kind)
            XCTAssertFalse(form.isSentInRequests, "\(kind)")

            let submission = try form.submission(existing: [])
            XCTAssertEqual(submission.draft.kind, kind)
            XCTAssertEqual(submission.draft.hosts, [], "\(kind): the form shows no hosts, so it sends none")
            XCTAssertNil(submission.draft.auth, "\(kind)")
            XCTAssertEqual(submission.draft.service, "stripe", "the service stays, as a name to group the record under")

            // Going back shows the hosts again, and sends them again.
            form.choose(kind: .apiKey)
            XCTAssertTrue(form.isSentInRequests)
            XCTAssertEqual(try form.submission(existing: []).draft.hosts, stripe.hosts)
        }
    }

    func testAServiceIsOnlyANameForARecordOfAnotherKind() throws {
        // The Stripe recipe is for a Stripe API key, not for the password
        // of the Stripe dashboard. The daemon adds nothing to such a
        // record, so the form does not insist on a recipe for it.
        var login = form("myapp/stripe")
        login.choose(kind: .login)
        login.edit(\.hosts, to: "")
        login.edit(\.auth, to: AuthSetting())
        let submission = try login.submission(existing: [])
        XCTAssertEqual(submission.draft.kind, .login)
        XCTAssertEqual(submission.draft.service, "stripe")
        XCTAssertEqual(submission.draft.hosts, [])
        XCTAssertNil(submission.draft.auth)

        // A token is an API key by another name. Choosing "not sent in
        // requests" sends an empty recipe so the daemon does not fill
        // Stripe's recipe back in behind the form's back.
        var token = form("myapp/stripe")
        token.choose(kind: .token)
        token.edit(\.auth, to: AuthSetting())
        let tokenSubmission = try token.submission(existing: [])
        XCTAssertEqual(tokenSubmission.draft.auth, AuthRecipe())
    }

    func testTheNoteForAKindThatIsNeverSentSaysWhatSavingDoes() {
        for kind in RecordKind.allCases where !kind.isSentInRequests {
            let plain = LevelInfo.neverSent(kind, hadDestination: false)
            XCTAssertTrue(plain.contains("never sent in a request"), "\(kind): \(plain)")
            XCTAssertFalse(plain.contains("Saving removes"), "\(kind)")
            XCTAssertTrue(LevelInfo.neverSent(kind, hadDestination: true).hasSuffix(
                "Saving removes the hosts and the way of sending that this record had."), "\(kind)")
        }
    }

    func testWriteOnceIsSentWhenChosen() throws {
        var form = form("myapp/stripe")
        form.writeOnce = true
        XCTAssertEqual(try form.submission(existing: []).draft.writeOnce, true)
    }

    // MARK: Against a daemon

    func testWhatTheFormSendsIsWhatTheVaultStores() async throws {
        let vault = try TestVault()
        defer { vault.stop() }
        let secret = TestVault.madeUpSecret("stored-through-the-form")

        var form = form("myapp/anthropic", value: secret)
        form.level = .strict
        let submission = try form.submission(existing: [])
        let record = try vault.settled { try await $0.add(submission.draft, secrets: submission.secrets) }

        XCTAssertEqual(record.ref.path, "myapp/anthropic")
        XCTAssertEqual(record.service, "anthropic")
        XCTAssertEqual(record.hosts, ["api.anthropic.com"])
        XCTAssertEqual(record.auth, .header("x-api-key"))
        XCTAssertEqual(record.envName, "ANTHROPIC_API_KEY")
        XCTAssertEqual(record.level, .strict)
        XCTAssertEqual(record.fields.filter(\.secret).map(\.name), ["key"])
        let stored = try await vault.owner.reveal(record.ref)
        XCTAssertEqual(String(decoding: stored, as: UTF8.self), secret)

        // The form now knows the name is taken.
        XCTAssertEqual(
            form.problem(existing: vault.owner.records().map(\.ref)), "a record named myapp/anthropic already exists")
    }

    func testARecordTheFormShowsWithoutHostsIsStoredWithoutHosts() throws {
        let vault = try TestVault()
        defer { vault.stop() }

        // `credvalet add myapp/stripe` would fill in Stripe's hosts. The form
        // said "None of these", and the vault must store what it said.
        var form = form("myapp/stripe")
        form.choose(serviceID: nil)
        let submission = try form.submission(existing: [])
        let record = try vault.settled { try await $0.add(submission.draft, secrets: submission.secrets) }

        XCTAssertEqual(record.hosts, [])
        XCTAssertNil(record.auth)
        XCTAssertNil(record.service)
        XCTAssertNil(record.envName)
        XCTAssertEqual(record.uses, ["run"])
    }

    func testPartialDestinationIsStoredWithoutEnablingHTTPOrProxy() throws {
        let vault = try TestVault()
        defer { vault.stop() }

        // Auth without hosts (such as a Telegram-style path prefix or a
        // per-customer-host service like Supabase).
        var authOnly = form("myapp/bot")
        authOnly.auth.form = .pathPrefix
        authOnly.auth.pathPrefix = "/bot"
        let authOnlySub = try authOnly.submission(existing: [])
        let authOnlyRecord = try vault.settled { try await $0.add(authOnlySub.draft, secrets: authOnlySub.secrets) }
        XCTAssertEqual(authOnlyRecord.hosts, [])
        XCTAssertEqual(authOnlyRecord.auth, AuthRecipe(pathPrefix: "/bot{secret}"))
        XCTAssertEqual(authOnlyRecord.uses, ["run"])

        // Hosts without auth.
        var hostsOnly = form("myapp/internal")
        hostsOnly.hosts = "api.internal.example"
        let hostsOnlySub = try hostsOnly.submission(existing: [])
        let hostsOnlyRecord = try vault.settled { try await $0.add(hostsOnlySub.draft, secrets: hostsOnlySub.secrets) }
        XCTAssertEqual(hostsOnlyRecord.hosts, ["api.internal.example"])
        XCTAssertNil(hostsOnlyRecord.auth)
        XCTAssertEqual(hostsOnlyRecord.uses, ["run"])

        // Known catalog service where the person opted out of "how it is sent":
        // the daemon must store no recipe rather than refilling Stripe's.
        var stripeNoAuth = form("myapp/stripe")
        stripeNoAuth.edit(\.hosts, to: "")
        stripeNoAuth.edit(\.auth, to: AuthSetting())
        let stripeSub = try stripeNoAuth.submission(existing: [])
        let stripeRecord = try vault.settled { try await $0.add(stripeSub.draft, secrets: stripeSub.secrets) }
        XCTAssertEqual(stripeRecord.service, "stripe")
        XCTAssertEqual(stripeRecord.hosts, [])
        XCTAssertNil(stripeRecord.auth)
        XCTAssertEqual(stripeRecord.uses, ["run"])
    }

    func testAKeyNamedAfterAServiceIsStoredAsAKeyAndNothingElse() throws {
        let vault = try TestVault()
        defer { vault.stop() }

        // `myapp/stripe` fills the form in for an API key. As recovery
        // codes the record must reach the vault without Stripe's hosts:
        // the vault refuses a record of this kind that has any.
        var form = form("myapp/stripe")
        form.choose(kind: .recoveryCodes)
        let submission = try form.submission(existing: [])
        let record = try vault.settled { try await $0.add(submission.draft, secrets: submission.secrets) }

        XCTAssertEqual(record.kind, .recoveryCodes)
        XCTAssertEqual(record.service, "stripe")
        XCTAssertEqual(record.hosts, [])
        XCTAssertNil(record.auth)
        XCTAssertFalse(record.uses.contains("http"))
        XCTAssertFalse(record.uses.contains("proxy"))
    }

    func testARequiredFieldReachesTheVault() throws {
        let vault = try TestVault()
        defer { vault.stop() }

        var form = form("myapp/twilio")
        form.fields[0].value = "AC" + String(repeating: "1", count: 8)
        let submission = try form.submission(existing: [])
        let record = try vault.settled { try await $0.add(submission.draft, secrets: submission.secrets) }

        XCTAssertEqual(record.kind, .token)
        XCTAssertEqual(record.fields.first { $0.name == "accountSid" }?.value, "AC11111111")
        XCTAssertEqual(record.auth, ServiceCatalog.definition(id: "twilio")?.auth)
        XCTAssertEqual(record.envName, "TWILIO_AUTH_TOKEN")
    }

    func testAskingForAnSSHKeyEitherMakesOneOrSaysWhyNot() throws {
        let vault = try TestVault()
        defer { vault.stop() }

        var form = form("ops/deploy-key", value: nil)
        form.choose(source: .generateSSHKey)
        let submission = try form.submission(existing: [])

        do {
            let record = try vault.settled { try await $0.add(submission.draft, secrets: submission.secrets) }
            // A build with key generation: the key is there, with the
            // parts of it that are not secret.
            XCTAssertEqual(record.kind, .sshKey)
            XCTAssertEqual(record.fields.filter(\.secret).map(\.name), ["privateKey"])
            XCTAssertNotNil(record.fields.first { $0.name == "publicKey" }?.value)
            XCTAssertNotNil(record.fields.first { $0.name == "fingerprint" }?.value)
        } catch let error as CredValetError {
            // A build without it: the daemon says so, the app shows that,
            // and nothing half-made is left behind.
            XCTAssertEqual(error.code, .unavailable, error.message)
            XCTAssertFalse(error.message.isEmpty)
            XCTAssertTrue(vault.owner.records().isEmpty)
        }
    }

    // MARK: A value that could be guessed

    func testAShortValueThatWillBeSentInRequestsGetsANote() {
        // "myapp/stripe" fills in Stripe's hosts: the key goes out in requests.
        var form = form("myapp/stripe", value: "hunter2")
        XCTAssertEqual(form.guessableNote, GuessableValue.note)
        // The note is advice. The form is as ready to be saved as before.
        XCTAssertNil(problem(form))

        form.value = TestVault.madeUpSecret()
        XCTAssertNil(form.guessableNote)

        form.value = ""
        XCTAssertNil(form.guessableNote, "nothing typed yet is nothing to remark on")
    }

    func testAValueThatIsNotSentAnywhereGetsNoNote() {
        // No hosts: the value is only handed to programs, which hold it.
        var form = form("myapp/thing", value: "hunter2")
        XCTAssertEqual(form.hosts, "")
        XCTAssertNil(form.guessableNote)

        form.edit(\.hosts, to: "api.example.com")
        XCTAssertEqual(form.guessableNote, GuessableValue.note)

        // A kind that is never sent in a request, whatever the hosts field holds.
        form.choose(kind: .recoveryCodes)
        XCTAssertNil(form.guessableNote)
    }

    func testAValueTheFormNeverSeesGetsNoNote() {
        var form = form("myapp/stripe", value: "hunter2")
        form.choose(source: .clipboard)
        XCTAssertNil(form.guessableNote)
    }

    func testReplacingAValueSaysTheSame() throws {
        let sent = RecordInfo(Record(
            ref: try Ref("myapp/stripe"), kind: .apiKey, hosts: [try HostPattern("api.stripe.com")]))
        XCTAssertEqual(GuessableNote.text(typed: "hunter2", replacingIn: sent), GuessableValue.note)
        XCTAssertEqual(GuessableNote.text(typed: " hunter2 \n", replacingIn: sent), GuessableValue.note)
        XCTAssertNil(GuessableNote.text(typed: TestVault.madeUpSecret(), replacingIn: sent))
        XCTAssertNil(GuessableNote.text(typed: "", replacingIn: sent))

        let kept = RecordInfo(Record(ref: try Ref("myapp/thing"), kind: .apiKey))
        XCTAssertNil(GuessableNote.text(typed: "hunter2", replacingIn: kept))
    }

    func testAValueTypedAtARequestersPromptIsLookedAtInThePanel() throws {
        let requester = Requester(label: "claude-code", isAgent: true, processID: 7, rootProcessID: 7)
        let sent = SecretPrompt(
            requester: requester, ref: try Ref("myapp/stripe"), field: "key",
            details: ["its secret may be sent to: api.stripe.com"], sentInRequests: true)
        XCTAssertEqual(GuessableNote.text(typed: "hunter2", for: sent), GuessableValue.note)
        XCTAssertNil(GuessableNote.text(typed: TestVault.madeUpSecret(), for: sent))
        XCTAssertNil(GuessableNote.text(typed: "", for: sent))

        let kept = SecretPrompt(requester: requester, ref: try Ref("myapp/thing"), field: "key", details: [])
        XCTAssertNil(GuessableNote.text(typed: "hunter2", for: kept))
    }
}
