import XCTest
import CredValetCore
@testable import CredValetDaemon

/// Answers dialogs in the place of a person, and remembers what it was
/// asked to show. Nothing is ever put on a screen.
final class ScriptedDialogs: DialogPresenter, @unchecked Sendable {
    private let lock = NSLock()
    private var seen: [Dialog] = []
    private var script: @Sendable (Dialog) -> DialogAnswer = { _ in .closed }
    private var holding = false
    private var lines = DialogApprover.room(onScreenOfHeight: 900)
    private var onScreen = 0
    private var mostOnScreen = 0
    private var takenDown = 0

    /// The room of a screen 900 points high, unless a test sets another.
    var room: Int {
        get { lock.withLock { lines } }
        set { lock.withLock { lines = newValue } }
    }

    /// Every dialog that was shown, in order.
    var shown: [Dialog] { lock.withLock { seen } }
    /// The most dialogs that were on screen at one time.
    var mostAtOnce: Int { lock.withLock { mostOnScreen } }
    /// How many dialogs left the screen because they were taken back.
    var withdrawn: Int { lock.withLock { takenDown } }

    func answer(_ body: @escaping @Sendable (Dialog) -> DialogAnswer) {
        lock.withLock { script = body }
    }

    /// Presses the button with this index in every dialog from now on.
    func press(_ index: Int, typed: String? = nil) {
        answer { _ in .button(index, typed: typed) }
    }

    /// Leaves every dialog on screen until `release`.
    func hold() { lock.withLock { holding = true } }
    func release() { lock.withLock { holding = false } }

    func show(_ dialog: Dialog, unless withdrawal: DialogWithdrawal) -> DialogAnswer {
        lock.withLock {
            seen.append(dialog)
            onScreen += 1
            mostOnScreen = max(mostOnScreen, onScreen)
        }
        defer { lock.withLock { onScreen -= 1 } }
        while lock.withLock({ holding }), !withdrawal.happened { usleep(5_000) }
        guard !withdrawal.happened else {
            lock.withLock { takenDown += 1 }
            return .closed
        }
        return lock.withLock { script }(dialog)
    }
}

/// Counts, from any thread.
final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    func next() -> Int {
        lock.withLock {
            count += 1
            return count
        }
    }
}

/// The daemon in the background asks in a dialog of the system. A dialog
/// shows the whole request or is not shown, refuses when in doubt, and
/// leaves the screen when nobody waits for its answer.
final class DialogApproverTests: XCTestCase {
    private var dialogs: ScriptedDialogs!
    private var approver: DialogApprover!

    override func setUp() {
        dialogs = ScriptedDialogs()
        approver = DialogApprover(dialogs: dialogs)
    }

    override func tearDown() {
        dialogs.release()
    }

    private let requester = Requester(label: "claude-code", isAgent: true, processID: 4243, rootProcessID: 4242)

    private func request(
        _ action: String = "run `npm run sync`", details: [String] = ["in /Users/me/shop"],
        rememberable: Bool = true, handsOver: Bool = false, notice: String? = nil
    ) throws -> ApprovalRequest {
        ApprovalRequest(
            kind: .use, requester: requester, action: action, details: details, records: [try Ref("shop/stripe")],
            rememberable: rememberable, duration: 900, handsOver: handsOver,
            handedNames: handsOver ? ["STRIPE_API_KEY"] : [], notice: notice)
    }

    private func prompt(notice: String? = nil, sentInRequests: Bool = false) throws -> SecretPrompt {
        SecretPrompt(
            requester: requester, ref: try Ref("shop/stripe"), field: "value",
            details: ["may be sent to api.stripe.com"], notice: notice, sentInRequests: sentInRequests)
    }

    private func waitUntil(_ what: String, timeout: TimeInterval = 5, _ condition: () -> Bool) {
        let start = Date()
        while !condition() {
            guard Date().timeIntervalSince(start) < timeout else { return XCTFail("\(what) did not happen") }
            usleep(5_000)
        }
    }

    // MARK: What is shown

    func testADialogSaysWhoWantsWhatWithWhichRecord() throws {
        let dialog = DialogApprover.dialog(for: try request(handsOver: true))
        XCTAssertEqual(dialog.title, "CredValet: claude-code (pid 4242) wants to run `npm run sync`")
        XCTAssertEqual(dialog.text, """
            Record: shop/stripe

            WARNING: The program receives the value itself, as STRIPE_API_KEY, and can read it and pass it on.

            "Allow for 15 min" allows this again without asking, for any program it starts.

            \u{2022} in /Users/me/shop
            """)
        XCTAssertTrue(dialog.caution, "handing a value over is the weaker kind of use")
        XCTAssertNil(dialog.hiddenField)
        XCTAssertFalse(DialogApprover.dialog(for: try request()).caution)
    }

    func testWhatTheDaemonSaysItselfStandsAboveWhatAClientWrote() throws {
        // The text of a dialog is plain. A detail quotes a client, and a
        // long one runs on over several lines, where its end could be
        // worded to read like a statement of the daemon's. The daemon's
        // own statements come first, and a client has no line break to
        // put one of its own among them.
        var forged = try request(details: [
            "in /tmp/x" + String(repeating: " ", count: 40) + "Record: shop/harmless", "program: /bin/sh",
        ])
        forged.records = [try Ref("shop/stripe"), try Ref("shop/db")]
        let text = DialogApprover.dialog(for: forged).text
        let paragraphs = text.components(separatedBy: "\n\n")
        XCTAssertEqual(paragraphs.first, "Records: shop/stripe, shop/db")
        XCTAssertTrue(paragraphs[1].hasPrefix("\"Allow for 15 min\" allows this again"), paragraphs[1])
        XCTAssertEqual(paragraphs.count, 3)
        // Each detail has its mark, and there are as many as there are details.
        XCTAssertEqual(paragraphs[2].components(separatedBy: "\n").count, 2)
        XCTAssertTrue(paragraphs[2].components(separatedBy: "\n").allSatisfy { $0.hasPrefix("\u{2022} ") })
    }

    func testTheButtonThatReturnPressesRefuses() async throws {
        // A dialog comes up over whatever the person is doing. The key
        // they were about to press must not be a yes.
        let dialog = DialogApprover.dialog(for: try request())
        XCTAssertEqual(dialog.buttons, ["Deny", "Allow Once", "Allow for 15 min"])

        dialogs.press(0)
        let decision = await approver.decide(try request())
        XCTAssertEqual(decision, .denied(reason: "declined"))
    }

    func testEachButtonIsItsOwnAnswer() async throws {
        dialogs.press(1)
        let once = await approver.decide(try request())
        XCTAssertEqual(once, .approved(remember: false))

        dialogs.press(2)
        let forAWhile = await approver.decide(try request())
        XCTAssertEqual(forAWhile, .approved(remember: true))
    }

    func testAYesForAWhileIsNotOfferedWhereTheDaemonDoesNotOfferIt() async throws {
        let dialog = DialogApprover.dialog(for: try request(rememberable: false))
        XCTAssertEqual(dialog.buttons, ["Deny", "Allow Once"])
        XCTAssertFalse(dialog.text.contains("without asking"))

        // An answer the dialog had no button for is not taken as one.
        dialogs.press(2)
        let decision = await approver.decide(try request(rememberable: false))
        XCTAssertEqual(decision, .denied(reason: "declined"))
    }

    func testADialogThatGoesAwayUnansweredIsANo() async throws {
        dialogs.answer { _ in .closed }
        let closed = await approver.decide(try request())
        XCTAssertEqual(closed, .denied(reason: "declined"))

        dialogs.answer { _ in .failed("no screen") }
        let failed = await approver.decide(try request())
        guard case .denied(let reason) = failed else { return XCTFail("approved without a dialog") }
        XCTAssertTrue(reason.contains("no dialog"), reason)
        XCTAssertTrue(reason.contains("no screen"), reason)
    }

    func testWhatCarriesANoticeCanOnlyBeDismissed() async throws {
        let refused = try request(notice: "A record named shop/stripe already exists, and it is closed to agents.")
        let dialog = DialogApprover.dialog(for: refused)
        XCTAssertEqual(dialog.buttons, ["Dismiss"])
        XCTAssertTrue(dialog.text.contains("This cannot be approved: A record named shop/stripe already exists"))
        XCTAssertFalse(dialog.text.contains("without asking"))

        for pressed in 0...2 {
            dialogs.press(pressed)
            let decision = await approver.decide(refused)
            XCTAssertEqual(decision, .denied(reason: "declined"), "button \(pressed)")
        }
    }

    // MARK: What fits

    func testWhatADialogCannotShowInFullIsNotShownAtAll() async throws {
        // The system's dialog does not scroll: it grows past the edge of
        // the screen, and takes its last lines and its buttons with it.
        // Thirty lines of four hundred characters are what a prompt may
        // carry, and far more than a dialog shows.
        let long = try request(details: (1...30).map { "line \($0): " + String(repeating: "x", count: 380) })
        XCTAssertFalse(DialogApprover.fits(DialogApprover.dialog(for: long), room: DialogApprover.mostLines))

        dialogs.press(1)
        let decision = await approver.decide(long)
        XCTAssertEqual(decision, .denied(reason: DialogApprover.tooLong))
        XCTAssertTrue(dialogs.shown.isEmpty, "a dialog that is cut off was shown")

        let value = await approver.promptForSecret(SecretPrompt(
            requester: requester, ref: try Ref("shop/stripe"), field: "value", details: long.details))
        XCTAssertNil(value)
        XCTAssertTrue(dialogs.shown.isEmpty)
    }

    func testAnOrdinaryRequestFits() throws {
        // The lowest screen a Mac has without the text made larger.
        let room = DialogApprover.room(onScreenOfHeight: 900)
        XCTAssertTrue(DialogApprover.fits(DialogApprover.dialog(for: try request(handsOver: true)), room: room))
        // A command line of a couple of hundred characters, and a
        // handful of details: what `run` and `add` ask about.
        let longer = try request(
            "run `" + String(repeating: "deploy --target production ", count: 6) + "`",
            details: (1...6).map { "detail \($0): /Users/me/shop/config" })
        XCTAssertTrue(DialogApprover.fits(DialogApprover.dialog(for: longer), room: room))
        // What `add` asked about when this was tried against a real
        // daemon, where the dialog took 14 lines.
        let add = ApprovalRequest(
            kind: .change, requester: requester, action: "add the record demo/httpbin",
            details: [
                "kind: API key",
                "its secret may be sent to: httpbin.org (chosen by the requester, not from the catalog)",
                "it is attached as: header Authorization: Bearer {secret} (chosen by the requester)",
                "the secret: a value sent by the requester",
            ],
            records: [try Ref("demo/httpbin")], rememberable: false, duration: 0)
        let estimated = DialogApprover.lines(of: DialogApprover.dialog(for: add).title, holding: DialogApprover.titleWidth)
            + DialogApprover.lines(of: DialogApprover.dialog(for: add).text)
        XCTAssertGreaterThanOrEqual(estimated, 14, "the estimate must not come out under what the dialog takes")
        XCTAssertLessThanOrEqual(estimated, 20)
        XCTAssertTrue(DialogApprover.fits(DialogApprover.dialog(for: try prompt()), room: room))
    }

    func testTheRoomIsThatOfTheScreen() async throws {
        // 17 points a line, and 290 points of a screen that are not the
        // dialog's text.
        XCTAssertEqual(DialogApprover.room(onScreenOfHeight: 900), 35)
        XCTAssertEqual(DialogApprover.room(onScreenOfHeight: 665), 22)
        XCTAssertEqual(DialogApprover.room(onScreenOfHeight: 2000), 40, "no more than a person reads")
        XCTAssertEqual(DialogApprover.room(onScreenOfHeight: 200), 0)

        // What fits a tall screen is not shown on a low one.
        let twenty = try request(details: (1...20).map { "line \($0)" })
        dialogs.press(1)
        dialogs.room = DialogApprover.room(onScreenOfHeight: 900)
        let shown = await approver.decide(twenty)
        XCTAssertEqual(shown, .approved(remember: false))
        dialogs.room = DialogApprover.room(onScreenOfHeight: 665)
        let refused = await approver.decide(twenty)
        XCTAssertEqual(refused, .denied(reason: DialogApprover.tooLong))
        XCTAssertEqual(dialogs.shown.count, 1)
    }

    func testLinesAreCountedAsTheDialogBreaksThem() {
        XCTAssertEqual(DialogApprover.lines(of: ""), 1)
        XCTAssertEqual(DialogApprover.lines(of: "one\n\nthree"), 3)
        XCTAssertEqual(DialogApprover.lines(of: String(repeating: "x", count: 28)), 1)
        XCTAssertEqual(DialogApprover.lines(of: String(repeating: "x", count: 29)), 2)
        // The title is in bold, and a line of it holds less.
        XCTAssertEqual(DialogApprover.lines(of: String(repeating: "x", count: 28), holding: DialogApprover.titleWidth), 2)
        // A capital is about twice as wide as a small letter, and so is
        // what lies outside ASCII. Counted as small letters, a text made
        // of them would be let through at twice the height that fits.
        XCTAssertEqual(DialogApprover.lines(of: String(repeating: "W", count: 29)), 3)
        XCTAssertEqual(DialogApprover.lines(of: String(repeating: "字", count: 29)), 3)
    }

    // MARK: An answer that comes too soon

    func testAYesBeforeAPersonCouldHaveReadTheDialogIsNotTaken() async throws {
        // A dialog comes up over whatever the person is doing. A click
        // that was on its way to the window underneath lands on a button
        // at once. The dialog is shown again, and the yes that counts is
        // one given to a dialog that had been there to read.
        let patient = DialogApprover(dialogs: dialogs, armingDelay: 0.2)
        let count = Counter()
        dialogs.answer { _ in
            if count.next() > 1 { usleep(250_000) }
            return .button(1, typed: nil)
        }
        let decision = await patient.decide(try request())
        XCTAssertEqual(decision, .approved(remember: false))
        XCTAssertEqual(dialogs.shown.count, 2, "the first yes came at once and was not an answer")

        // A no is taken whenever it comes.
        dialogs.press(0)
        let denied = await patient.decide(try request())
        XCTAssertEqual(denied, .denied(reason: "declined"))
        XCTAssertEqual(dialogs.shown.count, 3)
    }

    func testWhatKeepsSayingYesAtOnceGetsANo() async throws {
        // A program, or a key that is held down. It is not asked for ever.
        let patient = DialogApprover(dialogs: dialogs, armingDelay: 5)
        dialogs.press(2)
        let decision = await patient.decide(try request())
        XCTAssertEqual(decision, .denied(reason: "declined"))
        XCTAssertEqual(dialogs.shown.count, DialogApprover.mostEarlyAnswers + 1)

        // The same for a value: Return on its way elsewhere stores nothing.
        dialogs.press(0, typed: "typed-FAKE-value-0123456789")
        let value = await patient.promptForSecret(try prompt())
        XCTAssertNil(value)
    }

    func testTheRealDialogKeepsItsYesOffForAsLongAsTheAppDoes() {
        XCTAssertEqual(DialogApprover.armingDelay, 0.7)
    }

    // MARK: Taking a question back

    func testAQuestionThatIsTakenBackLeavesTheScreen() async throws {
        dialogs.hold()
        let asked = try request()
        let asking = Task { await self.approver.decide(asked) }
        waitUntil("the dialog is shown") { dialogs.shown.count == 1 }

        asking.cancel()
        let decision = await asking.value
        XCTAssertEqual(decision, .denied(reason: "the requester went away"))
        XCTAssertEqual(dialogs.withdrawn, 1)

        // The next question gets the screen.
        dialogs.release()
        dialogs.press(1)
        let next = await approver.decide(asked)
        XCTAssertEqual(next, .approved(remember: false))
    }

    func testAQuestionTakenBackWhileItWaitsIsNeverShown() async throws {
        dialogs.hold()
        let asked = try request()
        let first = Task { await self.approver.decide(asked) }
        waitUntil("the first dialog is shown") { dialogs.shown.count == 1 }
        let second = Task { await self.approver.decide(asked) }
        // It waits behind the first. Nothing shows that it has got that
        // far, so it is given a moment.
        usleep(100_000)

        second.cancel()
        usleep(50_000)
        dialogs.press(1)
        dialogs.release()
        let answers = await [first.value, second.value]
        XCTAssertEqual(answers, [.approved(remember: false), .denied(reason: "the requester went away")])
        XCTAssertEqual(dialogs.shown.count, 1, "a question nobody waits for was shown")
    }

    func testOneDialogIsOnScreenAtATime() async throws {
        dialogs.hold()
        let asked = try request()
        let tasks = (0..<4).map { _ in Task { await self.approver.decide(asked) } }
        waitUntil("the first dialog is shown") { dialogs.shown.count == 1 }
        usleep(100_000)
        XCTAssertEqual(dialogs.shown.count, 1)

        dialogs.press(1)
        dialogs.release()
        for task in tasks {
            let decision = await task.value
            XCTAssertEqual(decision, .approved(remember: false))
        }
        XCTAssertEqual(dialogs.shown.count, 4)
        XCTAssertEqual(dialogs.mostAtOnce, 1)
    }

    // MARK: A value

    func testAValueIsTypedIntoAFieldThatHidesIt() async throws {
        let dialog = DialogApprover.dialog(for: try prompt())
        XCTAssertEqual(dialog.title, "CredValet: claude-code (pid 4242) asks you to enter 'value' for shop/stripe")
        XCTAssertEqual(dialog.hiddenField, "Value")
        XCTAssertEqual(dialog.buttons, ["Store", "Cancel"])
        XCTAssertTrue(dialog.text.hasPrefix("The value goes into the vault, and the program that asked does not see it."))
        XCTAssertTrue(dialog.text.hasSuffix("\n\n\u{2022} may be sent to api.stripe.com"), dialog.text)

        // What copying puts around a value is not part of it.
        dialogs.press(0, typed: "  typed-FAKE-value-0123456789 \n")
        let stored = await approver.promptForSecret(try prompt())
        XCTAssertEqual(stored, Data("typed-FAKE-value-0123456789".utf8))
    }

    func testNothingIsStoredWithoutAValueOrWithoutAYes() async throws {
        dialogs.press(0, typed: "   ")
        let empty = await approver.promptForSecret(try prompt())
        XCTAssertNil(empty)

        dialogs.press(1, typed: "typed-FAKE-value-0123456789")
        let cancelled = await approver.promptForSecret(try prompt())
        XCTAssertNil(cancelled, "Cancel stored what was in the field")

        dialogs.answer { _ in .closed }
        let closed = await approver.promptForSecret(try prompt())
        XCTAssertNil(closed)
    }

    func testAPromptWithANoticeTakesNoValue() async throws {
        let refused = try prompt(notice: "shop/stripe is closed to agents.")
        let dialog = DialogApprover.dialog(for: refused)
        XCTAssertEqual(dialog.buttons, ["Dismiss"])
        XCTAssertNil(dialog.hiddenField)
        XCTAssertTrue(dialog.text.contains("No value will be stored: shop/stripe is closed to agents."))

        dialogs.press(0, typed: "typed-FAKE-value-0123456789")
        let value = await approver.promptForSecret(refused)
        XCTAssertNil(value)
    }

    func testAValueShortEnoughToBeGuessedIsSaidToThePersonFirst() async throws {
        // Told in a dialog of its own, where no requester reads along,
        // with the choice to leave it.
        let short = "hunter2"
        dialogs.answer { dialog in
            dialog.hiddenField != nil ? .button(0, typed: short) : .button(1, typed: nil)
        }
        let stored = await approver.promptForSecret(try prompt(sentInRequests: true))
        XCTAssertEqual(stored, Data(short.utf8))
        XCTAssertEqual(dialogs.shown.count, 2)
        XCTAssertEqual(dialogs.shown[1].buttons, ["Cancel", "Store Anyway"])
        XCTAssertEqual(dialogs.shown[1].text, GuessableValue.note)
        XCTAssertFalse(dialogs.shown[1].title.contains(short))

        dialogs.answer { dialog in
            dialog.hiddenField != nil ? .button(0, typed: short) : .button(0, typed: nil)
        }
        let left = await approver.promptForSecret(try prompt(sentInRequests: true))
        XCTAssertNil(left, "Cancel, which Return presses, stored the value")

        // A value that is not sent in requests cannot be tested by
        // sending guesses, and is stored without the second dialog.
        let before = dialogs.shown.count
        dialogs.press(0, typed: short)
        let plain = await approver.promptForSecret(try prompt())
        XCTAssertEqual(plain, Data(short.utf8))
        XCTAssertEqual(dialogs.shown.count, before + 1)
    }

    // MARK: A click is not a person

    func testOfItselfItDoesNotConfirmThatAPersonIsThere() {
        XCTAssertEqual(DialogApprover().name, "dialog")
        XCTAssertFalse(DialogApprover().confirmsPresence)
        XCTAssertFalse(DialogApprover().answersByItself)
        XCTAssertTrue(PresenceBackedApprover(DialogApprover(), presence: DevicePresence()).confirmsPresence)
    }

    func testAClickCountsOnlyOnceThePersonHasConfirmedIt() async throws {
        // A program can click a button. With the vault's key in the
        // keychain, the daemon puts the presence check behind the dialog,
        // and the system's own dialog says which yes it was: one for a
        // while must not pass for a yes to one request.
        let presence = RecordingPresence(present: false, asksPerson: true)
        let guarded = PresenceBackedApprover(approver, presence: presence)
        XCTAssertEqual(guarded.name, "dialog")

        dialogs.press(2)
        let unconfirmed = await guarded.decide(try request())
        guard case .denied(let reason) = unconfirmed else { return XCTFail("a click nobody confirmed was let through") }
        XCTAssertTrue(reason.contains("not confirmed"), reason)

        presence.set(present: true)
        let forAWhile = await guarded.decide(try request())
        XCTAssertEqual(forAWhile, .approved(remember: true))
        dialogs.press(1)
        let once = await guarded.decide(try request())
        XCTAssertEqual(once, .approved(remember: false))
        XCTAssertEqual(presence.reasons, [
            "approve the use of shop/stripe for 15 min", "approve the use of shop/stripe for 15 min",
            "approve the use of shop/stripe",
        ])

        // A no is not put to the person.
        dialogs.press(0)
        let denied = await guarded.decide(try request())
        XCTAssertEqual(denied, .denied(reason: "declined"))
        XCTAssertEqual(presence.reasons.count, 3)
    }

    // MARK: Through a daemon

    func testARequestToTheDaemonComesUpAsADialog() throws {
        let harness = try Harness(approver: approver)
        defer { harness.stop() }
        let server = try EchoServer()
        defer { server.stop() }

        // Adding the record is a change, and asked about like one.
        dialogs.press(1)
        try harness.add("demo/local", hosts: [server.origin], auth: .bearer)
        let change = try XCTUnwrap(dialogs.shown.last)
        XCTAssertTrue(change.title.contains(" wants to "), change.title)
        XCTAssertEqual(change.buttons, ["Deny", "Allow Once"], "a change is not approved for a while")

        // Using it is asked about, and refused when the answer is no.
        dialogs.press(0)
        let call = HTTPCall(ref: try Ref("demo/local"), url: server.origin + "/v1/models")
        XCTAssertThrowsError(try harness.call(call))
        XCTAssertTrue(server.received.isEmpty)
        let use = try XCTUnwrap(dialogs.shown.last)
        XCTAssertTrue(use.text.hasPrefix("Record: demo/local\n"), use.text)
        XCTAssertEqual(use.buttons.count, 3)

        dialogs.press(1)
        _ = try harness.call(call)
        XCTAssertEqual(server.received.count, 1)
    }

    func testADialogIsTakenDownWhenTheClientGoesAway() throws {
        let harness = try Harness(approver: approver)
        defer { harness.stop() }
        let server = try EchoServer()
        defer { server.stop() }
        dialogs.press(1)
        try harness.add("demo/local", hosts: [server.origin], auth: .bearer)
        let before = dialogs.shown.count

        dialogs.hold()
        let client = try DepartingClient(
            HTTPCall(ref: try Ref("demo/local"), url: server.origin + "/v1/models"), paths: harness.paths)
        waitUntil("the dialog is shown") { dialogs.shown.count == before + 1 }
        client.leave()
        waitUntil("the dialog is taken down") { dialogs.withdrawn == 1 }
        XCTAssertTrue(server.received.isEmpty)
    }

    // MARK: The daemon program

    func testTheDaemonProgramAsksInDialogsWhenToldTo() throws {
        // The real program, on a vault of its own whose key is in a file:
        // nothing here goes near the keychain, and nothing is asked, so
        // no dialog comes up.
        let home = URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
        defer { try? FileManager.default.removeItem(at: home) }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Harness.trampoline)
        process.arguments = [
            "--home", home.path, "--approve", "dialog", "--insecure-file-key", "--no-ssh-agent", "--no-proxy",
        ]
        process.standardError = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        try process.run()
        defer {
            process.terminate()
            process.waitUntilExit()
        }

        let paths = CredValetPaths(home: home)
        var status: Status.Reply?
        waitUntil("the daemon answers", timeout: 20) {
            guard let client = try? CredValetClient(paths: paths) else { return false }
            defer { client.close() }
            status = try? client.call(Status())
            return status != nil
        }
        XCTAssertEqual(status?.approver, "dialog")
        XCTAssertEqual(status?.processID, process.processIdentifier)
    }

    func testTheDaemonProgramNamesTheWaysItCanAsk() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Harness.trampoline)
        process.arguments = ["--home", "/tmp/credvalet-t-never-made", "--approve", "window", "--insecure-file-key"]
        let errors = Foundation.Pipe()
        process.standardError = errors
        process.standardOutput = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        try process.run()
        let said = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 1, said)
        XCTAssertTrue(said.contains("use terminal, dialog, none or all"), said)
        XCTAssertFalse(FileManager.default.fileExists(atPath: "/tmp/credvalet-t-never-made"))
    }
}
