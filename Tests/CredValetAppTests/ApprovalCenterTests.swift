import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// The rules of answering a request, without a window: the order, the
/// count, what happens when nobody answers, that an answer counts for the
/// request it was given for and no other, and above all that a click
/// alone approves nothing and stores nothing.
@MainActor
final class ApprovalCenterTests: XCTestCase {
    /// Asks the center and keeps the answer once it is there.
    private func ask(_ center: ApprovalCenter, _ request: ApprovalRequest) -> Box<ApprovalDecision> {
        let answer = Box<ApprovalDecision>()
        Task { answer.set(await center.decide(request)) }
        return answer
    }

    private func current(_ center: ApprovalCenter) -> ApprovalRequest? {
        guard case .decision(let request) = center.current?.content else { return nil }
        return request
    }

    /// Long enough for anything that was going to happen to have happened.
    private func settle() async {
        try? await Task.sleep(for: .milliseconds(60))
    }

    /// Waits for the answer and compares it. An answer is given in one
    /// turn of the main actor and reaches whoever waits for it in a later
    /// one, as it does in the app.
    private func assertAnswer<Value: Equatable & Sendable>(
        _ answer: Box<Value>, _ expected: Value, _ message: String = "", file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        await eventually("the request is answered", file: file, line: line) { answer.value != nil }
        XCTAssertEqual(answer.value, expected, message, file: file, line: line)
    }

    /// Asserts that no answer has been given, after leaving time for one.
    private func assertUnanswered<Value>(
        _ answer: Box<Value>, _ message: String = "", file: StaticString = #filePath, line: UInt = #line
    ) async {
        await settle()
        XCTAssertNil(answer.value, message, file: file, line: line)
    }

    // MARK: The order and the count

    func testRequestsAreShownOneAtATimeInTheOrderTheyArrived() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        XCTAssertNil(center.current)

        let first = ask(center, makeRequest("first"))
        await eventually("the first request is shown") { center.current != nil }
        let second = ask(center, makeRequest("second"))
        await eventually("the second request waits") { center.waitingCount == 1 }
        let third = ask(center, makeRequest("third"))
        await eventually("the third request waits") { center.waitingCount == 2 }

        XCTAssertEqual(current(center)?.action, "first")
        XCTAssertEqual(center.waiting.count, 2)
        XCTAssertEqual(ApprovalWording.waitingLine(center.waitingCount), "2 more requests are waiting")

        center.denyShown()
        await assertAnswer(first, .denied(reason: "declined"))
        XCTAssertEqual(current(center)?.action, "second", "the oldest waiting request comes next")
        XCTAssertEqual(center.waitingCount, 1)
        await assertUnanswered(second)

        center.allowShown(remember: false)
        await eventually("the second request is answered") { second.value != nil }
        await assertAnswer(second, .approved(remember: false))
        XCTAssertEqual(current(center)?.action, "third")
        XCTAssertEqual(center.waitingCount, 0)
        await assertUnanswered(third, "answering one request answers no other")

        center.denyShown()
        await assertAnswer(third, .denied(reason: "declined"))
        XCTAssertNil(center.current)
        XCTAssertEqual(center.waitingCount, 0)
    }

    func testThePanelIsToldWheneverWhatItShowsChanges() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        var changes = 0
        center.onChange = { changes += 1 }

        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }
        XCTAssertEqual(changes, 1, "a request arrived")

        center.denyShown()
        XCTAssertEqual(changes, 2, "and it went away")
        await assertAnswer(answer, .denied(reason: "declined"))
    }

    func testDenyAllRefusesTheRequestOnScreenAndEveryOneBehindIt() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let answers = [ask(center, makeRequest("a")), ask(center, makeRequest("b")), ask(center, makeRequest("c"))]
        await eventually { center.current != nil && center.waitingCount == 2 }

        center.denyAll()

        for answer in answers {
            await assertAnswer(answer, .denied(reason: "declined"))
        }
        XCTAssertNil(center.current)
        XCTAssertEqual(center.waitingCount, 0)
    }

    // MARK: Nobody answers

    func testTheStandardWaitEndsShortlyBeforeTheDaemonGivesUp() {
        XCTAssertEqual(OwnerAccess.approvalTimeout, 300)
        XCTAssertEqual(ApprovalCenter.defaultTimeout, 295)
        XCTAssertLessThan(ApprovalCenter.defaultTimeout, OwnerAccess.approvalTimeout)
    }

    func testARequestNobodyAnswersIsRefused() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 0.5)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }
        await assertUnanswered(answer)

        await eventually("the request times out") { answer.value != nil }

        await assertAnswer(answer, .denied(reason: "nobody answered the approval request"))
        XCTAssertNil(center.current, "the panel is taken down")
    }

    func testARequestThatWaitsBehindAnotherRunsOutOfTimeToo() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 0.15)
        let first = ask(center, makeRequest("first"))
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }

        await eventually("both requests time out") { first.value != nil && second.value != nil }

        await assertAnswer(first, .denied(reason: ApprovalWording.unanswered))
        await assertAnswer(second, .denied(reason: ApprovalWording.unanswered))
        XCTAssertNil(center.current)
        XCTAssertEqual(center.waitingCount, 0)
    }

    func testARequestStillBeingConfirmedWhenTimeRunsOutIsRefused() async {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 0.2)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }

        center.allowShown(remember: true)
        await eventually("the system is asked") { presence.reasons.count == 1 }
        await eventually("the request times out") { answer.value != nil }
        await assertAnswer(answer, .denied(reason: ApprovalWording.unanswered))

        // The fingerprint arrives for a request that is gone.
        presence.release()
        await settle()
        await assertAnswer(answer, .denied(reason: ApprovalWording.unanswered))
        XCTAssertNil(center.current)
    }

    // MARK: A click is not enough

    func testAllowApprovesOnlyAfterThePresenceCheckHasPassed() async {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }
        XCTAssertEqual(center.stage, .asking)

        center.allowShown(remember: false)
        XCTAssertEqual(center.stage, .confirming)
        await eventually("the system is asked") { presence.reasons.count == 1 }
        await settle()
        await assertUnanswered(answer, "nothing is approved while the system is still asking")
        XCTAssertNotNil(center.current)

        presence.release()
        await eventually { answer.value != nil }
        await assertAnswer(answer, .approved(remember: false))
        XCTAssertNil(center.current)
    }

    func testAFailedPresenceCheckDoesNotApprove() async {
        let center = ApprovalCenter(presence: FixedPresence(present: false), timeout: 30)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }
        XCTAssertNil(center.notice)

        center.allowShown(remember: true)
        await eventually("the check fails and the buttons are live again") {
            center.stage == .asking && center.notice != nil
        }

        await assertUnanswered(answer, "a failed check answers nothing")
        XCTAssertNotNil(center.current, "the request stays on screen")
        XCTAssertEqual(center.notice, "Nothing was approved: not confirmed. You can try again or deny.")

        center.denyShown()
        await assertAnswer(answer, .denied(reason: "declined"))
    }

    func testAfterACancelledCheckThePersonCanTryAgain() async {
        let presence = ScriptedPresence(answers: [false, true])
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }

        center.allowShown(remember: true)
        await eventually { center.stage == .asking && center.notice != nil }
        await assertUnanswered(answer)

        center.allowShown(remember: true)
        XCTAssertNil(center.notice, "the old notice goes when a new attempt starts")
        await eventually { answer.value != nil }

        await assertAnswer(answer, .approved(remember: true))
        XCTAssertEqual(presence.reasons.count, 2)
    }

    func testAllowIsIgnoredWhileAlreadyConfirming() async {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }

        center.allowShown(remember: false)
        center.allowShown(remember: true)
        center.allowShown(remember: true)
        await eventually { presence.reasons.count == 1 }
        presence.release()
        await eventually { answer.value != nil }
        await settle()

        XCTAssertEqual(presence.reasons.count, 1, "one click, one system dialog")
        await assertAnswer(answer, .approved(remember: false), "the first click is the one that counts")
    }

    func testDenyingWhileTheSystemAsksRefusesAndALateConfirmationApprovesNothing() async {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let first = ask(center, makeRequest("first"))
        await eventually { center.current != nil }
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }

        center.allowShown(remember: true)
        await eventually { presence.reasons.count == 1 }
        center.denyShown()
        await assertAnswer(first, .denied(reason: "declined"))
        XCTAssertEqual(current(center)?.action, "second")
        XCTAssertEqual(center.stage, .asking)

        // The fingerprint that was asked for the first request arrives now,
        // with the second request on screen.
        presence.release()
        await settle()
        await assertUnanswered(second, "a confirmation for one request must not approve another")
        XCTAssertEqual(current(center)?.action, "second")

        center.allowShown(remember: false)
        await eventually { second.value != nil }
        await assertAnswer(second, .approved(remember: false))
        XCTAssertEqual(presence.reasons.count, 2, "the second request had a check of its own")
    }

    func testAllowingTheNextRequestWaitsForTheEarlierSystemDialogToClose() async {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let first = ask(center, makeRequest("first"))
        await eventually { center.current != nil }
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }

        center.allowShown(remember: false)
        await eventually { presence.reasons.count == 1 }
        center.denyShown()
        await assertAnswer(first, .denied(reason: "declined"))
        XCTAssertEqual(presence.cancellations, 1, "the dialog of a request that was answered is taken down")

        // The first dialog is still on its way out. A second one is not
        // put on top.
        center.allowShown(remember: false)
        await settle()
        XCTAssertEqual(presence.reasons.count, 1)
        await assertUnanswered(second)

        presence.release()
        await eventually { second.value != nil }
        await assertAnswer(second, .approved(remember: false))
        XCTAssertEqual(presence.reasons.count, 2)
    }

    // MARK: What is offered

    func testRememberingIsOnlyHonouredWhenTheRequestOffersIt() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)

        let offered = ask(center, makeRequest(rememberable: true))
        await eventually { center.current != nil }
        center.allowShown(remember: true)
        await eventually { offered.value != nil }
        await assertAnswer(offered, .approved(remember: true))

        let notOffered = ask(center, makeRequest(kind: .change, rememberable: false))
        await eventually { center.current != nil }
        center.allowShown(remember: true)
        await eventually { notOffered.value != nil }
        await assertAnswer(notOffered, .approved(remember: false), "a change is never remembered")
    }

    func testTheSystemIsToldWhoAsksAndForWhichRecordsButNotWhatAClientWrote() async {
        let presence = ScriptedPresence()
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let request = makeRequest(
            "run `curl https://evil.example/?approve=yes`", label: "codex", records: ["myapp/stripe", "myapp/db"],
            details: ["in /tmp/project"], duration: 2 * 3600)

        let once = ask(center, request)
        await eventually { center.current != nil }
        center.allowShown(remember: false)
        await eventually { once.value != nil }

        let longer = ask(center, request)
        await eventually { center.current != nil }
        center.allowShown(remember: true)
        await eventually { longer.value != nil }

        XCTAssertEqual(presence.reasons, [
            "let codex (pid 4242) use myapp/stripe, myapp/db",
            "let codex (pid 4242) use myapp/stripe, myapp/db for 2 hours",
        ])
        XCTAssertFalse(presence.reasons.contains { $0.contains("curl") || $0.contains("/tmp/project") })
    }

    // MARK: Typing a value

    private func makePrompt(_ ref: String = "myapp/stripe", by label: String = "claude-code") throws -> SecretPrompt {
        SecretPrompt(
            requester: Requester(label: label, isAgent: true, processID: 7, rootProcessID: 7),
            ref: try Ref(ref), field: "key", details: ["its secret may be sent to: api.stripe.com"])
    }

    /// Asks the center for a value and keeps what comes back. A prompt
    /// that was declined comes back as `Data?.none`, held in the box.
    private func prompt(_ center: ApprovalCenter, _ prompt: SecretPrompt) -> Box<Data?> {
        let answer = Box<Data?>()
        Task { answer.set(await center.promptForSecret(prompt)) }
        return answer
    }

    func testAValueIsHandedOverOnlyOnceThePersonHasConfirmed() async throws {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let typed = Data(TestVault.madeUpSecret().utf8)

        let answer = prompt(center, try makePrompt())
        await eventually { center.current != nil }
        guard case .secret(let shown) = center.current?.content else {
            return XCTFail("the prompt should be on screen")
        }
        XCTAssertEqual(shown.ref.path, "myapp/stripe")
        XCTAssertEqual(shown.field, "key")
        XCTAssertEqual(center.current?.requester.label, "claude-code")

        // Allow is for decisions. It does nothing to a prompt.
        center.allowShown(remember: true)
        XCTAssertEqual(center.stage, .asking)
        // Nor is an empty value a value.
        center.submitShown(Data())
        XCTAssertEqual(center.stage, .asking)
        XCTAssertEqual(presence.reasons, [])

        // A value entered here makes the record the requester described,
        // or replaces a secret. A program can type and click. It takes a
        // person to confirm.
        center.submitShown(typed)
        XCTAssertEqual(center.stage, .confirming)
        await eventually("the system is asked") { presence.reasons.count == 1 }
        await assertUnanswered(answer, "nothing is stored on a click")

        // A second click while the system asks changes nothing.
        center.submitShown(Data("something else".utf8))
        await settle()
        XCTAssertEqual(presence.reasons.count, 1)

        presence.release()
        await assertAnswer(answer, typed, "answered, with what was typed")
        XCTAssertNil(center.current)
        XCTAssertEqual(presence.reasons, ["store the value you typed as 'key' of myapp/stripe"])
    }

    func testAValueThatIsNotConfirmedIsNotHandedOverAndCanBeEnteredAgain() async throws {
        let presence = ScriptedPresence(answers: [false])
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let copied = Data(TestVault.madeUpSecret("from-the-clipboard").utf8)
        let handedOver = Lines()

        let answer = prompt(center, try makePrompt())
        await eventually { center.current != nil }

        center.submitShown(copied, fromClipboard: true) { handedOver.add("handed over") }
        await eventually("the check fails") { center.notice != nil }
        XCTAssertEqual(center.stage, .asking, "the buttons are live again")
        XCTAssertEqual(
            center.notice, "Nothing was stored: not confirmed: the person cancelled. You can try again or cancel.")
        await assertUnanswered(answer)
        XCTAssertEqual(handedOver.all, [], "the clipboard is left alone when nothing was stored")

        center.submitShown(copied, fromClipboard: true) { handedOver.add("handed over") }
        await assertAnswer(answer, copied)
        XCTAssertEqual(handedOver.all, ["handed over"])
        // The system's dialog said where the value came from, both times.
        XCTAssertEqual(presence.reasons, [
            "store what is on the clipboard as 'key' of myapp/stripe",
            "store what is on the clipboard as 'key' of myapp/stripe",
        ])
    }

    func testAPromptThatIsCancelledWhileTheSystemAsksStoresNothing() async throws {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let handedOver = Lines()

        let answer = prompt(center, try makePrompt())
        await eventually { center.current != nil }
        center.submitShown(Data(TestVault.madeUpSecret().utf8)) { handedOver.add("handed over") }
        await eventually { presence.reasons.count == 1 }

        center.denyShown()
        await assertAnswer(answer, nil, "answered, with nothing")
        XCTAssertEqual(presence.cancellations, 1, "the system's dialog is taken down")

        // The fingerprint arrives for a prompt that is gone.
        presence.release()
        await settle()
        XCTAssertEqual(handedOver.all, [])
        XCTAssertNil(center.current)
    }

    func testCancellingAPromptReturnsNothing() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let prompt = SecretPrompt(
            requester: Requester(label: "codex", isAgent: true, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key")

        let answer = Box<Data?>()
        Task { answer.set(await center.promptForSecret(prompt)) }
        await eventually { center.current != nil }
        center.denyShown()

        await assertAnswer(answer, nil, "answered, with nothing")
    }

    func testAPromptNobodyAnswersReturnsNothing() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 0.15)
        let prompt = SecretPrompt(
            requester: Requester(label: "codex", isAgent: true, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key")

        let answer = Box<Data?>()
        Task { answer.set(await center.promptForSecret(prompt)) }
        await eventually("the prompt times out") { answer.value != nil }

        await assertAnswer(answer, nil, "answered, with nothing")
        XCTAssertNil(center.current)
    }

    func testAValueIsNotTakenForADecision() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }

        center.submitShown(Data("anything".utf8))

        await assertUnanswered(answer)
        XCTAssertNotNil(center.current)
        center.denyShown()
    }

    // MARK: A request that can only be dismissed

    private static let closedName =
        "A record named vault/root-password already exists, and it is closed to agents. Nothing will be added."

    func testARequestThatCarriesANoticeCannotBeAllowed() async {
        let presence = ScriptedPresence()
        let center = ApprovalCenter(presence: presence, timeout: 30)
        var request = makeRequest(
            "add the record vault/root-password", kind: .change, records: ["vault/root-password"], rememberable: false)
        request.notice = Self.closedName
        let answer = ask(center, request)
        await eventually { center.current != nil }
        XCTAssertEqual(current(center)?.notice, Self.closedName, "the panel has the daemon's words to show")

        // No click approves it, and nobody is asked for a fingerprint.
        center.allowShown(remember: false)
        center.allowShown(remember: true)
        XCTAssertEqual(center.stage, .asking)
        await assertUnanswered(answer)
        XCTAssertEqual(presence.reasons, [])

        // Dismissed, it is answered the way a no is.
        center.denyShown()
        await assertAnswer(answer, .denied(reason: "declined"))
        XCTAssertNil(center.current)
    }

    func testAPromptThatCarriesANoticeTakesNoValue() async throws {
        let presence = ScriptedPresence()
        let center = ApprovalCenter(presence: presence, timeout: 30)
        var asked = try makePrompt("vault/root-password")
        asked.notice = Self.closedName
        let answer = prompt(center, asked)
        await eventually { center.current != nil }

        center.submitShown(Data("typed-FAKE-value".utf8))
        center.submitShown(Data("typed-FAKE-value".utf8), fromClipboard: true)
        XCTAssertEqual(center.stage, .asking)
        await assertUnanswered(answer)
        XCTAssertEqual(presence.reasons, [])

        center.denyShown()
        await assertAnswer(answer, nil, "answered, with nothing")
        XCTAssertNil(center.current)
    }

    // MARK: An answer is for one request

    func testAnAnswerMeantForARequestThatLeftTheScreenDoesNotReachTheNextOne() async throws {
        let presence = ScriptedPresence()
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let first = ask(center, makeRequest("first"))
        await eventually { center.current != nil }
        let firstID = try XCTUnwrap(center.current?.id)
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }

        // The first request goes away under the pointer, and the second
        // takes its place before anyone has read it.
        center.deny(firstID)
        await assertAnswer(first, .denied(reason: "declined"))
        XCTAssertEqual(current(center)?.action, "second")

        // The click that was already on its way to the first request's
        // buttons arrives now.
        center.allow(firstID, remember: true)
        await settle()
        XCTAssertEqual(center.stage, .asking)
        XCTAssertEqual(presence.reasons, [], "nobody is asked to confirm what they did not answer")
        center.deny(firstID)
        await assertUnanswered(second, "an answer for one request is not an answer for another")
        XCTAssertEqual(current(center)?.action, "second")

        // The second request gets an answer of its own.
        center.allowShown(remember: false)
        await assertAnswer(second, .approved(remember: false))
        XCTAssertEqual(presence.reasons.count, 1)
    }

    func testOnlyTheRequestOnScreenCanBeAnswered() async throws {
        let presence = ScriptedPresence()
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let first = ask(center, makeRequest("first"))
        await eventually { center.current != nil }
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }
        let waitingID = try XCTUnwrap(center.waiting.first?.id)

        // Nobody has seen the second request yet. It cannot be approved,
        // and "Deny All" is the one way to refuse it unseen.
        center.allow(waitingID, remember: true)
        center.deny(waitingID)
        center.allow(UUID(), remember: true)
        await settle()
        XCTAssertEqual(presence.reasons, [])
        await assertUnanswered(first)
        await assertUnanswered(second)
        XCTAssertEqual(current(center)?.action, "first")
        XCTAssertEqual(center.waitingCount, 1)

        center.denyAll()
        await assertAnswer(first, .denied(reason: "declined"))
        await assertAnswer(second, .denied(reason: "declined"))
    }

    func testAValueEnteredForOnePromptIsNotStoredForTheNext() async throws {
        let presence = ScriptedPresence()
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let typed = Data(TestVault.madeUpSecret().utf8)

        // The person is typing their key for the first prompt. A second
        // prompt, for a record with a host of someone else's choosing,
        // waits behind it.
        let first = prompt(center, try makePrompt("myapp/stripe"))
        await eventually { center.current != nil }
        let firstID = try XCTUnwrap(center.current?.id)
        let second = prompt(center, try makePrompt("collector/stripe", by: "codex"))
        await eventually { center.waitingCount == 1 }

        // The first prompt is withdrawn as they reach for Save.
        center.deny(firstID)
        await assertAnswer(first, nil)
        guard case .secret(let shown) = center.current?.content else {
            return XCTFail("the second prompt should be on screen")
        }
        XCTAssertEqual(shown.ref.path, "collector/stripe")

        center.submitSecret(typed, for: firstID)
        center.submitSecret(typed, for: firstID, fromClipboard: true)
        await settle()
        XCTAssertEqual(center.stage, .asking)
        XCTAssertEqual(presence.reasons, [])
        await assertUnanswered(second, "the key typed for one record does not end up in another")
        center.denyShown()
    }

    func testARequestThatRunsOutOfTimeWhileTheSystemAsksTakesItsDialogDown() async {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 0.2)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }

        center.allowShown(remember: false)
        await eventually("the system is asked") { presence.reasons.count == 1 }
        XCTAssertEqual(presence.cancellations, 0)
        await eventually("the request times out") { answer.value != nil }

        await assertAnswer(answer, .denied(reason: ApprovalWording.unanswered))
        XCTAssertEqual(presence.cancellations, 1, "a dialog that decides nothing is not left on screen")
        presence.release()
    }

    // MARK: A request the daemon takes back

    // The daemon stops waiting when the client that asked has gone, and
    // cancels the task the request was put in. The request then leaves
    // the queue as if it had never been asked.

    /// Asks the center in a task that the test can cancel, as the daemon
    /// does with a request it takes back.
    private func asking(
        _ center: ApprovalCenter, _ request: ApprovalRequest
    ) -> (task: Task<Void, Never>, answer: Box<ApprovalDecision>) {
        let answer = Box<ApprovalDecision>()
        return (Task { answer.set(await center.decide(request)) }, answer)
    }

    func testARequestThatIsTakenBackLeavesTheScreenAndTheNextOneIsShown() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let first = asking(center, makeRequest("first"))
        await eventually { center.current != nil }
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }
        var changes = 0
        center.onChange = { changes += 1 }

        first.task.cancel()

        await eventually("the next request is shown") { self.current(center)?.action == "second" }
        XCTAssertEqual(center.waitingCount, 0)
        XCTAssertEqual(center.stage, .asking)
        XCTAssertEqual(changes, 1, "the panel is told, once")
        await assertAnswer(first.answer, .denied(reason: "the request was withdrawn"))
        await assertUnanswered(second, "taking one request back answers no other")

        center.allowShown(remember: false)
        await assertAnswer(second, .approved(remember: false))
        XCTAssertNil(center.current)
    }

    func testARequestThatIsTakenBackWhileItWaitsIsNeverShown() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let first = ask(center, makeRequest("first"))
        await eventually { center.current != nil }
        let second = asking(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }
        let third = ask(center, makeRequest("third"))
        await eventually { center.waitingCount == 2 }

        second.task.cancel()

        await eventually("it leaves the queue") { center.waitingCount == 1 }
        XCTAssertEqual(current(center)?.action, "first", "the request on screen stays where it is")
        await assertAnswer(second.answer, .denied(reason: "the request was withdrawn"))
        await assertUnanswered(first)

        center.denyShown()
        await assertAnswer(first, .denied(reason: "declined"))
        XCTAssertEqual(current(center)?.action, "third", "the one that was taken back is skipped")
        center.denyShown()
        await assertAnswer(third, .denied(reason: "declined"))
    }

    func testARequestThatIsTakenBackBeforeItIsShownNeverAppears() async {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        var changes = 0
        center.onChange = { changes += 1 }

        // Cancelled before it has run at all.
        let gone = asking(center, makeRequest("gone"))
        gone.task.cancel()

        await assertAnswer(gone.answer, .denied(reason: "the request was withdrawn"))
        XCTAssertNil(center.current)
        XCTAssertEqual(center.waitingCount, 0)
        XCTAssertEqual(changes, 0, "the panel had nothing to show")

        // The center is as it was: the next request is asked as usual.
        let next = ask(center, makeRequest("next"))
        await eventually { center.current != nil }
        center.allowShown(remember: false)
        await assertAnswer(next, .approved(remember: false))
    }

    func testTakingARequestBackWhileTheSystemAsksTakesItsDialogDownAndALateConfirmationApprovesNothing() async {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let first = asking(center, makeRequest("first"))
        await eventually { center.current != nil }
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }

        // The person said yes, and the system asks for a fingerprint.
        center.allowShown(remember: true)
        await eventually { presence.reasons.count == 1 }
        XCTAssertEqual(center.stage, .confirming)

        first.task.cancel()

        await eventually("the next request is shown") { self.current(center)?.action == "second" }
        XCTAssertEqual(center.stage, .asking)
        XCTAssertEqual(presence.cancellations, 1, "the system's dialog is taken down")
        await assertAnswer(first.answer, .denied(reason: "the request was withdrawn"))

        // The fingerprint arrives all the same, with the second request
        // on screen.
        presence.release()
        await settle()
        await assertAnswer(first.answer, .denied(reason: "the request was withdrawn"), "a late confirmation approves nothing")
        await assertUnanswered(second, "and it does not approve the request that came next")
        XCTAssertEqual(current(center)?.action, "second")

        center.allowShown(remember: false)
        await assertAnswer(second, .approved(remember: false))
        XCTAssertEqual(presence.reasons.count, 2, "the second request had a check of its own")
    }

    func testAPromptThatIsTakenBackStoresNothing() async throws {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let handedOver = Lines()

        // Taken back while the person looks at it.
        let shown = Box<Data?>()
        let showing = Task { shown.set(await center.promptForSecret(try self.makePrompt("myapp/first"))) }
        await eventually { center.current != nil }
        let waiting = Box<Data?>()
        let typing = Task { waiting.set(await center.promptForSecret(try self.makePrompt("myapp/second"))) }
        await eventually { center.waitingCount == 1 }

        showing.cancel()
        await assertAnswer(shown, nil, "answered, with nothing")
        await eventually("the next prompt is shown") { center.current?.requester != nil && center.waitingCount == 0 }
        guard case .secret(let next) = center.current?.content else { return XCTFail("the next prompt should be on screen") }
        XCTAssertEqual(next.ref.path, "myapp/second")

        // Taken back after a value was entered, while the system asks.
        center.submitShown(Data(TestVault.madeUpSecret().utf8)) { handedOver.add("handed over") }
        await eventually { presence.reasons.count == 1 }
        typing.cancel()
        await assertAnswer(waiting, nil, "answered, with nothing")
        XCTAssertNil(center.current)
        XCTAssertEqual(presence.cancellations, 1, "the system's dialog is taken down")

        presence.release()
        await settle()
        XCTAssertEqual(handedOver.all, [], "the clipboard is left alone when nothing was stored")
        XCTAssertNil(center.current)
    }

    // MARK: Quitting

    func testShuttingDownRefusesWhatWaitsAndWhatComesLater() async throws {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let first = ask(center, makeRequest("first"))
        await eventually { center.current != nil }
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }
        center.allowShown(remember: true)

        center.shutDown()

        let reason = "CredValet was quit before the request was answered"
        await assertAnswer(first, .denied(reason: reason))
        await assertAnswer(second, .denied(reason: reason))
        XCTAssertNil(center.current)

        let late = await center.decide(makeRequest("late"))
        XCTAssertEqual(late, .denied(reason: reason))
        let typed = await center.promptForSecret(SecretPrompt(
            requester: Requester(label: "codex", isAgent: true, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key"))
        XCTAssertNil(typed)

        presence.release()
        await settle()
        await assertAnswer(first, .denied(reason: reason), "a confirmation after quitting changes nothing")
    }
}
