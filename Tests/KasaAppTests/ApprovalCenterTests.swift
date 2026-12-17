import XCTest
import KasaCore
import KasaDaemon
@testable import KasaApp

/// The rules of answering a request, without a window: the order, the
/// count, what happens when nobody answers, and above all that a click
/// alone approves nothing.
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

        center.deny()
        await assertAnswer(first, .denied(reason: "declined"))
        XCTAssertEqual(current(center)?.action, "second", "the oldest waiting request comes next")
        XCTAssertEqual(center.waitingCount, 1)
        await assertUnanswered(second)

        center.allow(remember: false)
        await eventually("the second request is answered") { second.value != nil }
        await assertAnswer(second, .approved(remember: false))
        XCTAssertEqual(current(center)?.action, "third")
        XCTAssertEqual(center.waitingCount, 0)
        await assertUnanswered(third, "answering one request answers no other")

        center.deny()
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

        center.deny()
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

        center.allow(remember: true)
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

        center.allow(remember: false)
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

        center.allow(remember: true)
        await eventually("the check fails and the buttons are live again") {
            center.stage == .asking && center.notice != nil
        }

        await assertUnanswered(answer, "a failed check answers nothing")
        XCTAssertNotNil(center.current, "the request stays on screen")
        XCTAssertEqual(center.notice, "Nothing was approved: not confirmed. You can try again or deny.")

        center.deny()
        await assertAnswer(answer, .denied(reason: "declined"))
    }

    func testAfterACancelledCheckThePersonCanTryAgain() async {
        let presence = ScriptedPresence(answers: [false, true])
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let answer = ask(center, makeRequest())
        await eventually { center.current != nil }

        center.allow(remember: true)
        await eventually { center.stage == .asking && center.notice != nil }
        await assertUnanswered(answer)

        center.allow(remember: true)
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

        center.allow(remember: false)
        center.allow(remember: true)
        center.allow(remember: true)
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

        center.allow(remember: true)
        await eventually { presence.reasons.count == 1 }
        center.deny()
        await assertAnswer(first, .denied(reason: "declined"))
        XCTAssertEqual(current(center)?.action, "second")
        XCTAssertEqual(center.stage, .asking)

        // The fingerprint that was asked for the first request arrives now,
        // with the second request on screen.
        presence.release()
        await settle()
        await assertUnanswered(second, "a confirmation for one request must not approve another")
        XCTAssertEqual(current(center)?.action, "second")

        center.allow(remember: false)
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

        center.allow(remember: false)
        await eventually { presence.reasons.count == 1 }
        center.deny()
        await assertAnswer(first, .denied(reason: "declined"))

        // The first dialog is still up. A second one is not put on top.
        center.allow(remember: false)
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
        center.allow(remember: true)
        await eventually { offered.value != nil }
        await assertAnswer(offered, .approved(remember: true))

        let notOffered = ask(center, makeRequest(kind: .change, rememberable: false))
        await eventually { center.current != nil }
        center.allow(remember: true)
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
        center.allow(remember: false)
        await eventually { once.value != nil }

        let longer = ask(center, request)
        await eventually { center.current != nil }
        center.allow(remember: true)
        await eventually { longer.value != nil }

        XCTAssertEqual(presence.reasons, [
            "let codex (pid 4242) use myapp/stripe, myapp/db",
            "let codex (pid 4242) use myapp/stripe, myapp/db for 2 hours",
        ])
        XCTAssertFalse(presence.reasons.contains { $0.contains("curl") || $0.contains("/tmp/project") })
    }

    // MARK: Typing a value

    func testAPromptReturnsWhatThePersonEnteredWithoutAPresenceCheck() async throws {
        let presence = ScriptedPresence()
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let prompt = SecretPrompt(
            requester: Requester(label: "claude-code", isAgent: true, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key", details: ["its secret may be sent to: api.stripe.com"])
        let typed = Data(TestVault.madeUpSecret().utf8)

        let answer = Box<Data?>()
        Task { answer.set(await center.promptForSecret(prompt)) }
        await eventually { center.current != nil }
        guard case .secret(let shown) = center.current?.content else {
            return XCTFail("the prompt should be on screen")
        }
        XCTAssertEqual(shown.ref.path, "myapp/stripe")
        XCTAssertEqual(shown.field, "key")
        XCTAssertEqual(center.current?.requester.label, "claude-code")

        // Allow is for decisions. It does nothing to a prompt.
        center.allow(remember: true)
        XCTAssertEqual(center.stage, .asking)
        // Nor is an empty value a value.
        center.submitSecret(Data())
        XCTAssertNotNil(center.current)

        center.submitSecret(typed)
        await assertAnswer(answer, typed, "answered, with what was typed")
        XCTAssertNil(center.current)
        XCTAssertEqual(presence.reasons, [], "typing a value needs no fingerprint")
    }

    func testCancellingAPromptReturnsNothing() async throws {
        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 30)
        let prompt = SecretPrompt(
            requester: Requester(label: "codex", isAgent: true, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key")

        let answer = Box<Data?>()
        Task { answer.set(await center.promptForSecret(prompt)) }
        await eventually { center.current != nil }
        center.deny()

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

        center.submitSecret(Data("anything".utf8))

        await assertUnanswered(answer)
        XCTAssertNotNil(center.current)
        center.deny()
    }

    // MARK: Quitting

    func testShuttingDownRefusesWhatWaitsAndWhatComesLater() async throws {
        let presence = ScriptedPresence(holding: true)
        let center = ApprovalCenter(presence: presence, timeout: 30)
        let first = ask(center, makeRequest("first"))
        await eventually { center.current != nil }
        let second = ask(center, makeRequest("second"))
        await eventually { center.waitingCount == 1 }
        center.allow(remember: true)

        center.shutDown()

        let reason = "Kasa was quit before the request was answered"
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
