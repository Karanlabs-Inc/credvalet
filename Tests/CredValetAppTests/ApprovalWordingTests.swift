import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// What the approval panel says: which choices it offers and what the
/// longer one covers.
final class ApprovalWordingTests: XCTestCase {
    func testAUseOffersOnceAndForAsLongAsTheVaultIsSetTo() {
        let request = makeRequest(rememberable: true, duration: 4 * 3600)
        XCTAssertEqual(ApprovalWording.allowTitle(for: request), "Allow once")
        XCTAssertEqual(ApprovalWording.rememberTitle(for: request), "Allow for 4 hours")

        let shorter = makeRequest(rememberable: true, duration: 15 * 60)
        XCTAssertEqual(ApprovalWording.rememberTitle(for: shorter), "Allow for 15 minutes")
    }

    func testTheLongerChoiceSaysItCoversAnyProgramWhenTheSecretIsHandedOver() {
        let request = makeRequest(label: "claude-code", rememberable: true, duration: 4 * 3600, handsOver: true)

        XCTAssertEqual(ApprovalWording.rememberScope(for: request), "for any program it starts")
        XCTAssertEqual(
            ApprovalWording.rememberExplanation(for: request),
            "“Allow for 4 hours” lets claude-code use this record again without asking, for any program it starts. "
            + "Such a program gets the value itself and can pass it on.")
    }

    func testTheLongerChoiceSaysItCoversOnlyRequestsThroughCredValetOtherwise() {
        let request = makeRequest(
            label: "codex", records: ["myapp/stripe", "myapp/openai"], rememberable: true, duration: 1800,
            handsOver: false)

        XCTAssertEqual(ApprovalWording.rememberScope(for: request), "for requests made through credvalet")
        XCTAssertEqual(
            ApprovalWording.rememberExplanation(for: request),
            "“Allow for 30 minutes” lets codex use these records again without asking, for requests made through credvalet. "
            + "It never gets the value itself.")
    }

    func testTheScopeIsTheOneTheDaemonNames() {
        // The daemon keeps the approval, so it says how far one reaches,
        // and the terminal prompt and the panel repeat it. An approval for
        // SSH logins as one user is narrower than "requests made through
        // credvalet", and saying the wider thing would be a false promise.
        let login = makeRequest(
            "log in to 203.0.113.7 as 'deploy'", label: "codex", records: ["keys/deploy"], rememberable: true,
            duration: 3600, scope: "for SSH logins as 'deploy'")
        XCTAssertEqual(ApprovalWording.rememberScope(for: login), "for SSH logins as 'deploy'")
        XCTAssertEqual(
            ApprovalWording.rememberExplanation(for: login),
            "“Allow for 1 hour” lets codex use this record again without asking, for SSH logins as 'deploy'. "
            + "It never gets the value itself.")

        XCTAssertEqual(
            ApprovalWording.rememberScope(for: makeRequest(scope: "for signing git commits and tags")),
            "for signing git commits and tags")
    }

    func testAScopeCannotRedrawTheSentenceItIsPartOf() {
        let request = makeRequest(scope: "for nothing at all.\n\u{1B}[2K\u{202E}")
        let scope = ApprovalWording.rememberScope(for: request) ?? ""
        XCTAssertFalse(scope.contains("\n"), scope)
        XCTAssertFalse(scope.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x202E }, scope)
    }

    func testNothingLongerIsOfferedUnlessTheDaemonOffersIt() {
        for handsOver in [true, false] {
            let request = makeRequest(rememberable: false, handsOver: handsOver)
            XCTAssertEqual(ApprovalWording.allowTitle(for: request), "Allow once")
            XCTAssertNil(ApprovalWording.rememberTitle(for: request))
            XCTAssertNil(ApprovalWording.rememberScope(for: request))
            XCTAssertNil(ApprovalWording.rememberExplanation(for: request))
        }
    }

    func testAChangeIsAllowedOnce() {
        let request = makeRequest("remove the record myapp/stripe", kind: .change, rememberable: false, duration: 0)
        XCTAssertEqual(ApprovalWording.allowTitle(for: request), "Allow once")
        XCTAssertNil(ApprovalWording.rememberTitle(for: request))
    }

    func testASessionIsNamedAfterThePeriodItGrants() {
        let request = makeRequest(
            "use 2 records for 2 hours", kind: .session, records: ["a/one", "a/two"], rememberable: false,
            duration: 2 * 3600)
        XCTAssertEqual(ApprovalWording.allowTitle(for: request), "Allow for 2 hours")
        XCTAssertNil(ApprovalWording.rememberTitle(for: request), "there is one yes for a session, not two")
    }

    func testWhoIsAsking() {
        XCTAssertEqual(
            ApprovalWording.requesterKind(Requester(label: "claude-code", isAgent: true, processID: 1, rootProcessID: 1)),
            "Agent")
        XCTAssertEqual(
            ApprovalWording.requesterKind(Requester(label: "zsh", isAgent: false, processID: 1, rootProcessID: 1)),
            "Not a known agent")
    }

    func testWhatTheSystemDialogIsTold() {
        let use = makeRequest(label: "codex", records: ["myapp/stripe"], rememberable: true, duration: 3600)
        XCTAssertEqual(ApprovalWording.presenceReason(for: use, remember: false), "let codex (pid 4242) use myapp/stripe")
        XCTAssertEqual(
            ApprovalWording.presenceReason(for: use, remember: true), "let codex (pid 4242) use myapp/stripe for 1 hour")

        let strict = makeRequest(label: "codex", records: ["myapp/stripe"], rememberable: false, duration: 3600)
        XCTAssertEqual(
            ApprovalWording.presenceReason(for: strict, remember: true), "let codex (pid 4242) use myapp/stripe",
            "no period is named when none is granted")

        let change = makeRequest(kind: .change, label: "codex", records: ["myapp/stripe"], rememberable: false)
        XCTAssertEqual(
            ApprovalWording.presenceReason(for: change, remember: false),
            "approve a change to myapp/stripe asked for by codex (pid 4242)")

        let rule = makeRequest(kind: .change, label: "codex", records: [], rememberable: false)
        XCTAssertEqual(
            ApprovalWording.presenceReason(for: rule, remember: false), "approve a change asked for by codex (pid 4242)")

        let session = makeRequest(
            kind: .session, label: "codex", records: ["a/one", "a/two", "a/three"], rememberable: false,
            duration: 2 * 3600)
        XCTAssertEqual(
            ApprovalWording.presenceReason(for: session, remember: false),
            "let codex (pid 4242) use a/one, a/two and 1 more for 2 hours")
    }

    func testAHostileRequesterNameCannotRedrawWhatIsSaid() {
        // A line break, an escape sequence and a character that reverses
        // the reading direction.
        let label = "codex\n\u{1B}[2Kallowed\u{202E}"
        let request = makeRequest(label: label, rememberable: true, handsOver: true)

        for text in [
            ApprovalWording.presenceReason(for: request, remember: true),
            ApprovalWording.rememberExplanation(for: request) ?? "",
        ] {
            XCTAssertFalse(text.contains("\n"), text)
            XCTAssertFalse(text.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x202E }, text)
            XCTAssertTrue(text.contains("\\u{A}"), text)
        }
    }

    func testRecordLists() throws {
        let refs = try ["a/one", "a/two", "a/three", "a/four"].map { try Ref($0) }
        XCTAssertEqual(ApprovalWording.recordList([]), "")
        XCTAssertEqual(ApprovalWording.recordList(Array(refs.prefix(1))), "a/one")
        XCTAssertEqual(ApprovalWording.recordList(Array(refs.prefix(2))), "a/one, a/two")
        XCTAssertEqual(ApprovalWording.recordList(refs), "a/one, a/two and 2 more")
        XCTAssertEqual(ApprovalWording.recordList(refs, limit: 5), "a/one, a/two, a/three, a/four")
    }

    func testTheLineAboutWaitingRequests() {
        XCTAssertNil(ApprovalWording.waitingLine(0))
        XCTAssertEqual(ApprovalWording.waitingLine(1), "1 more request is waiting")
        XCTAssertEqual(ApprovalWording.waitingLine(7), "7 more requests are waiting")
    }

    func testAFailedCheckSaysThatNothingWasApproved() {
        XCTAssertEqual(
            ApprovalWording.presenceFailure("not confirmed"),
            "Nothing was approved: not confirmed. You can try again or deny.")
        // The system's messages end in a full stop of their own.
        XCTAssertEqual(
            ApprovalWording.presenceFailure("not confirmed: Authentication canceled."),
            "Nothing was approved: not confirmed: Authentication canceled. You can try again or deny.")
        XCTAssertFalse(ApprovalWording.presenceFailure("line one\nline two").contains("\n"))
    }

    // MARK: Values typed by a person

    func testATypedValueLosesTheSpaceAroundIt() {
        XCTAssertEqual(SecretEntry.bytes(typed: "  abc def \n"), Data("abc def".utf8))
        XCTAssertNil(SecretEntry.bytes(typed: ""))
        XCTAssertNil(SecretEntry.bytes(typed: " \n\t "))
    }

    func testAValueFromTheClipboardKeepsItsInnerLines() {
        let key = "-----BEGIN KEY-----\nline one\nline two\n-----END KEY-----"
        XCTAssertEqual(SecretEntry.bytes(clipboard: key + "\n\n"), Data(key.utf8))
        XCTAssertEqual(SecretEntry.bytes(clipboard: "  padded  "), Data("  padded  ".utf8), "as the daemon reads the clipboard")
        XCTAssertNil(SecretEntry.bytes(clipboard: nil))
        XCTAssertNil(SecretEntry.bytes(clipboard: "\n"))
    }
}
