import XCTest
import CredValetCore
@testable import CredValetDaemon

/// A service that sends back what it was sent lets a program test guesses
/// of a secret it never held: the answer comes back with the right guess
/// masked. That cannot be prevented. What is held here is that it is
/// written down, and that an approval given once does not let it go on
/// without the person hearing of it.
final class MaskedAnswerTests: XCTestCase {
    private var harness: Harness!
    private var server: EchoServer!
    private let secret = "sk-test-FAKE-0123456789abcdef"
    private let ref = "demo/local"
    private let curl = "/usr/bin/curl"

    override func setUpWithError() throws {
        harness = try Harness(proxy: true)
        server = try EchoServer()
        try harness.add(ref, secret: secret, hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
    }

    override func tearDown() {
        server?.stop()
        harness?.stop()
    }

    /// The host as an entry and a prompt name it.
    private var host: String { "127.0.0.1:\(server.port)" }

    /// `/v1/…` answers with what it was sent, the credential too, in a
    /// header and in the body. `/status/200` answers with nothing of it.
    @discardableResult
    private func call(_ path: String, ref: String? = nil, at origin: String? = nil) throws -> HTTPCall.Reply {
        try harness.call(HTTPCall(ref: try Ref(ref ?? self.ref), method: "GET", url: (origin ?? server.origin) + path))
    }

    /// Runs a shell line with `KEY` bound to a record, through the proxy.
    private func run(_ script: String, ref: String? = nil) throws -> Harness.RunResult {
        try harness.run(["/bin/sh", "-c", script], bindings: ["KEY": ref ?? self.ref])
    }

    /// A request by curl with the placeholder where the record puts its
    /// credential. Prints the status and nothing else.
    private func request(_ path: String) -> String {
        "\(curl) -sS -o /dev/null -w '%{http_code} ' -H \"Authorization: Bearer $KEY\" '\(server.origin)\(path)'"
    }

    /// The entries that say an answer held a secret.
    private func masked() throws -> [AuditEntry] {
        try harness.call(ReadAudit(limit: 500)).entries.filter { $0.outcome.rawValue == "masked" }
    }

    private func grants() throws -> [Grant] { try harness.call(ListGrants()).grants }

    /// The prompts about a use, without those about a change to the vault.
    private var asked: [ApprovalRequest] { harness.approver.requests.filter { $0.kind != .change } }

    /// One of those prompts, counted from the first. A test fails where it
    /// asks for one that was never shown.
    private func prompt(_ index: Int, file: StaticString = #filePath, line: UInt = #line) throws -> ApprovalRequest {
        let asked = self.asked
        return try XCTUnwrap(
            asked.indices.contains(index) ? asked[index] : nil,
            "there were \(asked.count) prompts: \(asked.map(\.action))", file: file, line: line)
    }

    /// The line of a prompt that says why it is asked again.
    private func warning(in request: ApprovalRequest) -> String? {
        request.details.first { $0.contains("contained the secret") }
    }

    // MARK: Written down

    func testAnAnswerThatHeldTheSecretIsWrittenDownOncePerRequest() throws {
        // The credential comes back in a header and in the body: two
        // places, one request.
        let reply = try call("/v1/echo")
        XCTAssertTrue(String(decoding: reply.body, as: UTF8.self).contains("Bearer [redacted by credvalet]"))
        XCTAssertEqual(reply.headers.first { $0.name.lowercased() == "x-echo-auth" }?.value, "Bearer [redacted by credvalet]")

        let entries = try masked()
        XCTAssertEqual(entries.count, 1)
        let entry = try XCTUnwrap(entries.first)
        XCTAssertEqual(entry.operation, "http")
        XCTAssertEqual(entry.records, [ref])
        XCTAssertEqual(entry.target, "GET \(server.origin)/v1/echo")
        let detail = try XCTUnwrap(entry.detail)
        XCTAssertTrue(detail.contains("the answer from \(host) contained the secret, and it was masked"), detail)
        XCTAssertFalse(detail.contains(secret))
        // Who asked: the one whose request it was.
        let use = try XCTUnwrap(
            try harness.call(ReadAudit(limit: 500)).entries.first { $0.operation == "http" && $0.outcome == .approved })
        XCTAssertEqual(entry.requester, use.requester)
        XCTAssertEqual(entry.processID, use.processID)

        // An answer without the secret in it leaves no such entry.
        try call("/status/200")
        XCTAssertEqual(try masked().count, 1)
    }

    func testAMaskedAnswerThroughTheProxyIsWrittenDownOncePerRequest() throws {
        let result = try harness.run(
            ["/bin/sh", "-c", "\(curl) -sS -i -H \"Authorization: Bearer $KEY\" '\(server.origin)/v1/models'"],
            bindings: ["KEY": ref])
        XCTAssertEqual(result.exitCode, 0, result.error)
        XCTAssertFalse(result.output.contains(secret), result.output)
        // In a header of the answer and in its body.
        XCTAssertEqual(result.output.components(separatedBy: "Bearer [redacted by credvalet]").count, 3, result.output)

        let entries = try masked()
        XCTAssertEqual(entries.count, 1)
        let entry = try XCTUnwrap(entries.first)
        XCTAssertEqual(entry.operation, "proxy")
        XCTAssertEqual(entry.records, [ref])
        XCTAssertEqual(entry.target, "GET \(server.origin)/v1/models")
        let detail = try XCTUnwrap(entry.detail)
        XCTAssertTrue(detail.contains("the answer from \(host) contained the secret, and it was masked"), detail)
        XCTAssertFalse(detail.contains(secret))
        let use = try XCTUnwrap(
            try harness.call(ReadAudit(limit: 500)).entries.first { $0.operation == "proxy" && $0.outcome == .allowed })
        XCTAssertEqual(entry.requester, use.requester)

        // A request whose answer has nothing of it leaves no entry.
        _ = try run(request("/status/200"))
        XCTAssertEqual(try masked().count, 1)
    }

    // MARK: A remembered approval

    func testARememberedApprovalEndsAndTheNextPromptSaysWhy() throws {
        try call("/v1/echo")
        XCTAssertEqual(asked.count, 1)
        XCTAssertTrue(try prompt(0).rememberable)
        XCTAssertNil(warning(in: try prompt(0)))
        // The yes was for four hours. It does not outlast an answer that
        // held the secret.
        XCTAssertTrue(try grants().isEmpty)
        let detail = try XCTUnwrap(try masked().last?.detail)
        XCTAssertTrue(detail.contains("has ended"), detail)

        // The next request asks again and says why, whatever its answer
        // will hold.
        try call("/status/200")
        XCTAssertEqual(asked.count, 2)
        let second = try prompt(1)
        let line = try XCTUnwrap(warning(in: second), "\(second.details)")
        XCTAssertTrue(line.contains(host), line)
        XCTAssertTrue(line.contains(ref), line)
        XCTAssertTrue(line.contains("masked"), line)
        XCTAssertTrue(line.contains("guesses"), line)
        XCTAssertFalse(line.contains(secret))
        // It is the first thing the prompt says after the request itself.
        XCTAssertEqual(second.details.first, line)
    }

    func testAnApprovalGivenWithTheWarningInViewIsNotEndedAgain() throws {
        try call("/v1/echo")
        // Asked again, with the line, and approved for a while again. The
        // answer to this very request holds the secret too.
        try call("/v1/echo")
        XCTAssertEqual(asked.count, 2)
        XCTAssertNotNil(warning(in: try prompt(1)))
        XCTAssertEqual(try grants().count, 1)

        try call("/v1/echo")
        try call("/v1/echo")
        XCTAssertEqual(asked.count, 2)
        XCTAssertEqual(try grants().count, 1)
        // Each of them is still written down, and none says an approval
        // ended that did not.
        let entries = try masked()
        XCTAssertEqual(entries.count, 4)
        XCTAssertEqual(entries.filter { $0.detail?.contains("has ended") == true }.count, 1)
    }

    func testTheWarningIsAboutOneHost() throws {
        let other = try EchoServer()
        defer { other.stop() }
        try harness.add("demo/two", secret: secret, hosts: [server.origin, other.origin], auth: .bearer)
        harness.approver.forget()

        try call("/v1/echo", ref: "demo/two")
        try call("/v1/echo", ref: "demo/two")
        XCTAssertEqual(asked.count, 2)
        XCTAssertEqual(try grants().count, 1)
        // The second host is another port on this machine, so another
        // program to approve: the approval for the first does not reach
        // it (`LocalListenerTests`), and it is asked about.
        try call("/v1/echo", ref: "demo/two", at: other.origin)
        XCTAssertEqual(asked.count, 3)
        XCTAssertNil(warning(in: try prompt(2)))
        // The person has heard about the first host. The second sending
        // the secret back is news.
        XCTAssertTrue(try grants().isEmpty)
        try call("/status/200", ref: "demo/two", at: other.origin)
        XCTAssertEqual(asked.count, 4)
        let line = try XCTUnwrap(warning(in: try prompt(3)))
        XCTAssertTrue(line.contains("127.0.0.1:\(other.port)"), line)
        XCTAssertFalse(line.contains(host), line)
    }

    func testOnlyTheApprovalForThatRecordEnds() throws {
        try harness.add("demo/other", secret: "sk-test-FAKE-another-value-000", hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
        try call("/status/200", ref: "demo/other")
        try call("/v1/echo")
        XCTAssertEqual(try grants().map(\.ref.path), ["demo/other"])
        // And the other record's next prompt, when it comes, has no
        // warning in it.
        _ = try harness.call(RevokeGrants())
        try call("/status/200", ref: "demo/other")
        XCTAssertNil(warning(in: try XCTUnwrap(asked.last)))
    }

    func testAnAnswerWithoutTheSecretLeavesTheApprovalAlone() throws {
        try call("/status/200")
        try call("/status/200")
        XCTAssertEqual(asked.count, 1)
        XCTAssertEqual(try grants().count, 1)
        XCTAssertTrue(try masked().isEmpty)
    }

    func testASessionIsToldTooAndThenHolds() throws {
        try call("/v1/echo")
        XCTAssertTrue(try grants().isEmpty)
        // Approving the record for a session is approving it for a while.
        _ = try harness.call(StartSession(refs: [try Ref(ref)], duration: 600))
        let prompt = try XCTUnwrap(asked.last)
        XCTAssertEqual(prompt.kind, .session)
        let line = try XCTUnwrap(warning(in: prompt), "\(prompt.details)")
        XCTAssertTrue(line.contains(host), line)

        try call("/v1/echo")
        XCTAssertEqual(asked.count, 2)
        XCTAssertEqual(try grants().count, 1)
        XCTAssertEqual(try masked().count, 2)
    }

    // MARK: Nothing remembered

    func testAllowOnceLeavesOnlyTheEntry() throws {
        harness.approver.approveOnce()
        try call("/v1/echo")
        let entry = try XCTUnwrap(try masked().first)
        XCTAssertEqual(try masked().count, 1)
        XCTAssertFalse(entry.detail?.contains("has ended") == true, entry.detail ?? "")
        // The next request is asked about as every request is, and no
        // approval is said to have ended.
        try call("/status/200")
        XCTAssertEqual(asked.count, 2)
        XCTAssertNil(warning(in: try prompt(1)))
    }

    func testAnOpenRecordLeavesOnlyTheEntry() throws {
        try harness.add("demo/open", secret: secret, hosts: [server.origin], auth: .bearer, level: .open)
        harness.approver.forget()
        try call("/v1/echo", ref: "demo/open")
        try call("/v1/echo", ref: "demo/open")
        XCTAssertTrue(asked.isEmpty)
        let entries = try masked()
        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries.map(\.records), [["demo/open"], ["demo/open"]])
        XCTAssertFalse(entries.contains { $0.detail?.contains("has ended") == true })
    }

    func testARequestARuleAllowsLeavesOnlyTheEntry() throws {
        // The person wrote the rule, and it does not ask: not before an
        // answer that held the secret, and not after one.
        try harness.add(
            "demo/ruled", secret: secret, hosts: [server.origin], auth: .bearer,
            rules: [try AccessRule(parsing: "allow GET /v1/**")])
        harness.approver.forget()
        try call("/v1/echo", ref: "demo/ruled")
        try call("/v1/echo", ref: "demo/ruled")
        XCTAssertTrue(asked.isEmpty)
        let entries = try masked()
        XCTAssertEqual(entries.count, 2)
        XCTAssertFalse(entries.contains { $0.detail?.contains("has ended") == true })
    }

    // MARK: A command and its requests

    func testAMaskedAnswerEndsWhatACommandWasApprovedFor() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        // One command, two requests. The answer to the first holds the
        // secret.
        let result = try run(request("/v1/a") + "; " + request("/status/200"))
        XCTAssertEqual(result.output, "200 200 ", result.error)

        // The command was asked about, and then its second request: what
        // the command was started with no longer covers it.
        XCTAssertEqual(asked.count, 2)
        XCTAssertNil(warning(in: try prompt(0)))
        let second = try prompt(1)
        XCTAssertTrue(second.action.hasPrefix("send GET \(server.origin)/status/200"), second.action)
        XCTAssertTrue(second.details.contains { $0.hasPrefix("from the command:") })
        let line = try XCTUnwrap(warning(in: second), "\(second.details)")
        XCTAssertTrue(line.contains(host), line)
        XCTAssertTrue(line.contains(ref), line)

        // That yes was for a while, with the warning in view. Commands
        // after it are not asked about, and answers from that host do not
        // end it.
        harness.approver.forget()
        let again = try run(request("/v1/b") + "; " + request("/v1/c"))
        XCTAssertEqual(again.output, "200 200 ", again.error)
        XCTAssertTrue(asked.isEmpty, "\(asked.map(\.action))")
        XCTAssertEqual(try grants().count, 1)
        XCTAssertEqual(try masked().count, 3)
    }

    func testACommandApprovedOnceIsNotLeftToGoOn() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        harness.approver.approveOnce()
        // "Allow once" for a command covers every request the command
        // makes, so it is what would let guesses go on unattended.
        let result = try run(request("/v1/a") + "; " + request("/status/200") + "; " + request("/status/200"))
        XCTAssertEqual(result.output, "200 200 200 ", result.error)
        // A yes to one request is a yes to that request: the one after it
        // asks too.
        XCTAssertEqual(asked.count, 3)
        XCTAssertNil(warning(in: try prompt(0)))
        XCTAssertNotNil(warning(in: try prompt(1)))
        XCTAssertNotNil(warning(in: try prompt(2)))

        // The next command is asked about with the line. Approved like
        // that, it runs as a command does: one question for all of it.
        harness.approver.forget()
        let again = try run(request("/v1/b") + "; " + request("/v1/c"))
        XCTAssertEqual(again.output, "200 200 ", again.error)
        XCTAssertEqual(asked.count, 1)
        let command = try prompt(0)
        XCTAssertTrue(command.action.contains("/bin/sh"), command.action)
        XCTAssertNotNil(warning(in: command), "\(command.details)")
        XCTAssertEqual(try masked().count, 3)
    }

    func testAStrictRecordsCommandIsAskedAgainAfterAMaskedAnswer() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        try harness.add("demo/strict", secret: secret, hosts: [server.origin], auth: .bearer, level: .strict)
        harness.approver.forget()
        let result = try run(request("/v1/a") + "; " + request("/status/200"), ref: "demo/strict")
        XCTAssertEqual(result.output, "200 200 ", result.error)
        XCTAssertEqual(asked.count, 2)
        XCTAssertFalse(try prompt(1).rememberable)
        XCTAssertNotNil(warning(in: try prompt(1)))
    }

    func testARefusalAfterAMaskedAnswerStopsTheCommandsRequests() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        // Yes to the command, no to what comes after the masked answer.
        harness.approver.answer { request in
            request.details.contains { $0.contains("contained the secret") }
                ? .denied(reason: "declined") : .approved(remember: request.rememberable)
        }
        let before = server.received.count
        let result = try run(request("/v1/a") + "; " + request("/v1/b") + "; " + request("/v1/c"))
        XCTAssertEqual(result.output, "200 403 403 ", result.error)
        XCTAssertEqual(server.received.count, before + 1)
        XCTAssertEqual(try masked().count, 1)
    }

    func testAStreamedAnswerEndsTheApprovalWhenTheSecretIsFound() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        let harness = self.harness!
        let server = self.server!
        // What was so while the answer was still on its way.
        let early = Early()
        let result = try harness.run(
            ["/bin/sh", "-c", "\(curl) -sS -N -H \"Authorization: Bearer $KEY\" '\(server.origin)/hold'"],
            bindings: ["KEY": ref],
            whileRunning: { _ in
                // The first piece of the answer holds the secret. Its end
                // comes only when this lets it.
                let deadline = Date().addingTimeInterval(8)
                while Date() < deadline {
                    let entries = (try? harness.call(ReadAudit(limit: 500)).entries) ?? []
                    if entries.contains(where: { $0.outcome.rawValue == "masked" }) {
                        early.set(found: true, grants: (try? harness.call(ListGrants()).grants.count) ?? -1)
                        break
                    }
                    usleep(50_000)
                }
                server.release()
            })
        XCTAssertEqual(result.exitCode, 0, result.error)
        XCTAssertTrue(result.output.contains("auth: Bearer [redacted by credvalet]"), result.output)
        XCTAssertTrue(result.output.contains("the end"), result.output)
        XCTAssertTrue(early.found, "the entry was not written while the answer was on its way")
        XCTAssertEqual(early.grants, 0, "the approval was still there while the answer was on its way")
        XCTAssertEqual(try masked().count, 1)
    }

    // MARK: A prompt is shown in full or not at all

    func testAPromptTheLineDoesNotFitInIsRefused() throws {
        try call("/v1/echo")
        XCTAssertTrue(try grants().isEmpty)
        // As many lines as a prompt has room for, before the line that
        // says why it is asked again.
        let details = (1...Daemon.maximumPromptDetails).map { "line \($0)" }
        let record = try XCTUnwrap(harness.daemon.state.read { $0.record(try Ref(self.ref)) })
        let requester = try harness.call(Status()).requester
        harness.approver.forget()
        let message = assertFails(.denied) {
            try harness.daemon.authorize(
                [IntendedUse(record: record, use: .http, request: nil)], requester: requester, operation: "http",
                action: "send a request", details: details, target: nil)
        }
        XCTAssertTrue(message.contains("could not be shown in full"), message)
        // Nobody was asked about a prompt with a line missing.
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }
}

/// What a test saw from another thread while a command was running.
private final class Early: @unchecked Sendable {
    private let lock = NSLock()
    private var wasFound = false
    private var grantCount = -1

    var found: Bool { lock.withLock { wasFound } }
    var grants: Int { lock.withLock { grantCount } }

    func set(found: Bool, grants: Int) {
        lock.withLock {
            wasFound = found
            grantCount = grants
        }
    }
}
