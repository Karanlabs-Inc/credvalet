import XCTest
import CredValetCore
@testable import CredValetDaemon

/// A use that cannot be written to the audit log does not happen.
///
/// The log is a file of the person's own, so a program running as them can
/// put it out of reach for a while. If secrets were used meanwhile, the log
/// would look whole afterwards and say nothing of it.
final class UnrecordedUseTests: XCTestCase {
    private var harness: Harness!
    private var server: EchoServer!
    private let secret = "sk-test-FAKE-0123456789abcdef"
    private let ref = "demo/local"

    override func setUpWithError() throws {
        harness = try Harness()
        server = try EchoServer()
        // Used in requests and, in one test, handed to a command.
        try harness.add(ref, secret: secret, hosts: [server.origin], auth: .bearer, allowEnvironment: true)
        harness.approver.forget()
        // The entries counted here are those of the uses. An answer that
        // held the secret would add one of its own.
        server.isQuiet = true
    }

    override func tearDown() {
        server.stop()
        harness.stop()
    }

    private var aside: URL { harness.paths.auditLog.appendingPathExtension("aside") }

    /// Puts a folder where the log is. Nothing can be appended to that,
    /// whoever runs the tests.
    private func takeTheLogAway() throws {
        try FileManager.default.moveItem(at: harness.paths.auditLog, to: aside)
        try FileManager.default.createDirectory(at: harness.paths.auditLog, withIntermediateDirectories: false)
    }

    private func putTheLogBack() throws {
        try FileManager.default.removeItem(at: harness.paths.auditLog)
        try FileManager.default.moveItem(at: aside, to: harness.paths.auditLog)
    }

    private func send() throws -> HTTPCall.Reply {
        try harness.call(HTTPCall(ref: try Ref(ref), method: "GET", url: server.origin + "/v1/things"))
    }

    func testARequestThatCannotBeRecordedIsNotSent() throws {
        try takeTheLogAway()
        let message = assertFails(.storage) { try send() }
        XCTAssertTrue(message.contains("cannot write the audit log"), message)
        XCTAssertTrue(message.contains("Nothing is used while a use cannot be recorded"), message)
        XCTAssertTrue(server.received.isEmpty, "the request was sent")

        // The person was asked, and said yes for a while. A yes that led
        // to nothing is not kept for later.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertTrue(harness.approver.requests[0].rememberable)
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty)

        // With the log back the same request goes through. What the log
        // holds is whole and true, and it says that something is missing.
        try putTheLogBack()
        XCTAssertEqual(try send().status, 200)
        XCTAssertEqual(server.received.count, 1)
        XCTAssertEqual(harness.approver.requests.count, 2)
        let entries = try harness.call(ReadAudit()).entries
        XCTAssertEqual(entries.map(\.operation), ["add", "audit", "http"])
        XCTAssertEqual(entries.map(\.outcome), [.changed, .failed, .approved])
        XCTAssertTrue(entries[1].detail?.hasPrefix("the log could not be written: 1 entry is missing from ") == true, entries[1].detail ?? "")
        let check = try harness.call(VerifyAudit())
        XCTAssertTrue(check.intact, check.problem ?? "")
        XCTAssertEqual(check.entries, 3)
    }

    func testACommandThatCannotBeRecordedIsNotStarted() throws {
        let marker = harness.home.appendingPathComponent("started")
        try takeTheLogAway()
        assertFails(.storage) { try harness.run(["/usr/bin/touch", marker.path], bindings: ["KEY": ref]) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker.path), "the command ran")
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty)

        try putTheLogBack()
        XCTAssertEqual(try harness.run(["/usr/bin/touch", marker.path], bindings: ["KEY": ref]).exitCode, 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: marker.path))
        XCTAssertEqual(try harness.call(ReadAudit(limit: 1)).entries.last?.operation, "run")
    }

    func testASessionThatCannotBeRecordedIsNotGiven() throws {
        try takeTheLogAway()
        assertFails(.storage) { try harness.call(StartSession(refs: [try Ref(ref)], duration: 600)) }
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty)

        // So the next use is asked about like any other.
        try putTheLogBack()
        harness.approver.denyAll()
        assertFails(.denied) { try send() }
        XCTAssertTrue(server.received.isEmpty)
    }

    func testAValueThatCannotBeRecordedIsNotShown() async throws {
        let owner = harness.daemon.owner
        let ref = try Ref(self.ref)
        try takeTheLogAway()
        await assertFailsAsync(.storage) { try await owner.reveal(ref) }
        // The person confirmed that they were there. It was the log that
        // stood in the way.
        XCTAssertEqual(harness.presence.reasons, ["show the value of demo/local"])

        try putTheLogBack()
        let value = try await owner.reveal(ref)
        XCTAssertEqual(String(decoding: value, as: UTF8.self), secret)
        XCTAssertEqual(owner.auditEntries().map(\.operation), ["add", "audit", "reveal"])
        XCTAssertTrue(owner.verifyAudit().intact)
    }

    /// A refusal is the other case. It has happened whether or not it can
    /// be written down, and it must not turn into anything else.
    func testARefusalStandsWithoutARecord() throws {
        harness.approver.denyAll()
        try takeTheLogAway()
        let message = assertFails(.denied) { try send() }
        XCTAssertTrue(message.contains("not approved"), message)
        XCTAssertTrue(server.received.isEmpty)

        // The same for a refusal that needs nobody's answer.
        let elsewhere = assertFails(.denied) {
            try harness.call(HTTPCall(ref: try Ref(ref), method: "GET", url: "https://elsewhere.invalid/x"))
        }
        XCTAssertTrue(elsewhere.contains("may only be sent to"), elsewhere)
    }

    /// What could not be written is not passed over in silence. The log
    /// says how much is missing as soon as it can be written again, and
    /// until then it does not pass for intact.
    func testALogThatWasOutOfReachSaysSo() throws {
        harness.approver.denyAll()
        try takeTheLogAway()
        assertFails(.denied) { try send() }
        assertFails(.denied) { try send() }
        XCTAssertFalse(try harness.call(VerifyAudit()).intact)

        // The log is back as it was, whole on disk, and nothing new has
        // happened. Looking at it is enough.
        try putTheLogBack()
        let entries = try harness.call(ReadAudit()).entries
        XCTAssertEqual(entries.map(\.operation), ["add", "audit"])
        XCTAssertEqual(entries.last?.outcome, .failed)
        XCTAssertEqual(entries.last?.requester, Brand.name)
        XCTAssertTrue(
            entries.last?.detail?.hasPrefix("the log could not be written: 2 entries are missing from ") == true,
            entries.last?.detail ?? "")
        // Said once, and the note is part of the chain like any entry.
        XCTAssertEqual(try harness.call(ReadAudit()).entries.count, 2)
        let check = try harness.call(VerifyAudit())
        XCTAssertTrue(check.intact, check.problem ?? "")
        XCTAssertEqual(check.entries, 2)
    }

    /// A log that can be read and not written looks whole on disk. The
    /// daemon knows what it could not write, and says so when asked.
    func testALogThatCannotBeWrittenDoesNotPassForIntact() throws {
        try XCTSkipIf(getuid() == 0, "nothing is out of reach for root")
        harness.approver.denyAll()
        let log = harness.paths.auditLog
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: log.path)
        assertFails(.denied) { try send() }

        // On disk nothing is wrong: one entry, and its head.
        var check = try harness.call(VerifyAudit())
        XCTAssertFalse(check.intact)
        XCTAssertEqual(check.entries, 1)
        XCTAssertTrue(check.problem?.hasPrefix("the log could not be written: 1 entry is missing from ") == true, check.problem ?? "")

        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: log.path)
        check = try harness.call(VerifyAudit())
        XCTAssertTrue(check.intact, check.problem ?? "")
        XCTAssertEqual(try harness.call(ReadAudit()).entries.map(\.operation), ["add", "audit"])
    }

    /// An answer that held the secret is written down after the fact, so
    /// a log that cannot be written does not undo it. What it ends has
    /// ended all the same, and the log says an entry is missing.
    func testAnApprovalEndsAlsoWhenTheMaskedAnswerCannotBeWrittenDown() throws {
        server.isQuiet = false
        let harness = self.harness!
        let call = HTTPCall(ref: try Ref(ref), method: "GET", url: server.origin + "/hold")
        let answer = Answer()
        let answered = expectation(description: "the request was answered")
        Thread.detachNewThread {
            answer.set(Result { try harness.call(call) })
            answered.fulfill()
        }
        // The use is in the log and the request is with the service,
        // which sends the credential back and then waits.
        let deadline = Date().addingTimeInterval(10)
        while server.received.isEmpty, Date() < deadline { usleep(20_000) }
        XCTAssertEqual(server.received.count, 1)
        try takeTheLogAway()
        server.release()
        wait(for: [answered], timeout: 15)

        let reply = try XCTUnwrap(answer.result).get()
        XCTAssertEqual(reply.status, 200)
        XCTAssertTrue(String(decoding: reply.body, as: UTF8.self).contains("auth: Bearer [redacted by credvalet]"))
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty)

        try putTheLogBack()
        let entries = try harness.call(ReadAudit()).entries
        XCTAssertEqual(entries.map(\.operation), ["add", "http", "audit"])
        XCTAssertTrue(entries[2].detail?.hasPrefix("the log could not be written: 1 entry is missing from ") == true, entries[2].detail ?? "")
        // And the next request says why it asks.
        server.isQuiet = true
        _ = try send()
        XCTAssertTrue(harness.approver.requests.last?.details.contains { $0.contains("contained the secret") } == true)
    }
}

/// What a request made on another thread came back with.
private final class Answer: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<HTTPCall.Reply, Error>?

    var result: Result<HTTPCall.Reply, Error>? { lock.withLock { value } }
    func set(_ result: Result<HTTPCall.Reply, Error>) { lock.withLock { value = result } }
}
