import XCTest
import CredValetCore
@testable import CredValetDaemon

/// Stopping the daemon while a client waits for a reply.
final class LifecycleTests: XCTestCase {
    private var harness: Harness!

    override func setUpWithError() throws {
        harness = try Harness()
    }

    override func tearDown() {
        harness.stop()
    }

    /// Starts a request that needs an approval, on a thread of its own,
    /// and returns once the approver has been asked.
    ///
    /// - Parameter outcome: receives what the client was told.
    private func startARequestThatWaits(outcome: Lines) throws {
        let harness = self.harness!
        let thread = Thread {
            do {
                _ = try harness.call(Add(
                    record: RecordDraft(ref: try Ref("demo/slow")),
                    secrets: [SecretInput(value: Data("made-up-FAKE-value".utf8))]))
                outcome.add("stored")
            } catch {
                outcome.add("\(error)")
            }
        }
        thread.start()
        let deadline = Date().addingTimeInterval(10)
        while harness.approver.requests.isEmpty, Date() < deadline { usleep(5_000) }
        XCTAssertEqual(harness.approver.requests.count, 1, "the request never reached the approver")
    }

    private func waitFor(_ outcome: Lines, file: StaticString = #filePath, line: UInt = #line) {
        let deadline = Date().addingTimeInterval(10)
        while outcome.all.isEmpty, Date() < deadline { usleep(5_000) }
        XCTAssertFalse(outcome.all.isEmpty, "the client never got a reply", file: file, line: line)
    }

    func testStoppingWaitsForARequestThatIsBeingAnswered() throws {
        let release = DispatchSemaphore(value: 0)
        harness.approver.answer { _ in
            release.wait()
            return .denied(reason: "declined")
        }
        let outcome = Lines()
        try startARequestThatWaits(outcome: outcome)
        XCTAssertFalse(harness.daemon.requestsUnderWay.waitUntilNone(timeout: 0))

        // The answer comes a little later, as it does when the app
        // refuses what is waiting because it is about to quit.
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { release.signal() }
        let started = Date()
        harness.daemon.stop(grace: 10)
        let waited = Date().timeIntervalSince(started)

        XCTAssertGreaterThan(waited, 0.25, "stop returned before the request was answered")
        XCTAssertLessThan(waited, 5, "stop waits until the reply is out, not for the whole grace period")
        XCTAssertTrue(harness.daemon.requestsUnderWay.waitUntilNone(timeout: 0), "the reply was written before stop returned")
        waitFor(outcome)
        XCTAssertEqual(outcome.all, ["not approved: declined"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: harness.paths.socket.path))
    }

    func testStoppingDoesNotWaitLongerThanItWasTold() throws {
        let release = DispatchSemaphore(value: 0)
        harness.approver.answer { _ in
            release.wait()
            return .denied(reason: "declined")
        }
        let outcome = Lines()
        try startARequestThatWaits(outcome: outcome)

        let started = Date()
        harness.daemon.stop(grace: 0.2)
        let waited = Date().timeIntervalSince(started)
        XCTAssertGreaterThan(waited, 0.15)
        XCTAssertLessThan(waited, 3, "a request nobody answers must not keep the daemon from stopping")
        XCTAssertTrue(outcome.all.isEmpty, "nothing was answered yet")

        release.signal()
        waitFor(outcome)
    }

    func testWithoutAGracePeriodStoppingDoesNotWait() throws {
        let release = DispatchSemaphore(value: 0)
        harness.approver.answer { _ in
            release.wait()
            return .denied(reason: "declined")
        }
        let outcome = Lines()
        try startARequestThatWaits(outcome: outcome)

        let started = Date()
        harness.daemon.stop()
        XCTAssertLessThan(Date().timeIntervalSince(started), 1)

        release.signal()
        waitFor(outcome)
    }

    func testNothingUnderWayMeansNothingToWaitFor() throws {
        _ = try harness.call(Status())
        // The reply is written before the request stops counting, so the
        // count may still be one for an instant after the client has it.
        XCTAssertTrue(harness.daemon.requestsUnderWay.waitUntilNone(timeout: 5))
        let started = Date()
        harness.daemon.stop(grace: 10)
        XCTAssertLessThan(Date().timeIntervalSince(started), 1)
    }

    func testNewConnectionsAreRefusedOnceStoppingHasBegun() throws {
        harness.daemon.stop(grace: 1)
        XCTAssertThrowsError(try harness.call(Status()))
    }
}

/// Collects lines written from any thread.
final class Lines: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []

    var all: [String] { lock.withLock { lines } }

    func add(_ line: String) {
        lock.withLock { lines.append(line) }
    }
}
