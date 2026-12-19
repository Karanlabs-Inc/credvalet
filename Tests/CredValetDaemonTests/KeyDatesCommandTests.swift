import XCTest
import CredValetCore
@testable import CredValetDaemon

/// `credvalet test`, `review` and the dates in `add`, `set`, `edit`, `show` and
/// `find`, run as the program a person or an agent runs.
final class KeyDatesCommandTests: XCTestCase {
    private var harness: Harness!
    private var server: EchoServer!
    private let secret = "sk-test-FAKE-0123456789abcdef"

    override func setUpWithError() throws {
        harness = try Harness()
        server = try EchoServer()
        try harness.add("demo/local", secret: secret, hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
    }

    override func tearDown() {
        server.stop()
        harness.stop()
    }

    private struct Printed {
        var status: Int32
        var output: String
        var error: String
    }

    private func credvalet(_ arguments: [String], input: String? = nil) throws -> Printed {
        let process = Process()
        process.executableURL = Bundle(for: Harness.self).bundleURL.deletingLastPathComponent().appendingPathComponent("credvalet")
        process.arguments = arguments
        // UTC, so that a day is the same day wherever the tests run.
        process.environment = ["CREDVALET_HOME": harness.home.path, "PATH": "/usr/bin:/bin", "TZ": "UTC"]
        let output = Foundation.Pipe(), error = Foundation.Pipe(), stdin = Foundation.Pipe()
        process.standardOutput = output
        process.standardError = error
        process.standardInput = stdin
        try process.run()
        if let input { stdin.fileHandleForWriting.write(Data(input.utf8)) }
        try stdin.fileHandleForWriting.close()
        let printed = output.fileHandleForReading.readDataToEndOfFile()
        let complaints = error.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let result = Printed(
            status: process.terminationStatus, output: String(decoding: printed, as: UTF8.self),
            error: String(decoding: complaints, as: UTF8.self))
        // Whatever the command is, it prints no value.
        XCTAssertFalse((result.output + result.error).contains(secret), "\(arguments)")
        return result
    }

    private func day(_ daysFromNow: Int) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .current
        let date = calendar.date(byAdding: .day, value: daysFromNow, to: Date()) ?? Date()
        return Timestamp.day(date, timeZone: calendar.timeZone)
    }

    func testAKeyIsTestedWithARequestThatIsNamed() throws {
        let taken = try credvalet(["test", "demo/local", "--url", server.origin + "/status/200"])
        XCTAssertEqual(taken.status, 0, taken.error)
        XCTAssertEqual(taken.output, """
            demo/local  works: the service took the key
              asked   GET \(server.origin)/status/200 → HTTP 200

            """)
        // The request was made with the credential, as any other is.
        XCTAssertEqual(server.received.last?.headers["authorization"], "Bearer \(secret)")
        XCTAssertEqual(server.received.last?.method, "GET")

        let refused = try credvalet(["test", "demo/local", "--url", server.origin + "/status/401"])
        XCTAssertEqual(refused.status, 1)
        XCTAssertTrue(refused.output.hasPrefix("demo/local  refused: the service turned the key away\n"), refused.output)

        let limited = try credvalet(["test", "demo/local", "--url", server.origin + "/status/403"])
        XCTAssertEqual(limited.status, 0)
        XCTAssertTrue(limited.output.hasPrefix("demo/local  limited: "), limited.output)

        let unclear = try credvalet(["test", "demo/local", "--url", server.origin + "/status/503"])
        XCTAssertEqual(unclear.status, 2)
        XCTAssertTrue(unclear.output.hasPrefix("demo/local  unclear: this answer says nothing about the key\n"), unclear.output)

        // Each of them is in the log as a use of the record, and on it.
        let log = try harness.call(ReadAudit()).entries.filter { $0.operation == "http" }
        XCTAssertEqual(log.count, 4)
        XCTAssertTrue(log.allSatisfy { $0.records == ["demo/local"] })
        XCTAssertNotNil(try harness.call(Describe(ref: try Ref("demo/local"))).lastUsedAt)
    }

    func testATestIsHeldToWhatTheRecordAllows() throws {
        // A URL that is not one of the record's hosts is not asked.
        let elsewhere = try credvalet(["test", "demo/local", "--url", "https://example.com/me"])
        XCTAssertEqual(elsewhere.status, 2, elsewhere.output + elsewhere.error)
        XCTAssertTrue(elsewhere.output.hasPrefix("demo/local  not tested: demo/local may only be sent to "), elsewhere.output)
        XCTAssertTrue(server.received.isEmpty)

        // The person says no: no request, and no verdict made up.
        harness.approver.denyAll()
        let denied = try credvalet(["test", "demo/local", "--url", server.origin + "/status/200", "--json"])
        XCTAssertEqual(denied.status, 2)
        let outcomes = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(denied.output.utf8)) as? [[String: Any]])
        XCTAssertEqual(outcomes.first?["result"] as? String, "not-tested")
        XCTAssertNil(outcomes.first?["status"])
        XCTAssertTrue(server.received.isEmpty)
    }

    func testARecordWithNoKnownRequestIsNotGuessedAt() throws {
        try harness.add("demo/nowhere", secret: secret)
        let unknown = try credvalet(["test", "demo/local"])
        XCTAssertEqual(unknown.status, 2)
        XCTAssertTrue(unknown.output.contains("not tested: CredValet knows no harmless request for a record without a service."), unknown.output)
        XCTAssertTrue(unknown.output.contains("credvalet test demo/local --url"), unknown.output)

        let unsendable = try credvalet(["test", "demo/nowhere"])
        XCTAssertEqual(unsendable.status, 2)
        XCTAssertTrue(unsendable.output.contains("not tested: it is not a credential that is sent in requests"), unsendable.output)
        XCTAssertTrue(server.received.isEmpty)

        XCTAssertEqual(try credvalet(["test", "demo/missing"]).status, 66)
        XCTAssertNotEqual(try credvalet(["test"]).status, 0)
        XCTAssertNotEqual(try credvalet(["test", "demo/local", "demo/nowhere", "--url", server.origin]).status, 0)
    }

    func testTheServicesThatCanBeTestedAreMarked() throws {
        let listed = try credvalet(["services", "--json"])
        XCTAssertEqual(listed.status, 0, listed.error)
        let services = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(listed.output.utf8)) as? [[String: Any]])
        let testable = Set(services.filter { $0["test"] as? Bool == true }.compactMap { $0["id"] as? String })
        XCTAssertEqual(testable, Set(ServiceCatalog.servicesWithProbe))
        XCTAssertTrue(try credvalet(["services"]).output.contains("TEST"))
    }

    func testDatesAreGivenAndShownAsAPersonWritesThem() throws {
        let added = try credvalet(["add", "demo/dated", "--stdin", "--expires", day(12)], input: secret + "\n")
        XCTAssertEqual(added.status, 0, added.error)
        XCTAssertEqual(harness.approver.requests.last?.details.contains { $0.hasPrefix("expires: ") }, true)

        var shown = try credvalet(["show", "demo/dated"])
        XCTAssertTrue(shown.output.contains("expires    \(day(12)) (in 12 days)"), shown.output)
        XCTAssertTrue(shown.output.contains("last used  never"), shown.output)

        // A length of time from now, and no date at all.
        XCTAssertEqual(try credvalet(["edit", "demo/dated", "--expires", "3d"]).status, 0)
        shown = try credvalet(["show", "demo/dated"])
        XCTAssertTrue(shown.output.contains("expires    \(day(3)) (in 3 days)"), shown.output)
        XCTAssertEqual(try credvalet(["edit", "demo/dated", "--expires", "never"]).status, 0)
        XCTAssertFalse(try credvalet(["show", "demo/dated"]).output.contains("expires"))

        // Something that is no date is refused before anything is asked.
        harness.approver.forget()
        let bad = try credvalet(["edit", "demo/dated", "--expires", "someday"])
        XCTAssertNotEqual(bad.status, 0)
        XCTAssertTrue(bad.error.contains("is not a date"), bad.error)
        XCTAssertTrue(harness.approver.requests.isEmpty)

        // A new value: the old date goes, and the person is told.
        XCTAssertEqual(try credvalet(["edit", "demo/dated", "--expires", day(40)]).status, 0)
        let replaced = try credvalet(["set", "demo/dated", "--stdin"], input: "sk-test-FAKE-rotated-value-1\n")
        XCTAssertEqual(replaced.status, 0, replaced.error)
        XCTAssertTrue(replaced.error.contains(day(40)), replaced.error)
        XCTAssertNil(try harness.call(Describe(ref: try Ref("demo/dated"))).expiresAt)
        let dated = try credvalet(["set", "demo/dated", "--stdin", "--expires", "1y"], input: "sk-test-FAKE-rotated-value-2\n")
        XCTAssertEqual(dated.status, 0, dated.error)
        XCTAssertNotNil(try harness.call(Describe(ref: try Ref("demo/dated"))).expiresAt)

        // After a use, the day of it.
        _ = try harness.call(HTTPCall(ref: try Ref("demo/local"), url: server.origin + "/v1/me"))
        XCTAssertTrue(try credvalet(["show", "demo/local"]).output.contains("last used  \(day(0)) (today)"))
    }

    func testAReviewListsWhatNeedsAttentionMostUrgentFirst() throws {
        // Nothing to say: no table, and a good ending.
        var review = try credvalet(["review"])
        XCTAssertEqual(review.status, 0, review.error)
        XCTAssertFalse(review.output.contains("demo/local"))
        // The usual list has no column for notes while there are none.
        XCTAssertFalse(try credvalet(["find"]).output.contains("NOTE"))

        XCTAssertEqual(try credvalet(["add", "demo/soon", "--stdin", "--expires", day(5)], input: secret + "\n").status, 0)
        XCTAssertEqual(try credvalet(["add", "demo/later", "--stdin", "--expires", day(200)], input: secret + "\n").status, 0)
        review = try credvalet(["review"])
        XCTAssertEqual(review.status, 0, review.error)
        XCTAssertTrue(review.output.contains("demo/soon"), review.output)
        XCTAssertTrue(review.output.contains("expires in 5 days (\(day(5)))"), review.output)
        XCTAssertFalse(review.output.contains("demo/later"))
        // What "soon" means is the person's to say.
        XCTAssertTrue(try credvalet(["review", "--soon", "1y"]).output.contains("demo/later"))
        XCTAssertFalse(try credvalet(["review", "--soon", "2d"]).output.contains("demo/soon"))

        // A key that is past its date makes the command fail, for a script.
        var past = RecordChanges()
        past.expiresAt = Date().addingTimeInterval(-10 * Lifecycle.day)
        _ = try harness.call(Edit(ref: try Ref("demo/local"), changes: past))
        review = try credvalet(["review"])
        XCTAssertEqual(review.status, 1)
        let lines = review.output.split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.dropFirst().map { $0.split(separator: " ").first.map(String.init) }, ["demo/local", "demo/soon"])
        XCTAssertTrue(lines[1].contains("expired 10 days ago"), review.output)

        let listed = try credvalet(["find"])
        XCTAssertTrue(listed.output.contains("NOTE"), listed.output)
        XCTAssertTrue(listed.output.contains("expired"), listed.output)

        let json = try credvalet(["review", "--json"])
        XCTAssertEqual(json.status, 1)
        let entries = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(json.output.utf8)) as? [[String: Any]])
        XCTAssertEqual(entries.compactMap { $0["ref"] as? String }, ["demo/local", "demo/soon"])
    }
}
