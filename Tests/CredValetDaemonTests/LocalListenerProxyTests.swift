import XCTest
import CredValetCore
@testable import CredValetDaemon

/// The same through the proxy: a command holds a placeholder, and the
/// secret is put in on the way to a plain-http host on this machine.
final class LocalListenerProxyTests: XCTestCase {
    private var harness: Harness!
    private var listeners: [ListenerProcess] = []
    private let secret = "sk-test-FAKE-0123456789abcdef"
    private let curl = "/usr/bin/curl"

    override func setUpWithError() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: ListenerProcess.python), "needs python3")
        harness = try Harness(proxy: true)
    }

    override func tearDown() {
        for listener in listeners { listener.stop() }
        harness?.stop()
    }

    private func listener(family: Int = 4, port: Int = 0) throws -> ListenerProcess {
        let listener = try ListenerProcess(family: family, port: port)
        listeners.append(listener)
        return listener
    }

    /// Asks for `url` with the record's placeholder, through the proxy,
    /// and prints the answer followed by its status.
    private func fetch(_ url: String) throws -> Harness.RunResult {
        try harness.run(
            ["/bin/sh", "-c", "\(curl) -sS --max-time 20 -w '%{http_code}' -H \"Authorization: Bearer $KEY\" '\(url)'"],
            bindings: ["KEY": "demo/dev"])
    }

    func testTheCommandsPromptNamesWhoListensWhereItsSecretMayGo() throws {
        let server = try listener()
        try harness.add("demo/dev", secret: secret, hosts: ["http://127.0.0.1:\(server.port)"], auth: .bearer)
        harness.approver.forget()

        let result = try fetch("http://127.0.0.1:\(server.port)/v1/models")
        XCTAssertTrue(result.output.hasSuffix("200"), result.output + result.error)
        XCTAssertTrue(server.received.contains("Authorization: Bearer \(secret)"))

        // One prompt, for the command, and it says who holds the port.
        XCTAssertEqual(harness.approver.requests.count, 1)
        let details = try XCTUnwrap(harness.approver.requests.first).details
        let line = try XCTUnwrap(details.first { $0.hasPrefix("listening on 127.0.0.1:\(server.port): ") }, "\(details)")
        XCTAssertTrue(line.contains("pid \(server.pid)"), line)
    }

    func testNothingListeningIsRefused() throws {
        let port = try freeLoopbackPort()
        try harness.add("demo/dev", secret: secret, hosts: ["http://127.0.0.1:\(port)"], auth: .bearer)
        harness.approver.forget()

        let result = try fetch("http://127.0.0.1:\(port)/x")
        XCTAssertTrue(result.output.contains("nothing is listening on http://127.0.0.1:\(port)"), result.output)
        XCTAssertTrue(result.output.hasSuffix("502"), result.output)
        // The command was asked about. The request that goes nowhere was not.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(try harness.call(ReadAudit(limit: 1)).entries.last?.outcome, .failed)
    }

    /// A listener that was not there when the command was approved is
    /// asked about when the first request is on its way to it.
    func testAListenerThatAppearsLaterIsAskedAbout() throws {
        let port = try freeLoopbackPort()
        try harness.add("demo/dev", secret: secret, hosts: ["http://127.0.0.1:\(port)"], auth: .bearer)
        // The command is approved while nothing listens.
        _ = try harness.run(["/usr/bin/true"], bindings: ["KEY": "demo/dev"])
        harness.approver.forget()

        let server = try listener(port: port)
        let result = try fetch("http://127.0.0.1:\(port)/v1/models")
        XCTAssertTrue(result.output.hasSuffix("200"), result.output + result.error)
        XCTAssertEqual(harness.approver.requests.count, 1)
        let prompt = try XCTUnwrap(harness.approver.requests.first)
        XCTAssertEqual(prompt.action, "send GET http://127.0.0.1:\(port)/v1/models with demo/dev")
        XCTAssertTrue(prompt.details.contains { $0.hasPrefix("listening on 127.0.0.1:\(port): ") && $0.contains("pid \(server.pid)") }, "\(prompt.details)")
        XCTAssertTrue(prompt.details.contains { $0.hasPrefix("from the command: ") })

        // Remembered, for that program.
        _ = try fetch("http://127.0.0.1:\(port)/again")
        XCTAssertEqual(harness.approver.requests.count, 1)
    }

    func testAChangedListenerEndsWhatACommandWasApprovedFor() throws {
        let first = try listener()
        let port = first.port
        try harness.add("demo/dev", secret: secret, hosts: ["http://127.0.0.1:\(port)"], auth: .bearer)
        harness.approver.forget()

        XCTAssertTrue(try fetch("http://127.0.0.1:\(port)/x").output.hasSuffix("200"))
        XCTAssertEqual(harness.approver.requests.count, 1)

        first.stop()
        let second = try listener(port: port)
        let result = try fetch("http://127.0.0.1:\(port)/y")
        XCTAssertTrue(result.output.hasSuffix("200"), result.output + result.error)
        // The command needs no new yes. The program on the port does.
        XCTAssertEqual(harness.approver.requests.count, 2)
        let prompt = try XCTUnwrap(harness.approver.requests.dropFirst().first)
        XCTAssertEqual(prompt.action, "send GET http://127.0.0.1:\(port)/y with demo/dev")
        XCTAssertTrue(prompt.details.contains { $0.hasPrefix("listening on ") && $0.contains("pid \(second.pid)") }, "\(prompt.details)")
        XCTAssertTrue(prompt.details.contains { $0.contains("not the program") && $0.contains("pid \(first.pid)") }, "\(prompt.details)")
        XCTAssertTrue(second.received.contains("Bearer \(secret)"))
    }

    func testLocalhostHeldByTwoProgramsIsRefused() throws {
        let real = try EchoServer()
        defer { real.stop() }
        let squatter = try listener(family: 6, port: real.port)
        try harness.add("demo/dev", secret: secret, hosts: ["http://localhost:\(real.port)"], auth: .bearer)

        let result = try fetch("http://localhost:\(real.port)/v1/models")
        XCTAssertTrue(result.output.hasSuffix("403"), result.output)
        XCTAssertTrue(result.output.contains("pid \(squatter.pid)"), result.output)
        XCTAssertTrue(real.received.isEmpty)
        XCTAssertEqual(squatter.received, "")
    }

    func testAListenerSwappedAfterTheLookGetsNothing() throws {
        let named = try listener()
        let port = named.port
        // A rule that asks about each request gives the test a moment
        // between the look and the connection.
        try harness.add(
            "demo/dev", secret: secret, hosts: ["http://127.0.0.1:\(port)"], auth: .bearer,
            rules: [try AccessRule(parsing: "ask GET /v1/**")])

        let trap = Mailbox<Trap>()
        harness.approver.answer { request in
            if request.action.hasPrefix("send ") {
                named.stop()
                if let swapped = try? Trap(port: port) { trap.put(swapped) }
            }
            return .approved(remember: request.rememberable)
        }
        let result = try fetch("http://127.0.0.1:\(port)/v1/models")
        let swapped = try XCTUnwrap(trap.take(timeout: 1), "the port could not be taken over")
        defer { swapped.stop() }

        XCTAssertTrue(result.output.hasSuffix("502"), result.output + result.error)
        usleep(200_000)
        XCTAssertTrue(swapped.received.isEmpty, "\(swapped.received.count) bytes reached the program that took the port")
        XCTAssertEqual(try harness.call(ReadAudit(limit: 1)).entries.last?.outcome, .denied)
    }
}
