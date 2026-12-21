import XCTest
import CredValetCore
@testable import CredValetDaemon
@testable import CredValetMCP

/// What a person's rules mean for an agent, end to end: the tools, a
/// daemon with its proxy on, and a service on the loopback address.
///
/// The other tests of this target run without the proxy, where a command
/// can only be handed the value. These are about the way a record with
/// hosts is used by default: the command holds a placeholder, the daemon
/// decides each request, and nothing an agent can ask for gets it the
/// value instead.
final class RuleTests: XCTestCase {
    private var harness: DaemonHarness!
    private var server: EchoServer!
    private var session: MCPSession!
    private let secret = Fixture.secret
    private let curl = "/usr/bin/curl"

    override func setUpWithError() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        harness = try DaemonHarness(proxy: true)
        server = try EchoServer()
        try harness.add("demo/local", secret: secret, hosts: [server.origin], auth: .bearer, envName: "LOCAL_KEY")
        harness.approver.forget()
        session = try MCPSession(tools: harness.tools())
    }

    override func tearDown() {
        harness?.approver.approveAll()
        if let session {
            XCTAssertTrue(session.finish(), "the server did not return when its input ended")
            XCTAssertEqual(session.protocolViolations, [])
        }
        server?.stop()
        harness?.stop()
    }

    private func sh(_ script: String) -> JSON { ["/bin/sh", "-c", .string(script)] }

    /// A request of a command that was given `demo/local`, written the way
    /// a program writes it: with what it holds in the variable.
    private func request(_ method: String, _ path: String, show: String = "-o /dev/null -w '%{http_code}'") -> JSON {
        sh("\(curl) -sS -X \(method) \(show) -H \"Authorization: Bearer $LOCAL_KEY\" '\(server.origin)\(path)'")
    }

    private func edit(_ ref: String, _ change: (inout RecordChanges) throws -> Void) throws {
        var changes = RecordChanges()
        try change(&changes)
        _ = try harness.call(Edit(ref: try Ref(ref), changes: changes))
    }

    // MARK: - A command that makes requests

    func testACommandHoldsAPlaceholderAndTheServiceGetsTheSecret() throws {
        let reply = session.call("credvalet_run", [
            "command": sh("echo \"held=$LOCAL_KEY\"; \(curl) -sS -H \"Authorization: Bearer $LOCAL_KEY\" '\(server.origin)/v1/models?limit=2'"),
            "with": ["demo/local"],
        ])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["exit_code"], 0, reply.text)
        XCTAssertEqual(reply["delivered_by"], ["LOCAL_KEY": "proxy"])

        // The command never had the secret, so there was nothing for it
        // to print, encode or send somewhere else.
        let output = reply["stdout"]?.string ?? ""
        XCTAssertTrue(output.contains("held=credvalet-placeholder-"), output)
        XCTAssertFalse(reply.text.contains(secret), "the secret came back to the agent")
        // The service got it, in the request the command wrote, and its
        // echo was taken out of the answer on the way back.
        let seen = try XCTUnwrap(server.received.last)
        XCTAssertEqual(seen.target, "/v1/models?limit=2")
        XCTAssertEqual(seen.headers["authorization"], "Bearer \(secret)")
        XCTAssertTrue(output.contains("Bearer [redacted by credvalet]"), output)

        // The person was asked about a command that gets a placeholder,
        // not about handing anything over.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.handsOver, false)
        XCTAssertTrue(harness.approver.requests.first?.details.contains { $0.contains("gets a placeholder for LOCAL_KEY") } ?? false)
    }

    func testTheRulesOfARecordDecideEachRequestOfACommand() throws {
        try edit("demo/local") {
            $0.rules = [try AccessRule(parsing: "deny DELETE /v1/**"), try AccessRule(parsing: "ask POST /v1/charges")]
        }
        harness.approver.forget()
        // An answer that held the secret would end the approval of the
        // command, and the next run would be asked about again.
        server.isQuiet = true

        var reply = session.call("credvalet_run", ["command": request("DELETE", "/v1/things/1", show: "-w '%{http_code}'"), "with": ["demo/local"]])
        XCTAssertFalse(reply.isError, reply.text)
        var output = reply["stdout"]?.string ?? ""
        XCTAssertTrue(output.contains("blocked by rule: deny DELETE /v1/**"), output)
        XCTAssertTrue(output.hasSuffix("403"), output)
        XCTAssertTrue(server.received.isEmpty, "a request the rule forbids was sent")

        // What no rule is about goes through.
        reply = session.call("credvalet_run", ["command": request("GET", "/v1/things"), "with": ["demo/local"]])
        XCTAssertEqual(reply["stdout"], "200", reply.text)
        XCTAssertEqual(server.received.last?.headers["authorization"], "Bearer \(secret)")

        // A rule that asks is put to the person for that one request,
        // though the command was approved before.
        harness.approver.forget()
        reply = session.call("credvalet_run", ["command": request("POST", "/v1/charges"), "with": ["demo/local"]])
        XCTAssertEqual(reply["stdout"], "200", reply.text)
        XCTAssertEqual(harness.approver.requests.map(\.action), ["send POST \(server.origin)/v1/charges with demo/local"])
        XCTAssertEqual(harness.approver.requests.first?.rememberable, false)

        let before = server.received.count
        harness.approver.denyAll()
        reply = session.call("credvalet_run", ["command": request("POST", "/v1/charges"), "with": ["demo/local"]])
        output = reply["stdout"]?.string ?? ""
        XCTAssertEqual(output, "403", reply.text)
        XCTAssertEqual(server.received.count, before, "a request the person refused was sent")
    }

    func testARateLimitCountsTheRequestsOfACommandAndTheOnesOfTheTool() throws {
        _ = try harness.call(AddRule(host: "*", rule: try AccessRule(parsing: "limit * /v1/** 3/min")))
        harness.approver.forget()
        server.isQuiet = true

        // Two from a command, through the proxy.
        var reply = session.call("credvalet_run", [
            "command": sh("for n in 1 2; do \(curl) -sS -o /dev/null -w '%{http_code} ' -H \"Authorization: Bearer $LOCAL_KEY\" '\(server.origin)/v1/n'; done"),
            "with": ["demo/local"],
        ])
        XCTAssertEqual(reply["stdout"], "200 200 ", reply.text)
        // One from the tool that makes requests itself.
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/models")])
        XCTAssertEqual(reply["status"], 200, reply.text)
        XCTAssertEqual(server.received.count, 3)

        // The limit is one limit: neither way gets another request out.
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/models")])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("rate limit reached: limit * /v1/** 3/min"), reply.text)
        reply = session.call("credvalet_run", ["command": request("GET", "/v1/n", show: "-w '%{http_code}'"), "with": ["demo/local"]])
        let output = reply["stdout"]?.string ?? ""
        XCTAssertTrue(output.contains("rate limit reached: limit * /v1/** 3/min"), output)
        XCTAssertTrue(output.hasSuffix("403"), output)
        XCTAssertEqual(server.received.count, 3, "a request beyond the limit was sent")
        XCTAssertEqual(session.call("credvalet_check", ["use": "http", "url": .string(server.origin + "/v1/models")])["decision"], "deny")

        // What the rule does not match is not limited by it.
        XCTAssertEqual(session.call("credvalet_http", ["url": .string(server.origin + "/other")])["status"], 200)
    }

    // MARK: - The tool that makes requests

    func testTheRulesOfARecordDecideEachRequestOfTheTool() throws {
        try edit("demo/local") {
            $0.rules = [
                try AccessRule(parsing: "deny DELETE /v1/**"),
                try AccessRule(parsing: "ask POST /v1/charges"),
                try AccessRule(parsing: "allow GET /v1/models/**"),
            ]
        }
        harness.approver.forget()
        server.isQuiet = true

        // Allowed by rule: nobody is asked, though the record would ask.
        var reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/models/x")])
        XCTAssertEqual(reply["status"], 200, reply.text)
        XCTAssertTrue(harness.approver.requests.isEmpty)

        let before = server.received.count
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/things/1"), "method": "DELETE"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("blocked by rule: deny DELETE /v1/**"), reply.text)
        // A path that tries to look like an allowed one.
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/models/..%2Fthings/1"), "method": "DELETE"])
        XCTAssertTrue(reply.isError, reply.text)
        XCTAssertEqual(server.received.count, before, "a request the rule forbids was sent")
        XCTAssertTrue(harness.approver.requests.isEmpty, "nobody is asked about what a rule forbids")

        // Asked every time, with no "always" on offer.
        for _ in 0..<2 {
            reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/charges"), "method": "POST"])
            XCTAssertEqual(reply["status"], 200, reply.text)
        }
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertTrue(harness.approver.requests.allSatisfy { !$0.rememberable })

        // And the answer to "would this be allowed" is the same one.
        func decision(_ method: String, _ path: String) -> JSON? {
            session.call("credvalet_check", ["use": "http", "method": .string(method), "url": .string(server.origin + path)])["decision"]
        }
        XCTAssertEqual(decision("GET", "/v1/models/a"), "allow")
        XCTAssertEqual(decision("DELETE", "/v1/x"), "deny")
        XCTAssertEqual(decision("POST", "/v1/charges"), "ask")
    }

    func testARuleForAllRecordsStopsTheToolAndACommand() throws {
        _ = try harness.call(AddRule(host: "*", rule: try AccessRule(parsing: "deny DELETE /**")))
        harness.approver.forget()
        server.isQuiet = true

        var reply = session.call("credvalet_http", ["url": .string(server.origin + "/things/1"), "method": "DELETE"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("blocked by rule: deny DELETE /**"), reply.text)

        reply = session.call("credvalet_run", ["command": request("DELETE", "/things/1", show: "-w '%{http_code}'"), "with": ["demo/local"]])
        let output = reply["stdout"]?.string ?? ""
        XCTAssertTrue(output.contains("blocked by rule: deny DELETE /**"), output)
        XCTAssertTrue(server.received.isEmpty, "a request the rule forbids was sent")
    }

    // MARK: - No way round

    /// With the value in its environment a command makes its requests
    /// itself: no host, rule or limit of the record applies to them, and
    /// it can print the value in a form the mask does not know. So that is
    /// not open to a record that is used in requests, whatever the agent
    /// asks for.
    func testAnAgentCannotHaveARecordWithHostsHandedToItsCommand() throws {
        try edit("demo/local") { $0.rules = [try AccessRule(parsing: "deny DELETE /**")] }
        harness.approver.forget()
        let spaced = secret.map(String.init).joined(separator: " ")
        let leak: JSON = sh(#"printf %s "$LOCAL_KEY" | sed 's/./& /g'"#)

        func assertRefused(_ reply: ToolReply, line: UInt = #line) {
            XCTAssertTrue(reply.isError, reply.text, line: line)
            XCTAssertTrue(reply.text.contains("may not be handed to a program"), reply.text, line: line)
            XCTAssertFalse(reply.text.contains(secret), line: line)
            XCTAssertFalse(reply.text.contains(spaced), "the value came back in a form the mask does not know", line: line)
        }

        assertRefused(session.call("credvalet_run", ["command": leak, "with": ["demo/local"], "mode": "environment"]))
        XCTAssertTrue(harness.approver.requests.isEmpty, "the person is not asked for what the record does not allow")
        XCTAssertEqual(session.call("credvalet_check", ["use": "environment", "ref": "demo/local"])["decision"], "deny")

        // A session covers the record's requests. It is not a way to the
        // value either.
        server.isQuiet = true
        var reply = session.call("credvalet_session", ["refs": ["demo/local"], "minutes": 10])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.handsOver, false)
        // The line about what a yes covers. (Another names the test's own
        // server, which listens on a plain-http port of this machine.)
        XCTAssertEqual(harness.approver.requests.first?.details.first, "This covers requests made through credvalet.")
        harness.approver.forget()

        assertRefused(session.call("credvalet_run", ["command": leak, "with": ["demo/local"], "mode": "environment"]))

        // What the session is for goes on without a question: a command
        // that holds a placeholder, under the record's rules.
        reply = session.call("credvalet_run", ["command": leak, "with": ["demo/local"]])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertTrue(reply["stdout"]?.string?.hasPrefix("c r e d v a l e t - p l a c e h o l d e r -") ?? false, reply.text)
        reply = session.call("credvalet_run", ["command": request("DELETE", "/v1/things/1", show: "-w '%{http_code}'"), "with": ["demo/local"]])
        XCTAssertTrue(reply["stdout"]?.string?.contains("blocked by rule: deny DELETE /**") ?? false, reply.text)
        XCTAssertEqual(session.call("credvalet_http", ["url": .string(server.origin + "/v1/things")])["status"], 200)
        XCTAssertTrue(harness.approver.requests.isEmpty, "the session should have covered these")
        XCTAssertFalse(server.received.contains { $0.method == "DELETE" })
    }

    /// A record that came with hosts and no way to attach the secret can
    /// be handed to programs. An agent that then says where and how it is
    /// sent does not get a record that is both.
    func testARecordAnAgentMakesUsableInRequestsIsNoLongerHandedOver() throws {
        try harness.add("demo/plain", secret: secret, envName: "PLAIN_KEY")
        XCTAssertEqual(session.call("credvalet_describe", ["ref": "demo/plain"])["may_go_in_environment"], true)
        harness.approver.forget()

        // The edit is asked for by a client, as a tool or the command
        // line of an agent would.
        try edit("demo/plain") {
            $0.hosts = [server.origin]
            $0.auth = .bearer
        }
        let prompt = try XCTUnwrap(harness.approver.requests.first)
        XCTAssertTrue(prompt.details.contains { $0.hasPrefix("may be handed to programs: false") }, "\(prompt.details)")

        let described = session.call("credvalet_describe", ["ref": "demo/plain"])
        XCTAssertEqual(described["may_go_in_environment"], false)
        XCTAssertEqual(described["uses"], ["http", "proxy"])
        let reply = session.call("credvalet_run", [
            "command": sh(#"printf %s "$PLAIN_KEY""#), "with": ["demo/plain"], "mode": "environment",
        ])
        XCTAssertTrue(reply.isError, reply.text)
        XCTAssertTrue(reply.text.contains("may not be handed to a program"), reply.text)
    }
}
