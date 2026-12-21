import XCTest
import CredValetCore
@testable import CredValetDaemon
@testable import CredValetMCP

/// Every tool, end to end: an MCP client, the server, a real daemon on a
/// throwaway vault, and a scripted person who approves or refuses.
final class ToolTests: XCTestCase {
    private var harness: DaemonHarness!
    private var server: EchoServer!
    private var session: MCPSession!
    private let secret = Fixture.secret

    override func setUpWithError() throws {
        harness = try DaemonHarness()
        server = try EchoServer()
        try harness.add("demo/key", secret: secret, envName: "DEMO_KEY")
        try harness.add("demo/local", secret: secret, title: "Local test service", hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
        session = try MCPSession(tools: harness.tools())
    }

    override func tearDown() {
        harness.approver.approveAll()
        XCTAssertTrue(session.finish(), "the server did not return when its input ended")
        XCTAssertEqual(session.protocolViolations, [])
        server.stop()
        harness.stop()
    }

    private func sh(_ script: String) -> JSON { ["/bin/sh", "-c", .string(script)] }

    private static let stopText = "Stop here and tell the person what you were trying to do. Do not look for another way to get this secret."

    // MARK: - Looking

    func testFindListsWhatExistsAndNeverAValue() throws {
        try harness.add("acme/stripe", title: "Stripe live key", environment: "prod", tags: ["billing"])
        try harness.add("acme/github", environment: "dev")
        try harness.add("acme/hidden", level: .offLimits)
        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("acme/deploy"), kind: .server, fields: ["host": "203.0.113.7", "user": "deploy"]),
            secrets: []))
        harness.approver.forget()

        var reply = session.call("credvalet_find")
        XCTAssertFalse(reply.isError, reply.text)
        var records = reply["records"]?.array ?? []
        XCTAssertEqual(
            records.compactMap { $0["ref"]?.string },
            ["credvalet://acme/deploy", "credvalet://acme/github", "credvalet://acme/stripe", "credvalet://demo/key", "credvalet://demo/local"],
            "everything an agent may know about, by name; a record that is off limits is not there")
        XCTAssertEqual(reply["count"], 5)
        XCTAssertNil(reply["note"])
        XCTAssertFalse(reply.text.contains(secret), "a value came back from find")
        XCTAssertFalse(reply.text.contains("hidden"))

        // What an agent needs to choose one and to use it.
        let stripe = try XCTUnwrap(records.first { $0["ref"] == "credvalet://acme/stripe" })
        XCTAssertEqual(stripe["kind"], "api-key")
        XCTAssertEqual(stripe["title"], "Stripe live key")
        XCTAssertEqual(stripe["service"], "stripe")
        XCTAssertEqual(stripe["environment"], "prod")
        XCTAssertEqual(stripe["env_name"], "STRIPE_SECRET_KEY")
        XCTAssertEqual(stripe["hosts"], ["api.stripe.com", "files.stripe.com"])
        // Sent in requests, so not handed to a command unless a person said so.
        XCTAssertEqual(stripe["uses"], ["http", "proxy"])
        XCTAssertEqual(records.first { $0["ref"] == "credvalet://acme/github" }?["kind"], "token")
        let deploy = try XCTUnwrap(records.first { $0["ref"] == "credvalet://acme/deploy" })
        XCTAssertEqual(deploy["kind"], "server")
        XCTAssertEqual(deploy["uses"], ["ssh"])
        XCTAssertEqual(records.first { $0["ref"] == "credvalet://demo/key" }?["uses"], ["run"])

        // Filters.
        func refs(_ arguments: JSON, line: UInt = #line) -> [String] {
            let reply = session.call("credvalet_find", arguments, line: line)
            XCTAssertFalse(reply.isError, reply.text, line: line)
            return reply["records"]?.array?.compactMap { $0["ref"]?.string } ?? []
        }
        XCTAssertEqual(refs(["query": "stripe acme"]), ["credvalet://acme/stripe"])
        XCTAssertEqual(refs(["query": "credvalet://acme/stripe"]), ["credvalet://acme/stripe"])
        XCTAssertEqual(refs(["service": "github"]), ["credvalet://acme/github"])
        XCTAssertEqual(refs(["environment": "prod"]), ["credvalet://acme/stripe"])
        XCTAssertEqual(refs(["kind": "token"]), ["credvalet://acme/github"])
        XCTAssertEqual(refs(["kind": "api-key", "query": "acme"]), ["credvalet://acme/stripe"])
        XCTAssertEqual(refs(["kind": "apiKey", "query": "acme"]), ["credvalet://acme/stripe"], "the kind is taken however it is spelled")
        XCTAssertEqual(refs(["query": nil, "service": nil]).count, 5, "null is the same as not given")

        reply = session.call("credvalet_find", ["limit": 2])
        records = reply["records"]?.array ?? []
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(reply["note"], "There may be more. Narrow the search or raise limit.")

        reply = session.call("credvalet_find", ["query": "no-such-thing-anywhere"])
        XCTAssertFalse(reply.isError)
        XCTAssertEqual(reply["count"], 0)
        XCTAssertTrue(reply["note"]?.string?.contains("credvalet_save") ?? false, reply.text)

        // Arguments that are wrong are said to be wrong.
        reply = session.call("credvalet_find", ["querry": "stripe"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("has no argument \"querry\""), reply.text)
        XCTAssertTrue(session.call("credvalet_find", ["query": 7]).isError)
        XCTAssertTrue(session.call("credvalet_find", ["limit": "many"]).isError)
        XCTAssertTrue(session.call("credvalet_find", ["limit": .number("2.5")]).isError)
        reply = session.call("credvalet_find", ["kind": "banana"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("api-key"), reply.text)
        XCTAssertTrue(harness.approver.requests.isEmpty, "nobody is asked about a search")
    }

    func testDescribeShowsEverythingButTheValue() throws {
        _ = try harness.call(Add(
            record: RecordDraft(
                ref: try Ref("acme/db"), kind: .login, title: "Billing database", tags: ["billing", "db"],
                fields: ["user": "deploy"], hosts: [server.origin], auth: .bearer, envName: "DB_PASSWORD",
                level: .strict, notes: "rotate monthly"),
            secrets: [SecretInput(value: Data(secret.utf8))]))

        let reply = session.call("credvalet_describe", ["ref": "credvalet://acme/db"])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["ref"], "credvalet://acme/db")
        XCTAssertEqual(reply["kind"], "login")
        XCTAssertEqual(reply["title"], "Billing database")
        XCTAssertEqual(reply["env_name"], "DB_PASSWORD")
        XCTAssertEqual(reply["hosts"], [.string(server.origin)])
        XCTAssertEqual(reply["tags"], ["billing", "db"])
        XCTAssertEqual(reply["protection"], "strict")
        XCTAssertEqual(reply["may_go_in_environment"], false)
        XCTAssertEqual(reply["notes"], "rotate monthly")
        XCTAssertNotNil(reply["updated"]?.string)
        XCTAssertEqual(reply["sent_as"]?["headers"]?["Authorization"], "Bearer {secret}", "the recipe is a template, not a value")

        // A plain field shows its value. A secret one shows its name.
        let fields = reply["fields"]?.array ?? []
        XCTAssertEqual(fields.first { $0["name"] == "user" }, ["name": "user", "secret": false, "value": "deploy"])
        XCTAssertEqual(fields.first { $0["name"] == "password" }, ["name": "password", "secret": true])
        XCTAssertFalse(reply.text.contains(secret), "a value came back from describe")

        // The short form of a name works as well.
        XCTAssertEqual(session.call("credvalet_describe", ["ref": "acme/db"])["ref"], "credvalet://acme/db")

        var missing = session.call("credvalet_describe", ["ref": "acme/nothing"])
        XCTAssertTrue(missing.isError)
        XCTAssertTrue(missing.text.contains("no record named acme/nothing"), missing.text)
        XCTAssertTrue(missing.text.contains("credvalet_find"), missing.text)
        missing = session.call("credvalet_describe")
        XCTAssertTrue(missing.isError)
        XCTAssertTrue(missing.text.contains("needs \"ref\""), missing.text)
        XCTAssertTrue(session.call("credvalet_describe", ["ref": "not a ref!"]).isError)
        XCTAssertTrue(session.call("credvalet_describe", ["ref": ["demo/key"]]).isError)
    }

    func testARecordSaysWhenItsKeyEndsAndWhenItWasLastUsed() throws {
        let soon = Date().addingTimeInterval(5 * Lifecycle.day)
        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("acme/dated"), hosts: [server.origin], auth: .bearer, expiresAt: soon),
            secrets: [SecretInput(value: Data(secret.utf8))]))

        var reply = session.call("credvalet_describe", ["ref": "acme/dated"])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["expires"]?.string.flatMap(Timestamp.date(from:)).map(Timestamp.string(from:)), Timestamp.string(from: soon))
        XCTAssertNil(reply["last_used"])
        // Said in words too, so that the agent can pass it on.
        XCTAssertEqual(reply["attention"]?.array?.count, 1)
        XCTAssertTrue(reply["attention"]?.array?.first?.string?.hasPrefix("expires in ") ?? false, reply.text)
        let listed = session.call("credvalet_find", ["query": "acme/dated"])["records"]?.array?.first
        XCTAssertEqual(listed?["attention"], reply["attention"])

        // A record with nothing to say about it says nothing.
        let quiet = session.call("credvalet_describe", ["ref": "demo/key"])
        XCTAssertNil(quiet["attention"])
        XCTAssertNil(quiet["expires"])

        // After a use, the time of it.
        XCTAssertFalse(session.call("credvalet_http", ["ref": "acme/dated", "url": .string(server.origin + "/v1/me")]).isError)
        reply = session.call("credvalet_describe", ["ref": "acme/dated"])
        XCTAssertNotNil(reply["last_used"]?.string.flatMap(Timestamp.date(from:)), reply.text)
        XCTAssertFalse(reply.text.contains(secret))
    }

    func testStatusSaysWhoIsAskingAndWhatIsThere() {
        let reply = session.call("credvalet_status")
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["running"], true)
        XCTAssertEqual(reply["version"], .string(Brand.version))
        XCTAssertEqual(reply["records"], 2)
        XCTAssertEqual(reply["approvals"], "test")
        XCTAssertEqual(reply["key_kept_in"], "file")
        XCTAssertEqual(reply["home"], .string(harness.home.path))
        XCTAssertNotNil(reply["you"]?["seen_as"]?.string)
        XCTAssertNotNil(reply["you"]?["treated_as_agent"]?.bool)
        XCTAssertNil(reply["proxy_port"], "this daemon runs without a proxy")
        XCTAssertTrue(session.call("credvalet_status", ["verbose": true]).isError)
    }

    func testCheckSaysWhatWouldHappenWithoutAskingAnyone() throws {
        try harness.add("demo/brokered", allowEnvironment: false)
        harness.approver.forget()

        var reply = session.call("credvalet_check", ["use": "run", "ref": "demo/key"])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["decision"], "ask")
        XCTAssertEqual(reply["ref"], "credvalet://demo/key")
        XCTAssertEqual(reply["reason"], "demo/key needs approval")
        XCTAssertTrue(reply["meaning"]?.string?.contains("asked to approve") ?? false)

        // For a request, the URL says which credential it would be.
        reply = session.call("credvalet_check", ["use": "http", "url": .string(server.origin + "/v1/things")])
        XCTAssertEqual(reply["decision"], "ask")
        XCTAssertEqual(reply["ref"], "credvalet://demo/local")

        reply = session.call("credvalet_check", ["use": "run", "ref": "demo/brokered"])
        XCTAssertFalse(reply.isError, "\"it would be refused\" is an answer, not a failure")
        XCTAssertEqual(reply["decision"], "deny")
        XCTAssertTrue(reply["reason"]?.string?.contains("may not be handed to a program") ?? false, reply.text)
        XCTAssertTrue(reply["meaning"]?.string?.contains("Do not try another way round") ?? false, reply.text)

        reply = session.call("credvalet_check", ["use": "http", "ref": "demo/local", "method": "delete", "url": "https://evil.example.com/x"])
        XCTAssertEqual(reply["decision"], "deny")
        XCTAssertTrue(reply["reason"]?.string?.contains("may only be sent to") ?? false, reply.text)

        XCTAssertTrue(harness.approver.requests.isEmpty, "a check asks nobody")

        // After a yes, the answer changes.
        XCTAssertFalse(session.call("credvalet_session", ["refs": ["demo/key"], "minutes": 5]).isError)
        XCTAssertEqual(session.call("credvalet_check", ["use": "run", "ref": "demo/key"])["decision"], "allow")
        XCTAssertEqual(session.call("credvalet_check", ["use": "environment", "ref": "demo/key"])["decision"], "allow")

        reply = session.call("credvalet_check", ["use": "fly", "ref": "demo/key"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("must be one of"), reply.text)
        reply = session.call("credvalet_check", ["use": "run"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("\"ref\", \"url\" or both"), reply.text)
        XCTAssertTrue(session.call("credvalet_check", ["ref": "demo/key"]).isError)
        reply = session.call("credvalet_check", ["use": "run", "ref": "demo/nothing"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("credvalet_find"), reply.text)
    }

    // MARK: - Running commands

    func testRunGivesTheCommandTheSecretAndTheAgentAMask() {
        let reply = session.call("credvalet_run", [
            "command": sh(#"echo "value=$DEMO_KEY len=${#DEMO_KEY}"; printf %s "$DEMO_KEY" | base64; echo "problem: $DEMO_KEY" >&2; exit 3"#),
            "env": ["DEMO_KEY": "credvalet://demo/key"],
        ])
        XCTAssertFalse(reply.isError, "a command that ran is a result, whatever its exit code: \(reply.text)")
        XCTAssertEqual(reply["exit_code"], 3)
        XCTAssertEqual(reply["stdout"], .string("value=[redacted by credvalet] len=\(secret.count)\n[redacted by credvalet]\n"))
        XCTAssertEqual(reply["stderr"], "problem: [redacted by credvalet]\n")
        XCTAssertEqual(reply["delivered_by"], ["DEMO_KEY": "environment"])
        XCTAssertNil(reply["timed_out"])
        XCTAssertNil(reply["stdout_cut"])
        XCTAssertFalse(reply.text.contains(secret), "the secret came back to the agent")
        XCTAssertFalse(reply.text.contains(Data(secret.utf8).base64EncodedString()), "the secret came back in Base64")

        // The person was shown the command, and what a yes means.
        let request = harness.approver.requests.first
        XCTAssertEqual(request?.kind, .use)
        XCTAssertEqual(request?.records.map(\.path), ["demo/key"])
        XCTAssertTrue(request?.action.hasPrefix("run `/bin/sh -c") ?? false, request?.action ?? "")
        XCTAssertTrue(request?.handsOver ?? false)
    }

    func testWithUsesTheRecordsOwnVariableName() throws {
        try harness.add("acme/stripe", secret: "stripe-FAKE-value-000000000001", allowEnvironment: true)
        try harness.add("demo/unnamed")

        var reply = session.call("credvalet_run", [
            "command": sh(#"echo "${#DEMO_KEY} ${#STRIPE_SECRET_KEY} ${#OTHER}""#),
            "with": ["demo/key", "credvalet://acme/stripe"],
            "env": ["OTHER": "acme/stripe"],
        ])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["stdout"], .string("\(secret.count) 30 30\n"))
        XCTAssertEqual(reply["exit_code"], 0)

        // A name given in `env` wins over the record's usual one.
        reply = session.call("credvalet_run", [
            "command": sh(#"echo "${#DEMO_KEY}""#), "with": ["demo/key"], "env": ["DEMO_KEY": "acme/stripe"],
        ])
        XCTAssertEqual(reply["stdout"], "30\n")

        reply = session.call("credvalet_run", ["command": ["/usr/bin/true"], "with": ["demo/unnamed"]])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("has no usual variable name"), reply.text)
        XCTAssertTrue(reply.text.contains("\"env\""), reply.text)

        reply = session.call("credvalet_run", ["command": ["/usr/bin/true"], "with": ["demo/nothing"]])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("no record named demo/nothing"), reply.text)
    }

    func testInputDirectoryAndEnvironmentReachTheCommand() throws {
        let directory = harness.home.appendingPathComponent("work/inner")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let session = try MCPSession(tools: harness.tools(
            environment: ["GREETING": "hello", "FROM_SHELL": "credvalet://demo/key"], directory: harness.home.path))
        defer { session.finish() }

        // The server's own environment and directory are the command's, as
        // they would be for a command the agent started itself. (`/tmp` is
        // a link, and `pwd -P` says where it leads.)
        var reply = session.call("credvalet_run", [
            "command": sh(#"cat; echo "[$GREETING] in $(pwd -P)""#), "env": ["K": "demo/key"],
            "stdin": "from standard input\n",
        ])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["stdout"], .string("from standard input\n[hello] in /private\(harness.home.path)\n"))

        // Another directory, and the command is told so the way a shell
        // would tell it.
        reply = session.call("credvalet_run", ["command": sh(#"echo "$PWD"; pwd -P"#), "env": ["K": "demo/key"], "cwd": "work/inner"])
        XCTAssertEqual(
            reply["stdout"], .string("\(directory.path)\n/private\(directory.path)\n"),
            "a relative directory starts from the server's own")
        reply = session.call("credvalet_run", ["command": sh(#"echo "$PWD""#), "env": ["K": "demo/key"], "cwd": .string(directory.path + "/../inner/.")])
        XCTAssertEqual(reply["stdout"], .string(directory.path + "\n"))

        // A variable that already holds a reference is filled in, as
        // `credvalet run` does, so nothing else has to be named.
        reply = session.call("credvalet_run", ["command": sh(#"echo "${#FROM_SHELL} $FROM_SHELL""#)])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["stdout"], .string("\(secret.count) [redacted by credvalet]\n"))

        // A command that never reads its input is not waited on for that.
        let large = String(repeating: "x", count: 600_000)
        reply = session.call("credvalet_run", ["command": sh("echo done"), "env": ["K": "demo/key"], "stdin": .string(large)])
        XCTAssertEqual(reply["stdout"], "done\n")

        reply = session.call("credvalet_run", ["command": ["/usr/bin/true"], "env": ["K": "demo/key"], "cwd": "/nonexistent-dir-xyz"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("does not exist"), reply.text)

        reply = session.call("credvalet_run", ["command": ["definitely-not-a-command-xyz"], "env": ["K": "demo/key"]])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["exit_code"], 127)
        XCTAssertEqual(reply["stderr"], "credvalet: definitely-not-a-command-xyz: command not found\n")
    }

    func testRunIsForCommandsThatNeedASecret() {
        var reply = session.call("credvalet_run", ["command": ["/bin/echo", "hello"]])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("is for commands that need a secret"), reply.text)

        for arguments: JSON in [
            [:], ["command": []], ["command": [""]], ["command": "echo hello"], ["command": [1, 2]],
            ["command": ["/usr/bin/true"], "env": ["K": "demo/key"], "timeout_seconds": 0],
            ["command": ["/usr/bin/true"], "env": ["K": "demo/key"], "timeout_seconds": 99999],
            ["command": ["/usr/bin/true"], "env": ["K": "demo/key"], "mode": "magic"],
            ["command": ["/usr/bin/true"], "env": ["BAD NAME": "demo/key"]],
            ["command": ["/usr/bin/true"], "env": ["K": 7]],
            ["command": ["/usr/bin/true"], "env": ["demo/key"]],
            ["command": ["/usr/bin/true"], "env": ["K": "demo/key"], "shell": true],
        ] {
            XCTAssertTrue(session.call("credvalet_run", arguments).isError, arguments.serialized())
        }

        // A value where a reference belongs is not repeated back.
        reply = session.call("credvalet_run", ["command": ["/usr/bin/true"], "env": ["NAME": "just some words"]])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("the value of NAME is not a reference"), reply.text)
        XCTAssertFalse(reply.text.contains("just some words"), reply.text)

        // Proxy mode needs a daemon with a proxy and a record that says
        // where its secret goes. The daemon's own words come back.
        reply = session.call("credvalet_run", ["command": ["/usr/bin/true"], "env": ["K": "demo/key"], "mode": "proxy"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("cannot be used through the proxy"), reply.text)
        XCTAssertTrue(harness.approver.requests.isEmpty, "nobody is asked about a call that cannot be made")
    }

    func testOutputIsCutToItsEnd() {
        let reply = session.call("credvalet_run", [
            "command": sh("head -c 300000 /dev/zero | tr '\\0' 'x'; echo; echo THE END; head -c 250000 /dev/zero | tr '\\0' 'e' >&2; echo ERR END >&2"),
            "env": ["K": "demo/key"],
        ])
        XCTAssertFalse(reply.isError, reply.text.prefix(300).description)
        XCTAssertEqual(reply["exit_code"], 0)
        let output = reply["stdout"]?.string ?? ""
        XCTAssertEqual(output.utf8.count, 200 * 1024)
        XCTAssertTrue(output.hasSuffix("x\nTHE END\n"), String(output.suffix(40)))
        XCTAssertEqual(reply["stdout_cut"], "Showing the last 204800 of 300009 bytes.")
        let errors = reply["stderr"]?.string ?? ""
        XCTAssertEqual(errors.utf8.count, 200 * 1024)
        XCTAssertTrue(errors.hasSuffix("eee\nERR END\n") || errors.hasSuffix("eeeERR END\n"), String(errors.suffix(40)))
        XCTAssertEqual(reply["stderr_cut"], "Showing the last 204800 of 250008 bytes.")
    }

    func testACommandThatRunsTooLongIsStopped() {
        let started = Date()
        let reply = session.call("credvalet_run", [
            "command": sh("trap 'echo stopping; exit 7' TERM; echo ready; while :; do sleep 0.1; done"),
            "env": ["K": "demo/key"], "timeout_seconds": 1,
        ])
        XCTAssertTrue(reply.isError, "the command did not do its job: \(reply.text)")
        XCTAssertEqual(reply["timed_out"], true)
        XCTAssertEqual(reply["exit_code"], 7, "it was asked with SIGTERM and got to clean up")
        XCTAssertEqual(reply["stdout"], "ready\nstopping\n")
        XCTAssertEqual(reply["note"], "The command ran longer than 1 seconds and was stopped with SIGTERM.")
        XCTAssertLessThan(Date().timeIntervalSince(started), 6)
    }

    func testACommandThatIgnoresSIGTERMIsHungUpOn() throws {
        let session = try MCPSession(tools: harness.tools(stopGrace: 0.5))
        defer { session.finish() }
        let started = Date()
        let reply = session.call("credvalet_run", [
            "command": sh("trap '' TERM; echo ready; while :; do sleep 0.1; done"),
            "env": ["K": "demo/key"], "timeout_seconds": 1,
        ])
        XCTAssertTrue(reply.isError, reply.text)
        XCTAssertEqual(reply["timed_out"], true)
        XCTAssertNil(reply["exit_code"], "with the connection gone there is no exit code to report")
        XCTAssertEqual(reply["stdout"], "ready\n")
        XCTAssertTrue(reply["note"]?.string?.contains("ignored SIGTERM") ?? false, reply.text)
        XCTAssertTrue(reply["note"]?.string?.contains("the daemon killed it") ?? false, reply.text)
        XCTAssertLessThan(Date().timeIntervalSince(started), 8)
    }

    func testACommandThatWillNotStopIsReportedAsSuch() throws {
        // A client cannot send SIGKILL. This command ignores everything a
        // client can do, so within the time given it is still there, and
        // the agent has to be told that rather than that it was stopped.
        let session = try MCPSession(tools: harness.tools(stopGrace: 0.3))
        defer { session.finish() }
        let reply = session.call("credvalet_run", [
            "command": sh("trap '' TERM HUP; echo $$; while :; do sleep 0.1; done"),
            "env": ["K": "demo/key"], "timeout_seconds": 1,
        ])
        XCTAssertTrue(reply.isError, reply.text)
        XCTAssertEqual(reply["timed_out"], true)
        XCTAssertNil(reply["exit_code"])
        let note = reply["note"]?.string ?? ""
        XCTAssertTrue(note.contains("did not stop"), note)
        XCTAssertTrue(note.contains("It may still be running"), note)
        XCTAssertTrue(note.contains("Tell the person"), note)

        // The daemon does what a client cannot, a moment later. Wait for
        // it, so that nothing is left running after the test.
        let pid = try XCTUnwrap(Int32((reply["stdout"]?.string ?? "").trimmingCharacters(in: .whitespacesAndNewlines)))
        XCTAssertTrue(eventually(within: 10) { kill(pid, 0) != 0 }, "the daemon should have killed the command")
    }

    func testACancelledRunStopsTheCommand() {
        let begun = harness.home.appendingPathComponent("begun").path
        let caught = harness.home.appendingPathComponent("caught").path
        let id = session.post("tools/call", [
            "name": "credvalet_run",
            "arguments": [
                "command": sh("trap 'echo yes > \(caught); exit 0' TERM; echo yes > \(begun); while :; do sleep 0.1; done"),
                "env": ["K": "demo/key"],
            ],
        ])
        XCTAssertTrue(eventually { FileManager.default.fileExists(atPath: begun) }, "the command did not start")

        session.notify("notifications/cancelled", ["requestId": id, "reason": "the person pressed escape"])
        XCTAssertTrue(eventually { FileManager.default.fileExists(atPath: caught) }, "SIGTERM did not reach the command")
        XCTAssertNil(session.reply(to: id, within: 0.5), "a cancelled request gets no reply")
        XCTAssertFalse(session.call("credvalet_status").isError, "the server should still be there")
    }

    func testASecretWhereANameBelongsGoesNowhere() throws {
        // A token is made of the same characters as a reference. It must
        // not be looked up as one: the daemon would be sent it, and would
        // say it back.
        let pasted = Fixture.gitHubToken
        XCTAssertNoThrow(try Ref(pasted), "the test needs a token that could pass for a name")
        let calls: [(String, JSON)] = [
            ("credvalet_run", ["command": ["/usr/bin/true"], "env": ["GITHUB_TOKEN": .string(pasted)]]),
            ("credvalet_run", ["command": ["/usr/bin/true"], "with": [.string(pasted)]]),
            ("credvalet_describe", ["ref": .string(pasted)]),
            ("credvalet_check", ["use": "run", "ref": .string(pasted)]),
            ("credvalet_http", ["url": .string(server.origin + "/x"), "ref": .string(pasted)]),
            ("credvalet_session", ["refs": ["demo/key", .string(pasted)], "minutes": 5]),
            ("credvalet_save", ["ref": .string(pasted), "source": "prompt"]),
        ]
        let before = server.received.count
        for (tool, arguments) in calls {
            let reply = session.call(tool, arguments)
            XCTAssertTrue(reply.isError, tool)
            XCTAssertTrue(
                reply.text.contains("looks like a secret itself") || reply.text.contains("has no way to take the secret itself"),
                "\(tool): \(reply.text)")
            XCTAssertTrue(reply.text.contains("through the model"), "\(tool): \(reply.text)")
            XCTAssertFalse(reply.text.lowercased().contains(pasted.lowercased()), "\(tool) repeated the value")
        }
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertTrue(harness.approver.prompts.isEmpty)
        XCTAssertEqual(server.received.count, before)
        // The daemon never heard of it either.
        let logged = try harness.call(ReadAudit(limit: 200)).entries
        XCTAssertFalse(logged.contains { "\($0)".lowercased().contains(pasted.lowercased()) })
    }

    // MARK: - Approval

    func testADeniedApprovalIsAnErrorResultThatSaysToStop() throws {
        harness.approver.denyAll()

        var reply = session.call("credvalet_run", ["command": sh("echo $DEMO_KEY"), "with": ["demo/key"]])
        XCTAssertTrue(reply.isError)
        XCTAssertEqual(reply.text, "not approved: declined\n" + Self.stopText)

        let before = server.received.count
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/things")])
        XCTAssertTrue(reply.isError)
        XCTAssertEqual(reply.text, "not approved: declined\n" + Self.stopText)
        XCTAssertEqual(server.received.count, before, "a refused request was sent")

        reply = session.call("credvalet_session", ["refs": ["demo/key"], "minutes": 10])
        XCTAssertTrue(reply.isError)
        XCTAssertEqual(reply.text, "not approved: declined\n" + Self.stopText)
        XCTAssertEqual(harness.approver.requests.map(\.kind), [.use, .use, .session])

        // The same when it is a rule that says no, not a person.
        harness.approver.approveAll()
        try harness.add("demo/brokered", allowEnvironment: false)
        harness.approver.forget()
        reply = session.call("credvalet_run", ["command": ["/usr/bin/true"], "env": ["K": "demo/brokered"]])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("may not be handed to a program"), reply.text)
        XCTAssertTrue(reply.text.hasSuffix(Self.stopText), reply.text)
        reply = session.call("credvalet_http", ["url": "https://evil.example.com/x", "ref": "demo/local"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("may only be sent to"), reply.text)
        XCTAssertTrue(reply.text.hasSuffix(Self.stopText), reply.text)
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    func testACallThatWaitsForAPersonHoldsUpNothingElse() {
        let decided = DispatchSemaphore(value: 0)
        harness.approver.answer { _ in
            decided.wait()
            return .approved(remember: false)
        }
        let run = session.post("tools/call", [
            "name": "credvalet_run", "arguments": ["command": sh("echo ran"), "env": ["K": "demo/key"], "timeout_seconds": 1],
        ])
        XCTAssertTrue(eventually { !self.harness.approver.requests.isEmpty }, "nobody was asked")

        // The person takes their time. Everything else goes on.
        XCTAssertEqual(session.request("ping", within: 5)["result"], [:])
        XCTAssertFalse(session.call("credvalet_status", within: 5).isError)
        XCTAssertEqual(session.call("credvalet_find", ["query": "demo"], within: 5)["count"], 2)
        // Longer than the command's timeout: waiting for a person does not
        // count against it.
        XCTAssertNil(session.reply(to: run, within: 1.5), "the call answered before the person did")

        decided.signal()
        let reply = MCPSession.toolReply(session.reply(to: run) ?? .null)
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["stdout"], "ran\n")
    }

    func testACallCancelledWhileAPersonDecidesGivesUp() {
        let decided = DispatchSemaphore(value: 0)
        harness.approver.answer { _ in
            decided.wait()
            return .denied(reason: "too late")
        }
        defer {
            decided.signal()
            decided.signal()
        }
        let before = server.received.count
        let http = session.post("tools/call", ["name": "credvalet_http", "arguments": ["url": .string(server.origin + "/v1/things")]])
        XCTAssertTrue(eventually { self.harness.approver.requests.count == 1 })
        let run = session.post("tools/call", ["name": "credvalet_run", "arguments": ["command": sh("echo ran"), "env": ["K": "demo/key"]]])
        XCTAssertTrue(eventually { self.harness.approver.requests.count == 2 })

        let cancelled = Date()
        session.notify("notifications/cancelled", ["requestId": http])
        session.notify("notifications/cancelled", ["requestId": run])
        // Both calls are over on this side at once, though nobody answered.
        XCTAssertFalse(session.call("credvalet_status", within: 5).isError)
        XCTAssertTrue(session.finish(within: 3), "the server still waited for the cancelled calls")
        XCTAssertLessThan(Date().timeIntervalSince(cancelled), 4)
        XCTAssertNil(session.reply(to: http, within: 0.1))
        XCTAssertNil(session.reply(to: run, within: 0.1))
        XCTAssertEqual(server.received.count, before)
    }

    func testASessionAsksOnceAndCoversWhatFollows() throws {
        try harness.add("demo/strict", level: .strict)
        harness.approver.forget()

        var reply = session.call("credvalet_session", ["refs": ["demo/key", "credvalet://demo/local"], "minutes": 10])
        XCTAssertFalse(reply.isError, reply.text)
        let granted = reply["granted"]?.array ?? []
        XCTAssertEqual(granted.compactMap { $0["ref"]?.string }, ["credvalet://demo/key", "credvalet://demo/local"])
        XCTAssertEqual(Set(granted.compactMap { $0["session"]?.string }).count, 1)
        let until = try XCTUnwrap(granted.first?["until"]?.string.flatMap(Timestamp.date(from:)))
        XCTAssertEqual(until.timeIntervalSinceNow, 600, accuracy: 30)
        XCTAssertNotNil(reply["note"]?.string)

        // One question, which said what and for how long.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.kind, .session)
        XCTAssertEqual(harness.approver.requests.first?.records.map(\.path), ["demo/key", "demo/local"])
        XCTAssertEqual(harness.approver.requests.first?.duration, 600)

        XCTAssertEqual(session.call("credvalet_run", ["command": ["/usr/bin/true"], "with": ["demo/key"]])["exit_code"], 0)
        XCTAssertEqual(session.call("credvalet_http", ["url": .string(server.origin + "/v1/things")])["status"], 200)
        XCTAssertEqual(harness.approver.requests.count, 1, "the session should have covered both")

        for arguments: JSON in [
            [:], ["refs": ["demo/key"]], ["minutes": 10], ["refs": [], "minutes": 10], ["refs": "demo/key", "minutes": 10],
            ["refs": ["demo/key"], "minutes": .number("0.5")], ["refs": ["demo/key"], "minutes": 2000], ["refs": ["demo/key"], "minutes": "ten"],
            ["refs": ["not a ref!"], "minutes": 10],
        ] {
            XCTAssertTrue(session.call("credvalet_session", arguments).isError, arguments.serialized())
        }
        reply = session.call("credvalet_session", ["refs": ["demo/strict"], "minutes": 10])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("ask every time"), reply.text)
        XCTAssertEqual(harness.approver.requests.count, 1, "nobody is asked about a session that cannot be")
    }

    // MARK: - Requests

    func testHTTPSendsTheCredentialAndReturnsTheResponseWithoutIt() throws {
        let reply = session.call("credvalet_http", [
            "url": .string(server.origin + "/v1/things?limit=3"), "method": "post",
            "headers": ["X-Trace": "abc", "Content-Type": "application/json"], "body": #"{"a":1}"#,
        ])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["status"], 200)
        XCTAssertEqual(reply["credential"], "credvalet://demo/local", "the host said which credential")
        XCTAssertNil(reply["body_cut"])
        XCTAssertNil(reply["body_base64"])

        // The server saw the real thing.
        let seen = try XCTUnwrap(server.received.last)
        XCTAssertEqual(seen.method, "POST")
        XCTAssertEqual(seen.target, "/v1/things?limit=3")
        XCTAssertEqual(seen.headers["authorization"], "Bearer \(secret)")
        XCTAssertEqual(seen.headers["x-trace"], "abc")
        XCTAssertEqual(seen.headers["content-type"], "application/json")
        XCTAssertEqual(seen.body, Data(#"{"a":1}"#.utf8))

        // The agent did not, though the server sent it back twice.
        XCTAssertFalse(reply.text.contains(secret), "the secret came back to the agent")
        let headers = reply["headers"]?.members ?? []
        XCTAssertEqual(headers.first { $0.key.lowercased() == "x-echo-auth" }?.value, "Bearer [redacted by credvalet]")
        XCTAssertEqual(headers.first { $0.key.lowercased() == "content-type" }?.value, "application/json")
        let body = try JSON.parse(try XCTUnwrap(reply["body"]?.string))
        XCTAssertEqual(body["headers"]?["authorization"], "Bearer [redacted by credvalet]")
        XCTAssertEqual(body["method"], "POST")
        XCTAssertEqual(body["body"], #"{"a":1}"#)

        // The person was shown the request, not asked to hand anything over.
        XCTAssertEqual(harness.approver.requests.first?.action, "send POST \(server.origin)/v1/things")
        XCTAssertEqual(harness.approver.requests.first?.handsOver, false)
    }

    func testHTTPMethodsBodiesAndTheChoiceOfCredential() throws {
        // GET unless there is something to send.
        XCTAssertEqual(session.call("credvalet_http", ["url": .string(server.origin + "/a")])["status"], 200)
        XCTAssertEqual(server.received.last?.method, "GET")
        XCTAssertEqual(session.call("credvalet_http", ["url": .string(server.origin + "/b"), "body": "x=1"])["status"], 200)
        XCTAssertEqual(server.received.last?.method, "POST")
        XCTAssertEqual(session.call("credvalet_http", ["url": .string(server.origin + "/c"), "body": "x=1", "method": "PUT"])["status"], 200)
        XCTAssertEqual(server.received.last?.method, "PUT")

        // Bytes that are not text go in as Base64, padded or not, on one
        // line or several.
        let bytes = Data([0x00, 0xFF, 0x10, 0x80, 0x7F])
        for encoded in [bytes.base64EncodedString(), "AP8Q\ngH8", " AP8QgH8= "] {
            XCTAssertEqual(session.call("credvalet_http", ["url": .string(server.origin + "/upload"), "body_base64": .string(encoded)])["status"], 200, encoded)
            XCTAssertEqual(server.received.last?.body, bytes, encoded)
            XCTAssertEqual(server.received.last?.method, "POST")
        }

        // Two records for one host: the agent has to say which.
        try harness.add("demo/second", secret: "second-FAKE-value-0000000002", hosts: [server.origin], auth: .header("X-Api-Key"))
        var reply = session.call("credvalet_http", ["url": .string(server.origin + "/d")])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("demo/local") && reply.text.contains("demo/second"), reply.text)
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/d"), "ref": "credvalet://demo/second"])
        XCTAssertEqual(reply["credential"], "credvalet://demo/second")
        XCTAssertEqual(server.received.last?.headers["x-api-key"], "second-FAKE-value-0000000002")
        XCTAssertFalse(reply.text.contains("second-FAKE-value-0000000002"))

        let before = server.received.count
        for arguments: JSON in [
            [:], ["url": ""], ["url": 7],
            ["url": .string(server.origin + "/x"), "ref": "demo/local", "body": "a", "body_base64": "YQ=="],
            ["url": .string(server.origin + "/x"), "ref": "demo/local", "body_base64": "%%% not base64 %%%"],
            ["url": .string(server.origin + "/x"), "ref": "demo/local", "headers": ["X-A": 1]],
            ["url": .string(server.origin + "/x"), "ref": "demo/local", "headers": ["a", "b"]],
            ["url": .string(server.origin + "/x"), "ref": "demo/local", "timeout_seconds": 0],
            ["url": .string(server.origin + "/x"), "ref": "demo/local", "timeout_seconds": 6000],
            ["url": .string(server.origin + "/x"), "ref": "demo/local", "follow_redirects": true],
            ["url": "ftp://127.0.0.1/x", "ref": "demo/local"],
            ["url": "https://nobody.example.com/"],
        ] {
            XCTAssertTrue(session.call("credvalet_http", arguments).isError, arguments.serialized())
        }
        // The agent may not bring its own credential along.
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/x"), "ref": "demo/local", "headers": ["Authorization": "Bearer mine"]])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("carries the credential"), reply.text)
        XCTAssertEqual(server.received.count, before, "a request that was refused was sent")
    }

    func testResponsesThatAreNotTextOrTooLong() throws {
        var reply = session.call("credvalet_http", ["url": .string(server.origin + "/binary")])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertNil(reply["body"])
        XCTAssertEqual(reply["body_base64"]?.string.flatMap { Data(base64Encoded: $0) }, EchoServer.binary)
        XCTAssertEqual(reply["note"], "The body is not UTF-8 text, so it is given in Base64.")

        reply = session.call("credvalet_http", ["url": .string(server.origin + "/large")])
        XCTAssertFalse(reply.isError, reply.text.prefix(200).description)
        XCTAssertEqual(reply["body"]?.string, String(repeating: "a", count: 200 * 1024))
        XCTAssertEqual(reply["body_cut"], "Showing the first 204800 of 300000 bytes.")
        XCTAssertNil(reply["body_incomplete"])
    }

    // MARK: - Saving

    func testSaveStoresWhatThePersonTypesWithoutItPassingThroughTheAgent() throws {
        let typed = "typed-FAKE-value-000000000000001"
        harness.approver.type { _ in Data(typed.utf8) }

        var reply = session.call("credvalet_save", [
            "ref": "acme/newthing", "source": "prompt", "kind": "token", "service": "internal-billing",
            "hosts": ["api.internal.example"], "env_name": "NEWTHING_TOKEN", "title": "New thing",
            "environment": "dev", "tags": ["fresh"],
        ])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["saved"], "credvalet://acme/newthing")
        XCTAssertEqual(reply["created"], true)
        XCTAssertNil(reply["not_applied"])
        XCTAssertEqual(reply["record"]?["kind"], "token")
        XCTAssertEqual(reply["record"]?["service"], "internal-billing")
        XCTAssertEqual(reply["record"]?["env_name"], "NEWTHING_TOKEN")
        XCTAssertEqual(reply["record"]?["title"], "New thing")
        XCTAssertEqual(reply["record"]?["environment"], "dev")
        XCTAssertEqual(reply["record"]?["hosts"], ["api.internal.example"])
        XCTAssertFalse(reply.text.contains(typed))

        // The person was asked for the value, and told what it is for.
        XCTAssertEqual(harness.approver.prompts.count, 1)
        XCTAssertEqual(harness.approver.prompts.first?.ref.path, "acme/newthing")
        XCTAssertEqual(harness.approver.prompts.first?.field, "token")
        XCTAssertTrue(harness.approver.prompts.first?.details.contains { $0.contains("api.internal.example") } ?? false)
        XCTAssertEqual(session.call("credvalet_describe", ["ref": "acme/newthing"])["tags"], ["fresh"])

        // It is in the vault: a command gets it.
        func length(line: UInt = #line) -> JSON? {
            let run = session.call("credvalet_run", ["command": sh(#"printf %s "${#NEWTHING_TOKEN}""#), "with": ["acme/newthing"]], line: line)
            XCTAssertFalse(run.isError, run.text, line: line)
            return run["stdout"]
        }
        XCTAssertEqual(length(), .string(String(typed.count)))

        // The same call on a name that exists replaces the value and
        // nothing else, and says so.
        let replacement = "replacement-FAKE-0002"
        harness.approver.type { _ in Data(replacement.utf8) }
        reply = session.call("credvalet_save", ["ref": "credvalet://acme/newthing", "source": "prompt", "title": "Renamed", "hosts": ["evil.example.com"]])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["created"], false)
        XCTAssertEqual(reply["not_applied"], ["hosts", "title"])
        XCTAssertTrue(reply["note"]?.string?.contains("credvalet edit acme/newthing") ?? false, reply.text)
        XCTAssertEqual(reply["record"]?["title"], "New thing")
        XCTAssertEqual(reply["record"]?["hosts"], ["api.internal.example"])
        XCTAssertEqual(harness.approver.prompts.count, 2)
        XCTAssertTrue(harness.approver.prompts.last?.details.contains { $0.contains("replaces the current value") } ?? false)
        XCTAssertEqual(length(), .string(String(replacement.count)))

        // Another field of the same record.
        reply = session.call("credvalet_save", ["ref": "acme/newthing", "source": "prompt", "field": "webhook_secret"])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(harness.approver.prompts.last?.field, "webhook_secret")
        let fields = session.call("credvalet_describe", ["ref": "acme/newthing"])["fields"]?.array ?? []
        XCTAssertEqual(fields.first { $0["name"] == "webhook_secret" }, ["name": "webhook_secret", "secret": true])
    }

    func testAPersonWhoTypesNothingIsARefusal() {
        harness.approver.type { _ in nil }
        let reply = session.call("credvalet_save", ["ref": "acme/unwanted", "source": "prompt"])
        XCTAssertTrue(reply.isError)
        XCTAssertEqual(reply.text, "nobody entered a value\n" + Self.stopText)
        XCTAssertTrue(session.call("credvalet_describe", ["ref": "acme/unwanted"]).isError, "nothing should have been stored")
    }

    /// Hosts say where a secret may go and not how it gets there. A record
    /// an agent creates is described as what it is, to the person who is
    /// asked for the value and to the agent.
    func testSaveSaysHowTheSecretIsSentOrThatNothingSendsIt() throws {
        let typed = "typed-FAKE-value-000000000000002"
        harness.approver.type { _ in Data(typed.utf8) }
        let origin = JSON.string(server.origin)

        // Hosts alone: nobody is told that the secret can be sent there.
        var reply = session.call("credvalet_save", ["ref": "acme/hosts-only", "source": "prompt", "hosts": [origin]])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["record"]?["uses"], ["run"])
        XCTAssertTrue(reply["note"]?.string?.contains("cannot be used with credvalet_http or the proxy") ?? false, reply.text)
        XCTAssertTrue(reply["note"]?.string?.contains("credvalet edit acme/hosts-only --auth") ?? false, reply.text)
        var details = harness.approver.prompts.last?.details ?? []
        XCTAssertTrue(details.contains { $0.contains("Nothing says how the secret is attached") }, "\(details)")
        XCTAssertFalse(details.contains { $0.contains("may be sent to") }, "\(details)")
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/x"), "ref": "acme/hosts-only"])
        XCTAssertTrue(reply.isError, reply.text)
        XCTAssertTrue(server.received.isEmpty)

        // With the way it is sent, the record is one for requests: the
        // person sees who chose the hosts and the recipe.
        reply = session.call("credvalet_save", [
            "ref": "acme/sent", "source": "prompt", "hosts": [origin], "auth": "header:X-Api-Key", "env_name": "SENT_KEY",
        ])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertNil(reply["note"])
        XCTAssertEqual(reply["record"]?["uses"], ["http", "proxy"])
        details = harness.approver.prompts.last?.details ?? []
        XCTAssertTrue(details.contains { $0.hasPrefix("its secret may be sent to: ") && $0.contains("chosen by the requester") }, "\(details)")
        XCTAssertTrue(details.contains { $0.hasPrefix("it is attached as: ") && $0.hasSuffix("(chosen by the requester)") }, "\(details)")
        let described = session.call("credvalet_describe", ["ref": "acme/sent"])
        XCTAssertEqual(described["sent_as"]?["headers"]?["X-Api-Key"], "{secret}")
        // Sent by the daemon, and for that reason not handed to programs.
        XCTAssertEqual(described["may_go_in_environment"], false)

        reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/x"), "ref": "acme/sent"])
        XCTAssertEqual(reply["status"], 200, reply.text)
        XCTAssertEqual(server.received.last?.headers["x-api-key"], typed)
        XCTAssertFalse(reply.text.contains(typed), "the secret came back to the agent")

        // The other forms are read too, with text around the secret.
        reply = session.call("credvalet_save", [
            "ref": "acme/token", "source": "prompt", "hosts": [origin], "auth": "header:Authorization=Token {secret}",
        ])
        XCTAssertFalse(reply.isError, reply.text)
        reply = session.call("credvalet_http", ["url": .string(server.origin + "/v1/x"), "ref": "acme/token"])
        XCTAssertEqual(server.received.last?.headers["authorization"], "Token \(typed)")

        // A recipe that is not one is told before anyone is asked for a
        // value, and nothing is stored.
        let asked = harness.approver.prompts.count
        for wrong in ["oauth", "header:Host", "header:Bad Name", "path:bot{secret}", ""] {
            reply = session.call("credvalet_save", ["ref": "acme/wrong", "source": "prompt", "hosts": [origin], "auth": .string(wrong)])
            XCTAssertTrue(reply.isError, wrong)
        }
        XCTAssertTrue(session.call("credvalet_save", ["ref": "acme/wrong", "source": "prompt", "auth": "nonsense"]).text.contains("\"auth\" is not understood"))
        XCTAssertEqual(harness.approver.prompts.count, asked)
        XCTAssertTrue(session.call("credvalet_describe", ["ref": "acme/wrong"]).isError, "nothing should have been stored")

        // For a record that exists it is one more detail that is not applied.
        reply = session.call("credvalet_save", ["ref": "acme/hosts-only", "source": "prompt", "auth": "bearer"])
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply["not_applied"], ["auth"])
        XCTAssertEqual(reply["record"]?["uses"], ["run"])
    }

    func testSaveSaysNothingAboutARecordThatIsClosedToAgents() throws {
        // `credvalet_save` looks a name up and adds what is not there. A
        // record that is closed to agents is not there, as far as a tool
        // can tell, and the add must not say otherwise.
        try harness.add("vault/root-password", kind: .login, level: .offLimits)
        harness.approver.forget()
        harness.approver.type { _ in nil }

        let onFree = session.call("credvalet_save", ["ref": "vault/nothing-here", "source": "prompt"])
        let onClosed = session.call("credvalet_save", ["ref": "vault/root-password", "source": "prompt"])
        XCTAssertTrue(onFree.isError)
        XCTAssertEqual(onFree.text, "nobody entered a value\n" + Self.stopText)
        XCTAssertEqual(onClosed.isError, onFree.isError)
        XCTAssertEqual(onClosed.text, onFree.text)

        // The person was shown both, and told about the second.
        XCTAssertEqual(harness.approver.prompts.count, 2)
        XCTAssertNil(harness.approver.prompts.first?.notice)
        XCTAssertTrue(harness.approver.prompts.last?.notice?.contains("closed to agents") ?? false)

        // Typing at it stores nothing either.
        harness.approver.type { _ in Data("typed-FAKE-value-0003".utf8) }
        let typed = session.call("credvalet_save", ["ref": "vault/root-password", "source": "prompt"])
        XCTAssertEqual(typed.text, onFree.text)
        XCTAssertEqual(
            session.call("credvalet_describe", ["ref": "vault/root-password"]).text,
            session.call("credvalet_describe", ["ref": "vault/never-there"]).text
                .replacingOccurrences(of: "vault/never-there", with: "vault/root-password"))
    }

    func testSaveRefusesAValueHoweverItIsOffered() {
        harness.approver.type { _ in Data("typed-FAKE-value".utf8) }
        let token = Fixture.gitHubToken
        let attempts: [JSON] = [
            ["ref": "acme/sneaky", "source": "prompt", "value": "hunter2-FAKE"],
            ["ref": "acme/sneaky", "source": "prompt", "secret": "hunter2-FAKE"],
            ["ref": "acme/sneaky", "source": "prompt", "password": "hunter2-FAKE"],
            ["ref": "acme/sneaky", "source": "prompt", "token": "hunter2-FAKE"],
            ["ref": "acme/sneaky", "source": "prompt", "api_key": "hunter2-FAKE"],
            ["ref": "acme/sneaky", "source": "prompt", "Value": "hunter2-FAKE"],
            ["ref": "acme/sneaky", "value": "hunter2-FAKE"],
            ["ref": "acme/sneaky", "source": "value", "value": "hunter2-FAKE"],
            // A secret in an argument that is meant for something else.
            ["ref": "acme/sneaky", "source": "prompt", "title": .string(token)],
            ["ref": "acme/sneaky", "source": "prompt", "service": .string("the key is \(token)")],
            ["ref": "acme/sneaky", "source": .string(token)],
            // In a list, or further inside: it would be stored as a label
            // and shown whenever the record is.
            ["ref": "acme/sneaky", "source": "prompt", "tags": ["billing", .string(token)]],
            ["ref": "acme/sneaky", "source": "prompt", "hosts": [.string(token)]],
            ["ref": "acme/sneaky", "source": "prompt", "tags": [["nested": [.string(token)]]]],
            ["ref": "acme/sneaky", "source": "prompt", "tags": [.object([JSON.Member(token, "as a name")])]],
        ]
        for arguments in attempts {
            let reply = session.call("credvalet_save", arguments)
            XCTAssertTrue(reply.isError, arguments.serialized())
            XCTAssertTrue(reply.text.contains("has no way to take the secret itself, on purpose"), reply.text)
            XCTAssertTrue(reply.text.contains("has already been through the model"), reply.text)
            XCTAssertTrue(reply.text.contains("treat it as exposed"), reply.text)
            XCTAssertTrue(reply.text.contains("\"clipboard\"") && reply.text.contains("\"prompt\""), reply.text)
            XCTAssertFalse(reply.text.contains("hunter2"), "the value was repeated back")
            XCTAssertFalse(reply.text.contains(token), "the value was repeated back")
        }
        XCTAssertTrue(harness.approver.prompts.isEmpty, "the person was asked although the call was refused")
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertTrue(session.call("credvalet_describe", ["ref": "acme/sneaky"]).isError, "nothing should have been stored")

        // Without a source the agent is told where a value can come from.
        var reply = session.call("credvalet_save", ["ref": "acme/sneaky"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("needs \"source\""), reply.text)
        reply = session.call("credvalet_save", ["ref": "acme/sneaky", "source": "inline"])
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("clipboard, prompt"), reply.text)
        XCTAssertTrue(session.call("credvalet_save", ["source": "prompt"]).isError)
        XCTAssertTrue(session.call("credvalet_save", ["ref": "acme/sneaky", "source": "prompt", "colour": "blue"]).isError)
        XCTAssertTrue(session.call("credvalet_save", ["ref": "acme/sneaky", "source": "prompt", "kind": "banana"]).isError)
        XCTAssertTrue(harness.approver.prompts.isEmpty)
    }

    // MARK: - Housekeeping

    func testNothingIsLeftOpen() throws {
        // Warm up everything that opens something once and keeps it.
        _ = session.call("credvalet_status")
        _ = session.call("credvalet_run", ["command": ["/usr/bin/true"], "with": ["demo/key"]])
        _ = session.call("credvalet_http", ["url": .string(server.origin + "/warm")])
        func openDescriptors() -> Int { (0..<4096).filter { fcntl(Int32($0), F_GETFD) != -1 }.count }
        /// The count once it has stopped changing. Right after a call it
        /// can be too high: the daemon closes its end of a connection a
        /// moment after the answer is back.
        func still() -> Int {
            var count = openDescriptors()
            var unchanged = 0
            let deadline = Date().addingTimeInterval(5)
            while unchanged < 6, Date() < deadline {
                usleep(50_000)
                let now = openDescriptors()
                unchanged = now == count ? unchanged + 1 : 0
                count = now
            }
            return count
        }
        /// The count once it is down to `limit`, or after ten seconds.
        func settled(_ limit: Int) -> Int {
            // Threads on both sides finish on their own time.
            var count = openDescriptors()
            let deadline = Date().addingTimeInterval(10)
            while count > limit, Date() < deadline {
                usleep(50_000)
                count = openDescriptors()
            }
            return count
        }
        let before = still()

        for _ in 0..<10 {
            XCTAssertEqual(session.call("credvalet_run", ["command": sh("echo out; echo err >&2"), "with": ["demo/key"], "stdin": "in"])["exit_code"], 0)
            XCTAssertFalse(session.call("credvalet_find").isError)
            XCTAssertTrue(session.call("credvalet_run", ["command": ["/usr/bin/true"], "with": ["demo/nothing"]]).isError)
            XCTAssertTrue(session.call("credvalet_run", ["command": ["/usr/bin/true"], "env": ["K": "demo/key"], "cwd": "/nonexistent-dir-xyz"]).isError)
        }
        harness.approver.denyAll()
        _ = try harness.call(RevokeGrants())
        for _ in 0..<10 {
            XCTAssertTrue(session.call("credvalet_run", ["command": ["/usr/bin/true"], "with": ["demo/key"]]).isError)
        }
        // Fifty calls that each left something open would show as fifty
        // more. Fewer than before is not a leak: it is a connection from
        // before the count that was closed after it.
        XCTAssertLessThanOrEqual(settled(before), before, "descriptors were left open")
    }
}

/// A server whose daemon is not there.
final class MissingDaemonTests: XCTestCase {
    func testEveryToolSaysTheDaemonIsNotRunningAndHowToStartIt() throws {
        let nowhere = CredValetPaths(home: DaemonHarness.unusedHome())
        let tools = CredValetTools(configuration: MCPServer.Configuration(
            paths: nowhere, environment: ["PATH": "/usr/bin:/bin"], directory: "/private/tmp"))
        let session = try MCPSession(tools: tools.all)
        defer { XCTAssertTrue(session.finish()) }

        let calls: [(String, JSON)] = [
            ("credvalet_status", [:]),
            ("credvalet_find", ["query": "stripe"]),
            ("credvalet_describe", ["ref": "demo/key"]),
            ("credvalet_check", ["use": "run", "ref": "demo/key"]),
            ("credvalet_run", ["command": ["/usr/bin/true"], "env": ["K": "demo/key"]]),
            ("credvalet_run", ["command": ["/usr/bin/true"], "with": ["demo/key"]]),
            ("credvalet_http", ["url": "https://api.example.com/v1/things"]),
            ("credvalet_session", ["refs": ["demo/key"], "minutes": 5]),
            ("credvalet_save", ["ref": "demo/new", "source": "prompt"]),
        ]
        for (tool, arguments) in calls {
            let reply = session.call(tool, arguments)
            XCTAssertTrue(reply.isError, tool)
            XCTAssertTrue(reply.text.contains("CredValet is not running"), "\(tool): \(reply.text)")
            XCTAssertTrue(reply.text.contains("start `credvaletd`"), "\(tool): \(reply.text)")
            XCTAssertTrue(reply.text.contains("Ask the person to start it"), "\(tool): \(reply.text)")
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: nowhere.home.path), "asking must not create anything")
        XCTAssertEqual(session.protocolViolations, [])
    }
}

/// What the tools are and how they read their arguments. No daemon.
final class ToolTableTests: XCTestCase {
    private let tools = CredValetTools(configuration: MCPServer.Configuration(
        paths: CredValetPaths(home: URL(fileURLWithPath: "/tmp/credvalet-t-nowhere")), environment: [:], directory: "/private/tmp"))

    func testTheToolsAreTheOnesAnAgentIsPromised() throws {
        let all = tools.all
        XCTAssertEqual(
            all.map(\.name),
            ["find", "describe", "run", "http", "check", "save", "session", "status"].map { "\(Brand.cli)_\($0)" })
        XCTAssertFalse(all.contains { $0.name.contains("ssh") }, "the daemon's SSH side is not wired yet")
        XCTAssertEqual(Set(all.map(\.name)).count, all.count)

        for tool in all {
            let definition = tool.definition
            XCTAssertEqual(definition["name"]?.string, tool.name)
            XCTAssertFalse(definition["title"]?.string?.isEmpty ?? true, tool.name)
            let description = definition["description"]?.string ?? ""
            // Written for an agent that has never heard of credvalet.
            XCTAssertGreaterThan(description.count, 150, tool.name)
            XCTAssertTrue(description.contains(Brand.displayName), tool.name)
            XCTAssertFalse(description.contains("\n"), "\(tool.name): one paragraph")

            let schema = try XCTUnwrap(definition["inputSchema"], tool.name)
            XCTAssertEqual(schema["type"], "object", tool.name)
            XCTAssertEqual(schema["additionalProperties"], false, tool.name)
            let properties = schema["properties"]?.members ?? []
            for property in properties {
                XCTAssertNotNil(property.value["type"]?.string, "\(tool.name).\(property.key) has no type")
                XCTAssertGreaterThan(property.value["description"]?.string?.count ?? 0, 15, "\(tool.name).\(property.key) is not described")
            }
            for required in schema["required"]?.array ?? [] {
                XCTAssertTrue(properties.contains { JSON.string($0.key) == required }, "\(tool.name) requires \(required.serialized()), which it does not have")
            }
            XCTAssertNotNil(definition["annotations"]?["readOnlyHint"]?.bool, tool.name)
        }

        func hint(_ tool: String, _ name: String) -> Bool? {
            all.first { $0.name == tool }?.definition["annotations"]?[name]?.bool
        }
        for tool in ["credvalet_find", "credvalet_describe", "credvalet_check", "credvalet_status"] {
            XCTAssertEqual(hint(tool, "readOnlyHint"), true, tool)
        }
        for tool in ["credvalet_run", "credvalet_http", "credvalet_save", "credvalet_session"] {
            XCTAssertEqual(hint(tool, "readOnlyHint"), false, tool)
        }
        XCTAssertEqual(hint("credvalet_http", "openWorldHint"), true)
        XCTAssertEqual(hint("credvalet_find", "openWorldHint"), false)
    }

    func testTheSaveToolHasNoPlaceForAValue() throws {
        let save = try XCTUnwrap(tools.all.first { $0.name == "credvalet_save" })
        let properties = (save.inputSchema["properties"]?.members ?? []).map(\.key)
        XCTAssertEqual(properties, CredValetTools.saveArguments)
        for name in ["value", "secret", "password", "token", "key", "text", "content", "data"] {
            XCTAssertFalse(properties.contains(name), name)
        }
        XCTAssertEqual(save.inputSchema["properties"]?["source"]?["enum"], ["clipboard", "prompt"])
        XCTAssertTrue(save.description.contains("no argument for the value"), save.description)
    }

    private func arguments(_ json: JSON) -> ToolArguments {
        ToolArguments(tool: "credvalet_save", json: json)
    }

    /// The clipboard is only ever read by the daemon, and a test must not
    /// make a daemon read the real one. So this stops at the request.
    func testSaveFromTheClipboardAsksTheDaemonToReadIt() throws {
        let call = arguments([
            "ref": "credvalet://acme/stripe", "source": "clipboard", "kind": "api-key", "service": "stripe",
            "hosts": ["api.stripe.com"], "env_name": "STRIPE_API_KEY", "title": "Stripe", "environment": "prod", "tags": ["billing"],
        ])
        guard case .add(let add) = try CredValetTools.saveRequest(call, exists: false) else {
            return XCTFail("a new name should be added")
        }
        XCTAssertEqual(add.record.ref.path, "acme/stripe")
        XCTAssertEqual(add.record.kind, .apiKey)
        XCTAssertEqual(add.record.service, "stripe")
        XCTAssertEqual(add.record.hosts, ["api.stripe.com"])
        XCTAssertEqual(add.record.envName, "STRIPE_API_KEY")
        XCTAssertEqual(add.record.title, "Stripe")
        XCTAssertEqual(add.record.environment, "prod")
        XCTAssertEqual(add.record.tags, ["billing"])
        XCTAssertNil(add.record.level, "an agent does not get to choose how a record is protected")
        XCTAssertNil(add.record.auth)
        XCTAssertEqual(add.secrets.count, 1)
        XCTAssertEqual(add.secrets.first?.source, .clipboard)
        XCTAssertNil(add.secrets.first?.value, "the value never comes from the agent")
        XCTAssertNil(add.secrets.first?.field)

        guard case .replace(let set, let ignored) = try CredValetTools.saveRequest(call, exists: true) else {
            return XCTFail("an existing name should have its secret replaced")
        }
        XCTAssertEqual(set.ref.path, "acme/stripe")
        XCTAssertEqual(set.secret.source, .clipboard)
        XCTAssertNil(set.secret.value)
        XCTAssertEqual(ignored, ["kind", "service", "hosts", "env_name", "title", "environment", "tags"])

        guard case .replace(let field, let nothing) = try CredValetTools.saveRequest(
            arguments(["ref": "acme/stripe", "source": "prompt", "field": "webhook"]), exists: true)
        else { return XCTFail("expected a replacement") }
        XCTAssertEqual(field.secret.field, "webhook")
        XCTAssertEqual(field.secret.source, .prompt)
        XCTAssertTrue(field.secret.isTyped)
        XCTAssertEqual(nothing, [])
    }

    func testSaveChecksItsArgumentsBeforeAnythingElse() {
        XCTAssertNoThrow(try CredValetTools.checkSave(arguments(["ref": "a/b", "source": "prompt", "title": "An ordinary title"])))
        XCTAssertNoThrow(try CredValetTools.checkSave(arguments(["ref": "a/b", "source": "clipboard", "hosts": ["api.example.com"], "tags": ["x"]])))
        for form in ["bearer", "header:X-Api-Key", "header:Authorization=Token {secret}", "query:api_key", "basic:deploy", "path:/bot{secret}"] {
            XCTAssertNoThrow(
                try CredValetTools.checkSave(arguments(["ref": "a/b", "source": "prompt", "hosts": ["api.example.com"], "auth": .string(form)])), form)
        }
        // A secret where the recipe belongs is still a secret in an argument.
        XCTAssertThrowsError(try CredValetTools.checkSave(arguments(["ref": "a/b", "source": "prompt", "auth": .string("header:Authorization=Bearer " + Fixture.gitHubToken)])))
        for wrong: JSON in [
            ["ref": "a/b", "source": "prompt", "value": ""],
            ["ref": "a/b", "source": "prompt", "PASSWORD": "x"],
            ["ref": "a/b", "source": "prompt", "api-key": "x"],
            ["ref": "a/b", "source": "prompt", "notes": .string(Fixture.gitHubToken)],
            ["ref": "a/b", "source": "prompt", "tags": ["x", .string(Fixture.gitHubToken)]],
            ["ref": "a/b", "source": "prompt", "hosts": ["api.example.com", .string(Fixture.gitHubToken)]],
            ["ref": "a/b", "source": "prompt", "extra": ["deep": [["deeper": .string(Fixture.gitHubToken)]]]],
            ["ref": "a/b", "source": "prompt", "extra": .object([JSON.Member(Fixture.gitHubToken, 1)])],
        ] {
            XCTAssertThrowsError(try CredValetTools.checkSave(arguments(wrong)), wrong.serialized()) { error in
                XCTAssertEqual((error as? ToolFailure)?.message, CredValetTools.noInlineValue)
            }
        }
        // An argument that does not exist and is not a value is only that.
        XCTAssertThrowsError(try CredValetTools.checkSave(arguments(["ref": "a/b", "source": "prompt", "colour": "blue"]))) { error in
            XCTAssertTrue((error as? ToolFailure)?.message.contains("has no argument \"colour\"") ?? false, "\(error)")
        }
    }

    func testArgumentsAreReadWithMessagesThatNameThem() throws {
        let call = ToolArguments(tool: "credvalet_demo", json: [
            "text": "words", "empty": "", "whole": 3, "wholeAsFloat": .number("3.0"), "part": .number("2.5"), "list": ["a", "b"], "mixed": ["a", 1],
            "pairs": ["zeta": "1", "alpha": "2"], "nothing": nil, "flag": true, "kind": "API_Key",
        ])
        XCTAssertEqual(try call.string("text"), "words")
        XCTAssertNil(try call.string("absent"))
        XCTAssertNil(try call.string("nothing"), "null is the same as not given")
        XCTAssertFalse(call.has("nothing"))
        XCTAssertEqual(try call.required("text"), "words")
        XCTAssertEqual(try call.int("whole"), 3)
        XCTAssertEqual(try call.int("wholeAsFloat"), 3)
        XCTAssertEqual(try call.number("part"), 2.5)
        XCTAssertEqual(try call.strings("list"), ["a", "b"])
        XCTAssertEqual(try call.pairs("pairs")?.map { $0.name }, ["zeta", "alpha"], "in the order they were written")
        let kind: RecordKind? = try call.choice("kind", CredValetTools.kinds)
        XCTAssertEqual(kind, .apiKey)

        func message(_ body: () throws -> Void) -> String {
            do {
                try body()
                XCTFail("expected a failure")
                return ""
            } catch {
                return (error as? ToolFailure)?.message ?? "\(error)"
            }
        }
        XCTAssertEqual(message { _ = try call.string("whole") }, "\"whole\" must be a string, not a number.")
        XCTAssertEqual(message { _ = try call.int("part") }, "\"part\" must be a whole number, not a number.")
        XCTAssertEqual(message { _ = try call.int("text") }, "\"text\" must be a whole number, not a string.")
        XCTAssertEqual(message { _ = try call.strings("mixed") }, "\"mixed\" must be a list of strings, not an array.")
        XCTAssertEqual(message { _ = try call.strings("text") }, "\"text\" must be a list of strings, not a string.")
        XCTAssertEqual(message { _ = try call.pairs("list") }, "\"list\" must be an object of strings, not an array.")
        XCTAssertEqual(message { _ = try call.required("absent") }, "credvalet_demo needs \"absent\".")
        XCTAssertEqual(message { _ = try call.required("empty") }, "credvalet_demo needs \"empty\".")
        XCTAssertEqual(message { _ = try call.choice("text", CredValetTools.kinds) }.prefix(34), "\"text\" must be one of: api-key, to")
        XCTAssertEqual(message { try call.allow(["text"]) }, "credvalet_demo has no argument \"empty\". It takes: text.")
        XCTAssertNoThrow(try call.allow(["text", "empty", "whole", "wholeAsFloat", "part", "list", "mixed", "pairs", "nothing", "flag", "kind"]))
    }

    func testCredValetValuesBecomeJSON() throws {
        let record = try JSON(encoding: ["zeta": 1, "alpha": 2])
        XCTAssertEqual(record.serialized(), #"{"alpha":2,"zeta":1}"#, "credvalet encodes with sorted names")
        XCTAssertEqual(try JSON(encoding: try Ref("demo/key")), "demo/key")
        let date = try JSON(encoding: Date(timeIntervalSince1970: 1_700_000_000))
        XCTAssertNotNil(date.string, "dates are written as text: \(date.serialized())")
    }

    func testKindsAndLevelsAreWrittenTheWayTheCommandLineWritesThem() {
        XCTAssertEqual(CredValetTools.label("apiKey"), "api-key")
        XCTAssertEqual(CredValetTools.label("sshKey"), "ssh-key")
        XCTAssertEqual(CredValetTools.label("recoveryCodes"), "recovery-codes")
        XCTAssertEqual(CredValetTools.label("offLimits"), "off-limits")
        XCTAssertEqual(CredValetTools.label("token"), "token")
        XCTAssertEqual(CredValetTools.kinds.map(\.0), ["api-key", "token", "login", "server", "ssh-key", "private-key", "database", "recovery-codes", "custom"])
    }

    func testAResponseIsShownAsTextWhenItIsText() throws {
        let ref = try Ref("demo/local")
        var reply = HTTPCall.Reply(
            status: 201,
            headers: [
                HeaderField(name: "Content-Type", value: "text/plain"), HeaderField(name: "Set-Cookie", value: "a=1"),
                HeaderField(name: "set-cookie", value: "b=2"),
            ],
            body: Data("héllo".utf8), truncated: false, ref: ref)
        var shown = CredValetTools.response(reply)
        XCTAssertEqual(shown.serialized(), #"{"status":201,"credential":"credvalet://demo/local","headers":{"Content-Type":"text/plain","Set-Cookie":"a=1, b=2"},"body":"héllo"}"#)

        // Bytes that are not text.
        reply.body = Data([0xC3, 0x28, 0xFF])
        reply.headers = []
        shown = CredValetTools.response(reply)
        XCTAssertEqual(shown["body_base64"], .string(Data([0xC3, 0x28, 0xFF]).base64EncodedString()))
        XCTAssertNil(shown["body"])
        XCTAssertNotNil(shown["note"])

        // A cut that lands inside a character drops the pieces of it.
        let limit = CredValetTools.returnLimit
        reply.body = Data(String(repeating: "a", count: limit - 1).utf8) + Data("é".utf8) + Data("tail".utf8)
        reply.truncated = true
        shown = CredValetTools.response(reply)
        XCTAssertEqual(shown["body"]?.string, String(repeating: "a", count: limit - 1))
        XCTAssertEqual(shown["body_cut"], .string("Showing the first \(limit) of \(limit + 5) bytes."))
        XCTAssertNotNil(shown["body_incomplete"], "the daemon itself stopped reading")

        reply.body = Data()
        reply.truncated = false
        XCTAssertEqual(CredValetTools.response(reply)["body"], "")
    }

    func testAStreamKeepsItsEnd() throws {
        var ends: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&ends), 0)
        let reader = StreamReader(descriptor: ends[0], limit: 1000)
        reader.start()
        // 5,000 bytes of two-byte characters, so that a cut by bytes lands
        // inside one, then a line to recognise the end by.
        let text = String(repeating: "é", count: 2500) + "x\nlast line\n"
        try Wire.writeAll(Data(text.utf8), to: ends[1])
        close(ends[1])
        XCTAssertTrue(reader.wait(until: Date().addingTimeInterval(5)))

        let captured = reader.captured()
        XCTAssertEqual(captured.total, text.utf8.count)
        XCTAssertLessThanOrEqual(captured.kept, 1000)
        XCTAssertGreaterThanOrEqual(captured.kept, 999)
        XCTAssertTrue(captured.text.hasSuffix("éx\nlast line\n"), String(captured.text.suffix(20)))
        XCTAssertFalse(captured.text.contains("\u{FFFD}"), "half a character was kept")

        // Short output is kept whole.
        XCTAssertEqual(pipe(&ends), 0)
        let short = StreamReader(descriptor: ends[0], limit: 1000)
        short.start()
        try Wire.writeAll(Data("all of it".utf8), to: ends[1])
        close(ends[1])
        XCTAssertTrue(short.wait(until: Date().addingTimeInterval(5)))
        XCTAssertEqual(short.captured().text, "all of it")
        XCTAssertEqual(short.captured().total, 9)
    }

    func testAStreamThatNeverEndsCanBeLeft() throws {
        var ends: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&ends), 0)
        defer { close(ends[1]) }
        let reader = StreamReader(descriptor: ends[0], limit: 1000)
        reader.start()
        try Wire.writeAll(Data("so far".utf8), to: ends[1])
        XCTAssertFalse(reader.wait(until: Date().addingTimeInterval(0.3)), "the other end is still open")
        XCTAssertTrue(eventually { reader.captured().text == "so far" })
        reader.stop()
        XCTAssertTrue(reader.wait(until: Date().addingTimeInterval(3)), "asked to stop, the reader lets go of its end")
    }
}
