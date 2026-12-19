import XCTest
import CredValetCore
import CredValetProxy
@testable import CredValetDaemon

/// `run` in proxy mode: the command holds a placeholder, and the daemon
/// puts the secret into requests to the record's own hosts. The command is
/// the system's curl, talking to a server on the loopback address.
final class ProxyTests: XCTestCase {
    private var harness: Harness!
    private var server: EchoServer!
    private let secret = "sk-test-FAKE-0123456789abcdef"
    private let curl = "/usr/bin/curl"

    override func setUpWithError() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        harness = try Harness(proxy: true)
        server = try EchoServer()
        try harness.add("demo/local", secret: secret, hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
    }

    override func tearDown() {
        server?.stop()
        harness?.stop()
    }

    /// Runs a shell line with `KEY` bound to the record, through the proxy.
    private func run(_ script: String, mode: RunMode = .auto) throws -> Harness.RunResult {
        try harness.run(["/bin/sh", "-c", script], bindings: ["KEY": "demo/local"], mode: mode)
    }

    func testTheCommandHoldsAPlaceholderAndTheServiceGetsTheSecret() throws {
        let result = try run(
            "echo \"held=$KEY\"; \(curl) -sS -H \"Authorization: Bearer $KEY\" -H 'X-Trace: abc' '\(server.origin)/v1/models?limit=2'")
        XCTAssertEqual(result.exitCode, 0, result.error)

        // The command never had the secret.
        XCTAssertTrue(result.output.contains("held=credvalet-placeholder-"), result.output)
        XCTAssertFalse(result.output.contains(secret), result.output)
        // The server got it, in the request the command wrote.
        let seen = try XCTUnwrap(server.received.last)
        XCTAssertEqual(seen.method, "GET")
        XCTAssertEqual(seen.target, "/v1/models?limit=2")
        XCTAssertEqual(seen.headers["authorization"], "Bearer \(secret)")
        XCTAssertEqual(seen.headers["x-trace"], "abc")
        XCTAssertNil(seen.headers["proxy-authorization"])
        // And its echo was taken out of the answer on the way back.
        XCTAssertTrue(result.output.contains("Bearer [redacted by credvalet]"), result.output)

        // One prompt, for the command, saying what it gets.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertFalse(harness.approver.requests[0].handsOver)
        XCTAssertTrue(harness.approver.requests[0].details.contains { $0.contains("gets a placeholder for KEY") })
        // Each request that used the secret is in the log, without it.
        let entry = try XCTUnwrap(try harness.call(ReadAudit(limit: 1)).entries.last)
        XCTAssertEqual(entry.operation, "proxy")
        XCTAssertEqual(entry.records, ["demo/local"])
        XCTAssertEqual(entry.target, "GET \(server.origin)/v1/models")
    }

    func testALineEndAfterTheValueIsNotSent() throws {
        try harness.add("demo/windows", secret: secret + "\r\n", hosts: [server.origin], auth: .bearer)
        let result = try harness.run(
            ["/bin/sh", "-c", "\(curl) -sS -H \"Authorization: Bearer $KEY\" '\(server.origin)/v1/models'"],
            bindings: ["KEY": "demo/windows"])
        XCTAssertEqual(result.exitCode, 0, result.error)
        XCTAssertEqual(server.received.last?.headers["authorization"], "Bearer \(secret)")
        XCTAssertFalse(result.output.contains(secret), result.output)
    }

    func testTheAnswerIsAskedForWholeAndReadable() throws {
        // Compressed, in another character set or in pieces, an echo of
        // the secret would get past.
        let result = try run(
            "\(curl) -sS --compressed -H 'Accept-Charset: utf-16' -H 'Range: bytes=0-9' "
            + "-H \"Authorization: Bearer $KEY\" '\(server.origin)/v1/x'")
        XCTAssertEqual(result.exitCode, 0, result.error)
        let seen = try XCTUnwrap(server.received.last)
        XCTAssertEqual(seen.headers["authorization"], "Bearer \(secret)")
        XCTAssertEqual(seen.headers["accept-encoding"], "identity")
        XCTAssertNil(seen.headers["accept-charset"])
        XCTAssertNil(seen.headers["range"])
        XCTAssertFalse(result.output.contains(secret))
        XCTAssertTrue(result.output.contains("Bearer [redacted by credvalet]"), result.output)
    }

    func testThePlaceholderIsWorthNothingElsewhere() throws {
        let other = try EchoServer()
        defer { other.stop() }
        // Sent to a host the record does not name: refused, and said so.
        let refused = try run("\(curl) -sS -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer $KEY\" '\(other.origin)/x'")
        XCTAssertEqual(refused.output, "403")
        XCTAssertTrue(other.received.isEmpty)

        // Sent around the proxy: the server gets a placeholder.
        _ = try run("\(curl) -sS --noproxy '*' -o /dev/null -H \"Authorization: Bearer $KEY\" '\(server.origin)/x'")
        let seen = try XCTUnwrap(server.received.last)
        XCTAssertTrue(seen.headers["authorization"]?.hasPrefix("Bearer credvalet-placeholder-") == true)
    }

    func testTheSecretGoesOnlyWhereTheRecordPutsIt() throws {
        // In another header, or in the URL, a service might pass it on.
        for script in [
            "\(curl) -sS -w '%{http_code}' -H \"X-Forward-This: $KEY\" '\(server.origin)/x'",
            "\(curl) -sS -w '%{http_code}' \"\(server.origin)/fetch?url=http://example.invalid/$KEY\"",
            "\(curl) -sS -w '%{http_code}' -H \"Authorization: Bearer $KEY\" -H \"X-Copy: $KEY\" '\(server.origin)/x'",
        ] {
            let result = try run(script)
            XCTAssertTrue(result.output.hasSuffix("403"), result.output)
            XCTAssertTrue(result.output.contains("does not put the credential"), result.output)
        }
        XCTAssertTrue(server.received.isEmpty)
        let entry = try XCTUnwrap(try harness.call(ReadAudit(limit: 1)).entries.last)
        XCTAssertEqual(entry.outcome, .denied)
        XCTAssertEqual(entry.target, "GET \(server.origin)/x")
    }

    /// The proxy writes the secret into the request in forms of its own:
    /// in a path, where fewer characters are escaped than elsewhere, and
    /// inside a Basic credential. A server that repeats what it was sent
    /// must not hand those back either.
    func testTheFormsTheProxyWritesAreRemovedFromTheAnswer() throws {
        let odd = "12345:AB+cd?ef#gh%ij"
        let sent = "12345:AB+cd%3Fef%23gh%25ij"
        try harness.add("demo/odd", secret: odd, hosts: [server.origin], auth: AuthRecipe(pathPrefix: "/bot{secret}"))
        var result = try harness.run(
            ["/bin/sh", "-c", "\(curl) -sS \"\(server.origin)/bot$KEY/getMe\""], bindings: ["KEY": "demo/odd"])
        XCTAssertEqual(result.exitCode, 0, result.error)
        XCTAssertEqual(server.received.last?.target, "/bot\(sent)/getMe")
        XCTAssertFalse(result.output.contains(sent), result.output)
        XCTAssertFalse(result.output.contains("cd%3Fef"), result.output)
        XCTAssertTrue(result.output.contains("bot[redacted by credvalet]"), result.output)

        // A short password, with a user name in front of it.
        var basic = AuthRecipe()
        basic.basic = .init(username: "{field:user}", password: "{secret}")
        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("demo/basic"), kind: .login, fields: ["user": "deploy"], hosts: [server.origin], auth: basic),
            secrets: [SecretInput(value: Data("pw-12345".utf8))]))
        result = try harness.run(
            ["/bin/sh", "-c", "\(curl) -sS -i -u \"deploy:$KEY\" '\(server.origin)/login'"], bindings: ["KEY": "demo/basic"])
        XCTAssertEqual(result.exitCode, 0, result.error)
        let credential = Data("deploy:pw-12345".utf8).base64EncodedString()
        XCTAssertEqual(server.received.last?.headers["authorization"], "Basic \(credential)")
        XCTAssertFalse(result.output.contains(credential), result.output)
        XCTAssertTrue(result.output.contains("Basic [redacted by credvalet]"), result.output)
    }

    /// What a command could try so that its requests leave no trace: take
    /// the log away, use the key, put the log back.
    func testARequestThatCannotBeRecordedIsNotPassedOn() throws {
        let log = harness.paths.auditLog.path
        let result = try run(
            "mv '\(log)' '\(log).aside' && mkdir '\(log)' && "
            + "\(curl) -sS -w '%{http_code}' -H \"Authorization: Bearer $KEY\" '\(server.origin)/v1/x'; "
            + "rmdir '\(log)' && mv '\(log).aside' '\(log)'")
        XCTAssertEqual(result.exitCode, 0, result.error)
        XCTAssertTrue(result.output.hasSuffix("403"), result.output)
        XCTAssertTrue(result.output.contains("cannot write the audit log"), result.output)
        XCTAssertTrue(server.received.isEmpty, "the request was passed on")

        // The log is whole, and it is true: a command was started, nothing
        // was sent, and for a while the log could not be written.
        let entries = try harness.call(ReadAudit()).entries
        XCTAssertEqual(entries.map(\.operation), ["add", "run", "audit"])
        XCTAssertTrue(entries.last?.detail?.contains("1 entry is missing") == true, entries.last?.detail ?? "")
        let check = try harness.call(VerifyAudit())
        XCTAssertTrue(check.intact, check.problem ?? "")
    }

    func testRulesDecideEachRequest() throws {
        var changes = RecordChanges()
        changes.rules = [try AccessRule(parsing: "deny DELETE /v1/**"), try AccessRule(parsing: "ask POST /v1/charges")]
        _ = try harness.call(Edit(ref: try Ref("demo/local"), changes: changes))
        harness.approver.forget()

        let blocked = try run("\(curl) -sS -X DELETE -w '%{http_code}' -H \"Authorization: Bearer $KEY\" '\(server.origin)/v1/things/1'")
        XCTAssertTrue(blocked.output.contains("blocked by rule: deny DELETE /v1/**"), blocked.output)
        XCTAssertTrue(blocked.output.hasSuffix("403"), blocked.output)
        XCTAssertTrue(server.received.isEmpty)

        // The approval of the command was remembered. A rule that asks is
        // still put to the person, for that one request.
        harness.approver.forget()
        let asked = try run("\(curl) -sS -X POST -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer $KEY\" '\(server.origin)/v1/charges'")
        XCTAssertEqual(asked.output, "200")
        XCTAssertEqual(harness.approver.requests.count, 1)
        let prompt = try XCTUnwrap(harness.approver.requests.first)
        XCTAssertEqual(prompt.action, "send POST \(server.origin)/v1/charges with demo/local")
        XCTAssertFalse(prompt.rememberable)
        XCTAssertTrue(prompt.details.contains { $0.hasPrefix("from the command: ") })

        harness.approver.denyAll()
        let declined = try run("\(curl) -sS -X POST -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer $KEY\" '\(server.origin)/v1/charges'")
        XCTAssertEqual(declined.output, "403")
        XCTAssertEqual(server.received.count, 1)
    }

    func testAStrictRecordIsAskedAboutOncePerCommand() throws {
        try harness.add("demo/strict", secret: secret, hosts: [server.origin], auth: .bearer, level: .strict)
        harness.approver.forget()
        let result = try harness.run(
            ["/bin/sh", "-c", "for n in 1 2 3; do \(curl) -sS -o /dev/null -H \"Authorization: Bearer $KEY\" '\(server.origin)/v1/n'; done"],
            bindings: ["KEY": "demo/strict"])
        XCTAssertEqual(result.exitCode, 0, result.error)
        XCTAssertEqual(server.received.count, 3)
        XCTAssertEqual(server.received.last?.headers["authorization"], "Bearer \(secret)")
        // One question for the command, none for its requests. The next
        // command is asked about again.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertFalse(harness.approver.requests[0].rememberable)
        _ = try harness.run(["/usr/bin/true"], bindings: ["KEY": "demo/strict"])
        XCTAssertEqual(harness.approver.requests.count, 2)
    }

    func testTheSessionEndsWithTheCommand() throws {
        // A command that leaves its proxy address behind.
        let result = try run("printf %s \"$http_proxy\"")
        let address = result.output
        XCTAssertTrue(address.hasPrefix("http://credvalet:"), "the address was not printed")

        let process = Process()
        process.executableURL = URL(fileURLWithPath: curl)
        process.arguments = ["-sS", "-o", "/dev/null", "-w", "%{http_code}", "-x", address, "\(server.origin)/x"]
        let output = Foundation.Pipe()
        process.standardOutput = output
        process.standardError = Foundation.Pipe()
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self), "407")
        XCTAssertTrue(server.received.isEmpty)
    }

    func testOnlyCommandsStartedByCredValetMayUseTheProxy() throws {
        let port = try XCTUnwrap(try harness.call(Status()).proxyPort)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: curl)
        process.arguments = ["-sS", "-o", "/dev/null", "-w", "%{http_code}", "-x", "http://127.0.0.1:\(port)", "\(server.origin)/x"]
        let output = Foundation.Pipe()
        process.standardOutput = output
        process.standardError = Foundation.Pipe()
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self), "407")
        XCTAssertTrue(server.received.isEmpty)
    }

    func testAProgramThatIgnoresTheProxyIsToldWhatHappened() throws {
        let result = try run("exit 3")
        XCTAssertEqual(result.exitCode, 3)
        XCTAssertTrue(result.error.contains("KEY held a placeholder"), result.error)
        XCTAssertTrue(result.error.contains("--mode environment"), result.error)
        // No noise when the command went well, or when its request reached
        // the proxy and was turned away there.
        XCTAssertEqual(try run("true").error, "")
        let refused = try run("\(curl) -sS -f -o /dev/null -H \"X-Other: $KEY\" '\(server.origin)/x'")
        XCTAssertNotEqual(refused.exitCode, 0)
        XCTAssertFalse(refused.error.contains("held a placeholder"), refused.error)
    }

    func testTheModeCanBeChosen() throws {
        // In the environment the command holds the value itself.
        let handed = try run("printf %s \"${#KEY}\"", mode: .environment)
        XCTAssertEqual(handed.output, String(secret.count))
        // A record with nowhere to send its secret cannot go through the proxy.
        try harness.add("demo/plain", secret: secret)
        assertFails(.invalid) {
            try harness.run(["/bin/sh", "-c", "true"], bindings: ["K": "demo/plain"], mode: .proxy)
        }
    }

    // MARK: Where the secret is put

    private func head(_ path: String, _ headers: [(String, String)] = []) -> ProxyRequestHead {
        ProxyRequestHead(
            method: "GET", scheme: "https", host: "api.example.com", port: 443, path: path,
            headers: headers.map { (name: $0.0, value: $0.1) })
    }

    private func record(_ recipe: AuthRecipe, fields: [String: String] = [:]) -> Record {
        var record = Record(ref: try! Ref("demo/api"), kind: .apiKey, auth: recipe)
        for (name, value) in fields { record.setField(Field(name: name, value: .plain(value))) }
        return record
    }

    func testTheRecipeSaysWhereTheSecretGoes() throws {
        let placeholder = "credvalet-placeholder-abc"

        // A header the recipe names.
        var request = head("/v1/x", [("x-api-key", placeholder), ("Accept", "*/*")])
        XCTAssertTrue(ProxyService.substitute(
            placeholder: placeholder, secret: secret, recipe: .header("X-Api-Key"), record: record(.header("X-Api-Key")), in: &request))
        XCTAssertEqual(request.headers[0].value, secret)
        XCTAssertEqual(request.headers[1].value, "*/*")

        // Basic credentials are encoded; the placeholder is found inside.
        let basic = AuthRecipe(basic: .init(username: "{user}", password: "{secret}"))
        let encoded = Data("alice:\(placeholder)".utf8).base64EncodedString()
        request = head("/v1/x", [("Authorization", "Basic \(encoded)")])
        XCTAssertTrue(ProxyService.mentions(placeholder, in: request))
        XCTAssertTrue(ProxyService.substitute(
            placeholder: placeholder, secret: secret, recipe: basic, record: record(basic), in: &request))
        XCTAssertEqual(request.headers[0].value, "Basic " + Data("alice:\(secret)".utf8).base64EncodedString())

        // A query parameter the recipe names, and no other.
        let odd = "a b&c=d/é"
        request = head("/v1/x?key=\(placeholder)&limit=3")
        XCTAssertTrue(ProxyService.substitute(
            placeholder: placeholder, secret: odd, recipe: .query("key"), record: record(.query("key")), in: &request))
        XCTAssertEqual(request.path, "/v1/x?key=a%20b%26c%3Dd%2F%C3%A9&limit=3")
        request = head("/v1/x?callback=\(placeholder)")
        XCTAssertFalse(ProxyService.substitute(
            placeholder: placeholder, secret: secret, recipe: .query("key"), record: record(.query("key")), in: &request))

        // The start of the path, for services that put a token there.
        let prefixed = AuthRecipe(pathPrefix: "/bot{secret}")
        request = head("/bot\(placeholder)/sendMessage?chat=1")
        XCTAssertEqual(
            ProxyService.policyPath(request.path, recipe: prefixed, record: record(prefixed), placeholder: placeholder),
            "/sendMessage?chat=1")
        XCTAssertTrue(ProxyService.substitute(
            placeholder: placeholder, secret: "123:ABC", recipe: prefixed, record: record(prefixed), in: &request))
        XCTAssertEqual(request.path, "/bot123:ABC/sendMessage?chat=1")
        request = head("/files/\(placeholder)")
        XCTAssertFalse(ProxyService.substitute(
            placeholder: placeholder, secret: secret, recipe: prefixed, record: record(prefixed), in: &request))

        // Not in a header the recipe does not name, and not in a request
        // line that would stop being one.
        request = head("/v1/x", [("X-Other", placeholder)])
        XCTAssertFalse(ProxyService.substitute(
            placeholder: placeholder, secret: secret, recipe: .bearer, record: record(.bearer), in: &request))
        request = head("/v1/x?key=\(placeholder)")
        XCTAssertTrue(ProxyService.substitute(
            placeholder: placeholder, secret: "two\nlines", recipe: .query("key"), record: record(.query("key")), in: &request))
        XCTAssertEqual(request.path, "/v1/x?key=two%0Alines")
    }
}
