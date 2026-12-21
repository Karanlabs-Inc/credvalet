import XCTest
import CredValetCore
@testable import CredValetDaemon

/// `http`: requests the daemon makes with a record's credential.
final class HTTPTests: XCTestCase {
    private var harness: Harness!
    private var server: EchoServer!
    private let secret = "sk-test-FAKE-0123456789abcdef"
    private let ref = "demo/local"

    override func setUpWithError() throws {
        harness = try Harness()
        server = try EchoServer()
        try harness.add(ref, secret: secret, hosts: [server.origin], auth: .bearer)
        harness.approver.forget()
    }

    override func tearDown() {
        server.stop()
        harness.stop()
    }

    private func call(
        _ method: String = "GET", _ path: String, ref: String? = "demo/local",
        headers: [HeaderField] = [], body: Data? = nil
    ) throws -> HTTPCall.Reply {
        try harness.call(HTTPCall(
            ref: try ref.map { try Ref($0) }, method: method, url: server.origin + path, headers: headers, body: body))
    }

    func testTheCredentialIsAttachedAndItsEchoIsRemoved() throws {
        let reply = try call("POST", "/v1/things?limit=3", headers: [HeaderField(name: "X-Trace", value: "abc")], body: Data(#"{"a":1}"#.utf8))
        XCTAssertEqual(reply.status, 200)
        XCTAssertEqual(reply.ref.path, ref)
        XCTAssertFalse(reply.truncated)

        // The server saw the real thing.
        let seen = try XCTUnwrap(server.received.last)
        XCTAssertEqual(seen.method, "POST")
        XCTAssertEqual(seen.target, "/v1/things?limit=3")
        XCTAssertEqual(seen.headers["authorization"], "Bearer \(secret)")
        XCTAssertEqual(seen.headers["x-trace"], "abc")
        XCTAssertEqual(seen.body, Data(#"{"a":1}"#.utf8))
        XCTAssertNil(seen.headers["cookie"])

        // The client did not, in the body or in a header.
        let body = String(decoding: reply.body, as: UTF8.self)
        XCTAssertFalse(body.contains(secret), body)
        XCTAssertTrue(body.contains("Bearer [redacted by credvalet]"), body)
        let echoed = try XCTUnwrap(reply.headers.first { $0.name.lowercased() == "x-echo-auth" })
        XCTAssertEqual(echoed.value, "Bearer [redacted by credvalet]")
        let length = try XCTUnwrap(reply.headers.first { $0.name.lowercased() == "content-length" })
        XCTAssertEqual(Int(length.value), reply.body.count)
    }

    /// A service can put the credential into the name of a header as well
    /// as into a value. Such a header is not passed on, in whatever case
    /// the name arrives, and the answer counts as one that held the
    /// secret.
    func testACredentialInTheNameOfAHeaderIsNotPassedOn() throws {
        for path in ["/named", "/named/lower"] {
            let reply = try call("GET", path)
            XCTAssertEqual(reply.status, 200, path)
            XCTAssertEqual(server.received.last?.headers["authorization"], "Bearer \(secret)")
            for header in reply.headers {
                XCTAssertFalse(header.name.lowercased().contains(secret.lowercased()), "\(path): \(header.name)")
                XCTAssertNotEqual(header.value, "in-a-name", "\(path): \(header.name)")
            }
            // The headers next to it are.
            XCTAssertEqual(reply.headers.first { $0.name.lowercased() == "x-kept" }?.value, "yes", path)
            let entry = try XCTUnwrap(try harness.call(ReadAudit(limit: 1)).entries.last)
            XCTAssertEqual(entry.outcome.rawValue, "masked", path)
            XCTAssertFalse(entry.detail?.lowercased().contains(secret.lowercased()) ?? false)
        }
    }

    func testTheRecordIsFoundFromTheURL() throws {
        let reply = try call("GET", "/v1/models", ref: nil)
        XCTAssertEqual(reply.ref.path, ref)
        // Two records for one host: the client has to say which.
        try harness.add("demo/second", hosts: [server.origin], auth: .bearer)
        let message = assertFails(.invalid) { try call("GET", "/v1/models", ref: nil) }
        XCTAssertTrue(message.contains("demo/local") && message.contains("demo/second"), message)
        let none = assertFails(.notFound) {
            try harness.call(HTTPCall(method: "GET", url: "https://nobody.example.com/"))
        }
        XCTAssertTrue(none.contains("no record is set up for nobody.example.com"), none)
    }

    func testTheSecretOnlyGoesToItsOwnHosts() throws {
        let before = server.received.count
        for url in [
            "http://127.0.0.1:1/v1/models",                 // another port
            "https://127.0.0.1:\(server.port)/v1/models",   // another scheme
            "http://localhost:\(server.port)/v1/models",    // another name for the same place
            "https://evil.example.com/v1/models",
        ] {
            let message = assertFails(.denied) {
                try harness.call(HTTPCall(ref: try Ref(ref), method: "GET", url: url))
            }
            XCTAssertTrue(message.contains("may only be sent to"), message)
        }
        XCTAssertEqual(server.received.count, before, "a refused request was sent")
        XCTAssertTrue(harness.approver.requests.isEmpty, "nobody is asked about a request to the wrong host")
    }

    func testURLsThatSayOneThingAndMeanAnotherAreRefused() throws {
        for url in [
            "http://127.0.0.1:\(server.port)@evil.example.com/",   // credentials that look like a host
            "http://user:pw@127.0.0.1:\(server.port)/",
            "ftp://127.0.0.1:\(server.port)/",
            "//127.0.0.1:\(server.port)/",
            "http://127.0.0.1:\(server.port)/a\r\nHost: evil.example.com",
            "http://127.0.0.1%2eevil.example.com/",
            "",
        ] {
            assertFails(.invalid) { try harness.call(HTTPCall(ref: try Ref(ref), method: "GET", url: url)) }
        }
        assertFails(.invalid) { try harness.call(HTTPCall(ref: try Ref(ref), method: "GET /x HTTP/1.1\r\nX:", url: server.origin + "/")) }

        // An international name is matched in the form it is sent in.
        let parsed = try HTTPBroker.parse(url: "https://bücher.example/katalog", method: "get")
        XCTAssertEqual(parsed.shape.host, "xn--bcher-kva.example")
        XCTAssertEqual(parsed.shape.method, "GET")
        XCTAssertEqual(try HTTPBroker.parse(url: "https://API.Example.COM", method: "GET").shape.host, "api.example.com")
        XCTAssertEqual(try HTTPBroker.parse(url: "https://api.example.com", method: "GET").shape.path, "/")
        XCTAssertEqual(try HTTPBroker.parse(url: "http://[::1]:8080/x", method: "GET").shape.port, 8080)
        XCTAssertTrue(try HostPattern("http://[::1]:8080").matches(
            scheme: "http", host: try HTTPBroker.parse(url: "http://[::1]:8080/x", method: "GET").shape.host, port: 8080))
        XCTAssertThrowsError(try HTTPBroker.parse(url: "http://[fe80::1%25en0]/", method: "GET"))
        XCTAssertThrowsError(try HTTPBroker.parse(url: "https://a.example/" + String(repeating: "a", count: 9000), method: "GET"))
    }

    func testHeadersThatCarryTheCredentialOrRedirectTheRequestCannotBeSet() throws {
        let before = server.received.count
        let own = assertFails(.invalid) { try call("GET", "/x", headers: [HeaderField(name: "authorization", value: "Bearer mine")]) }
        XCTAssertTrue(own.contains("carries the credential"), own)
        for name in ["Host", "Content-Length", "Transfer-Encoding", "X-HTTP-Method-Override", "X-Original-URL", "X-Forwarded-Host"] {
            let message = assertFails(.invalid) { try call("GET", "/x", headers: [HeaderField(name: name, value: "v")]) }
            XCTAssertTrue(message.contains("cannot be set"), message)
        }
        assertFails(.invalid) { try call("GET", "/x", headers: [HeaderField(name: "X-A", value: "v\r\nX-Injected: 1")]) }
        assertFails(.invalid) { try call("GET", "/x", headers: [HeaderField(name: "X A", value: "v")]) }
        XCTAssertEqual(server.received.count, before)
    }

    func testAnAnswerInPartsIsNotPassedOn() throws {
        let message = assertFails(.failed) { try call("GET", "/partial") }
        XCTAssertTrue(message.contains("a part of a body"), message)
        XCTAssertFalse(message.contains(String(secret.prefix(8))), message)
        assertFails(.invalid) { try call("GET", "/x", headers: [HeaderField(name: "Request-Range", value: "bytes=0-9")]) }
    }

    func testASecretTooShortToBeRemovedFromAnAnswerIsNotSent() throws {
        try harness.add("demo/pin", secret: "12345", hosts: [server.origin], auth: .header("X-Pin"))
        let before = server.received.count
        let message = assertFails(.invalid) { try call("GET", "/x", ref: "demo/pin") }
        XCTAssertTrue(message.contains("too short"), message)
        XCTAssertEqual(server.received.count, before)
    }

    /// Where a body is cut at the size limit, the end is dropped by an
    /// amount that covers the longest form of the secret and does not
    /// depend on what the bytes are.
    func testTheEndOfACutBodyIsDropped() {
        XCTAssertEqual(HTTPBroker.cutOffTail(longestForm: 0), 256)
        XCTAssertEqual(HTTPBroker.cutOffTail(longestForm: 100), 512)
        for longest in [6, 40, 108, 300, 4096] {
            let tail = HTTPBroker.cutOffTail(longestForm: longest)
            XCTAssertGreaterThanOrEqual(tail, 4 * longest + Redactor.marker.count)
            XCTAssertEqual(tail % 256, 0)
        }
    }

    func testAnEchoCannotBeHiddenInAnotherFormOfTheResponse() throws {
        // A compressed answer is read after it has been unpacked.
        let reply = try call("GET", "/encoded/gzip")
        XCTAssertEqual(reply.status, 200)
        let text = String(decoding: reply.body, as: UTF8.self)
        XCTAssertTrue(text.contains("Bearer [redacted by credvalet]"), text)
        XCTAssertFalse(text.contains(secret))
        XCTAssertEqual(server.received.last?.headers["accept-encoding"], "gzip")

        // One in a coding that was not asked for is not passed on at all,
        // whatever it really holds.
        let message = assertFails(.failed) { try call("GET", "/encoded/x-odd") }
        XCTAssertTrue(message.contains("cannot check for the credential"), message)
        XCTAssertEqual(try harness.call(ReadAudit(limit: 1)).entries.last?.outcome, .failed)
        // For codings URLSession knows, it may also fail to unpack what
        // the server sent, or unpack it to nothing. Each of these is fine.
        // What must not happen is that bytes come through.
        for coding in ["br", "zstd", "deflate", "compress", "gzip,%20gzip", "gzip,%20br"] {
            do {
                let reply = try call("GET", "/encoded/\(coding)")
                XCTAssertTrue(reply.body.isEmpty, "\(coding): \(reply.body.count) bytes came through")
            } catch let error as CredValetError {
                XCTAssertEqual(error.code, .failed, "\(coding): \(error.message)")
            }
        }

        // And the client cannot ask for the response compressed, in
        // another character set, or in pieces.
        for name in ["Accept-Encoding", "Accept-Charset", "Range", "If-Range"] {
            let before = server.received.count
            let message = assertFails(.invalid) {
                try call("GET", "/v1/x", headers: [HeaderField(name: name, value: "bytes=0-9")])
            }
            XCTAssertTrue(message.contains("whole and readable"), message)
            XCTAssertEqual(server.received.count, before)
        }
    }

    func testABodyThatIsStillPackedIsRecognized() {
        func outcome(_ coding: String?, _ body: Data) -> HTTPBroker.Collector.Outcome {
            HTTPBroker.Collector.Outcome(
                status: 200, headers: coding.map { [("Content-Encoding", $0)] } ?? [], body: body, truncated: false)
        }
        let plain = Data(#"{"ok":true}"#.utf8)
        let packed = EchoServer.gzip(plain)
        XCTAssertFalse(HTTPBroker.isStillEncoded(outcome(nil, plain)))
        XCTAssertFalse(HTTPBroker.isStillEncoded(outcome("identity", plain)))
        // URLSession leaves the header in place after unpacking.
        XCTAssertFalse(HTTPBroker.isStillEncoded(outcome("gzip", plain)))
        XCTAssertFalse(HTTPBroker.isStillEncoded(outcome("X-GZip", plain)))
        // The header is not taken at its word.
        XCTAssertTrue(HTTPBroker.isStillEncoded(outcome("gzip", packed)))
        XCTAssertTrue(HTTPBroker.isStillEncoded(outcome("x-gzip", packed)))
        // Nothing else was asked for, and nothing else can be told apart.
        for coding in ["deflate", "br", "zstd", "compress", "gzip, gzip", "gzip, br", "x-odd"] {
            XCTAssertTrue(HTTPBroker.isStillEncoded(outcome(coding, plain)), coding)
        }
    }

    func testRedirectsAreReturnedNotFollowed() throws {
        let reply = try call("GET", "/redirect")
        XCTAssertEqual(reply.status, 302)
        XCTAssertEqual(reply.headers.first { $0.name.lowercased() == "location" }?.value, "http://127.0.0.1:1/elsewhere")
        XCTAssertEqual(server.received.last?.target, "/redirect")
    }

    func testOtherPlacesForTheCredential() throws {
        try harness.add("demo/query", secret: secret, hosts: [server.origin], auth: .query("api_key"))
        _ = try call("GET", "/v1/data?api_key=mine&x=1", ref: "demo/query")
        var target = try XCTUnwrap(server.received.last?.target)
        XCTAssertTrue(target.hasPrefix("/v1/data?"), target)
        XCTAssertTrue(target.contains("api_key=\(secret)"), "the recipe's parameter was not sent")
        XCTAssertFalse(target.contains("api_key=mine"), "the client's own parameter should have been replaced")
        XCTAssertTrue(target.contains("x=1"))

        var recipe = AuthRecipe()
        recipe.pathPrefix = "/bot{secret}"
        try harness.add("demo/path", secret: secret, hosts: [server.origin], auth: recipe)
        let reply = try call("GET", "/sendMessage", ref: "demo/path")
        target = try XCTUnwrap(server.received.last?.target)
        XCTAssertEqual(target, "/bot\(secret)/sendMessage")
        XCTAssertFalse(String(decoding: reply.body, as: UTF8.self).contains(secret))

        var basic = AuthRecipe()
        basic.basic = .init(username: "{field:user}", password: "{secret}")
        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("demo/basic"), kind: .login, fields: ["user": "deploy"], hosts: [server.origin], auth: basic),
            secrets: [SecretInput(value: Data("pw-FAKE-12345678".utf8))]))
        let basicReply = try call("GET", "/login", ref: "demo/basic")
        let expected = Data("deploy:pw-FAKE-12345678".utf8).base64EncodedString()
        XCTAssertEqual(server.received.last?.headers["authorization"], "Basic \(expected)")
        XCTAssertFalse(String(decoding: basicReply.body, as: UTF8.self).contains(expected))
    }

    /// A path leaves more characters as they are than a query does, so a
    /// credential in a path has a form of its own. A server that repeats
    /// the path it was asked for must not hand that form back.
    func testACredentialInThePathIsRemovedInTheFormItWasSentIn() throws {
        let odd = "12345:AB+cd?ef#gh%ij"
        let sent = "12345:AB+cd%3Fef%23gh%25ij"
        var recipe = AuthRecipe()
        recipe.pathPrefix = "/bot{secret}"
        try harness.add("demo/odd", secret: odd, hosts: [server.origin], auth: recipe)
        let reply = try call("GET", "/getMe", ref: "demo/odd")
        XCTAssertEqual(server.received.last?.target, "/bot\(sent)/getMe")
        let body = String(decoding: reply.body, as: UTF8.self)
        XCTAssertFalse(body.contains(sent), body)
        XCTAssertFalse(body.contains("cd%3Fef"), body)
        XCTAssertTrue(body.contains("bot[redacted by credvalet]"), body)
    }

    /// A value can end with the line end of the file it was read from. A
    /// carriage return and a line feed together are one character to
    /// Swift, so the Windows form needs its own look.
    func testALineEndAfterTheValueIsNotSent() throws {
        for (number, ending) in ["\n", "\r\n", "\r\n\r\n", "\r"].enumerated() {
            let name = "demo/ending-\(number)"
            try harness.add(name, secret: secret + ending, hosts: [server.origin], auth: .bearer)
            let reply = try call("GET", "/v1/things", ref: name)
            XCTAssertEqual(reply.status, 200)
            XCTAssertEqual(server.received.last?.headers["authorization"], "Bearer \(secret)")
            XCTAssertFalse(String(decoding: reply.body, as: UTF8.self).contains(secret))
        }
    }

    func testAValueOfSeveralLinesIsNotSent() throws {
        try harness.add("demo/lines", secret: "first-FAKE-line\r\nsecond-FAKE-line", hosts: [server.origin], auth: .bearer)
        let before = server.received.count
        XCTAssertThrowsError(try call("GET", "/v1/things", ref: "demo/lines")) { error in
            XCTAssertTrue("\(error)".contains("line break"), "\(error)")
        }
        XCTAssertEqual(server.received.count, before, "nothing should have been sent")
    }

    func testRulesDecideByMethodAndPath() throws {
        var changes = RecordChanges()
        changes.rules = [
            try AccessRule(parsing: "deny DELETE /v1/**"),
            try AccessRule(parsing: "ask POST /v1/charges"),
            try AccessRule(parsing: "allow GET /v1/models/**"),
        ]
        _ = try harness.call(Edit(ref: try Ref(ref), changes: changes))
        harness.approver.forget()

        // Allowed by rule: nobody is asked, though the record would ask.
        _ = try call("GET", "/v1/models/x")
        XCTAssertTrue(harness.approver.requests.isEmpty)

        let before = server.received.count
        let blocked = assertFails(.denied) { try call("DELETE", "/v1/things/1") }
        XCTAssertTrue(blocked.contains("blocked by rule"), blocked)
        // A path that tries to look like another one.
        for path in ["/v1/models/..%2Fthings/1", "/v1/models/%2e%2e/things/1", "/v1/models/..%20/x"] {
            let message = assertFails(.denied) { try call("DELETE", path) }
            XCTAssertTrue(message.contains("'..'") || message.contains("blocked by rule"), message)
            let get = assertFails(.denied) { try call("GET", path) }
            XCTAssertTrue(get.contains("'..'"), get)
        }
        XCTAssertEqual(server.received.count, before)
        XCTAssertTrue(harness.approver.requests.isEmpty)

        // Asked every time, and "always" is not on offer.
        _ = try call("POST", "/v1/charges")
        _ = try call("POST", "/v1/charges")
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertFalse(harness.approver.requests[0].rememberable)
        XCTAssertEqual(harness.approver.requests[0].action, "send POST \(server.origin)/v1/charges")
        XCTAssertFalse(harness.approver.requests[0].handsOver)

        let check = try harness.call(Check(ref: try Ref(ref), use: .http, method: "DELETE", url: server.origin + "/v1/x"))
        XCTAssertEqual(check.decision, "deny")
        XCTAssertEqual(try harness.call(Check(use: .http, method: "GET", url: server.origin + "/v1/models/a")).decision, "allow")
        XCTAssertEqual(try harness.call(Check(use: .http, method: "POST", url: server.origin + "/v1/charges")).decision, "ask")
    }

    func testALimitForAllRecordsStopsRequestsBeyondItsRate() throws {
        // What the help of `credvalet rules` used to suggest for this blocked
        // every request instead, and is now refused with a pointer.
        let old = assertFails(.invalid) { try harness.call(AddRule(host: "*", rule: AccessRule(action: .deny, limitPerMinute: 2))) }
        XCTAssertTrue(old.contains("start the rule with 'limit'"), old)

        _ = try harness.call(AddRule(host: "*", rule: try AccessRule(parsing: "limit * /v1/** 2/min")))
        harness.approver.forget()
        // The approval given with the first request is what the later
        // ones go by. An answer that held the secret would end it.
        server.isQuiet = true

        _ = try call("GET", "/v1/models")
        // A request that was refused for another reason uses up nothing,
        // and neither does asking whether one would be allowed.
        assertFails(.denied) { try harness.call(HTTPCall(ref: try Ref(ref), method: "GET", url: "https://evil.example.com/v1/models")) }
        XCTAssertEqual(try harness.call(Check(use: .http, method: "GET", url: server.origin + "/v1/models")).decision, "allow")
        _ = try call("POST", "/v1/things")

        let before = server.received.count
        let third = assertFails(.denied) { try call("GET", "/v1/models") }
        XCTAssertTrue(third.contains("rate limit reached: limit * /v1/** 2/min"), third)
        XCTAssertEqual(server.received.count, before, "a request beyond the limit was sent")
        XCTAssertEqual(try harness.call(Check(use: .http, method: "GET", url: server.origin + "/v1/models")).decision, "deny")
        // What the rule does not match is not limited by it.
        _ = try call("GET", "/other")
    }

    /// A limit is looked at when a request is decided and counted when it
    /// goes ahead. Requests made at the same moment must not all find room
    /// in between.
    func testRequestsMadeAtTheSameMomentDoNotAllFitUnderALimit() throws {
        _ = try harness.call(AddRule(host: "*", rule: try AccessRule(parsing: "limit * /v1/** 3/min")))
        // The approval is given before, so that nothing waits on a person.
        _ = try call("GET", "/other")
        let before = server.received.count

        let lock = NSLock()
        var sent = 0
        var refusals: [String] = []
        DispatchQueue.concurrentPerform(iterations: 24) { _ in
            do {
                _ = try self.call("GET", "/v1/models")
                lock.withLock { sent += 1 }
            } catch {
                lock.withLock { refusals.append(CredValetError.wrap(error).message) }
            }
        }
        XCTAssertEqual(sent, 3, "requests beyond the limit were sent")
        XCTAssertEqual(server.received.count - before, 3)
        XCTAssertEqual(refusals.count, 21)
        XCTAssertTrue(refusals.allSatisfy { $0.contains("rate limit reached") }, refusals.first ?? "")

        // A place that was taken for a request that did not go ahead is
        // given back: a refusal for another reason uses up nothing.
        _ = try harness.call(AddRule(host: "*", rule: try AccessRule(parsing: "limit * /v2/** 2/min")))
        try harness.add("demo/strict", secret: "sk-test-FAKE-fedcba9876543210", hosts: [server.origin], auth: .bearer, level: .strict)
        harness.approver.denyAll()
        for _ in 0..<5 {
            assertFails(.denied) { try call("GET", "/v2/x", ref: "demo/strict") }
        }
        harness.approver.approveAll()
        _ = try call("GET", "/v2/x")
        _ = try call("GET", "/v2/x")
        assertFails(.denied) { try call("GET", "/v2/x") }
    }

    /// Saying yes to a request the daemon sends is not saying yes to
    /// handing the secret to a program.
    func testAnApprovalForRequestsDoesNotCoverHandingTheSecretOut() throws {
        // A record that is sent in requests is handed to a program only
        // if that was said for it. Here it was.
        var handed = RecordChanges()
        handed.allowEnvironment = true
        _ = try harness.call(Edit(ref: try Ref(ref), changes: handed))
        harness.approver.forget()
        // An approval that lasts: the service does not send the key back.
        server.isQuiet = true
        _ = try call("GET", "/v1/models")
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertTrue(harness.approver.requests[0].rememberable)
        _ = try call("GET", "/v1/other")
        XCTAssertEqual(harness.approver.requests.count, 1, "the approval should cover later requests")
        var grants = try harness.call(ListGrants()).grants
        XCTAssertEqual(grants.count, 1)
        XCTAssertFalse(grants[0].handsOver)
        XCTAssertEqual(try harness.call(Check(ref: try Ref(ref), use: .http, method: "GET", url: server.origin + "/x")).decision, "allow")
        XCTAssertEqual(try harness.call(Check(ref: try Ref(ref), use: .environment)).decision, "ask")

        harness.approver.denyAll()
        assertFails(.denied) { try harness.run(["/bin/sh", "-c", "echo $K"], bindings: ["K": ref]) }
        XCTAssertEqual(harness.approver.requests.count, 2, "handing the secret to a program has to be asked about")

        // The other way round is fine: a yes to the stronger use covers
        // the weaker one.
        harness.approver.approveAll()
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": ref])
        grants = try harness.call(ListGrants()).grants
        XCTAssertEqual(grants.count, 1)
        XCTAssertTrue(grants[0].handsOver)
        harness.approver.forget()
        _ = try call("GET", "/v1/models")
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    func testAnUnusualPathIsPointedOutToThePerson() throws {
        _ = try call("GET", "/api/v4/projects/group%2Fproject")
        let details = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(details.contains { $0.contains("encoded separators or unusual characters") }, "\(details)")
        XCTAssertEqual(server.received.last?.target, "/api/v4/projects/group%2Fproject", "the path is sent as it was written")
    }

    func testFailuresDoNotLeakTheRequest() throws {
        try harness.add("demo/dead", secret: secret, hosts: ["http://127.0.0.1:1"], auth: .query("key"))
        let message = assertFails(.failed) {
            try harness.call(HTTPCall(ref: try Ref("demo/dead"), method: "GET", url: "http://127.0.0.1:1/x", timeout: 5))
        }
        XCTAssertFalse(message.contains(secret), message)
        let entry = try XCTUnwrap(try harness.call(ReadAudit()).entries.last)
        XCTAssertEqual(entry.outcome, .failed)
        XCTAssertFalse((entry.detail ?? "").contains(secret))
        XCTAssertEqual(entry.target, "GET http://127.0.0.1:1/x")
    }
}
