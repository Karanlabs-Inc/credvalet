import Foundation
import XCTest

@testable import CredValetProxy

final class PlainHTTPTests: ProxyTestCase {
    private var plain: TestOrigin!

    override func setUp() async throws {
        try await super.setUp()
        self.plain = try TestOrigin(group: self.group, tls: nil)
    }

    override func tearDown() async throws {
        self.plain.stop()
        try await super.tearDown()
    }

    private func plainURL(_ path: String) -> String {
        "http://localhost:\(self.plain.port)\(path)"
    }

    func testPlainRequestGoesThroughThePolicyWithSchemeHTTP() throws {
        self.policy.onRequest { head, _ in .forward(head.setting("X-Key", to: "real-value"), redact: []) }

        let result = try self.curl(["-H", "X-Key: placeholder", self.plainURL("/hello?a=b")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "hello from the origin\n")

        XCTAssertEqual(self.policy.connects.count, 0, "no CONNECT is involved")
        let request = try XCTUnwrap(self.policy.requests.first)
        XCTAssertEqual(request.head.scheme, "http")
        XCTAssertEqual(request.head.host, "localhost")
        XCTAssertEqual(request.head.port, self.plain.port)
        XCTAssertEqual(request.head.path, "/hello?a=b")
        XCTAssertEqual(request.sessionToken, self.sessionToken)
        XCTAssertEqual(request.head.values(of: "proxy-authorization"), [])

        let received = try XCTUnwrap(self.plain.requests.first)
        XCTAssertEqual(received.uri, "/hello?a=b", "the origin gets a path, not the absolute URL")
        XCTAssertEqual(received.values(of: "x-key"), ["real-value"])
        XCTAssertEqual(received.values(of: "proxy-authorization"), [], "the session token stays with the proxy")
        XCTAssertEqual(received.values(of: "proxy-connection"), [])
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertEqual(self.policy.completions.first?.status, 200)
    }

    func testPlainRequestsCanBeDenied() throws {
        self.policy.onRequest { _, _ in .deny(status: 403, reason: "plain HTTP is not allowed") }
        let result = try self.curl(["--write-out", "%{http_code}", self.plainURL("/hello")])
        XCTAssertEqual(result.text, "plain HTTP is not allowed\n403")
        XCTAssertEqual(self.plain.requests.count, 0)
    }

    func testPlainUploadAndSequentialRequests() throws {
        let upload = TestOrigin.pattern(size: 1024 * 1024)
        let file = try self.scratch.write("upload.bin", upload)
        let result = try self.curl([
            "--write-out", "%{num_connects}\n", "-H", "Expect:", "--data-binary", "@\(file)", self.plainURL("/upload"),
            "--next", "--write-out", "%{num_connects}\n", self.plainURL("/chunked"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(
            result.text,
            "\(upload.count) \(TestOrigin.digest(upload))\n1\nchunk-0\nchunk-1\nchunk-2\nchunk-3\nchunk-4\n0\n"
        )
    }

    func testRequestsThatAreNotProxyRequestsAreRefused() throws {
        for request in [
            "GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET https://localhost/hello HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET http://user@localhost/hello HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET http://localhost:\(self.plain.port)/hello HTTP/1.1\r\nHost: other.example\r\n\r\n",
            "POST http://localhost:\(self.plain.port)/upload HTTP/1.1\r\nHost: localhost:\(self.plain.port)\r\n"
                + "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            // `chunked` only to software that lowercases by Unicode rules.
            "POST http://localhost:\(self.plain.port)/upload HTTP/1.1\r\nHost: localhost:\(self.plain.port)\r\n"
                + "Transfer-Encoding: chun\u{212A}ed\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ] {
            let reply = try RawClient.exchange(port: self.proxyPort, send: request)
            XCTAssertTrue(reply.hasPrefix("HTTP/1.1 400 "), "\(request.debugDescription): \(reply.debugDescription)")
        }
        XCTAssertEqual(self.plain.requests.count, 0)
        XCTAssertEqual(self.policy.requests.count, 0)
    }

    func testTwoRequestsSentAtOnceAreAnsweredInOrder() throws {
        let authority = "localhost:\(self.plain.port)"
        let reply = try RawClient.exchange(
            port: self.proxyPort,
            send: "GET http://\(authority)/hello?n=1 HTTP/1.1\r\nHost: \(authority)\r\n\r\n"
                + "GET http://\(authority)/status/204 HTTP/1.1\r\nHost: \(authority)\r\n\r\n"
                + "GET http://\(authority)/hello?n=3 HTTP/1.1\r\nHost: \(authority)\r\nConnection: close\r\n\r\n"
        )
        let statusLines = reply.components(separatedBy: "\n")
            .filter { $0.hasPrefix("HTTP/1.1 ") }
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        XCTAssertEqual(statusLines, ["HTTP/1.1 200 OK", "HTTP/1.1 204 No Content", "HTTP/1.1 200 OK"], reply)
        XCTAssertTrue(reply.hasSuffix("hello from the origin\n"), reply)
        XCTAssertEqual(self.plain.requests.map(\.uri), ["/hello?n=1", "/status/204", "/hello?n=3"])
        XCTAssertEqual(Set(self.plain.requests.map(\.connection)).count, 1)
    }

    func testRequestTrailersAreNotForwarded() throws {
        let authority = "localhost:\(self.plain.port)"
        let reply = try RawClient.exchange(
            port: self.proxyPort,
            send: "POST http://\(authority)/upload HTTP/1.1\r\nHost: \(authority)\r\nConnection: close\r\n"
                + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Late: surprise\r\n\r\n"
        )
        XCTAssertTrue(reply.hasPrefix("HTTP/1.1 200 OK\r\n"), reply)
        let received = try XCTUnwrap(self.plain.requests.first)
        XCTAssertEqual(received.bodyLength, 5)
        XCTAssertEqual(received.trailers.count, 0, "the policy never saw the trailers, so they are dropped")
    }

    func testAResetOnAKeptOriginConnectionLetsTheClientRetry() throws {
        // The origin answers the second request on a connection with a
        // reset, as a server does that had just given the connection up.
        // Nothing of an answer has arrived, so the client is shown what it
        // would see without a proxy, a kept connection that died, and curl
        // repeats the request on a new one.
        let result = try self.curl([
            "--write-out", "%{http_code} %{num_connects}\n", self.plainURL("/hello"), "--next",
            "--write-out", "%{http_code} %{num_connects}\n", self.plainURL("/hello?reset-if-reused"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "hello from the origin\n200 1\nhello from the origin\n200 1\n")
        XCTAssertEqual(self.plain.requests.map(\.connection), [1, 1, 2], "the request met by the reset was sent again")
    }

    func testARequestForAnotherDestinationGetsItsOwnOriginConnection() throws {
        let other = try TestOrigin(group: self.group, tls: nil)
        defer { other.stop() }
        let result = try self.curl([self.plainURL("/hello"), "http://localhost:\(other.port)/hello", self.plainURL("/hello")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(self.plain.requests.count, 2)
        XCTAssertEqual(other.requests.count, 1)
        XCTAssertEqual(other.requests.first?.values(of: "host"), ["localhost:\(other.port)"])
    }

    func testARequestThatCannotBeReadIsAnsweredWith400() throws {
        let authority = "localhost:\(self.plain.port)"
        let started = Date()
        // What a TLS client says first, bytes outside ASCII in the target
        // that are not percent-encoded, a version nobody knows, and a
        // control character in a header.
        for request in [
            "\u{16}\u{03}\u{01}\u{02}\u{00} not http at all\r\n\r\n",
            "GET http://\(authority)/hello?q=caf\u{00E9} HTTP/1.1\r\nHost: \(authority)\r\n\r\n",
            "GET http://\(authority)/hello HTTP/1.2\r\nHost: \(authority)\r\n\r\n",
            "GET http://\(authority)/hello HTTP/1.1\r\nHost: \(authority)\r\nX-Odd: a\u{01}b\r\n\r\n",
        ] {
            let reply = try RawClient.exchange(port: self.proxyPort, send: request)
            XCTAssertTrue(reply.hasPrefix("HTTP/1.1 400 Bad Request\r\n"), "\(request.debugDescription): \(reply)")
            XCTAssertTrue(reply.contains("Connection: close\r\n"), reply)
            XCTAssertTrue(reply.hasSuffix("\r\n\r\ncredvalet proxy: the request is not well-formed HTTP\n"), reply)
        }
        XCTAssertEqual(self.plain.requests.count, 0)
        XCTAssertEqual(self.policy.requests.count, 0)

        // The same on a connection that has carried a request already.
        let client = try RawClient(port: self.proxyPort)
        client.send("GET http://\(authority)/hello HTTP/1.1\r\nHost: \(authority)\r\n\r\n")
        let first = client.read(until: "hello from the origin\n")
        XCTAssertTrue(first.hasPrefix("HTTP/1.1 200 OK\r\n"), first)
        client.send("GET http://\(authority)/hello HTTP/1.2\r\nHost: \(authority)\r\n\r\n")
        let second = client.readToEnd()
        XCTAssertTrue(second.hasPrefix("HTTP/1.1 400 Bad Request\r\n"), second)
        XCTAssertEqual(self.plain.requests.count, 1)
        XCTAssertEqual(self.policy.requests.count, 1)

        // Each of these connections was closed by the proxy at once, not
        // when a timer ran out.
        XCTAssertLessThan(Date().timeIntervalSince(started), 3)
    }

    func testARequestThatGoesWrongHalfwayClosesTheConnection() throws {
        // The head was fine and the policy has been asked. After that
        // there is no telling the client anything in good order.
        let authority = "localhost:\(self.plain.port)"
        let reply = try RawClient.exchange(
            port: self.proxyPort,
            send: "POST http://\(authority)/upload HTTP/1.1\r\nHost: \(authority)\r\n"
                + "Transfer-Encoding: chunked\r\n\r\n0x2\r\nok\r\n0\r\n\r\n"
        )
        XCTAssertEqual(reply, "")
        XCTAssertEqual(self.plain.requests.count, 0, "half a request is not a request to the origin")
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
    }
}
