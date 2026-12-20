import Foundation
import NIOCore
import XCTest

@testable import CredValetProxy

final class RedactionTests: ProxyTestCase {
    private let placeholder = "credvalet-placeholder-0000"
    private let secret = "sk-test-made-up-secret-1234567890"

    override func setUp() async throws {
        try await super.setUp()
        let placeholder = self.placeholder
        let secret = self.secret
        self.policy.onRequest { head, _ in
            let rewritten = head.setting(
                "Authorization",
                to: (head.values(of: "authorization").first ?? "").replacingOccurrences(of: placeholder, with: secret)
            )
            return .forward(rewritten, redact: [Data(secret.utf8)])
        }
    }

    private func request(_ path: String, _ extra: [String] = []) throws -> ProcessResult {
        try self.curl(["--include", "-H", "Authorization: Bearer \(self.placeholder)"] + extra + [self.originURL(path)])
    }

    func testValueSplitAcrossTwoChunksIsRemoved() throws {
        let result = try self.request("/echo-split")
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(self.origin.requests.first?.values(of: "authorization"), ["Bearer \(self.secret)"])

        XCTAssertFalse(result.text.contains(self.secret))
        // Neither half survives on its own.
        XCTAssertFalse(result.text.contains(String(self.secret.prefix(12))))
        XCTAssertFalse(result.text.contains(String(self.secret.suffix(12))))
        XCTAssertTrue(result.text.hasSuffix("\r\n\r\nbefore Bearer [REDACTED] after\n"), result.text)
    }

    func testTheMarkerIsTheOneTheHostAskedFor() async throws {
        try await self.restartProxy { $0.redactionMarker = "[taken out]" }
        let result = try self.request("/echo")
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertFalse(result.text.contains(self.secret))
        XCTAssertFalse(result.text.contains("[REDACTED]"), result.text)
        XCTAssertTrue(result.text.contains("X-Echo: Bearer [taken out]\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("{\"authorization\": \"Bearer [taken out]\"}\n"), result.text)
    }

    func testValueInAHeaderAndInAFixedLengthBodyIsRemoved() throws {
        let result = try self.request("/echo")
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertFalse(result.text.contains(self.secret))
        XCTAssertTrue(result.text.contains("X-Echo: Bearer [REDACTED]\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("{\"authorization\": \"Bearer [REDACTED]\"}\n"), result.text)

        // The length changed, so the response is framed anew.
        XCTAssertTrue(result.text.contains("Transfer-Encoding: chunked\r\n"), result.text)
        XCTAssertFalse(result.text.lowercased().contains("content-length"), result.text)
    }

    func testValueIsRemovedFromInterimResponsesAndTrailers() throws {
        let result = try self.request("/echo-everywhere")
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(self.origin.requests.first?.values(of: "authorization"), ["Bearer \(self.secret)"])
        XCTAssertFalse(result.text.contains(self.secret), result.text)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 103 Early Hints\r\nX-Early: Bearer [REDACTED]\r\n\r\n"), result.text)
        XCTAssertTrue(result.text.contains("X-Echo: Bearer [REDACTED]\r\n"), result.text)
        XCTAssertTrue(result.text.contains("\r\n\r\nbody Bearer [REDACTED]\n"), result.text)
        XCTAssertTrue(result.text.contains("X-Late: Bearer [REDACTED]"), result.text)
    }

    func testValueIsRemovedFromABodyThatEndsWithTheConnection() throws {
        let result = try self.request("/echo-until-close")
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertFalse(result.text.contains(self.secret), result.text)
        XCTAssertTrue(result.text.hasSuffix("\r\n\r\nbody Bearer [REDACTED]\n"), result.text)
    }

    func testValueIsRemovedFromTheHeadersOfAResponseWithoutABody() throws {
        let result = try self.request("/echo", ["--head"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(self.origin.requests.first?.method, "HEAD")
        XCTAssertFalse(result.text.contains(self.secret), result.text)
        XCTAssertTrue(result.text.contains("X-Echo: Bearer [REDACTED]\r\n"), result.text)
    }

    func testValueIsRemovedForAClientThatCannotReadChunks() throws {
        // HTTP/1.0 has no chunks, and the length is not known before the
        // values are out: the body ends with the connection.
        let result = try self.request("/echo", ["--http1.0"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertFalse(result.text.contains(self.secret), result.text)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.0 200 OK\r\n"), result.text)
        XCTAssertTrue(result.text.contains("X-Echo: Bearer [REDACTED]\r\n"), result.text)
        XCTAssertTrue(result.text.contains("Connection: close\r\n"), result.text)
        XCTAssertFalse(result.text.lowercased().contains("content-length"), result.text)
        XCTAssertFalse(result.text.lowercased().contains("transfer-encoding"), result.text)
        XCTAssertTrue(result.text.hasSuffix("{\"authorization\": \"Bearer [REDACTED]\"}\n"), result.text)
    }

    func testAValueThatIsNotTextIsRemovedFromAHeaderToo() throws {
        // Header values reach the proxy as text, with whatever is not UTF-8
        // in them already replaced. A byte string that is itself not UTF-8
        // can no longer be found in such a value, so the whole value goes.
        self.policy.onRequest { head, _ in .forward(head, redact: [TestOrigin.binaryValue]) }
        let result = try self.curl(["--include", self.originURL("/binary")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertNil(result.output.range(of: TestOrigin.binaryValue))
        XCTAssertNil(result.output.range(of: Data("made".utf8)), "not even the readable parts of it: \(result.text)")
        XCTAssertNil(result.output.range(of: Data("-up".utf8)), result.text)
        XCTAssertTrue(result.text.contains("X-Binary: [REDACTED]\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("\r\n\r\nbody [REDACTED]\n"), result.text)
    }

    func testAHeaderThatIsNotTextIsStillSearchedForText() throws {
        // With only text to look for, nothing is lost by the replacement:
        // text survives it, so the value is searched like any other.
        self.policy.onRequest { head, _ in .forward(head, redact: [Data("-up".utf8)]) }
        let result = try self.curl(["--include", self.originURL("/binary")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(
            result.text.contains("X-Binary: before made\u{FFFD}[REDACTED]\u{FFFD}123 after\r\n"),
            result.text
        )
        var body = Data("body made".utf8)
        body.append(0xFF)
        body.append(Data("[REDACTED]".utf8))
        body.append(0xFE)
        body.append(Data("123\n".utf8))
        XCTAssertNotNil(result.output.range(of: body), "a body is relayed byte for byte: \(result.text)")
    }

    func testOriginIsAskedForAnUncompressedCompleteResponse() throws {
        let result = try self.request("/echo", ["--compressed", "-H", "Range: bytes=0-10", "-H", "TE: gzip"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        let received = try XCTUnwrap(self.origin.requests.first)
        XCTAssertEqual(received.values(of: "accept-encoding"), ["identity"])
        XCTAssertEqual(received.values(of: "range"), [])
        XCTAssertEqual(received.values(of: "te"), [])
    }

    func testCompressedResponseIsRefusedWhenValuesMustBeRemoved() throws {
        let result = try self.request("/echo-gzip")
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 502 "), result.text)
        XCTAssertFalse(result.text.contains(self.secret))
    }

    func testRequestsWithoutRedactionKeepTheirEncodingAndFraming() throws {
        self.policy.onRequest { head, _ in .forward(head, redact: []) }
        let result = try self.request("/echo", ["-H", "Accept-Encoding: gzip", "-H", "Range: bytes=0-10"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        let received = try XCTUnwrap(self.origin.requests.first)
        XCTAssertEqual(received.values(of: "accept-encoding"), ["gzip"])
        XCTAssertEqual(received.values(of: "range"), ["bytes=0-10"])
        XCTAssertTrue(result.text.contains("Content-Length: "), result.text)
        XCTAssertFalse(result.text.contains("Transfer-Encoding"), result.text)
    }

    func testRedactedResponseKeepsTheConnectionUsable() throws {
        let result = try self.curl([
            "--write-out", "%{http_code} %{num_connects}\n", "-H", "Authorization: Bearer \(self.placeholder)",
            self.originURL("/echo"), self.originURL("/echo-split"), self.originURL("/hello"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(
            result.text,
            "{\"authorization\": \"Bearer [REDACTED]\"}\n200 1\n"
                + "before Bearer [REDACTED] after\n200 0\n"
                + "hello from the origin\n200 0\n"
        )
    }

    // MARK: The policy is told

    /// What a policy was told was found, call by call.
    private final class Found: @unchecked Sendable {
        private let lock = NSLock()
        private var seen: [[Int]] = []

        var calls: [[Int]] { self.lock.withLock { self.seen } }
        func add(_ places: [Int]) { self.lock.withLock { self.seen.append(places) } }
    }

    private func tellFound(to found: Found, redact others: [String] = []) {
        let placeholder = self.placeholder
        let secret = self.secret
        self.policy.onRequest { head, _ in
            let rewritten = head.setting(
                "Authorization",
                to: (head.values(of: "authorization").first ?? "").replacingOccurrences(of: placeholder, with: secret)
            )
            return .forward(
                rewritten, redact: others.map { Data($0.utf8) } + [Data(secret.utf8)], found: { found.add($0) })
        }
    }

    func testThePolicyIsToldOncePerRequestThatAValueCameBack() throws {
        let found = Found()
        self.tellFound(to: found, redact: ["a-value-that-never-comes-back"])
        // In an interim response, the head, the body and the trailers of
        // one answer: said once, by the value's place in the list.
        let result = try self.request("/echo-everywhere")
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertFalse(result.text.contains(self.secret), result.text)
        XCTAssertEqual(found.calls, [[1]])

        // The next request is another answer.
        XCTAssertEqual(try self.request("/echo").exitCode, 0)
        XCTAssertEqual(found.calls, [[1], [1]])
        // In the headers alone, of an answer without a body.
        XCTAssertEqual(try self.request("/echo", ["--head"]).exitCode, 0)
        XCTAssertEqual(found.calls, [[1], [1], [1]])
        // Cut in two by the chunks it came in.
        XCTAssertEqual(try self.request("/echo-split").exitCode, 0)
        XCTAssertEqual(found.calls, [[1], [1], [1], [1]])
    }

    func testAnAnswerWithoutTheValueTellsThePolicyNothing() throws {
        let found = Found()
        self.tellFound(to: found)
        let result = try self.request("/hello")
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(self.origin.requests.first?.values(of: "authorization"), ["Bearer \(self.secret)"])
        XCTAssertEqual(found.calls, [])
    }
}
