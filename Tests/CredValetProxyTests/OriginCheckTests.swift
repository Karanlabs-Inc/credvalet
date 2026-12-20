import Foundation
import XCTest

@testable import CredValetProxy

/// A verdict can carry a check for the origin connection: the address to
/// connect to, and a look at the connection before the request is written
/// to it. The daemon uses it for plain-http hosts on the machine itself,
/// where the port belongs to whichever program holds it.
final class OriginCheckTests: ProxyTestCase {
    private var plain: TestOrigin!

    /// What the checks were called with.
    private final class Calls: @unchecked Sendable {
        private let lock = NSLock()
        private var seen: [(address: [UInt8], port: Int, requestsAtOrigin: Int)] = []

        var all: [(address: [UInt8], port: Int, requestsAtOrigin: Int)] { self.lock.withLock { self.seen } }

        func note(_ address: [UInt8], _ port: Int, requestsAtOrigin: Int) {
            self.lock.withLock { self.seen.append((address, port, requestsAtOrigin)) }
        }
    }

    private let calls = Calls()

    override func setUp() async throws {
        try await super.setUp()
        self.plain = try TestOrigin(group: self.group, tls: nil)
    }

    override func tearDown() async throws {
        self.plain.stop()
        try await super.tearDown()
    }

    private func check(_ identity: String = "the program", agrees: Bool = true) -> ProxyOriginCheck {
        let calls = self.calls
        let plain = self.plain!
        return ProxyOriginCheck(address: "127.0.0.1", identity: identity) { address, port in
            // Long enough for a request to arrive, had it been written.
            usleep(100_000)
            calls.note(address, port, requestsAtOrigin: plain.requests.count)
            return agrees
        }
    }

    func testTheConnectionGoesToTheAddressTheCheckNames() throws {
        let check = self.check()
        self.policy.onRequest { head, _ in .forward(head, redact: [], check: check) }

        // The name leads nowhere. Were it looked up, the request would fail.
        let result = try self.curl(["http://no-such-host.invalid:\(self.plain.port)/hello"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "hello from the origin\n")

        let received = try XCTUnwrap(self.plain.requests.first)
        XCTAssertEqual(received.values(of: "host"), ["no-such-host.invalid:\(self.plain.port)"], "the name is the client's")

        // The check saw the connection from the proxy's side, and saw it
        // before anything had been written to it.
        let call = try XCTUnwrap(self.calls.all.first)
        XCTAssertEqual(self.calls.all.count, 1)
        XCTAssertEqual(call.address, [127, 0, 0, 1])
        XCTAssertGreaterThan(call.port, 0)
        XCTAssertNotEqual(call.port, self.plain.port)
        XCTAssertEqual(call.requestsAtOrigin, 0, "the request was written before the check had agreed")
    }

    func testNothingIsWrittenWhenTheCheckDoesNotAgree() throws {
        let check = self.check(agrees: false)
        self.policy.onRequest { head, _ in
            .forward(head.setting("Authorization", to: "Bearer real-value"), redact: [Data("real-value".utf8)], check: check)
        }

        let result = try self.curl([
            "--write-out", "%{http_code}", "-H", "Authorization: Bearer placeholder",
            "http://localhost:\(self.plain.port)/hello",
        ])
        XCTAssertTrue(result.text.hasSuffix("502"), result.text)
        XCTAssertTrue(result.text.contains("did not reach the program the request was approved for"), result.text)
        XCTAssertFalse(result.text.contains("real-value"))

        XCTAssertEqual(self.calls.all.count, 1)
        XCTAssertEqual(self.plain.requests.count, 0, "a request reached a connection that did not pass its check")
        // The connection was made, and closed again unused.
        XCTAssertTrue(eventually { self.plain.closedConnections == self.plain.connections })
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
    }

    func testAKeptConnectionIsUsedAgainOnlyForTheSameCheck() throws {
        let url = "http://localhost:\(self.plain.port)/hello"

        // Two requests with the same check share the connection that passed it.
        let same = self.check("one")
        self.policy.onRequest { head, _ in .forward(head, redact: [], check: same) }
        var result = try self.curl([url, "--next", url])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(self.plain.requests.count, 2)
        XCTAssertEqual(self.plain.connections, 1)
        XCTAssertEqual(self.calls.all.count, 1)

        // A request with another check gets a connection of its own, and
        // so does one that follows a request without any.
        let other = self.check("two")
        self.policy.onRequest { head, _ in
            switch head.path {
            case "/hello?n=1": return .forward(head, redact: [])
            case "/hello?n=2": return .forward(head, redact: [], check: same)
            default: return .forward(head, redact: [], check: other)
            }
        }
        result = try self.curl([url + "?n=1", "--next", url + "?n=2", "--next", url + "?n=3"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(self.plain.requests.count, 5)
        XCTAssertEqual(self.plain.connections, 4)
        XCTAssertEqual(self.calls.all.count, 3)
    }

    func testAnAddressThatIsNotOneIsNotLookedUp() throws {
        let check = ProxyOriginCheck(address: "localhost", identity: "x") { _, _ in true }
        self.policy.onRequest { head, _ in .forward(head, redact: [], check: check) }
        let result = try self.curl(["--write-out", "%{http_code}", "http://localhost:\(self.plain.port)/hello"])
        XCTAssertTrue(result.text.hasSuffix("502"), result.text)
        XCTAssertEqual(self.plain.requests.count, 0)
    }
}
