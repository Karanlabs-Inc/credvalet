import Foundation
import XCTest

@testable import CredValetProxy

/// What happens when the origin or the client does not play along.
final class FailureTests: ProxyTestCase {
    func testAnOriginThatNeverCompletesTheHandshakeGives504() async throws {
        try await self.restartProxy { $0.connectTimeout = 0.4 }
        let silent = try SilentServer(group: self.group)
        defer { silent.stop() }

        let result = try self.curl(["--include", "https://localhost:\(silent.port)/hello"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 504 "), result.text)
        XCTAssertLessThan(result.duration, 5)
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
    }

    func testAnOriginThatNeverAnswersGives504() async throws {
        try await self.restartProxy { $0.originIdleTimeout = 0.4 }

        let result = try self.curl(["--include", self.originURL("/stall")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 504 "), result.text)
        XCTAssertLessThan(result.duration, 5)
        XCTAssertEqual(self.origin.requests.count, 1)
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
    }

    func testAResponseTheOriginCutsShortIsCutShortForTheClient() throws {
        for path in ["/cut", "/cut-chunked"] {
            let result = try self.curl([self.originURL(path)])
            // 18: the transfer ended before the announced end.
            XCTAssertEqual(result.exitCode, 18, "\(path): \(result.errors)")
            XCTAssertEqual(result.text, "partial")
        }
        XCTAssertTrue(eventually { self.policy.completions.count == 2 })
        XCTAssertEqual(self.policy.completions.map(\.status), [200, 200], "the status had arrived")
    }

    func testABodyThatOnlyTheConnectionDelimitsIsNotPassedOffAsCompleteWhenItIsCut() throws {
        // The origin's connection ends without the TLS closing message, in
        // the middle of a body that has no length and no chunks. A client
        // talking to the origin directly would notice the missing message.
        // Behind the proxy it must not get what looks like a whole response.
        let result = try self.curl([self.originURL("/until-close?cut")])
        // 18: the transfer ended before the announced end.
        XCTAssertEqual(result.exitCode, 18, "curl took a body that was cut short for a complete one")
        XCTAssertEqual(result.text, "only the first half of")

        // The same response from an origin that closes properly is complete.
        let whole = try self.curl([self.originURL("/until-close")])
        XCTAssertEqual(whole.exitCode, 0, whole.errors)
        XCTAssertEqual(whole.text, "body that ends with the connection\n")
    }

    func testAKeptOriginConnectionCutWithoutTheTLSClosingMessageLetsTheClientRetry() throws {
        // Many servers end idle connections without the closing message. If
        // that happens as the next request arrives, the client is shown a
        // kept connection that died and repeats the request, as it would
        // without a proxy.
        let result = try self.curl([
            "--write-out", "%{http_code} %{num_connects}\n", self.originURL("/hello"), "--next",
            "--write-out", "%{http_code} %{num_connects}\n", self.originURL("/hello?cut-if-reused"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "hello from the origin\n200 1\nhello from the origin\n200 1\n")
        XCTAssertEqual(self.origin.requests.map(\.connection), [1, 1, 2], "the request that met the cut was sent again")
    }

    func testAClientThatLeavesWhileThePolicyDecidesCancelsTheDecision() throws {
        let cancelled = Flag()
        self.policy.onRequest { head, _ in
            do {
                try await Task.sleep(nanoseconds: 20_000_000_000)
            } catch {
                cancelled.set()
            }
            return .forward(head, redact: [])
        }

        let result = try self.curl(["--max-time", "0.5", self.originURL("/hello")])
        XCTAssertEqual(result.exitCode, 28, "curl was meant to give up")
        XCTAssertTrue(eventually { cancelled.isSet }, "the policy's task is cancelled when the client is gone")
        // The verdict comes too late to be acted on. The policy still hears
        // how it ended, once, after it has answered.
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
        XCTAssertEqual(self.origin.requests.count, 0, "a verdict for a client that is gone is not carried out")
    }

    func testAVerdictThatComesAfterTheProxyStoppedIsStillReported() async throws {
        // A policy that does not react to cancellation, like one that is
        // waiting for a person to answer.
        let asked = Flag()
        let answer = Gate()
        self.policy.onRequest { head, _ in
            asked.set()
            await answer.wait()
            return .forward(head, redact: [])
        }
        let plain = try TestOrigin(group: self.group, tls: nil)
        defer { plain.stop() }

        let authority = "localhost:\(plain.port)"
        let client = try RawClient(port: self.proxyPort)
        client.send("GET http://\(authority)/hello HTTP/1.1\r\nHost: \(authority)\r\n\r\n")
        XCTAssertTrue(eventually { asked.isSet })

        try await self.proxy.stop()
        XCTAssertEqual(client.readToEnd(), "", "the connection is closed without an answer")
        answer.open()

        // The proxy's threads are gone by now. The policy hears about its
        // request all the same.
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
        XCTAssertEqual(plain.requests.count, 0, "a verdict for a stopped proxy is not carried out")
    }

    func testAClientThatLeavesWhileTheOriginWorksReleasesTheOriginConnection() throws {
        let result = try self.curl(["--max-time", "0.5", self.originURL("/stall")])
        XCTAssertEqual(result.exitCode, 28, "curl was meant to give up")

        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
        XCTAssertTrue(eventually { self.origin.closedConnections == 1 }, "the origin connection goes with the client")
    }

    /// Any program on the machine can connect to the port. Connections
    /// that say nothing must not be able to use up what the process may
    /// have open.
    func testConnectionsBeyondTheLimitAreClosedAndSilentOnesDoNotStay() async throws {
        try await self.restartProxy {
            $0.maximumClientConnections = 3
            $0.firstRequestTimeout = 0.5
        }
        let plain = try TestOrigin(group: self.group, tls: nil)
        defer { plain.stop() }
        let authority = "localhost:\(plain.port)"
        let request = "GET http://\(authority)/hello HTTP/1.1\r\nHost: \(authority)\r\nConnection: close\r\n\r\n"

        // Three that say nothing take every place.
        var silent: [RawClient]? = try (0..<3).map { _ in try RawClient(port: self.proxyPort, readTimeout: 10) }
        // Connecting is answered by the system, so the fourth gets in
        // that far, and is closed without an answer.
        XCTAssertTrue(eventually {
            guard let extra = try? RawClient(port: self.proxyPort, readTimeout: 2) else { return false }
            extra.send(request)
            return extra.readToEnd().isEmpty
        })

        // The silent ones are closed when their time is up, and there is
        // room again.
        let started = Date()
        for client in silent ?? [] { XCTAssertEqual(client.readToEnd(), "") }
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
        silent = nil
        XCTAssertTrue(eventually {
            guard let client = try? RawClient(port: self.proxyPort, readTimeout: 5) else { return false }
            client.send(request)
            return client.readToEnd().hasSuffix("hello from the origin\n")
        })
    }

    func testAnIdleClientConnectionIsClosed() async throws {
        try await self.restartProxy { $0.clientIdleTimeout = 0.3 }
        let plain = try TestOrigin(group: self.group, tls: nil)
        defer { plain.stop() }

        // The request allows the connection to stay; the client then says
        // nothing more. The read returns when the proxy closes.
        let authority = "localhost:\(plain.port)"
        let started = Date()
        let reply = try RawClient.exchange(
            port: self.proxyPort,
            send: "GET http://\(authority)/hello HTTP/1.1\r\nHost: \(authority)\r\n\r\n",
            readTimeout: 10
        )
        XCTAssertTrue(reply.hasSuffix("hello from the origin\n"), reply)
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
    }

    func testAnOriginConnectionThatWentAwayIsReplaced() throws {
        // The origin closes after its answer although the answer allowed the
        // connection to stay. The next request must not be sent into the void.
        let result = try self.curl([
            "--write-out", "%{http_code}\n", self.originURL("/hello?then-close"), "--next",
            "--write-out", "%{http_code}\n", self.originURL("/hello"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "hello from the origin\n200\nhello from the origin\n200\n")
    }
}

/// Something to wait for that takes no notice of cancellation.
final class Gate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOpen = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        await withCheckedContinuation { continuation in
            let openAlready = self.lock.withLock { () -> Bool in
                if !self.isOpen { self.waiting.append(continuation) }
                return self.isOpen
            }
            if openAlready { continuation.resume() }
        }
    }

    func open() {
        let waiting = self.lock.withLock { () -> [CheckedContinuation<Void, Never>] in
            self.isOpen = true
            defer { self.waiting = [] }
            return self.waiting
        }
        for continuation in waiting { continuation.resume() }
    }
}

/// A flag that is set from another thread.
final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    func set() {
        self.lock.withLock { self.value = true }
    }

    var isSet: Bool { self.lock.withLock { self.value } }
}
