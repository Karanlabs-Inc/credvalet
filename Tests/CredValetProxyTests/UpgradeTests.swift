import Foundation
import XCTest

@testable import CredValetProxy

/// Protocol upgrades: after the origin's `101` the two connections carry
/// bytes the proxy does not look at.
final class UpgradeTests: ProxyTestCase {
    private var plain: TestOrigin!

    override func setUp() async throws {
        try await super.setUp()
        self.plain = try TestOrigin(group: self.group, tls: nil)
    }

    override func tearDown() async throws {
        self.plain.stop()
        try await super.tearDown()
    }

    /// An upgrade request to the plain origin, as a client sends it to a proxy.
    private func upgradeRequest(to protocolName: String = "websocket") -> String {
        let authority = "localhost:\(self.plain.port)"
        return "GET http://\(authority)/ws HTTP/1.1\r\nHost: \(authority)\r\nConnection: Upgrade\r\n"
            + "Upgrade: \(protocolName)\r\nAuthorization: Bearer placeholder\r\n\r\n"
    }

    func testAnUpgradeIsRelayedAsRawBytes() throws {
        self.policy.onRequest { head, _ in
            .forward(head.setting("Authorization", to: "Bearer real-value"), redact: [])
        }
        let client = try RawClient(port: self.proxyPort)
        client.send(self.upgradeRequest())

        let head = client.read(until: "\r\n\r\n")
        XCTAssertTrue(head.hasPrefix("HTTP/1.1 101 Switching Protocols\r\n"), head)
        XCTAssertTrue(head.contains("Upgrade: websocket\r\n"), head)
        XCTAssertTrue(head.contains("Connection: Upgrade\r\n"), head)
        XCTAssertFalse(head.lowercased().contains("connection: close"), head)

        // What the origin sent right behind its answer is not lost.
        XCTAssertEqual(client.read(until: "\n"), "welcome\n")
        client.send("ping\n")
        XCTAssertEqual(client.read(until: "\n"), "echo: ping\n")
        // The origin hangs up after this one, and the client's side follows.
        client.send("\u{0}binary\u{1} bye\n")
        XCTAssertEqual(client.readToEnd(), "echo: \u{0}binary\u{1} bye\n")

        let received = try XCTUnwrap(self.plain.requests.first)
        XCTAssertEqual(received.uri, "/ws")
        XCTAssertEqual(received.values(of: "authorization"), ["Bearer real-value"])
        XCTAssertEqual(received.values(of: "upgrade"), ["websocket"])
        XCTAssertEqual(received.values(of: "connection"), ["Upgrade"])
        XCTAssertEqual(self.policy.requests.count, 1, "nothing behind the upgrade is shown to the policy")
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertEqual(self.policy.completions.map(\.status), [101])
    }

    func testBytesSentBehindTheUpgradeRequestAreNotLost() throws {
        // A client that does not wait for the answer before it talks.
        let client = try RawClient(port: self.proxyPort)
        client.send(self.upgradeRequest() + "early bye\n")
        XCTAssertTrue(client.read(until: "\r\n\r\n").hasPrefix("HTTP/1.1 101 "))
        XCTAssertEqual(client.readToEnd(), "welcome\necho: early bye\n")
    }

    func testAnUpgradeInsideAnInterceptedConnection() throws {
        // openssl's s_client as the client: CONNECT through the proxy, TLS
        // with the proxy's certificate, then its standard input as it is.
        self.policy.onRequest { head, _ in
            .forward(head.setting("Authorization", to: "Bearer real-value"), redact: [])
        }
        let request = "GET /ws HTTP/1.1\r\nHost: localhost:\(self.origin.port)\r\nConnection: Upgrade\r\n"
            + "Upgrade: WebSocket\r\n\r\nping bye\n"
        let result = try Subprocess.openssl(
            [
                "s_client", "-quiet", "-proxy", "127.0.0.1:\(self.proxyPort)", "-connect",
                "localhost:\(self.origin.port)", "-servername", "localhost", "-CAfile", self.proxyCAFile,
            ],
            input: Data(request.utf8),
            timeout: 20
        )
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 101 Switching Protocols\r\n"), result.text + result.errors)
        XCTAssertTrue(result.text.hasSuffix("\r\n\r\nwelcome\necho: ping bye\n"), result.text)
        XCTAssertLessThan(result.duration, 10)

        XCTAssertEqual(self.policy.connects.map(\.host), ["localhost"])
        XCTAssertEqual(self.origin.requests.first?.values(of: "authorization"), ["Bearer real-value"])
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertEqual(self.policy.completions.map(\.status), [101])
    }

    func testAnUpgradeIsNotOfferedWhenValuesMustBeRedacted() throws {
        // Behind an upgrade nothing could be redacted, so the origin is not
        // asked to upgrade. It answers over HTTP, and that answer is searched.
        self.policy.onRequest { head, _ in
            .forward(head.setting("Authorization", to: "Bearer real-value"), redact: [Data("real-value".utf8)])
        }
        let reply = try RawClient.exchange(port: self.proxyPort, send: self.upgradeRequest())
        XCTAssertTrue(reply.hasPrefix("HTTP/1.1 426 Upgrade Required\r\n"), reply)
        XCTAssertTrue(reply.contains("Connection: close\r\n"), reply)
        XCTAssertFalse(reply.contains("real-value"))

        let received = try XCTUnwrap(self.plain.requests.first)
        XCTAssertEqual(received.values(of: "authorization"), ["Bearer real-value"])
        XCTAssertEqual(received.values(of: "upgrade"), [])
        XCTAssertEqual(received.values(of: "connection"), [])
        XCTAssertEqual(self.policy.completions.map(\.status), [426])
    }

    func testOnlyWebSocketIsOffered() throws {
        // An upgrade to another HTTP version would carry requests the
        // policy never sees. The last name is `websocket` only after
        // lowercasing by Unicode rules, which turn the Kelvin sign into `k`.
        let others = ["h2c", "websocket, h2c", "TLS/1.3", "websoc\u{212A}et"]
        for other in others {
            let reply = try RawClient.exchange(port: self.proxyPort, send: self.upgradeRequest(to: other))
            XCTAssertTrue(reply.hasPrefix("HTTP/1.1 426 Upgrade Required\r\n"), "\(other): \(reply)")
        }
        XCTAssertEqual(self.plain.requests.count, others.count)
        XCTAssertEqual(self.plain.requests.flatMap { $0.values(of: "upgrade") }, [])
        XCTAssertEqual(self.plain.requests.flatMap { $0.values(of: "connection") }, [])
    }

    func testAPolicyCanTakeTheUpgradeAway() throws {
        self.policy.onRequest { head, _ in
            var head = head
            head.headers.removeAll { $0.name.lowercased() == "upgrade" }
            return .forward(head, redact: [])
        }
        let reply = try RawClient.exchange(port: self.proxyPort, send: self.upgradeRequest())
        XCTAssertTrue(reply.hasPrefix("HTTP/1.1 426 Upgrade Required\r\n"), reply)
        let received = try XCTUnwrap(self.plain.requests.first)
        XCTAssertEqual(received.values(of: "upgrade"), [])
        XCTAssertEqual(received.values(of: "connection"), [], "half an upgrade request is not sent either")
    }

    func testAPolicyCanDenyAnUpgrade() throws {
        self.policy.onRequest { _, _ in .deny(status: 403, reason: "no upgrades here") }
        let reply = try RawClient.exchange(port: self.proxyPort, send: self.upgradeRequest())
        XCTAssertTrue(reply.hasPrefix("HTTP/1.1 403 Forbidden\r\n"), reply)
        XCTAssertTrue(reply.hasSuffix("no upgrades here\n"), reply)
        XCTAssertEqual(self.plain.requests.count, 0)
    }

    func testASwitchNobodyAskedForIsAnError() throws {
        let authority = "localhost:\(self.plain.port)"
        let reply = try RawClient.exchange(
            port: self.proxyPort,
            send: "GET http://\(authority)/unsolicited-101 HTTP/1.1\r\nHost: \(authority)\r\nConnection: close\r\n\r\n"
        )
        XCTAssertTrue(reply.hasPrefix("HTTP/1.1 502 "), reply)
        XCTAssertFalse(reply.contains("surprise"), reply)
    }

    func testAnOriginThatDeclinesTheUpgradeAnswersOverHTTP() throws {
        let authority = "localhost:\(self.plain.port)"
        let reply = try RawClient.exchange(
            port: self.proxyPort,
            send: "GET http://\(authority)/hello HTTP/1.1\r\nHost: \(authority)\r\nConnection: Upgrade\r\n"
                + "Upgrade: websocket\r\n\r\n"
        )
        // The client's parser has stopped after the upgrade request, so the
        // connection cannot carry another request and is closed.
        XCTAssertTrue(reply.hasPrefix("HTTP/1.1 200 OK\r\n"), reply)
        XCTAssertTrue(reply.contains("Connection: close\r\n"), reply)
        XCTAssertTrue(reply.hasSuffix("hello from the origin\n"), reply)
    }
}
