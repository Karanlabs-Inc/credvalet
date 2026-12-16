import Foundation
import NIOCore
import NIOPosix
import XCTest

@testable import KasaProxy

final class ConnectTests: ProxyTestCase {
    func testTunnelledHostIsNotIntercepted() throws {
        self.policy.onConnect { _ in .tunnel }

        // With the origin's own authority the request succeeds: the client
        // is looking at the origin's certificate.
        let trusted = try self.curl(
            ["--verbose", "-H", "Authorization: Bearer kasa-placeholder", self.originURL("/hello")],
            trusting: self.originCAFile
        )
        XCTAssertEqual(trusted.exitCode, 0, trusted.errors)
        XCTAssertEqual(trusted.text, "hello from the origin\n")
        XCTAssertTrue(trusted.errors.contains(try Self.commonName(of: self.originAuthority)), trusted.errors)
        XCTAssertFalse(trusted.errors.contains(try Self.commonName(of: self.proxyAuthority)))

        // With only the proxy's authority it fails: the proxy did not put a
        // certificate of its own in between.
        let untrusted = try self.curl([self.originURL("/hello")])
        XCTAssertEqual(untrusted.exitCode, 60, "curl reports a certificate it cannot verify as 60")

        XCTAssertEqual(self.policy.requests.count, 0, "a tunnel is never inspected")
        XCTAssertEqual(self.policy.completions.count, 0)
        XCTAssertEqual(self.origin.requests.count, 1)
        XCTAssertEqual(self.origin.requests.first?.values(of: "authorization"), ["Bearer kasa-placeholder"])
        XCTAssertEqual(self.origin.requests.first?.values(of: "proxy-authorization"), [])
        XCTAssertTrue(self.events.all.contains(.connect(host: "localhost", port: self.origin.port, outcome: .tunnelled)))
    }

    func testTunnelCarriesLargeBodiesBothWays() throws {
        self.policy.onConnect { _ in .tunnel }
        let upload = TestOrigin.pattern(size: 5 * 1024 * 1024)
        let file = try self.scratch.write("upload.bin", upload)
        let output = self.scratch.path("download.bin")

        let result = try self.curl(
            [
                "-H", "Expect:", "--data-binary", "@\(file)", self.originURL("/upload"),
                "--next", "--output", output, self.originURL("/download?size=\(upload.count)"),
            ],
            trusting: self.originCAFile
        )
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "\(upload.count) \(TestOrigin.digest(upload))\n")
        XCTAssertEqual(TestOrigin.digest(try Data(contentsOf: URL(fileURLWithPath: output))), TestOrigin.digest(upload))
    }

    func testMissingTokenIsAnsweredWith407WhenThePolicyDeniesIt() throws {
        self.policy.onConnect { connect in
            connect.sessionToken == nil ? .deny(status: 407, reason: "a kasa session token is required") : .intercept
        }

        let result = try self.curl(
            ["--include", "--write-out", "%{http_connect}", self.originURL("/hello")],
            token: nil,
            showingConnectResponse: true
        )
        XCTAssertEqual(result.exitCode, 56, "curl reports a refused CONNECT as 56")
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 407 Proxy Authentication Required\r\n"), result.text)
        XCTAssertTrue(result.text.contains("Proxy-Authenticate: Basic realm=\"kasa\"\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("407"))
        XCTAssertEqual(self.origin.connections, 0)
        XCTAssertTrue(self.events.all.contains(.connect(host: "localhost", port: self.origin.port, outcome: .denied(status: 407))))

        // The same request with a token goes through.
        XCTAssertEqual(try self.curl([self.originURL("/hello")]).text, "hello from the origin\n")
    }

    func testDeniedConnectGetsThePolicysStatus() throws {
        self.policy.onConnect { _ in .deny(status: 403, reason: "this host is off limits") }

        let result = try self.curl(["--write-out", "%{http_connect}", self.originURL("/hello")])
        XCTAssertEqual(result.exitCode, 56)
        XCTAssertEqual(result.text, "403")
        XCTAssertEqual(self.origin.connections, 0)
        XCTAssertEqual(self.policy.requests.count, 0)
    }

    func testADenialWithAnImpossibleStatusBecomes403() throws {
        self.policy.onConnect { _ in .deny(status: 200, reason: "no") }
        let result = try self.curl(["--write-out", "%{http_connect}", self.originURL("/hello")])
        XCTAssertEqual(result.text, "403")
    }

    func testMalformedConnectTargetsAreRefusedWithoutAskingThePolicy() throws {
        for target in ["localhost", "localhost:0", "localhost:65536", "user@localhost:443", "127.1:443", "[::1]"] {
            let reply = try RawClient.exchange(
                port: self.proxyPort,
                send: "CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\n\r\n"
            )
            XCTAssertTrue(reply.hasPrefix("HTTP/1.1 400 "), "\(target): \(reply)")
        }
        XCTAssertEqual(self.policy.connects.count, 0)
    }

    func testTunnelToAnUnreachableTargetGives502() throws {
        self.policy.onConnect { _ in .tunnel }
        let closed = try TestOrigin(group: self.group, tls: nil)
        let port = closed.port
        closed.stop()

        let result = try self.curl(["--write-out", "%{http_connect}", "https://localhost:\(port)/hello"])
        XCTAssertEqual(result.exitCode, 56)
        XCTAssertEqual(result.text, "502")
    }

    func testTheProxyRefusesToListenBeyondLoopback() async throws {
        for address in ["0.0.0.0", "::", "192.168.1.10", "localhost", "example.com", ""] {
            var configuration = ProxyConfiguration()
            configuration.listenAddress = address
            let proxy = InterceptingProxy(authority: self.proxyAuthority, policy: self.policy, configuration: configuration)
            do {
                _ = try await proxy.start()
                try await proxy.stop()
                XCTFail("\(address) must be refused")
            } catch {
                XCTAssertEqual(error as? ProxyError, .listenAddressNotLoopback(address))
            }
        }
    }

    func testTheProxyListensOnIPv6Loopback() async throws {
        var configuration = ProxyConfiguration()
        configuration.listenAddress = "::1"
        let proxy = InterceptingProxy(authority: self.proxyAuthority, policy: self.policy, configuration: configuration)
        let port = try await proxy.start()
        XCTAssertGreaterThan(port, 0)
        try await proxy.stop()
    }

    func testStartingTwiceIsRefusedAndStoppingTwiceIsHarmless() async throws {
        do {
            _ = try await self.proxy.start()
            XCTFail("a second start must throw")
        } catch {
            XCTAssertEqual(error as? ProxyError, .alreadyStarted)
        }
        try await self.proxy.stop()
        try await self.proxy.stop()
    }

    func testStoppingClosesTheListener() async throws {
        let port = self.proxyPort
        try await self.proxy.stop()
        XCTAssertThrowsError(try RawClient.exchange(port: port, send: "GET / HTTP/1.1\r\n\r\n"))
    }
}

/// A client that sends bytes exactly as given, for requests curl would
/// never produce.
enum RawClient {
    /// Connects to the loopback port, sends `request`, and returns
    /// everything received until the peer closes or stays silent.
    static func exchange(port: Int, send request: String, readTimeout: TimeInterval = 5) throws -> String {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw POSIXError(.EIO) }
        defer { close(descriptor) }

        var timeout = timeval(tv_sec: Int(readTimeout), tv_usec: 0)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var noSignal: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))

        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }

        let bytes = Array(request.utf8)
        var sent = 0
        while sent < bytes.count {
            let count = bytes[sent...].withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
            guard count > 0 else { break }
            sent += count
        }

        var received: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            let count = read(descriptor, &buffer, buffer.count)
            guard count > 0 else { break }
            received.append(contentsOf: buffer[..<count])
        }
        return String(decoding: received, as: UTF8.self)
    }
}
