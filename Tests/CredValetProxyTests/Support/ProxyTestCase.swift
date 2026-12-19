import Foundation
import NIOCore
import NIOPosix
import NIOSSL
import XCTest

@testable import CredValetProxy

/// Starts, for every test, an HTTPS origin with a certificate from a
/// throwaway authority and a proxy that trusts that authority, and takes
/// both down again. Nothing leaves the loopback interface.
class ProxyTestCase: XCTestCase {
    let sessionToken = "session-token-for-tests"

    var group: MultiThreadedEventLoopGroup!
    var scratch: Scratch!
    /// Signs the certificates of the test origins.
    var originAuthority: CertificateAuthority!
    /// The proxy's own authority.
    var proxyAuthority: CertificateAuthority!
    var policy: ScriptedPolicy!
    var events: EventLog!
    var proxy: InterceptingProxy!
    var proxyPort = 0
    var origin: TestOrigin!
    var proxyCAFile = ""
    var originCAFile = ""

    override func setUp() async throws {
        self.group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        self.scratch = try Scratch()
        self.originAuthority = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
        self.proxyAuthority = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
        self.origin = try TestOrigin(group: self.group, tls: try Self.serverContext(signedBy: self.originAuthority))
        self.policy = ScriptedPolicy()
        self.events = EventLog()
        self.proxy = InterceptingProxy(
            authority: self.proxyAuthority,
            policy: self.policy,
            configuration: self.makeConfiguration()
        )
        self.proxyPort = try await self.proxy.start()
        self.proxyCAFile = try self.scratch.write("proxy-ca.pem", self.proxyAuthority.certificatePEM)
        self.originCAFile = try self.scratch.write("origin-ca.pem", self.originAuthority.certificatePEM)
    }

    override func tearDown() async throws {
        try await self.proxy.stop()
        self.origin.stop()
        try await self.group.shutdownGracefully()
        self.scratch = nil
    }

    /// Replaces the running proxy by one with a changed configuration.
    func restartProxy(_ change: (inout ProxyConfiguration) -> Void) async throws {
        try await self.proxy.stop()
        var configuration = self.makeConfiguration()
        change(&configuration)
        self.proxy = InterceptingProxy(authority: self.proxyAuthority, policy: self.policy, configuration: configuration)
        self.proxyPort = try await self.proxy.start()
    }

    func makeConfiguration() -> ProxyConfiguration {
        var configuration = ProxyConfiguration()
        configuration.additionalTrustRootsPEM = [self.originAuthority.certificatePEM]
        let events = self.events!
        configuration.eventHandler = { events.append($0) }
        return configuration
    }

    /// A TLS context for an origin on this machine, with a certificate for
    /// `localhost` and the loopback addresses.
    static func serverContext(signedBy authority: CertificateAuthority) throws -> NIOSSLContext {
        let hosts = ["localhost", "127.0.0.1", "::1"].compactMap { ProxyHost($0) }
        return try authority.makeServerContext(leaf: try authority.issueLeaf(for: hosts))
    }

    /// The common name of an authority's root, which is what curl shows as
    /// the issuer of the certificates that authority signed. Every authority
    /// has its own.
    static func commonName(of authority: CertificateAuthority) throws -> String {
        let subject = authority.rootSubject
        let range = try XCTUnwrap(subject.range(of: "credvalet local proxy CA [0-9a-f]{8}", options: .regularExpression))
        return String(subject[range])
    }

    func proxyURL(token: String?) -> String {
        if let token {
            return "http://credvalet:\(token)@127.0.0.1:\(self.proxyPort)"
        }
        return "http://127.0.0.1:\(self.proxyPort)"
    }

    func originURL(_ path: String, host: String = "localhost") -> String {
        "https://\(host):\(self.origin.port)\(path)"
    }

    /// Runs curl through the proxy, trusting only the proxy's authority
    /// unless told otherwise.
    ///
    /// curl forgets its options at every `--next`, so the ones that send a
    /// request through the proxy are repeated there. The proxy's answer to
    /// `CONNECT` is left out of `--include` output unless asked for.
    func curl(
        _ arguments: [String],
        token: String? = "session-token-for-tests",
        trusting caFile: String? = nil,
        showingConnectResponse: Bool = false,
        input: Data? = nil
    ) throws -> ProcessResult {
        var common = ["--proxy", self.proxyURL(token: token), "--cacert", caFile ?? self.proxyCAFile]
        if !showingConnectResponse { common.append("--suppress-connect-headers") }
        var all = common
        for argument in arguments {
            all.append(argument)
            if argument == "--next" { all.append(contentsOf: Subprocess.curlDefaults + common) }
        }
        return try Subprocess.curl(all, input: input)
    }
}

/// Collects the proxy's diagnostic events.
final class EventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [ProxyEvent] = []

    func append(_ event: ProxyEvent) {
        self.lock.withLock { self.recorded.append(event) }
    }

    var all: [ProxyEvent] { self.lock.withLock { self.recorded } }
}

/// Waits until `condition` holds, for things that happen just after a
/// client has received its answer.
func eventually(timeout: TimeInterval = 5, _ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if condition() { return true }
        Thread.sleep(forTimeInterval: 0.01)
    }
    return condition()
}
