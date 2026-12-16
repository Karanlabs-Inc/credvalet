import Foundation
import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL

/// A forward proxy for the commands started by `kasa run`.
///
/// It listens on the loopback interface. A `CONNECT` is tunnelled, intercepted
/// or refused as the policy decides; inside an intercepted tunnel every
/// request is shown to the policy and forwarded with the head the policy
/// returns. See `README.md` in this directory for the request path and the
/// rules the proxy keeps whatever the policy says.
public final class InterceptingProxy: @unchecked Sendable {
    /// Bytes of a request that may wait unparsed: comfortably more than the
    /// largest head the parser accepts.
    static let maximumRequestBufferSize = 256 * 1024

    private enum State {
        case initial
        case starting
        case running(group: MultiThreadedEventLoopGroup, server: Channel)
        case stopped
    }

    private let authority: CertificateAuthority
    private let policy: any ProxyPolicy
    private let configuration: ProxyConfiguration
    private let lock = NSLock()
    private var state: State = .initial

    public init(
        authority: CertificateAuthority,
        policy: any ProxyPolicy,
        configuration: ProxyConfiguration = ProxyConfiguration()
    ) {
        self.authority = authority
        self.policy = policy
        self.configuration = configuration
    }

    deinit {
        // A proxy that is dropped while running would leave its threads and
        // its listener behind.
        if case .running(let group, _) = self.state {
            group.shutdownGracefully { _ in }
        }
    }

    /// Starts listening and returns the port that was bound.
    ///
    /// Throws ``ProxyError/listenAddressNotLoopback(_:)`` if the configured
    /// address is not a loopback address, and
    /// ``ProxyError/alreadyStarted`` if called a second time: a proxy is
    /// started once.
    public func start() async throws -> Int {
        let address = try Self.loopbackAddress(self.configuration)
        let runtime = ProxyRuntime(
            authority: self.authority,
            policy: self.policy,
            configuration: self.configuration,
            originTLS: try Self.makeOriginTLS(self.configuration)
        )

        try self.lock.withLock {
            guard case .initial = self.state else { throw ProxyError.alreadyStarted }
            self.state = .starting
        }

        let group = MultiThreadedEventLoopGroup(numberOfThreads: min(4, max(1, System.coreCount)))
        do {
            let server = try await ServerBootstrap(group: group)
                .serverChannelOption(.backlog, value: 256)
                .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
                .childChannelOption(.tcpOption(.tcp_nodelay), value: 1)
                .childChannelInitializer { channel in
                    channel.eventLoop.makeCompletedFuture {
                        let decoder = ByteToMessageHandler(
                            HTTPRequestDecoder(leftOverBytesStrategy: .forwardBytes),
                            maximumBufferSize: Self.maximumRequestBufferSize
                        )
                        let encoder = ClientResponseEncoder()
                        let pipeline = channel.pipeline.syncOperations
                        try pipeline.addHandler(decoder)
                        try pipeline.addHandler(encoder)
                        try pipeline.addHandler(ConnectHandler(runtime: runtime, decoder: decoder, encoder: encoder))
                    }
                }
                .bind(to: address)
                .get()

            guard let port = server.localAddress?.port else {
                try? await server.close()
                throw ProxyError.listenAddressNotLoopback(self.configuration.listenAddress)
            }
            let stoppedMeanwhile = self.lock.withLock { () -> Bool in
                guard case .starting = self.state else { return true }
                self.state = .running(group: group, server: server)
                return false
            }
            if stoppedMeanwhile {
                try? await server.close()
                try? await group.shutdownGracefully()
                throw CancellationError()
            }
            return port
        } catch {
            self.lock.withLock {
                if case .starting = self.state { self.state = .stopped }
            }
            try? await group.shutdownGracefully()
            throw error
        }
    }

    /// Stops listening and closes every connection, including requests in
    /// flight. Does nothing if the proxy is not running.
    public func stop() async throws {
        let running = self.lock.withLock { () -> (MultiThreadedEventLoopGroup, Channel)? in
            defer { self.state = .stopped }
            guard case .running(let group, let server) = self.state else { return nil }
            return (group, server)
        }
        guard let (group, server) = running else { return }
        try? await server.close()
        // Shutting the loops down closes all remaining channels.
        try await group.shutdownGracefully()
    }

    /// The configured address, if it is a loopback IP address literal.
    static func loopbackAddress(_ configuration: ProxyConfiguration) throws -> SocketAddress {
        guard (0...65535).contains(configuration.port), let host = ProxyHost(configuration.listenAddress) else {
            throw ProxyError.listenAddressNotLoopback(configuration.listenAddress)
        }
        switch host.kind {
        case .ipv4(let bytes) where bytes.first == 127:
            break
        case .ipv6(let bytes) where bytes == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]:
            break
        default:
            throw ProxyError.listenAddressNotLoopback(configuration.listenAddress)
        }
        return try SocketAddress(ipAddress: host.name, port: configuration.port)
    }

    /// TLS settings for connections to origins: the system trust store plus
    /// any additional roots, full verification, HTTP/1.1 only.
    static func makeOriginTLS(_ configuration: ProxyConfiguration) throws -> NIOSSLContext {
        var tls = TLSConfiguration.makeClientConfiguration()
        tls.certificateVerification = .fullVerification
        tls.trustRoots = .default
        tls.minimumTLSVersion = .tlsv12
        tls.applicationProtocols = ["http/1.1"]
        if !configuration.additionalTrustRootsPEM.isEmpty {
            var roots: [NIOSSLCertificate] = []
            for pem in configuration.additionalTrustRootsPEM {
                guard let certificates = try? NIOSSLCertificate.fromPEMBytes(Array(pem.utf8)), !certificates.isEmpty
                else { throw ProxyError.invalidTrustRoot }
                roots.append(contentsOf: certificates)
            }
            tls.additionalTrustRoots = [.certificates(roots)]
        }
        return try NIOSSLContext(configuration: tls)
    }
}

/// What every connection of a running proxy shares.
final class ProxyRuntime: Sendable {
    let authority: CertificateAuthority
    let policy: any ProxyPolicy
    let configuration: ProxyConfiguration
    let originTLS: NIOSSLContext

    init(
        authority: CertificateAuthority,
        policy: any ProxyPolicy,
        configuration: ProxyConfiguration,
        originTLS: NIOSSLContext
    ) {
        self.authority = authority
        self.policy = policy
        self.configuration = configuration
        self.originTLS = originTLS
    }

    func emit(_ event: ProxyEvent) {
        self.configuration.eventHandler?(event)
    }
}
