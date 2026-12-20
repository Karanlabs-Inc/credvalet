import Foundation
import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL

/// Counts the client connections that are open, up to a limit.
final class ConnectionCount: @unchecked Sendable {
    private let lock = NSLock()
    private let limit: Int
    private var open = 0

    init(limit: Int) {
        self.limit = limit
    }

    /// Takes a place. False if every place is taken.
    func enter() -> Bool {
        self.lock.withLock {
            guard self.limit <= 0 || self.open < self.limit else { return false }
            self.open += 1
            return true
        }
    }

    func leave() {
        self.lock.withLock { self.open -= 1 }
    }
}

/// A forward proxy for the commands started by `credvalet run`.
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
        case running(group: MultiThreadedEventLoopGroup, server: Channel, runtime: ProxyRuntime)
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
        if case .running(let group, _, let runtime) = self.state {
            runtime.stop()
            group.shutdownGracefully { _ in }
        }
    }

    /// Starts listening and returns the port that was bound.
    ///
    /// Throws ``ProxyError/listenAddressNotLoopback(_:)`` if the configured
    /// address is not a loopback address, and
    /// ``ProxyError/alreadyStarted`` if called a second time: a proxy is
    /// started once, and one that has been stopped stays stopped. Throws
    /// `CancellationError` if ``stop()`` is called while it is starting.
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
        let connections = ConnectionCount(limit: self.configuration.maximumClientConnections)
        do {
            let server = try await ServerBootstrap(group: group)
                .serverChannelOption(.backlog, value: 256)
                .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
                .childChannelOption(.tcpOption(.tcp_nodelay), value: 1)
                .childChannelInitializer { channel in
                    // One more than the limit is closed here, before it
                    // gets a pipeline: an initializer that fails closes
                    // its channel.
                    guard connections.enter() else {
                        return channel.eventLoop.makeFailedFuture(ProxyError.tooManyConnections)
                    }
                    channel.closeFuture.whenComplete { _ in connections.leave() }
                    return channel.eventLoop.makeCompletedFuture {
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
                self.state = .running(group: group, server: server, runtime: runtime)
                return false
            }
            if stoppedMeanwhile {
                try? await server.close()
                throw CancellationError()
            }
            return port
        } catch {
            self.lock.withLock {
                if case .starting = self.state { self.state = .stopped }
            }
            runtime.stop()
            try? await group.shutdownGracefully()
            throw error
        }
    }

    /// Stops listening and closes every connection, including requests in
    /// flight. Does nothing if the proxy is not running.
    ///
    /// A call of the policy that is running at this moment is cancelled, not
    /// awaited. If `evaluate` returns later, its verdict is not carried out
    /// and ``ProxyPolicy/completed(_:status:connection:)`` is called with a
    /// nil status.
    public func stop() async throws {
        let running = self.lock.withLock { () -> (MultiThreadedEventLoopGroup, Channel, ProxyRuntime)? in
            switch self.state {
            case .initial:
                // Never started: there is nothing to stop, and it can still
                // be started.
                return nil
            case .starting, .stopped:
                self.state = .stopped
                return nil
            case .running(let group, let server, let runtime):
                self.state = .stopped
                return (group, server, runtime)
            }
        }
        guard let (group, server, runtime) = running else { return }
        try? await server.close()
        // From here on no answer of the policy is handed to a loop.
        runtime.stop()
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
final class ProxyRuntime: @unchecked Sendable {
    let authority: CertificateAuthority
    let policy: any ProxyPolicy
    let configuration: ProxyConfiguration
    let originTLS: NIOSSLContext
    private let lock = NSLock()
    private var stopped = false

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

    /// Hands `work` to the event loop of a connection, from a thread that
    /// is not one of the proxy's own. Returns false, and does nothing, once
    /// the proxy has been stopped.
    ///
    /// The policy answers on a thread of its own and at a time of its own,
    /// possibly long after `stop()`. An event loop that has shut down cannot
    /// take work any more, so the question whether the proxy still runs and
    /// the handing over are one step here: `stop()` waits for it, and a loop
    /// runs everything it was given before it began to shut down.
    func run(on eventLoop: EventLoop, _ work: @escaping @Sendable () -> Void) -> Bool {
        self.lock.withLock {
            guard !self.stopped else { return false }
            eventLoop.execute(work)
            return true
        }
    }

    /// Called before the event loops are shut down.
    func stop() {
        self.lock.withLock { self.stopped = true }
    }
}
