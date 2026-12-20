import Foundation
import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL

/// Why an exchange with an origin could not be completed. The reasons are
/// fixed texts: nothing from the request, the response or an underlying
/// error message ever reaches the client through them.
enum OriginFailure: Error, Equatable {
    /// Name lookup failed, or the connection was refused or unreachable.
    case unreachable
    /// Connecting or the TLS handshake took too long.
    case connectTimeout
    /// The origin's certificate is not trusted or is not valid for the host.
    case untrustedCertificate
    /// The TLS handshake failed for another reason.
    case handshake
    /// The origin closed the connection before answering, or the connection
    /// broke.
    case closed
    /// The origin stayed silent for too long.
    case idle
    /// The origin sent something that is not HTTP/1.x.
    case malformedResponse
    /// The response is encoded in a way that cannot be searched, although
    /// values have to be removed from it.
    case unredactable
    /// The policy looked at the connection before the request was written
    /// to it, and did not agree to it.
    case notConfirmed

    var status: Int {
        switch self {
        case .connectTimeout, .idle: return 504
        default: return 502
        }
    }

    var reason: String {
        switch self {
        case .unreachable: return "credvalet proxy: could not connect to the origin server"
        case .connectTimeout: return "credvalet proxy: connecting to the origin server timed out"
        case .untrustedCertificate: return "credvalet proxy: the origin server's certificate could not be verified"
        case .handshake: return "credvalet proxy: the TLS handshake with the origin server failed"
        case .closed: return "credvalet proxy: the origin server closed the connection without answering"
        case .idle: return "credvalet proxy: the origin server did not answer in time"
        case .malformedResponse: return "credvalet proxy: the origin server sent a malformed response"
        case .unredactable: return "credvalet proxy: the response is encoded or cut in a way that prevents redaction"
        case .notConfirmed:
            return "credvalet proxy: the connection did not reach the program the request was approved for, so nothing was sent"
        }
    }

    /// Classifies an error from the origin channel. Only the kind of error is
    /// looked at; its text is never passed on.
    init(_ error: Error) {
        if error is HTTPParserError || error is NIOHTTPDecoderError || error is ByteToMessageDecoderError {
            self = .malformedResponse
        } else if case .some(.connectTimeout) = error as? ChannelError {
            self = .connectTimeout
        } else if case .some(.uncleanShutdown) = error as? NIOSSLError {
            // The connection ended without the closing message of TLS. Many
            // servers end idle connections that way.
            self = .closed
        } else if error is NIOSSLError || error is BoringSSLError || error is NIOSSLExtraError {
            // BoringSSL names the failed check in its error stack.
            let description = String(describing: error)
            let aboutCertificate =
                description.contains("CERTIFICATE") || description.contains("failedToValidateHostname")
                || description.contains("unableToValidateCertificate") || description.contains("cannotFindPeerIP")
            self = aboutCertificate ? .untrustedCertificate : .handshake
        } else {
            self = .unreachable
        }
    }
}

/// The proxy's end of one HTTP/1.x connection to an origin server.
///
/// It lives on the same event loop as the client connection it serves and
/// talks to that connection's ``ExchangeHandler`` by direct calls.
final class OriginHandler: ChannelDuplexHandler, RemovableChannelHandler {
    typealias InboundIn = HTTPClientResponsePart
    typealias OutboundIn = HTTPClientRequestPart
    typealias OutboundOut = HTTPClientRequestPart

    let target: ProxyTarget
    let usesTLS: Bool
    /// The identity of the check this connection passed before its first
    /// request, if the policy asked for one.
    let checked: String?
    /// The client side this connection currently works for.
    weak var owner: ExchangeHandler?

    private var context: ChannelHandlerContext?
    private var readPending = false
    /// What went wrong on this connection, if anything did: an error, a
    /// timeout, an end without the closing message of TLS. Nil for a
    /// connection that is healthy or that the origin closed in good order.
    private(set) var failure: OriginFailure?

    init(target: ProxyTarget, usesTLS: Bool, checked: String? = nil) {
        self.target = target
        self.usesTLS = usesTLS
        self.checked = checked
    }

    var isActive: Bool { self.context?.channel.isActive ?? false }
    var isWritable: Bool { self.context?.channel.isWritable ?? false }
    var channel: Channel? { self.context?.channel }

    // MARK: Used by the exchange handler

    func send(_ part: HTTPClientRequestPart, promise: EventLoopPromise<Void>? = nil) {
        guard let context = self.context else {
            promise?.fail(ChannelError.ioOnClosedChannel)
            return
        }
        context.write(self.wrapOutboundOut(part), promise: promise)
    }

    func flush() {
        self.context?.flush()
    }

    /// Lets the origin send more after the client fell behind.
    func resumeReading() {
        guard self.readPending, let context = self.context else { return }
        self.readPending = false
        context.read()
    }

    /// Closes the connection without telling the owner.
    func discard() {
        self.owner = nil
        self.context?.close(promise: nil)
    }

    /// Closes the connection and reports `failure` to the owner.
    func fail(_ failure: OriginFailure) {
        if self.failure == nil { self.failure = failure }
        self.context?.close(promise: nil)
    }

    /// Turns the connection into one end of a blind relay, after the origin
    /// has agreed to switch protocols, and returns that end.
    ///
    /// The HTTP handlers leave. The response parser leaves a moment later
    /// (it must not be removed while it is working) and hands whatever the
    /// origin sent behind its answer to the relay. Until `parserGone`
    /// completes nothing may be written to this connection except HTTP
    /// request parts: the parser inspects every write and traps on anything
    /// else.
    func becomeRelay() throws -> (relay: TunnelHandler, parserGone: EventLoopFuture<Void>) {
        guard let context = self.context else { throw ChannelError.ioOnClosedChannel }
        self.owner = nil
        let channelPipeline = context.pipeline
        let pipeline = channelPipeline.syncOperations
        let decoder = try pipeline.handler(type: ByteToMessageHandler<HTTPResponseDecoder>.self)
        let encoder = try pipeline.handler(type: OriginRequestEncoder.self)
        let relay = TunnelHandler()
        try pipeline.addHandler(relay, position: .after(decoder))
        pipeline.removeHandler(encoder, promise: nil)
        // An upgraded connection may be silent for as long as it likes.
        if let idle = try? pipeline.handler(type: IdleStateHandler.self) {
            pipeline.removeHandler(idle, promise: nil)
        }
        let parserGone = pipeline.removeHandler(decoder)
        parserGone.assumeIsolated().whenComplete { _ in
            relay.flushPartner()
            channelPipeline.read()
        }
        pipeline.removeHandler(self, promise: nil)
        return (relay, parserGone)
    }

    // MARK: Channel events

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.context = nil
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        self.owner?.originDidRead(self.unwrapInboundIn(data), from: self)
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        self.owner?.originDidFinishReading(self)
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        self.owner?.originWritabilityChanged(self)
    }

    func channelInactive(context: ChannelHandlerContext) {
        let owner = self.owner
        self.owner = nil
        owner?.originDidClose(self, failure: self.failure)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        if self.failure == nil {
            // Errors arrive here only once the connection exists. One that
            // is neither about TLS nor about HTTP means it broke, a reset
            // for example: the origin closed it, it was not unreachable.
            let failure = OriginFailure(error)
            self.failure = failure == .unreachable ? .closed : failure
        }
        context.close(promise: nil)
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is IdleStateHandler.IdleStateEvent {
            self.fail(.idle)
        }
    }

    func read(context: ChannelHandlerContext) {
        // Take more from the origin only while the client keeps up. With no
        // owner the connection is idle: keep reading to notice it closing.
        if self.owner?.canTakeResponseBytes ?? true {
            context.read()
        } else {
            self.readPending = true
        }
    }

    // MARK: Connecting

    /// Opens a connection to `target` on `eventLoop` and hands the handler to
    /// `completion`, on that loop. The TLS handshake is still in progress
    /// when it is called; whatever is written waits for the handshake, and
    /// with it for the verification of the origin's certificate.
    ///
    /// With a `check`, the connection goes to the address the check names,
    /// and the handler is handed over only once the check has agreed to
    /// the connection. Until then nothing of a request has been written.
    static func connect(
        to target: ProxyTarget,
        usesTLS: Bool,
        check: ProxyOriginCheck? = nil,
        runtime: ProxyRuntime,
        eventLoop: EventLoop,
        completion: @escaping (Result<OriginHandler, OriginFailure>) -> Void
    ) {
        let bootstrap = ClientBootstrap(group: eventLoop)
            .channelOption(.socketOption(.so_keepalive), value: 1)
            .channelOption(.tcpOption(.tcp_nodelay), value: 1)
            .connectTimeout(runtime.configuration.bootstrapConnectTimeout)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    let pipeline = channel.pipeline.syncOperations
                    if runtime.configuration.originIdleTimeout > 0 {
                        try pipeline.addHandler(
                            IdleStateHandler(allTimeout: TimeAmount(seconds: runtime.configuration.originIdleTimeout))
                        )
                    }
                    if usesTLS {
                        // SNI carries DNS names only. Without a name NIOSSL
                        // checks the certificate against the address it
                        // connected to, which is what an IP target needs.
                        let serverName = target.host.isIPAddress ? nil : target.host.name
                        try pipeline.addHandler(
                            NIOSSLClientHandler(context: runtime.originTLS, serverHostname: serverName)
                        )
                    }
                    try pipeline.addHandler(OriginRequestEncoder())
                    try pipeline.addHandler(
                        ByteToMessageHandler(
                            // Bytes behind a `101` belong to the new
                            // protocol and are handed on, not dropped.
                            HTTPResponseDecoder(
                                leftOverBytesStrategy: .forwardBytes,
                                informationalResponseStrategy: .forward
                            )
                        )
                    )
                    try pipeline.addHandler(
                        OriginHandler(target: target, usesTLS: usesTLS, checked: check?.identity))
                }
            }

        let connecting: EventLoopFuture<Channel>
        if let check {
            // The address the policy looked at, and no other: a name
            // would be looked up again here, and could come out as the
            // other of two addresses.
            guard let address = try? SocketAddress(ipAddress: check.address, port: target.port) else {
                return completion(.failure(.unreachable))
            }
            connecting = bootstrap.connect(to: address)
        } else {
            connecting = bootstrap.connect(host: target.host.name, port: target.port)
        }
        connecting.assumeIsolated().whenComplete { result in
            switch result {
            case .failure(let error):
                completion(.failure(OriginFailure(error)))
            case .success(let channel):
                let origin: OriginHandler
                do {
                    origin = try channel.pipeline.syncOperations.handler(type: OriginHandler.self)
                } catch {
                    channel.close(promise: nil)
                    return completion(.failure(.unreachable))
                }
                guard let check else { return completion(.success(origin)) }
                guard let local = channel.localAddress, let port = local.port, let bytes = Self.bytes(of: local) else {
                    channel.close(promise: nil)
                    return completion(.failure(.notConfirmed))
                }
                // The check may wait, for a program to accept the
                // connection, so it runs off the event loop. Nothing is
                // written meanwhile: the request is with the caller,
                // which gets the connection only from here.
                let waiting = NIOLoopBound((origin: origin, completion: completion), eventLoop: eventLoop)
                DispatchQueue.global(qos: .userInitiated).async {
                    let confirmed = check.confirm(bytes, port)
                    let delivered = runtime.run(on: eventLoop) {
                        let (origin, completion) = waiting.value
                        if confirmed {
                            completion(.success(origin))
                        } else {
                            origin.discard()
                            completion(.failure(.notConfirmed))
                        }
                    }
                    // The proxy was stopped meanwhile, and the connection
                    // goes with its event loop.
                    if !delivered { channel.close(promise: nil) }
                }
            }
        }
    }

    /// The bytes of an IP address, as they go on the wire.
    private static func bytes(of address: SocketAddress) -> [UInt8]? {
        switch address {
        case .v4(let value): return withUnsafeBytes(of: value.address.sin_addr) { Array($0) }
        case .v6(let value): return withUnsafeBytes(of: value.address.sin6_addr) { Array($0) }
        default: return nil
        }
    }
}

extension ProxyConfiguration {
    /// The limit for establishing an outgoing TCP connection.
    ///
    /// With ``connectTimeout`` turned off this is an hour, which never comes
    /// before the operating system gives up on its own. Leaving the setting
    /// out would not turn the limit off: the bootstrap has a default of ten
    /// seconds.
    var bootstrapConnectTimeout: TimeAmount {
        self.connectTimeout > 0 ? TimeAmount(seconds: self.connectTimeout) : .hours(1)
    }
}

extension TimeAmount {
    /// A time amount from seconds, kept within a range the event loop can
    /// schedule.
    init(seconds: TimeInterval) {
        let longest: TimeInterval = 86_400 * 365
        let clamped = seconds.isNaN ? longest : min(max(seconds, 0.001), longest)
        self = .nanoseconds(Int64(clamped * 1_000_000_000))
    }
}
