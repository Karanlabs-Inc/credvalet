import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL

/// The first handler of every client connection. It looks at the first
/// request and turns the connection into what that request asks for:
///
/// - `CONNECT` and the policy says tunnel: a blind relay to the target.
/// - `CONNECT` and the policy says intercept: TLS is terminated here and the
///   requests inside go through an ``ExchangeHandler``.
/// - anything else: plain `http://` proxying through an ``ExchangeHandler``.
final class ConnectHandler: ChannelInboundHandler, RemovableChannelHandler {
    typealias InboundIn = HTTPServerRequestPart
    typealias InboundOut = HTTPServerRequestPart
    typealias OutboundOut = ClientResponsePart

    private enum State {
        case waiting
        /// The policy is deciding about a `CONNECT`.
        case deciding
        /// The tunnel's far end is being opened.
        case connecting
        /// Plain proxying: requests pass through to the exchange handler.
        case passing
        case finished
    }

    private let runtime: ProxyRuntime
    private let decoder: ByteToMessageHandler<HTTPRequestDecoder>
    private let encoder: ClientResponseEncoder
    private var state: State = .waiting
    private var decision: Task<Void, Never>?
    /// Closes a connection on which no request ever arrives.
    private var firstRequestTimer: Scheduled<Void>?

    init(runtime: ProxyRuntime, decoder: ByteToMessageHandler<HTTPRequestDecoder>, encoder: ClientResponseEncoder) {
        self.runtime = runtime
        self.decoder = decoder
        self.encoder = encoder
    }

    func handlerAdded(context: ChannelHandlerContext) {
        let configuration = self.runtime.configuration
        let limits = [configuration.firstRequestTimeout, configuration.clientIdleTimeout].filter { $0 > 0 }
        guard let timeout = limits.min() else { return }
        self.firstRequestTimer = context.eventLoop.assumeIsolated().scheduleTask(in: TimeAmount(seconds: timeout)) {
            [weak self] in
            guard let self, case .waiting = self.state else { return }
            context.close(promise: nil)
        }
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.firstRequestTimer?.cancel()
        self.firstRequestTimer = nil
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        switch self.state {
        case .waiting:
            guard case .head(let head) = self.unwrapInboundIn(data) else { return }
            self.firstRequestTimer?.cancel()
            self.firstRequestTimer = nil
            if head.method == .CONNECT {
                self.beginConnect(head, context: context)
            } else {
                self.becomePlain(context: context, first: data)
            }
        case .passing:
            context.fireChannelRead(data)
        case .deciding, .connecting, .finished:
            // The end of the CONNECT request. Bytes the client sends ahead
            // of the answer are not parsed; they wait in the decoder.
            break
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        self.firstRequestTimer?.cancel()
        self.firstRequestTimer = nil
        self.decision?.cancel()
        self.decision = nil
        if case .passing = self.state {} else { self.state = .finished }
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        switch self.state {
        case .passing:
            context.fireErrorCaught(error)
        case .waiting where error is HTTPParserError:
            // The first thing on the connection is not a request the parser
            // can read. A client that got something slightly wrong learns
            // more from an answer than from a closed connection.
            self.firstRequestTimer?.cancel()
            self.firstRequestTimer = nil
            self.runtime.emit(.rejected(host: nil, port: nil, status: 400))
            self.refuse(status: 400, reason: HTTPSyntax.unreadableRequest, context: context)
        case .waiting, .deciding, .connecting, .finished:
            context.close(promise: nil)
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if case .passing = self.state {
            context.fireUserInboundEventTriggered(event)
        } else if case .some(.inputClosed) = event as? ChannelEvent {
            context.close(promise: nil)
        }
    }

    // MARK: Plain proxying

    private func becomePlain(context: ChannelHandlerContext, first: NIOAny) {
        do {
            let exchange = ExchangeHandler(
                mode: .plain,
                runtime: self.runtime,
                decoder: self.decoder,
                encoder: self.encoder
            )
            try context.pipeline.syncOperations.addHandler(exchange, position: .after(self))
        } catch {
            return context.close(promise: nil)
        }
        self.state = .passing
        context.fireChannelRead(first)
    }

    // MARK: CONNECT

    private func beginConnect(_ head: HTTPRequestHead, context: ChannelHandlerContext) {
        guard let target = ProxyTarget(authority: head.uri, defaultPort: nil) else {
            self.runtime.emit(.rejected(host: nil, port: nil, status: 400))
            return self.refuse(status: 400, reason: "credvalet proxy: the CONNECT target must be host:port", context: context)
        }
        let connection = ProxyConnection(sessionToken: ProxyAuthorization.sessionToken(in: head.headers))

        self.state = .deciding
        let runtime = self.runtime
        let eventLoop = context.eventLoop
        let handler = NIOLoopBound(self, eventLoop: eventLoop)
        let boundContext = NIOLoopBound(context, eventLoop: eventLoop)
        self.decision = Task {
            let decision = await runtime.policy.decideConnect(
                host: target.host.name,
                port: target.port,
                connection: connection
            )
            // Nothing is left to do with a decision that arrives after the
            // proxy has been stopped: the connection is gone.
            _ = runtime.run(on: eventLoop) {
                handler.value.receive(decision, target: target, connection: connection, context: boundContext.value)
            }
        }
    }

    private func receive(
        _ decision: ProxyConnectDecision,
        target: ProxyTarget,
        connection: ProxyConnection,
        context: ChannelHandlerContext
    ) {
        guard case .deciding = self.state else { return }
        self.decision = nil

        switch decision {
        case .deny(let status, let reason):
            let status = (400...599).contains(status) ? status : 403
            self.runtime.emit(.connect(host: target.host.name, port: target.port, outcome: .denied(status: status)))
            self.refuse(status: status, reason: reason, context: context)
        case .intercept:
            self.intercept(target: target, connection: connection, context: context)
        case .tunnel:
            self.openTunnel(to: target, context: context)
        }
    }

    /// Answers with an error and closes the connection.
    private func refuse(status: Int, reason: String, context: ChannelHandlerContext) {
        self.state = .finished
        let body = reason + "\n"
        var headers = HTTPHeaders()
        headers.add(name: "Content-Type", value: "text/plain; charset=utf-8")
        headers.add(name: "Content-Length", value: String(body.utf8.count))
        if status == 407 {
            headers.add(name: "Proxy-Authenticate", value: "Basic realm=\"credvalet\"")
        }
        headers.add(name: "Connection", value: "close")
        let head = HTTPResponseHead(version: .http1_1, status: HTTPResponseStatus(statusCode: status), headers: headers)
        var buffer = context.channel.allocator.buffer(capacity: body.utf8.count)
        buffer.writeString(body)

        context.write(self.wrapOutboundOut(.head(head, framing: .identity)), promise: nil)
        context.write(self.wrapOutboundOut(.body(buffer)), promise: nil)
        let flushed = context.eventLoop.makePromise(of: Void.self)
        flushed.futureResult.assumeIsolated().whenComplete { _ in context.close(promise: nil) }
        context.writeAndFlush(self.wrapOutboundOut(.end(nil)), promise: flushed)
    }

    /// Tells the client the tunnel is up. Written before the pipeline is
    /// rebuilt, so it leaves in the clear, as it must.
    private func acceptConnect(context: ChannelHandlerContext) {
        let head = HTTPResponseHead(
            version: .http1_1,
            status: .custom(code: 200, reasonPhrase: "Connection Established")
        )
        context.write(self.wrapOutboundOut(.head(head, framing: .none)), promise: nil)
        context.writeAndFlush(self.wrapOutboundOut(.end(nil)), promise: nil)
    }

    /// Takes the plain HTTP handlers out. Whatever the client sent after its
    /// `CONNECT` is handed to the handler that follows the decoder.
    private func removeHTTPHandlers(context: ChannelHandlerContext) {
        let pipeline = context.pipeline
        pipeline.syncOperations.removeHandler(self.encoder, promise: nil)
        pipeline.syncOperations.removeHandler(self.decoder).assumeIsolated().whenComplete { _ in
            // The leftover bytes arrive without a read-complete; send one so
            // that they are acted on.
            pipeline.fireChannelReadComplete()
            pipeline.read()
        }
        pipeline.syncOperations.removeHandler(self, promise: nil)
    }

    private func intercept(target: ProxyTarget, connection: ProxyConnection, context: ChannelHandlerContext) {
        let tls: NIOSSLContext
        do {
            tls = try self.runtime.authority.serverContext(for: target.host)
        } catch {
            self.runtime.emit(.connect(host: target.host.name, port: target.port, outcome: .failed(status: 500)))
            return self.refuse(
                status: 500,
                reason: "credvalet proxy: could not issue a certificate for this host",
                context: context
            )
        }

        self.state = .finished
        self.acceptConnect(context: context)
        do {
            let pipeline = context.pipeline.syncOperations
            let server = NIOSSLServerHandler(context: tls)
            let encoder = ClientResponseEncoder()
            let decoder = ByteToMessageHandler(
                HTTPRequestDecoder(leftOverBytesStrategy: .forwardBytes),
                maximumBufferSize: InterceptingProxy.maximumRequestBufferSize
            )
            let exchange = ExchangeHandler(
                mode: .intercepted(target: target, connection: connection),
                runtime: self.runtime,
                decoder: decoder,
                encoder: encoder
            )
            try pipeline.addHandler(server, position: .after(self.decoder))
            try pipeline.addHandler(encoder, position: .after(server))
            try pipeline.addHandler(decoder, position: .after(encoder))
            try pipeline.addHandler(exchange, position: .after(decoder))
        } catch {
            return context.close(promise: nil)
        }
        self.runtime.emit(.connect(host: target.host.name, port: target.port, outcome: .intercepted))
        self.removeHTTPHandlers(context: context)
    }

    private func openTunnel(to target: ProxyTarget, context: ChannelHandlerContext) {
        self.state = .connecting
        let runtime = self.runtime
        ClientBootstrap(group: context.eventLoop)
            .channelOption(.socketOption(.so_keepalive), value: 1)
            .channelOption(.tcpOption(.tcp_nodelay), value: 1)
            .channelOption(.allowRemoteHalfClosure, value: true)
            .connectTimeout(runtime.configuration.bootstrapConnectTimeout)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(TunnelHandler())
                }
            }
            .connect(host: target.host.name, port: target.port)
            .assumeIsolated()
            .whenComplete { result in
                switch result {
                case .failure(let error):
                    guard case .connecting = self.state else { return }
                    let failure = OriginFailure(error)
                    runtime.emit(
                        .connect(host: target.host.name, port: target.port, outcome: .failed(status: failure.status))
                    )
                    self.refuse(status: failure.status, reason: failure.reason, context: context)
                case .success(let channel):
                    guard case .connecting = self.state,
                        let far = try? channel.pipeline.syncOperations.handler(type: TunnelHandler.self)
                    else {
                        // The client left while the far end was being opened.
                        return channel.close(promise: nil)
                    }
                    self.tunnel(through: far, on: channel, target: target, context: context)
                }
            }
    }

    private func tunnel(
        through far: TunnelHandler,
        on farChannel: Channel,
        target: ProxyTarget,
        context: ChannelHandlerContext
    ) {
        self.state = .finished
        self.acceptConnect(context: context)
        let near = TunnelHandler()
        do {
            try context.channel.syncOptions?.setOption(.allowRemoteHalfClosure, value: true)
            try context.pipeline.syncOperations.addHandler(near, position: .after(self.decoder))
        } catch {
            farChannel.close(promise: nil)
            return context.close(promise: nil)
        }
        self.runtime.emit(.connect(host: target.host.name, port: target.port, outcome: .tunnelled))
        TunnelHandler.link(near, far)
        self.removeHTTPHandlers(context: context)
    }
}
