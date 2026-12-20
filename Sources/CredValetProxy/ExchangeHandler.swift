import Foundation
import NIOCore
import NIOHTTP1

/// Serves the requests of one client connection: either the inside of an
/// intercepted `CONNECT` tunnel, or plain `http://` requests in absolute form.
///
/// One request is in flight at a time. For each one the handler builds the
/// head the policy sees, waits for the verdict, opens (or reuses) the origin
/// connection that belongs to this client connection, and then relays both
/// bodies as they arrive.
final class ExchangeHandler: ChannelDuplexHandler, RemovableChannelHandler {
    typealias InboundIn = HTTPServerRequestPart
    typealias OutboundIn = ClientResponsePart
    typealias OutboundOut = ClientResponsePart

    enum Mode {
        /// Requests inside a `CONNECT` tunnel. The destination is fixed.
        case intercepted(target: ProxyTarget, connection: ProxyConnection)
        /// Plain requests to the proxy. Each one names its destination.
        case plain
    }

    private enum State {
        /// Between requests.
        case idle
        /// The policy is deciding.
        case evaluating
        /// The origin connection is being opened.
        case connecting
        /// The request head is with the origin; bodies are being relayed.
        case streaming
        /// The proxy has answered on its own. What is left of the request is
        /// thrown away; then the connection is reused or closed.
        case draining(reuse: Bool)
        case closed
    }

    private enum RequestFraming {
        case none
        case contentLength(Int)
        case chunked
    }

    /// Everything about the request in flight.
    private final class Exchange {
        let id: UInt64
        let clientVersion: HTTPVersion
        let clientMethod: HTTPMethod
        /// The client asked to keep the connection.
        let keepAlive: Bool
        var target: ProxyTarget?
        var usesTLS = true
        var connection = ProxyConnection(sessionToken: nil)
        /// The head `evaluate` was called with.
        var policyHead: ProxyRequestHead?
        var hostHeader = ""
        var framing: RequestFraming = .none
        /// Hold the two bodies to the lengths announced for them.
        var requestMeter = BodyMeter(announced: nil)
        var responseMeter = BodyMeter(announced: nil)
        /// The request parser stops after this request (a `CONNECT`, or one
        /// that asks for a protocol upgrade), so the connection cannot carry
        /// another one.
        let mustClose: Bool
        var evaluation: Task<Void, Never>?
        /// `evaluate` has returned its verdict: `completed` is owed.
        var evaluated = false
        var completionReported = false
        /// Method of the request as sent to the origin.
        var originMethod: HTTPMethod = .GET
        var redactor: StreamRedactor?
        /// What the policy wants checked on the origin connection before
        /// this request is written to it.
        var check: ProxyOriginCheck?
        /// Who is told which of the values to redact were found.
        var onRedaction: (@Sendable ([Int]) -> Void)?
        var deadline: Scheduled<Void>?
        var originWasReused = false
        /// The end of the request has been read from the client.
        var requestEnded = false
        /// Status of the origin's final response.
        var status: Int?
        /// A final response head has been written to the client.
        var responseStarted = false
        var closeAfterResponse = false
        /// The origin sends a body the client does not expect.
        var discardsResponseBody = false
        /// The request asks for a protocol upgrade in the form that makes
        /// the request parser stop after it.
        let asksForUpgrade: Bool
        /// The upgrade was passed on to the origin.
        var upgradeOffered = false
        /// The origin agreed to switch protocols: the head of its answer,
        /// kept until the end of that message has been read.
        var switching: HTTPResponseHead?

        init(id: UInt64, head: HTTPRequestHead) {
            self.id = id
            self.clientVersion = head.version
            self.clientMethod = head.method
            self.keepAlive = head.isKeepAlive
            self.mustClose = head.method == .CONNECT || head.headers.contains(name: "upgrade")
            self.asksForUpgrade =
                head.version == .http1_1 && head.method != .CONNECT && head.headers.contains(name: "upgrade")
                && HTTPSyntax.listContains(head.headers, name: "connection", token: "upgrade")
        }
    }

    /// Request parts that arrived while the proxy was busy may wait up to
    /// this many bytes; beyond it the client is not read from.
    private static let backlogLimit = 256 * 1024
    /// How much of a request the proxy reads and throws away after it has
    /// answered early, so the client gets to see the answer.
    private static let drainLimit = 1024 * 1024
    private static let drainTimeout: TimeAmount = .seconds(5)

    private let mode: Mode
    private let runtime: ProxyRuntime
    /// The HTTP handlers of the client connection, which leave when the
    /// connection stops being HTTP after a protocol upgrade.
    private let decoder: ByteToMessageHandler<HTTPRequestDecoder>
    private let encoder: ClientResponseEncoder

    private var state: State = .idle
    private var exchange: Exchange?
    private var nextExchangeID: UInt64 = 0
    private var context: ChannelHandlerContext?

    /// Request parts in arrival order that have not been dealt with yet.
    private var backlog = CircularBuffer<HTTPServerRequestPart>()
    private var backlogBytes = 0
    private var workingOnBacklog = false
    private var readPending = false

    /// The origin connection of this client connection, kept between
    /// requests while both sides allow it.
    private var origin: OriginHandler?
    private var originBusy = false

    private var drainedBytes = 0
    private var idleTimer: Scheduled<Void>?
    private var drainTimer: Scheduled<Void>?

    init(
        mode: Mode,
        runtime: ProxyRuntime,
        decoder: ByteToMessageHandler<HTTPRequestDecoder>,
        encoder: ClientResponseEncoder
    ) {
        self.mode = mode
        self.runtime = runtime
        self.decoder = decoder
        self.encoder = encoder
    }

    // MARK: Channel events

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
        self.armIdleTimer()
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.tearDown()
        self.context = nil
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        // Nothing that arrives on a connection that is being closed matters.
        if case .closed = self.state { return }
        let part = self.unwrapInboundIn(data)
        self.backlog.append(part)
        self.backlogBytes += Self.cost(of: part)
        self.workOnBacklog()
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        if case .streaming = self.state { self.origin?.flush() }
        context.fireChannelReadComplete()
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        if context.channel.isWritable { self.origin?.resumeReading() }
        context.fireChannelWritabilityChanged()
    }

    func channelInactive(context: ChannelHandlerContext) {
        self.tearDown()
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        if error is HTTPParserError, case .idle = self.state, self.exchange == nil {
            // A request the parser cannot read, with nothing else under
            // way: the client is told so before the connection goes.
            self.answer(status: 400, reason: HTTPSyntax.unreadableRequest)
            self.closeAfterPendingWrites()
        } else {
            // A TLS failure, a reset, or a request that goes wrong halfway
            // through: there is nothing sensible left to say.
            context.close(promise: nil)
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if case .some(.inputClosed) = event as? ChannelEvent {
            context.close(promise: nil)
        } else {
            context.fireUserInboundEventTriggered(event)
        }
    }

    func read(context: ChannelHandlerContext) {
        if self.wantsToRead {
            context.read()
        } else {
            self.readPending = true
        }
    }

    // MARK: Reading from the client

    /// Reading goes on while waiting for the policy or the origin, because
    /// that is how a client going away is noticed. What arrives meanwhile
    /// waits in the backlog, up to a limit.
    ///
    /// It also goes on while the connection is being closed: the TLS layer
    /// waits for the client's closing message, and would wait out its whole
    /// timeout if nothing were read.
    private var wantsToRead: Bool {
        switch self.state {
        case .idle, .draining, .closed:
            return true
        case .evaluating, .connecting:
            return self.backlogBytes < Self.backlogLimit
        case .streaming:
            guard let exchange = self.exchange else { return false }
            if exchange.requestEnded { return self.backlogBytes < Self.backlogLimit }
            return self.origin?.isWritable ?? false
        }
    }

    private func resumeReading() {
        guard self.readPending, self.wantsToRead, let context = self.context else { return }
        self.readPending = false
        context.read()
    }

    private static func cost(of part: HTTPServerRequestPart) -> Int {
        switch part {
        case .head: return 1024
        case .body(let buffer): return buffer.readableBytes
        case .end: return 16
        }
    }

    /// Whether the current state can take the next request part.
    private var takesParts: Bool {
        switch self.state {
        case .idle, .draining:
            return true
        case .streaming:
            return !(self.exchange?.requestEnded ?? true)
        case .evaluating, .connecting, .closed:
            return false
        }
    }

    private func workOnBacklog() {
        guard !self.workingOnBacklog else { return }
        self.workingOnBacklog = true
        while self.takesParts, let part = self.backlog.popFirst() {
            self.backlogBytes -= Self.cost(of: part)
            self.take(part)
        }
        self.workingOnBacklog = false
        self.resumeReading()
    }

    private func take(_ part: HTTPServerRequestPart) {
        switch self.state {
        case .idle:
            // Anything but a head here is the tail of a request that has
            // already been answered.
            if case .head(let head) = part { self.begin(head) }

        case .streaming:
            guard let exchange = self.exchange, let origin = self.origin else { return }
            switch part {
            case .head:
                self.abort()
            case .body(let buffer):
                // More than the origin was told to expect would be read
                // there as the next request, one no policy has seen.
                guard exchange.requestMeter.take(buffer.readableBytes) else { return self.abort() }
                origin.send(.body(.byteBuffer(buffer)))
            case .end:
                guard exchange.requestMeter.isComplete else { return self.abort() }
                // Trailers are left out: the policy never saw them, so it
                // could not have agreed to them.
                exchange.requestEnded = true
                origin.send(.end(nil))
                origin.flush()
            }

        case .draining(let reuse):
            switch part {
            case .head:
                self.abort()
            case .body(let buffer):
                self.drainedBytes += buffer.readableBytes
                if self.drainedBytes > Self.drainLimit { self.closeAfterPendingWrites() }
            case .end:
                self.drainTimer?.cancel()
                self.drainTimer = nil
                if reuse {
                    self.state = .idle
                    self.armIdleTimer()
                } else {
                    self.closeAfterPendingWrites()
                }
            }

        case .evaluating, .connecting, .closed:
            break
        }
    }

    // MARK: A new request

    private func begin(_ head: HTTPRequestHead) {
        self.idleTimer?.cancel()
        self.idleTimer = nil
        self.nextExchangeID += 1
        let exchange = Exchange(id: self.nextExchangeID, head: head)
        self.exchange = exchange

        guard head.version == .http1_1 || head.version == .http1_0 else {
            return self.answer(status: 505, reason: "credvalet proxy: only HTTP/1.0 and HTTP/1.1 are supported")
        }
        guard head.method != .CONNECT else {
            return self.answer(status: 400, reason: "credvalet proxy: CONNECT is not possible on this connection")
        }

        // Where the request goes is decided here, from the connection, and
        // never revisited.
        let target: ProxyTarget
        let path: String
        let scheme: String
        let defaultPort: Int
        switch self.mode {
        case .intercepted(let fixed, let connection):
            guard head.uri.utf8.first == UInt8(ascii: "/") || (head.uri == "*" && head.method == .OPTIONS) else {
                return self.answer(status: 400, reason: "credvalet proxy: the request target must be a path")
            }
            target = fixed
            path = head.uri
            scheme = "https"
            defaultPort = 443
            exchange.connection = connection
            exchange.usesTLS = true
        case .plain:
            guard let absolute = AbsoluteHTTPTarget(head.uri) else {
                return self.answer(status: 400, reason: "credvalet proxy: the request target must be an http:// URL")
            }
            target = absolute.target
            path = absolute.path
            scheme = "http"
            defaultPort = 80
            exchange.connection = ProxyConnection(sessionToken: ProxyAuthorization.sessionToken(in: head.headers))
            exchange.usesTLS = false
        }
        exchange.target = target

        // A `Host` header that names another host or port would make the
        // origin (or whatever fronts it) route the request, and the
        // credential in it, somewhere the policy did not agree to.
        let hostLines = head.headers["host"]
        guard hostLines.count <= 1 else {
            return self.answer(status: 400, reason: "credvalet proxy: more than one Host header")
        }
        if let line = hostLines.first {
            let value = line.trimmingASCIIWhitespace()
            guard let named = ProxyTarget(authority: value, defaultPort: defaultPort), named == target else {
                return self.answer(
                    status: 400,
                    reason: "credvalet proxy: the Host header does not match the destination of this connection"
                )
            }
            exchange.hostHeader = value
        } else {
            exchange.hostHeader = target.hostHeaderValue(defaultPort: defaultPort)
        }

        // The body is relayed with the framing the request parser used. Only
        // the two unambiguous forms are accepted.
        let codings = HTTPSyntax.transferCodings(head.headers)
        if !codings.isEmpty {
            guard head.version == .http1_1, codings == ["chunked"], !head.headers.contains(name: "content-length")
            else {
                return self.answer(status: 400, reason: "credvalet proxy: unsupported Transfer-Encoding")
            }
            exchange.framing = .chunked
        } else if let length = HTTPSyntax.contentLength(head.headers) {
            guard case .success(let value) = length else {
                return self.answer(status: 400, reason: "credvalet proxy: malformed Content-Length")
            }
            exchange.framing = .contentLength(value)
            exchange.requestMeter = BodyMeter(announced: value)
        }

        var fields: [(name: String, value: String)] = []
        fields.reserveCapacity(head.headers.count + 1)
        for (name, value) in head.headers where !Self.isProxyHeader(name) {
            fields.append((name: name, value: value))
        }
        if hostLines.isEmpty {
            fields.append((name: "Host", value: exchange.hostHeader))
        }
        let policyHead = ProxyRequestHead(
            method: head.method.rawValue,
            scheme: scheme,
            host: target.host.name,
            port: target.port,
            path: path,
            headers: fields
        )
        exchange.policyHead = policyHead

        guard let context = self.context else { return }
        self.state = .evaluating
        let runtime = self.runtime
        let connection = exchange.connection
        let id = exchange.id
        let eventLoop = context.eventLoop
        let handler = NIOLoopBound(self, eventLoop: eventLoop)
        exchange.evaluation = Task {
            let verdict = await runtime.policy.evaluate(policyHead, connection: connection)
            let delivered = runtime.run(on: eventLoop) {
                handler.value.receive(verdict, for: id, head: policyHead, connection: connection)
            }
            if !delivered {
                // The proxy was stopped while the policy was deciding, and
                // this connection went with it. The policy was asked, so it
                // is told how it ended.
                runtime.policy.completed(policyHead, status: nil, connection: connection)
                runtime.emit(.request(host: policyHead.host, port: policyHead.port, status: nil))
            }
        }
    }

    private static func isProxyHeader(_ name: String) -> Bool {
        let lowered = name.asciiLowercased()
        return lowered == "proxy-authorization" || lowered == "proxy-connection"
    }

    private func receive(
        _ verdict: ProxyRequestVerdict,
        for id: UInt64,
        head: ProxyRequestHead,
        connection: ProxyConnection
    ) {
        guard case .evaluating = self.state, let exchange = self.exchange, exchange.id == id else {
            // The client left while the policy was deciding. The policy was
            // asked, so it is told how it ended, now that it has answered.
            self.runtime.policy.completed(head, status: nil, connection: connection)
            self.runtime.emit(.request(host: head.host, port: head.port, status: nil))
            return
        }
        exchange.evaluation = nil
        exchange.evaluated = true

        switch verdict {
        case .deny(let status, let reason):
            self.answer(status: (400...599).contains(status) ? status : 403, reason: reason)

        case .forward(let rewritten, let redact, let check, let found):
            exchange.check = check
            exchange.onRedaction = found
            guard let request = self.originRequest(from: rewritten, redact: redact, for: exchange) else {
                return self.answer(
                    status: 502,
                    reason: "credvalet proxy: the request could not be prepared for the origin server"
                )
            }
            self.state = .connecting
            self.obtainOrigin(for: exchange, request: request)
        }
    }

    /// Builds the head that goes to the origin from the head the policy
    /// returned. Returns nil if that head cannot be sent as one well-formed
    /// request, for example because a value contains a line break.
    ///
    /// Taken from the policy: method, path and headers. Kept from the
    /// connection, whatever the policy returned: the destination, the `Host`
    /// header and the body framing.
    private func originRequest(
        from rewritten: ProxyRequestHead,
        redact: [Data],
        for exchange: Exchange
    ) -> HTTPRequestHead? {
        guard HTTPSyntax.isToken(rewritten.method), rewritten.method.asciiLowercased() != "connect",
            HTTPSyntax.isRequestTarget(rewritten.path),
            rewritten.path.utf8.first == UInt8(ascii: "/") || rewritten.path == "*"
        else { return nil }

        let redactor = StreamRedactor(needles: redact, marker: self.runtime.configuration.redactionMarker)

        // An upgrade is passed on only if the connection can become a blind
        // relay afterwards: the client asked for it in the form its parser
        // acted on, the policy left both halves of the request for it in
        // place, there is no body, and nothing has to be redacted. After an
        // upgrade the proxy no longer knows where a message begins or ends,
        // so it could not redact; it leaves the upgrade out instead, and the
        // origin answers over HTTP.
        //
        // WebSocket is the only protocol offered. An upgrade to another HTTP
        // version (`h2c`) would let a client send requests the policy never
        // sees over a connection the policy believes it is watching.
        var offersUpgrade = false
        if exchange.asksForUpgrade, redactor == nil, case .none = exchange.framing {
            let protocols = rewritten.headers.filter { $0.name.asciiLowercased() == "upgrade" }.map(\.value)
            offersUpgrade =
                Self.isWebSocket(protocols)
                && rewritten.headers.contains { field in
                    field.name.asciiLowercased() == "connection"
                        && HTTPSyntax.listMembers(field.value).contains { $0.asciiLowercased() == "upgrade" }
                }
        }
        exchange.upgradeOffered = offersUpgrade

        var headers = HTTPHeaders()
        headers.add(name: "Host", value: exchange.hostHeader)
        for (name, value) in rewritten.headers {
            guard HTTPSyntax.isToken(name), HTTPSyntax.isFieldValue(value) else { return nil }
            switch name.asciiLowercased() {
            case "host", "content-length", "transfer-encoding", "proxy-authorization", "proxy-connection":
                continue
            case "upgrade":
                if offersUpgrade { headers.add(name: name, value: value) }
            case "connection":
                let kept = HTTPSyntax.listMembers(value).filter { token in
                    switch token.asciiLowercased() {
                    case "": return false
                    case "upgrade": return offersUpgrade
                    case "te": return redactor == nil
                    default: return true
                    }
                }
                if !kept.isEmpty { headers.add(name: name, value: kept.joined(separator: ", ")) }
            case "accept-encoding", "te", "range", "if-range", "request-range":
                // A compressed body cannot be searched, and a value can be
                // cut in two by asking for the response in ranges.
                // `Request-Range` is the old name of `Range`, which some
                // servers still act on.
                if redactor == nil { headers.add(name: name, value: value) }
            default:
                headers.add(name: name, value: value)
            }
        }
        if redactor != nil {
            headers.add(name: "Accept-Encoding", value: "identity")
        }
        switch exchange.framing {
        case .none:
            break
        case .contentLength(let length):
            headers.add(name: "Content-Length", value: String(length))
        case .chunked:
            headers.add(name: "Transfer-Encoding", value: "chunked")
        }

        exchange.redactor = redactor
        exchange.originMethod = HTTPMethod(rawValue: rewritten.method)
        return HTTPRequestHead(
            version: exchange.clientVersion,
            method: exchange.originMethod,
            uri: rewritten.path,
            headers: headers
        )
    }

    // MARK: The origin connection

    private func obtainOrigin(for exchange: Exchange, request: HTTPRequestHead) {
        guard let context = self.context, let target = exchange.target else { return }

        // A kept connection on which something went wrong is not used again,
        // even while it still counts as open: closing a TLS connection waits
        // for the other side to answer, and that can take a while.
        //
        // Nor is a connection used for a request whose check it did not
        // pass. A connection that passed the same check goes to the same
        // socket as before, and so to the program that was looked at.
        if let origin = self.origin, !self.originBusy, origin.isActive, origin.failure == nil,
            origin.target == target, origin.usesTLS == exchange.usesTLS,
            origin.checked == exchange.check?.identity
        {
            exchange.originWasReused = true
            self.send(request, to: origin, for: exchange)
            return
        }
        self.dropOrigin()

        // One deadline for connecting, the TLS handshake and getting the
        // head onto the wire. The connect timeout of the bootstrap covers
        // only the first of the three.
        let id = exchange.id
        let timeout = self.runtime.configuration.connectTimeout
        if timeout > 0 {
            exchange.deadline = context.eventLoop.assumeIsolated().scheduleTask(in: TimeAmount(seconds: timeout)) {
                [weak self] in
                guard let self, let exchange = self.exchange, exchange.id == id else { return }
                exchange.deadline = nil
                self.originFailed(.connectTimeout)
            }
        }

        OriginHandler.connect(
            to: target,
            usesTLS: exchange.usesTLS,
            check: exchange.check,
            runtime: self.runtime,
            eventLoop: context.eventLoop
        ) { result in
            guard case .connecting = self.state, let exchange = self.exchange, exchange.id == id else {
                // The client left or the deadline passed in the meantime.
                if case .success(let origin) = result { origin.discard() }
                return
            }
            switch result {
            case .failure(let failure):
                self.originFailed(failure)
            case .success(let origin):
                guard origin.isActive else { return self.originFailed(.closed) }
                origin.owner = self
                self.origin = origin
                self.send(request, to: origin, for: exchange)
            }
        }
    }

    private func send(_ request: HTTPRequestHead, to origin: OriginHandler, for exchange: Exchange) {
        guard let context = self.context else { return }
        self.state = .streaming
        self.originBusy = true

        // Once the head is on the wire the connection is up and, for TLS,
        // the origin's certificate has been verified: the deadline is met.
        let id = exchange.id
        let written = context.eventLoop.makePromise(of: Void.self)
        written.futureResult.assumeIsolated().whenSuccess { [weak self] in
            guard let current = self?.exchange, current.id == id else { return }
            current.deadline?.cancel()
            current.deadline = nil
        }
        origin.send(.head(request), promise: written)
        origin.flush()
        // The body may have arrived while the policy was deciding.
        self.workOnBacklog()
        origin.flush()
    }

    private func dropOrigin() {
        guard let origin = self.origin else { return }
        self.origin = nil
        self.originBusy = false
        origin.discard()
    }

    // MARK: Called by the origin connection

    /// Whether the client connection can take more response bytes.
    var canTakeResponseBytes: Bool {
        self.context?.channel.isWritable ?? false
    }

    func originWritabilityChanged(_ origin: OriginHandler) {
        guard origin === self.origin else { return }
        self.resumeReading()
    }

    func originDidFinishReading(_ origin: OriginHandler) {
        guard origin === self.origin else { return }
        self.context?.flush()
    }

    func originDidClose(_ origin: OriginHandler, failure: OriginFailure?) {
        guard origin === self.origin else { return }
        self.origin = nil
        // A kept connection that goes away between requests is no event.
        guard self.originBusy else { return }
        self.originBusy = false
        guard case .streaming = self.state else { return }
        self.originFailed(failure ?? .closed)
    }

    func originDidRead(_ part: HTTPClientResponsePart, from origin: OriginHandler) {
        guard origin === self.origin, case .streaming = self.state, let exchange = self.exchange,
            let context = self.context
        else { return }

        switch part {
        case .head(let head):
            // The response parser takes any three digits, `099` too. Written
            // out again that would be `99`, which is no status line.
            guard head.status.code >= 100 else { return self.originFailed(.malformedResponse) }
            if (100..<200).contains(head.status.code) && head.status.code != 101 {
                // An interim response (100 Continue, 103 Early Hints): pass
                // it on at once, the final one follows. HTTP/1.0 has no
                // interim responses, so such a client gets only the final one.
                guard exchange.clientVersion != .http1_0 else { return }
                var interim = head
                interim.version = Self.responseVersion(for: exchange)
                // An interim response has no body, and must not look to
                // any client as if it had one.
                interim.headers.remove(name: "content-length")
                interim.headers.remove(name: "transfer-encoding")
                if var redactor = exchange.redactor {
                    interim.headers = Self.redacted(interim.headers, with: &redactor)
                    exchange.redactor = redactor
                    self.reportRedactions(of: exchange)
                }
                context.write(self.wrapOutboundOut(.head(interim, framing: .none)), promise: nil)
                context.flush()
            } else {
                self.beginResponse(head, for: exchange, context: context)
            }

        case .body(let buffer):
            guard exchange.responseStarted, !exchange.discardsResponseBody else { return }
            // More than the client was told to expect would be read there
            // as the start of the next response.
            guard exchange.responseMeter.take(buffer.readableBytes) else {
                return self.originFailed(.malformedResponse)
            }
            if exchange.redactor != nil {
                let output = exchange.redactor?.process(buffer, allocator: context.channel.allocator)
                self.reportRedactions(of: exchange)
                if let output, output.readableBytes > 0 {
                    context.write(self.wrapOutboundOut(.body(output)), promise: nil)
                }
            } else {
                context.write(self.wrapOutboundOut(.body(buffer)), promise: nil)
            }

        case .end(let trailers):
            if let head = exchange.switching {
                return self.switchProtocols(head, for: exchange, context: context)
            }
            guard exchange.responseStarted else { return }
            guard exchange.responseMeter.isComplete else { return self.originFailed(.malformedResponse) }
            if let failure = origin.failure {
                // A body that nothing but the end of the connection delimits
                // ends, for the parser, whenever the connection does. This
                // one ended because the connection broke, timed out or was
                // cut without the closing message of TLS, so the body is
                // not known to be complete.
                return self.originFailed(failure)
            }
            self.endResponse(trailers: trailers, for: exchange, context: context)
        }
    }

    // MARK: The response

    private static func responseVersion(for exchange: Exchange) -> HTTPVersion {
        exchange.clientVersion == .http1_0 ? .http1_0 : .http1_1
    }

    private func beginResponse(_ origin: HTTPResponseHead, for exchange: Exchange, context: ChannelHandlerContext) {
        var head = origin
        let code = Int(origin.status.code)
        let clientIsHTTP11 = exchange.clientVersion != .http1_0

        if code == 101 {
            // Only an upgrade that was offered, and agreed to in the form
            // that makes the response parser stop, can be carried out. That
            // happens when the end of this message arrives.
            guard exchange.upgradeOffered, exchange.requestEnded, Self.isWebSocket(origin.headers["upgrade"]),
                HTTPSyntax.listContains(origin.headers, name: "connection", token: "upgrade")
            else {
                return self.originFailed(.malformedResponse)
            }
            exchange.status = code
            exchange.switching = origin
            return
        }

        // The same rule the response parser applied when it decided whether
        // body bytes follow, and the rule the client will apply. They differ
        // only if the policy changed a HEAD into another method or the other
        // way round.
        let bodiless = code == 204 || code == 304
        let hasBody = !(bodiless || exchange.originMethod == .HEAD)
        let clientExpectsBody = !(bodiless || exchange.clientMethod == .HEAD)
        let codings = HTTPSyntax.transferCodings(origin.headers)
        // Only lists that every parser reads alike are passed on: plain
        // coding names, with `chunked` at most once and then last. For
        // `chunked,` the response parser here, this code and curl each see
        // a different body, and a client must never be left to frame a
        // response differently from the proxy that relays it.
        guard codings.allSatisfy(HTTPSyntax.isToken),
            !codings.dropLast().contains("chunked")
        else {
            return self.originFailed(.malformedResponse)
        }
        // The length likewise: one plain number, and passed on the way it
        // was read here. `010` is ten bytes to this proxy and could be eight
        // to a client that knows octal.
        let length = HTTPSyntax.contentLength(origin.headers)
        switch length {
        case .failure?:
            return self.originFailed(.malformedResponse)
        case .success(let value)?:
            if origin.headers["content-length"] != [String(value)] {
                head.headers.replaceOrAdd(name: "Content-Length", value: String(value))
            }
        case nil:
            break
        }

        // The connection survives this response only if the client, the
        // origin and the request itself all allow it.
        var close = !exchange.keepAlive || !origin.isKeepAlive || exchange.mustClose
        // An origin that answers before the request is over leaves the
        // request side in an unknown state.
        if !exchange.requestEnded { close = true }

        let framing: BodyFraming
        if !clientExpectsBody {
            // Whatever the headers say, the client reads no body. If the
            // origin sends one all the same, it is read and thrown away.
            framing = .none
            exchange.discardsResponseBody = hasBody
            if code == 204 {
                // After a HEAD or in a 304 these two describe the body
                // that was not sent. A 204 has none to describe, and with
                // them a careless client might wait for one.
                head.headers.remove(name: "content-length")
                head.headers.remove(name: "transfer-encoding")
            }
        } else if !hasBody {
            // The client waits for a body that the origin will not send: the
            // head has to say so, or the client would wait forever.
            head.headers.remove(name: "content-length")
            head.headers.remove(name: "transfer-encoding")
            head.headers.add(name: "Content-Length", value: "0")
            framing = .identity
        } else if exchange.redactor != nil {
            // Values have to be taken out of this body. That is only
            // possible if it arrives as plain bytes, so anything else is
            // refused instead of being passed on unsearched.
            let encodings = origin.headers["content-encoding"]
                .flatMap { HTTPSyntax.listMembers($0) }
                .map { $0.asciiLowercased() }
            guard encodings.allSatisfy({ $0.isEmpty || $0 == "identity" }), codings.isEmpty || codings == ["chunked"]
            else {
                return self.originFailed(.unredactable)
            }
            // A part of a body was not asked for: the headers that ask
            // for one were left out. An origin that sends one all the
            // same, told to in some way of its own, could send a value
            // in two halves that are each too short to be recognised.
            guard code != 206, origin.headers["content-range"].isEmpty else {
                return self.originFailed(.unredactable)
            }
            // The length changes with every replacement, so the origin's
            // framing cannot be passed through.
            head.headers.remove(name: "content-length")
            head.headers.remove(name: "transfer-encoding")
            if clientIsHTTP11 {
                head.headers.add(name: "Transfer-Encoding", value: "chunked")
                framing = .chunked
            } else {
                framing = .identity
                close = true
            }
        } else if codings.last == "chunked" {
            // The coding says where the body ends. A length next to it
            // could only say something else, so it is not passed on
            // (RFC 9112, section 6.3).
            head.headers.remove(name: "content-length")
            if clientIsHTTP11 {
                framing = .chunked
            } else {
                // A client that cannot read chunks: the body ends with the
                // connection.
                head.headers.remove(name: "transfer-encoding")
                framing = .identity
                close = true
            }
        } else if codings.isEmpty, case .success(let value)? = length {
            framing = .identity
            exchange.responseMeter = BodyMeter(announced: value)
        } else {
            // Nothing but the end of the origin's connection says where this
            // body ends. Passed on like that, a body that was cut short
            // would look complete to the client: the proxy closes its own
            // connection in good order either way. So an HTTP/1.1 client
            // gets the body in chunks, and the last-chunk only if the origin
            // closed in good order. HTTP/1.0 has no way of saying it.
            head.headers.remove(name: "content-length")
            if clientIsHTTP11 {
                head.headers.add(name: "Transfer-Encoding", value: "chunked")
                framing = .chunked
            } else {
                framing = .identity
            }
            close = true
        }

        if var redactor = exchange.redactor {
            head.headers = Self.redacted(head.headers, with: &redactor)
            exchange.redactor = redactor
            self.reportRedactions(of: exchange)
        }
        if close {
            head.headers.remove(name: "keep-alive")
            head.headers.replaceOrAdd(name: "Connection", value: "close")
        }
        head.version = Self.responseVersion(for: exchange)

        exchange.status = code
        exchange.responseStarted = true
        exchange.closeAfterResponse = close
        context.write(self.wrapOutboundOut(.head(head, framing: framing)), promise: nil)
    }

    private func endResponse(trailers: HTTPHeaders?, for exchange: Exchange, context: ChannelHandlerContext) {
        var trailers = trailers
        if var redactor = exchange.redactor {
            let rest = redactor.finish(allocator: context.channel.allocator)
            if let fields = trailers {
                trailers = Self.redacted(fields, with: &redactor)
            }
            exchange.redactor = redactor
            self.reportRedactions(of: exchange)
            if rest.readableBytes > 0 {
                context.write(self.wrapOutboundOut(.body(rest)), promise: nil)
            }
        }
        context.write(self.wrapOutboundOut(.end(trailers)), promise: nil)
        context.flush()

        self.reportCompletion(of: exchange)
        self.exchange = nil

        if !exchange.requestEnded {
            // The client is still sending. Let it finish, within limits, so
            // that it reads the response instead of a reset.
            self.dropOrigin()
            self.startDraining(reuse: false)
        } else if exchange.closeAfterResponse {
            self.dropOrigin()
            self.closeAfterPendingWrites()
        } else {
            self.originBusy = false
            self.state = .idle
            self.armIdleTimer()
            self.workOnBacklog()
        }
    }

    // MARK: Protocol upgrades

    /// Whether the values of the `Upgrade` header name WebSocket and nothing
    /// else.
    private static func isWebSocket(_ values: [String]) -> Bool {
        values.count == 1 && values[0].trimmingASCIIWhitespace().asciiLowercased() == "websocket"
    }

    /// Carries out an upgrade the origin has agreed to. Its answer goes to
    /// the client, the exchange is complete, and both connections stop being
    /// HTTP: their handlers leave and two linked relays take their place.
    /// From here on the proxy passes bytes between this client and this
    /// origin and looks at none of them.
    private func switchProtocols(_ origin: HTTPResponseHead, for exchange: Exchange, context: ChannelHandlerContext) {
        guard let originHandler = self.origin else { return self.abort() }

        var head = origin
        head.version = .http1_1
        context.write(self.wrapOutboundOut(.head(head, framing: .none)), promise: nil)
        context.write(self.wrapOutboundOut(.end(nil)), promise: nil)
        context.flush()

        exchange.responseStarted = true
        self.reportCompletion(of: exchange)
        self.exchange = nil
        self.cancelTimers()
        self.backlog.removeAll()
        self.backlogBytes = 0
        self.state = .closed
        // The origin connection now belongs to the relay.
        self.origin = nil
        self.originBusy = false

        let originChannel = originHandler.channel
        let clientPipeline = context.pipeline
        do {
            // Both parsers leave a moment later, the origin's first, and
            // each hands on the bytes it was holding.
            let (far, originParserGone) = try originHandler.becomeRelay()
            let near = TunnelHandler()
            let pipeline = clientPipeline.syncOperations
            try pipeline.addHandler(near, position: .after(self.decoder))
            pipeline.removeHandler(self.encoder, promise: nil)
            if let connect = try? pipeline.handler(type: ConnectHandler.self) {
                pipeline.removeHandler(connect, promise: nil)
            }
            // The direction towards the client starts now. The direction
            // towards the origin starts only when the origin's response
            // parser is gone: it inspects every write and accepts nothing
            // but HTTP requests, so not even the empty write that precedes a
            // close may reach it, should the client leave at this moment.
            far.forward(to: near)
            let decoder = self.decoder
            originParserGone.assumeIsolated().whenComplete { _ in
                near.forward(to: far)
                // Only now may the client's parser hand on what the client
                // sent behind its request.
                clientPipeline.syncOperations.removeHandler(decoder).assumeIsolated().whenComplete { _ in
                    // A read-complete fired into the pipeline would not get
                    // past a TLS handler that has nothing new to deliver.
                    near.flushPartner()
                    clientPipeline.read()
                }
            }
            pipeline.removeHandler(self, promise: nil)
        } catch {
            originChannel?.close(promise: nil)
            context.close(promise: nil)
        }
    }

    /// Header fields with redacted values. A field whose name contains a
    /// value to redact is dropped: the marker is not a valid name. What
    /// was found is kept by the redactor, for `reportRedactions`.
    private static func redacted(_ headers: HTTPHeaders, with redactor: inout StreamRedactor) -> HTTPHeaders {
        var result = HTTPHeaders()
        for (name, value) in headers where !redactor.matchesAndNote(name) {
            result.add(name: name, value: redactor.redactAndNote(value))
        }
        return result
    }

    /// Tells the policy which of the values it wanted redacted have turned
    /// up in the response since it was last told. Called after a part of
    /// the response has been searched and before it is written, so the
    /// policy knows by the time the client can.
    private func reportRedactions(of exchange: Exchange) {
        guard let report = exchange.onRedaction, let found = exchange.redactor?.takeFound(), !found.isEmpty else {
            return
        }
        report(found)
    }

    // MARK: Failures and local answers

    private func originFailed(_ failure: OriginFailure) {
        guard let exchange = self.exchange else { return }
        exchange.deadline?.cancel()
        exchange.deadline = nil

        if exchange.responseStarted {
            // Part of the response is with the client already. Cutting the
            // connection is the only way left to say it is incomplete.
            self.abort()
        } else if exchange.originWasReused, failure == .closed {
            // A kept connection that the origin had already given up. The
            // client's own connection is a kept one too, so it sees what it
            // would see without a proxy in between and retries.
            self.abort()
        } else {
            self.answer(status: failure.status, reason: failure.reason)
        }
    }

    /// Answers the request in flight from the proxy itself.
    private func answer(status: Int, reason: String) {
        guard let context = self.context else { return }
        let exchange = self.exchange
        exchange?.evaluation?.cancel()
        exchange?.evaluation = nil
        exchange?.deadline?.cancel()
        exchange?.deadline = nil

        // The connection can go on only if the whole request has arrived
        // (its end may still be waiting in the backlog).
        let endArrived =
            (exchange?.requestEnded ?? false)
            || self.backlog.contains { part in
                if case .end = part { return true }
                return false
            }
        let reuse = endArrived && (exchange?.keepAlive ?? false) && !(exchange?.mustClose ?? true)

        let body = reason + "\n"
        var headers = HTTPHeaders()
        headers.add(name: "Content-Type", value: "text/plain; charset=utf-8")
        headers.add(name: "Content-Length", value: String(body.utf8.count))
        if status == 407 {
            headers.add(name: "Proxy-Authenticate", value: "Basic realm=\"credvalet\"")
        }
        if !reuse {
            headers.add(name: "Connection", value: "close")
        }
        let head = HTTPResponseHead(version: .http1_1, status: HTTPResponseStatus(statusCode: status), headers: headers)
        if exchange?.clientMethod == .HEAD {
            context.write(self.wrapOutboundOut(.head(head, framing: .none)), promise: nil)
        } else {
            context.write(self.wrapOutboundOut(.head(head, framing: .identity)), promise: nil)
            var buffer = context.channel.allocator.buffer(capacity: body.utf8.count)
            buffer.writeString(body)
            context.write(self.wrapOutboundOut(.body(buffer)), promise: nil)
        }
        context.write(self.wrapOutboundOut(.end(nil)), promise: nil)
        context.flush()

        self.runtime.emit(.rejected(host: exchange?.target?.host.name, port: exchange?.target?.port, status: status))
        if let exchange { self.reportCompletion(of: exchange) }
        let requestEnded = exchange?.requestEnded ?? false
        self.exchange = nil
        // Whatever the origin connection was doing, it is not in a state to
        // take another request.
        if self.originBusy { self.dropOrigin() }

        if requestEnded {
            if reuse {
                self.state = .idle
                self.armIdleTimer()
                self.workOnBacklog()
            } else {
                self.closeAfterPendingWrites()
            }
        } else {
            self.startDraining(reuse: reuse)
        }
    }

    private func startDraining(reuse: Bool) {
        guard let context = self.context else { return }
        self.state = .draining(reuse: reuse)
        self.drainedBytes = 0
        self.drainTimer?.cancel()
        self.drainTimer = context.eventLoop.assumeIsolated().scheduleTask(in: Self.drainTimeout) { [weak self] in
            guard let self, case .draining = self.state else { return }
            self.closeAfterPendingWrites()
        }
        self.workOnBacklog()
    }

    private func reportCompletion(of exchange: Exchange) {
        guard exchange.evaluated, !exchange.completionReported, let head = exchange.policyHead else { return }
        exchange.completionReported = true
        self.runtime.policy.completed(head, status: exchange.status, connection: exchange.connection)
        self.runtime.emit(.request(host: head.host, port: head.port, status: exchange.status))
    }

    // MARK: Closing

    private func armIdleTimer() {
        self.idleTimer?.cancel()
        self.idleTimer = nil
        let timeout = self.runtime.configuration.clientIdleTimeout
        guard timeout > 0, let context = self.context else { return }
        self.idleTimer = context.eventLoop.assumeIsolated().scheduleTask(in: TimeAmount(seconds: timeout)) {
            [weak self] in
            guard let self, case .idle = self.state else { return }
            self.context?.close(promise: nil)
        }
    }

    /// Closes once everything written so far has left. Closing right away
    /// would throw away whatever is still queued.
    private func closeAfterPendingWrites() {
        guard let context = self.context else { return }
        if case .closed = self.state { return }
        self.state = .closed
        self.cancelTimers()
        self.backlog.removeAll()
        self.backlogBytes = 0
        self.dropOrigin()
        let flushed = context.eventLoop.makePromise(of: Void.self)
        flushed.futureResult.assumeIsolated().whenComplete { _ in context.close(promise: nil) }
        context.writeAndFlush(self.wrapOutboundOut(.body(context.channel.allocator.buffer(capacity: 0))), promise: flushed)
        self.resumeReading()
    }

    /// Closes at once.
    private func abort() {
        self.context?.close(promise: nil)
        self.tearDown()
        self.resumeReading()
    }

    private func cancelTimers() {
        self.idleTimer?.cancel()
        self.idleTimer = nil
        self.drainTimer?.cancel()
        self.drainTimer = nil
    }

    private func tearDown() {
        self.cancelTimers()
        if let exchange = self.exchange {
            exchange.evaluation?.cancel()
            exchange.evaluation = nil
            exchange.deadline?.cancel()
            exchange.deadline = nil
            self.reportCompletion(of: exchange)
            self.exchange = nil
        }
        self.state = .closed
        self.backlog.removeAll()
        self.backlogBytes = 0
        self.dropOrigin()
    }
}

/// The destination and path of a plain request in absolute form.
struct AbsoluteHTTPTarget {
    let target: ProxyTarget
    /// Origin-form: path and query, never empty.
    let path: String

    /// The target is taken apart byte by byte, like everything else that is
    /// read off the wire: see `asciiLowercased()`.
    init?(_ uri: String) {
        let scheme = Array("http://".utf8)
        let bytes = Array(uri.utf8)
        guard bytes.count > scheme.count,
            zip(bytes, scheme).allSatisfy({ byte, expected in
                (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z") ? byte | 0x20 : byte) == expected
            })
        else { return nil }
        let rest = bytes[scheme.count...]
        let authorityEnd =
            rest.firstIndex(where: { $0 == UInt8(ascii: "/") || $0 == UInt8(ascii: "?") || $0 == UInt8(ascii: "#") })
            ?? rest.endIndex
        guard
            let target = ProxyTarget(
                authority: String(decoding: rest[..<authorityEnd], as: UTF8.self),
                defaultPort: 80
            )
        else { return nil }

        var path = rest[authorityEnd...]
        if let fragment = path.firstIndex(of: UInt8(ascii: "#")) { path = path[..<fragment] }
        if path.isEmpty {
            self.path = "/"
        } else if path.first == UInt8(ascii: "?") {
            self.path = "/" + String(decoding: path, as: UTF8.self)
        } else {
            self.path = String(decoding: path, as: UTF8.self)
        }
        self.target = target
    }
}

/// Reads the session token from `Proxy-Authorization: Basic`.
enum ProxyAuthorization {
    /// The password part of the credentials; the user name is ignored. Nil
    /// if the header is missing, is not Basic, or carries an empty password.
    static func sessionToken(in headers: HTTPHeaders) -> String? {
        guard let value = headers.first(name: "proxy-authorization") else { return nil }
        let parts = value.utf8.split(separator: UInt8(ascii: " "), omittingEmptySubsequences: true)
            .map { String(decoding: $0, as: UTF8.self) }
        guard parts.count == 2, parts[0].asciiLowercased() == "basic",
            let decoded = Data(base64Encoded: parts[1]),
            let credentials = String(data: decoded, encoding: .utf8),
            let colon = credentials.utf8.firstIndex(of: UInt8(ascii: ":"))
        else { return nil }
        let password = credentials.utf8[credentials.utf8.index(after: colon)...]
        return password.isEmpty ? nil : String(decoding: password, as: UTF8.self)
    }
}
