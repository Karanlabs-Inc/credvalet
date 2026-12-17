import CryptoKit
import Foundation
import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL

/// An origin server for tests, on the loopback interface.
///
/// Requests are parsed with NIO, but responses are written byte for byte, so
/// that a test decides exactly how a response is framed and where it is cut.
final class TestOrigin: @unchecked Sendable {
    struct Request {
        let connection: Int
        let method: String
        let uri: String
        let headers: [(name: String, value: String)]
        let bodyLength: Int
        let bodyDigest: String
        let trailers: [(name: String, value: String)]

        func values(of name: String) -> [String] {
            self.headers.filter { $0.name.lowercased() == name.lowercased() }.map(\.value)
        }
    }

    let port: Int
    private let channel: Channel
    private let lock = NSLock()
    private var recorded: [Request] = []
    private var connectionCount = 0
    private var closedCount = 0

    /// Starts an origin. With `tls` it speaks HTTPS, without it plain HTTP.
    init(group: EventLoopGroup, tls: NIOSSLContext?) throws {
        let box = Box()
        self.channel = try ServerBootstrap(group: group)
            .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    let pipeline = channel.pipeline.syncOperations
                    if let tls {
                        try pipeline.addHandler(Guillotine())
                        try pipeline.addHandler(NIOSSLServerHandler(context: tls))
                    }
                    let decoder = ByteToMessageHandler(HTTPRequestDecoder(leftOverBytesStrategy: .forwardBytes))
                    try pipeline.addHandler(decoder)
                    try pipeline.addHandler(OriginHandler(origin: box, decoder: decoder))
                }
            }
            .bind(host: "127.0.0.1", port: 0)
            .wait()
        self.port = self.channel.localAddress?.port ?? 0
        box.origin = self
    }

    var requests: [Request] { self.lock.withLock { self.recorded } }
    var connections: Int { self.lock.withLock { self.connectionCount } }
    /// Connections that have ended, from either side.
    var closedConnections: Int { self.lock.withLock { self.closedCount } }

    func stop() {
        try? self.channel.close().wait()
    }

    fileprivate func nextConnection() -> Int {
        self.lock.withLock {
            self.connectionCount += 1
            return self.connectionCount
        }
    }

    fileprivate func connectionClosed() {
        self.lock.withLock { self.closedCount += 1 }
    }

    fileprivate func record(_ request: Request) {
        self.lock.withLock { self.recorded.append(request) }
    }

    /// The body `/download?size=n` serves.
    /// A made-up value that is not UTF-8: `made`, 0xFF, `-up`, 0xFE, `123`.
    static let binaryValue = Data([0x6D, 0x61, 0x64, 0x65, 0xFF, 0x2D, 0x75, 0x70, 0xFE, 0x31, 0x32, 0x33])

    /// The bytes that `text` stands for when `%41` is read as 0x41.
    static func percentDecoded(_ text: String) -> Data {
        var bytes = Data()
        var rest = Array(text.utf8)[...]
        while let byte = rest.first {
            if byte == UInt8(ascii: "%"), rest.count >= 3,
                let value = UInt8(String(decoding: rest.dropFirst().prefix(2), as: UTF8.self), radix: 16)
            {
                bytes.append(value)
                rest = rest.dropFirst(3)
            } else {
                bytes.append(byte)
                rest = rest.dropFirst()
            }
        }
        return bytes
    }

    static func pattern(size: Int) -> Data {
        var data = Data(count: size)
        data.withUnsafeMutableBytes { bytes in
            for index in 0..<bytes.count { bytes[index] = UInt8(truncatingIfNeeded: index &* 31 &+ index / 251) }
        }
        return data
    }

    static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    fileprivate final class Box: @unchecked Sendable {
        weak var origin: TestOrigin?
    }

    private final class OriginHandler: ChannelInboundHandler, RemovableChannelHandler {
        typealias InboundIn = HTTPServerRequestPart
        typealias OutboundOut = ByteBuffer

        private let box: Box
        private let decoder: ByteToMessageHandler<HTTPRequestDecoder>
        private var connection = 0
        /// Requests received on this connection so far.
        private var served = 0
        private var head: HTTPRequestHead?
        private var hasher = SHA256()
        private var bodyLength = 0

        init(origin: Box, decoder: ByteToMessageHandler<HTTPRequestDecoder>) {
            self.box = origin
            self.decoder = decoder
        }

        func channelActive(context: ChannelHandlerContext) {
            self.connection = self.box.origin?.nextConnection() ?? 0
            context.fireChannelActive()
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            switch self.unwrapInboundIn(data) {
            case .head(let head):
                self.head = head
                self.hasher = SHA256()
                self.bodyLength = 0
                if head.headers["expect"].contains(where: { $0.lowercased() == "100-continue" }) {
                    self.write("HTTP/1.1 100 Continue\r\n\r\n", context: context)
                }
            case .body(let buffer):
                self.bodyLength += buffer.readableBytes
                buffer.withUnsafeReadableBytes { self.hasher.update(bufferPointer: $0) }
            case .end(let trailers):
                guard let head = self.head else { return }
                self.head = nil
                let request = Request(
                    connection: self.connection,
                    method: head.method.rawValue,
                    uri: head.uri,
                    headers: head.headers.map { (name: $0.name, value: $0.value) },
                    bodyLength: self.bodyLength,
                    bodyDigest: self.hasher.finalize().map { String(format: "%02x", $0) }.joined(),
                    trailers: (trailers ?? HTTPHeaders()).map { (name: $0.name, value: $0.value) }
                )
                self.box.origin?.record(request)
                self.served += 1
                self.respond(to: request, context: context)
            }
        }

        func channelInactive(context: ChannelHandlerContext) {
            self.box.origin?.connectionClosed()
            context.fireChannelInactive()
        }

        func errorCaught(context: ChannelHandlerContext, error: Error) {
            context.close(promise: nil)
        }

        private func write(_ text: String, context: ChannelHandlerContext) {
            var buffer = context.channel.allocator.buffer(capacity: text.utf8.count)
            buffer.writeString(text)
            context.writeAndFlush(self.wrapOutboundOut(buffer), promise: nil)
        }

        private func write(_ data: Data, context: ChannelHandlerContext) {
            var buffer = context.channel.allocator.buffer(capacity: data.count)
            buffer.writeBytes(data)
            context.writeAndFlush(self.wrapOutboundOut(buffer), promise: nil)
        }

        /// Writes the pieces one after the other with a pause in between,
        /// each in a flush of its own.
        private func write(pieces: [String], every delay: TimeAmount, context: ChannelHandlerContext, then: @escaping () -> Void = {}) {
            guard let first = pieces.first else { return then() }
            self.write(first, context: context)
            let rest = Array(pieces.dropFirst())
            guard !rest.isEmpty else { return then() }
            context.eventLoop.assumeIsolated().scheduleTask(in: delay) {
                self.write(pieces: rest, every: delay, context: context, then: then)
            }
        }

        /// Ends the connection the way a crash or someone on the path
        /// does: at once, and under TLS without the closing message that
        /// tells the peer the end was meant.
        private func cut(context: ChannelHandlerContext) {
            if let blade = try? context.pipeline.syncOperations.handler(type: Guillotine.self) {
                blade.cut()
            } else {
                context.close(promise: nil)
            }
        }

        private static func chunk(_ text: String) -> String {
            "\(String(text.utf8.count, radix: 16))\r\n\(text)\r\n"
        }

        private func respond(to request: Request, context: ChannelHandlerContext) {
            let path = request.uri.split(separator: "?", maxSplits: 1).first.map(String.init) ?? request.uri
            let query = request.uri.split(separator: "?", maxSplits: 1).dropFirst().first.map(String.init) ?? ""
            let authorization = request.values(of: "authorization").first ?? ""
            let isHead = request.method == "HEAD"

            switch path {
            case "/hello":
                if query == "cut-if-reused", self.served > 1 {
                    // The same moment, on a connection under TLS that the
                    // server ends without the closing message.
                    self.cut(context: context)
                    return
                }
                if query == "reset-if-reused", self.served > 1 {
                    // A server that gave up a kept connection in the moment
                    // the next request was on its way: the request is met by
                    // a reset. Lingering for zero seconds makes the close
                    // send one. Only meaningful without TLS.
                    _ = (context.channel as? SocketOptionProvider)?.setSoLinger(linger(l_onoff: 1, l_linger: 0))
                    context.close(promise: nil)
                    return
                }
                let body = "hello from the origin\n"
                self.write(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Origin: test\r\nContent-Length: \(body.utf8.count)\r\n\r\n"
                        + (isHead ? "" : body),
                    context: context
                )
                // Hangs up without having said so in the response.
                if query == "then-close" { context.close(promise: nil) }

            case "/whoami":
                // Says which request it answers and what credential came
                // with it.
                let body = "uri=\(request.uri) authorization=\(authorization)\n"
                self.write("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)", context: context)

            case "/upload":
                let body = "\(request.bodyLength) \(request.bodyDigest)\n"
                self.write("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)", context: context)

            case "/download":
                let size = Int(query.replacingOccurrences(of: "size=", with: "")) ?? 0
                self.write("HTTP/1.1 200 OK\r\nContent-Length: \(size)\r\n\r\n", context: context)
                let data = TestOrigin.pattern(size: size)
                var offset = 0
                while offset < data.count {
                    let end = min(offset + 64 * 1024, data.count)
                    self.write(data.subdata(in: offset..<end), context: context)
                    offset = end
                }

            case "/chunked":
                let chunks = (0..<5).map { Self.chunk("chunk-\($0)\n") }
                self.write(
                    pieces: ["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n"] + chunks
                        + ["0\r\nX-Sum: five\r\n\r\n"],
                    every: .milliseconds(10),
                    context: context
                )

            case "/sse":
                // Two events far enough apart to tell streaming from
                // buffering.
                self.write(
                    pieces: [
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
                            + Self.chunk("data: first\n\n"),
                        Self.chunk("data: second\n\n") + "0\r\n\r\n",
                    ],
                    every: .milliseconds(1500),
                    context: context
                )

            case "/status/204":
                self.write("HTTP/1.1 204 No Content\r\nX-Origin: test\r\n\r\n", context: context)

            case "/status/304":
                self.write("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 22\r\n\r\n", context: context)

            case "/odd-coding":
                // Chunked, with a list of transfer codings spelled as given.
                let value = query.removingPercentEncoding ?? query
                self.write(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: \(value)\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    context: context
                )

            case "/binary":
                // A value that is not UTF-8, once in a header and once in
                // the body.
                let body = Data("body ".utf8) + TestOrigin.binaryValue + Data("\n".utf8)
                var response = Data("HTTP/1.1 200 OK\r\nX-Binary: before ".utf8)
                response.append(TestOrigin.binaryValue)
                response.append(Data(" after\r\nContent-Length: \(body.count)\r\n\r\n".utf8))
                response.append(body)
                self.write(response, context: context)

            case "/raw":
                // Answers with exactly the bytes given, percent-encoded, in
                // the query.
                self.write(TestOrigin.percentDecoded(query), context: context)

            case "/raw-then-deaf":
                // As `/raw`, and then nothing more is read for a while:
                // not another request, and not the message with which the
                // other side ends a TLS connection. A server that is busy
                // is like that for a moment, and until it answers, the
                // other side's connection is closing but not yet closed.
                self.write(TestOrigin.percentDecoded(query), context: context)
                let channel = context.channel
                try? channel.syncOptions?.setOption(.autoRead, value: false)
                context.eventLoop.assumeIsolated().scheduleTask(in: .milliseconds(700)) {
                    try? channel.syncOptions?.setOption(.autoRead, value: true)
                }

            case "/odd-status":
                // A status line with the code spelled as given.
                let value = query.removingPercentEncoding ?? query
                self.write("HTTP/1.1 \(value) Odd\r\nContent-Length: 5\r\n\r\nhello", context: context)

            case "/odd-length":
                // Five bytes of body, with a length spelled as given.
                let value = query.removingPercentEncoding ?? query
                self.write("HTTP/1.1 200 OK\r\nContent-Length: \(value)\r\n\r\nhello", context: context)

            case "/until-close":
                if query == "cut" {
                    // Nothing but the end of the connection says where this
                    // body ends, and the connection ends too early.
                    self.write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nonly the first half of", context: context)
                    self.cut(context: context)
                    return
                }
                self.write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody that ends with the connection\n", context: context)
                context.close(promise: nil)

            case "/echo":
                // Gives the credential back: once in a header, once in a
                // body with a fixed length.
                let body = "{\"authorization\": \"\(authorization)\"}\n"
                self.write(
                    "HTTP/1.1 200 OK\r\nX-Echo: \(authorization)\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)",
                    context: context
                )

            case "/echo-everywhere":
                // Gives the credential back in an interim response, in a
                // header, in the body and in a trailer.
                self.write(
                    pieces: [
                        "HTTP/1.1 103 Early Hints\r\nX-Early: \(authorization)\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nX-Echo: \(authorization)\r\nTransfer-Encoding: chunked\r\n"
                            + "Trailer: X-Late\r\n\r\n" + Self.chunk("body \(authorization)\n"),
                        "0\r\nX-Late: \(authorization)\r\n\r\n",
                    ],
                    every: .milliseconds(20),
                    context: context
                )

            case "/echo-until-close":
                // Gives the credential back in a body that ends with the
                // connection.
                self.write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody \(authorization)\n", context: context)
                context.close(promise: nil)

            case "/echo-split":
                // Gives the credential back cut in two, each half in a chunk
                // and a flush of its own.
                let cut = authorization.index(authorization.startIndex, offsetBy: authorization.count / 2)
                self.write(
                    pieces: [
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                            + Self.chunk("before \(authorization[..<cut])"),
                        Self.chunk("\(authorization[cut...]) after\n") + "0\r\n\r\n",
                    ],
                    every: .milliseconds(150),
                    context: context
                )

            case "/echo-gzip":
                // Claims a compressed body. The proxy cannot search it.
                let body = "\u{1f}\u{8b} \(authorization)"
                self.write(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)",
                    context: context
                )

            case "/ws":
                guard !request.values(of: "upgrade").isEmpty else {
                    self.write("HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\n\r\n", context: context)
                    return
                }
                // Agrees and, in the same flush, already speaks the new
                // protocol. From here on the connection echoes raw bytes.
                self.write(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        + "X-Seen: \(authorization)\r\n\r\nwelcome\n",
                    context: context
                )
                let pipeline = context.pipeline.syncOperations
                try? pipeline.addHandler(RawEcho(), position: .after(self.decoder))
                pipeline.removeHandler(self.decoder, promise: nil)
                pipeline.removeHandler(self, promise: nil)

            case "/unsolicited-101":
                // Switches protocols although nobody asked.
                self.write(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nsurprise",
                    context: context
                )

            case "/stall":
                // Takes the request and never answers.
                break

            case "/cut":
                // Promises more than it sends, then hangs up.
                self.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial", context: context)
                context.close(promise: nil)

            case "/cut-chunked":
                self.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + Self.chunk("partial"), context: context)
                context.close(promise: nil)

            case "/early-hints":
                let body = "after the hints\n"
                self.write(
                    pieces: [
                        "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)",
                    ],
                    every: .milliseconds(20),
                    context: context
                )

            default:
                self.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", context: context)
            }
        }
    }
}

/// What a test origin turns into after a protocol upgrade: it sends back
/// what it receives, and hangs up after a piece that says "bye".
/// Sits between the socket and the TLS handler. A close from here does not
/// pass through TLS, so no closing message is sent.
private final class Guillotine: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer

    private var context: ChannelHandlerContext?

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.context = nil
    }

    func cut() {
        self.context?.close(promise: nil)
    }
}

private final class RawEcho: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var input = self.unwrapInboundIn(data)
        let text = input.readString(length: input.readableBytes) ?? ""
        var reply = context.channel.allocator.buffer(capacity: text.utf8.count + 8)
        reply.writeString("echo: " + text)
        let written = context.writeAndFlush(self.wrapOutboundOut(reply))
        if text.contains("bye") {
            written.assumeIsolated().whenComplete { _ in context.close(promise: nil) }
        }
    }
}

/// A listener that accepts connections and then says nothing, like a host
/// that has stopped responding.
final class SilentServer {
    let port: Int
    private let channel: Channel

    init(group: EventLoopGroup) throws {
        self.channel = try ServerBootstrap(group: group)
            .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(.autoRead, value: false)
            .bind(host: "127.0.0.1", port: 0)
            .wait()
        self.port = self.channel.localAddress?.port ?? 0
    }

    func stop() {
        try? self.channel.close().wait()
    }
}

/// A server that is not HTTP: it reads until the client stops sending, then
/// sends everything back behind a greeting and hangs up. Only a relay that
/// passes on the end of one direction while keeping the other open gets an
/// answer out of it.
final class EchoAfterEndServer {
    let port: Int
    private let channel: Channel

    init(group: EventLoopGroup) throws {
        self.channel = try ServerBootstrap(group: group)
            .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(.allowRemoteHalfClosure, value: true)
            .childChannelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(Handler())
                }
            }
            .bind(host: "127.0.0.1", port: 0)
            .wait()
        self.port = self.channel.localAddress?.port ?? 0
    }

    func stop() {
        try? self.channel.close().wait()
    }

    private final class Handler: ChannelInboundHandler {
        typealias InboundIn = ByteBuffer
        typealias OutboundOut = ByteBuffer

        private var received = ByteBuffer()

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            var buffer = self.unwrapInboundIn(data)
            self.received.writeBuffer(&buffer)
        }

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            guard case .some(.inputClosed) = event as? ChannelEvent else { return }
            var reply = context.channel.allocator.buffer(capacity: self.received.readableBytes + 16)
            reply.writeString("you said: ")
            reply.writeBuffer(&self.received)
            context.writeAndFlush(self.wrapOutboundOut(reply)).assumeIsolated().whenComplete { _ in
                context.close(promise: nil)
            }
        }
    }
}
