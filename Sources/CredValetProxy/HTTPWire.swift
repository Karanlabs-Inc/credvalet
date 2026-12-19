import NIOCore
import NIOHTTP1

/// How the body of a message the proxy writes is delimited.
enum BodyFraming: Equatable {
    /// No body bytes follow the head.
    case none
    /// Body bytes are written as they come: the head carries a
    /// `Content-Length`, or the body ends when the connection closes.
    case identity
    /// Body bytes are written as chunks, closed by the last-chunk and trailers.
    case chunked
}

/// A response on its way to the client.
///
/// The framing is stated by whoever writes the head. The encoder never
/// derives it from the headers, because the same headers mean different
/// things depending on the request (a `HEAD` response has no body whatever
/// its headers say).
enum ClientResponsePart {
    case head(HTTPResponseHead, framing: BodyFraming)
    case body(ByteBuffer)
    case end(HTTPHeaders?)
}

/// Holds a body to the length that was announced for it.
///
/// The parsers in front of the proxy delimit bodies by the same header the
/// proxy passes on, so the two counts agree. This makes sure of it where the
/// bytes are relayed: a body that came out longer or shorter than its
/// `Content-Length` would leave the peer reading the rest, or the next
/// message, as something it is not.
struct BodyMeter {
    /// Nil if no length was announced: then there is nothing to hold the
    /// body to, and its end is marked some other way.
    private let announced: Int?
    private var relayed = 0

    init(announced: Int?) {
        self.announced = announced
    }

    /// Counts `count` more bytes. False if the body is now longer than
    /// announced: the bytes must not be relayed.
    mutating func take(_ count: Int) -> Bool {
        guard let announced = self.announced else { return true }
        guard count >= 0, count <= announced - self.relayed else { return false }
        self.relayed += count
        return true
    }

    /// Whether the body may end here.
    var isComplete: Bool {
        guard let announced = self.announced else { return true }
        return self.relayed == announced
    }
}

/// Syntax checks and header helpers shared by both directions.
enum HTTPSyntax {
    /// What a client is told when the request parser gave up on its request.
    static let unreadableRequest = "credvalet proxy: the request is not well-formed HTTP"

    /// RFC 9110 `token`: what a method or a header name may be.
    static func isToken(_ text: String) -> Bool {
        guard !text.isEmpty else { return false }
        return text.utf8.allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"),
                UInt8(ascii: "0")...UInt8(ascii: "9"):
                return true
            case UInt8(ascii: "!"), UInt8(ascii: "#"), UInt8(ascii: "$"), UInt8(ascii: "%"), UInt8(ascii: "&"),
                UInt8(ascii: "'"), UInt8(ascii: "*"), UInt8(ascii: "+"), UInt8(ascii: "-"), UInt8(ascii: "."),
                UInt8(ascii: "^"), UInt8(ascii: "_"), UInt8(ascii: "`"), UInt8(ascii: "|"), UInt8(ascii: "~"):
                return true
            default:
                return false
            }
        }
    }

    /// A header value that cannot break out of its line: no control
    /// characters other than a tab.
    static func isFieldValue(_ text: String) -> Bool {
        text.utf8.allSatisfy { ($0 >= 0x20 && $0 != 0x7F) || $0 == 0x09 }
    }

    /// A request target that cannot break out of the request line.
    static func isRequestTarget(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.allSatisfy { $0 > 0x20 && $0 != 0x7F }
    }

    /// The members of a comma-separated header value, without the spaces
    /// and tabs around them. An empty element stands for an empty member
    /// such as a trailing comma.
    ///
    /// The value is cut and trimmed byte by byte, as HTTP parsers do it.
    /// Working on characters would differ from them: a comma followed by a
    /// combining mark is one character and not a comma, and Unicode has more
    /// kinds of white space than HTTP.
    static func listMembers(_ value: String) -> [String] {
        value.utf8.split(separator: UInt8(ascii: ","), omittingEmptySubsequences: false).map { member in
            var bytes = member
            while let first = bytes.first, first == 0x20 || first == 0x09 { bytes = bytes.dropFirst() }
            while let last = bytes.last, last == 0x20 || last == 0x09 { bytes = bytes.dropLast() }
            return String(decoding: bytes, as: UTF8.self)
        }
    }

    /// The transfer codings of a message in the order they were applied,
    /// across all `Transfer-Encoding` lines, with A to Z lowercased.
    static func transferCodings(_ headers: HTTPHeaders) -> [String] {
        headers["transfer-encoding"].flatMap { self.listMembers($0).map { $0.asciiLowercased() } }
    }

    /// The value of `Content-Length`: nil if absent, `.failure` if it is not
    /// one plain decimal number (repeated lines must agree).
    static func contentLength(_ headers: HTTPHeaders) -> Result<Int, MalformedHeader>? {
        let lines = headers["content-length"]
        guard !lines.isEmpty else { return nil }
        var result: Int?
        for line in lines {
            let digits = line.trimmingASCIIWhitespace()
            guard (1...18).contains(digits.utf8.count),
                digits.utf8.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
                let value = Int(digits)
            else { return .failure(MalformedHeader()) }
            if let result, result != value { return .failure(MalformedHeader()) }
            result = value
        }
        return result.map { .success($0) }
    }

    struct MalformedHeader: Error {}

    /// Whether a comma-separated header (such as `Connection`) lists `token`,
    /// which is given in lowercase.
    static func listContains(_ headers: HTTPHeaders, name: String, token: String) -> Bool {
        headers[name].contains { line in
            self.listMembers(line).contains { $0.asciiLowercased() == token }
        }
    }
}

extension StringProtocol {
    /// The text with A to Z lowercased and everything else as it is.
    ///
    /// `lowercased()` follows Unicode, and Unicode maps a few characters
    /// outside ASCII to ASCII letters: the Kelvin sign becomes `k`. A header
    /// compared after `lowercased()` could therefore read `chunked` here
    /// while its bytes say something else to every HTTP parser. Names and
    /// values of the protocol are compared with this function only.
    func asciiLowercased() -> String {
        String(decoding: self.utf8.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 }, as: UTF8.self)
    }

    /// The text without the spaces and tabs around it. Other white space,
    /// which HTTP does not know, stays.
    func trimmingASCIIWhitespace() -> String {
        var bytes = Substring(self).utf8
        while let first = bytes.first, first == 0x20 || first == 0x09 { bytes = bytes.dropFirst() }
        while let last = bytes.last, last == 0x20 || last == 0x09 { bytes = bytes.dropLast() }
        return String(decoding: bytes, as: UTF8.self)
    }
}

extension ByteBuffer {
    /// Writes header lines followed by the empty line that ends a head.
    ///
    /// Values are written with line breaks and NUL replaced by spaces and
    /// names that are not tokens are skipped, so that whatever is passed in,
    /// the output is one well-formed header block.
    fileprivate mutating func writeHeaderBlock(_ headers: HTTPHeaders) {
        for (name, value) in headers where HTTPSyntax.isToken(name) {
            self.writeString(name)
            self.writeStaticString(": ")
            self.writeSingleLine(value)
            self.writeStaticString("\r\n")
        }
        self.writeStaticString("\r\n")
    }

    fileprivate mutating func writeSingleLine(_ text: String) {
        if text.utf8.contains(where: { $0 == 0x0D || $0 == 0x0A || $0 == 0x00 }) {
            self.writeBytes(text.utf8.map { $0 == 0x0D || $0 == 0x0A || $0 == 0x00 ? 0x20 : $0 })
        } else {
            self.writeString(text)
        }
    }
}

/// Writes body bytes and the end of a message according to a framing.
private struct BodyWriter {
    var framing: BodyFraming = .none

    func write(
        _ body: ByteBuffer,
        context: ChannelHandlerContext,
        promise: EventLoopPromise<Void>?
    ) {
        switch self.framing {
        case .none:
            // A body where none is allowed would corrupt the stream for the
            // next message. Dropping it is the only safe thing to do. The
            // empty write keeps the promise in order with earlier writes.
            context.write(NIOAny(context.channel.allocator.buffer(capacity: 0)), promise: promise)
        case .identity:
            context.write(NIOAny(body), promise: promise)
        case .chunked:
            // An empty chunk would read as the end of the body.
            guard body.readableBytes > 0 else {
                context.write(NIOAny(body), promise: promise)
                return
            }
            var prefix = context.channel.allocator.buffer(capacity: 20)
            prefix.writeString(String(body.readableBytes, radix: 16))
            prefix.writeStaticString("\r\n")
            context.write(NIOAny(prefix), promise: nil)
            context.write(NIOAny(body), promise: nil)
            var suffix = context.channel.allocator.buffer(capacity: 2)
            suffix.writeStaticString("\r\n")
            context.write(NIOAny(suffix), promise: promise)
        }
    }

    func writeEnd(
        trailers: HTTPHeaders?,
        context: ChannelHandlerContext,
        promise: EventLoopPromise<Void>?
    ) {
        guard self.framing == .chunked else {
            // Keep the promise in order with the writes before it.
            context.write(NIOAny(context.channel.allocator.buffer(capacity: 0)), promise: promise)
            return
        }
        var buffer = context.channel.allocator.buffer(capacity: 64)
        buffer.writeStaticString("0\r\n")
        buffer.writeHeaderBlock(trailers ?? HTTPHeaders())
        context.write(NIOAny(buffer), promise: promise)
    }
}

/// Serializes responses for the client.
final class ClientResponseEncoder: ChannelOutboundHandler, RemovableChannelHandler {
    typealias OutboundIn = ClientResponsePart
    typealias OutboundOut = ByteBuffer

    private var body = BodyWriter()

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        switch self.unwrapOutboundIn(data) {
        case .head(let head, let framing):
            self.body.framing = framing
            var buffer = context.channel.allocator.buffer(capacity: 512)
            buffer.writeString("HTTP/\(head.version.major).\(head.version.minor) \(head.status.code) ")
            // The response parser keeps the code and forgets the origin's
            // phrase. For the one common code it has no phrase of its own
            // for, supply it; any other unknown code goes out without one.
            let phrase = head.status.reasonPhrase
            buffer.writeSingleLine(phrase.isEmpty && head.status.code == 103 ? "Early Hints" : phrase)
            buffer.writeStaticString("\r\n")
            buffer.writeHeaderBlock(head.headers)
            context.write(self.wrapOutboundOut(buffer), promise: promise)
        case .body(let buffer):
            self.body.write(buffer, context: context, promise: promise)
        case .end(let trailers):
            self.body.writeEnd(trailers: trailers, context: context, promise: promise)
            self.body.framing = .none
        }
    }
}

/// Serializes requests for the origin.
///
/// It sits in front of NIO's response decoder, which has to see the typed
/// request parts to know which responses have no body. The framing is read
/// from the head, whose framing headers the exchange handler has already
/// reduced to at most one of `Transfer-Encoding: chunked` and
/// `Content-Length`.
final class OriginRequestEncoder: ChannelOutboundHandler, RemovableChannelHandler {
    typealias OutboundIn = HTTPClientRequestPart
    typealias OutboundOut = ByteBuffer

    private var body = BodyWriter()

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        switch self.unwrapOutboundIn(data) {
        case .head(let head):
            if head.headers.contains(name: "transfer-encoding") {
                self.body.framing = .chunked
            } else if head.headers.contains(name: "content-length") {
                self.body.framing = .identity
            } else {
                self.body.framing = .none
            }
            var buffer = context.channel.allocator.buffer(capacity: 512)
            buffer.writeString(head.method.rawValue)
            buffer.writeStaticString(" ")
            buffer.writeString(head.uri)
            buffer.writeString(" HTTP/\(head.version.major).\(head.version.minor)\r\n")
            buffer.writeHeaderBlock(head.headers)
            context.write(self.wrapOutboundOut(buffer), promise: promise)
        case .body(.byteBuffer(let buffer)):
            self.body.write(buffer, context: context, promise: promise)
        case .body(.fileRegion):
            // The proxy never writes file regions.
            promise?.fail(ChannelError.operationUnsupported)
        case .end(let trailers):
            self.body.writeEnd(trailers: trailers, context: context, promise: promise)
            self.body.framing = .none
        }
    }
}
