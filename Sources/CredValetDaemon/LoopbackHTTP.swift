import Darwin
import Foundation
import zlib
import CredValetCore

/// Sends one HTTP/1.1 request over a connection that is already made, and
/// reads the answer.
///
/// `http` sends its requests with URLSession, except the ones to a
/// plain-http host on this machine. URLSession looks up `localhost`
/// itself and tries the IPv6 address first, and it writes the request as
/// soon as it has a connection. For this destination the daemon has to
/// choose the address, and to look at who took the connection before the
/// secret goes over it (see `LocalListener`). So it makes the connection
/// itself and speaks HTTP over it here: one request, one answer, then the
/// connection is closed.
///
/// Only plain http ever comes this way, and only to this machine.
enum LoopbackHTTP {
    /// The longest head of an answer that is read.
    static let maximumHeadSize = 256 * 1024

    /// - Parameter host: the `Host` header: the name the client wrote, not
    ///   the address the connection went to.
    /// - Parameter limit: the most body bytes that are returned.
    static func exchange(
        _ request: URLRequest, host: String, over descriptor: Int32, timeout: TimeInterval, limit: Int
    ) throws -> HTTPBroker.Collector.Outcome {
        let deadline = Date().addingTimeInterval(timeout)
        let method = (request.httpMethod ?? "GET").uppercased()
        try write(try serialize(request, method: method, host: host), to: descriptor, deadline: deadline)
        var reader = Reader(descriptor: descriptor, deadline: deadline)

        var head = try readHead(&reader)
        // An interim answer is not the answer.
        while (100..<200).contains(head.status), head.status != 101 { head = try readHead(&reader) }

        var body = Data()
        var truncated = false
        let coding = head.values("transfer-encoding").flatMap { $0.lowercased().split(separator: ",") }
            .map { $0.trimmingCharacters(in: .whitespaces) }
        if method == "HEAD" || head.status == 204 || head.status == 304 || head.status == 101 {
            // No body, whatever the headers say.
        } else if coding.last == "chunked" {
            (body, truncated) = try readChunked(&reader, limit: limit)
        } else if !coding.isEmpty {
            (body, truncated) = try reader.readToEnd(limit: limit)
        } else if let lengths = Optional(head.values("content-length")), !lengths.isEmpty {
            // Two lengths that disagree are two readings of where the
            // answer ends.
            let numbers = Set(lengths.flatMap { $0.split(separator: ",") }.map { $0.trimmingCharacters(in: .whitespaces) })
            guard numbers.count == 1, let text = numbers.first, text.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let length = Int(text) else {
                throw CredValetError.failed("the answer has a length that cannot be read")
            }
            (body, truncated) = try reader.read(exactly: length, limit: limit)
        } else {
            (body, truncated) = try reader.readToEnd(limit: limit)
        }

        // The one coding that was asked for is undone here, so that what
        // is searched for the credential is the readable form. The header
        // stays, as it does with URLSession, and the caller does not take
        // its word for anything.
        let contentCodings = head.values("content-encoding").flatMap { $0.lowercased().split(separator: ",") }
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && $0 != "identity" }
        if contentCodings == ["gzip"] || contentCodings == ["x-gzip"], !body.isEmpty,
           let unpacked = gunzip(body, limit: limit, cut: truncated) {
            body = unpacked.data
            truncated = truncated || unpacked.truncated
        }
        // The body is returned put together, so how it was cut up on the
        // way is nothing the caller can use.
        let fields = head.fields.filter { $0.0.lowercased() != "transfer-encoding" }
        return HTTPBroker.Collector.Outcome(status: head.status, headers: fields, body: body, truncated: truncated)
    }

    // MARK: The request

    /// The request as bytes. Everything in it has been checked by the time
    /// it gets here. It is checked again, because a line break in the
    /// wrong place is a second request.
    static func serialize(_ request: URLRequest, method: String, host: String) throws -> Data {
        guard let url = request.url, let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw CredValetError.invalid("not a valid URL")
        }
        var target = components.percentEncodedPath.isEmpty ? "/" : components.percentEncodedPath
        if let query = components.percentEncodedQuery { target += "?" + query }
        guard AuthRecipe.isToken(method), target.hasPrefix("/"),
              target.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }),
              !host.isEmpty, host.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }) else {
            throw CredValetError.invalid("not a valid URL")
        }

        var lines = ["\(method) \(target) HTTP/1.1", "Host: \(host)"]
        // The framing of the request is this code's to say.
        let own: Set<String> = ["host", "content-length", "transfer-encoding", "connection"]
        let fields = (request.allHTTPHeaderFields ?? [:]).sorted { $0.key.lowercased() < $1.key.lowercased() }
        for (name, value) in fields where !own.contains(name.lowercased()) {
            guard AuthRecipe.isToken(name),
                  value.unicodeScalars.allSatisfy({ ($0.value >= 0x20 && $0.value != 0x7f) || $0 == "\t" }) else {
                throw CredValetError.invalid("the header '\(Printable.clean(name, limit: 100))' cannot be sent")
            }
            lines.append("\(name): \(value)")
        }
        let named = Set(fields.map { $0.key.lowercased() })
        // What URLSession adds, so a request reads the same to a server
        // whichever way it was sent.
        if !named.contains("accept") { lines.append("Accept: */*") }
        let body = request.httpBody
        if let body {
            if method == "POST", !body.isEmpty, !named.contains("content-type") {
                lines.append("Content-Type: application/x-www-form-urlencoded")
            }
            lines.append("Content-Length: \(body.count)")
        } else if ["POST", "PUT", "PATCH"].contains(method) {
            lines.append("Content-Length: 0")
        }
        lines.append("Connection: close")
        var data = Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        if let body { data.append(body) }
        return data
    }

    private static func write(_ data: Data, to descriptor: Int32, deadline: Date) throws {
        var sent = 0
        try data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            while sent < buffer.count {
                let count = Darwin.write(descriptor, buffer.baseAddress! + sent, buffer.count - sent)
                if count > 0 {
                    sent += count
                } else if count < 0, errno == EAGAIN || errno == EINTR {
                    guard LocalListener.waitUntil(
                        descriptor, events: Int16(POLLOUT), timeout: deadline.timeIntervalSinceNow) else {
                        throw CredValetError.failed("timed out")
                    }
                } else {
                    throw CredValetError.failed("the connection was closed")
                }
            }
        }
    }

    // MARK: The answer

    struct Head {
        var status: Int
        var fields: [(String, String)]

        func values(_ name: String) -> [String] {
            fields.filter { $0.0.lowercased() == name }.map(\.1)
        }
    }

    /// Reads from the connection into a buffer, up to a deadline.
    struct Reader {
        let descriptor: Int32
        let deadline: Date
        var buffer = Data()
        var ended = false

        /// Reads more. False once the other side has closed.
        mutating func fill() throws -> Bool {
            guard !ended else { return false }
            var chunk = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                let count = Darwin.read(descriptor, &chunk, chunk.count)
                if count > 0 {
                    buffer.append(contentsOf: chunk[0..<count])
                    return true
                }
                if count == 0 {
                    ended = true
                    return false
                }
                guard errno == EAGAIN || errno == EINTR else {
                    throw CredValetError.failed("the connection broke")
                }
                guard LocalListener.waitUntil(
                    descriptor, events: Int16(POLLIN), timeout: deadline.timeIntervalSinceNow) else {
                    throw CredValetError.failed("timed out")
                }
            }
        }

        /// Takes the next line, without its end. Nil if the connection
        /// ended first.
        mutating func line(limit: Int) throws -> String? {
            while true {
                if let end = buffer.firstIndex(of: 0x0a) {
                    var line = buffer[buffer.startIndex..<end]
                    if line.last == 0x0d { line = line.dropLast() }
                    buffer = Data(buffer[buffer.index(after: end)...])
                    return String(decoding: line, as: UTF8.self)
                }
                guard buffer.count <= limit else {
                    throw CredValetError.failed("the answer is not HTTP, or its headers are too long")
                }
                guard try fill() else { return nil }
            }
        }

        mutating func read(exactly length: Int, limit: Int) throws -> (Data, Bool) {
            let wanted = min(length, limit)
            while buffer.count < wanted {
                guard try fill() else {
                    throw CredValetError.failed("the connection closed before the whole answer had arrived")
                }
            }
            let data = Data(buffer.prefix(wanted))
            buffer = Data(buffer.dropFirst(wanted))
            return (data, length > limit)
        }

        mutating func readToEnd(limit: Int) throws -> (Data, Bool) {
            while buffer.count <= limit {
                guard try fill() else { break }
            }
            let truncated = buffer.count > limit
            let data = Data(buffer.prefix(limit))
            buffer = Data()
            return (data, truncated)
        }
    }

    private static func readHead(_ reader: inout Reader) throws -> Head {
        guard let statusLine = try reader.line(limit: maximumHeadSize) else {
            throw CredValetError.failed("the connection was closed without an answer")
        }
        // `HTTP/1.1 200 OK`
        let words = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard words.count >= 2, words[0].hasPrefix("HTTP/1."), words[1].count == 3,
              words[1].allSatisfy({ $0.isASCII && $0.isNumber }), let status = Int(words[1]), status >= 100 else {
            throw CredValetError.failed("the answer is not HTTP")
        }
        var fields: [(String, String)] = []
        var size = statusLine.utf8.count
        while true {
            guard let line = try reader.line(limit: maximumHeadSize) else {
                throw CredValetError.failed("the connection closed before the whole answer had arrived")
            }
            if line.isEmpty { break }
            size += line.utf8.count
            guard size <= maximumHeadSize else {
                throw CredValetError.failed("the answer's headers are too long")
            }
            if line.first == " " || line.first == "\t" {
                // A value that goes on in the next line.
                guard !fields.isEmpty else { throw CredValetError.failed("the answer is not HTTP") }
                fields[fields.count - 1].1 += " " + line.trimmingCharacters(in: .whitespaces)
                continue
            }
            guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else {
                throw CredValetError.failed("the answer is not HTTP")
            }
            let name = String(line[..<colon])
            guard AuthRecipe.isToken(name) else { throw CredValetError.failed("the answer is not HTTP") }
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            // A header sent twice is one header with both values.
            if let index = fields.firstIndex(where: { $0.0.lowercased() == name.lowercased() }) {
                fields[index].1 += ", " + value
            } else {
                fields.append((name, value))
            }
        }
        return Head(status: status, fields: fields)
    }

    private static func readChunked(_ reader: inout Reader, limit: Int) throws -> (Data, Bool) {
        var body = Data()
        while true {
            guard let line = try reader.line(limit: 4096) else {
                throw CredValetError.failed("the connection closed before the whole answer had arrived")
            }
            // `1a2b`, or `1a2b;name=value`.
            let digits = line.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces)
            guard !digits.isEmpty, digits.count <= 15, let size = Int(digits, radix: 16), size >= 0 else {
                throw CredValetError.failed("the answer is not HTTP")
            }
            if size == 0 {
                // Trailers, up to the empty line. They are not passed on.
                while let trailer = try reader.line(limit: maximumHeadSize), !trailer.isEmpty {}
                return (body, false)
            }
            let room = limit - body.count
            let (chunk, cut) = try reader.read(exactly: size, limit: max(room, 0))
            body.append(chunk)
            if cut { return (body, true) }
            guard let end = try reader.line(limit: 16), end.isEmpty else {
                throw CredValetError.failed("the answer is not HTTP")
            }
        }
    }

    /// Unpacks gzip data, up to `limit` bytes of it. Nil if the data is
    /// not gzip, or not whole: the caller then has what it had, which
    /// still looks packed and is treated as such.
    ///
    /// - Parameter cut: the data is the beginning of a longer body. What
    ///   can be unpacked of it is returned as cut too.
    static func gunzip(_ data: Data, limit: Int, cut: Bool = false) -> (data: Data, truncated: Bool)? {
        var stream = z_stream()
        // 16 makes zlib read the gzip wrapper.
        guard inflateInit2_(&stream, 16 + MAX_WBITS, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            return nil
        }
        defer { inflateEnd(&stream) }
        var output = Data()
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        let result: (data: Data, truncated: Bool)? = data.withUnsafeBytes { (input: UnsafeRawBufferPointer) in
            stream.next_in = UnsafeMutablePointer(mutating: input.bindMemory(to: UInt8.self).baseAddress)
            stream.avail_in = UInt32(input.count)
            while true {
                let status: Int32 = chunk.withUnsafeMutableBufferPointer { buffer in
                    stream.next_out = buffer.baseAddress
                    stream.avail_out = UInt32(buffer.count)
                    return inflate(&stream, Z_NO_FLUSH)
                }
                guard status == Z_OK || status == Z_STREAM_END else { return nil }
                output.append(contentsOf: chunk[0..<(chunk.count - Int(stream.avail_out))])
                if output.count > limit { return (Data(output.prefix(limit)), true) }
                if status == Z_STREAM_END {
                    // Anything behind the end of the data is not part of
                    // it, and is not what was asked for.
                    return stream.avail_in == 0 ? (output, false) : nil
                }
                // No progress and no end: the data stops short.
                if stream.avail_in == 0, stream.avail_out != 0 { return cut ? (output, true) : nil }
            }
        }
        return result
    }
}
