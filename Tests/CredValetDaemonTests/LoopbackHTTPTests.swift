import XCTest
import CredValetCore
@testable import CredValetDaemon

/// The HTTP the daemon speaks itself, over a connection it has checked:
/// one request out, one answer back.
final class LoopbackHTTPTests: XCTestCase {
    /// Sends `request` to a peer that reads it and answers with `answer`,
    /// then closes. Returns what came back and what the peer was sent.
    private func exchange(
        _ request: URLRequest, host: String = "localhost:3000", answer: Data, timeout: TimeInterval = 5,
        limit: Int = 1 << 20, closing: Bool = true
    ) throws -> (outcome: HTTPBroker.Collector.Outcome, sent: String) {
        var pair: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair), 0)
        let (near, far) = (pair[0], pair[1])
        _ = fcntl(near, F_SETFL, fcntl(near, F_GETFL) | O_NONBLOCK)
        defer { close(near) }

        let sent = Mailbox<String>()
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            var data = Data()
            var buffer = [UInt8](repeating: 0, count: 65536)
            let separator = Data("\r\n\r\n".utf8)
            while data.range(of: separator) == nil {
                let count = read(far, &buffer, buffer.count)
                if count <= 0 { break }
                data.append(contentsOf: buffer[0..<count])
            }
            // The body, if one was announced.
            let text = String(decoding: data, as: UTF8.self)
            if let range = text.range(of: "Content-Length: "), let length = Int(text[range.upperBound...].prefix { $0.isNumber }),
               let head = data.range(of: separator) {
                while data.count - head.upperBound < length {
                    let count = read(far, &buffer, buffer.count)
                    if count <= 0 { break }
                    data.append(contentsOf: buffer[0..<count])
                }
            }
            sent.put(String(decoding: data, as: UTF8.self))
            try? Wire.writeAll(answer, to: far)
            if closing { close(far) } else { done.wait(); close(far) }
        }
        defer { done.signal() }
        let outcome = try LoopbackHTTP.exchange(request, host: host, over: near, timeout: timeout, limit: limit)
        return (outcome, sent.take(timeout: 2) ?? "")
    }

    private func request(_ method: String = "GET", _ url: String = "http://localhost:3000/v1/x?a=b", body: Data? = nil) -> URLRequest {
        var request = URLRequest(url: URL(string: url)!)
        request.httpMethod = method
        request.httpBody = body
        request.setValue("Bearer made-up-token", forHTTPHeaderField: "Authorization")
        return request
    }

    private func answer(_ head: String, _ body: String = "") -> Data {
        Data((head.replacingOccurrences(of: "\n", with: "\r\n") + "\r\n\r\n" + body).utf8)
    }

    private func assertFailed(
        _ expected: String, file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            let failure = CredValetError.wrap(error)
            XCTAssertEqual(failure.code, .failed, failure.message, file: file, line: line)
            XCTAssertTrue(failure.message.contains(expected), failure.message, file: file, line: line)
        }
    }

    // MARK: What is sent

    func testTheRequestIsOneWellFormedRequest() throws {
        let result = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nContent-Length: 2", "ok"))
        XCTAssertEqual(
            result.sent,
            "GET /v1/x?a=b HTTP/1.1\r\nHost: localhost:3000\r\nAuthorization: Bearer made-up-token\r\nAccept: */*\r\n"
                + "Connection: close\r\n\r\n")
        XCTAssertEqual(result.outcome.status, 200)
        XCTAssertEqual(result.outcome.body, Data("ok".utf8))
        XCTAssertFalse(result.outcome.truncated)
    }

    func testABodyIsSentWithItsLength() throws {
        var post = request("POST", body: Data("a=b&c=d".utf8))
        var result = try exchange(post, answer: answer("HTTP/1.1 201 Created\nContent-Length: 0"))
        XCTAssertTrue(result.sent.hasSuffix("\r\n\r\na=b&c=d"), result.sent)
        XCTAssertTrue(result.sent.contains("\r\nContent-Length: 7\r\n"), result.sent)
        // What URLSession says of a body it is not told the type of.
        XCTAssertTrue(result.sent.contains("\r\nContent-Type: application/x-www-form-urlencoded\r\n"), result.sent)
        XCTAssertEqual(result.outcome.status, 201)

        post.setValue("application/json", forHTTPHeaderField: "Content-Type")
        post.setValue("text/plain", forHTTPHeaderField: "Accept")
        result = try exchange(post, answer: answer("HTTP/1.1 200 OK\nContent-Length: 0"))
        XCTAssertTrue(result.sent.contains("\r\nContent-Type: application/json\r\n"), result.sent)
        XCTAssertFalse(result.sent.contains("x-www-form-urlencoded"), result.sent)
        XCTAssertFalse(result.sent.contains("*/*"), result.sent)

        // A request that usually has a body says that it has none.
        result = try exchange(request("PUT"), answer: answer("HTTP/1.1 200 OK\nContent-Length: 0"))
        XCTAssertTrue(result.sent.contains("\r\nContent-Length: 0\r\n"), result.sent)
    }

    func testWhatCouldBeASecondRequestIsNotSent() throws {
        XCTAssertThrowsError(try LoopbackHTTP.serialize(request(), method: "GET /x HTTP/1.1\r\nX: y", host: "localhost"))
        XCTAssertThrowsError(try LoopbackHTTP.serialize(request(), method: "GET", host: "localhost\r\nX-Injected: 1"))
        XCTAssertThrowsError(try LoopbackHTTP.serialize(request(), method: "GET", host: ""))
        // The framing is not the caller's to set.
        var odd = request()
        odd.setValue("chunked", forHTTPHeaderField: "Transfer-Encoding")
        odd.setValue("99", forHTTPHeaderField: "Content-Length")
        odd.setValue("evil.example", forHTTPHeaderField: "Host")
        odd.setValue("keep-alive", forHTTPHeaderField: "Connection")
        let text = String(decoding: try LoopbackHTTP.serialize(odd, method: "GET", host: "localhost"), as: UTF8.self)
        XCTAssertFalse(text.lowercased().contains("transfer-encoding"), text)
        XCTAssertFalse(text.contains("99"), text)
        XCTAssertFalse(text.contains("evil.example"), text)
        XCTAssertFalse(text.contains("keep-alive"), text)
        XCTAssertEqual(text.components(separatedBy: "\r\n\r\n").count, 2, text)
    }

    // MARK: What comes back

    func testABodyInChunksIsPutTogether() throws {
        let chunked = "5\r\nhello\r\n7;name=value\r\n, world\r\n0\r\nX-Trailer: t\r\n\r\n"
        let result = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nTransfer-Encoding: chunked", chunked))
        XCTAssertEqual(String(decoding: result.outcome.body, as: UTF8.self), "hello, world")
        XCTAssertFalse(result.outcome.truncated)
    }

    func testABodyWithoutALengthEndsWithTheConnection() throws {
        let result = try exchange(request(), answer: answer("HTTP/1.0 200 OK\nX-A: 1", "until the end"))
        XCTAssertEqual(String(decoding: result.outcome.body, as: UTF8.self), "until the end")
    }

    func testAnswersWithoutABodyHaveNone() throws {
        // The length a HEAD answer names is that of the body it leaves out.
        var result = try exchange(request("HEAD"), answer: answer("HTTP/1.1 200 OK\nContent-Length: 500"), closing: false)
        XCTAssertTrue(result.outcome.body.isEmpty)
        result = try exchange(request(), answer: answer("HTTP/1.1 204 No Content"), closing: false)
        XCTAssertEqual(result.outcome.status, 204)
        result = try exchange(request(), answer: answer("HTTP/1.1 304 Not Modified\nContent-Length: 12"), closing: false)
        XCTAssertTrue(result.outcome.body.isEmpty)
    }

    func testAnInterimAnswerIsNotTheAnswer() throws {
        let both = answer("HTTP/1.1 100 Continue") + answer("HTTP/1.1 103 Early Hints\nLink: </x>")
            + answer("HTTP/1.1 200 OK\nContent-Length: 4", "done")
        let result = try exchange(request(), answer: both)
        XCTAssertEqual(result.outcome.status, 200)
        XCTAssertEqual(String(decoding: result.outcome.body, as: UTF8.self), "done")
        XCTAssertFalse(result.outcome.headers.contains { $0.0 == "Link" })
    }

    func testHeadersComeBackAsURLSessionGivesThem() throws {
        let result = try exchange(request(), answer: answer(
            "HTTP/1.1 200 OK\nSet-Cookie: a=1\nx-lower:   v  \nSet-Cookie: b=2\nX-Folded: one\n  two\nContent-Length: 0"))
        let headers = Dictionary(uniqueKeysWithValues: result.outcome.headers.map { ($0.0, $0.1) })
        XCTAssertEqual(headers["Set-Cookie"], "a=1, b=2")
        XCTAssertEqual(headers["x-lower"], "v")
        XCTAssertEqual(headers["X-Folded"], "one two")
    }

    func testAnAnswerThatIsNotWholeIsAFailure() throws {
        assertFailed("before the whole answer") {
            _ = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nContent-Length: 10", "short"))
        }
        assertFailed("before the whole answer") {
            _ = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nTransfer-Encoding: chunked", "5\r\nhel"))
        }
        assertFailed("before the whole answer") {
            _ = try exchange(request(), answer: Data("HTTP/1.1 200 OK\r\nContent-Le".utf8))
        }
        assertFailed("without an answer") { _ = try exchange(request(), answer: Data()) }
    }

    func testAnAnswerThatIsNotHTTPIsAFailure() throws {
        for head in [
            "SSH-2.0-OpenSSH_9.6", "HTTP/2 200", "HTTP/1.1 20 OK", "HTTP/1.1 abc OK", "HTTP/1.1 099 Low",
            "HTTP/1.1 200 OK\nno colon here", "HTTP/1.1 200 OK\nBad Name: x", "HTTP/1.1 200 OK\n: empty",
        ] {
            assertFailed("not HTTP") { _ = try exchange(request(), answer: answer(head, "x")) }
        }
        // Two lengths are two readings of where the answer ends.
        assertFailed("length") {
            _ = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nContent-Length: 2\nContent-Length: 5", "hello"))
        }
        assertFailed("length") {
            _ = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nContent-Length: -1", "hello"))
        }
        assertFailed("not HTTP") {
            _ = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nTransfer-Encoding: chunked", "zz\r\nhello\r\n0\r\n\r\n"))
        }
        // The same length twice is one length.
        let result = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nContent-Length: 5\nContent-Length: 5", "hello"))
        XCTAssertEqual(result.outcome.body.count, 5)
    }

    func testHeadersWithoutEndAreNotReadForever() throws {
        let endless = Data(("HTTP/1.1 200 OK\r\n" + String(repeating: "X-Pad: " + String(repeating: "a", count: 1000) + "\r\n", count: 400)).utf8)
        assertFailed("too long") { _ = try exchange(request(), answer: endless) }
        let oneLine = Data(("HTTP/1.1 200 OK\r\nX-Pad: " + String(repeating: "a", count: LoopbackHTTP.maximumHeadSize + 10)).utf8)
        assertFailed("too long") { _ = try exchange(request(), answer: oneLine) }
    }

    func testABodyBeyondTheLimitIsCutAndSaidToBe() throws {
        let body = String(repeating: "x", count: 5000)
        var result = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nContent-Length: 5000", body), limit: 1000)
        XCTAssertEqual(result.outcome.body.count, 1000)
        XCTAssertTrue(result.outcome.truncated)

        result = try exchange(request(), answer: answer("HTTP/1.0 200 OK", body), limit: 1000)
        XCTAssertEqual(result.outcome.body.count, 1000)
        XCTAssertTrue(result.outcome.truncated)

        let chunked = "bb8\r\n" + String(repeating: "y", count: 3000) + "\r\n0\r\n\r\n"
        result = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nTransfer-Encoding: chunked", chunked), limit: 1000)
        XCTAssertEqual(result.outcome.body.count, 1000)
        XCTAssertTrue(result.outcome.truncated)

        result = try exchange(request(), answer: answer("HTTP/1.1 200 OK\nContent-Length: 1000", String(body.prefix(1000))), limit: 1000)
        XCTAssertFalse(result.outcome.truncated)
    }

    func testOnlyWholeGzipIsUnpacked() throws {
        let plain = Data(String(repeating: "the credential is here. ", count: 200).utf8)
        let packed = EchoServer.gzip(plain)
        func gzipAnswer(_ body: Data, coding: String = "gzip") -> Data {
            Data("HTTP/1.1 200 OK\r\nContent-Encoding: \(coding)\r\nContent-Length: \(body.count)\r\n\r\n".utf8) + body
        }
        var result = try exchange(request(), answer: gzipAnswer(packed))
        XCTAssertEqual(result.outcome.body, plain)
        XCTAssertFalse(HTTPBroker.isStillEncoded(result.outcome))

        // Unpacked only as far as the limit goes.
        result = try exchange(request(), answer: gzipAnswer(packed), limit: packed.count + 100)
        XCTAssertEqual(result.outcome.body, plain.prefix(packed.count + 100))
        XCTAssertTrue(result.outcome.truncated)

        // What is not gzip, or not all of it, or has more behind it, stays
        // as it came, and counts as still packed.
        for body in [packed.dropLast(12), packed + Data("more".utf8), Data([0x1f, 0x8b]) + Data("not really".utf8)] {
            result = try exchange(request(), answer: gzipAnswer(Data(body)))
            XCTAssertEqual(result.outcome.body, Data(body))
            XCTAssertTrue(HTTPBroker.isStillEncoded(result.outcome))
        }
        // Any other coding is not touched.
        result = try exchange(request(), answer: gzipAnswer(packed, coding: "gzip, gzip"))
        XCTAssertEqual(result.outcome.body, packed)
        XCTAssertTrue(HTTPBroker.isStillEncoded(result.outcome))
    }

    func testAPeerThatSaysNothingIsNotWaitedForForever() throws {
        let began = Date()
        assertFailed("timed out") {
            _ = try exchange(request(), answer: Data(), timeout: 0.4, closing: false)
        }
        XCTAssertLessThan(Date().timeIntervalSince(began), 3)
    }
}
