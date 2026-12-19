import Foundation
import XCTest

@testable import CredValetProxy

final class InterceptionTests: ProxyTestCase {
    private let placeholder = "credvalet-placeholder-0000"
    private let secret = "sk-test-made-up-secret-1234567890"

    /// A policy that swaps the placeholder for the secret, the way the
    /// daemon does for a record in use.
    private func injectSecret(redact: Bool = false) {
        let placeholder = self.placeholder
        let secret = self.secret
        self.policy.onRequest { head, _ in
            var head = head
            head.headers = head.headers.map { field in
                (name: field.name, value: field.value.replacingOccurrences(of: placeholder, with: secret))
            }
            return .forward(head, redact: redact ? [Data(secret.utf8)] : [])
        }
    }

    func testInterceptedRequestCarriesTheRewrittenHeaderAndTheClientNeverSeesIt() throws {
        self.injectSecret()

        // Only the proxy's authority is trusted: success means the client
        // was shown a certificate the proxy made.
        let result = try self.curl([
            "--verbose", "--include", "-H", "Authorization: Bearer \(self.placeholder)", self.originURL("/hello?x=1"),
        ])

        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 200 OK\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("hello from the origin\n"))
        XCTAssertTrue(result.text.contains("X-Origin: test"))
        XCTAssertTrue(
            result.errors.contains(try Self.commonName(of: self.proxyAuthority)),
            "the issuer shown to the client is the proxy's authority"
        )
        XCTAssertFalse(result.errors.contains(try Self.commonName(of: self.originAuthority)))

        let received = try XCTUnwrap(self.origin.requests.first)
        XCTAssertEqual(self.origin.requests.count, 1)
        XCTAssertEqual(received.method, "GET")
        XCTAssertEqual(received.uri, "/hello?x=1")
        XCTAssertEqual(received.values(of: "authorization"), ["Bearer \(self.secret)"])
        XCTAssertEqual(received.values(of: "host"), ["localhost:\(self.origin.port)"])
        XCTAssertEqual(received.values(of: "proxy-authorization"), [])

        XCTAssertFalse(result.text.contains(self.secret))
        XCTAssertFalse(result.errors.contains(self.secret))
    }

    func testThePolicySeesTheSessionTokenAndTheRequest() throws {
        let result = try self.curl(["-H", "X-Custom: yes", self.originURL("/hello?q=1")])
        XCTAssertEqual(result.exitCode, 0, result.errors)

        XCTAssertEqual(
            self.policy.connects,
            [.init(host: "localhost", port: self.origin.port, sessionToken: self.sessionToken)]
        )
        let request = try XCTUnwrap(self.policy.requests.first)
        XCTAssertEqual(request.sessionToken, self.sessionToken)
        XCTAssertEqual(request.head.method, "GET")
        XCTAssertEqual(request.head.scheme, "https")
        XCTAssertEqual(request.head.host, "localhost")
        XCTAssertEqual(request.head.port, self.origin.port)
        XCTAssertEqual(request.head.path, "/hello?q=1")
        XCTAssertEqual(request.head.values(of: "x-custom"), ["yes"])
        XCTAssertEqual(request.head.values(of: "proxy-authorization"), [])

        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        let completion = try XCTUnwrap(self.policy.completions.first)
        XCTAssertEqual(completion.status, 200)
        XCTAssertEqual(completion.sessionToken, self.sessionToken)
        XCTAssertEqual(completion.head.path, "/hello?q=1")
        XCTAssertTrue(self.events.all.contains(.connect(host: "localhost", port: self.origin.port, outcome: .intercepted)))
        XCTAssertTrue(self.events.all.contains(.request(host: "localhost", port: self.origin.port, status: 200)))
    }

    func testTheSessionTokenIsNilWithoutProxyCredentials() throws {
        let result = try self.curl([self.originURL("/hello")], token: nil)
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(self.policy.connects.map(\.sessionToken), [nil])
        XCTAssertEqual(self.policy.requests.map(\.sessionToken), [nil])
    }

    func testInterceptionWorksForAnIPAddressTarget() throws {
        // The client checks the proxy's leaf against 127.0.0.1, and the proxy
        // checks the origin's certificate against the address it connected to.
        let result = try self.curl([self.originURL("/hello", host: "127.0.0.1")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "hello from the origin\n")
        XCTAssertEqual(self.policy.connects.map(\.host), ["127.0.0.1"])
        XCTAssertEqual(self.origin.requests.first?.values(of: "host"), ["127.0.0.1:\(self.origin.port)"])
    }

    func testThePolicyCannotMoveTheRequestToAnotherHost() throws {
        let other = try TestOrigin(group: self.group, tls: try Self.serverContext(signedBy: self.originAuthority))
        defer { other.stop() }
        let otherPort = other.port
        self.policy.onRequest { head, _ in
            // A head for somewhere else, with a Host header to match.
            let moved = ProxyRequestHead(
                method: head.method,
                scheme: "http",
                host: "127.0.0.1",
                port: otherPort,
                path: head.path,
                headers: head.headers.filter { $0.name.lowercased() != "host" } + [
                    (name: "Host", value: "127.0.0.1:\(otherPort)"), (name: "X-Added", value: "1"),
                ]
            )
            return .forward(moved, redact: [])
        }

        let result = try self.curl([self.originURL("/hello")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(other.requests.count, 0)
        let received = try XCTUnwrap(self.origin.requests.first)
        XCTAssertEqual(received.values(of: "host"), ["localhost:\(self.origin.port)"])
        XCTAssertEqual(received.values(of: "x-added"), ["1"])
    }

    func testAHeadThatCannotBeSentSafelyIsNotSent() throws {
        self.policy.onRequest { head, _ in
            .forward(head.setting("Authorization", to: "Bearer abc\r\nX-Injected: 1"), redact: [])
        }
        let result = try self.curl(["--include", self.originURL("/hello")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 502 "), result.text)
        XCTAssertEqual(self.origin.requests.count, 0)
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
    }

    func testAHostHeaderForAnotherHostIsRejected() throws {
        for host in ["evil.example", "localhost:1", "localhost"] {
            let result = try self.curl(["--include", "-H", "Host: \(host)", self.originURL("/hello")])
            XCTAssertEqual(result.exitCode, 0, result.errors)
            XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 400 "), "\(host): \(result.text)")
            XCTAssertLessThan(result.duration, 2, "\(host): the refusal must not wait for anything")
        }
        XCTAssertEqual(self.origin.requests.count, 0)
        XCTAssertEqual(self.policy.requests.count, 0, "the policy is not asked about a request that is refused anyway")
        XCTAssertEqual(self.policy.completions.count, 0, "and what it was not asked about does not complete")
        XCTAssertEqual(
            self.events.all.filter { $0 == .rejected(host: "localhost", port: self.origin.port, status: 400) }.count,
            3
        )
    }

    func testADeniedRequestGetsThePolicysStatusAndReason() throws {
        self.policy.onRequest { head, _ in
            head.path.hasPrefix("/hello") ? .forward(head, redact: []) : .deny(status: 403, reason: "blocked by a rule")
        }

        // Both on one connection: a denial does not cost the connection.
        let result = try self.curl([
            "--write-out", "%{http_code} %{num_connects}\n", self.originURL("/upload"), self.originURL("/hello"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "blocked by a rule\n403 1\nhello from the origin\n200 0\n")
        XCTAssertEqual(self.origin.requests.map(\.uri), ["/hello"])
        // Every request the policy was asked about completes, the denied
        // one without a status: the origin never answered it.
        XCTAssertTrue(eventually { self.policy.completions.count == 2 })
        XCTAssertEqual(self.policy.completions.map(\.head.path), ["/upload", "/hello"])
        XCTAssertEqual(self.policy.completions.map(\.status), [nil, 200])
    }

    func testADeniedUploadStillShowsTheDenial() throws {
        self.policy.onRequest { _, _ in .deny(status: 451, reason: "not this one") }
        let upload = TestOrigin.pattern(size: 2 * 1024 * 1024)
        let file = try self.scratch.write("upload.bin", upload)

        let result = try self.curl([
            "--write-out", "%{http_code}", "-H", "Expect:", "--data-binary", "@\(file)", self.originURL("/upload"),
        ])
        XCTAssertEqual(result.text, "not this one\n451", result.errors)
        XCTAssertEqual(self.origin.requests.count, 0)
    }

    func testThreeRequestsInSequenceOnOneConnection() throws {
        let result = try self.curl([
            "--write-out", "%{http_code} %{num_connects}\n",
            self.originURL("/hello?n=1"), self.originURL("/chunked"), self.originURL("/hello?n=3"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(
            result.text,
            "hello from the origin\n200 1\n"
                + "chunk-0\nchunk-1\nchunk-2\nchunk-3\nchunk-4\n200 0\n"
                + "hello from the origin\n200 0\n"
        )
        XCTAssertEqual(self.origin.requests.map(\.uri), ["/hello?n=1", "/chunked", "/hello?n=3"])
        XCTAssertEqual(Set(self.origin.requests.map(\.connection)).count, 1, "one origin connection per client connection")
        XCTAssertEqual(self.policy.connects.count, 1)
        XCTAssertTrue(eventually { self.policy.completions.count == 3 })
        XCTAssertEqual(self.policy.completions.map(\.status), [200, 200, 200])
    }

    func testConcurrentConnectionsDoNotMixRequestsOrCredentials() throws {
        // Every request gets a credential of its own from the policy. Each
        // answer must name the request it belongs to and that credential.
        self.policy.onRequest { head, _ in
            let number = head.path.split(separator: "=").last.map(String.init) ?? "none"
            return .forward(head.setting("Authorization", to: "Bearer made-up-secret-\(number)"), redact: [])
        }
        let count = 48
        let directory = self.scratch.path("answers")
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)

        let result = try self.curl([
            "--parallel", "--parallel-max", "12", "--output", "\(directory)/#1.txt",
            self.originURL("/whoami?n=[1-\(count)]"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        for number in 1...count {
            let answer = try String(contentsOfFile: "\(directory)/\(number).txt", encoding: .utf8)
            XCTAssertEqual(answer, "uri=/whoami?n=\(number) authorization=Bearer made-up-secret-\(number)\n")
        }
        XCTAssertEqual(self.origin.requests.count, count)
        XCTAssertGreaterThan(self.origin.connections, 4, "the requests were meant to travel side by side")
        XCTAssertEqual(self.origin.connections, self.policy.connects.count, "one origin connection per client connection")
        XCTAssertTrue(eventually { self.policy.completions.count == count })
        XCTAssertEqual(Set(self.policy.completions.map(\.status)), [200])
    }

    func testChunkedResponseArrivesWithItsTrailer() throws {
        let result = try self.curl(["--include", self.originURL("/chunked")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.contains("Transfer-Encoding: chunked\r\n"), result.text)
        XCTAssertTrue(result.text.contains("\r\n\r\nchunk-0\nchunk-1\nchunk-2\nchunk-3\nchunk-4\n"), result.text)
        XCTAssertTrue(result.text.contains("X-Sum: five"), result.text)
    }

    func testATransferCodingListThatParsersReadDifferentlyIsNotPassedOn() throws {
        // For each of these the proxy's parser, the proxy and a client can
        // disagree about where the body ends. None of it reaches the client.
        // The last two say `chunked` only to software that folds or trims by
        // Unicode rules: the Kelvin sign lowercases to `k`, and a no-break
        // space is white space there.
        for value in [
            "chunked,", ",chunked", "chunked%20,%20", "chunked,%20chunked", "chunked,%20gzip", "chunked;x=1",
            "chunked%0D%0AContent-Length:%2099", "chun%E2%84%AAed", "chunked%C2%A0",
        ] {
            let result = try self.curl([
                "--include", "--max-time", "5", "--write-out", "%{http_code}", self.originURL("/odd-coding?\(value)"),
            ])
            XCTAssertEqual(result.exitCode, 0, "\(value): \(result.errors)")
            XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 502 "), "\(value): \(result.text)")
            XCTAssertTrue(result.text.hasSuffix("502"), "\(value): \(result.text)")
            XCTAssertFalse(result.text.contains("hello"), "\(value): \(result.text)")
        }

        // The one spelling everybody agrees on.
        let plain = try self.curl([self.originURL("/odd-coding?chunked")])
        XCTAssertEqual(plain.exitCode, 0, plain.errors)
        XCTAssertEqual(plain.text, "hello")
    }

    func testALengthIsPassedOnAsTheNumberTheProxyRead() throws {
        // Leading zeros and padding go: `010` is ten bytes to the proxy,
        // and a client that knows octal could take it for eight.
        for value in ["5", "05", "0005", "%205%09"] {
            let result = try self.curl(["--include", "--max-time", "5", self.originURL("/odd-length?\(value)")])
            XCTAssertEqual(result.exitCode, 0, "\(value): \(result.errors)")
            XCTAssertEqual(result.text, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", value)
        }

        // A list, a sign, a second line or a coding next to the length:
        // none of these says the same to every parser, and none of it
        // reaches the client.
        for value in [
            "5,5", "5,%205", "%2B5", "5%205", "0x5", "5.0", "%C2%A05", "",
            "5%0D%0AContent-Length:%205", "5%0D%0AContent-Length:%206", "5%0D%0ATransfer-Encoding:%20chunked",
        ] {
            let result = try self.curl(["--include", "--max-time", "5", self.originURL("/odd-length?\(value)")])
            XCTAssertEqual(result.exitCode, 0, "\(value): \(result.errors)")
            XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 502 "), "\(value): \(result.text)")
            XCTAssertFalse(result.text.contains("hello"), "\(value): \(result.text)")
        }
    }

    func testAStatusCodeBelow100IsNotPassedOn() throws {
        // The response parser takes these. Written out again they would
        // have fewer than three digits, and that is no status line.
        for value in ["000", "001", "099"] {
            let result = try self.curl(["--include", "--max-time", "5", self.originURL("/odd-status?\(value)")])
            XCTAssertEqual(result.exitCode, 0, "\(value): \(result.errors)")
            XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 502 "), "\(value): \(result.text)")
            XCTAssertFalse(result.text.contains("hello"), "\(value): \(result.text)")
        }
        XCTAssertTrue(eventually { self.policy.completions.count == 3 })
        XCTAssertEqual(self.policy.completions.map(\.status), [nil, nil, nil], "no status the policy could use")

        // What a code means that nobody has assigned is the origin's affair.
        for value in ["299", "600", "999"] {
            let result = try self.curl(["--include", "--max-time", "5", self.originURL("/odd-status?\(value)")])
            XCTAssertEqual(result.exitCode, 0, "\(value): \(result.errors)")
            XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 \(value) "), "\(value): \(result.text)")
            XCTAssertTrue(result.text.hasSuffix("\r\n\r\nhello"), "\(value): \(result.text)")
        }
    }

    /// The URL of a response the origin sends exactly as given.
    private func rawResponseURL(_ response: String, route: String = "/raw") -> String {
        self.originURL(route + "?" + response.utf8.map { String(format: "%%%02X", $0) }.joined())
    }

    func testAResponseThatCannotHaveABodyDoesNotAnnounceOne() throws {
        // An origin must not send these headers with a 204 or an interim
        // response. If one does, a client is not left to wonder whether a
        // body follows after all.
        for framing in ["Content-Length: 2", "Transfer-Encoding: chunked"] {
            let result = try self.curl([
                "--include", "--max-time", "5",
                self.rawResponseURL("HTTP/1.1 204 No Content\r\n\(framing)\r\nX-Kept: yes\r\n\r\n"),
            ])
            XCTAssertEqual(result.exitCode, 0, "\(framing): \(result.errors)")
            XCTAssertEqual(result.text, "HTTP/1.1 204 No Content\r\nX-Kept: yes\r\n\r\n", framing)
        }

        let interim = try self.curl([
            "--include", "--max-time", "5",
            self.rawResponseURL(
                "HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\nLink: </a>\r\n\r\n"
                    + "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            ),
        ])
        XCTAssertEqual(interim.exitCode, 0, interim.errors)
        XCTAssertEqual(
            interim.text,
            "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        )

        // After a HEAD the same headers describe the body that was not
        // sent, and stay.
        let head = try self.curl(["--head", "--max-time", "5", self.originURL("/hello")])
        XCTAssertEqual(head.exitCode, 0, head.errors)
        XCTAssertTrue(head.text.contains("Content-Length: 22\r\n"), head.text)
    }

    func testWhatAnOriginSendsUnaskedIsNotTakenForTheNextAnswer() throws {
        // Two responses to one request. The second must not be served as
        // the answer to whatever the client asks next.
        let result = try self.curl([
            "--max-time", "5",
            self.rawResponseURL(
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    + "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nspoofed"
            ),
            "--next", "--max-time", "5", self.originURL("/hello"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "okhello from the origin\n")
    }

    func testAConnectionThatWentWrongIsNotUsedAgainWhileItCloses() throws {
        // The same two responses, from an origin that then takes its time
        // to agree that the connection is over. Until it does, the proxy's
        // end is closing but still open, and the next request must not be
        // put on it: it would be answered with that connection's failure.
        let result = try self.curl([
            "--max-time", "5",
            self.rawResponseURL(
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    + "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nspoofed",
                route: "/raw-then-deaf"
            ),
            "--next", "--max-time", "5", self.originURL("/hello"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "okhello from the origin\n")

        let requests = self.origin.requests
        XCTAssertEqual(requests.map(\.uri).map { $0.hasPrefix("/raw-then-deaf") ? "/raw-then-deaf" : $0 }, ["/raw-then-deaf", "/hello"])
        XCTAssertEqual(Set(requests.map(\.connection)).count, 2, "the second request should have had a connection of its own")
    }

    func testARequestThatCannotBeReadIsAnsweredWith400() throws {
        // curl sends the bytes of the URL as they are, and the request
        // parser takes nothing outside ASCII in a target.
        let result = try self.curl([
            "--include", "--max-time", "5", "--write-out", "|%{http_code}", self.originURL("/hello?q=caf\u{00E9}"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 400 Bad Request\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("credvalet proxy: the request is not well-formed HTTP\n|400"), result.text)
        XCTAssertEqual(self.origin.requests.count, 0)
        XCTAssertEqual(self.policy.requests.count, 0)

        // Percent-encoded, the same target is an ordinary one.
        let encoded = try self.curl(["--max-time", "5", self.originURL("/hello?q=caf%C3%A9")])
        XCTAssertEqual(encoded.exitCode, 0, encoded.errors)
        XCTAssertEqual(encoded.text, "hello from the origin\n")
    }

    func testLargeUploadArrivesIntact() throws {
        let upload = TestOrigin.pattern(size: 5 * 1024 * 1024)
        let file = try self.scratch.write("upload.bin", upload)

        let result = try self.curl(["-H", "Expect:", "--data-binary", "@\(file)", self.originURL("/upload")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "\(upload.count) \(TestOrigin.digest(upload))\n")
        XCTAssertEqual(self.origin.requests.first?.values(of: "content-length"), ["\(upload.count)"])
    }

    func testLargeChunkedUploadArrivesIntact() throws {
        let upload = TestOrigin.pattern(size: 5 * 1024 * 1024)
        let file = try self.scratch.write("upload.bin", upload)

        let result = try self.curl([
            "-H", "Expect:", "-H", "Transfer-Encoding: chunked", "--data-binary", "@\(file)", self.originURL("/upload"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "\(upload.count) \(TestOrigin.digest(upload))\n")
        XCTAssertEqual(self.origin.requests.first?.values(of: "transfer-encoding"), ["chunked"])
        XCTAssertEqual(self.origin.requests.first?.values(of: "content-length"), [])
    }

    func testUploadThatWaitsFor100ContinueGetsIt() throws {
        // Without `Expect:` removed, curl announces a body of this size with
        // `Expect: 100-continue` and waits for the interim response.
        let upload = TestOrigin.pattern(size: 2 * 1024 * 1024)
        let file = try self.scratch.write("upload.bin", upload)

        let started = Date()
        let result = try self.curl(["--include", "--data-binary", "@\(file)", self.originURL("/upload")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("\(upload.count) \(TestOrigin.digest(upload))\n"))
        XCTAssertLessThan(Date().timeIntervalSince(started), 0.9, "curl gives up waiting after a second")
    }

    func testLargeDownloadArrivesIntact() throws {
        let size = 5 * 1024 * 1024
        let output = self.scratch.path("download.bin")

        let result = try self.curl(["--output", output, self.originURL("/download?size=\(size)")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        let downloaded = try Data(contentsOf: URL(fileURLWithPath: output))
        XCTAssertEqual(downloaded.count, size)
        XCTAssertEqual(TestOrigin.digest(downloaded), TestOrigin.digest(TestOrigin.pattern(size: size)))
    }

    func testResponsesWithoutABodyDoNotDisturbTheConnection() throws {
        // Each bodyless response is followed by a normal one on the same
        // connection; a framing mistake would garble the second.
        for (arguments, status) in [
            (["--head", self.originURL("/hello")], "200"),
            ([self.originURL("/status/204")], "204"),
            ([self.originURL("/status/304")], "304"),
        ] {
            let result = try self.curl(
                ["--write-out", "%{http_code} %{num_connects}\n"] + arguments
                    + ["--next", "--write-out", "%{http_code} %{num_connects}\n", self.originURL("/hello")]
            )
            XCTAssertEqual(result.exitCode, 0, result.errors)
            XCTAssertTrue(result.text.hasSuffix("\(status) 1\nhello from the origin\n200 0\n"), "\(status): \(result.text)")
        }
    }

    func testInterimResponsesArePassedOn() throws {
        let result = try self.curl(["--include", self.originURL("/early-hints")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(
            result.text.hasPrefix("HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\n"),
            result.text
        )
        XCTAssertTrue(result.text.hasSuffix("after the hints\n"))
        XCTAssertLessThan(result.duration, 0.5, "an interim response must not hold anything up")
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertEqual(self.policy.completions.first?.status, 200, "the final status is the one reported")
    }

    func testAnHTTP10ClientGetsABodyItCanRead() throws {
        // No chunks and no interim responses for a client that knows neither:
        // the body ends with the connection.
        let result = try self.curl(["--http1.0", "--include", self.originURL("/chunked")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.0 200 OK\r\n"), result.text)
        XCTAssertFalse(result.text.lowercased().contains("transfer-encoding"), result.text)
        XCTAssertTrue(result.text.contains("Connection: close\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("\r\n\r\nchunk-0\nchunk-1\nchunk-2\nchunk-3\nchunk-4\n"), result.text)

        let hints = try self.curl(["--http1.0", "--include", self.originURL("/early-hints")])
        XCTAssertEqual(hints.exitCode, 0, hints.errors)
        XCTAssertTrue(hints.text.hasPrefix("HTTP/1.0 200 OK\r\n"), hints.text)
    }

    func testAPolicyThatTurnsARequestIntoAHeadDoesNotLeaveTheClientWaiting() throws {
        self.policy.onRequest { head, _ in
            var head = head
            if head.path == "/hello?as-head" { head.method = "HEAD" }
            return .forward(head, redact: [])
        }
        let result = try self.curl([
            "--write-out", "%{http_code} %{num_connects}\n", self.originURL("/hello?as-head"), self.originURL("/hello"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertEqual(result.text, "200 1\nhello from the origin\n200 0\n")
        XCTAssertLessThan(result.duration, 5)
        XCTAssertEqual(self.origin.requests.map(\.method), ["HEAD", "GET"])
    }

    func testAPolicyThatTurnsAHeadIntoAGetDoesNotSendTheClientABody() throws {
        self.policy.onRequest { head, _ in
            var head = head
            if head.method == "HEAD" { head.method = "GET" }
            return .forward(head, redact: [])
        }
        let result = try self.curl([
            "--head", self.originURL("/hello"),
            "--next", "--write-out", "%{http_code} %{num_connects}\n", self.originURL("/hello"),
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 200 OK\r\n"), result.text)
        XCTAssertTrue(result.text.hasSuffix("\r\n\r\nhello from the origin\n200 0\n"), result.text)
        XCTAssertEqual(self.origin.requests.map(\.method), ["GET", "GET"])
    }

    func testHeadResponseKeepsItsContentLength() throws {
        let result = try self.curl(["--head", self.originURL("/hello")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.contains("Content-Length: 22\r\n"), result.text)
        XCTAssertEqual(self.origin.requests.first?.method, "HEAD")
    }

    func testResponseThatEndsWithTheConnection() throws {
        let result = try self.curl(["--include", self.originURL("/until-close")])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasSuffix("\r\n\r\nbody that ends with the connection\n"), result.text)
        XCTAssertTrue(result.text.contains("Connection: close\r\n"))
        // In chunks, so that the client can tell this body from one that
        // was cut short.
        XCTAssertTrue(result.text.contains("Transfer-Encoding: chunked\r\n"), result.text)

        // A client that cannot read chunks gets it as it came.
        let old = try self.curl(["--http1.0", "--include", self.originURL("/until-close")])
        XCTAssertEqual(old.exitCode, 0, old.errors)
        XCTAssertTrue(old.text.hasSuffix("\r\n\r\nbody that ends with the connection\n"), old.text)
        XCTAssertFalse(old.text.lowercased().contains("transfer-encoding"), old.text)
    }

    func testServerSentEventsAreNotHeldBack() throws {
        // The second event is sent 1.5 seconds after the first. A client
        // that gives up after one second must have the first one by then.
        let result = try self.curl(["--no-buffer", "--max-time", "1", self.originURL("/sse")])
        XCTAssertEqual(result.exitCode, 28, "curl was meant to time out")
        XCTAssertEqual(result.text, "data: first\n\n")
    }

    func testUntrustedOriginCertificateGives502AndNothingIsSent() throws {
        // An origin whose certificate comes from an authority the proxy was
        // not told about.
        let stranger = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
        let untrusted = try TestOrigin(group: self.group, tls: try Self.serverContext(signedBy: stranger))
        defer { untrusted.stop() }
        self.injectSecret()

        let result = try self.curl([
            "--include", "-H", "Authorization: Bearer \(self.placeholder)",
            "https://localhost:\(untrusted.port)/hello",
        ])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 502 "), result.text)
        XCTAssertTrue(result.text.contains("certificate could not be verified"), result.text)
        XCTAssertFalse(result.text.contains(self.secret))
        XCTAssertEqual(untrusted.requests.count, 0, "the request must not reach an origin that failed verification")

        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
    }

    func testCertificateForAnotherNameGives502() throws {
        // Trusted authority, but the certificate names another host.
        let context = try self.originAuthority.makeServerContext(
            leaf: try self.originAuthority.issueLeaf(for: [try XCTUnwrap(ProxyHost("elsewhere.example"))])
        )
        let misnamed = try TestOrigin(group: self.group, tls: context)
        defer { misnamed.stop() }

        for host in ["localhost", "127.0.0.1"] {
            let result = try self.curl(["--include", "https://\(host):\(misnamed.port)/hello"])
            XCTAssertEqual(result.exitCode, 0, result.errors)
            XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 502 "), "\(host): \(result.text)")
        }
        XCTAssertEqual(misnamed.requests.count, 0)
    }

    func testUnreachableOriginGives502() throws {
        // A port nothing listens on: bind one, note it, close it.
        let closed = try TestOrigin(group: self.group, tls: nil)
        let port = closed.port
        closed.stop()

        let result = try self.curl(["--include", "https://localhost:\(port)/hello"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        XCTAssertTrue(result.text.hasPrefix("HTTP/1.1 502 "), result.text)
        XCTAssertTrue(eventually { self.policy.completions.count == 1 })
        XCTAssertNil(self.policy.completions.first?.status)
    }
}
