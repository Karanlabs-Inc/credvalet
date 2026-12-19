import XCTest
@testable import CredValetCore

final class PolicyTests: XCTestCase {
    private func record(_ level: SecurityLevel, rules: [AccessRule] = [], allowEnvironment: Bool = true) throws -> Record {
        Record(ref: try Ref("app/api"), kind: .apiKey, hosts: [try HostPattern("api.example.com")],
               auth: .bearer, level: level, rules: rules, allowEnvironment: allowEnvironment)
    }

    private func request(_ method: String = "GET", _ path: String = "/v1/things", host: String = "api.example.com") -> RequestShape {
        RequestShape(scheme: "https", host: host, port: nil, method: method, path: path)
    }

    func testLevels() throws {
        XCTAssertEqual(Policy.decide(record: try record(.open), use: .http, request: request(), hasGrant: false), .allow)
        XCTAssertEqual(Policy.decide(record: try record(.standard), use: .http, request: request(), hasGrant: true), .allow)
        guard case .ask(let rememberable, _) = Policy.decide(record: try record(.standard), use: .http, request: request(), hasGrant: false) else {
            return XCTFail("standard without a grant should ask")
        }
        XCTAssertTrue(rememberable)
        // Strict asks even when a grant exists, and the answer is not kept.
        guard case .ask(let strictRememberable, _) = Policy.decide(record: try record(.strict), use: .http, request: request(), hasGrant: true) else {
            return XCTFail("strict should ask")
        }
        XCTAssertFalse(strictRememberable)
        guard case .deny = Policy.decide(record: try record(.offLimits), use: .http, request: request(), hasGrant: true) else {
            return XCTFail("off limits should deny")
        }
    }

    func testAKindThatIsNeverSentIsRefusedWhateverTheRecordSays() throws {
        // A record like this cannot be stored any more. The policy does
        // not rely on that.
        for kind in [RecordKind.sshKey, .privateKey, .server, .recoveryCodes] {
            let record = Record(
                ref: try Ref("keys/odd"), kind: kind, hosts: [try HostPattern("api.example.com")],
                auth: .bearer, level: .open, rules: [AccessRule(action: .allow)])
            XCTAssertThrowsError(try record.validate(), "\(kind)")
            XCTAssertFalse(record.supportsBrokeredHTTP, "\(kind)")
            for use in [SecretUse.http, .proxy] {
                guard case .deny(let reason) = Policy.decide(
                    record: record, use: use, request: request(), hasGrant: true, levelSatisfied: true)
                else { return XCTFail("\(kind) must not be sent by \(use)") }
                XCTAssertTrue(reason.contains("never sent in a request"), reason)
            }
        }
        for kind in [RecordKind.apiKey, .token, .login, .database, .custom] {
            let record = Record(
                ref: try Ref("app/api"), kind: kind, hosts: [try HostPattern("api.example.com")],
                auth: .bearer, level: .open)
            XCTAssertNoThrow(try record.validate(), "\(kind)")
            XCTAssertEqual(Policy.decide(record: record, use: .http, request: request(), hasGrant: false), .allow, "\(kind)")
        }
    }

    func testHostsAreEnforcedBeforeAnythingElse() throws {
        guard case .deny(let reason) = Policy.decide(
            record: try record(.open, rules: [AccessRule(action: .allow)]), use: .http,
            request: request(host: "evil.example.net"), hasGrant: true)
        else { return XCTFail("a foreign host must be denied") }
        XCTAssertTrue(reason.contains("evil.example.net"))
    }

    func testDotSegmentsAreRefusedWhateverTheLevel() throws {
        for path in ["/v1/public/../admin", "/v1/%2e%2e/admin", "/v1/..%20/admin", "/v1/a%2F..%2Fb"] {
            for level in [SecurityLevel.open, .standard, .strict] {
                let rules = [AccessRule(path: "/**", action: .allow)]
                guard case .deny(let reason) = Policy.decide(
                    record: try record(level, rules: rules), use: .http, request: request("GET", path), hasGrant: true)
                else { return XCTFail("\(path) was not refused at level \(level)") }
                XCTAssertTrue(reason.contains("'..'"), reason)
            }
        }
        XCTAssertEqual(
            Policy.decide(record: try record(.open), use: .http, request: request("GET", "/.well-known/x.json"), hasGrant: false),
            .allow)
    }

    /// A prompt shows the path. If it cannot show all of it, the part that
    /// matters may be the part that was cut, so nobody is asked.
    func testNobodyIsAskedAboutAPathTooLongToShow() throws {
        let long = "/v1/" + String(repeating: "a", count: 600) + "/delete-everything"
        guard case .deny(let reason) = Policy.decide(
            record: try record(.standard), use: .http, request: request("POST", long), hasGrant: false)
        else { return XCTFail("a prompt was offered for a path that cannot be shown") }
        XCTAssertTrue(reason.contains("too long"), reason)
        guard case .deny = Policy.decide(
            record: try record(.open, rules: [AccessRule(path: "/v1/**", action: .ask)]),
            use: .http, request: request("POST", long), hasGrant: true)
        else { return XCTFail("an ask rule offered a prompt for a path that cannot be shown") }
        // Where no person is asked, there is nothing to misread.
        XCTAssertEqual(Policy.decide(record: try record(.open), use: .http, request: request("POST", long), hasGrant: false), .allow)
        XCTAssertEqual(Policy.decide(record: try record(.standard), use: .http, request: request("POST", long), hasGrant: true), .allow)
        // The query string is not part of what is shown.
        let query = "/v1/things?" + String(repeating: "a=1&", count: 400)
        guard case .ask = Policy.decide(record: try record(.standard), use: .http, request: request("GET", query), hasGrant: false)
        else { return XCTFail("a long query string should not matter") }
    }

    func testEnvironmentUseCanBeBarred() throws {
        guard case .deny = Policy.decide(record: try record(.open, allowEnvironment: false), use: .environment, hasGrant: true) else {
            return XCTFail("environment use should be denied")
        }
        XCTAssertEqual(Policy.decide(record: try record(.open, allowEnvironment: false), use: .http, request: request(), hasGrant: false), .allow)
    }

    func testRecordRulesOverrideTheLevel() throws {
        let rules = [
            AccessRule(methods: ["DELETE"], action: .deny),
            AccessRule(methods: ["GET"], path: "/v1/**", action: .allow),
            AccessRule(methods: ["POST"], path: "/v1/charges", action: .ask),
        ]
        let strict = try record(.strict, rules: rules)
        XCTAssertEqual(Policy.decide(record: strict, use: .http, request: request("GET"), hasGrant: false), .allow)
        guard case .deny = Policy.decide(record: strict, use: .http, request: request("DELETE"), hasGrant: true) else {
            return XCTFail("DELETE should be denied")
        }
        let open = try record(.open, rules: rules)
        guard case .ask(let rememberable, _) = Policy.decide(record: open, use: .http, request: request("POST", "/v1/charges"), hasGrant: true) else {
            return XCTFail("POST /v1/charges should ask even on an open record")
        }
        XCTAssertFalse(rememberable)
        // No rule matches: back to the level.
        XCTAssertEqual(Policy.decide(record: open, use: .http, request: request("PUT", "/v2/x"), hasGrant: false), .allow)
    }

    func testALevelThatWasAlreadyMetIsNotAskedAboutAgain() throws {
        // Each request of a command that a person approved.
        func decide(_ record: Record, _ request: RequestShape) -> AccessDecision {
            Policy.decide(record: record, use: .proxy, request: request, hasGrant: false, levelSatisfied: true)
        }
        XCTAssertEqual(decide(try record(.standard), request()), .allow)
        XCTAssertEqual(decide(try record(.strict), request()), .allow)

        // Hosts, rules and "off limits" still decide.
        let rules = [AccessRule(methods: ["DELETE"], action: .deny), AccessRule(methods: ["POST"], action: .ask)]
        guard case .deny = decide(try record(.strict, rules: rules), request("DELETE")) else {
            return XCTFail("a deny rule must still deny")
        }
        guard case .ask(let rememberable, _) = decide(try record(.open, rules: rules), request("POST")) else {
            return XCTFail("a rule that asks must still ask")
        }
        XCTAssertFalse(rememberable)
        guard case .deny = decide(try record(.offLimits), request()) else {
            return XCTFail("off limits must win")
        }
        guard case .deny = decide(try record(.open), request(host: "other.example.com")) else {
            return XCTFail("another host must be refused")
        }
        let global = GlobalRule(host: "*", rule: AccessRule(methods: ["PUT"], action: .deny))
        guard case .deny = Policy.decide(
            record: try record(.open), use: .proxy, request: request("PUT"), hasGrant: false,
            levelSatisfied: true, globalRules: [global])
        else { return XCTFail("a global rule must still deny") }
    }

    func testOffLimitsBeatsAllowRules() throws {
        let record = try record(.offLimits, rules: [AccessRule(action: .allow)])
        guard case .deny = Policy.decide(record: record, use: .http, request: request(), hasGrant: true) else {
            return XCTFail("off limits must win")
        }
    }

    func testGlobalRules() throws {
        let block = GlobalRule(host: "*", rule: AccessRule(methods: ["DELETE"], action: .deny))
        let askStripe = GlobalRule(host: "api.example.com", rule: AccessRule(methods: ["POST"], action: .ask))
        let open = try record(.open, rules: [AccessRule(action: .allow)])

        guard case .deny = Policy.decide(record: open, use: .http, request: request("DELETE"), hasGrant: true, globalRules: [block, askStripe]) else {
            return XCTFail("global deny should win over a record's allow")
        }
        guard case .ask = Policy.decide(record: open, use: .http, request: request("POST"), hasGrant: true, globalRules: [block, askStripe]) else {
            return XCTFail("global ask should win over a record's allow")
        }
        XCTAssertEqual(Policy.decide(record: open, use: .http, request: request("GET"), hasGrant: true, globalRules: [block, askStripe]), .allow)
    }

    /// A rule added later must not be able to hide an earlier one, in
    /// either order: global rules can be added without approval.
    func testGlobalRulesCannotShadowEachOther() throws {
        let deny = GlobalRule(host: "*", rule: AccessRule(methods: ["DELETE"], action: .deny))
        let ask = GlobalRule(host: "*", rule: AccessRule(action: .ask))
        // An "allow" cannot be created through validation, but a decoded
        // vault could hold one. It must have no effect.
        let allow = GlobalRule(host: "*", rule: AccessRule(action: .allow))
        let open = try record(.open)

        for rules in [[allow, deny], [deny, allow], [ask, deny], [deny, ask], [allow, ask, deny]] {
            guard case .deny = Policy.decide(record: open, use: .http, request: request("DELETE"), hasGrant: true, globalRules: rules) else {
                return XCTFail("deny must win in \(rules.map(\.rule.action))")
            }
        }
        for rules in [[allow, ask], [ask, allow]] {
            guard case .ask = Policy.decide(record: open, use: .http, request: request("GET"), hasGrant: true, globalRules: rules) else {
                return XCTFail("ask must win in \(rules.map(\.rule.action))")
            }
        }
        XCTAssertEqual(Policy.decide(record: open, use: .http, request: request("GET"), hasGrant: true, globalRules: [allow]), .allow)

        // A used-up limit on any matching rule denies, wherever it sits.
        let limited = GlobalRule(id: "limited", host: "*", rule: AccessRule(action: .ask, limitPerMinute: 1))
        for rules in [[ask, limited], [limited, ask]] {
            guard case .deny = Policy.decide(record: open, use: .http, request: request("GET"), hasGrant: true, globalRules: rules, overLimit: { key, _ in key == "global:limited" }) else {
                return XCTFail("a reached limit must deny")
            }
        }
    }

    func testRateLimits() throws {
        let limited = try record(.open, rules: [AccessRule(methods: ["POST"], action: .allow, limitPerMinute: 2)])
        var asked: [String] = []
        let under = Policy.decide(record: limited, use: .http, request: request("POST"), hasGrant: false) { key, limit in
            asked.append("\(key)=\(limit)")
            return false
        }
        XCTAssertEqual(under, .allow)
        XCTAssertEqual(asked.count, 1)
        guard case .deny(let reason) = Policy.decide(record: limited, use: .http, request: request("POST"), hasGrant: false, overLimit: { _, _ in true }) else {
            return XCTFail("over the limit should deny")
        }
        XCTAssertTrue(reason.contains("rate limit"))
    }

    func testALimitRuleOnlyCountsUntilItIsUsedUp() throws {
        let global = GlobalRule(id: "all", host: "*", rule: try AccessRule(parsing: "limit * /** 120/min"))
        let open = try record(.open)
        let standard = try record(.standard)

        // Below the rate it has no say: the level decides, and the rule
        // was counted.
        var counted: [String] = []
        let count: (String, Int) -> Bool = { key, limit in
            counted.append("\(key)=\(limit)")
            return false
        }
        XCTAssertEqual(
            Policy.decide(record: open, use: .http, request: request(), hasGrant: false, globalRules: [global], overLimit: count),
            .allow)
        XCTAssertEqual(counted, ["global:all=120"])
        guard case .ask(let rememberable, _) = Policy.decide(
            record: standard, use: .http, request: request(), hasGrant: false, globalRules: [global])
        else { return XCTFail("a limit is not an answer: the level still asks") }
        XCTAssertTrue(rememberable, "and the answer can be remembered, unlike with an 'ask' rule")

        // Used up, it refuses, even where a rule on the record allows.
        let allowed = try record(.open, rules: [AccessRule(action: .allow)])
        guard case .deny(let reason) = Policy.decide(
            record: allowed, use: .http, request: request(), hasGrant: true, globalRules: [global], overLimit: { _, _ in true })
        else { return XCTFail("a used-up limit must deny") }
        XCTAssertTrue(reason.contains("rate limit reached: limit * /** 120/min"), reason)
    }

    func testALimitOnARecordDoesNotHideTheRulesAfterIt() throws {
        let limited = try record(.open, rules: [
            try AccessRule(parsing: "limit * /** 60/min"),
            try AccessRule(parsing: "limit POST /v1/** 5/min"),
            try AccessRule(parsing: "deny DELETE"),
            try AccessRule(parsing: "ask POST /v1/charges"),
        ])
        var counted: [Int] = []
        let count: (String, Int) -> Bool = { _, limit in
            counted.append(limit)
            return false
        }
        // The rules below the limits still decide.
        guard case .deny(let blocked) = Policy.decide(
            record: limited, use: .http, request: request("DELETE"), hasGrant: true, overLimit: count)
        else { return XCTFail("the deny rule after the limit must apply") }
        XCTAssertTrue(blocked.contains("blocked by rule"), blocked)
        guard case .ask = Policy.decide(
            record: limited, use: .http, request: request("POST", "/v1/charges"), hasGrant: true, overLimit: count)
        else { return XCTFail("the ask rule after the limits must apply") }
        // Every limit that matches is counted, not only the first.
        XCTAssertEqual(counted, [60, 60, 5])
        // With no other rule in the way, the level decides.
        XCTAssertEqual(Policy.decide(record: limited, use: .http, request: request("GET"), hasGrant: false), .allow)

        // Either limit, once used up, refuses.
        for usedUp in [60, 5] {
            guard case .deny(let reason) = Policy.decide(
                record: limited, use: .http, request: request("POST", "/v1/things"), hasGrant: true,
                overLimit: { _, limit in limit == usedUp })
            else { return XCTFail("the \(usedUp)/min limit must deny") }
            XCTAssertTrue(reason.contains("rate limit reached") && reason.contains("\(usedUp)/min"), reason)
        }
    }

    func testRateWindowForgetsAfterAMinute() {
        var window = RateWindow()
        let start = Date(timeIntervalSince1970: 1_000_000)
        window.record("k", now: start)
        window.record("k", now: start.addingTimeInterval(30))
        XCTAssertEqual(window.count("k", now: start.addingTimeInterval(31)), 2)
        XCTAssertEqual(window.count("k", now: start.addingTimeInterval(61)), 1)
        XCTAssertEqual(window.count("k", now: start.addingTimeInterval(120)), 0)
        XCTAssertEqual(window.count("other", now: start), 0)
    }

    func testAPlaceUnderALimitIsTakenWhenItIsLookedAt() throws {
        var window = RateWindow()
        let start = Date(timeIntervalSince1970: 1_000_000)
        let first = try XCTUnwrap(window.hold("k", limit: 2, now: start))
        let second = try XCTUnwrap(window.hold("k", limit: 2, now: start))
        // Two requests are being decided. A third finds no room, though
        // nothing has been counted yet.
        XCTAssertNil(window.hold("k", limit: 2, now: start))
        XCTAssertEqual(window.count("k", now: start), 2)
        XCTAssertNotNil(window.hold("other", limit: 1, now: start))

        // One does not go ahead, and its place is free again.
        window.release("k", place: first)
        let third = try XCTUnwrap(window.hold("k", limit: 2, now: start))
        // One that goes ahead counts from then on, however long the
        // decision took, and for a minute.
        window.settle("k", place: second, now: start.addingTimeInterval(300))
        window.settle("k", place: third, now: start.addingTimeInterval(310))
        XCTAssertNil(window.hold("k", limit: 2, now: start.addingTimeInterval(320)))
        XCTAssertEqual(window.count("k", now: start.addingTimeInterval(361)), 1)
        XCTAssertNotNil(window.hold("k", limit: 2, now: start.addingTimeInterval(361)))

        // A place is settled or released once.
        window.settle("k", place: second, now: start.addingTimeInterval(362))
        window.release("k", place: first)
        XCTAssertEqual(window.count("k", now: start.addingTimeInterval(362)), 2)
    }

    func testRequestSummaryDropsTheQuery() {
        XCTAssertEqual(request("post", "/v1/x?token=abc").summary, "POST https://api.example.com/v1/x")
        XCTAssertEqual(RequestShape(scheme: "http", host: "localhost", port: 3000, method: "GET", path: "").summary, "GET http://localhost:3000/")
    }
}

final class WireTests: XCTestCase {
    private func makePair() throws -> (Int32, Int32) {
        var pair: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair), 0)
        addTeardownBlock {
            close(pair[0])
            close(pair[1])
        }
        return (pair[0], pair[1])
    }

    func testFrameRoundTrip() throws {
        let (left, right) = try makePair()
        try Wire.send(Data("hello".utf8), on: left)
        try Wire.send(Data(), on: left)
        let first = try XCTUnwrap(try Wire.receive(on: right))
        XCTAssertEqual(first.payload, Data("hello".utf8))
        XCTAssertTrue(first.descriptors.isEmpty)
        XCTAssertEqual(try XCTUnwrap(try Wire.receive(on: right)).payload, Data())
    }

    func testLargeFrame() throws {
        let (left, right) = try makePair()
        let payload = Data((0..<300_000).map { UInt8(truncatingIfNeeded: $0) })
        let sender = Thread { try? Wire.send(payload, on: left) }
        sender.start()
        XCTAssertEqual(try XCTUnwrap(try Wire.receive(on: right)).payload, payload)
    }

    func testDescriptorsTravelWithTheFrame() throws {
        let (left, right) = try makePair()
        var pipeEnds: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&pipeEnds), 0)
        defer {
            close(pipeEnds[0])
            close(pipeEnds[1])
        }
        try Wire.send(Data("with fd".utf8), on: left, descriptors: [pipeEnds[1]])
        let frame = try XCTUnwrap(try Wire.receive(on: right))
        XCTAssertEqual(frame.payload, Data("with fd".utf8))
        XCTAssertEqual(frame.descriptors.count, 1)
        let received = try XCTUnwrap(frame.descriptors.first)
        defer { close(received) }
        XCTAssertNotEqual(received, pipeEnds[1])

        // Writing to the received descriptor reaches the original pipe.
        try Wire.writeAll(Data("ping".utf8), to: received)
        var buffer = [UInt8](repeating: 0, count: 4)
        XCTAssertEqual(read(pipeEnds[0], &buffer, 4), 4)
        XCTAssertEqual(buffer, Array("ping".utf8))
    }

    func testEndOfStream() throws {
        let (left, right) = try makePair()
        shutdown(left, SHUT_WR)
        XCTAssertNil(try Wire.receive(on: right))
    }

    /// Descriptors this process has open.
    private func openDescriptors() -> Int {
        (0..<getdtablesize()).filter { fcntl($0, F_GETFD) != -1 }.count
    }

    /// Sends `bytes` with `count` copies of a descriptor, the way a
    /// client of its own making would.
    private func send(_ bytes: [UInt8], withDescriptors count: Int, on socket: Int32) -> Int {
        let null = open("/dev/null", O_RDONLY)
        defer { close(null) }
        let controlLength = MemoryLayout<cmsghdr>.size + count * MemoryLayout<Int32>.size
        var control = [UInt8](repeating: 0, count: controlLength)
        control.withUnsafeMutableBytes { raw in
            let header = raw.baseAddress!.assumingMemoryBound(to: cmsghdr.self)
            header.pointee.cmsg_len = socklen_t(controlLength)
            header.pointee.cmsg_level = SOL_SOCKET
            header.pointee.cmsg_type = SCM_RIGHTS
            for index in 0..<count {
                raw.storeBytes(of: null, toByteOffset: MemoryLayout<cmsghdr>.size + index * 4, as: Int32.self)
            }
        }
        var bytes = bytes
        return bytes.withUnsafeMutableBytes { data in
            control.withUnsafeMutableBytes { controlBytes in
                var vector = iovec(iov_base: data.baseAddress, iov_len: data.count)
                return withUnsafeMutablePointer(to: &vector) { pointer in
                    var message = msghdr()
                    message.msg_iov = pointer
                    message.msg_iovlen = 1
                    message.msg_control = controlBytes.baseAddress
                    message.msg_controllen = socklen_t(controlLength)
                    return sendmsg(socket, &message, 0)
                }
            }
        }
    }

    /// The kernel opens every descriptor that is sent, in the process
    /// that receives. One that is not asked for has to be closed all the
    /// same, or whoever can reach the socket can use up the daemon's.
    func testDescriptorsNobodyAskedForAreNotLeftOpen() throws {
        let before = openDescriptors()
        for count in [9, 16, 64, 200, 254, 255, 600] {
            let (left, right) = try makePair()
            let sent = send([0, 0, 0, 0], withDescriptors: count, on: left)
            guard sent == 4 else {
                // More than the system sends with one message.
                close(left)
                close(right)
                continue
            }
            XCTAssertThrowsError(try Wire.receive(on: right), "\(count) descriptors were accepted") { error in
                XCTAssertEqual((error as? CredValetError)?.code, .invalid)
            }
            close(left)
            close(right)
            XCTAssertEqual(openDescriptors(), before, "descriptors were left open after \(count) were sent")
        }
        // Sent in pieces, with the bytes of one header.
        let (left, right) = try makePair()
        for _ in 0..<3 { XCTAssertEqual(send([0], withDescriptors: 4, on: left), 1) }
        XCTAssertThrowsError(try Wire.receive(on: right))
        close(left)
        close(right)
        XCTAssertEqual(openDescriptors(), before)
        // With the bytes that follow the header, where none are expected.
        let (left2, right2) = try makePair()
        try Wire.writeAll(Data([0, 0, 0, 2]), to: left2)
        XCTAssertEqual(send([1, 2], withDescriptors: 5, on: left2), 2)
        XCTAssertThrowsError(try Wire.receive(on: right2)) { error in
            XCTAssertEqual((error as? CredValetError)?.code, .invalid)
        }
        close(left2)
        close(right2)
        XCTAssertEqual(openDescriptors(), before)
    }

    func testTruncatedAndOversizedFramesAreErrors() throws {
        let (left, right) = try makePair()
        // Claims 100 bytes, sends 3, then closes.
        try Wire.writeAll(Data([0, 0, 0, 100, 1, 2, 3]), to: left)
        shutdown(left, SHUT_WR)
        XCTAssertThrowsError(try Wire.receive(on: right))

        let (left2, right2) = try makePair()
        try Wire.writeAll(Data([0xff, 0xff, 0xff, 0xff]), to: left2)
        XCTAssertThrowsError(try Wire.receive(on: right2))
    }
}

final class MessagesTests: XCTestCase {
    /// The rule the whole project rests on, checked at the type that
    /// carries records to clients.
    func testRecordInfoNeverCarriesASecretValue() throws {
        let directory = makeScratchDirectory(self)
        let vault = try Vault(file: directory.appendingPathComponent("v"), masterKey: .generate())
        let secret = "sk-test-MADEUP-0123456789abcdef"
        var record = Record(ref: try Ref("app/api"), kind: .login, service: "example",
                            hosts: [try HostPattern("api.example.com")], auth: .bearer, notes: "a note")
        record.setField(Field(name: "username", value: .plain("someone")))
        let sealed = try vault.seal(Data(secret.utf8), recordID: record.id, field: "password")
        record.setField(Field(name: "password", value: .secret(sealed)))

        let info = RecordInfo(record)
        XCTAssertEqual(info.fields.map(\.name), ["username", "password"])
        XCTAssertEqual(info.fields[0].value, "someone")
        XCTAssertTrue(info.fields[1].secret)
        XCTAssertNil(info.fields[1].value)

        let wire = try CredValetJSON.encode(ReplyEnvelope(result: Find.Reply(records: [info])))
        let text = String(decoding: wire, as: UTF8.self)
        XCTAssertFalse(text.contains(secret))
        // Not the ciphertext or its salt either: a client has no use for them.
        XCTAssertFalse(text.contains(sealed.box.base64EncodedString()))
        XCTAssertFalse(text.contains(sealed.salt.base64EncodedString()))
    }

    func testEnvelopesRoundTrip() throws {
        let request = RequestEnvelope(Find(query: "anthropic", limit: 5))
        let data = try CredValetJSON.encode(request)
        XCTAssertEqual(try CredValetJSON.decode(RequestHeader.self, from: data).op, "find")
        XCTAssertEqual(try CredValetJSON.decode(RequestEnvelope<Find>.self, from: data).args.query, "anthropic")

        let failure = try CredValetJSON.encode(ReplyEnvelope<Empty>(error: .denied("no")))
        let decoded = try CredValetJSON.decode(ReplyEnvelope<Empty>.self, from: failure)
        XCTAssertEqual(decoded.error, CredValetError(.denied, "no"))
        XCTAssertNil(decoded.result)
    }

    func testOperationNamesAreUnique() {
        let names = [
            Status.name, Find.name, Describe.name, ListGrants.name, ReadAudit.name, VerifyAudit.name,
            ListRules.name, Run.name, HTTPCall.name, Check.name, SSHInfo.name, Add.name, SetSecret.name,
            ImportRecords.name, Edit.name, Remove.name, RevokeGrants.name, StartSession.name,
            AddRule.name, RemoveRule.name,
        ]
        XCTAssertEqual(Set(names).count, names.count)
    }

    func testTimestampsRoundTrip() throws {
        let date = Date(timeIntervalSince1970: 1_781_234_567.891)
        let decoded = try CredValetJSON.decode([Date].self, from: try CredValetJSON.encode([date]))
        XCTAssertEqual(decoded[0].timeIntervalSince1970, date.timeIntervalSince1970, accuracy: 0.001)
        XCTAssertNotNil(Timestamp.date(from: "2026-12-17T01:02:03Z"))
    }

    func testTimestampsAreShownInTheReadersTimeZone() throws {
        let istanbul = try XCTUnwrap(TimeZone(identifier: "Europe/Istanbul"))
        XCTAssertEqual(Timestamp.local("2026-12-17T00:47:41.123Z", timeZone: istanbul), "2026-12-17 03:47:41")
        XCTAssertEqual(Timestamp.local("2026-12-16T22:30:00Z", timeZone: istanbul), "2026-12-17 01:30:00")
        let utc = try XCTUnwrap(TimeZone(identifier: "UTC"))
        XCTAssertEqual(Timestamp.local("2026-12-17T00:47:41.123Z", timeZone: utc), "2026-12-17 00:47:41")
        XCTAssertEqual(Timestamp.local("not a time"), "not a time")
    }

    func testHexAndBase64URL() {
        XCTAssertEqual(Data([0x00, 0xff, 0x1a]).hexString, "00ff1a")
        XCTAssertEqual(Data(hexString: "00FF1a"), Data([0x00, 0xff, 0x1a]))
        XCTAssertNil(Data(hexString: "abc"))
        XCTAssertNil(Data(hexString: "zz"))
        XCTAssertEqual(Data([0xfb, 0xff]).base64URLString, "-_8")
        XCTAssertEqual(Data.random(count: 16).count, 16)
    }
}
