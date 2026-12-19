import XCTest

@testable import CredValetSSH

/// The agent server on a real socket, with a client that sends exactly the
/// bytes each test wants. No OpenSSH tools are needed here; those are in
/// `SSHAgentToolTests`.
final class SSHAgentServerTests: XCTestCase {
    private var directory: TemporaryDirectory!
    private var socketPath: String!
    private var backend: TestBackend!
    private var server: SSHAgentServer!
    private var keys: [SSHPrivateKey] = []

    private let maximumMessageLength = 256 * 1024

    override func setUpWithError() throws {
        directory = try TemporaryDirectory()
        socketPath = directory.file("agent.sock")
        keys = [
            SSHPrivateKey.generateEd25519(comment: "first key"),
            try SSHPrivateKey(openSSH: KeyFileBuilder.p256().text),
        ]
        backend = TestBackend(keys: keys)
        server = SSHAgentServer(socketPath: socketPath, backend: backend)
        try server.start()
    }

    override func tearDown() {
        server?.stop()
        server = nil
        backend = nil
        keys = []
        directory?.remove()
        directory = nil
    }

    // MARK: Helpers

    private func connect() throws -> AgentClient {
        try AgentClient(path: socketPath)
    }

    private func exists(_ path: String) -> Bool {
        var status = stat()
        return lstat(path, &status) == 0
    }

    private func signContents(_ key: SSHPrivateKey, _ data: Data, flags: UInt32 = 0) -> [UInt8] {
        AgentMessages.signRequestContents(publicKeyBlob: key.publicKeyBlob, data: data, flags: flags)
    }

    private func assertFailure(
        _ answer: (type: UInt8, contents: Data), _ message: String = "", file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(answer.type, AgentMessages.failure, message, file: file, line: line)
        XCTAssertEqual(answer.contents, Data(), message, file: file, line: line)
    }

    /// A new client gets the list of keys: the server is alive and well.
    private func assertServerAnswers(
        at path: String? = nil, file: StaticString = #filePath, line: UInt = #line
    ) {
        do {
            let client = try AgentClient(path: path ?? socketPath)
            let answer = try client.request(type: AgentMessages.requestIdentities)
            XCTAssertEqual(answer.type, AgentMessages.identitiesAnswer, file: file, line: line)
            XCTAssertEqual(
                try AgentMessages.identities(in: answer.contents).map(\.publicKeyBlob),
                keys.map(\.publicKeyBlob), file: file, line: line)
        } catch {
            XCTFail("the server does not answer: \(error)", file: file, line: line)
        }
    }

    private func assertStartFails(
        at path: String, with expected: SSHAgentServerError, file: StaticString = #filePath,
        line: UInt = #line
    ) {
        let other = SSHAgentServer(socketPath: path, backend: backend)
        XCTAssertThrowsError(try other.start(), path, file: file, line: line) {
            XCTAssertEqual($0 as? SSHAgentServerError, expected, file: file, line: line)
        }
        // Stopping a server that never started must not touch the path.
        other.stop()
    }

    /// Binds a socket at `path` the way any program would. The caller
    /// closes the descriptor; the file stays behind when it does.
    private func bindSocket(at path: String, listening: Bool) throws -> Int32 {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw POSIXError(.EIO)
        }
        let address = try SSHAgentSocket.address(path: path)
        guard SSHAgentSocket.withAddress(address, { Darwin.bind(descriptor, $0, $1) }) == 0,
            !listening || Darwin.listen(descriptor, 8) == 0
        else {
            let code = errno
            Darwin.close(descriptor)
            throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
        }
        return descriptor
    }

    // MARK: The two requests

    func testListsIdentities() throws {
        let client = try connect()
        let answer = try client.request(type: AgentMessages.requestIdentities)
        XCTAssertEqual(answer.type, AgentMessages.identitiesAnswer)
        let identities = try AgentMessages.identities(in: answer.contents)
        XCTAssertEqual(identities.map(\.publicKeyBlob), keys.map(\.publicKeyBlob))
        XCTAssertEqual(identities.map(\.comment), ["first key", "made by hand"])
    }

    func testListsNothingForABackendWithoutKeys() throws {
        let path = directory.file("empty.sock")
        let empty = SSHAgentServer(socketPath: path, backend: TestBackend())
        try empty.start()
        defer { empty.stop() }
        let answer = try AgentClient(path: path).request(type: AgentMessages.requestIdentities)
        XCTAssertEqual(answer.type, AgentMessages.identitiesAnswer)
        XCTAssertEqual(answer.contents, Data([0, 0, 0, 0]))
    }

    func testSigns() throws {
        let client = try connect()
        for key in keys {
            let data = Data("data for \(key.algorithm)".utf8)
            let answer = try client.request(type: AgentMessages.signRequest, contents: signContents(key, data))
            XCTAssertEqual(answer.type, AgentMessages.signResponse)
            let signature = try AgentMessages.signature(in: answer.contents)
            XCTAssertTrue(
                try SignatureCheck.isValid(
                    signature, for: data, publicKeyBlob: key.publicKeyBlob, expectedAlgorithm: key.algorithm))
        }
        XCTAssertEqual(backend.signRequests.map(\.publicKeyBlob), keys.map(\.publicKeyBlob))
    }

    func testHandsDataAndFlagsToTheBackendUnchanged() throws {
        let client = try connect()
        let everyByte = Data((0...255).map { UInt8($0) })
        for (data, flags) in [(everyByte, UInt32(0x1234_5678)), (Data(), UInt32(4)), (Data([0]), UInt32.max)] {
            let answer = try client.request(
                type: AgentMessages.signRequest, contents: signContents(keys[0], data, flags: flags))
            XCTAssertEqual(answer.type, AgentMessages.signResponse)
            let request = try XCTUnwrap(backend.signRequests.last)
            XCTAssertEqual(request.data, data)
            XCTAssertEqual(request.flags, flags)
            XCTAssertEqual(request.publicKeyBlob, keys[0].publicKeyBlob)
        }
    }

    func testTellsTheBackendWhichProcessIsAsking() throws {
        let client = try connect()
        _ = try client.request(type: AgentMessages.requestIdentities)
        _ = try client.request(type: AgentMessages.signRequest, contents: signContents(keys[0], Data([1])))
        XCTAssertEqual(backend.identityPeers.map(\.processIdentifier), [getpid()])
        XCTAssertEqual(backend.signRequests.map(\.peer.processIdentifier), [getpid()])
    }

    // MARK: Refusals

    func testRefusalBecomesAFailureAndTheServerStaysUp() throws {
        backend.setRefusing(true)
        let client = try connect()
        let data = Data("data".utf8)
        assertFailure(try client.request(type: AgentMessages.signRequest, contents: signContents(keys[0], data)))
        XCTAssertEqual(backend.signRequests.count, 1, "the backend was asked")

        // The same connection is still in step, and new ones are served.
        XCTAssertEqual(try client.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
        assertFailure(try client.request(type: AgentMessages.signRequest, contents: signContents(keys[1], data)))
        assertServerAnswers()

        backend.setRefusing(false)
        XCTAssertEqual(
            try client.request(type: AgentMessages.signRequest, contents: signContents(keys[0], data)).type,
            AgentMessages.signResponse)
    }

    func testKeyTheBackendDoesNotHaveIsRefused() throws {
        let client = try connect()
        let stranger = SSHPrivateKey.generateEd25519(comment: "")
        assertFailure(
            try client.request(type: AgentMessages.signRequest, contents: signContents(stranger, Data([1]))))
        // The server passes on any key blob, even one that is no key.
        assertFailure(
            try client.request(
                type: AgentMessages.signRequest,
                contents: AgentMessages.signRequestContents(
                    publicKeyBlob: Data("not a key".utf8), data: Data([1]), flags: 0)))
        XCTAssertEqual(backend.signRequests.count, 2)
        assertServerAnswers()
    }

    func testEveryOtherMessageIsAnsweredWithFailure() throws {
        let client = try connect()
        var sessionBind = SSHWireWriter()
        sessionBind.writeText("session-bind@openssh.com")
        sessionBind.writeBytes([UInt8](repeating: 0x33, count: 200))
        var query = SSHWireWriter()
        query.writeText("query")

        let messages: [(type: UInt8, contents: [UInt8])] = [
            (1, []), (3, [1, 2, 3]), (7, []), (8, []), (9, []),  // protocol 1
            (17, [1, 2, 3]),  // add identity
            (18, [0, 0, 0, 1, 7]),  // remove identity
            (19, []),  // remove all identities
            (20, [1]), (21, [1]),  // smartcard
            (22, [0, 0, 0, 1, 0x70]), (23, [0, 0, 0, 1, 0x70]),  // lock, unlock
            (25, [1, 2, 3]), (26, [1]),  // add with constraints
            (27, sessionBind.bytes), (27, query.bytes), (27, []),  // extensions
            (5, []), (6, []), (12, [0, 0, 0, 0]), (14, [0, 0, 0, 0]), (28, []),  // answers, as requests
            (0, []), (2, [9]), (10, []), (15, []), (16, []), (200, [1]), (255, []),
        ]
        for (type, contents) in messages {
            assertFailure(try client.request(type: type, contents: contents), "type \(type)")
        }
        XCTAssertEqual(try client.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
        XCTAssertTrue(backend.signRequests.isEmpty)
        XCTAssertEqual(backend.identityPeers.count, 1)
    }

    // MARK: Malformed input

    func testMalformedRequestsGetAFailureAndTheConnectionStaysInStep() throws {
        let client = try connect()
        let good = signContents(keys[0], Data("data".utf8))
        var malformed: [[UInt8]] = stride(from: 0, to: good.count, by: 5).map { Array(good.prefix($0)) }
        malformed.append(good + [0])
        malformed.append(AgentMessages.signRequestContents(publicKeyBlob: Data(), data: Data([1]), flags: 0))
        malformed.append([0xff, 0xff, 0xff, 0xff, 1, 2, 3])
        malformed.append([0, 0, 0, 1, 7, 0x7f, 0xff, 0xff, 0xff])
        for contents in malformed {
            assertFailure(
                try client.request(type: AgentMessages.signRequest, contents: contents),
                "\(contents.count) bytes")
        }
        assertFailure(try client.request(type: AgentMessages.requestIdentities, contents: [0]))
        XCTAssertTrue(backend.signRequests.isEmpty, "nothing malformed reaches the backend")
        XCTAssertTrue(backend.identityPeers.isEmpty)

        XCTAssertEqual(
            try client.request(type: AgentMessages.signRequest, contents: good).type, AgentMessages.signResponse)
    }

    func testMessageOfNoBytesDropsTheClient() throws {
        let other = try connect()
        let client = try connect()
        try client.send([0, 0, 0, 0])
        XCTAssertTrue(client.isClosedByServer())
        XCTAssertEqual(try other.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
        assertServerAnswers()
    }

    func testOversizedMessageDropsTheClient() throws {
        let other = try connect()
        // The length alone is enough: nothing of the message has to arrive.
        for header: [UInt8] in [[0, 4, 0, 1], [0x7f, 0xff, 0xff, 0xff], [0x80, 0, 0, 0], [0xff, 0xff, 0xff, 0xff]] {
            let client = try connect()
            try client.send(header)
            XCTAssertTrue(client.isClosedByServer(), "\(header)")
        }

        // In the middle of good traffic: what came before is still answered.
        let client = try connect()
        XCTAssertEqual(try client.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
        try client.send(AgentClient.frame(type: AgentMessages.requestIdentities) + [0, 4, 0, 1, 11])
        XCTAssertEqual(try client.receiveMessage()?.type, AgentMessages.identitiesAnswer)
        XCTAssertTrue(client.isClosedByServer())

        // A whole message that is one byte too long.
        let sender = try connect()
        do {
            try sender.send(
                AgentClient.frame(type: 27, contents: [UInt8](repeating: 0x41, count: maximumMessageLength)))
        } catch AgentClient.Failure.closedByPeer {
            // The server hung up while we were still writing.
        }
        XCTAssertTrue(sender.isClosedByServer())

        XCTAssertEqual(try other.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
        assertServerAnswers()
    }

    func testLargestMessageIsServed() throws {
        let client = try connect()
        assertFailure(
            try client.request(
                type: 27, contents: [UInt8](repeating: 0x41, count: maximumMessageLength - 1)))

        let key = keys[0]
        let data = Data(
            repeating: 0x42, count: maximumMessageLength - 1 - 4 - key.publicKeyBlob.count - 4 - 4)
        let contents = signContents(key, data)
        XCTAssertEqual(contents.count + 1, maximumMessageLength)
        let answer = try client.request(type: AgentMessages.signRequest, contents: contents)
        XCTAssertEqual(answer.type, AgentMessages.signResponse)
        XCTAssertTrue(
            try SignatureCheck.isValid(
                AgentMessages.signature(in: answer.contents), for: data, publicKeyBlob: key.publicKeyBlob))
        XCTAssertEqual(backend.signRequests.last?.data, data)
    }

    func testClientsThatLeaveInTheMiddleOfAMessage() throws {
        let whole = AgentClient.frame(
            type: AgentMessages.signRequest, contents: signContents(keys[0], Data("data".utf8)))
        let beginnings: [[UInt8]] = [
            [], [0], [0, 0, 0], [0, 0, 0, 9], [0, 0, 0, 9, 13, 0, 0], Array(whole.dropLast()),
            [0, 3, 0xff, 0xff] + [UInt8](repeating: 1, count: 5000),
        ]
        for beginning in beginnings {
            let client = try connect()
            try client.send(beginning)
            client.close()
        }
        assertServerAnswers()
        XCTAssertTrue(backend.signRequests.isEmpty)
    }

    /// Writing an answer to a client that has gone must cost the server
    /// nothing but that connection. Without care, the write raises SIGPIPE
    /// and ends the process.
    func testClientsThatDoNotWaitForTheirAnswer() throws {
        // Test runners sometimes ignore SIGPIPE. Here it has to be deadly,
        // or the test would pass for the wrong reason.
        let previous = signal(SIGPIPE, SIG_DFL)
        defer { signal(SIGPIPE, previous) }

        let sign = AgentClient.frame(
            type: AgentMessages.signRequest, contents: signContents(keys[0], Data("data".utf8)))
        let list = AgentClient.frame(type: AgentMessages.requestIdentities)
        // Answered as soon as it is read, which is after the client left:
        // what was sent before a close still arrives.
        let unsupported = AgentClient.frame(type: 27)
        for round in 0..<200 {
            let client = try connect()
            switch round % 4 {
            case 0: try client.send(unsupported)
            case 1: try client.send(unsupported + list + sign)
            case 2: try client.send(list + sign + unsupported)
            default: try client.send([[UInt8]](repeating: unsupported, count: 500).flatMap { $0 })
            }
            client.close()
        }
        assertServerAnswers()
    }

    func testSocketOptions() throws {
        let previous = signal(SIGPIPE, SIG_DFL)
        defer { signal(SIGPIPE, previous) }

        var pair: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair), 0)
        defer { Darwin.close(pair[0]) }

        XCTAssertTrue(SSHAgentSocket.prepare(pair[0]))
        XCTAssertNotEqual(fcntl(pair[0], F_GETFL) & O_NONBLOCK, 0, "reads and writes never wait")
        XCTAssertNotEqual(fcntl(pair[0], F_GETFD) & FD_CLOEXEC, 0, "child processes do not inherit it")
        var byte: UInt8 = 1
        XCTAssertEqual(Darwin.read(pair[0], &byte, 1), -1)
        XCTAssertEqual(errno, EAGAIN)

        // With the peer gone, writing is an error and not a signal.
        XCTAssertTrue(SSHAgentSocket.disableSIGPIPE(pair[0]))
        Darwin.close(pair[1])
        XCTAssertEqual(Darwin.write(pair[0], &byte, 1), -1)
        XCTAssertEqual(errno, EPIPE)

        XCTAssertFalse(SSHAgentSocket.prepare(-1))
        XCTAssertFalse(SSHAgentSocket.disableSIGPIPE(-1))
    }

    /// Noise on many connections, as plain bytes and inside frames.
    func testNoiseDoesNotStopTheServer() throws {
        var generator = SystemRandomNumberGenerator()
        for round in 0..<300 {
            let client = try connect()
            let noise = (0..<Int.random(in: 1...300, using: &generator)).map { _ in
                UInt8.random(in: 0...255, using: &generator)
            }
            switch round % 3 {
            case 0:
                // Most often an absurd length, which gets the client dropped.
                // The server may hang up while we are still writing.
                try? client.send(noise)
            case 1:
                assertFailure(try client.request(type: AgentMessages.signRequest, contents: noise), "round \(round)")
            default:
                let type = UInt8.random(in: 0...255, using: &generator)
                assertFailure(try client.request(type: type, contents: noise), "round \(round), type \(type)")
            }
            client.close()
        }
        XCTAssertTrue(backend.signRequests.isEmpty)
        assertServerAnswers()
    }

    // MARK: Order and pace

    func testRequestsSentTogetherAreAnsweredInOrder() throws {
        let client = try connect()
        var bytes: [UInt8] = []
        var expected: [UInt8] = []
        for round in 0..<200 {
            switch round % 4 {
            case 0:
                bytes += AgentClient.frame(type: AgentMessages.requestIdentities)
                expected.append(AgentMessages.identitiesAnswer)
            case 1:
                bytes += AgentClient.frame(type: 27, contents: [1, 2, 3])
                expected.append(AgentMessages.failure)
            case 2:
                bytes += AgentClient.frame(
                    type: AgentMessages.signRequest,
                    contents: signContents(keys[0], Data("message \(round)".utf8)))
                expected.append(AgentMessages.signResponse)
            default:
                bytes += AgentClient.frame(type: AgentMessages.signRequest, contents: [0])
                expected.append(AgentMessages.failure)
            }
        }
        try client.send(bytes)
        for (round, type) in expected.enumerated() {
            let answer = try XCTUnwrap(try client.receiveMessage(), "answer \(round)")
            XCTAssertEqual(answer.type, type, "answer \(round)")
            if type == AgentMessages.signResponse {
                // Each signature answers the request in its own place.
                XCTAssertTrue(
                    try SignatureCheck.isValid(
                        AgentMessages.signature(in: answer.contents), for: Data("message \(round)".utf8),
                        publicKeyBlob: keys[0].publicKeyBlob),
                    "answer \(round)")
            }
        }
    }

    func testMessageArrivingOneByteAtATime() throws {
        let client = try connect()
        let data = Data("slowly".utf8)
        for byte in AgentClient.frame(type: AgentMessages.signRequest, contents: signContents(keys[0], data)) {
            try client.send([byte])
            usleep(200)
        }
        let answer = try XCTUnwrap(try client.receiveMessage())
        XCTAssertEqual(answer.type, AgentMessages.signResponse)
        XCTAssertTrue(
            try SignatureCheck.isValid(
                AgentMessages.signature(in: answer.contents), for: data, publicKeyBlob: keys[0].publicKeyBlob))
        XCTAssertEqual(backend.signRequests.count, 1)
    }

    func testManyClientsAtOnce() {
        let path: String = socketPath
        let keys = keys
        let problems = Problems()
        DispatchQueue.concurrentPerform(iterations: 24) { index in
            do {
                let client = try AgentClient(path: path)
                for round in 0..<25 {
                    let key = keys[(index + round) % keys.count]
                    let data = Data("client \(index), round \(round)".utf8)
                    let signed = try client.request(
                        type: AgentMessages.signRequest,
                        contents: AgentMessages.signRequestContents(
                            publicKeyBlob: key.publicKeyBlob, data: data, flags: 0))
                    guard signed.type == AgentMessages.signResponse,
                        try SignatureCheck.isValid(
                            AgentMessages.signature(in: signed.contents), for: data,
                            publicKeyBlob: key.publicKeyBlob)
                    else {
                        problems.add("client \(index), round \(round): wrong answer to a sign request")
                        return
                    }
                    let listed = try client.request(type: AgentMessages.requestIdentities)
                    guard listed.type == AgentMessages.identitiesAnswer else {
                        problems.add("client \(index), round \(round): wrong answer to a list request")
                        return
                    }
                }
            } catch {
                problems.add("client \(index): \(error)")
            }
        }
        XCTAssertEqual(problems.all, [])
        XCTAssertEqual(backend.signRequests.count, 24 * 25)
    }

    func testClientThatDoesNotReadItsAnswersHoldsUpNobody() throws {
        let greedy = try connect()
        // Many times more answers than the socket buffers hold, whatever
        // size they have on this machine.
        let answerLength = try greedy.request(type: AgentMessages.requestIdentities).contents.count + 5
        let count = max(5_000, 8 * greedy.bufferSize / answerLength)
        var requests: [UInt8] = []
        for _ in 0..<count {
            requests += AgentClient.frame(type: AgentMessages.requestIdentities)
        }
        // The answers come to far more than a socket holds, and nobody is
        // reading them.
        try greedy.send(requests)
        for _ in 0..<3 {
            assertServerAnswers()
        }
        // The server did not run ahead and collect the answers in memory.
        XCTAssertLessThan(backend.identityPeers.count, count)

        // They are all delivered once the client starts reading.
        for index in 0..<count {
            guard let answer = try greedy.receiveMessage(), answer.type == AgentMessages.identitiesAnswer else {
                return XCTFail("answer \(index) is missing")
            }
        }
        XCTAssertEqual(try greedy.request(type: 27).type, AgentMessages.failure)
    }

    // MARK: Slow backend calls

    func testSlowBackendCallHoldsUpNobodyElse() throws {
        let gate = Gate()
        backend.setSignGate(gate)
        defer { gate.open() }

        let waiting = try connect()
        try waiting.send(type: AgentMessages.signRequest, contents: signContents(keys[0], Data("slow".utf8)))
        waitUntil("the backend was asked") { backend.signStartedCount == 1 }

        // Other clients are served while that call is waiting for approval.
        for _ in 0..<5 {
            let other = try connect()
            XCTAssertEqual(try other.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
            assertFailure(try other.request(type: 27))
        }
        waiting.setReceiveTimeout(0.2)
        XCTAssertThrowsError(try waiting.receiveMessage(), "no answer before the backend gives one") {
            XCTAssertEqual($0 as? AgentClient.Failure, .timedOut)
        }

        gate.open()
        waiting.setReceiveTimeout(30)
        XCTAssertEqual(try waiting.receiveMessage()?.type, AgentMessages.signResponse)
    }

    func testRequestsBehindASlowOneWaitTheirTurn() throws {
        let gate = Gate()
        backend.setSignGate(gate)
        defer { gate.open() }

        let client = try connect()
        try client.send(
            AgentClient.frame(type: AgentMessages.signRequest, contents: signContents(keys[0], Data("first".utf8)))
                + AgentClient.frame(type: AgentMessages.requestIdentities)
                + AgentClient.frame(type: 27))
        waitUntil("the backend was asked") { backend.signStartedCount == 1 }
        usleep(50_000)
        XCTAssertTrue(backend.identityPeers.isEmpty, "one request at a time for each connection")

        gate.open()
        XCTAssertEqual(try client.receiveMessage()?.type, AgentMessages.signResponse)
        XCTAssertEqual(try client.receiveMessage()?.type, AgentMessages.identitiesAnswer)
        XCTAssertEqual(try client.receiveMessage()?.type, AgentMessages.failure)
    }

    func testClientLeavingCancelsItsBackendCall() throws {
        let gate = Gate()
        backend.setSignGate(gate)
        defer { gate.open() }

        let client = try connect()
        try client.send(type: AgentMessages.signRequest, contents: signContents(keys[0], Data("data".utf8)))
        waitUntil("the backend was asked") { backend.signStartedCount == 1 }
        XCTAssertEqual(backend.cancellationCount, 0)

        client.close()
        waitUntil("the call was cancelled") { backend.cancellationCount == 1 }
        assertServerAnswers()
    }

    // MARK: Starting and stopping

    func testStopDisconnectsClientsCancelsCallsAndRemovesTheSocket() throws {
        let gate = Gate()
        backend.setSignGate(gate)
        defer { gate.open() }

        let busy = try connect()
        try busy.send(type: AgentMessages.signRequest, contents: signContents(keys[0], Data("data".utf8)))
        let idle = try connect()
        XCTAssertEqual(try idle.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
        waitUntil("the backend was asked") { backend.signStartedCount == 1 }
        XCTAssertTrue(exists(socketPath))

        server.stop()

        XCTAssertFalse(exists(socketPath), "the socket file is gone when stop() returns")
        XCTAssertThrowsError(try connect()) {
            XCTAssertEqual($0 as? AgentClient.Failure, .system(ENOENT))
        }
        XCTAssertTrue(busy.isClosedByServer(within: 5))
        XCTAssertTrue(idle.isClosedByServer(within: 5))
        waitUntil("the call was cancelled") { backend.cancellationCount == 1 }
    }

    func testStopTwiceAndStartAgain() throws {
        server.stop()
        server.stop()
        XCTAssertFalse(exists(socketPath))

        try server.start()
        assertServerAnswers()
        XCTAssertThrowsError(try server.start()) {
            XCTAssertEqual($0 as? SSHAgentServerError, .alreadyRunning)
        }
        assertServerAnswers()

        for _ in 0..<10 {
            server.stop()
            try server.start()
        }
        assertServerAnswers()
    }

    func testReleasingTheServerStopsIt() throws {
        let path = directory.file("released.sock")
        var other: SSHAgentServer? = SSHAgentServer(socketPath: path, backend: backend)
        try other?.start()
        XCTAssertTrue(exists(path))
        let client = try AgentClient(path: path)
        XCTAssertEqual(try client.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)

        other = nil
        XCTAssertFalse(exists(path))
        XCTAssertTrue(client.isClosedByServer(within: 5))
    }

    func testStopWhileClientsAreBusy() throws {
        let path: String = socketPath
        let key = keys[0]
        let served = Problems()
        let clients = DispatchGroup()
        for index in 0..<8 {
            DispatchQueue.global().async(group: clients) {
                let contents = AgentMessages.signRequestContents(
                    publicKeyBlob: key.publicKeyBlob, data: Data("client \(index)".utf8), flags: 0)
                // Keep asking until there is no server to connect to.
                while let client = try? AgentClient(path: path, timeout: 10) {
                    while (try? client.request(type: AgentMessages.signRequest, contents: contents))?.type
                        == AgentMessages.signResponse
                    {
                        served.add("")
                    }
                    client.close()
                }
            }
        }
        waitUntil("the clients are being served") { served.all.count >= 200 }
        server.stop()
        XCTAssertEqual(clients.wait(timeout: .now() + 30), .success, "a client is stuck")
        XCTAssertFalse(exists(socketPath))
    }

    // MARK: The socket file

    func testSocketFileIsPrivateWhateverTheUmask() throws {
        func mode(of path: String) -> mode_t {
            var status = stat()
            return lstat(path, &status) == 0 ? status.st_mode : 0
        }
        XCTAssertEqual(mode(of: socketPath), S_IFSOCK | 0o600)

        for mask: mode_t in [0, 0o022, 0o777] {
            let path = directory.file("mask-\(mask).sock")
            let other = SSHAgentServer(socketPath: path, backend: backend)
            let previous = umask(mask)
            let started = Result { try other.start() }
            // The umask belongs to the whole process; the server must not
            // have changed it.
            XCTAssertEqual(umask(previous), mask)
            XCTAssertNoThrow(try started.get(), "umask \(String(mask, radix: 8))")
            XCTAssertEqual(mode(of: path), S_IFSOCK | 0o600, "umask \(String(mask, radix: 8))")
            assertServerAnswers(at: path)
            other.stop()
        }
    }

    func testReplacesASocketFileNobodyListensOn() throws {
        let path = directory.file("stale.sock")
        Darwin.close(try bindSocket(at: path, listening: false))
        XCTAssertTrue(exists(path), "the test needs a leftover socket file")

        let other = SSHAgentServer(socketPath: path, backend: backend)
        try other.start()
        defer { other.stop() }
        assertServerAnswers(at: path)
    }

    func testRefusesToStartWhereAServerAnswers() throws {
        assertStartFails(at: socketPath, with: .addressInUse)
        XCTAssertTrue(exists(socketPath), "the running server keeps its socket")
        assertServerAnswers()

        // The same for a listener that is not one of ours.
        let path = directory.file("foreign.sock")
        let descriptor = try bindSocket(at: path, listening: true)
        defer { Darwin.close(descriptor) }
        assertStartFails(at: path, with: .addressInUse)
        XCTAssertTrue(exists(path))
    }

    func testLeavesAlonePathsThatAreNotSockets() throws {
        let filePath = try directory.write(Data("precious".utf8), to: "file")
        let folderPath = directory.file("folder")
        try FileManager.default.createDirectory(atPath: folderPath, withIntermediateDirectories: false)
        let linkPath = directory.file("link")
        try FileManager.default.createSymbolicLink(atPath: linkPath, withDestinationPath: filePath)
        // A link to a socket is not a socket either, live or not.
        let socketLinkPath = directory.file("socket-link")
        try FileManager.default.createSymbolicLink(atPath: socketLinkPath, withDestinationPath: socketPath)
        let danglingPath = directory.file("dangling")
        try FileManager.default.createSymbolicLink(
            atPath: danglingPath, withDestinationPath: directory.file("nothing"))

        for path in [filePath, folderPath, linkPath, socketLinkPath, danglingPath] {
            assertStartFails(at: path, with: .pathIsNotASocket)
            XCTAssertTrue(exists(path), path)
        }
        XCTAssertEqual(try String(contentsOfFile: filePath, encoding: .utf8), "precious")
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: linkPath), filePath)
        XCTAssertFalse(exists(directory.file("nothing")))
        assertServerAnswers()
    }

    func testReportsWhyTheSocketCannotBeMade() {
        let path = directory.file("missing/agent.sock")
        assertStartFails(at: path, with: .system(operation: "bind the socket", code: ENOENT))
        XCTAssertFalse(exists(path))
    }

    func testSocketPathLength() throws {
        let limit = SSHAgentSocket.maximumPathLength
        XCTAssertEqual(limit, 103)
        let prefix = directory.path + "/"
        let longest = prefix + String(repeating: "s", count: limit - prefix.utf8.count)
        let tooLong = longest + "s"
        // Counted in bytes, not characters.
        let tooLongInBytes = prefix + String(repeating: "ş", count: (limit - prefix.utf8.count) / 2 + 1)
        XCTAssertLessThan(tooLongInBytes.count, limit)

        for path in ["", tooLong, tooLongInBytes, prefix + "a\u{0}b"] {
            assertStartFails(at: path, with: .invalidSocketPath(maximumLength: limit))
            XCTAssertFalse(exists(path))
        }

        let other = SSHAgentServer(socketPath: longest, backend: backend)
        try other.start()
        defer { other.stop() }
        assertServerAnswers(at: longest)
    }

    // MARK: Limits

    func testClientsBeyondTheLimitAreTurnedAway() throws {
        var limits = SSHAgentLimits()
        limits.maximumClients = 4
        let path = directory.file("limited.sock")
        let limited = SSHAgentServer(socketPath: path, backend: backend, limits: limits)
        try limited.start()
        defer { limited.stop() }

        var clients = try (0..<4).map { _ in try AgentClient(path: path) }
        for client in clients {
            XCTAssertEqual(try client.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
        }
        for _ in 0..<3 {
            XCTAssertTrue(try AgentClient(path: path).isClosedByServer())
        }
        // Those who were there first are not disturbed.
        for client in clients {
            XCTAssertEqual(try client.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
        }

        // A place that is given up can be taken again.
        clients.removeLast().close()
        waitUntil("a new client is served") {
            guard let client = try? AgentClient(path: path, timeout: 5) else {
                return false
            }
            return (try? client.request(type: AgentMessages.requestIdentities))?.type
                == AgentMessages.identitiesAnswer
        }
    }

    func testAnswersTooLargeForAMessageBecomeFailures() throws {
        let client = try connect()
        let request = signContents(keys[0], Data([1]))

        backend.setSignatureOverride(Data(repeating: 7, count: maximumMessageLength - 5))
        let largest = try client.request(type: AgentMessages.signRequest, contents: request)
        XCTAssertEqual(largest.type, AgentMessages.signResponse)
        XCTAssertEqual(try AgentMessages.signature(in: largest.contents).count, maximumMessageLength - 5)

        backend.setSignatureOverride(Data(repeating: 7, count: maximumMessageLength - 4))
        assertFailure(try client.request(type: AgentMessages.signRequest, contents: request))
        backend.setSignatureOverride(nil)

        backend.setExtraIdentities([
            SSHAgentIdentity(
                publicKeyBlob: keys[0].publicKeyBlob,
                comment: String(repeating: "x", count: maximumMessageLength))
        ])
        assertFailure(try client.request(type: AgentMessages.requestIdentities), "a list that does not fit")
        backend.setExtraIdentities([])
        XCTAssertEqual(try client.request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
    }

    /// The kernel opens every descriptor a client sends along, in this
    /// process, whether the server asks for them or not. They have to be
    /// closed, or a client can use up all the server may have.
    func testDescriptorsAClientSendsAlongAreClosedAndItIsDropped() throws {
        func cycle(_ count: Int, with bytes: [UInt8]) throws {
            let client = try connect()
            XCTAssertEqual(client.send(bytes, withDescriptors: count), bytes.count)
            XCTAssertTrue(client.isClosedByServer(), "a client that sent \(count) descriptors is still served")
            client.close()
        }
        // Once before counting, for whatever the first use opens for good.
        try cycle(1, with: [0])
        var before = openFileDescriptorCount()
        waitUntil("the first connection is gone") {
            let now = openFileDescriptorCount()
            defer { before = now }
            return now == before
        }
        for count in [1, 8, 9, 64, 200, 254] {
            // With the first byte of a message, and in the middle of one.
            try cycle(count, with: [0])
            try cycle(count, with: [0, 0, 0, 9, AgentMessages.signRequest, 1, 2])
        }
        waitUntil("every descriptor that was sent is closed") { openFileDescriptorCount() == before }
        // And the server goes on serving the others.
        XCTAssertEqual(try connect().request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
    }

    func testNoFileDescriptorsAreLeftOpen() throws {
        let path = directory.file("cycle.sock")
        let filePath = try directory.write(Data(), to: "plain-file")
        func cycle() throws {
            let other = SSHAgentServer(socketPath: path, backend: backend)
            try other.start()
            let clients = try (0..<6).map { _ in try AgentClient(path: path) }
            XCTAssertEqual(try clients[0].request(type: AgentMessages.requestIdentities).type, AgentMessages.identitiesAnswer)
            try clients[1].send([0, 0, 0, 0])
            XCTAssertTrue(clients[1].isClosedByServer())
            try clients[2].send(type: AgentMessages.signRequest, contents: signContents(keys[0], Data([1])))
            try clients[3].send([0, 0])
            clients[4].close()
            // Starts that fail must not leave anything open either.
            assertStartFails(at: path, with: .addressInUse)
            assertStartFails(at: filePath, with: .pathIsNotASocket)
            assertStartFails(
                at: directory.file("missing/agent.sock"),
                with: .system(operation: "bind the socket", code: ENOENT))
            other.stop()
            for client in clients {
                client.close()
            }
        }

        // Once before counting, for whatever the first use opens for good.
        try cycle()
        let before = openFileDescriptorCount()
        for _ in 0..<25 {
            try cycle()
        }
        XCTAssertEqual(openFileDescriptorCount(), before)
    }
}

/// Collects messages from several threads.
private final class Problems: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String] = []

    func add(_ item: String) {
        lock.withLock { items.append(item) }
    }

    var all: [String] {
        lock.withLock { items }
    }
}
