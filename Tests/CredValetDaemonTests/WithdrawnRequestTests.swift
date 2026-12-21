import XCTest
import CredValetCore
@testable import CredValetDaemon

/// An approver that keeps what it is asked until a test answers it, and
/// notes when the daemon takes a question back.
///
/// A question that was taken back can still be answered, the way a person
/// may click a moment too late. Nothing may come of such an answer.
final class HoldingApprover: Approver, @unchecked Sendable {
    let name = "test"
    let confirmsPresence = false
    private let lock = NSLock()
    private var holding = false
    private var seenRequests: [ApprovalRequest] = []
    private var seenPrompts: [SecretPrompt] = []
    private var decisions: [CheckedContinuation<ApprovalDecision, Never>] = []
    private var values: [CheckedContinuation<Data?, Never>] = []
    private var takenBack = 0

    var requests: [ApprovalRequest] { lock.withLock { seenRequests } }
    var prompts: [SecretPrompt] { lock.withLock { seenPrompts } }
    /// How many questions arrived since `hold()`.
    var asked: Int { lock.withLock { seenRequests.count + seenPrompts.count } }
    /// How many of them the daemon took back.
    var withdrawn: Int { lock.withLock { takenBack } }

    /// From here on a question waits for `answer` or `type`. Before, every
    /// one gets a yes at once, so that a test can set its vault up.
    func hold() {
        lock.withLock { holding = true }
    }

    func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let held = lock.withLock { () -> Bool in
                    guard holding else { return false }
                    seenRequests.append(request)
                    decisions.append(continuation)
                    return true
                }
                if !held { continuation.resume(returning: .approved(remember: false)) }
            }
        } onCancel: {
            lock.withLock { takenBack += 1 }
        }
    }

    func promptForSecret(_ prompt: SecretPrompt) async -> Data? {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let held = lock.withLock { () -> Bool in
                    guard holding else { return false }
                    seenPrompts.append(prompt)
                    values.append(continuation)
                    return true
                }
                if !held { continuation.resume(returning: nil) }
            }
        } onCancel: {
            lock.withLock { takenBack += 1 }
        }
    }

    /// Answers the oldest question that is still held, whether or not the
    /// daemon still wants to know.
    func answer(_ decision: ApprovalDecision) {
        let continuation = lock.withLock { decisions.isEmpty ? nil : decisions.removeFirst() }
        continuation?.resume(returning: decision)
    }

    /// Types a value at the oldest prompt that is still held.
    func type(_ value: Data?) {
        let continuation = lock.withLock { values.isEmpty ? nil : values.removeFirst() }
        continuation?.resume(returning: value)
    }

    /// Lets go of everything, so that no thread of the daemon is left
    /// waiting when a test ends.
    func release() {
        let (pending, typed) = lock.withLock { () -> ([CheckedContinuation<ApprovalDecision, Never>], [CheckedContinuation<Data?, Never>]) in
            defer {
                decisions = []
                values = []
                holding = false
            }
            return (decisions, values)
        }
        for continuation in pending { continuation.resume(returning: .denied(reason: "declined")) }
        for continuation in typed { continuation.resume(returning: nil) }
    }
}

/// A client that sends one request and is then free to leave without
/// waiting for the answer, as a program does that is killed.
final class DepartingClient {
    let descriptor: Int32
    private var open = true

    init<Op: Request>(_ operation: Op, paths: CredValetPaths, descriptors: [Int32] = []) throws {
        descriptor = try UnixSocket.connect(to: paths.socket.path)
        // A reply that does not come fails the test. It does not hang it.
        var patience = timeval(tv_sec: 8, tv_usec: 0)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &patience, socklen_t(MemoryLayout<timeval>.size))
        try Wire.send(try CredValetJSON.encode(RequestEnvelope(operation)), on: descriptor, descriptors: descriptors)
    }

    deinit { leave() }

    /// Closes the connection.
    func leave() {
        if open { close(descriptor) }
        open = false
    }

    /// The answer, for a client that stayed.
    func reply<Op: Request>(_ type: Op.Type) throws -> Op.Reply {
        guard let (payload, received) = try Wire.receive(on: descriptor) else {
            throw CredValetError.unavailable("the daemon closed the connection")
        }
        for descriptor in received { close(descriptor) }
        let reply = try CredValetJSON.decode(ReplyEnvelope<Op.Reply>.self, from: payload)
        if let error = reply.error { throw error }
        guard let result = reply.result else { throw CredValetError.failed("the daemon sent an empty reply") }
        return result
    }
}

/// A request that waits for a person is taken back when the client that
/// made it goes away: the approver is told, a late answer does nothing,
/// and the log says why. A client that is there and waits is left alone.
final class WithdrawnRequestTests: XCTestCase {
    private var harness: Harness!
    private var approver: HoldingApprover!
    private var server: EchoServer!
    private let ref = "demo/local"

    /// A daemon with one record, whose approver holds every question from
    /// here on.
    private func start(sshAgent: Bool = false, proxy: Bool = false) throws {
        approver = HoldingApprover()
        harness = try Harness(sshAgent: sshAgent, proxy: proxy, approver: approver)
        server = try EchoServer()
        // Some of these hand it to a command, which has to be said for
        // a record that can be sent in requests.
        try harness.add(ref, hosts: [server.origin], auth: .bearer, allowEnvironment: true)
        approver.hold()
    }

    override func tearDown() {
        approver?.release()
        server?.stop()
        harness?.stop()
    }

    /// Waits until `condition` holds and says how long that took, or
    /// fails after `timeout` seconds.
    @discardableResult
    private func wait(
        _ what: String, timeout: TimeInterval = 5, file: StaticString = #filePath, line: UInt = #line,
        _ condition: () -> Bool
    ) -> TimeInterval {
        let start = Date()
        while !condition() {
            guard Date().timeIntervalSince(start) < timeout else {
                XCTFail("\(what) did not happen within \(timeout) s", file: file, line: line)
                return timeout
            }
            usleep(10_000)
        }
        return Date().timeIntervalSince(start)
    }

    /// Long enough for a late answer to have done whatever it would do.
    private func settle() {
        usleep(400_000)
    }

    private var log: [AuditEntry] { harness.daemon.owner.auditEntries(limit: 10_000) }

    /// Asserts that the log's last entry says a request was refused
    /// because the one who made it was gone.
    private func assertLoggedAsGone(
        _ operation: String, records: [String], file: StaticString = #filePath, line: UInt = #line
    ) {
        guard let entry = log.last else { return XCTFail("the log is empty", file: file, line: line) }
        XCTAssertEqual(entry.operation, operation, file: file, line: line)
        XCTAssertEqual(entry.records, records, file: file, line: line)
        XCTAssertEqual(entry.outcome, .denied, file: file, line: line)
        XCTAssertEqual(entry.detail, "the requester went away", file: file, line: line)
    }

    private func request(_ path: String = "/v1/models") throws -> HTTPCall {
        HTTPCall(ref: try Ref(ref), url: server.origin + path)
    }

    // MARK: A client that goes away

    func testARequestIsTakenBackWhenItsClientGoesAway() throws {
        try start()
        let client = try DepartingClient(try request(), paths: harness.paths)
        wait("the person is asked") { approver.asked == 1 }
        let entries = log.count

        client.leave()
        let took = wait("the request is taken back", timeout: 4) { approver.withdrawn == 1 }
        XCTAssertLessThan(took, 1.5, "about a second at most")
        wait("the refusal is in the log") { log.count == entries + 1 }
        assertLoggedAsGone("http", records: [ref])

        // The person clicks a moment too late, and asks for it to be
        // remembered. Nothing is sent and nothing is remembered.
        approver.answer(.approved(remember: true))
        settle()
        XCTAssertTrue(server.received.isEmpty, "a request was sent for a client that had gone")
        XCTAssertTrue(harness.daemon.owner.grants().isEmpty)
        XCTAssertEqual(log.count, entries + 1)
    }

    func testAClientThatStaysIsNotDisturbed() throws {
        try start()
        let client = try DepartingClient(try request(), paths: harness.paths)
        wait("the person is asked") { approver.asked == 1 }
        // The connection is looked at several times in this while.
        usleep(1_300_000)
        XCTAssertEqual(approver.withdrawn, 0)
        approver.answer(.approved(remember: false))
        XCTAssertEqual(try client.reply(HTTPCall.self).status, 200)
        XCTAssertEqual(server.received.count, 1)

        // One that has said all it has to say and closed its sending side
        // is still there to hear the answer.
        let quiet = try DepartingClient(try request("/v1/quiet"), paths: harness.paths)
        XCTAssertEqual(shutdown(quiet.descriptor, SHUT_WR), 0)
        wait("the person is asked") { approver.asked == 2 }
        usleep(1_300_000)
        XCTAssertEqual(approver.withdrawn, 0)
        approver.answer(.approved(remember: false))
        XCTAssertEqual(try quiet.reply(HTTPCall.self).status, 200)
        XCTAssertEqual(server.received.last?.target, "/v1/quiet")
    }

    func testACommandIsNotStartedForAClientThatWentAway() throws {
        try start()
        let marker = harness.home.appendingPathComponent("it-ran").path
        let input = try Pipe.make(), output = try Pipe.make(), error = try Pipe.make()
        let all = Descriptors([input.read, input.write, output.read, output.write, error.read, error.write])
        defer { all.closeAll() }
        let run = Run(
            arguments: ["/usr/bin/touch", marker], directory: "/tmp", environment: ["PATH": "/usr/bin:/bin"],
            bindings: [EnvBinding(name: "KEY", pointer: try SecretPointer(ref))], mode: .environment)
        let client = try DepartingClient(run, paths: harness.paths, descriptors: [input.read, output.write, error.write])
        wait("the person is asked") { approver.asked == 1 }

        client.leave()
        wait("the request is taken back", timeout: 4) { approver.withdrawn == 1 }
        wait("the refusal is in the log") { log.last?.operation == "run" }
        assertLoggedAsGone("run", records: [ref])

        approver.answer(.approved(remember: false))
        settle()
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker), "the command ran for a client that had gone")
    }

    func testAPromptForAValueIsTakenBackToo() throws {
        try start()
        // `add --ask`: the person is asked to type the value of a new record.
        let adding = try DepartingClient(
            Add(record: RecordDraft(ref: try Ref("demo/new")), secrets: [SecretInput(source: .prompt)]),
            paths: harness.paths)
        wait("the person is asked for the value") { approver.prompts.count == 1 }
        // The record this test starts with was added too, and its entry
        // is the log's last until the refusal is written.
        let entries = log.count
        adding.leave()
        wait("the prompt is taken back", timeout: 4) { approver.withdrawn == 1 }
        wait("the refusal is in the log") { log.count > entries }
        assertLoggedAsGone("add", records: ["demo/new"])

        approver.type(Data("typed-FAKE-value-0000000001".utf8))
        settle()
        XCTAssertEqual(harness.daemon.owner.records().map(\.ref.path), [ref], "a value typed too late was stored")

        // `set --ask`: a new value for a record that is there.
        let before = try harness.daemon.owner.record(try Ref(ref))
        let setting = try DepartingClient(
            SetSecret(ref: try Ref(ref), secret: SecretInput(source: .prompt)), paths: harness.paths)
        wait("the person is asked for the value") { approver.prompts.count == 2 }
        setting.leave()
        wait("the prompt is taken back", timeout: 4) { approver.withdrawn == 2 }
        wait("the refusal is in the log") { log.last?.operation == "setSecret" }
        assertLoggedAsGone("setSecret", records: [ref])

        approver.type(Data("typed-FAKE-value-0000000002".utf8))
        settle()
        XCTAssertEqual(try harness.daemon.owner.record(try Ref(ref)), before, "the value was replaced for a client that had gone")
    }

    func testAChangeIsNotMadeForAClientThatWentAway() throws {
        try start()
        let before = try harness.daemon.owner.record(try Ref(ref))
        var title = RecordChanges()
        title.title = "Changed"
        let rule = AddRule(host: "*", rule: try AccessRule(parsing: "deny DELETE /v1/**"))
        let changes: [(operation: String, records: [String], client: () throws -> DepartingClient)] = [
            ("addRule", [], { try DepartingClient(rule, paths: self.harness.paths) }),
            ("edit", [ref], { try DepartingClient(Edit(ref: try Ref(self.ref), changes: title), paths: self.harness.paths) }),
            ("remove", [ref], { try DepartingClient(Remove(ref: try Ref(self.ref)), paths: self.harness.paths) }),
            ("startSession", [ref], {
                try DepartingClient(StartSession(refs: [try Ref(self.ref)], duration: 600), paths: self.harness.paths)
            }),
        ]
        for (index, change) in changes.enumerated() {
            let client = try change.client()
            wait("the person is asked about \(change.operation)") { approver.asked == index + 1 }
            client.leave()
            wait("\(change.operation) is taken back", timeout: 4) { approver.withdrawn == index + 1 }
            wait("the refusal is in the log") { log.last?.operation == change.operation }
            assertLoggedAsGone(change.operation, records: change.records)
            // A yes that comes too late.
            approver.answer(.approved(remember: false))
        }
        settle()
        XCTAssertTrue(harness.daemon.owner.rules().isEmpty)
        XCTAssertEqual(try harness.daemon.owner.record(try Ref(ref)), before)
        XCTAssertTrue(harness.daemon.owner.grants().isEmpty)
    }

    // MARK: The SSH agent and the proxy

    func testASignatureIsNotWaitedForOnceTheProgramIsGone() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: "/usr/bin/ssh-keygen"), "needs ssh-keygen")
        approver = HoldingApprover()
        harness = try Harness(sshAgent: true, approver: approver)
        let scratch = harness.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        let info = try harness.call(Add(
            record: RecordDraft(ref: try Ref("keys/signing")),
            secrets: [SecretInput(field: "privateKey", source: .generateSSHKey)]))
        let publicKey = try XCTUnwrap(info.fields.first { $0.name == "publicKey" }?.value)
        let message = scratch.appendingPathComponent("message.txt")
        try "hello".write(to: message, atomically: true, encoding: .utf8)
        let key = scratch.appendingPathComponent("signing.pub")
        try (publicKey + "\n").write(to: key, atomically: true, encoding: .utf8)
        approver.hold()

        let signing = Process()
        signing.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        signing.arguments = ["-Y", "sign", "-n", "file", "-U", "-f", key.path, message.path]
        signing.environment = [
            "PATH": "/usr/bin:/bin", "HOME": scratch.path, "LC_ALL": "C",
            "SSH_AUTH_SOCK": harness.paths.sshAgentSocket.path,
        ]
        signing.currentDirectoryURL = scratch
        signing.standardInput = FileHandle.nullDevice
        signing.standardOutput = FileHandle.nullDevice
        signing.standardError = FileHandle.nullDevice
        try signing.run()
        defer { if signing.isRunning { signing.terminate() } }
        wait("the person is asked") { approver.asked == 1 }
        XCTAssertEqual(approver.requests.first?.action, "sign a file with the SSH key keys/signing")

        // Our own child, and nobody else's.
        signing.terminate()
        signing.waitUntilExit()
        wait("the request is taken back", timeout: 4) { approver.withdrawn == 1 }
        wait("the refusal is in the log") { log.last?.operation == "ssh" }
        assertLoggedAsGone("ssh", records: ["keys/signing"])

        approver.answer(.approved(remember: true))
        settle()
        XCTAssertTrue(harness.daemon.owner.grants().isEmpty, "a late yes left an approval behind")
        XCTAssertFalse(FileManager.default.fileExists(atPath: message.path + ".sig"))
    }

    func testARequestThroughTheProxyIsTakenBackWhenTheCommandGivesUp() throws {
        let curl = "/usr/bin/curl"
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: curl), "needs curl")
        approver = HoldingApprover()
        harness = try Harness(proxy: true, approver: approver)
        server = try EchoServer()
        // A record whose rule has a person asked about every request,
        // also one from a command that was approved.
        try harness.add(ref, hosts: [server.origin], auth: .bearer, rules: [try AccessRule(parsing: "ask GET /v1/**")])
        approver.hold()

        // curl gives up on its request after a second and goes on.
        let finished = DispatchSemaphore(value: 0)
        let harness = self.harness!
        let origin = server.origin
        Thread.detachNewThread {
            _ = try? harness.run(
                ["/bin/sh", "-c", "\(curl) -sS --max-time 1 -H \"Authorization: Bearer $KEY\" '\(origin)/v1/models'; true"],
                bindings: ["KEY": "demo/local"], mode: .proxy)
            finished.signal()
        }
        wait("the person is asked about the command") { approver.asked == 1 }
        approver.answer(.approved(remember: false))
        wait("the person is asked about the request") { approver.asked == 2 }
        XCTAssertEqual(approver.requests.last?.kind, .use)

        wait("the request is taken back", timeout: 6) { approver.withdrawn == 1 }
        wait("the refusal is in the log") { log.last?.operation == "proxy" && log.last?.outcome == .denied }
        assertLoggedAsGone("proxy", records: [ref])

        approver.answer(.approved(remember: false))
        settle()
        XCTAssertTrue(server.received.isEmpty, "the request was sent on after the command had given up on it")
        XCTAssertEqual(finished.wait(timeout: .now() + 10), .success)
    }

    // MARK: How many may wait

    func testOneProgramCanKeepOnlySoManyRequestsWaiting() throws {
        try start()
        let limit = Daemon.maximumWaitingPerRequester
        var clients: [DepartingClient] = []
        for count in 1...limit {
            clients.append(try DepartingClient(try request(), paths: harness.paths))
            // One at a time, so that the questions are held in the order
            // of the clients and the test knows whose is answered first.
            wait("the person is asked \(count) times") { approver.asked == count }
        }

        // One more is turned away at once and told why. The person does
        // not get to see it.
        let entries = log.count
        let extra = try DepartingClient(try request(), paths: harness.paths)
        let message = assertFails(.denied) { try extra.reply(HTTPCall.self) }
        XCTAssertEqual(
            message, "not approved: \(limit) requests from this program are already waiting for an answer. "
                + "Try again when some of them have been answered.")
        XCTAssertEqual(approver.asked, limit)
        XCTAssertEqual(log.count, entries + 1)
        XCTAssertEqual(log.last?.outcome, .denied)

        // A prompt for a value counts as a request that waits.
        let typed = try DepartingClient(
            Add(record: RecordDraft(ref: try Ref("demo/new")), secrets: [SecretInput(source: .prompt)]),
            paths: harness.paths)
        let refusal = assertFails(.denied) { try typed.reply(Add.self) }
        XCTAssertTrue(refusal.contains("already waiting for an answer"), refusal)
        XCTAssertTrue(approver.prompts.isEmpty)

        // An answer makes room for one more.
        approver.answer(.denied(reason: "declined"))
        assertFails(.denied) { try clients[0].reply(HTTPCall.self) }
        let next = try DepartingClient(try request(), paths: harness.paths)
        wait("there is room again") { approver.asked == limit + 1 }

        // So does a client that leaves.
        clients[1].leave()
        wait("its request is taken back", timeout: 4) { approver.withdrawn == 1 }
        let another = try DepartingClient(try request(), paths: harness.paths)
        wait("there is room again") { approver.asked == limit + 2 }
        next.leave()
        another.leave()
        for client in clients { client.leave() }
        wait("all of them are taken back", timeout: 6) { approver.withdrawn == limit + 1 }
    }
}

/// A presence check that waits, as the system's dialog does while a person
/// reaches for the sensor, and notes when it is called off.
final class HeldPresence: PresenceChecker, @unchecked Sendable {
    let asksPerson = true
    private let lock = NSLock()
    private var waiters: [CheckedContinuation<Bool, Never>] = []
    private var asked = 0
    private var calledOff = 0

    /// How many times a person was asked to confirm.
    var checks: Int { lock.withLock { asked } }
    /// How many of those were called off: the dialog was taken down.
    var cancellations: Int { lock.withLock { calledOff } }

    func confirm(reason: String) async throws {
        let confirmed = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                lock.withLock {
                    asked += 1
                    waiters.append(continuation)
                }
            }
        } onCancel: {
            lock.withLock { calledOff += 1 }
            answer(false)
        }
        guard confirmed else { throw CredValetError.denied("not confirmed") }
    }

    /// The finger on the sensor, or the dialog going away.
    func answer(_ confirmed: Bool) {
        let waiting = lock.withLock { () -> [CheckedContinuation<Bool, Never>] in
            defer { waiters = [] }
            return waiters
        }
        for continuation in waiting { continuation.resume(returning: confirmed) }
    }
}

/// The way `credvaletd` asks for a vault whose key is in the keychain: an
/// answer on the terminal, and then the presence check. Taking a request
/// back ends whichever of the two is under way.
final class WithdrawnConfirmationTests: XCTestCase {
    private var harness: Harness!
    private var base: HoldingApprover!
    private var presence: HeldPresence!
    private var server: EchoServer!
    private let ref = "demo/local"

    override func setUpWithError() throws {
        base = HoldingApprover()
        presence = HeldPresence()
        harness = try Harness(approver: PresenceBackedApprover(base, presence: presence))
        server = try EchoServer()
        // Set up as the owner, who is not put to the approver.
        _ = try harness.daemon.add(
            Add(
                record: RecordDraft(ref: try Ref(ref), hosts: [server.origin], auth: .bearer),
                secrets: [SecretInput(value: Data("sk-test-FAKE-0123456789abcdef".utf8))]),
            requester: Requester(label: "test", isAgent: false, processID: 1, rootProcessID: 1), origin: .owner)
        base.hold()
    }

    override func tearDown() {
        base?.release()
        presence?.answer(false)
        server?.stop()
        harness?.stop()
    }

    private func wait(
        _ what: String, timeout: TimeInterval = 5, file: StaticString = #filePath, line: UInt = #line,
        _ condition: () -> Bool
    ) {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition() {
            guard Date() < deadline else { return XCTFail("\(what) did not happen within \(timeout) s", file: file, line: line) }
            usleep(10_000)
        }
    }

    private var log: [AuditEntry] { harness.daemon.owner.auditEntries(limit: 10_000) }

    func testTheSystemsDialogIsTakenDownWhenTheClientGoesAway() throws {
        let client = try DepartingClient(HTTPCall(ref: try Ref(ref), url: server.origin + "/v1/models"), paths: harness.paths)
        wait("the person is asked") { base.asked == 1 }
        base.answer(.approved(remember: true))
        wait("the system asks for a fingerprint") { presence.checks == 1 }

        client.leave()

        wait("the dialog is taken down", timeout: 4) { presence.cancellations == 1 }
        wait("the refusal is in the log") { log.last?.outcome == .denied }
        XCTAssertEqual(log.last?.operation, "http")
        XCTAssertEqual(log.last?.detail, "the requester went away")
        usleep(300_000)
        XCTAssertTrue(server.received.isEmpty, "a request was sent for a client that had gone")
        XCTAssertTrue(harness.daemon.owner.grants().isEmpty)
    }

    func testNoFingerprintIsAskedForOnceTheClientIsGone() throws {
        let client = try DepartingClient(HTTPCall(ref: try Ref(ref), url: server.origin + "/v1/models"), paths: harness.paths)
        wait("the person is asked") { base.asked == 1 }
        client.leave()
        wait("the question is taken back", timeout: 4) { base.withdrawn == 1 }

        // A yes that is typed a moment too late leads to no dialog.
        base.answer(.approved(remember: false))
        usleep(400_000)
        XCTAssertEqual(presence.checks, 0, "a fingerprint was asked for over a request nobody waits for")
        XCTAssertTrue(server.received.isEmpty)
    }

    func testAClientThatStaysIsConfirmedAsEver() throws {
        let client = try DepartingClient(HTTPCall(ref: try Ref(ref), url: server.origin + "/v1/models"), paths: harness.paths)
        wait("the person is asked") { base.asked == 1 }
        base.answer(.approved(remember: false))
        wait("the system asks for a fingerprint") { presence.checks == 1 }
        usleep(700_000)
        XCTAssertEqual(presence.cancellations, 0)
        presence.answer(true)
        XCTAssertEqual(try client.reply(HTTPCall.self).status, 200)
        XCTAssertEqual(server.received.count, 1)
    }
}

/// The same from the command line: a command that is interrupted while it
/// waits for a person takes its request with it.
final class WithdrawnCommandTests: XCTestCase {
    private var harness: Harness!
    private var approver: HoldingApprover!
    private var tool: CommandLineTool!
    private var started: [Process] = []
    private let ref = "demo/local"

    override func setUpWithError() throws {
        approver = HoldingApprover()
        harness = try Harness(approver: approver)
        let scratch = harness.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        tool = CommandLineTool(vault: harness.home, directory: scratch)
        try harness.add(ref, hosts: ["https://api.example.com"], auth: .bearer, allowEnvironment: true)
        approver.hold()
    }

    override func tearDown() {
        // Our own children, and nobody else's.
        for process in started where process.isRunning { kill(process.processIdentifier, SIGKILL) }
        approver?.release()
        harness?.stop()
    }

    /// Starts `credvalet` and leaves it running.
    private func launch(_ arguments: [String]) throws -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: CommandLineTool.path)
        process.arguments = arguments
        process.environment = tool.environment
        process.currentDirectoryURL = tool.directory
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        started.append(process)
        return process
    }

    private func wait(
        _ what: String, timeout: TimeInterval = 5, file: StaticString = #filePath, line: UInt = #line,
        _ condition: () -> Bool
    ) {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition() {
            guard Date() < deadline else { return XCTFail("\(what) did not happen within \(timeout) s", file: file, line: line) }
            usleep(10_000)
        }
    }

    private var log: [AuditEntry] { harness.daemon.owner.auditEntries(limit: 10_000) }

    func testACommandThatIsInterruptedWhileItWaitsTakesItsRequestBack() throws {
        let commands: [(arguments: [String], operation: String)] = [
            (["http", ref, "https://api.example.com/v1/models"], "http"),
            (["rm", ref], "remove"),
            (["edit", ref, "--title", "Changed"], "edit"),
            (["session", "start", ref], "startSession"),
        ]
        for (index, command) in commands.enumerated() {
            let process = try launch(command.arguments)
            wait("the person is asked about \(command.operation)") { approver.asked == index + 1 }
            // Ctrl-C.
            kill(process.processIdentifier, SIGINT)
            wait("\(command.operation) is taken back", timeout: 4) { approver.withdrawn == index + 1 }
            wait("the refusal is in the log") { log.last?.operation == command.operation && log.last?.outcome == .denied }
            XCTAssertEqual(log.last?.detail, "the requester went away", command.operation)
            approver.answer(.approved(remember: false))
        }
        usleep(300_000)
        XCTAssertNil(try harness.daemon.owner.record(try Ref(ref)).title)
        XCTAssertTrue(harness.daemon.owner.grants().isEmpty)
    }

    /// `run` passes the signals it gets on to the command. Before there
    /// is a command, they are meant for `run` itself.
    func testRunLeavesWhenItIsInterruptedBeforeTheCommandHasStarted() throws {
        for (index, signal) in [SIGINT, SIGTERM, SIGHUP].enumerated() {
            let marker = harness.home.appendingPathComponent("it-ran-\(signal)").path
            let process = try launch(["run", "--env", "KEY=\(ref)", "--", "/usr/bin/touch", marker])
            wait("the person is asked") { approver.asked == index + 1 }
            let entries = log.count

            kill(process.processIdentifier, signal)

            wait("the command line ends", timeout: 3) { !process.isRunning }
            guard !process.isRunning else { return }
            // Ended by the signal, as a shell expects of a program that
            // was interrupted.
            XCTAssertEqual(process.terminationReason, .uncaughtSignal)
            XCTAssertEqual(process.terminationStatus, signal)
            wait("the request is taken back", timeout: 4) { approver.withdrawn == index + 1 }
            wait("the refusal is in the log") { log.count == entries + 1 }
            XCTAssertEqual(log.last?.operation, "run")
            XCTAssertEqual(log.last?.outcome, .denied)
            XCTAssertEqual(log.last?.detail, "the requester went away")

            // A yes that comes too late starts nothing.
            approver.answer(.approved(remember: false))
            usleep(300_000)
            XCTAssertFalse(FileManager.default.fileExists(atPath: marker), "the command ran for nobody")
        }
    }

    func testASignalStillReachesACommandThatHasStarted() throws {
        let marker = harness.home.appendingPathComponent("got-the-signal").path
        let ready = harness.home.appendingPathComponent("ready").path
        // The command notes the signal and goes on to end by itself.
        let script = "trap 'touch \(marker); exit 7' INT; touch \(ready); while :; do sleep 0.05; done"
        let process = try launch(["run", "--env", "KEY=\(ref)", "--", "/bin/sh", "-c", script])
        wait("the person is asked") { approver.asked == 1 }
        approver.answer(.approved(remember: false))
        wait("the command runs") { FileManager.default.fileExists(atPath: ready) }

        kill(process.processIdentifier, SIGINT)

        wait("the command line ends", timeout: 5) { !process.isRunning }
        XCTAssertTrue(FileManager.default.fileExists(atPath: marker), "the signal did not reach the command")
        XCTAssertEqual(process.terminationReason, .exit)
        XCTAssertEqual(process.terminationStatus, 7, "the command's own status")
        XCTAssertEqual(approver.withdrawn, 0)
    }
}

/// The approver that asks on the terminal of `credvaletd`, on a terminal
/// made for the test.
final class TerminalApproverTests: XCTestCase {
    private var controller: Int32 = -1
    /// The terminal's side, kept open so that the terminal outlives each
    /// question: the approver opens and closes it for every one.
    private var terminal: Int32 = -1
    private var approver: TerminalApprover!
    private let shown = ShownText()

    /// What the terminal has shown so far, collected from any thread.
    private final class ShownText: @unchecked Sendable {
        private let lock = NSLock()
        private var text = ""
        var all: String { lock.withLock { text } }
        func add(_ more: String) { lock.withLock { text += more } }
    }

    override func setUpWithError() throws {
        // A pseudo-terminal: the approver gets the terminal's side, and
        // the test reads the screen and types on the other.
        controller = posix_openpt(O_RDWR | O_NOCTTY)
        try XCTSkipUnless(controller >= 0 && grantpt(controller) == 0 && unlockpt(controller) == 0, "no pseudo-terminal")
        let path = String(cString: try XCTUnwrap(ptsname(controller)))
        terminal = open(path, O_RDWR | O_NOCTTY)
        try XCTSkipUnless(terminal >= 0, "the pseudo-terminal cannot be opened")
        approver = TerminalApprover(terminalPath: path)
        let descriptor = controller
        let shown = self.shown
        let reading = self.reading
        Thread.detachNewThread {
            // It waits with `poll`, never inside `read`: closing a
            // descriptor that another thread is reading from waits for that
            // read, and a test that ends would hang in its `tearDown`.
            defer { reading.finished.signal() }
            var buffer = [UInt8](repeating: 0, count: 4096)
            while !reading.isOver {
                var watched = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
                guard poll(&watched, 1, 50) > 0 else { continue }
                let count = read(descriptor, &buffer, buffer.count)
                if count < 0, errno == EINTR || errno == EAGAIN { continue }
                if count <= 0 { return }
                shown.add(String(decoding: buffer[0..<count], as: UTF8.self))
            }
        }
    }

    /// The thread that reads the screen, and how the test stops it.
    private final class Reading: @unchecked Sendable {
        private let lock = NSLock()
        private var over = false
        let finished = DispatchSemaphore(value: 0)
        var isOver: Bool { lock.withLock { over } }
        func end() { lock.withLock { over = true } }
    }

    private let reading = Reading()

    override func tearDown() {
        // The terminal goes away, and whoever still reads from it stops:
        // the screen's side first, so that nothing waits for output that
        // nobody is going to read.
        guard controller >= 0 else { return }
        if terminal >= 0 {
            reading.end()
            _ = reading.finished.wait(timeout: .now() + 2)
        }
        close(controller)
        if terminal >= 0 { close(terminal) }
    }

    private func typeLine(_ text: String) {
        _ = (text + "\n").withCString { write(controller, $0, strlen($0)) }
    }

    /// A box for an answer that may never come.
    private final class Answer<Value: Sendable>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Value?
        var value: Value? { lock.withLock { stored } }
        func set(_ value: Value) { lock.withLock { stored = value } }
    }

    /// What the task returned, or nil if it has not returned in time. A
    /// question that holds the terminal for good must fail a test, not
    /// hang it.
    private func outcome<Value: Sendable>(
        of task: Task<Value, Never>, within seconds: TimeInterval = 3, file: StaticString = #filePath, line: UInt = #line
    ) async -> Value? {
        let answer = Answer<Value>()
        Task { answer.set(await task.value) }
        let deadline = Date().addingTimeInterval(seconds)
        while answer.value == nil, Date() < deadline { try? await Task.sleep(for: .milliseconds(10)) }
        if answer.value == nil { XCTFail("no answer within \(seconds) s", file: file, line: line) }
        return answer.value
    }

    private func waitForScreen(_ text: String, count: Int = 1, file: StaticString = #filePath, line: UInt = #line) async {
        let deadline = Date().addingTimeInterval(5)
        while shown.all.components(separatedBy: text).count - 1 < count {
            guard Date() < deadline else {
                return XCTFail("the terminal never showed '\(text)' \(count) time(s): \(shown.all)", file: file, line: line)
            }
            try? await Task.sleep(for: .milliseconds(10))
        }
    }

    private func request(_ action: String, notice: String? = nil) throws -> ApprovalRequest {
        ApprovalRequest(
            kind: .change, requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
            action: action, records: [try Ref("myapp/stripe")], rememberable: false, duration: 0, notice: notice)
    }

    func testAnAnswerIsReadFromTheTerminal() async throws {
        let approver = self.approver!
        let first = try request("add the record myapp/stripe")
        let yes = Task { await approver.decide(first) }
        await waitForScreen("Allow? [y]es, [n]o: ")
        XCTAssertTrue(shown.all.contains("zsh (pid 7) wants to add the record myapp/stripe"), shown.all)
        typeLine("y")
        let approved = await outcome(of: yes)
        XCTAssertEqual(approved, .approved(remember: false))

        let second = try request("delete the record myapp/stripe")
        let no = Task { await approver.decide(second) }
        await waitForScreen("Allow? [y]es, [n]o: ", count: 2)
        typeLine("")
        let denied = await outcome(of: no)
        XCTAssertEqual(denied, .denied(reason: "declined"))
    }

    func testAQuestionThatIsTakenBackGivesUpTheTerminal() async throws {
        let approver = self.approver!
        let first = try request("add the record myapp/first")
        let second = try request("add the record myapp/second")
        let third = try request("add the record myapp/third")
        let waiting = Task { await approver.decide(first) }
        await waitForScreen("wants to add the record myapp/first")
        // Two more behind it. One of them is taken back before its turn.
        let skipped = Task { await approver.decide(second) }
        let next = Task { await approver.decide(third) }
        try? await Task.sleep(for: .milliseconds(100))
        skipped.cancel()
        // The person has typed a yes and not yet pressed Enter.
        _ = "y".withCString { write(controller, $0, 1) }
        try? await Task.sleep(for: .milliseconds(100))

        // The daemon takes the first one back: its client is gone.
        let start = Date()
        waiting.cancel()
        guard let answer = await outcome(of: waiting) else { return }
        XCTAssertLessThan(Date().timeIntervalSince(start), 1, "the terminal was held by a question nobody waits for")
        guard case .denied = answer else { return XCTFail("a question that was taken back was approved") }
        await waitForScreen("withdrawn")

        // The one that was taken back while it waited is never shown, and
        // the terminal goes to the one after it.
        await waitForScreen("wants to add the record myapp/third")
        // The Enter that was on its way lands on a question the person
        // has not read. The yes typed for the other one is not its answer.
        await waitForScreen("Allow? [y]es, [n]o: ", count: 2)
        typeLine("")
        let unread = await outcome(of: next)
        XCTAssertEqual(unread, .denied(reason: "declined"), "a yes typed for one question approved the next")
        // Whichever of the two reached the terminal's queue first, the
        // one that was taken back while it waited was not shown.
        guard case .denied = await outcome(of: skipped) else { return XCTFail("a question that was taken back was approved") }
        XCTAssertFalse(shown.all.contains("myapp/second"), shown.all)

        // The terminal works as before for what comes after.
        let fourth = try request("add the record myapp/fourth")
        let last = Task { await approver.decide(fourth) }
        await waitForScreen("wants to add the record myapp/fourth")
        await waitForScreen("Allow? [y]es, [n]o: ", count: 3)
        typeLine("y")
        let approved = await outcome(of: last)
        XCTAssertEqual(approved, .approved(remember: false))
    }

    func testAPromptForAValueThatIsTakenBackLeavesTheTerminalAsItWas() async throws {
        let approver = self.approver!
        let path = String(cString: try XCTUnwrap(ptsname(controller)))
        func echoes() -> Bool {
            let terminal = open(path, O_RDWR | O_NOCTTY)
            defer { close(terminal) }
            var settings = termios()
            tcgetattr(terminal, &settings)
            return settings.c_lflag & tcflag_t(ECHO) != 0
        }
        XCTAssertTrue(echoes())
        let prompt = SecretPrompt(
            requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key")
        let typing = Task { await approver.promptForSecret(prompt) }
        await waitForScreen("Value (hidden, empty to cancel): ")
        for _ in 0..<100 where echoes() { try? await Task.sleep(for: .milliseconds(10)) }
        XCTAssertFalse(echoes(), "what is typed at the prompt is hidden")
        // Half a value is typed when the prompt is taken back.
        _ = "half-a-FAKE-".withCString { write(controller, $0, strlen($0)) }
        try? await Task.sleep(for: .milliseconds(100))

        typing.cancel()
        guard let value = await outcome(of: typing) else { return }
        XCTAssertNil(value)
        XCTAssertTrue(echoes(), "the terminal was left with its echo off")

        // A value typed for the next prompt is read as before, and what
        // was typed for the one that went is not part of it.
        let again = Task { await approver.promptForSecret(prompt) }
        await waitForScreen("Value (hidden, empty to cancel): ", count: 2)
        typeLine("typed-FAKE-value")
        let typed = await outcome(of: again)
        XCTAssertEqual(typed, Data("typed-FAKE-value".utf8))
        XCTAssertFalse(shown.all.contains("half-a-FAKE-"), "half a value was shown on the terminal")
    }

    func testWhatCarriesANoticeCanOnlyBeDismissed() async throws {
        let approver = self.approver!
        let note = "A record named myapp/stripe already exists, and it is closed to agents. Nothing will be added."
        let refused = try request("add the record myapp/stripe", notice: note)
        let dismissing = Task { await approver.decide(refused) }
        await waitForScreen("Press Enter to dismiss: ")
        XCTAssertTrue(shown.all.contains("NOTE: \(note)"), shown.all)
        XCTAssertFalse(shown.all.contains("Allow?"), shown.all)
        // A yes typed at it is not one.
        typeLine("y")
        let decision = await outcome(of: dismissing)
        XCTAssertEqual(decision, .denied(reason: "declined"))

        let prompt = SecretPrompt(
            requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key", notice: note)
        let typing = Task { await approver.promptForSecret(prompt) }
        await waitForScreen("Press Enter to dismiss: ", count: 2)
        XCTAssertFalse(shown.all.contains("Value (hidden"), shown.all)
        typeLine("typed-FAKE-value")
        guard let value = await outcome(of: typing) else { return }
        XCTAssertNil(value)
    }
}
