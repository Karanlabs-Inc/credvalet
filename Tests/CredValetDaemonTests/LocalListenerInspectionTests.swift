import XCTest
import CredValetCore
@testable import CredValetDaemon

/// A listening socket that no process shows among its descriptors.
///
/// The descriptor is sent over a socket pair and closed here before it is
/// taken out at the other end. Until then the socket lives in the message
/// and nowhere else, and still takes connections. A program can do this
/// to keep its listener out of sight.
final class ParkedListener {
    let port: Int
    private var pair: [Int32] = [0, 0]
    private var taken: Int32 = -1

    init() throws {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw CredValetError.failed("socket") }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &length) }
        }
        guard bound == 0, named == 0, listen(descriptor, 16) == 0, socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
            close(descriptor)
            throw CredValetError.failed("the listener could not be set up")
        }
        port = Int(UInt16(bigEndian: address.sin_port))
        try Wire.send(Data([0]), on: pair[0], descriptors: [descriptor])
        close(descriptor)
    }

    /// Takes the socket back out, into this process.
    func unpark() throws {
        guard taken < 0, let message = try Wire.receive(on: pair[1]), let descriptor = message.descriptors.first else {
            throw CredValetError.failed("the listener could not be taken back")
        }
        taken = descriptor
    }

    func stop() {
        if taken >= 0 { close(taken) }
        close(pair[0])
        close(pair[1])
    }
}

/// How the daemon tells who holds a port, case by case.
final class LocalListenerInspectionTests: XCTestCase {
    private var harness: Harness!
    private var listeners: [ListenerProcess] = []
    private let secret = "sk-test-FAKE-0123456789abcdef"

    override func setUpWithError() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: ListenerProcess.python), "needs python3")
        harness = try Harness()
    }

    override func tearDown() {
        for listener in listeners { listener.stop() }
        harness?.stop()
    }

    private func listener(family: Int = 4, port: Int = 0, mode: ListenerProcess.Mode = .stay) throws -> ListenerProcess {
        let listener = try ListenerProcess(family: family, port: port, mode: mode)
        listeners.append(listener)
        return listener
    }

    private func add(host: String) throws {
        try harness.add("demo/dev", secret: secret, hosts: [host], auth: .bearer)
        harness.approver.forget()
    }

    private func get(_ url: String, timeout: Double = 10) throws -> HTTPCall.Reply {
        try harness.call(HTTPCall(ref: try Ref("demo/dev"), method: "GET", url: url, timeout: timeout))
    }

    private var me: Requester { ProcessInspector.requester(for: getpid()) }

    private func shape(_ origin: String) throws -> RequestShape {
        try HTTPBroker.parse(url: origin + "/", method: "GET").shape
    }

    // MARK: Which addresses a name stands for

    func testALoopbackNameStandsForItsAddresses() {
        func sides(_ host: String) -> [String] { LoopbackEndpoint.sides(of: host, port: 3000).map(\.description) }
        XCTAssertEqual(sides("localhost"), ["127.0.0.1:3000", "[::1]:3000"])
        XCTAssertEqual(sides("LOCALHOST."), ["127.0.0.1:3000", "[::1]:3000"])
        XCTAssertEqual(sides("127.0.0.1"), ["127.0.0.1:3000"])
        XCTAssertEqual(sides("127.8.9.10"), ["127.8.9.10:3000"])
        XCTAssertEqual(sides("[::1]"), ["[::1]:3000"])
        XCTAssertEqual(sides("::1"), ["[::1]:3000"])
        // Not this machine, whatever it looks like.
        for host in ["example.com", "127.example.com", "localhost.example.com", "128.0.0.1", "127.0.0.256", "::2", ""] {
            XCTAssertEqual(sides(host), [], host)
        }
        XCTAssertEqual(LoopbackEndpoint.sides(of: "localhost", port: 0), [])
        XCTAssertEqual(LoopbackEndpoint.sides(of: "localhost", port: 70_000), [])
    }

    func testOnlyPlainHTTPOnThisMachineIsLookedAt() throws {
        XCTAssertNil(try LocalListener.look(
            at: RequestShape(scheme: "https", host: "localhost", port: 8443, method: "GET", path: "/"),
            requester: me, commands: nil))
        XCTAssertNil(try LocalListener.look(
            at: RequestShape(scheme: "https", host: "api.example.com", port: nil, method: "GET", path: "/"),
            requester: me, commands: nil))
    }

    // MARK: Which sockets a connection can arrive on

    /// A socket bound to the address itself takes a connection before one
    /// bound to every address does, and that is how a program gets in
    /// front of a server. The one in front is the one that is named.
    func testASocketOnTheAddressItselfComesBeforeOneOnEveryAddress() {
        func socket(_ pid: pid_t, _ handle: UInt64, four: [UInt8]? = nil, six: [UInt8]? = nil, port: Int = 3000, listening: Bool = true) -> HeldSocket {
            HeldSocket(
                pid: pid, handle: handle, isListening: listening, localPort: port, foreignPort: 0,
                local4: four, foreign4: four.map { _ in [0, 0, 0, 0] }, local6: six, foreign6: six.map { _ in [UInt8](repeating: 0, count: 16) })
        }
        let any4: [UInt8] = [0, 0, 0, 0]
        let any6 = [UInt8](repeating: 0, count: 16)
        let one6 = [UInt8](repeating: 0, count: 15) + [1]
        let four = LoopbackEndpoint(address: [127, 0, 0, 1], port: 3000)
        let six = LoopbackEndpoint.ipv6(port: 3000)

        let server = socket(10, 1, four: any4)
        let inFront = socket(20, 2, four: [127, 0, 0, 1])
        let both = socket(30, 3, four: any4, six: any6)
        let sixOnly = socket(40, 4, six: one6)
        let elsewhere = socket(50, 5, four: [127, 0, 0, 1], port: 3001)
        let connection = socket(60, 6, four: [127, 0, 0, 1], listening: false)

        func pids(_ endpoint: LoopbackEndpoint, _ table: [HeldSocket]) -> [pid_t] {
            LocalListener.listening(on: endpoint, in: table).map(\.pid).sorted()
        }
        XCTAssertEqual(pids(four, [server, elsewhere, connection]), [10])
        XCTAssertEqual(pids(four, [server, inFront]), [20])
        // One that listens on every address of both families holds both sides.
        XCTAssertEqual(pids(four, [both]), [30])
        XCTAssertEqual(pids(six, [both]), [30])
        XCTAssertEqual(pids(six, [both, sixOnly]), [40])
        XCTAssertEqual(pids(four, [sixOnly]), [])
        XCTAssertEqual(pids(six, [server, inFront]), [])
        // Two that are equally exact are both in reach.
        XCTAssertEqual(pids(four, [server, both]), [10, 30])
    }

    /// Two programs bound to one address: a connection goes to either.
    func testTwoProgramsOnOneAddressAreRefusedAndBothAreNamed() throws {
        let first = try listener(mode: .reuse)
        let second = try listener(port: first.port, mode: .reuse)
        try add(host: "http://127.0.0.1:\(first.port)")

        let message = assertFails(.denied) { try get("http://127.0.0.1:\(first.port)/x") }
        XCTAssertTrue(message.contains("more than one program"), message)
        XCTAssertTrue(message.contains("pid \(first.pid)"), message)
        XCTAssertTrue(message.contains("pid \(second.pid)"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertEqual(first.received + second.received, "")
        XCTAssertEqual(try harness.call(ReadAudit(limit: 1)).entries.last?.outcome, .denied)
    }

    /// A server that listens on both loopback addresses is one program,
    /// and `localhost` is not two.
    func testOneProgramOnBothAddressesIsOneProgram() throws {
        let server = try listener(family: 46)
        try add(host: "http://localhost:\(server.port)")

        XCTAssertEqual(try get("http://localhost:\(server.port)/x").status, 200)
        let line = try XCTUnwrap(harness.approver.requests.first?.details.first)
        XCTAssertTrue(line.hasPrefix("listening on 127.0.0.1:\(server.port): "), line)
        XCTAssertTrue(line.contains("pid \(server.pid)"), line)
        XCTAssertTrue(server.received.contains("Bearer \(secret)"))
    }

    // MARK: Servers of more than one process

    /// The process that listens is named, and the one it shares its
    /// socket with may answer.
    func testAWorkerThatSharesTheSocketMayTakeTheConnection() throws {
        let server = try listener(mode: .worker)
        try add(host: "http://127.0.0.1:\(server.port)")

        let reply = try get("http://127.0.0.1:\(server.port)/x")
        XCTAssertEqual(reply.status, 200)
        let line = try XCTUnwrap(harness.approver.requests.first?.details.first)
        XCTAssertTrue(line.contains("pid \(server.pid)"), line)
        // Answered by the second process, not the one that was named.
        let body = String(decoding: reply.body, as: UTF8.self)
        XCTAssertTrue(body.contains("served-by"), body)
        XCTAssertFalse(body.contains("\(server.pid)"), body)
    }

    /// So may a process the named one starts for the connection, which
    /// holds no listening socket at all.
    func testAProcessStartedForTheConnectionMayTakeIt() throws {
        let server = try listener(mode: .forking)
        try add(host: "http://127.0.0.1:\(server.port)")

        for path in ["/one", "/two"] {
            let reply = try get("http://127.0.0.1:\(server.port)\(path)")
            XCTAssertEqual(reply.status, 200)
            XCTAssertFalse(String(decoding: reply.body, as: UTF8.self).contains("\(server.pid)"))
        }
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertTrue(server.received.contains("GET /two"))
    }

    /// A connection nobody takes is not written to.
    func testAProgramThatDoesNotTakeTheConnectionGetsNothing() throws {
        let server = try listener(mode: .deaf)
        let destination = try XCTUnwrap(try LocalListener.look(
            at: shape("http://127.0.0.1:\(server.port)"), requester: me, commands: nil))
        XCTAssertEqual(destination.program?.pid, server.pid)

        XCTAssertThrowsError(try LocalListener.connect(to: destination, acceptWait: 0.3)) { error in
            let failure = CredValetError.wrap(error)
            XCTAssertEqual(failure.code, .denied)
            XCTAssertTrue(failure.message.contains("did not take the connection"), failure.message)
            XCTAssertTrue(failure.message.contains("nothing was sent"), failure.message)
        }
    }

    // MARK: Who started it

    func testAProgramStartedByACommandOfTheRequesterIsTheRequestersOwn() throws {
        let server = try listener(mode: .detach)
        let info = try XCTUnwrap(ProcessInspector.info(server.pid))
        // Somebody else, with nothing in common with the listener.
        let other = Requester(label: "codex", isAgent: true, processID: 1, rootProcessID: 1, rootStartTime: 1)
        XCTAssertEqual(LocalListener.relation(of: info, to: other, commands: nil), .other)

        // The daemon runs the listener as a command of that requester.
        let commands = CommandRegistry()
        commands.add(server.pid, requester: other)
        XCTAssertEqual(LocalListener.relation(of: info, to: other, commands: commands), .startedByRequester)
        // Not of another requester.
        let third = Requester(label: "claude-code", isAgent: true, processID: 2, rootProcessID: 2, rootStartTime: 2)
        XCTAssertEqual(LocalListener.relation(of: info, to: third, commands: commands), .other)

        // A requester that cannot be told from the next one is told nothing.
        let own = try XCTUnwrap(ProcessInspector.info(getpid()))
        XCTAssertEqual(LocalListener.relation(of: own, to: me, commands: nil), .requester)
        var unknown = me
        unknown.rootStartTime = nil
        XCTAssertEqual(LocalListener.relation(of: own, to: unknown, commands: nil), .other)
    }

    // MARK: A listener that keeps out of sight

    func testAListenerThatCannotBeLookedAtIsCalledThatAndNeverRemembered() throws {
        let parked = try ParkedListener()
        defer { parked.stop() }
        try add(host: "http://127.0.0.1:\(parked.port)")

        harness.approver.denyAll()
        assertFails(.denied) { try get("http://127.0.0.1:\(parked.port)/x") }
        let prompt = try XCTUnwrap(harness.approver.requests.first)
        let line = try XCTUnwrap(prompt.details.first)
        XCTAssertTrue(line.hasPrefix("listening on 127.0.0.1:\(parked.port): "), line)
        XCTAssertTrue(line.contains("cannot be looked at"), line)
        XCTAssertFalse(prompt.rememberable, "an approval for a program that cannot be told from the next one")
    }

    /// The person said yes to something that could not be seen. A program
    /// that can be seen by the time the connection is made is not that.
    func testAProgramThatComesIntoSightAfterTheLookGetsNothing() throws {
        let parked = try ParkedListener()
        defer { parked.stop() }
        try add(host: "http://127.0.0.1:\(parked.port)")

        harness.approver.answer { _ in
            try? parked.unpark()
            return .approved(remember: false)
        }
        let message = assertFails(.denied) { try get("http://127.0.0.1:\(parked.port)/x") }
        XCTAssertTrue(message.contains("not what was found listening there"), message)
        XCTAssertTrue(message.contains("nothing was sent"), message)
        XCTAssertTrue(message.contains("pid \(getpid())"), message)
    }

    // MARK: What the prompt can carry

    func testAPathIsShownAsOneName() {
        XCTAssertEqual(ApprovedListener.shown("/usr/bin/python3"), "/usr/bin/python3")
        XCTAssertEqual(
            ApprovedListener.shown("/Applications/Docker.app/Contents/MacOS/com.docker.backend"),
            "/Applications/Docker.app/Contents/MacOS/com.docker.backend")
        // A folder named to read like the rest of the line.
        XCTAssertEqual(
            ApprovedListener.shown("/tmp/node (pid 1), started by the requester itself/x"),
            "\"/tmp/node (pid 1), started by the requester itself/x\"")
        XCTAssertEqual(ApprovedListener.shown("/tmp/a\"b\\c"), "\"/tmp/a\\\"b\\\\c\"")
        XCTAssertEqual(ApprovedListener.shown(""), "a program whose path cannot be read")

        let program = ListeningProgram(pid: 4242, startTime: 1000, path: "/usr/bin/python3", relation: .startedByRequester)
        XCTAssertEqual(
            program.described(now: Date(timeIntervalSince1970: 1125)),
            "/usr/bin/python3 (pid 4242, running for 2 min), started by the requester itself")
        XCTAssertEqual(LocalListener.duration(0.4), "0 s")
        XCTAssertEqual(LocalListener.duration(59), "59 s")
        XCTAssertEqual(LocalListener.duration(3 * 3600 + 5), "3 h")
        XCTAssertEqual(LocalListener.duration(3 * 86_400), "3 days")
        XCTAssertEqual(LocalListener.duration(-5), "0 s")
    }

    /// The line that names the listener is shown whole, however long the
    /// path is. A prompt that cannot show it whole is not shown.
    func testTheLineThatNamesTheListenerIsShownWhole() throws {
        let path = "/" + String(repeating: "a", count: 1020)
        let destination = LocalDestination(
            origin: "http://127.0.0.1:3000", endpoint: LoopbackEndpoint(address: [127, 0, 0, 1], port: 3000),
            program: ListeningProgram(pid: 7, startTime: 0, path: path, relation: .other))
        let lines = try Daemon.promptDetails([destination.line])
        XCTAssertGreaterThan(lines.count, 1)
        let whole = lines[0] + lines.dropFirst().map { String($0.dropFirst(2)) }.joined()
        XCTAssertEqual(whole, destination.line)
        // Thirty of them are more than a prompt holds.
        XCTAssertThrowsError(try Daemon.promptDetails(Array(repeating: destination.line, count: 30)))
    }

    /// An approval is sent to the command line tool and the app, which
    /// may be older or newer than the daemon.
    func testAnApprovalReadsWithAndWithoutItsListeners() throws {
        var grant = Grant(
            recordID: UUID(), ref: try Ref("demo/dev"), requesterScope: "s", requesterLabel: "l",
            expiresAt: Date(timeIntervalSince1970: 2_000_000_000))
        var encoded = try CredValetJSON.encoder().encode(grant)
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains("listeners"), "nothing new where nothing is named")
        XCTAssertNil(try CredValetJSON.decoder().decode(Grant.self, from: encoded).listeners)

        grant.listeners = ["127.0.0.1:3000": ApprovedListener(processID: 4242, startTime: 12.5, executable: "/usr/bin/python3")]
        encoded = try CredValetJSON.encoder().encode(grant)
        XCTAssertEqual(try CredValetJSON.decoder().decode(Grant.self, from: encoded).listeners, grant.listeners)
        XCTAssertEqual(grant.listeners?["127.0.0.1:3000"]?.summary, "/usr/bin/python3 (pid 4242)")
    }
}
