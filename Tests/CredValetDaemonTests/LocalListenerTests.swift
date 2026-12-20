import XCTest
import CredValetCore
@testable import CredValetDaemon

/// A program of its own that listens on a loopback port and answers every
/// request, started by the test and stopped by it.
///
/// What it was sent goes into a file, so a test can tell whether a secret
/// reached it.
final class ListenerProcess {
    static let python = "/usr/bin/python3"

    /// How the program holds its port.
    enum Mode: String {
        /// One process that listens and answers.
        case stay
        /// Left behind by a parent that exits, so it does not descend
        /// from the test.
        case detach
        /// Binds so that another program can bind the same address.
        case reuse
        /// The process that listens leaves the answering to a second one
        /// it starts, which shares its socket.
        case worker
        /// Accepts, and starts a process for each connection, which does
        /// not keep the listening socket.
        case forking
        /// Listens and never accepts.
        case deaf
    }

    private static let script = """
        import os, select, socket, sys, time
        family, port, log, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
        os.setpgrp()
        def bound(six, port):
            s = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if mode == "reuse":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            if six:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind(("::1" if six else "127.0.0.1", port))
            s.listen(16)
            return s
        sockets = [bound(six, port) for six in ([True] if family == "6" else [False])]
        if family == "46":
            sockets.append(bound(True, sockets[0].getsockname()[1]))
        if mode == "detach" and os.fork() != 0:
            os._exit(0)
        print(sockets[0].getsockname()[1], os.getpid(), flush=True)
        if mode == "deaf" or (mode == "worker" and os.fork() != 0):
            while True:
                time.sleep(3600)
        while True:
            ready, _, _ = select.select(sockets, [], [])
            c, _ = ready[0].accept()
            if mode == "forking":
                if os.fork() != 0:
                    c.close()
                    continue
                for s in sockets:
                    s.close()
            data = b""
            while b"\\r\\n\\r\\n" not in data:
                chunk = c.recv(65536)
                if not chunk:
                    break
                data += chunk
            with open(log, "ab") as f:
                f.write(data)
            body = b'{"served-by": %d}' % os.getpid()
            head = b"HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n"
            c.sendall(head % len(body) + body)
            c.close()
            if mode == "forking":
                os._exit(0)
        """

    let port: Int
    /// The process that listens. With `detach` it is not the one the
    /// test started but a child that one left behind.
    let pid: pid_t
    private let log: URL
    private let process: Process

    /// - Parameter family: 4, 6, or 46 for both loopback addresses.
    /// - Parameter port: zero lets the system choose.
    init(family: Int = 4, port: Int = 0, mode: Mode = .stay) throws {
        log = FileManager.default.temporaryDirectory.appendingPathComponent("credvalet-listener-\(UUID().uuidString)")
        FileManager.default.createFile(atPath: log.path, contents: nil)
        process = Process()
        process.executableURL = URL(fileURLWithPath: Self.python)
        process.arguments = ["-c", Self.script, String(family), String(port), log.path, mode.rawValue]
        let output = Foundation.Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()

        // One line: the port and the process that holds it.
        var line = Data()
        while !line.contains(0x0a) {
            let chunk = output.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            line.append(chunk)
        }
        let words = String(decoding: line, as: UTF8.self).split(whereSeparator: { $0 == " " || $0 == "\n" })
        guard words.count >= 2, let port = Int(words[0]), let pid = pid_t(words[1]) else {
            process.terminate()
            throw CredValetError.failed("the listener did not start")
        }
        self.port = port
        self.pid = pid
    }

    convenience init(family: Int = 4, port: Int = 0, detached: Bool) throws {
        try self.init(family: family, port: port, mode: detached ? .detach : .stay)
    }

    /// Everything it was sent so far.
    var received: String {
        String(decoding: (try? Data(contentsOf: log)) ?? Data(), as: UTF8.self)
    }

    /// Stops the listener and what it started, and returns once its port
    /// is free again. The program made a process group of its own when it
    /// started, so this reaches the processes it left behind and nothing
    /// else.
    func stop() {
        kill(-process.processIdentifier, SIGKILL)
        kill(pid, SIGKILL)
        process.waitUntilExit()
        for _ in 0..<400 where kill(pid, 0) == 0 { usleep(5_000) }
        try? FileManager.default.removeItem(at: log)
    }
}

/// A listener inside the test's own process, on a port the test names,
/// that keeps whatever arrives and never answers.
final class Trap: @unchecked Sendable {
    private let listener: Int32
    private let lock = NSLock()
    private var bytes = Data()
    private var accepted = 0

    var received: Data { lock.withLock { bytes } }
    var connections: Int { lock.withLock { accepted } }

    init(port: Int) throws {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw CredValetError.failed("socket") }
        var yes: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(port).bigEndian
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(descriptor, 16) == 0 else {
            close(descriptor)
            throw CredValetError.failed("bind: \(String(cString: strerror(errno)))")
        }
        listener = descriptor
        Thread.detachNewThread { [weak self] in
            while true {
                let client = accept(descriptor, nil, nil)
                if client < 0 {
                    if errno == EINTR { continue }
                    return
                }
                self?.lock.withLock { self?.accepted += 1 }
                Thread.detachNewThread {
                    var buffer = [UInt8](repeating: 0, count: 16384)
                    while true {
                        let count = read(client, &buffer, buffer.count)
                        if count <= 0 { break }
                        self?.lock.withLock { self?.bytes.append(contentsOf: buffer[0..<count]) }
                    }
                    close(client)
                }
            }
        }
    }

    func stop() {
        shutdown(listener, SHUT_RDWR)
        close(listener)
    }
}

/// A port on the loopback address that nothing listens on.
func freeLoopbackPort() throws -> Int {
    let descriptor = socket(AF_INET, SOCK_STREAM, 0)
    guard descriptor >= 0 else { throw CredValetError.failed("socket") }
    defer { close(descriptor) }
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
    guard bound == 0, named == 0 else { throw CredValetError.failed("bind") }
    return Int(UInt16(bigEndian: address.sin_port))
}

/// `http` to a plain-http host on this machine: the secret goes to
/// whichever program holds the port, so that program is looked at, named
/// to the person, and checked again once the connection stands.
final class LocalListenerTests: XCTestCase {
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

    private func listener(family: Int = 4, port: Int = 0, detached: Bool = false) throws -> ListenerProcess {
        let listener = try ListenerProcess(family: family, port: port, detached: detached)
        listeners.append(listener)
        return listener
    }

    private func add(_ ref: String = "demo/dev", host: String, level: SecurityLevel? = nil) throws {
        try harness.add(ref, secret: secret, hosts: [host], auth: .bearer, level: level)
        harness.approver.forget()
    }

    private func get(_ url: String, ref: String = "demo/dev") throws -> HTTPCall.Reply {
        try harness.call(HTTPCall(ref: try Ref(ref), method: "GET", url: url, timeout: 10))
    }

    /// The line of a prompt that says who listens.
    private func listenerLine(_ request: ApprovalRequest?, file: StaticString = #filePath, line: UInt = #line) -> String {
        let found = request?.details.first { $0.hasPrefix("listening on ") }
        XCTAssertNotNil(found, "the prompt does not say who listens: \(request?.details ?? [])", file: file, line: line)
        return found ?? ""
    }

    // MARK: Naming the listener

    func testThePromptNamesTheProgramThatListens() throws {
        let server = try listener()
        try add(host: "http://127.0.0.1:\(server.port)")

        let reply = try get("http://127.0.0.1:\(server.port)/v1/models")
        XCTAssertEqual(reply.status, 200)
        XCTAssertTrue(server.received.contains("Authorization: Bearer \(secret)"), "the request did not arrive")

        XCTAssertEqual(harness.approver.requests.count, 1)
        let line = listenerLine(harness.approver.requests.first)
        XCTAssertTrue(line.hasPrefix("listening on 127.0.0.1:\(server.port): "), line)
        XCTAssertTrue(line.contains("pid \(server.pid)"), line)
        XCTAssertTrue(line.lowercased().contains("python"), line)
        // The test started it, and the test is who asks.
        XCTAssertTrue(line.hasSuffix("started by the requester itself"), line)
        // Where the secret goes is the first thing said.
        XCTAssertEqual(harness.approver.requests.first?.details.first, line)
    }

    func testAListenerInTheRequestersOwnProcessIsCalledThat() throws {
        let server = try EchoServer()
        defer { server.stop() }
        try add(host: server.origin)

        _ = try get(server.origin + "/x")
        let line = listenerLine(harness.approver.requests.first)
        XCTAssertTrue(line.contains("pid \(getpid())"), line)
        XCTAssertTrue(line.hasSuffix("which is the requester itself"), line)
    }

    func testAProgramTheRequesterDidNotStartIsNotCalledItsOwn() throws {
        let server = try listener(detached: true)
        try add(host: "http://127.0.0.1:\(server.port)")

        _ = try get("http://127.0.0.1:\(server.port)/x")
        let line = listenerLine(harness.approver.requests.first)
        XCTAssertTrue(line.contains("pid \(server.pid)"), line)
        XCTAssertFalse(line.contains("requester"), line)
    }

    // MARK: Nothing there, or more than one

    func testNothingListeningIsRefusedBeforeAnyoneIsAsked() throws {
        let port = try freeLoopbackPort()
        try add(host: "http://127.0.0.1:\(port)")

        let message = assertFails(.failed) { try get("http://127.0.0.1:\(port)/x") }
        XCTAssertTrue(message.contains("nothing is listening on http://127.0.0.1:\(port)"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty, "a person was asked about a request that goes nowhere")
        let entry = try XCTUnwrap(try harness.call(ReadAudit(limit: 1)).entries.last)
        XCTAssertEqual(entry.outcome, .failed)
        XCTAssertEqual(entry.target, "GET http://127.0.0.1:\(port)/x")
    }

    /// The attack the look is there for: the development server listens
    /// on the IPv4 side, and another program takes the IPv6 side, where
    /// `localhost` is tried first.
    func testLocalhostHeldByTwoProgramsIsRefusedAndBothAreNamed() throws {
        let real = try EchoServer()
        defer { real.stop() }
        let squatter = try listener(family: 6, port: real.port)
        try add(host: "http://localhost:\(real.port)")

        let message = assertFails(.denied) { try get("http://localhost:\(real.port)/v1/models") }
        XCTAssertTrue(message.contains("127.0.0.1:\(real.port)"), message)
        XCTAssertTrue(message.contains("[::1]:\(real.port)"), message)
        XCTAssertTrue(message.contains("pid \(getpid())"), message)
        XCTAssertTrue(message.contains("pid \(squatter.pid)"), message)
        XCTAssertTrue(harness.approver.requests.isEmpty, "nobody is asked to choose between two programs")
        XCTAssertTrue(real.received.isEmpty)
        XCTAssertEqual(squatter.received, "", "the secret went to the program on the other side")
    }

    func testLocalhostGoesToTheOneSideThatListens() throws {
        // Only on the IPv6 side, as servers that bind `localhost` do.
        let six = try listener(family: 6)
        try add("demo/six", host: "http://localhost:\(six.port)")
        XCTAssertEqual(try get("http://localhost:\(six.port)/x", ref: "demo/six").status, 200)
        XCTAssertTrue(six.received.contains("Bearer \(secret)"))
        XCTAssertTrue(listenerLine(harness.approver.requests.last).hasPrefix("listening on [::1]:\(six.port): "))
        // The name the request was written with is the one the server is told.
        XCTAssertTrue(six.received.contains("Host: localhost:\(six.port)"), six.received)

        let four = try listener(family: 4)
        try add("demo/four", host: "http://localhost:\(four.port)")
        XCTAssertEqual(try get("http://localhost:\(four.port)/x", ref: "demo/four").status, 200)
        XCTAssertTrue(four.received.contains("Bearer \(secret)"))
        XCTAssertTrue(listenerLine(harness.approver.requests.last).hasPrefix("listening on 127.0.0.1:\(four.port): "))
    }

    // MARK: Remembered approvals

    func testARememberedApprovalIsForTheProgramItWasGivenFor() throws {
        let first = try listener()
        let port = first.port
        try add(host: "http://127.0.0.1:\(port)")

        _ = try get("http://127.0.0.1:\(port)/x")
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.rememberable, true)
        _ = try get("http://127.0.0.1:\(port)/y")
        XCTAssertEqual(harness.approver.requests.count, 1, "the same program is not asked about twice")

        // The server goes, and another program takes its port.
        first.stop()
        let second = try listener(port: port)
        XCTAssertNotEqual(second.pid, first.pid)

        _ = try get("http://127.0.0.1:\(port)/z")
        XCTAssertEqual(harness.approver.requests.count, 2, "the approval was used for another program")
        let prompt = try XCTUnwrap(harness.approver.requests.dropFirst().first)
        XCTAssertTrue(listenerLine(prompt).contains("pid \(second.pid)"), "\(prompt.details)")
        let changed = try XCTUnwrap(prompt.details.first { $0.contains("not the program") }, "\(prompt.details)")
        XCTAssertTrue(changed.contains("pid \(first.pid)"), changed)
        XCTAssertTrue(second.received.contains("Bearer \(secret)"))

        // The yes was for the new one, and holds for it.
        _ = try get("http://127.0.0.1:\(port)/again")
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertEqual(try harness.call(ListGrants()).grants.count, 1)
    }

    /// A session is asked about once. It names the programs that listen
    /// at that moment, and covers requests to them.
    func testASessionNamesWhoListensAndCoversThem() throws {
        let server = try listener()
        try add(host: "http://127.0.0.1:\(server.port)")
        _ = try harness.call(StartSession(refs: [try Ref("demo/dev")], duration: 600))
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertTrue(listenerLine(harness.approver.requests.first).contains("pid \(server.pid)"))

        _ = try get("http://127.0.0.1:\(server.port)/x")
        XCTAssertEqual(harness.approver.requests.count, 1, "the session named this program")

        // Another program on the port is not what the session was for.
        server.stop()
        let second = try listener(port: server.port)
        _ = try get("http://127.0.0.1:\(server.port)/y")
        XCTAssertEqual(harness.approver.requests.count, 2)
        let prompt = try XCTUnwrap(harness.approver.requests.dropFirst().first)
        XCTAssertTrue(listenerLine(prompt).contains("pid \(second.pid)"))
        XCTAssertTrue(prompt.details.contains { $0.contains("not the program") && $0.contains("pid \(server.pid)") })
    }

    /// A program that was not there when the session was approved is not
    /// one the session can stand in for.
    func testASessionDoesNotCoverAProgramThatCameLater() throws {
        let port = try freeLoopbackPort()
        try add(host: "http://127.0.0.1:\(port)")
        _ = try harness.call(StartSession(refs: [try Ref("demo/dev")], duration: 600))
        XCTAssertFalse(harness.approver.requests.first?.details.contains { $0.hasPrefix("listening on ") } ?? true)
        harness.approver.forget()

        let server = try listener(port: port)
        _ = try get("http://127.0.0.1:\(port)/x")
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertTrue(listenerLine(harness.approver.requests.first).contains("pid \(server.pid)"))
        _ = try get("http://127.0.0.1:\(port)/y")
        XCTAssertEqual(harness.approver.requests.count, 1)
        // The session is what it was: one approval, for as long as it was given.
        let grants = try harness.call(ListGrants()).grants
        XCTAssertEqual(grants.count, 1)
        XCTAssertNotNil(grants.first?.session)
    }

    // MARK: Between looking and sending

    /// The program that was named goes away while the person reads the
    /// prompt, and another one takes the port. The connection is made,
    /// and closed again without the request.
    func testAListenerSwappedAfterTheLookGetsNothing() throws {
        let named = try listener()
        let port = named.port
        try add(host: "http://127.0.0.1:\(port)")

        let trap = Mailbox<Trap>()
        harness.approver.answer { request in
            named.stop()
            if let swapped = try? Trap(port: port) { trap.put(swapped) }
            return .approved(remember: request.rememberable)
        }
        let message = assertFails(.denied) { try get("http://127.0.0.1:\(port)/v1/models") }
        let swapped = try XCTUnwrap(trap.take(timeout: 1), "the port could not be taken over")
        defer { swapped.stop() }

        XCTAssertTrue(message.contains("nothing was sent"), message)
        XCTAssertTrue(message.contains("pid \(named.pid)"), message)
        // The connection may have been made. Nothing was written to it.
        usleep(200_000)
        XCTAssertTrue(swapped.received.isEmpty, "\(swapped.received.count) bytes reached the program that took the port")
        XCTAssertEqual(try harness.call(ReadAudit(limit: 1)).entries.last?.outcome, .denied)
    }
}
