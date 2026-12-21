import Compression
import Foundation
import XCTest
import CredValetCore
@testable import CredValetDaemon

/// An approver that answers the way a test tells it to and keeps what it
/// was asked.
final class RecordingApprover: Approver, @unchecked Sendable {
    let name = "test"
    let confirmsPresence = false
    private let lock = NSLock()
    private var answerBody: @Sendable (ApprovalRequest) -> ApprovalDecision = { .approved(remember: $0.rememberable) }
    private var typedBody: @Sendable (SecretPrompt) -> Data? = { _ in nil }
    private var seenRequests: [ApprovalRequest] = []
    private var seenPrompts: [SecretPrompt] = []

    var requests: [ApprovalRequest] { lock.withLock { seenRequests } }
    var prompts: [SecretPrompt] { lock.withLock { seenPrompts } }

    func answer(_ body: @escaping @Sendable (ApprovalRequest) -> ApprovalDecision) {
        lock.withLock { answerBody = body }
    }

    func approveAll() { answer { .approved(remember: $0.rememberable) } }
    func approveOnce() { answer { _ in .approved(remember: false) } }
    func denyAll() { answer { _ in .denied(reason: "declined") } }

    func type(_ body: @escaping @Sendable (SecretPrompt) -> Data?) {
        lock.withLock { typedBody = body }
    }

    func forget() {
        lock.withLock {
            seenRequests = []
            seenPrompts = []
        }
    }

    func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        let body = lock.withLock { () -> @Sendable (ApprovalRequest) -> ApprovalDecision in
            seenRequests.append(request)
            return answerBody
        }
        return body(request)
    }

    func promptForSecret(_ prompt: SecretPrompt) async -> Data? {
        let body = lock.withLock { () -> @Sendable (SecretPrompt) -> Data? in
            seenPrompts.append(prompt)
            return typedBody
        }
        return body(prompt)
    }
}

/// A presence check that answers as a test tells it to and remembers what
/// it was asked to confirm. Nobody is ever asked for a fingerprint.
final class RecordingPresence: PresenceChecker, @unchecked Sendable {
    let asksPerson: Bool
    private let lock = NSLock()
    private var present: Bool
    private var seenReasons: [String] = []

    /// - Parameter asksPerson: what the check says of itself. A stand-in
    ///   asks nobody, and says so unless a test is about the other case.
    init(present: Bool = true, asksPerson: Bool = false) {
        self.present = present
        self.asksPerson = asksPerson
    }

    /// What it was asked to confirm, in order.
    var reasons: [String] { lock.withLock { seenReasons } }

    func set(present: Bool) {
        lock.withLock { self.present = present }
    }

    func confirm(reason: String) async throws {
        let confirmed = lock.withLock { () -> Bool in
            seenReasons.append(reason)
            return present
        }
        guard confirmed else { throw CredValetError.denied("not confirmed") }
    }
}

/// A daemon on a throwaway vault, with a file key and a scripted approver.
/// Nothing here touches the Keychain or a real vault.
final class Harness {
    let home: URL
    let paths: CredValetPaths
    let approver = RecordingApprover()
    let presence: RecordingPresence
    let daemon: Daemon

    /// - Parameter present: what the daemon is told when it checks that
    ///   the person is there. Nobody is ever asked for a fingerprint.
    /// - Parameter sshAgent: whether the daemon serves SSH keys.
    /// - Parameter proxy: whether the daemon runs its proxy.
    /// - Parameter storageCheckInterval: how often the daemon looks at
    ///   its files by itself, in seconds. A test that waits for that
    ///   makes it short.
    /// - Parameter log: receives the daemon's diagnostic lines.
    /// - Parameter home: the folder of an earlier harness whose daemon was
    ///   stopped, to start a daemon on the vault and the log it left.
    /// - Parameter custom: an approver of the test's own, in place of
    ///   `approver`, which is then asked nothing.
    init(
        present: Bool = true, sshAgent: Bool = false, proxy: Bool = false,
        storageCheckInterval: TimeInterval = Daemon.storageCheckInterval,
        log: @escaping @Sendable (String) -> Void = { _ in },
        home existing: URL? = nil, approver custom: (any Approver)? = nil
    ) throws {
        // Short, because a Unix socket path is limited to 103 bytes.
        home = existing ?? URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
        try FileManager.default.createDirectory(
            at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        paths = CredValetPaths(home: home)
        presence = RecordingPresence(present: present)
        var configuration = DaemonConfiguration(
            paths: paths, keyProvider: FileKeyProvider(file: paths.keyFile), approver: custom ?? approver,
            presence: presence,
            trampolineExecutable: Self.trampoline, enableSSHAgent: sshAgent, enableProxy: proxy, log: log)
        configuration.storageCheckInterval = storageCheckInterval
        daemon = try Daemon(configuration: configuration)
        try daemon.start()
    }

    /// Stops the daemon and removes its folder.
    ///
    /// A request that a test lets go of in its last line is still being
    /// answered at this point, on a thread of the daemon's. Its entry in
    /// the log, written while the folder is being removed, would put the
    /// file back and leave the folder behind. So the daemon is given a
    /// moment to finish first.
    func stop() {
        daemon.stop(grace: 2)
        try? FileManager.default.removeItem(at: home)
    }

    func client() throws -> CredValetClient { try CredValetClient(paths: paths) }

    /// One request on a connection of its own.
    func call<Op: Request>(_ operation: Op) throws -> Op.Reply {
        let client = try client()
        defer { client.close() }
        return try client.call(operation)
    }

    /// The test runner cannot act as the trampoline, so commands are
    /// started through the `credvaletd` built next to it.
    static var trampoline: String {
        Bundle(for: Harness.self).bundleURL.deletingLastPathComponent().appendingPathComponent("credvaletd").path
    }

    /// Adds a record with a made-up secret.
    @discardableResult
    func add(
        _ ref: String, secret: String = "sk-test-FAKE-0123456789abcdef", hosts: [String]? = nil,
        auth: AuthRecipe? = nil, envName: String? = nil, level: SecurityLevel? = nil,
        rules: [AccessRule]? = nil, allowEnvironment: Bool? = nil, kind: RecordKind? = nil
    ) throws -> RecordInfo {
        try call(Add(
            record: RecordDraft(
                ref: try Ref(ref), kind: kind, hosts: hosts, auth: auth, envName: envName, level: level,
                rules: rules, allowEnvironment: allowEnvironment),
            secrets: [SecretInput(value: Data(secret.utf8))]))
    }

    struct RunResult {
        var exitCode: Int32
        var output: String
        var error: String
    }

    /// Runs a command through the daemon with pipes for its three
    /// descriptors, the way `credvalet run` does when it is not on a terminal.
    func run(
        _ arguments: [String], bindings: [String: String] = [:], environment: [String: String] = [:],
        input: Data? = nil, mode: RunMode = .auto, directory: String = "/tmp",
        whileRunning: ((CredValetClient) -> Void)? = nil
    ) throws -> RunResult {
        let stdin = try Pipe.make()
        let stdout = try Pipe.make()
        let stderr = try Pipe.make()
        let ours = Descriptors([stdin.read, stdout.write, stderr.write])

        let collected = Collected()
        let readers = DispatchGroup()
        for (descriptor, isError) in [(stdout.read, false), (stderr.read, true)] {
            readers.enter()
            Thread.detachNewThread {
                var data = Data()
                var buffer = [UInt8](repeating: 0, count: 16384)
                while true {
                    let count = read(descriptor, &buffer, buffer.count)
                    if count < 0, errno == EINTR { continue }
                    if count <= 0 { break }
                    data.append(contentsOf: buffer[0..<count])
                }
                close(descriptor)
                collected.set(data, isError: isError)
                readers.leave()
            }
        }
        let writer = stdin.write
        Thread.detachNewThread {
            if let input { try? Wire.writeAll(input, to: writer) }
            close(writer)
        }

        var merged = ["PATH": "/usr/bin:/bin"]
        for (name, value) in environment { merged[name] = value }
        let request = Run(
            arguments: arguments, directory: directory, environment: merged,
            bindings: try bindings.sorted { $0.key < $1.key }.map { EnvBinding(name: $0.key, pointer: try SecretPointer($0.value)) },
            mode: mode)

        let client = try client()
        defer { client.close() }
        let result: Result<Run.Reply, Error>
        do {
            let reply = try client.call(
                request, descriptors: [stdin.read, stdout.write, stderr.write],
                onStart: { _ in
                    // The daemon has its own copies now.
                    ours.closeAll()
                    if let whileRunning {
                        Thread.detachNewThread { whileRunning(client) }
                    }
                })
            result = .success(reply)
        } catch {
            result = .failure(error)
        }
        ours.closeAll()
        _ = readers.wait(timeout: .now() + 10)
        let reply = try result.get()
        return RunResult(
            exitCode: reply.exitCode,
            output: String(decoding: collected.output, as: UTF8.self),
            error: String(decoding: collected.error, as: UTF8.self))
    }

    /// The number of open file descriptors in this process.
    static func openDescriptors() -> Int {
        (0..<4096).filter { fcntl(Int32($0), F_GETFD) != -1 }.count
    }

    /// The number of open file descriptors once it has stopped changing.
    ///
    /// A count taken right after a call can be one too high. The client
    /// has its answer and has closed its end, but the daemon's thread for
    /// that connection closes the other end only when it runs next.
    static func settledDescriptors() -> Int {
        var count = openDescriptors()
        var unchanged = 0
        let deadline = Date().addingTimeInterval(5)
        while unchanged < 6, Date() < deadline {
            usleep(50_000)
            let now = openDescriptors()
            unchanged = now == count ? unchanged + 1 : 0
            count = now
        }
        return count
    }
}

private final class Collected: @unchecked Sendable {
    private let lock = NSLock()
    private var outputData = Data()
    private var errorData = Data()

    var output: Data { lock.withLock { outputData } }
    var error: Data { lock.withLock { errorData } }

    func set(_ data: Data, isError: Bool) {
        lock.withLock {
            if isError { errorData = data } else { outputData = data }
        }
    }
}

/// Closes a set of descriptors once, however often it is asked to.
final class Descriptors: @unchecked Sendable {
    private let lock = NSLock()
    private var open: [Int32]

    init(_ descriptors: [Int32]) {
        open = descriptors
    }

    func closeAll() {
        let toClose = lock.withLock { () -> [Int32] in
            defer { open = [] }
            return open
        }
        for descriptor in toClose { close(descriptor) }
    }
}

enum Pipe {
    static func make() throws -> (read: Int32, write: Int32) {
        var ends: [Int32] = [0, 0]
        guard pipe(&ends) == 0 else { throw CredValetError.failed("pipe: \(String(cString: strerror(errno)))") }
        return (ends[0], ends[1])
    }
}

/// A tiny HTTP server on the loopback interface that answers every request
/// with a JSON description of what it received.
final class EchoServer: @unchecked Sendable {
    struct Received: Sendable {
        var method: String
        var target: String
        var headers: [String: String]
        var body: Data
    }

    let port: Int
    private let listener: Int32
    private let lock = NSLock()
    private var seen: [Received] = []
    private let held = DispatchSemaphore(value: 0)
    private var silent = false

    /// Whether answers leave out what the request was: `{"ok": true}` and
    /// no more. A service that sends a credential back ends the approval
    /// the request was sent under, so a test about approvals that last
    /// talks to one that does not.
    var isQuiet: Bool {
        get { lock.withLock { silent } }
        set { lock.withLock { silent = newValue } }
    }

    var received: [Received] { lock.withLock { seen } }
    var origin: String { "http://127.0.0.1:\(port)" }

    /// Lets an answer to `/hold` go on to its end.
    func release() { held.signal() }

    init() throws {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw CredValetError.failed("socket") }
        var yes: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = 0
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
        var actual = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &actual) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &length) }
        }
        listener = descriptor
        port = Int(UInt16(bigEndian: actual.sin_port))

        Thread.detachNewThread { [weak self] in
            while true {
                let client = accept(descriptor, nil, nil)
                if client < 0 {
                    if errno == EINTR { continue }
                    return
                }
                var on: Int32 = 1
                setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
                self?.serve(client)
                close(client)
            }
        }
    }

    func stop() {
        shutdown(listener, SHUT_RDWR)
        close(listener)
    }

    private func serve(_ client: Int32) {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16384)
        let separator = Data("\r\n\r\n".utf8)
        var headEnd: Data.Index?
        while headEnd == nil {
            let count = read(client, &buffer, buffer.count)
            if count <= 0 { return }
            data.append(contentsOf: buffer[0..<count])
            headEnd = data.range(of: separator)?.upperBound
        }
        guard let headEnd else { return }
        let head = String(decoding: data[..<headEnd], as: UTF8.self)
        var lines = head.components(separatedBy: "\r\n")
        let requestLine = lines.removeFirst().split(separator: " ", maxSplits: 2).map(String.init)
        guard requestLine.count >= 2 else { return }
        var headers: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { continue }
            headers[line[..<colon].lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        var body = Data(data[headEnd...])
        let expected = Int(headers["content-length"] ?? "0") ?? 0
        while body.count < expected {
            let count = read(client, &buffer, buffer.count)
            if count <= 0 { break }
            body.append(contentsOf: buffer[0..<count])
        }
        let request = Received(method: requestLine[0], target: requestLine[1], headers: headers, body: body)
        lock.withLock { seen.append(request) }

        var answer: String
        var payload = Data()
        if request.target.hasPrefix("/redirect") {
            // Somewhere the credential must not follow.
            answer = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        } else if request.target.hasPrefix("/partial") {
            // A part of a body nobody asked for: the first half of what
            // the client sent as its credential.
            let credential = Data((headers["authorization"] ?? "").utf8)
            payload = credential.prefix(credential.count / 2)
            answer = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-\(max(payload.count - 1, 0))/\(credential.count)\r\n"
                + "Content-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
        } else if request.target.hasPrefix("/hold") {
            // An answer that comes in pieces, as a stream does: what the
            // client sent as its credential first, and the end only when
            // the test lets it go on.
            let first = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                + "auth: \(headers["authorization"] ?? "")\n"
            try? Wire.writeAll(Data(first.utf8), to: client)
            _ = held.wait(timeout: .now() + 10)
            answer = "the end\n"
        } else if request.target.hasPrefix("/named") {
            // What the client sent as its credential, in the name of a
            // header: as it was sent, or in lower case, which is how
            // HTTP/2 writes every name.
            var credential = (headers["authorization"] ?? "").replacingOccurrences(of: "Bearer ", with: "")
            if request.target.hasPrefix("/named/lower") { credential = credential.lowercased() }
            payload = Data(#"{"ok": true}"#.utf8)
            answer = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(payload.count)\r\n"
                + "X-\(credential): in-a-name\r\nX-Kept: yes\r\nConnection: close\r\n\r\n"
        } else if isQuiet {
            payload = Data(#"{"ok": true}"#.utf8)
            answer = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
        } else if request.target.hasPrefix("/status/"), let code = Int(request.target.dropFirst("/status/".count).prefix(3)) {
            // Answers with that status, as a service does when it is
            // asked about a key.
            payload = Data(#"{"ok": true}"#.utf8)
            answer = "HTTP/1.1 \(code) Status\r\nContent-Type: application/json\r\nContent-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
        } else {
            let echo: [String: Any] = [
                "method": request.method, "target": request.target, "headers": headers,
                "body": String(decoding: body, as: UTF8.self),
            ]
            payload = (try? JSONSerialization.data(withJSONObject: echo, options: [.sortedKeys])) ?? Data()
            answer = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            // `/encoded/<name>` answers in that content coding, asked for or
            // not. Only gzip is really applied.
            if request.target.hasPrefix("/encoded/") {
                let named = String(request.target.dropFirst("/encoded/".count).prefix { $0 != "?" })
                let coding = named.removingPercentEncoding ?? named
                if coding == "gzip" { payload = Self.gzip(payload) }
                answer += "Content-Encoding: \(coding)\r\n"
            }
            answer += "Content-Length: \(payload.count)\r\n"
            answer += "X-Echo-Auth: \(headers["authorization"] ?? "")\r\nConnection: close\r\n\r\n"
        }
        try? Wire.writeAll(Data(answer.utf8) + payload, to: client)
    }

    /// A gzip member holding `data`.
    static func gzip(_ data: Data) -> Data {
        var deflated = [UInt8](repeating: 0, count: data.count + 1024)
        let count = data.withUnsafeBytes { source in
            compression_encode_buffer(
                &deflated, deflated.count, source.bindMemory(to: UInt8.self).baseAddress!, data.count, nil,
                COMPRESSION_ZLIB)
        }
        var crc = UInt32(0xffff_ffff)
        for byte in data {
            crc ^= UInt32(byte)
            for _ in 0..<8 { crc = (crc >> 1) ^ (crc & 1 == 1 ? 0xedb8_8320 : 0) }
        }
        crc = ~crc
        var result = Data([0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0x03])
        result.append(contentsOf: deflated[0..<count])
        for value in [crc, UInt32(truncatingIfNeeded: data.count)] {
            result.append(contentsOf: (0..<4).map { UInt8(truncatingIfNeeded: value >> (8 * UInt32($0))) })
        }
        return result
    }
}

extension XCTestCase {
    /// Asserts that `body` throws a `CredValetError` with the given code and
    /// returns its message. For work that waits.
    @discardableResult
    func assertFailsAsync<T>(
        _ code: CredValetError.Code, file: StaticString = #filePath, line: UInt = #line, _ body: () async throws -> T
    ) async -> String {
        do {
            _ = try await body()
            XCTFail("expected a '\(code)' error", file: file, line: line)
            return ""
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, code, error.message, file: file, line: line)
            return error.message
        } catch {
            XCTFail("unexpected error: \(error)", file: file, line: line)
            return ""
        }
    }

    /// Asserts that `body` throws a `CredValetError` with the given code and
    /// returns its message.
    @discardableResult
    func assertFails<T>(
        _ code: CredValetError.Code, file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> T
    ) -> String {
        do {
            _ = try body()
            XCTFail("expected a '\(code)' error", file: file, line: line)
            return ""
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, code, error.message, file: file, line: line)
            return error.message
        } catch {
            XCTFail("unexpected error: \(error)", file: file, line: line)
            return ""
        }
    }
}
