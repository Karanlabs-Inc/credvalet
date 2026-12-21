import Foundation
import XCTest
import CredValetCore
@testable import CredValetDaemon
@testable import CredValetMCP

// What the tests in this target share: a daemon on a throwaway vault, a
// client that talks to an `MCPServer` in this process, a small HTTP server,
// and made-up secrets.
//
// The daemon part follows Tests/CredValetDaemonTests/Harness.swift. It is a copy
// because one test target cannot import another.

// MARK: - A scripted person

/// An approver that answers the way a test tells it to and keeps what it
/// was asked.
final class ScriptedApprover: Approver, @unchecked Sendable {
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
    func denyAll() { answer { _ in .denied(reason: "declined") } }

    /// What the person types when asked for a secret. Nil is "cancel".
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

// MARK: - A daemon

/// A daemon on a throwaway vault, with a file key and a scripted approver.
/// Nothing here touches the Keychain, the clipboard or a real vault.
final class DaemonHarness {
    let home: URL
    let paths: CredValetPaths
    let approver = ScriptedApprover()
    let daemon: Daemon

    /// - Parameter proxy: whether the daemon runs its proxy, which is how a
    ///   command is given a placeholder instead of the secret.
    init(proxy: Bool = false) throws {
        home = Self.unusedHome()
        try FileManager.default.createDirectory(
            at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        paths = CredValetPaths(home: home)
        daemon = try Daemon(configuration: DaemonConfiguration(
            paths: paths, keyProvider: FileKeyProvider(file: paths.keyFile), approver: approver,
            trampolineExecutable: Self.trampoline, enableSSHAgent: false, enableProxy: proxy))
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

    /// Short, because a Unix socket path is limited to 103 bytes.
    static func unusedHome() -> URL {
        URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
    }

    /// The test runner cannot act as the trampoline, so commands are
    /// started through the `credvaletd` built next to it.
    static var trampoline: String {
        Bundle(for: DaemonHarness.self).bundleURL.deletingLastPathComponent().appendingPathComponent("credvaletd").path
    }

    /// One request on a connection of its own, without the MCP server.
    func call<Op: Request>(_ operation: Op) throws -> Op.Reply {
        let client = try CredValetClient(paths: paths)
        defer { client.close() }
        return try client.call(operation)
    }

    /// Adds a record with a made-up secret.
    @discardableResult
    func add(
        _ ref: String, secret: String = Fixture.secret, kind: RecordKind? = nil, title: String? = nil,
        service: String? = nil, environment: String? = nil, tags: [String]? = nil, fields: [String: String]? = nil,
        hosts: [String]? = nil, auth: AuthRecipe? = nil, envName: String? = nil, level: SecurityLevel? = nil,
        allowEnvironment: Bool? = nil
    ) throws -> RecordInfo {
        try call(Add(
            record: RecordDraft(
                ref: try Ref(ref), kind: kind, title: title, service: service, environment: environment, tags: tags,
                fields: fields, hosts: hosts, auth: auth, envName: envName, level: level,
                allowEnvironment: allowEnvironment),
            secrets: [SecretInput(value: Data(secret.utf8))]))
    }

    /// What an MCP server started next to this daemon would be told about
    /// its own process.
    func configuration(environment: [String: String] = [:], directory: String = "/private/tmp") -> MCPServer.Configuration {
        var merged = ["PATH": "/usr/bin:/bin"]
        for (name, value) in environment { merged[name] = value }
        return MCPServer.Configuration(paths: paths, environment: merged, directory: directory, fileModeMask: 0o022)
    }

    /// credvalet's tools, pointed at this daemon.
    func tools(environment: [String: String] = [:], directory: String = "/private/tmp", stopGrace: TimeInterval = 5) -> [MCPTool] {
        var tools = CredValetTools(configuration: configuration(environment: environment, directory: directory))
        tools.stopGrace = stopGrace
        return tools.all
    }
}

// MARK: - An MCP client

/// What a tool call came back with.
struct ToolReply {
    var isError: Bool
    var text: String
    /// The text read as JSON, or null when it is not JSON.
    var json: JSON

    subscript(key: String) -> JSON? { json[key] }
}

/// A client for an `MCPServer` that runs in this process: two pipes, and the
/// server on a thread of its own, the way an agent would have it as a child
/// process.
final class MCPSession: @unchecked Sendable {
    private let toServer: Int32
    private let condition = NSCondition()
    // Guarded by `condition`.
    private var messages: [JSON] = []
    private var violations: [String] = []
    private var diagnostics: [String] = []
    private var outputEnded = false
    private var returned = false
    private var inputClosed = false
    private var lastID = 0

    init(tools: [MCPTool], closingGrace: TimeInterval = MCPServer.closingGrace) throws {
        var up: [Int32] = [0, 0]
        var down: [Int32] = [0, 0]
        guard pipe(&up) == 0, pipe(&down) == 0 else { throw CredValetError.failed("pipe: \(String(cString: strerror(errno)))") }
        toServer = up[1]
        // Writing to a server that has gone must be an error, not a signal.
        _ = fcntl(toServer, F_SETNOSIGPIPE, 1)

        let serverInput = up[0]
        let serverOutput = down[1]
        let clientInput = down[0]
        let server = MCPServer(tools: tools, input: serverInput, output: serverOutput, closingGrace: closingGrace) { [weak self] line in
            guard let self else { return }
            self.condition.lock()
            self.diagnostics.append(line)
            self.condition.unlock()
        }
        Thread.detachNewThread { [self] in
            server.run()
            close(serverInput)
            close(serverOutput)
            condition.lock()
            returned = true
            condition.broadcast()
            condition.unlock()
        }
        Thread.detachNewThread { [self] in
            var pending: [UInt8] = []
            var buffer = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                let count = read(clientInput, &buffer, buffer.count)
                if count < 0, errno == EINTR { continue }
                if count <= 0 { break }
                pending.append(contentsOf: buffer[0..<count])
                while let newline = pending.firstIndex(of: 0x0A) {
                    received(Array(pending[..<newline]))
                    pending.removeSubrange(...newline)
                }
            }
            close(clientInput)
            condition.lock()
            if !pending.isEmpty { violations.append("output ended in the middle of a line") }
            outputEnded = true
            condition.broadcast()
            condition.unlock()
        }
    }

    /// One line of the server's output. It has to be a protocol message and
    /// nothing else.
    private func received(_ line: [UInt8]) {
        let text = String(decoding: line, as: UTF8.self)
        condition.lock()
        defer {
            condition.broadcast()
            condition.unlock()
        }
        guard let message = try? JSON.parse(text) else {
            violations.append("not JSON: \(text.prefix(200))")
            return
        }
        let parts = message.array ?? [message]
        if parts.isEmpty || parts.contains(where: { $0["jsonrpc"]?.string != "2.0" || $0.members == nil }) {
            violations.append("not a JSON-RPC message: \(text.prefix(200))")
        }
        messages.append(message)
    }

    // MARK: Sending

    /// Sends bytes as they are.
    func write(_ data: Data) {
        do {
            try Wire.writeAll(data, to: toServer)
        } catch {
            XCTFail("could not write to the server: \(error)")
        }
    }

    /// Sends one line.
    func send(_ text: String) {
        write(Data((text + "\n").utf8))
    }

    func send(_ message: JSON) {
        send(message.serialized())
    }

    func notify(_ method: String, _ params: JSON? = nil) {
        var members = [JSON.Member("jsonrpc", "2.0"), JSON.Member("method", .string(method))]
        if let params { members.append(JSON.Member("params", params)) }
        send(.object(members))
    }

    /// Sends a request and returns the id it was given.
    @discardableResult
    func post(_ method: String, _ params: JSON? = nil, id: JSON? = nil) -> JSON {
        let id = id ?? newID()
        var members = [JSON.Member("jsonrpc", "2.0"), JSON.Member("id", id), JSON.Member("method", .string(method))]
        if let params { members.append(JSON.Member("params", params)) }
        send(.object(members))
        return id
    }

    private func newID() -> JSON {
        condition.lock()
        defer { condition.unlock() }
        lastID += 1
        return .number(String(lastID))
    }

    // MARK: Receiving

    /// The reply to the request with this id. Other messages stay where
    /// they are. Nil if none came in time.
    func reply(to id: JSON, within timeout: TimeInterval = 20) -> JSON? {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while true {
            if let index = messages.firstIndex(where: { $0["id"] == id && $0["method"] == nil }) {
                return messages.remove(at: index)
            }
            if outputEnded || Date() >= deadline { return nil }
            _ = condition.wait(until: deadline)
        }
    }

    /// The next message, whatever it is.
    func next(within timeout: TimeInterval = 20) -> JSON? {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while messages.isEmpty {
            if outputEnded || Date() >= deadline { return nil }
            _ = condition.wait(until: deadline)
        }
        return messages.removeFirst()
    }

    /// Waits a moment, then says what arrived that nobody took.
    func unclaimed(after interval: TimeInterval = 0.3) -> [JSON] {
        Thread.sleep(forTimeInterval: interval)
        condition.lock()
        defer { condition.unlock() }
        return messages
    }

    /// Sends a request and waits for its reply.
    func request(
        _ method: String, _ params: JSON? = nil, id: JSON? = nil, within timeout: TimeInterval = 20,
        file: StaticString = #filePath, line: UInt = #line
    ) -> JSON {
        let id = post(method, params, id: id)
        guard let reply = reply(to: id, within: timeout) else {
            XCTFail("no reply to \(method)", file: file, line: line)
            return .null
        }
        return reply
    }

    /// Calls a tool and waits for its result.
    func call(
        _ tool: String, _ arguments: JSON = [:], within timeout: TimeInterval = 30,
        file: StaticString = #filePath, line: UInt = #line
    ) -> ToolReply {
        let reply = request("tools/call", ["name": .string(tool), "arguments": arguments], within: timeout, file: file, line: line)
        return Self.toolReply(reply, file: file, line: line)
    }

    /// Reads a `tools/call` reply. A protocol error fails the test: tools
    /// answer with results.
    static func toolReply(_ reply: JSON, file: StaticString = #filePath, line: UInt = #line) -> ToolReply {
        guard let result = reply["result"], let isError = result["isError"]?.bool,
              let content = result["content"]?.array, content.count == 1, content[0]["type"]?.string == "text",
              let text = content[0]["text"]?.string
        else {
            XCTFail("not a tool result: \(reply.serialized())", file: file, line: line)
            return ToolReply(isError: true, text: reply.serialized(), json: .null)
        }
        return ToolReply(isError: isError, text: text, json: (try? JSON.parse(text)) ?? .null)
    }

    // MARK: Ending

    /// Lines the server wrote that were not protocol messages.
    var protocolViolations: [String] {
        condition.lock()
        defer { condition.unlock() }
        return violations
    }

    /// What the server wanted logged.
    var log: [String] {
        condition.lock()
        defer { condition.unlock() }
        return diagnostics
    }

    /// Closes the server's input without waiting for anything.
    func closeInput() {
        condition.lock()
        let already = inputClosed
        inputClosed = true
        condition.unlock()
        if !already { close(toServer) }
    }

    /// Ends the input, as a client that exits does, and waits for the
    /// server to return. False if it did not.
    @discardableResult
    func finish(within timeout: TimeInterval = 15) -> Bool {
        closeInput()
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while !(returned && outputEnded) {
            if Date() >= deadline { return false }
            _ = condition.wait(until: deadline)
        }
        return true
    }
}

// MARK: - Something to send requests to

/// A tiny HTTP server on the loopback interface. It answers with a JSON
/// description of what it received, except for a few paths that return
/// something a test needs.
final class EchoServer: @unchecked Sendable {
    struct Received: Sendable {
        var method: String
        var target: String
        var headers: [String: String]
        var body: Data
    }

    /// What `/binary` answers with: bytes that are not text.
    static let binary = Data([0xFF, 0xFE, 0x00, 0x80, 0x01, 0xC3])
    /// How much `/large` answers with.
    static let largeSize = 300_000

    let port: Int
    private let listener: Int32
    private let lock = NSLock()
    private var seen: [Received] = []
    private var silent = false

    /// Whether the answers leave out what was received. An answer that
    /// holds the secret ends the approval the request was sent under, so
    /// a test about approvals that last talks to a server that is quiet.
    var isQuiet: Bool {
        get { lock.withLock { silent } }
        set { lock.withLock { silent = newValue } }
    }

    var received: [Received] { lock.withLock { seen } }
    var origin: String { "http://127.0.0.1:\(port)" }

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

        var payload: Data
        var type = "application/json"
        if isQuiet {
            payload = Data(#"{"ok": true}"#.utf8)
            let answer = "HTTP/1.1 200 OK\r\nContent-Type: \(type)\r\nContent-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
            try? Wire.writeAll(Data(answer.utf8) + payload, to: client)
            return
        } else if request.target.hasPrefix("/binary") {
            payload = Self.binary
            type = "application/octet-stream"
        } else if request.target.hasPrefix("/large") {
            payload = Data(repeating: UInt8(ascii: "a"), count: Self.largeSize)
            type = "text/plain"
        } else {
            let description: [String: Any] = [
                "method": request.method, "target": request.target, "headers": headers,
                "body": String(decoding: body, as: UTF8.self),
            ]
            payload = (try? JSONSerialization.data(withJSONObject: description, options: [.sortedKeys])) ?? Data()
        }
        var response = "HTTP/1.1 200 OK\r\nContent-Type: \(type)\r\nContent-Length: \(payload.count)\r\n"
        response += "X-Echo-Auth: \(headers["authorization"] ?? "")\r\nConnection: close\r\n\r\n"
        try? Wire.writeAll(Data(response.utf8) + payload, to: client)
    }
}

// MARK: - Made-up values

/// Values for tests. None is a real credential, and the ones that have the
/// shape of a real token are put together at run time: a literal that
/// matches a token format would be stopped by the secret scanning of the
/// place this repository is published.
enum Fixture {
    /// What records hold unless a test says otherwise.
    static let secret = "sk-test-FAKE-0123456789abcdef"

    static let base62 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    static let base64url = base62 + "-_"
    static let hex = "0123456789abcdef"
    static let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /// `count` characters of `alphabet`, the same ones on every run.
    static func body(_ count: Int, _ alphabet: String = base62, seed: UInt64 = 1) -> String {
        let characters = Array(alphabet)
        var state = seed &* 0x9E37_79B9_7F4A_7C15 &+ 0x2545_F491_4F6C_DD1D
        var result = ""
        for _ in 0..<count {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            result.append(characters[Int((state >> 33) % UInt64(characters.count))])
        }
        return result
    }

    static func base64url(_ text: String) -> String {
        Data(text.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// A token in the shape GitHub gives out.
    static var gitHubToken: String { "ghp_" + body(36) }
}

/// A directory that exists for one test.
final class TemporaryDirectory {
    let url: URL

    init() throws {
        // Resolved, so that paths built from it compare equal to paths the
        // code under test hands back.
        let base = URL(fileURLWithPath: NSTemporaryDirectory()).resolvingSymlinksInPath()
        url = base.appendingPathComponent("credvalet-mcp-tests-" + UUID().uuidString.prefix(8).lowercased())
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    }

    var path: String { url.path }

    func remove() {
        try? FileManager.default.removeItem(at: url)
    }
}

/// Waits until `condition` holds. False if it did not in time.
func eventually(within timeout: TimeInterval = 10, _ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        if Date() >= deadline { return false }
        usleep(20_000)
    }
    return true
}
