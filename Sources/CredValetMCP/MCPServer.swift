import Foundation
import CredValetCore

/// The names and numbers the Model Context Protocol fixes.
///
/// Checked against the specification at modelcontextprotocol.io. Revision
/// 2026-07-28 dropped the `initialize` handshake: each request now says in
/// its `_meta` which revision it speaks. Earlier revisions start with
/// `initialize`. This server speaks both, as the specification allows, so
/// that one binary works with clients on either side of the change.
enum MCP {
    /// Revisions in which every request carries its own version.
    static let statelessVersions = ["2026-07-28"]
    /// Revisions that begin with `initialize`, newest first.
    static let handshakeVersions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
    static var allVersions: [String] { statelessVersions + handshakeVersions }

    enum Meta {
        static let protocolVersion = "io.modelcontextprotocol/protocolVersion"
        static let clientCapabilities = "io.modelcontextprotocol/clientCapabilities"
        static let serverInfo = "io.modelcontextprotocol/serverInfo"
    }

    enum ErrorCode {
        static let parseError = -32700
        static let invalidRequest = -32600
        static let methodNotFound = -32601
        static let invalidParams = -32602
        static let internalError = -32603
        /// In the range JSON-RPC leaves to the server: it has too much
        /// to do to take this on.
        static let serverBusy = -32000
        static let unsupportedProtocolVersion = -32022
    }

    /// How long a client may keep the answer to `server/discover` and
    /// `tools/list`. Neither changes while the process lives.
    static let cacheMilliseconds = 3_600_000

    /// What `initialize` and `server/discover` tell the agent.
    static var instructions: String {
        let cli = Brand.cli
        return """
        \(Brand.displayName) keeps this machine's credentials. You can use a secret. You cannot read one, and you never need to.
        Find what exists with \(cli)_find; names look like \(Brand.referenceScheme)://myapp/stripe. \
        Run a command that needs a secret with \(cli)_run, or call an API with \(cli)_http: \(Brand.displayName) puts the secret in. \
        Output that shows \(String(decoding: Redactor.marker, as: UTF8.self)) is working as intended.
        To store a new secret, ask the person to copy it and call \(cli)_save. Never ask for a secret to be pasted into the chat, \
        and do not read .env or key files to get one.
        A call may wait while a person is asked to approve it. If \(Brand.displayName) refuses, say so and stop. \
        Do not look for another way to get the secret.
        """
    }
}

/// A Model Context Protocol server over a pair of file descriptors: one JSON
/// message per line in, one per line out.
///
/// It gives an agent credvalet's tools: find a credential, run a command or make
/// an HTTP request with one, save a new one. None of them returns a secret.
///
/// The thread that calls `run` only reads and answers what can be answered
/// at once. Each tool call gets a thread of its own, because one may wait
/// minutes for a person to approve it while the client goes on talking.
public final class MCPServer: @unchecked Sendable {
    /// What the tools take from the process they run in.
    public struct Configuration: Sendable {
        /// Where the daemon is.
        public var paths: CredValetPaths
        /// The environment commands are started with, before secrets are added.
        public var environment: [String: String]
        /// The directory commands run in when a call names none.
        public var directory: String
        /// The umask commands are started with.
        public var fileModeMask: UInt16?

        public init(paths: CredValetPaths, environment: [String: String], directory: String, fileModeMask: UInt16? = nil) {
            self.paths = paths
            self.environment = environment
            self.directory = directory
            self.fileModeMask = fileModeMask
        }

        /// The configuration of this process: its daemon, environment,
        /// directory and umask. Call it before starting threads, because
        /// the umask can only be read by setting it.
        public static func current() -> Configuration {
            let mask = umask(0)
            umask(mask)
            return Configuration(
                paths: .resolve(),
                environment: ProcessInfo.processInfo.environment,
                directory: FileManager.default.currentDirectoryPath,
                fileModeMask: UInt16(mask))
        }
    }

    /// No message a client can usefully send is larger than a frame the
    /// daemon accepts.
    static let maximumMessageSize = 64 * 1024 * 1024
    /// More calls than this at once is a client gone wrong, and each one
    /// holds a connection to the daemon.
    static let maximumConcurrentCalls = 32
    /// How long calls in progress get to finish once the input has ended.
    static let closingGrace: TimeInterval = 5

    private let input: Int32
    private let output: Int32
    private let tools: [MCPTool]
    private let closingGrace: TimeInterval
    private let log: @Sendable (String) -> Void

    private let writeLock = NSLock()
    private let state = NSCondition()
    // Guarded by `state`.
    /// Tool calls that can still be cancelled, by request id.
    private var calls: [String: CallContext] = [:]
    /// Work that still owes the client a reply: tool calls and batches.
    private var running = 0
    /// How many of those are tool calls. This is what the limit is on: a
    /// batch that is waiting for a call of its own is not a call more.
    private var runningCalls = 0
    private var runningBatches = 0
    /// True once the input has ended and the calls still in progress
    /// were told to stop. No call begins after that.
    private var closing = false

    /// A server with credvalet's tools.
    ///
    /// - Parameters:
    ///   - input: the descriptor requests are read from.
    ///   - output: the descriptor replies are written to. Nothing else is
    ///     ever written to it.
    public convenience init(configuration: Configuration = .current(), input: Int32 = STDIN_FILENO, output: Int32 = STDOUT_FILENO) {
        self.init(tools: CredValetTools(configuration: configuration).all, input: input, output: output) { message in
            FileHandle.standardError.write(Data("\(Brand.cli) mcp: \(message)\n".utf8))
        }
    }

    init(
        tools: [MCPTool], input: Int32, output: Int32, closingGrace: TimeInterval = MCPServer.closingGrace,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.tools = tools
        self.input = input
        self.output = output
        self.closingGrace = closingGrace
        self.log = log
        // A client that went away must show up as a failed write, not as
        // a signal that ends the process.
        _ = fcntl(output, F_SETNOSIGPIPE, 1)
    }

    /// Serves until the input ends, then gives calls in progress a moment
    /// to answer and returns.
    public func run() {
        var reader = LineReader(descriptor: input, maximumLength: Self.maximumMessageSize)
        while let line = reader.next() {
            switch line {
            case .tooLong:
                log("dropped a message over \(Self.maximumMessageSize) bytes")
                write(Self.failure(id: .null, MCP.ErrorCode.invalidRequest, "Invalid Request: the message is too large"))
            case .text(let bytes):
                receive(bytes)
            }
        }
        close()
    }

    // MARK: - Messages

    private func receive(_ line: [UInt8]) {
        // Blank lines between messages are harmless.
        guard line.contains(where: { $0 != 0x20 && $0 != 0x09 && $0 != 0x0D }) else { return }
        let message: JSON
        do {
            message = try JSONParser.parse(line).json
        } catch {
            write(Self.failure(id: .null, MCP.ErrorCode.parseError, "Parse error: \(error)"))
            return
        }
        guard case .array(let batch) = message else {
            handle(message, concurrently: true) { [self] in write($0) }
            return
        }
        // Revision 2025-03-26 lets a client send several messages as one
        // array and expects one array back.
        guard !batch.isEmpty else {
            write(Self.failure(id: .null, MCP.ErrorCode.invalidRequest, "Invalid Request: an empty batch"))
            return
        }
        // Each batch has a thread of its own, so there are only so many.
        state.lock()
        let room = runningBatches < Self.maximumConcurrentCalls
        if room {
            runningBatches += 1
            running += 1
        }
        state.unlock()
        guard room else {
            write(Self.failure(id: .null, MCP.ErrorCode.serverBusy, "Too many batches are in progress. Wait for some to finish."))
            return
        }
        Thread.detachNewThread { [self] in
            var replies: [JSON] = []
            for element in batch {
                handle(element, concurrently: false) { replies.append($0) }
            }
            if !replies.isEmpty { write(.array(replies)) }
            finished(.batch)
        }
    }

    /// Handles one message. `respond` gets the reply, if there is one:
    /// notifications and cancelled calls have none. With `concurrently`, a
    /// tool call returns at once and answers later from its own thread.
    private func handle(_ message: JSON, concurrently: Bool, respond: @escaping (JSON) -> Void) {
        guard case .object = message else {
            respond(Self.failure(id: .null, MCP.ErrorCode.invalidRequest, "Invalid Request: a message is a JSON object"))
            return
        }
        // An answer to a question this server never asked. It sends none.
        if message["method"] == nil, message["result"] != nil || message["error"] != nil { return }

        let givenID = message["id"]
        let usableID: JSON? = {
            switch givenID {
            case .string, .number: return givenID
            default: return nil
            }
        }()
        guard message["jsonrpc"]?.string == "2.0", let method = message["method"]?.string else {
            respond(Self.failure(id: usableID ?? .null, MCP.ErrorCode.invalidRequest, "Invalid Request: expected \"jsonrpc\": \"2.0\" and a method"))
            return
        }
        guard givenID != nil else {
            notification(method, message["params"])
            return
        }
        guard let id = usableID else {
            respond(Self.failure(id: .null, MCP.ErrorCode.invalidRequest, "Invalid Request: an id is a string or a number"))
            return
        }
        let params = Self.objectIfAbsent(message["params"])
        guard case .object = params else {
            respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Invalid params: params is an object"))
            return
        }

        // Which revision the request speaks decides what a result looks like.
        let stateless: Bool
        if let declared = params["_meta"]?[MCP.Meta.protocolVersion] {
            guard let version = declared.string else {
                respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Invalid params: \(MCP.Meta.protocolVersion) is a string"))
                return
            }
            guard MCP.statelessVersions.contains(version) else {
                let data: JSON = ["supported": .array(MCP.allVersions.map(JSON.string)), "requested": .string(version)]
                respond(Self.failure(id: id, MCP.ErrorCode.unsupportedProtocolVersion, "Unsupported protocol version", data: data))
                return
            }
            guard case .object? = params["_meta"]?[MCP.Meta.clientCapabilities] else {
                respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Invalid params: _meta lacks \(MCP.Meta.clientCapabilities)"))
                return
            }
            stateless = true
        } else {
            stateless = false
        }

        func succeed(_ result: JSON, cacheable: Bool = false) {
            respond(Self.success(id: id, stateless ? Self.stamped(result, cacheable: cacheable) : result))
        }

        switch (method, stateless) {
        case ("initialize", false):
            guard let requested = params["protocolVersion"]?.string else {
                respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Invalid params: protocolVersion is missing"))
                return
            }
            // The client's version if this server has it, or else the
            // newest one it has. The client decides whether that will do.
            let version = MCP.handshakeVersions.contains(requested) ? requested : MCP.handshakeVersions[0]
            succeed([
                "protocolVersion": .string(version),
                "capabilities": Self.capabilities,
                "serverInfo": Self.serverInfo,
                "instructions": .string(MCP.instructions),
            ])
        case ("server/discover", true):
            succeed(
                [
                    "supportedVersions": .array(MCP.allVersions.map(JSON.string)),
                    "capabilities": Self.capabilities,
                    "instructions": .string(MCP.instructions),
                ], cacheable: true)
        case ("server/discover", false):
            respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Invalid params: _meta lacks \(MCP.Meta.protocolVersion)"))
        case ("ping", _):
            succeed(.object([]))
        case ("tools/list", _):
            // Everything fits on one page, so no cursor is ever handed out.
            guard params["cursor"] == nil else {
                respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Invalid params: unknown cursor"))
                return
            }
            succeed(["tools": .array(tools.map(\.definition))], cacheable: true)
        case ("tools/call", _):
            guard let name = params["name"]?.string else {
                respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Invalid params: name is missing"))
                return
            }
            guard let tool = tools.first(where: { $0.name == name }) else {
                respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Unknown tool: \(name)"))
                return
            }
            let arguments = Self.objectIfAbsent(params["arguments"])
            guard case .object = arguments else {
                respond(Self.failure(id: id, MCP.ErrorCode.invalidParams, "Invalid params: arguments is an object"))
                return
            }
            // The call is on the books before this returns, so that a
            // cancellation on the next line finds it.
            let context: CallContext
            switch begin(id) {
            case .began(let begun):
                context = begun
            case .tooMany:
                succeed(Self.toolResult(text: "Too many calls are in progress. Wait for some to finish.", isError: true))
                return
            case .idInUse:
                // Two calls under one id could not be told apart: not by
                // a cancellation, and not by the client when they answer.
                respond(Self.failure(
                    id: id, MCP.ErrorCode.invalidRequest, "Invalid Request: a call with this id is still in progress"))
                return
            case .closing:
                succeed(Self.toolResult(text: "The server is closing. The call was not started.", isError: true))
                return
            }
            let work = { [self] in
                let result = Self.call(tool, arguments, context)
                // The reply goes out before the call counts as over. At
                // the end of the input the server waits for that count to
                // reach zero and is gone the moment it does.
                if settle(id, context) { succeed(result) }
                finished(.call)
            }
            if concurrently {
                Thread.detachNewThread(work)
            } else {
                work()
            }
        default:
            respond(Self.failure(id: id, MCP.ErrorCode.methodNotFound, "Method not found: \(method)"))
        }
    }

    /// Notifications are never answered, known or not.
    private func notification(_ method: String, _ params: JSON?) {
        guard method == "notifications/cancelled", let id = params?["requestId"] else { return }
        // Off the books at once: the call sends no reply any more, so its
        // id is free for the next request, whenever the tool notices.
        state.lock()
        let context = calls.removeValue(forKey: id.serialized())
        state.unlock()
        // Unknown, finished already or malformed: nothing to do.
        context?.cancel()
    }

    /// `params` and `arguments` may be left out. A client with nothing to
    /// say may also write `null` in their place, which means the same.
    private static func objectIfAbsent(_ value: JSON?) -> JSON {
        switch value {
        case nil, .null?: return .object([])
        case let value?: return value
        }
    }

    private enum Beginning {
        case began(CallContext)
        /// As many calls as may run at once are running.
        case tooMany
        /// A call with this id has not answered yet.
        case idInUse
        /// The input has ended and the server is on its way out.
        case closing
    }

    private func begin(_ id: JSON) -> Beginning {
        state.lock()
        defer { state.unlock() }
        guard !closing else { return .closing }
        let key = id.serialized()
        guard calls[key] == nil else { return .idInUse }
        guard runningCalls < Self.maximumConcurrentCalls else { return .tooMany }
        let context = CallContext()
        calls[key] = context
        runningCalls += 1
        running += 1
        return .began(context)
    }

    /// Takes a call that has its result off the books, so that a late
    /// cancellation finds nothing. False if it was cancelled already, in
    /// which case the client wants no reply.
    private func settle(_ id: JSON, _ context: CallContext) -> Bool {
        state.lock()
        defer { state.unlock() }
        let key = id.serialized()
        if calls[key] === context { calls[key] = nil }
        return !context.isCancelled
    }

    private enum Work {
        case call
        case batch
    }

    /// A piece of work has written what it had to write.
    private func finished(_ work: Work) {
        state.lock()
        running -= 1
        switch work {
        case .call: runningCalls -= 1
        case .batch: runningBatches -= 1
        }
        state.broadcast()
        state.unlock()
    }

    private static func call(_ tool: MCPTool, _ arguments: JSON, _ context: CallContext) -> JSON {
        do {
            let output = try tool.run(ToolArguments(tool: tool.name, json: arguments), context)
            let text = output.payload.string ?? output.payload.serialized(.pretty(indent: "", unit: "  "))
            return toolResult(text: text, isError: output.isError)
        } catch let failure as ToolFailure {
            return toolResult(text: failure.message, isError: true)
        } catch let error as CredValetError {
            return toolResult(text: ToolFailure(error).message, isError: true)
        } catch {
            return toolResult(text: "\(Brand.displayName) could not do this: \(error)", isError: true)
        }
    }

    /// End of input: the client is gone or going. A call that is nearly
    /// done still gets to answer (somebody piping one request in wants the
    /// reply), anything longer is stopped the way a cancellation would.
    private func close() {
        state.lock()
        let deadline = Date().addingTimeInterval(closingGrace)
        while running > 0, state.wait(until: deadline) {}
        // Nothing begins from here on. A batch that is still going
        // through its messages would otherwise start its next call after
        // the ones in progress were stopped, with nobody left to stop it.
        closing = true
        let remaining = Array(calls.values)
        state.unlock()
        for context in remaining { context.cancel() }
        state.lock()
        let last = Date().addingTimeInterval(1)
        while running > 0, state.wait(until: last) {}
        state.unlock()
    }

    // MARK: - Replies

    private func write(_ message: JSON) {
        let line = Data((message.serialized(.compact) + "\n").utf8)
        writeLock.lock()
        defer { writeLock.unlock() }
        do {
            try Wire.writeAll(line, to: output)
        } catch {
            log("could not write a reply: \(error)")
        }
    }

    private static var capabilities: JSON { ["tools": ["listChanged": false]] }

    private static var serverInfo: JSON {
        ["name": .string(Brand.name), "title": .string(Brand.displayName), "version": .string(Brand.version)]
    }

    private static func success(id: JSON, _ result: JSON) -> JSON {
        ["jsonrpc": "2.0", "id": id, "result": result]
    }

    static func failure(id: JSON, _ code: Int, _ message: String, data: JSON? = nil) -> JSON {
        var error: [JSON.Member] = [JSON.Member("code", .number(String(code))), JSON.Member("message", .string(message))]
        if let data { error.append(JSON.Member("data", data)) }
        return ["jsonrpc": "2.0", "id": id, "error": .object(error)]
    }

    static func toolResult(text: String, isError: Bool) -> JSON {
        ["content": [["type": "text", "text": .string(text)]], "isError": .bool(isError)]
    }

    /// What revision 2026-07-28 wants on every result: that it is complete,
    /// who answered, and for lists how long the answer keeps.
    private static func stamped(_ result: JSON, cacheable: Bool) -> JSON {
        var members = [JSON.Member("resultType", "complete")] + (result.members ?? [])
        if cacheable {
            members.append(JSON.Member("ttlMs", .number(String(MCP.cacheMilliseconds))))
            // The same for everybody: it says nothing about this vault.
            members.append(JSON.Member("cacheScope", "public"))
        }
        members.append(JSON.Member("_meta", [MCP.Meta.serverInfo: ["name": .string(Brand.name), "version": .string(Brand.version)]]))
        return .object(members)
    }
}

// MARK: - Cancellation

/// What a tool call knows about being cancelled.
final class CallContext: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var handlers: [() -> Void] = []

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    /// Runs `handler` when the call is cancelled, or now if it already was.
    func onCancel(_ handler: @escaping () -> Void) {
        lock.lock()
        if cancelled {
            lock.unlock()
            handler()
        } else {
            handlers.append(handler)
            lock.unlock()
        }
    }

    func cancel() {
        lock.lock()
        let pending = cancelled ? [] : handlers
        cancelled = true
        handlers = []
        lock.unlock()
        for handler in pending { handler() }
    }
}

// MARK: - Reading lines

/// Reads newline-separated messages from a descriptor without ever holding
/// more than one message and one read's worth of bytes.
struct LineReader {
    enum Line {
        case text([UInt8])
        /// A line longer than the limit. It was skipped.
        case tooLong
    }

    private let descriptor: Int32
    private let maximumLength: Int
    private var buffer: [UInt8] = []
    /// How far into `buffer` a newline has been looked for.
    private var searched = 0
    private var skipping = false
    private var ended = false

    init(descriptor: Int32, maximumLength: Int) {
        self.descriptor = descriptor
        self.maximumLength = maximumLength
    }

    mutating func next() -> Line? {
        while true {
            if let newline = buffer[searched...].firstIndex(of: 0x0A) {
                var line = Array(buffer[..<newline])
                buffer.removeSubrange(...newline)
                searched = 0
                // Over the limit is over the limit, whether the line came
                // in pieces or all at once.
                if skipping || line.count > maximumLength {
                    skipping = false
                    return .tooLong
                }
                if line.last == 0x0D { line.removeLast() }
                return .text(line)
            }
            searched = buffer.count
            if buffer.count > maximumLength {
                // Keep reading to the end of this line, keep none of it.
                buffer.removeAll()
                searched = 0
                skipping = true
            }
            if ended {
                // A last line without a newline still counts.
                defer {
                    buffer.removeAll()
                    searched = 0
                }
                if skipping {
                    skipping = false
                    return .tooLong
                }
                return buffer.isEmpty ? nil : .text(buffer)
            }
            var chunk = [UInt8](repeating: 0, count: 64 * 1024)
            let count = chunk.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
            if count > 0 {
                buffer.append(contentsOf: chunk[..<count])
            } else if count == 0 || errno != EINTR {
                ended = true
            }
        }
    }
}
