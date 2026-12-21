import Foundation
import CredValetCore

extension CredValetTools {
    static let defaultRunTimeout: Double = 120
    static let maximumRunTimeout: Double = 3600

    var run: MCPTool {
        MCPTool(
            name: Self.name("run"),
            title: "Run a command with credentials",
            description: """
            Runs a command that needs credentials, without you seeing them. \(Brand.displayName) starts the command with each \
            secret you name in an environment variable (or, in proxy mode, added to the command's HTTPS requests on the way \
            out), waits for it to end and returns its exit code, stdout and stderr. A secret the command prints comes back \
            as \(String(decoding: Redactor.marker, as: UTF8.self)). That is intended: do not try to get around it. Use this \
            instead of putting a credential on a command line, in a file or in the chat. `command` is the program and its \
            arguments as a list, not a shell line: for a pipeline use ["sh", "-c", "..."]. Name the secrets with `env` \
            (variable name to reference) or `with` (a reference, which goes in the variable its record usually uses, the \
            env_name that \(Self.name("find")) shows). A person may be asked to approve the call. It then waits for them, \
            which can take minutes and does not count against the timeout. Output over 200 KiB per stream is cut to its \
            end. If the call is refused, stop and tell the person. Do not look for another way to get the secret.
            """,
            inputSchema: [
                "type": "object",
                "properties": [
                    "command": [
                        "type": "array", "items": ["type": "string"], "minItems": 1,
                        "description": "The program and its arguments, such as [\"npm\", \"run\", \"deploy\"].",
                    ],
                    "env": [
                        "type": "object", "additionalProperties": ["type": "string"],
                        "description": "Secrets by variable name: {\"STRIPE_API_KEY\": \"\(Brand.referenceScheme)://myapp/stripe\"}. Add #field for a field other than the main one. Values are references, never secrets. For an ordinary variable use [\"env\", \"NAME=value\", ...] as the command.",
                    ],
                    "with": [
                        "type": "array", "items": ["type": "string"],
                        "description": "Secrets by reference, each under its record's usual variable name: [\"myapp/stripe\"].",
                    ],
                    "cwd": ["type": "string", "description": "The directory to run in. The directory this server was started in if not given."],
                    "stdin": ["type": "string", "description": "Text to give the command on its standard input."],
                    "timeout_seconds": [
                        "type": "number", "minimum": 1, "maximum": .number(String(Int(Self.maximumRunTimeout))),
                        "description": "How long the command may run before it is stopped. \(Int(Self.defaultRunTimeout)) if not given.",
                    ],
                    "mode": [
                        "type": "string", "enum": ["auto", "proxy", "environment"],
                        "description": "How the secret reaches the command. \"auto\" (the default) uses the proxy when the record allows it, so the command never holds the secret. \"environment\" is refused for a record that may not be handed to programs (may_go_in_environment in \(Self.name("describe"))): only a person can change that, so do not ask for it to get around a rule.",
                    ],
                ],
                "required": ["command"],
                "additionalProperties": false,
            ],
            readOnly: false, openWorld: true
        ) { arguments, context in
            try arguments.allow(["command", "env", "with", "cwd", "stdin", "timeout_seconds", "mode"])
            guard let command = try arguments.strings("command"), let program = command.first, !program.isEmpty else {
                throw ToolFailure("\(Self.name("run")) needs \"command\": the program and its arguments as a list, such as [\"npm\", \"test\"].")
            }
            let timeout = try arguments.number("timeout_seconds") ?? Self.defaultRunTimeout
            guard timeout >= 1, timeout <= Self.maximumRunTimeout else {
                throw ToolFailure("\"timeout_seconds\" must be between 1 and \(Int(Self.maximumRunTimeout)).")
            }
            let modes: [(String, RunMode)] = [("auto", .auto), ("proxy", .proxy), ("environment", .environment)]
            let mode = try arguments.choice("mode", modes) ?? .auto

            // As the command line does it: a variable that already holds
            // a reference is a binding, `with` uses the record's own
            // variable name, and `env` has the last word.
            var bound: [String: SecretPointer] = [:]
            for (name, value) in configuration.environment where SecretPointer.looksLikeReference(value) {
                if let pointer = try? SecretPointer(value) { bound[name] = pointer }
            }
            for reference in try arguments.strings("with") ?? [] {
                let ref = try ToolArguments.ref(reference)
                let record = try ask(Describe(ref: ref), context)
                guard let name = record.envName else {
                    throw ToolFailure("\(ref.url) has no usual variable name. Name one with \"env\": {\"NAME\": \"\(ref.url)\"}.")
                }
                bound[name] = SecretPointer(ref: ref)
            }
            let example = "{\"STRIPE_API_KEY\": \"\(Brand.referenceScheme)://myapp/stripe\"}"
            for (name, value) in try arguments.pairs("env") ?? [] {
                do {
                    try Record.validateEnvironmentName(name)
                } catch let error as CredValetError {
                    throw ToolFailure("\"env\": \(error.message). Each entry is a variable name and a reference, such as \(example).")
                }
                try ToolArguments.refuseSecret(value)
                guard let pointer = try? SecretPointer(value) else {
                    // The value is not repeated. An error message is no
                    // place for a second copy of something that was not
                    // meant to be here.
                    throw ToolFailure(
                        "\"env\": the value of \(name) is not a reference. Values are references such as \(example), never the secret itself. "
                        + "For an ordinary variable use [\"env\", \"NAME=value\", ...] as the command.")
                }
                bound[name] = pointer
            }
            guard !bound.isEmpty else {
                throw ToolFailure(
                    "\(Self.name("run")) is for commands that need a secret. Name one with \"env\" or \"with\". For anything else use your own shell.")
            }

            var directory = (configuration.directory as NSString).standardizingPath
            var environment = configuration.environment
            if let given = try arguments.string("cwd"), !given.isEmpty {
                let expanded = (given as NSString).expandingTildeInPath
                let joined = expanded.hasPrefix("/") ? expanded : (configuration.directory as NSString).appendingPathComponent(expanded)
                directory = (joined as NSString).standardizingPath
                // What a shell does on `cd`. Without it the command would
                // be told it is where this server was started.
                environment["PWD"] = directory
            }
            let request = Run(
                arguments: command, directory: directory, environment: environment,
                bindings: bound.sorted { $0.key < $1.key }.map { EnvBinding(name: $0.key, pointer: $0.value) },
                mode: mode, fileModeMask: configuration.fileModeMask)
            let run = CommandRun(
                paths: configuration.paths, request: request, input: try arguments.string("stdin").map { Data($0.utf8) },
                timeout: timeout, grace: stopGrace)
            return try run.perform(context)
        }
    }
}

/// Runs one command through the daemon, with pipes for its three streams.
///
/// The daemon starts the command, puts the secrets in and masks them in
/// what comes back. This side feeds the input, collects the output, keeps
/// the time and stops the command when it has to.
struct CommandRun {
    let paths: CredValetPaths
    let request: Run
    let input: Data?
    /// How long the command may run, counted from the moment it starts.
    let timeout: TimeInterval
    /// How long it gets to stop after SIGTERM, and how long the daemon then
    /// gets to kill it.
    let grace: TimeInterval

    private enum Ending {
        case finished
        case cancelled
        /// It ran out of time and went on SIGTERM.
        case stopped
        /// It ignored SIGTERM. Hanging up made the daemon kill it.
        case killed
        /// Even that did not end it, as far as can be seen from here.
        case stillRunning
    }

    func perform(_ context: CallContext) throws -> ToolOutput {
        var made: [Int32] = []
        let inPipe: (read: Int32, write: Int32)
        let outPipe: (read: Int32, write: Int32)
        let errorPipe: (read: Int32, write: Int32)
        let client: CredValetClient
        do {
            inPipe = try Descriptors.pipe()
            made += [inPipe.read, inPipe.write]
            outPipe = try Descriptors.pipe()
            made += [outPipe.read, outPipe.write]
            errorPipe = try Descriptors.pipe()
            made += [errorPipe.read, errorPipe.write]
            client = try Descriptors.connect(paths)
        } catch {
            for descriptor in made { close(descriptor) }
            throw error
        }

        let output = StreamReader(descriptor: outPipe.read, limit: CredValetTools.returnLimit)
        let errors = StreamReader(descriptor: errorPipe.read, limit: CredValetTools.returnLimit)
        let writer = StreamWriter(descriptor: inPipe.write, data: input ?? Data())
        output.start()
        errors.start()
        writer.start()

        // The ends the daemon gets. Once it has them, the copies here must
        // go, or the readers would never see the command's streams end.
        let handedOver = OnceClosed([inPipe.read, outPipe.write, errorPipe.write])
        let call = DaemonCall<Run>(client: client)
        call.start(request, descriptors: [inPipe.read, outPipe.write, errorPipe.write]) { handedOver.close() }
        context.onCancel { call.wake() }

        var ending = Ending.finished
        // First a person may have to approve, which takes as long as it
        // takes. The clock starts with the command.
        while call.result == nil, call.started == nil {
            if context.isCancelled {
                call.hangUp()
                ending = .cancelled
                break
            }
            _ = call.wait(until: nil, orStarted: true)
        }
        if call.result == nil, call.started != nil {
            let deadline = Date().addingTimeInterval(timeout)
            while !call.wait(until: deadline) {
                if context.isCancelled {
                    _ = stop(call, output, errors)
                    ending = .cancelled
                    break
                }
                if Date() >= deadline {
                    ending = stop(call, output, errors)
                    break
                }
            }
        }

        if case .cancelled = ending {
            // Nobody will read the output, so there is nothing to wait for.
            output.stop()
            errors.stop()
            writer.stop()
            throw ToolFailure("The call was cancelled and the command was stopped.")
        }
        // The daemon closes its ends when the command has gone. Something
        // the command left running can hold them open: do not wait for it.
        let settled = Date().addingTimeInterval(2)
        _ = output.wait(until: settled)
        _ = errors.wait(until: settled)
        output.stop()
        errors.stop()
        writer.stop()

        var exitCode: Int32?
        switch call.result {
        case .success(let reply): exitCode = reply.exitCode
        case .failure(let error):
            // Refused, or the daemon went away: nothing useful ran.
            if case .finished = ending { throw error }
        case nil: break
        }

        var payload: [JSON.Member] = []
        if let exitCode { payload.append(JSON.Member("exit_code", .number(String(exitCode)))) }
        let seconds = Self.plain(timeout)
        switch ending {
        case .finished, .cancelled: break
        case .stopped:
            payload.append(JSON.Member("timed_out", true))
            payload.append(JSON.Member("note", .string("The command ran longer than \(seconds) seconds and was stopped with SIGTERM.")))
        case .killed:
            payload.append(JSON.Member("timed_out", true))
            payload.append(JSON.Member("note", .string(
                "The command ran longer than \(seconds) seconds and ignored SIGTERM, so \(Brand.displayName) hung up on it and the daemon killed it.")))
        case .stillRunning:
            payload.append(JSON.Member("timed_out", true))
            payload.append(JSON.Member("note", .string(
                "The command ran longer than \(seconds) seconds and did not stop: it ignored SIGTERM, and it had not gone \(Self.plain(grace)) seconds after \(Brand.displayName) hung up on it. It may still be running. Tell the person.")))
        }
        for (name, stream) in [("stdout", output), ("stderr", errors)] {
            let captured = stream.captured()
            payload.append(JSON.Member(name, .string(captured.text)))
            if captured.total > captured.kept {
                payload.append(JSON.Member("\(name)_cut", .string("Showing the last \(captured.kept) of \(captured.total) bytes.")))
            }
        }
        if let delivery = call.started?.delivery, !delivery.isEmpty {
            payload.append(JSON.Member("delivered_by", .object(delivery.sorted { $0.key < $1.key }.map { JSON.Member($0.key, .string($0.value)) })))
        }
        if case .finished = ending { return ToolOutput(payload: .object(payload)) }
        return ToolOutput(payload: .object(payload), isError: true)
    }

    /// A number of seconds as a person writes it: `120`, `0.5`.
    static func plain(_ seconds: TimeInterval) -> String {
        seconds.rounded() == seconds ? String(Int(seconds)) : String(seconds)
    }

    /// Stops a command that is running. A client cannot send SIGKILL, so
    /// this asks with SIGTERM, and if that is ignored it hangs up: the
    /// daemon kills what it started for a client that has gone.
    private func stop(_ call: DaemonCall<Run>, _ output: StreamReader, _ errors: StreamReader) -> Ending {
        call.signal(SIGTERM)
        let asked = Date().addingTimeInterval(grace)
        while Date() < asked {
            if call.wait(until: asked) { return .stopped }
        }
        call.hangUp()
        // With the connection gone the exit code cannot arrive. The
        // streams closing is the sign that the command has.
        let hungUp = Date().addingTimeInterval(grace)
        let gone = output.wait(until: hungUp) && errors.wait(until: hungUp)
        return gone ? .killed : .stillRunning
    }
}

/// Descriptors that are closed once, whoever gets there first.
final class OnceClosed: @unchecked Sendable {
    private let lock = NSLock()
    private var descriptors: [Int32]

    init(_ descriptors: [Int32]) {
        self.descriptors = descriptors
    }

    func close() {
        lock.lock()
        let pending = descriptors
        descriptors = []
        lock.unlock()
        for descriptor in pending { Darwin.close(descriptor) }
    }
}

/// Collects what comes out of a pipe, keeping the end of it.
///
/// The thread that reads the descriptor is also the one that closes it, so
/// it is never closed under a read. To stop early, ask: the thread looks up
/// between reads.
final class StreamReader: @unchecked Sendable {
    private let descriptor: Int32
    private let limit: Int
    private let condition = NSCondition()
    // Guarded by `condition`.
    private var tail: [UInt8] = []
    private var total = 0
    private var ended = false
    private var stopping = false

    init(descriptor: Int32, limit: Int) {
        self.descriptor = descriptor
        self.limit = limit
    }

    func start() {
        Thread.detachNewThread { [self] in
            var buffer = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                condition.lock()
                let stop = stopping
                condition.unlock()
                if stop { break }
                var waiting = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
                let ready = poll(&waiting, 1, 100)
                if ready == 0 || (ready < 0 && errno == EINTR) { continue }
                if ready < 0 { break }
                let count = buffer.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
                if count > 0 {
                    condition.lock()
                    total += count
                    tail.append(contentsOf: buffer[..<count])
                    // Trim now and then, not on every read.
                    if tail.count > limit * 2 { tail.removeFirst(tail.count - limit) }
                    condition.unlock()
                } else if count == 0 || (errno != EINTR && errno != EAGAIN) {
                    break
                }
            }
            close(descriptor)
            condition.lock()
            ended = true
            condition.broadcast()
            condition.unlock()
        }
    }

    /// Waits for the stream to end. False if the deadline came first.
    func wait(until deadline: Date) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        while !ended {
            if !condition.wait(until: deadline) { break }
        }
        return ended
    }

    func stop() {
        condition.lock()
        stopping = true
        condition.unlock()
    }

    /// What was read so far, as text: at most `limit` bytes, from the end.
    func captured() -> (text: String, kept: Int, total: Int) {
        condition.lock()
        var bytes = tail.count > limit ? Array(tail.suffix(limit)) : tail
        let total = total
        condition.unlock()
        // A cut can land inside a character. Drop the pieces of it.
        if total > bytes.count {
            var skip = 0
            while skip < bytes.count, skip < 3, bytes[skip] & 0xC0 == 0x80 { skip += 1 }
            bytes.removeFirst(skip)
        }
        return (String(decoding: bytes, as: UTF8.self), bytes.count, total)
    }
}

/// Feeds a command its standard input and closes it, without getting stuck
/// on a command that never reads.
final class StreamWriter: @unchecked Sendable {
    private let descriptor: Int32
    private let data: Data
    private let lock = NSLock()
    private var stopping = false

    init(descriptor: Int32, data: Data) {
        self.descriptor = descriptor
        self.data = data
    }

    func start() {
        // A command that exits without reading must cost an error here,
        // not a signal that ends this process.
        _ = fcntl(descriptor, F_SETNOSIGPIPE, 1)
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        Thread.detachNewThread { [self] in
            var offset = 0
            let bytes = [UInt8](data)
            while offset < bytes.count {
                lock.lock()
                let stop = stopping
                lock.unlock()
                if stop { break }
                var waiting = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
                let ready = poll(&waiting, 1, 100)
                if ready == 0 || (ready < 0 && errno == EINTR) { continue }
                if ready < 0 { break }
                let count = bytes[offset...].withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
                if count > 0 {
                    offset += count
                } else if errno != EINTR && errno != EAGAIN {
                    break
                }
            }
            close(descriptor)
        }
    }

    func stop() {
        lock.lock()
        stopping = true
        lock.unlock()
    }
}
