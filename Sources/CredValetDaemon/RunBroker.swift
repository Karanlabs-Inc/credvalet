import Darwin
import Foundation
import CredValetCore

/// Starts a command on a client's behalf, with secrets the client never
/// receives.
///
/// The client sends its standard input, output and error. The daemon starts
/// the command itself and puts the values into the child's environment, so
/// they travel from the vault to the child without crossing the socket. The
/// child's output goes through a redactor before it reaches the client.
///
/// When the proxy is available and a record says where its secret belongs,
/// the child gets a placeholder instead and never holds the secret at all.
final class RunBroker {
    private let daemon: Daemon
    private let connection: Connection

    init(daemon: Daemon, connection: Connection) {
        self.daemon = daemon
        self.connection = connection
    }

    /// `TIOCSWINSZ` from `<sys/ttycom.h>`.
    private static let setWindowSize: UInt = 0x8008_7467

    /// The most values one command is given. Each is a line in the prompt.
    static let maximumBindings = 64

    /// Signals a client may forward to its command.
    private static let forwardable: Set<Int32> = [
        SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2, SIGTSTP, SIGCONT, SIGWINCH,
    ]

    func run(_ request: Run, descriptors: [Int32], requester: Requester) throws -> Run.Reply {
        // Relay threads outlive this call in rare cases (a reader that never
        // drains its pipe). The bag closes each descriptor only once nobody
        // can be using it, so a number is never reused under a live thread.
        let bag = DescriptorBag(descriptors)
        // This call's own hold on them, let go on every way out: a refused
        // or failed run must not leave the client's descriptors open here.
        defer { bag.release() }

        guard descriptors.count == 3 else {
            throw CredValetError.invalid("run needs standard input, output and error")
        }
        guard let program = request.arguments.first, !program.isEmpty else {
            throw CredValetError.invalid("no command given")
        }
        guard request.arguments.allSatisfy({ !$0.utf8.contains(0) }) else {
            throw CredValetError.invalid("an argument contains a NUL byte")
        }
        // The daemon starts programs so that it can hand them something
        // from the vault. With nothing asked for, nobody would be asked
        // either, and any local program could have commands started
        // outside its own sandbox. The command line tool runs such a
        // command itself.
        guard !request.bindings.isEmpty else {
            throw CredValetError.invalid("nothing from the vault was asked for, so run the command directly")
        }
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: request.directory, isDirectory: &isDirectory), isDirectory.boolValue else {
            throw CredValetError.invalid("working directory \(request.directory) does not exist")
        }
        // Find the program now, the way a shell would with the client's
        // PATH, so the person is shown the file that will run and that
        // file is the one started.
        guard let programPath = Self.resolveProgram(
            program, directory: request.directory, searchPath: request.environment["PATH"])
        else {
            // What a shell would say, where the command's own errors go.
            let message = "\(Brand.cli): \(Printable.clean(program, limit: 200)): command not found\n"
            try? Wire.writeAll(Data(message.utf8), to: descriptors[2])
            return Run.Reply(exitCode: 127)
        }

        // Work out what each binding needs and ask once for all of it.
        struct Resolved {
            var binding: EnvBinding
            var record: Record
            var field: Field
            var viaProxy: Bool
        }
        var resolved: [Resolved] = []
        guard request.bindings.count <= Self.maximumBindings else {
            throw CredValetError.invalid("a command can be given at most \(Self.maximumBindings) values from the vault")
        }
        for binding in request.bindings {
            try Record.validateEnvironmentName(binding.name)
            let record = try daemon.visibleRecord(binding.pointer.ref)
            let field = try record.resolveField(binding.pointer.field)
            let proxyCapable = daemon.proxy != nil && record.supportsBrokeredHTTP
                && field.name == record.primarySecretField?.name
            if request.mode == .proxy, !proxyCapable {
                throw CredValetError.invalid(
                    "\(record.ref) cannot be used through the proxy: it needs hosts and an auth recipe")
            }
            resolved.append(Resolved(
                binding: binding, record: record, field: field,
                viaProxy: proxyCapable && request.mode != .environment))
        }

        // The person is shown the whole command line or is not asked. One
        // that ends in "…" would have them say yes to a part they did not
        // see, with the value in its hands.
        let commandLine = Self.display(request.arguments)
        let shownLength = Daemon.promptText("run `\(commandLine)`").unicodeScalars.count
        guard shownLength <= Daemon.maximumPromptAction else {
            throw CredValetError.invalid(
                "the command line is too long to show in full in an approval prompt "
                + "(\(shownLength) characters, and \(Daemon.maximumPromptAction) fit). "
                + "Put it in a script and run that.")
        }
        // How much a use asks for: a field that is not a secret, a
        // placeholder for the secret, the secret itself.
        func weight(_ use: SecretUse) -> Int { use == .environment ? 2 : use == .proxy ? 1 : 0 }
        var uses: [IntendedUse] = []
        for item in resolved {
            // A field that is not a secret is shown to whoever describes
            // the record. In a variable it hands nothing over, so it is
            // not refused for a record whose secret stays in the vault.
            // The command is still asked about.
            let use: SecretUse = item.viaProxy ? .proxy : item.field.isSecret ? .environment : .field
            // A record bound to several variables is still one use: the
            // one that asks for the most.
            let earlier = uses.first { $0.record.id == item.record.id }?.use
            if earlier.map({ weight(use) > weight($0) }) ?? true {
                uses.removeAll { $0.record.id == item.record.id }
                var intended = IntendedUse(record: item.record, use: use, request: nil)
                // A placeholder may be filled in on the way to a program
                // on this machine. Whoever listens there now is named in
                // the prompt, so that a yes to the command is a yes to
                // them. Where nobody listens yet, or it is not clear who
                // does, the person is asked when a request goes there.
                if use == .proxy { intended.listening = daemon.listeners(of: item.record, requester: requester) }
                uses.append(intended)
            }
        }
        var approvedListeners: [(record: UUID, destination: LocalDestination)] = []
        if !uses.isEmpty {
            var details: [String] = []
            if programPath != program { details.append("program: \(programPath)") }
            details.append("in \(request.directory)")
            // Say what a yes means. A command line is no promise of what a
            // program does: once it holds a value, it can pass it on. That
            // warning travels as names and not as a line among these,
            // which quote a path and a directory the client chose.
            let handed = resolved.filter { !$0.viaProxy && $0.field.isSecret }.map(\.binding.name)
            let placeholders = resolved.filter(\.viaProxy).map(\.binding.name)
            if !placeholders.isEmpty {
                details.append(
                    "the program gets a placeholder for \(placeholders.joined(separator: ", ")); "
                    + "the value is put in on the way to its own hosts")
            }
            let loaders = request.environment.keys.filter { $0.hasPrefix("DYLD_") || $0.hasPrefix("LD_") }.sorted()
            if !loaders.isEmpty {
                details.append("note: the environment sets \(loaders.joined(separator: ", ")), which can load other code into the program")
            }
            approvedListeners = try daemon.authorization(
                for: uses, requester: requester, operation: "run",
                action: "run `\(commandLine)`", details: details, handedNames: handed, target: commandLine
            ).listeners
        }

        // A person may have taken a while to answer. What they were asked
        // about is what the command gets: a field that held no secret
        // then and holds one now would put a secret in its hands that
        // nobody said yes to, of a record that may not be handed to
        // programs at all.
        resolved = try resolved.map { item in
            var item = item
            item.record = try daemon.current(item.record)
            let field = try item.record.resolveField(item.binding.pointer.field)
            guard field.name == item.field.name, field.isSecret == item.field.isSecret else {
                throw CredValetError.failed("\(item.record.ref) was changed while this request was waiting. Try again.")
            }
            item.field = field
            return item
        }

        // Build the child's environment.
        var environment = request.environment
        var secrets: [Data] = []
        var delivery: [String: String] = [:]
        var proxied: [ProxyBinding] = []
        for item in resolved {
            if item.viaProxy {
                // The command gets a stand-in. The value stays here until
                // a request to the record's own hosts asks for it.
                let placeholder = ProxyService.makePlaceholder(for: item.record)
                environment[item.binding.name] = placeholder
                proxied.append(ProxyBinding(record: item.record, field: item.field.name, placeholder: placeholder))
                delivery[item.binding.name] = "proxy"
                continue
            }
            let value = try daemon.state.read { try $0.revealValue(of: item.record, field: item.field.name) }
            guard let text = String(data: value, encoding: .utf8), !text.utf8.contains(0) else {
                throw CredValetError.invalid("\(item.binding.pointer) is not text and cannot be put in an environment variable")
            }
            environment[item.binding.name] = text.withoutTrailingLineEnds
            if item.field.isSecret { secrets.append(value) }
            delivery[item.binding.name] = "environment"
        }
        var proxySession: ProxySession?
        if !proxied.isEmpty, let proxy = daemon.proxy {
            let session = try proxy.openSession(bindings: proxied, requester: requester, command: commandLine)
            for item in approvedListeners { session.approve(record: item.record, destination: item.destination) }
            for (name, value) in session.environment { environment[name] = value }
            // The secret never reaches the child, but the upstream service
            // might echo it. The proxy redacts that itself.
            proxySession = session
        }
        defer { proxySession?.close() }

        // Wire up the child's standard descriptors.
        let wantsTerminal = request.terminal != nil
            && request.terminalDescriptors.count == 3
            && request.terminalDescriptors[0] && request.terminalDescriptors[1]
        var master: Int32 = -1
        var childInput = descriptors[0]
        var childOutput: Int32 = -1
        var childError: Int32 = -1
        var outputSource: Int32 = -1
        var errorSource: Int32 = -1
        // The child's ends, which the daemon must let go of once the child
        // has its own copies.
        var childEnds: [Int32] = []
        defer { for descriptor in childEnds { close(descriptor) } }

        if wantsTerminal, let size = request.terminal {
            var slave: Int32 = -1
            var window = winsize(ws_row: size.rows, ws_col: size.columns, ws_xpixel: 0, ws_ypixel: 0)
            guard openpty(&master, &slave, nil, nil, &window) == 0 else {
                throw CredValetError.failed("cannot open a pseudo-terminal: \(String(cString: strerror(errno)))")
            }
            _ = fcntl(master, F_SETFD, FD_CLOEXEC)
            _ = fcntl(slave, F_SETFD, FD_CLOEXEC)
            bag.add(master)
            childEnds.append(slave)
            childInput = slave
            childOutput = slave
            outputSource = master
            if request.terminalDescriptors[2] {
                childError = slave
            }
        } else {
            let pipe = try Self.makePipe()
            bag.add(pipe.read)
            childEnds.append(pipe.write)
            childOutput = pipe.write
            outputSource = pipe.read
        }
        if childError < 0 {
            let pipe = try Self.makePipe()
            bag.add(pipe.read)
            childEnds.append(pipe.write)
            childError = pipe.write
            errorSource = pipe.read
        }

        let pid = try spawn(
            program: programPath, arguments: request.arguments, directory: request.directory,
            environment: environment, fileModeMask: request.fileModeMask,
            terminal: wantsTerminal, input: childInput, output: childOutput, error: childError)
        // Requests made by the command or its children count as the
        // requester's own. The command is created stopped and only let go
        // once that is on record, so it cannot ask for anything before the
        // daemon knows whose command it is.
        daemon.commands.add(pid, requester: requester)
        defer { daemon.commands.remove(pid) }
        kill(pid, SIGCONT)

        // Close our copies of the child's ends now, so that the end of the
        // child's output shows up as end-of-file on the read ends.
        for descriptor in childEnds { close(descriptor) }
        childEnds = []

        connection.send(ReplyEnvelope<Run.Reply>(event: RunStarted(terminal: wantsTerminal, delivery: delivery)))

        let supervision = Supervision(pid: pid)
        let outputs = DispatchGroup()
        let inputs = DispatchGroup()
        let terminalMaster = master
        let socket = connection.descriptor

        // Client to daemon: signals and resizes, and noticing a client that
        // has gone away.
        let controlDone = DispatchSemaphore(value: 0)
        let controlThread = Thread {
            defer { controlDone.signal() }
            while true {
                guard let frame = try? Wire.receive(on: socket) else {
                    supervision.terminateUnlessFinished()
                    return
                }
                for descriptor in frame.descriptors { close(descriptor) }
                guard let control = try? CredValetJSON.decode(RunControl.self, from: frame.payload) else { continue }
                if let signal = control.signal, Self.forwardable.contains(signal) {
                    supervision.signal(signal)
                }
                if let size = control.resize, terminalMaster >= 0 {
                    var window = winsize(ws_row: size.rows, ws_col: size.columns, ws_xpixel: 0, ws_ypixel: 0)
                    bag.whileOpen { _ = ioctl(terminalMaster, Self.setWindowSize, &window) }
                }
            }
        }
        controlThread.name = "credvalet.run.control"
        controlThread.start()

        // Child to client, through the redactor.
        func pump(from source: Int32, to sink: Int32, name: String) {
            guard source >= 0 else { return }
            outputs.enter()
            let thread = Thread {
                Self.relay(
                    from: source, to: sink, redactor: Redactor(secrets: secrets),
                    shouldStop: { supervision.drainExpired },
                    sinkClosed: { supervision.signal(SIGPIPE) })
                bag.release()
                outputs.leave()
            }
            bag.retain()
            thread.name = name
            thread.start()
        }
        pump(from: outputSource, to: descriptors[1], name: "credvalet.run.stdout")
        pump(from: errorSource, to: descriptors[2], name: "credvalet.run.stderr")

        // Client to child, when the child is on a pseudo-terminal. With
        // pipes the child reads the client's standard input directly.
        if terminalMaster >= 0 {
            let input = descriptors[0]
            inputs.enter()
            bag.retain()
            let thread = Thread {
                Self.relay(
                    from: input, to: terminalMaster, redactor: nil,
                    shouldStop: { supervision.isFinished }, sinkClosed: {})
                bag.release()
                inputs.leave()
            }
            thread.name = "credvalet.run.stdin"
            thread.start()
        }

        var status: Int32 = 0
        while waitpid(pid, &status, 0) < 0 {
            if errno != EINTR { break }
        }
        supervision.finish()

        // Output already in flight gets a moment to arrive. A relay stuck
        // behind a reader that never drains is left to finish on its own;
        // the bag keeps its descriptors open until it does.
        _ = outputs.wait(timeout: .now() + 5)
        _ = inputs.wait(timeout: .now() + 1)
        // Unblock the control thread and wait for it. The reply can still
        // be written, and the thread must be done with the socket before
        // the connection closes it and the number is reused.
        shutdown(socket, SHUT_RD)
        _ = controlDone.wait(timeout: .now() + 5)

        let exitCode: Int32
        if status & 0x7f == 0 {
            exitCode = (status >> 8) & 0xff
        } else {
            exitCode = 128 + (status & 0x7f)
        }
        if exitCode != 0, let proxySession, proxySession.used == 0 {
            // A program that ignores the proxy settings sends the
            // placeholder itself and is turned away by the service. That
            // looks like a wrong key, so say what happened.
            let names = delivery.filter { $0.value == "proxy" }.keys.sorted().joined(separator: ", ")
            var hint = "\(Brand.cli): \(names) held a placeholder, and no request of this command reached "
                + "\(Brand.name)'s proxy with it. If the command failed because of that, it ignores the proxy "
                + "settings or does not accept the proxy's certificate. Make the request with "
                + "`\(Brand.cli) http` instead."
            // The other mode hands the value over. It is a way out only
            // for a record a person has allowed that for. For any other it
            // would be refused, and naming it would have an agent ask for
            // the record to be opened.
            if proxied.allSatisfy(\.record.allowEnvironment) {
                hint += " Or run it again with `--mode environment`, which hands it the value."
            }
            try? Wire.writeAll(Data((hint + "\n").utf8), to: descriptors[2])
        }
        return Run.Reply(exitCode: exitCode)
    }

    // MARK: Spawning

    /// Creates the command's process, stopped. It runs once it is sent
    /// SIGCONT.
    private func spawn(
        program: String, arguments: [String], directory: String, environment: [String: String],
        fileModeMask: UInt16?, terminal: Bool, input: Int32, output: Int32, error: Int32
    ) throws -> pid_t {
        let executable = daemon.configuration.trampolineExecutable
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            throw CredValetError.internal("cannot find the program to start commands with (\(executable))")
        }

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }

        // Sources below 3 could be overwritten by an earlier dup2. Move
        // them out of the way first.
        var temporaries: [Int32] = []
        defer { for descriptor in temporaries { close(descriptor) } }
        func safe(_ descriptor: Int32) -> Int32 {
            guard descriptor < 3 else { return descriptor }
            let copy = fcntl(descriptor, F_DUPFD_CLOEXEC, 3)
            if copy >= 0 { temporaries.append(copy) }
            return copy >= 0 ? copy : descriptor
        }
        for (source, target) in [(safe(input), Int32(0)), (safe(output), Int32(1)), (safe(error), Int32(2))] {
            posix_spawn_file_actions_adddup2(&actions, source, target)
        }

        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        // Close everything the daemon has open except the three above,
        // and give the child default signal handling: the daemon ignores
        // SIGPIPE, and an ignored signal would otherwise be inherited.
        var allSignals = sigset_t()
        sigfillset(&allSignals)
        posix_spawnattr_setsigdefault(&attributes, &allSignals)
        var noSignals = sigset_t()
        sigemptyset(&noSignals)
        posix_spawnattr_setsigmask(&attributes, &noSignals)
        // The child starts stopped. The caller resumes it with SIGCONT.
        let flags = POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK
            | POSIX_SPAWN_START_SUSPENDED
        posix_spawnattr_setflags(&attributes, Int16(flags))

        let mask = fileModeMask.map { String($0 & 0o777, radix: 8) } ?? "-"
        let argv = [executable, Trampoline.marker, terminal ? "tty" : "pipe", mask, directory, program] + arguments
        var cArguments: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) }
        cArguments.append(nil)
        var cEnvironment: [UnsafeMutablePointer<CChar>?] = environment
            .filter { !$0.key.isEmpty && !$0.key.contains("=") && !$0.key.utf8.contains(0) && !$0.value.utf8.contains(0) }
            .map { strdup("\($0.key)=\($0.value)") }
        cEnvironment.append(nil)
        defer {
            for pointer in cArguments { free(pointer) }
            for pointer in cEnvironment { free(pointer) }
        }

        var pid: pid_t = 0
        let result = posix_spawn(&pid, executable, &actions, &attributes, cArguments, cEnvironment)
        guard result == 0 else {
            throw CredValetError.failed("cannot start the command: \(String(cString: strerror(result)))")
        }
        return pid
    }

    /// Finds the file a command name stands for, the way a shell does: a
    /// name with a slash is a path, anything else is looked up in the
    /// search path. Returns nil if there is no such executable.
    static func resolveProgram(_ name: String, directory: String, searchPath: String?) -> String? {
        func executable(_ candidate: String) -> String? {
            var isDirectory: ObjCBool = false
            guard FileManager.default.fileExists(atPath: candidate, isDirectory: &isDirectory), !isDirectory.boolValue,
                  access(candidate, X_OK) == 0 else { return nil }
            return URL(fileURLWithPath: candidate).standardizedFileURL.path
        }
        func absolute(_ path: String) -> String {
            path.hasPrefix("/") ? path : directory + "/" + path
        }
        if name.contains("/") { return executable(absolute(name)) }
        for entry in (searchPath ?? "/usr/bin:/bin").split(separator: ":", omittingEmptySubsequences: false) {
            // An empty entry means the working directory.
            let base = entry.isEmpty ? directory : absolute(String(entry))
            if let found = executable(base + "/" + name) { return found }
        }
        return nil
    }

    private static func makePipe() throws -> (read: Int32, write: Int32) {
        var ends: [Int32] = [0, 0]
        guard pipe(&ends) == 0 else {
            throw CredValetError.failed("cannot create a pipe: \(String(cString: strerror(errno)))")
        }
        _ = fcntl(ends[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(ends[1], F_SETFD, FD_CLOEXEC)
        return (ends[0], ends[1])
    }

    // MARK: Relaying

    /// Copies bytes from `source` to `sink` until end-of-file, a write
    /// failure, or `shouldStop` with nothing left to read.
    static func relay(
        from source: Int32, to sink: Int32, redactor: Redactor?,
        shouldStop: () -> Bool, sinkClosed: () -> Void
    ) {
        var redactor = redactor
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        var sinkOpen = true

        func deliver(_ data: Data) {
            guard sinkOpen, !data.isEmpty else { return }
            do {
                try Wire.writeAll(data, to: sink)
            } catch {
                sinkOpen = false
                sinkClosed()
            }
        }

        while sinkOpen {
            var poller = pollfd(fd: source, events: Int16(POLLIN), revents: 0)
            let ready = poll(&poller, 1, 100)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 {
                if shouldStop() { break }
                continue
            }
            let count = read(source, &buffer, buffer.count)
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                break  // EIO: the pseudo-terminal's other side is gone.
            }
            if count == 0 { break }
            let chunk = Data(buffer[0..<count])
            deliver(redactor?.process(chunk) ?? chunk)
        }
        if let rest = redactor?.finish() { deliver(rest) }
    }

    // MARK: Display

    /// The command as a person would type it, for prompts and the log.
    static func display(_ arguments: [String]) -> String {
        let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=@%+,")
        let text = arguments.map { argument -> String in
            if !argument.isEmpty, argument.unicodeScalars.allSatisfy(safe.contains) { return argument }
            return "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }.joined(separator: " ")
        // Control characters could redraw the prompt a person is reading.
        // It is not cut short here either: `run` refuses a command line
        // that cannot be shown whole.
        return String(text.unicodeScalars.map { scalar -> Character in
            (scalar.value < 0x20 || scalar.value == 0x7f || (0x80...0x9f).contains(scalar.value)) ? "?" : Character(scalar)
        })
    }
}

/// Tracks one running command, so that the threads around it agree on
/// whether it is still alive.
private final class Supervision: @unchecked Sendable {
    private let lock = NSLock()
    private let pid: pid_t
    private var finished = false
    private var finishedAt: Date?

    /// How long after the command exits its output is still collected.
    private static let drainTime: TimeInterval = 0.5

    init(pid: pid_t) {
        self.pid = pid
    }

    var isFinished: Bool {
        lock.lock()
        defer { lock.unlock() }
        return finished
    }

    /// True once the command has exited and the grace period for late
    /// output has passed.
    var drainExpired: Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let finishedAt else { return false }
        return Date().timeIntervalSince(finishedAt) > Self.drainTime
    }

    func finish() {
        lock.lock()
        finished = true
        finishedAt = Date()
        lock.unlock()
    }

    /// Sends a signal to the command's process group. Does nothing once the
    /// command has been reaped, when the id could belong to something else.
    func signal(_ signal: Int32) {
        lock.lock()
        defer { lock.unlock() }
        guard !finished else { return }
        // The trampoline makes the command a session and group leader. If
        // that has not happened yet, fall back to the process itself.
        if kill(-pid, signal) != 0 { kill(pid, signal) }
    }

    /// The client is gone: hang up, and insist if that is ignored.
    func terminateUnlessFinished() {
        signal(SIGHUP)
        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { [self] in
            signal(SIGKILL)
        }
    }
}

/// Descriptors shared by the threads of one run, closed when the last user
/// lets go.
///
/// Closing a descriptor while another thread is blocked on it is a classic
/// way to have that thread wake up reading somebody else's file, once the
/// number has been reused. Counting users avoids it.
private final class DescriptorBag: @unchecked Sendable {
    private let lock = NSLock()
    private var descriptors: [Int32]
    private var users = 1
    private var closed = false

    init(_ descriptors: [Int32]) {
        self.descriptors = descriptors
    }

    func add(_ descriptor: Int32) {
        lock.lock()
        descriptors.append(descriptor)
        lock.unlock()
    }

    func retain() {
        lock.lock()
        users += 1
        lock.unlock()
    }

    func release() {
        lock.lock()
        users -= 1
        let last = users == 0 && !closed
        if last { closed = true }
        let toClose = last ? descriptors : []
        lock.unlock()
        for descriptor in toClose { close(descriptor) }
    }

    /// Runs `body` only if the descriptors are still open.
    func whileOpen(_ body: () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        if !closed { body() }
    }
}
