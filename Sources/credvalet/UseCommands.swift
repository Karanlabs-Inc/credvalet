import ArgumentParser
import CryptoKit
import Foundation
import CredValetCore

extension RunMode: ExpressibleByArgument {}

struct RunCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "run", abstract: "Run a command with secrets from the vault.",
        discussion: """
            The daemon starts the command and gives it the secrets. They do not pass \
            through this process, and if the command prints one, the output is masked.

              \(Brand.cli) run --with myapp/stripe -- npm run sync
              \(Brand.cli) run -e DATABASE_URL=credvalet://myapp/db -- psql
              \(Brand.cli) run -- npm start          (uses \(Manifest.fileName), if there is one)

            Variables come from, in order: environment variables whose value is a \
            credvalet:// reference, the nearest \(Manifest.fileName), --with, and --env.

            A \(Manifest.fileName) is looked for in this folder and the ones above it, up \
            to your home directory. It is used only if the file is yours and nobody \
            else can write to it or to its folder. One that is found further up is \
            named on standard error. A manifest may not set a variable that makes \
            programs load code, such as PATH or NODE_OPTIONS, to plain text.

            When a record says which hosts its secret belongs to, the command gets a \
            placeholder and its requests go through a local proxy that puts the real \
            value in. The command then never holds the secret.
            """)

    @Option(name: [.customShort("e"), .customLong("env")], help: "Bind a variable to a record: NAME=credvalet://ref or NAME=ref#field. Repeat for several.")
    var bindings: [String] = []

    @Option(name: .customLong("with"), help: "Bind a record under its usual variable name. Repeat for several.")
    var with: [Ref] = []

    @Option(help: "Use this manifest instead of looking for \(Manifest.fileName).", completion: .file())
    var manifest: String?

    @Flag(name: .customLong("no-manifest"), help: "Ignore \(Manifest.fileName).")
    var noManifest = false

    @Option(help: "auto (proxy when the record supports it), proxy, or environment.")
    var mode: RunMode = .auto

    @Argument(parsing: .captureForPassthrough, help: "The command and its arguments, after `--`.")
    var command: [String] = []

    func validate() throws {
        // Everything after the options belongs to the command, `--help`
        // included. Asked of us directly, it means our own help.
        if let first = command.first, first == "--help" || first == "-h" { throw CleanExit.helpRequest(self) }
    }

    func run() throws {
        var exitCode: Int32 = 0
        let rawMode = RawMode()
        defer { rawMode.restore() }

        try attempt {
            var command = self.command
            if command.first == "--" { command.removeFirst() }
            guard !command.isEmpty else {
                throw CredValetError.invalid("no command given. Usage: \(Brand.cli) run [options] -- <command>")
            }

            var environment = ProcessInfo.processInfo.environment
            var bound: [String: SecretPointer] = [:]
            for (name, value) in environment where SecretPointer.looksLikeReference(value) {
                if let pointer = try? SecretPointer(value) { bound[name] = pointer }
            }
            let directory = FileManager.default.currentDirectoryPath
            if !noManifest, let location = try Self.manifestLocation(named: manifest, directory: directory) {
                let parsed = try Self.readManifest(location)
                for binding in parsed.bindings { bound[binding.name] = binding.pointer }
                for (name, value) in parsed.literals { environment[name] = value }
            }

            var client: CredValetClient?
            func daemon() throws -> CredValetClient {
                if let client { return client }
                let connected = try connect()
                client = connected
                return connected
            }
            for ref in with {
                let record = try daemon().call(Describe(ref: ref))
                guard let name = record.envName else {
                    throw CredValetError.invalid("\(ref) has no usual variable name. Use --env NAME=\(ref) instead.")
                }
                bound[name] = SecretPointer(ref: ref)
            }
            for text in bindings {
                guard let equals = text.firstIndex(of: "="), equals != text.startIndex else {
                    throw CredValetError.invalid("--env '\(text)' must be written NAME=credvalet://ref")
                }
                let name = String(text[..<equals])
                try Record.validateEnvironmentName(name)
                bound[name] = try SecretPointer(String(text[text.index(after: equals)...]))
            }

            // Nothing from the vault: this is an ordinary command.
            if bound.isEmpty {
                for (name, value) in environment { setenv(name, value, 1) }
                var argv: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) }
                argv.append(nil)
                execvp(command[0], argv)
                throw CredValetError.failed("cannot run \(command[0]): \(String(cString: strerror(errno)))")
            }

            let flags = [STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO].map(Terminal.isTerminal)
            let size = flags[0] && flags[1] ? Terminal.size(of: STDOUT_FILENO) : nil
            let request = Run(
                arguments: command, directory: directory, environment: environment,
                bindings: bound.sorted { $0.key < $1.key }.map { EnvBinding(name: $0.key, pointer: $0.value) },
                terminal: size, mode: mode, terminalDescriptors: flags, fileModeMask: Terminal.fileModeMask())

            let connection = try daemon()
            let forwarder = SignalForwarder(client: connection)
            forwarder.start()
            let reply = try connection.call(
                request, descriptors: [STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO],
                onStart: { started in
                    forwarder.commandStarted()
                    if started.terminal {
                        rawMode.enable()
                        forwarder.watchResize()
                    }
                })
            exitCode = reply.exitCode
        }
        rawMode.restore()
        if exitCode != 0 { throw ExitCode(exitCode) }
    }

    /// The manifest this run uses: the one that was named, or the nearest
    /// one that is the person's own.
    ///
    /// A manifest decides what the command is started with, and with
    /// nothing from the vault in it the command starts without the daemon
    /// ever hearing of it. So a file that was found, not named, is said
    /// out loud when it is not in the current folder, and so is one that
    /// was passed over.
    static func manifestLocation(named: String?, directory: String) throws -> URL? {
        if let named {
            let file = URL(fileURLWithPath: (named as NSString).expandingTildeInPath)
            guard FileManager.default.fileExists(atPath: file.path) else {
                throw CredValetError.invalid("no manifest at \(Printable.clean(named))")
            }
            return file
        }
        let here = URL(fileURLWithPath: directory)
        switch Manifest.search(from: here) {
        case .none:
            return nil
        case .ignored(let file, let reason):
            warn("\(Brand.cli): ignoring \(Printable.clean(file.path)): \(reason)")
            return nil
        case .found(let file):
            if file.deletingLastPathComponent().path != here.resolvingSymlinksInPath().path {
                warn("\(Brand.cli): using \(Printable.clean(file.path))")
            }
            return file
        }
    }

    /// Reads a manifest, and refuses one that would make the command load
    /// code of the manifest's choosing.
    static func readManifest(_ file: URL) throws -> Manifest {
        let parsed = try Manifest(parsing: try Manifest.read(file))
        let loading = parsed.codeLoadingLiterals
        if let name = loading.first {
            throw CredValetError.invalid(
                "\(Printable.clean(file.path)) sets \(loading.joined(separator: ", ")). "
                + "A manifest may not set a variable that makes programs load code, and nothing was run. "
                + "Take the line out. If the command needs it, set it yourself: \(name)=… \(Brand.cli) run -- <command>")
        }
        return parsed
    }
}

/// Puts the terminal in raw mode while a command runs on a pseudo-terminal,
/// so every keystroke reaches the command and it does the echoing.
final class RawMode: @unchecked Sendable {
    private var original: termios?
    private let lock = NSLock()

    func enable() {
        lock.lock()
        defer { lock.unlock() }
        guard original == nil else { return }
        var current = termios()
        guard tcgetattr(STDIN_FILENO, &current) == 0 else { return }
        original = current
        var raw = current
        cfmakeraw(&raw)
        tcsetattr(STDIN_FILENO, TCSANOW, &raw)
    }

    func restore() {
        lock.lock()
        defer { lock.unlock() }
        guard var saved = original else { return }
        tcsetattr(STDIN_FILENO, TCSANOW, &saved)
        original = nil
    }
}

/// Passes signals this process receives on to the command the daemon runs.
///
/// Until the daemon says that the command runs, there is nothing to pass
/// them to: the request may be waiting for a person. A signal then means
/// this process, which ends by it. The daemon sees the connection close
/// and takes the request back, so no prompt is left on the screen for a
/// command nobody waits for.
final class SignalForwarder: @unchecked Sendable {
    private let client: CredValetClient
    private var sources: [DispatchSourceSignal] = []
    private let queue = DispatchQueue(label: "credvalet.signals")
    // Both only touched on `queue`.
    private var commandRuns = false
    /// The signals this process was started to ignore, as `nohup` does
    /// with a hang-up. It does not end by those.
    private var ignored: Set<Int32> = []

    init(client: CredValetClient) {
        self.client = client
    }

    func start() {
        for number in [SIGINT, SIGTERM, SIGHUP, SIGQUIT] {
            // The command decides what a signal means, not this process.
            let before = signal(number, SIG_IGN)
            let wasIgnored = unsafeBitCast(before, to: Int.self) == unsafeBitCast(SIG_IGN, to: Int.self)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler { [self] in
                if commandRuns || ignored.contains(number) {
                    client.control(RunControl(signal: number))
                } else {
                    // No command yet. End the way a program that was
                    // interrupted ends, so that a shell sees it as one.
                    signal(number, SIG_DFL)
                    kill(getpid(), number)
                }
            }
            queue.sync {
                if wasIgnored { ignored.insert(number) }
                sources.append(source)
            }
            source.resume()
        }
    }

    /// From here on signals go to the command.
    func commandStarted() {
        queue.sync { commandRuns = true }
    }

    func watchResize() {
        let source = DispatchSource.makeSignalSource(signal: SIGWINCH, queue: queue)
        source.setEventHandler { [client] in
            if let size = Terminal.size(of: STDOUT_FILENO) { client.control(RunControl(resize: size)) }
        }
        source.resume()
        queue.sync { sources.append(source) }
    }
}

struct HTTPCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "http", abstract: "Make an HTTP request with a record's credential.",
        discussion: """
            The daemon attaches the credential and sends the request, so the \
            credential never reaches this process. The request only goes out if the \
            URL's host is one the record names.

              \(Brand.cli) http GET https://api.anthropic.com/v1/models
              \(Brand.cli) http myapp/stripe POST https://api.stripe.com/v1/customers -d email=a@example.com
              \(Brand.cli) http POST https://api.openai.com/v1/responses --json '{"model":"…","input":"hi"}'

            Without a record, the one whose hosts cover the URL is used. Redirects \
            are returned, not followed.
            """)

    @Argument(help: "[RECORD] [METHOD] URL")
    var arguments: [String]

    @Option(name: [.customShort("X"), .customLong("request")], help: "The method. Default: GET, or POST with a body.")
    var method: String?

    @Option(name: [.customShort("H"), .customLong("header")], help: "A header, as 'Name: value'. Repeat for several.")
    var headers: [String] = []

    @Option(name: [.customShort("d"), .customLong("data")], help: "The request body. @file reads a file, @- reads standard input.")
    var data: String?

    @Option(name: .customLong("json"), help: "A JSON request body. Sets Content-Type and Accept.")
    var json: String?

    @Option(name: [.customShort("o"), .customLong("output")], help: "Write the response body to this file.", completion: .file())
    var outputFile: String?

    @Flag(name: [.customShort("i"), .customLong("include")], help: "Print the status line and response headers before the body.")
    var include = false

    @Flag(name: [.customShort("f"), .customLong("fail")], help: "Exit with status 22 if the response status is 400 or above.")
    var fail = false

    @Option(help: "Give up after this many seconds. Default 60.")
    var timeout: Double?

    static let methods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

    /// Splits `[RECORD] [METHOD] URL` into its parts.
    static func interpret(_ arguments: [String]) throws -> (ref: Ref?, method: String?, url: String) {
        guard let urlIndex = arguments.firstIndex(where: { $0.contains("://") && !$0.lowercased().hasPrefix("credvalet://") }),
              urlIndex == arguments.count - 1 else {
            throw CredValetError.invalid("give the URL last: \(Brand.cli) http [RECORD] [METHOD] URL")
        }
        var ref: Ref?
        var method: String?
        for word in arguments[..<urlIndex] {
            if method == nil, methods.contains(word.uppercased()) {
                method = word.uppercased()
            } else if ref == nil {
                ref = try Ref(word)
            } else {
                throw CredValetError.invalid("unexpected argument '\(word)'")
            }
        }
        return (ref, method, arguments[urlIndex])
    }

    func run() throws {
        var status = 0
        try attempt {
            let parts = try Self.interpret(arguments)
            var fields: [HeaderField] = []
            for header in headers {
                guard let colon = header.firstIndex(of: ":") else {
                    throw CredValetError.invalid("header '\(header)' must be written 'Name: value'")
                }
                fields.append(HeaderField(
                    name: header[..<colon].trimmingCharacters(in: .whitespaces),
                    value: header[header.index(after: colon)...].trimmingCharacters(in: .whitespaces)))
            }

            var body: Data?
            if let json {
                guard data == nil else { throw CredValetError.invalid("use either --data or --json") }
                body = try Self.readBody(json)
                if !fields.contains(where: { $0.name.lowercased() == "content-type" }) {
                    fields.append(HeaderField(name: "Content-Type", value: "application/json"))
                }
                if !fields.contains(where: { $0.name.lowercased() == "accept" }) {
                    fields.append(HeaderField(name: "Accept", value: "application/json"))
                }
            } else if let data {
                body = try Self.readBody(data)
                if !fields.contains(where: { $0.name.lowercased() == "content-type" }) {
                    fields.append(HeaderField(name: "Content-Type", value: "application/x-www-form-urlencoded"))
                }
            }

            let reply = try connect().call(HTTPCall(
                ref: parts.ref, method: method ?? parts.method ?? (body == nil ? "GET" : "POST"),
                url: parts.url, headers: fields, body: body, timeout: timeout))
            status = reply.status

            if include {
                var head = "HTTP \(reply.status)\n"
                for header in reply.headers { head += "\(header.name): \(header.value)\n" }
                FileHandle.standardOutput.write(Data((head + "\n").utf8))
            }
            if let outputFile {
                let target = URL(fileURLWithPath: (outputFile as NSString).expandingTildeInPath)
                do {
                    try reply.body.write(to: target)
                } catch {
                    throw CredValetError.failed("cannot write \(outputFile): \(error.localizedDescription)")
                }
            } else {
                FileHandle.standardOutput.write(reply.body)
                if let last = reply.body.last, last != 0x0a, Terminal.isTerminal(STDOUT_FILENO) { print() }
            }
            if reply.truncated { warn("\(Brand.cli): the response was longer than \(reply.body.count) bytes and was cut off") }
            if reply.status >= 400 { warn("\(Brand.cli): HTTP \(reply.status) (credential: \(reply.ref.path))") }
        }
        if fail, status >= 400 { throw ExitCode(22) }
    }

    static func readBody(_ argument: String) throws -> Data {
        if argument == "@-" { return Terminal.readStandardInput() }
        if argument.hasPrefix("@") {
            let path = (String(argument.dropFirst()) as NSString).expandingTildeInPath
            guard let contents = FileManager.default.contents(atPath: path) else {
                throw CredValetError.invalid("cannot read \(path)")
            }
            return contents
        }
        return Data(argument.utf8)
    }
}

struct TestCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "test", abstract: "Ask a service whether a key still works, and what it may do.",
        discussion: """
            Makes one harmless request with the record's credential and reads the \
            answer. \(Brand.displayName) knows such a request for \(ServiceCatalog.servicesWithProbe.count) of its services (`\(Brand.cli) services` marks them). For \
            another, name one yourself: a request that reads something and changes nothing.

              \(Brand.cli) test myapp/github
              \(Brand.cli) test myapp/stripe myapp/openai
              \(Brand.cli) test myapp/internal --url https://api.internal.example.com/v1/me

            It is a request like any other: asked about if the record's level says \
            so, held to its rules, and written to the audit log.

            Prints works, refused, limited or unclear for each record. Where the \
            service says so, also what the key may do and when it ends. Exits with 0 \
            if every key was taken, 1 if one was refused, 2 if one could not be told.
            """)

    @Argument(help: "The records to test.")
    var refs: [Ref]

    @Option(help: "The request to make instead of the one \(Brand.displayName) knows: a URL to GET on one of the record's hosts.")
    var url: String?

    @OptionGroup var output: OutputOptions

    /// What became of one record's test.
    struct Outcome: Encodable {
        var ref: String
        /// `works`, `refused`, `limited`, `unclear`, or `not-tested`.
        var result: String
        var request: String?
        var status: Int?
        var scopes: [String]?
        var expiresAt: Date?
        /// Why there is no verdict.
        var reason: String?
    }

    func validate() throws {
        guard !refs.isEmpty else { throw ValidationError("Name at least one record to test.") }
        if url != nil, refs.count > 1 { throw ValidationError("--url is for one record.") }
    }

    func run() throws {
        var outcomes: [Outcome] = []
        try attempt {
            for ref in refs {
                let outcome = try test(ref)
                outcomes.append(outcome)
                if !output.json { Self.show(outcome) }
            }
            if output.json { try Output.json(outcomes) }
        }
        if outcomes.contains(where: { $0.result == KeyCheck.Verdict.refused.rawValue }) { throw ExitCode(1) }
        if outcomes.contains(where: { $0.result == KeyCheck.Verdict.unclear.rawValue || $0.result == "not-tested" }) {
            throw ExitCode(2)
        }
    }

    private func test(_ ref: Ref) throws -> Outcome {
        func untested(_ reason: String) -> Outcome {
            Outcome(ref: ref.path, result: "not-tested", reason: reason)
        }
        // One connection per request: the daemon closes it after a reply.
        let record = try connect().call(Describe(ref: ref))
        guard record.uses.contains("http") else {
            return untested("it is not a credential that is sent in requests")
        }
        let probe = record.service.flatMap { ServiceCatalog.probe(forService: $0) }
        guard let target = url ?? probe?.url else {
            let service = record.service.map { "the service '\($0)'" } ?? "a record without a service"
            return untested(
                "\(Brand.displayName) knows no harmless request for \(service). Name one: "
                + "\(Brand.cli) test \(ref.path) --url <a URL that only reads>")
        }
        let headers = url == nil ? (probe?.headers ?? [:]) : [:]
        let reply: HTTPCall.Reply
        do {
            reply = try connect().call(HTTPCall(
                ref: ref, method: "GET", url: target,
                headers: headers.sorted { $0.key < $1.key }.map { HeaderField(name: $0.key, value: $0.value) },
                timeout: 30))
        } catch let error as CredValetError where error.code == .denied || error.code == .failed {
            // Said no to, or not reached. The next record is still worth asking about.
            return untested(error.message)
        }
        let check = url == nil && probe != nil
            ? probe?.read(status: reply.status, headers: reply.headers, body: reply.body)
            : KeyCheck(verdict: ServiceProbe.verdict(status: reply.status), status: reply.status)
        guard let check else { return untested("no answer could be read") }
        return Outcome(
            ref: ref.path, result: check.verdict.rawValue, request: "GET \(target)", status: check.status,
            scopes: check.scopes, expiresAt: check.expiresAt)
    }

    static func show(_ outcome: Outcome) {
        var rows: [[String]] = []
        let told: String
        switch outcome.result {
        case KeyCheck.Verdict.works.rawValue: told = "the service took the key"
        case KeyCheck.Verdict.refused.rawValue: told = "the service turned the key away"
        case KeyCheck.Verdict.limited.rawValue: told = "the service knows the key and does not allow it this request"
        case KeyCheck.Verdict.unclear.rawValue: told = "this answer says nothing about the key"
        default: told = outcome.reason ?? ""
        }
        print(Printable.clean("\(outcome.ref)  \(outcome.result.replacingOccurrences(of: "-", with: " ")): \(told)"))
        if let request = outcome.request, let status = outcome.status {
            rows.append(["asked", "\(request) → HTTP \(status)"])
        }
        if let scopes = outcome.scopes { rows.append(["may do", scopes.joined(separator: ", ")]) }
        if let expires = outcome.expiresAt {
            rows.append(["ends", "\(Timestamp.day(expires)) (\(Lifecycle.relative(expires)))"])
        }
        // Under the record they are about.
        for row in rows {
            print(Printable.clean("  " + row[0].padding(toLength: 8, withPad: " ", startingAt: 0) + row[1]))
        }
        if let expires = outcome.expiresAt {
            warn("To keep that date with the record: \(Brand.cli) edit \(outcome.ref) --expires \(Timestamp.day(expires))")
        }
    }
}

struct CheckCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "check", abstract: "Ask whether a use would be allowed, without doing it.",
        discussion: """
              \(Brand.cli) check DELETE https://api.stripe.com/v1/customers/cus_1
              \(Brand.cli) check myapp/stripe --run

            Prints allow, ask or deny, and why. Exits with 0 for allow, 3 for ask and \
            77 for deny.
            """)

    @Argument(help: "[RECORD] [METHOD] URL, or a record with --run.")
    var arguments: [String]

    @Flag(name: .customLong("run"), help: "Check use in a program's environment instead of an HTTP request.")
    var forRun = false

    @OptionGroup var output: OutputOptions

    func run() throws {
        var decision = "allow"
        try attempt {
            let request: Check
            if forRun {
                guard arguments.count == 1 else { throw CredValetError.invalid("give one record with --run") }
                request = Check(ref: try Ref(arguments[0]), use: .environment)
            } else {
                let parts = try HTTPCommand.interpret(arguments)
                request = Check(ref: parts.ref, use: .http, method: parts.method ?? "GET", url: parts.url)
            }
            let reply = try connect().call(request)
            decision = reply.decision
            if output.json { return try Output.json(reply) }
            var line = reply.decision
            if let ref = reply.ref { line += "  \(ref.path)" }
            if let reason = reply.reason { line += "  (\(reason))" }
            print(line)
        }
        switch decision {
        case "ask": throw ExitCode(3)
        case "deny": throw ExitCode(77)
        default: break
        }
    }
}

struct SSHCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "ssh", abstract: "Open an SSH connection with a key from the vault.",
        discussion: """
            Runs the system `ssh`. The private key stays in the vault: \(Brand.displayName)'s \
            agent signs the login, after asking you if the key's level says so.

              \(Brand.cli) ssh hetzner/web1                    (a server record: host, user and key)
              \(Brand.cli) ssh hetzner/web1 -- uptime
              \(Brand.cli) ssh keys/hetzner root@203.0.113.7   (a key record and where to go)
              \(Brand.cli) ssh hetzner/web1 --print            (show the ssh command instead of running it)

            Options for ssh go before `--`, a command for the server after it. \
            `--print` is read before `--` only: after it, the word is part of the command.
            """)

    @Argument(help: "A server record, or an SSH key record followed by the destination.")
    var ref: Ref

    @Flag(name: .customLong("print"), help: "Print the ssh command instead of running it.")
    var printOnly = false

    @Argument(parsing: .captureForPassthrough, help: "Arguments for ssh, then `--` and a command for the server.")
    var rest: [String] = []

    func validate() throws {
        if let first = rest.first, first == "--help" || first == "-h" { throw CleanExit.helpRequest(self) }
    }

    func run() throws {
        try attempt {
            let (rest, asked) = Self.takingPrintFlag(from: rest)
            let info = try connect().call(SSHInfo(ref: ref))
            let arguments = try Self.arguments(for: info, rest: rest, ref: ref)
            if printOnly || asked {
                print(Self.shellLine(arguments))
                return
            }
            var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
            argv.append(nil)
            execv("/usr/bin/ssh", argv)
            throw CredValetError.failed("cannot run ssh: \(String(cString: strerror(errno)))")
        }
    }

    /// Takes `--print` out of the words that follow the record.
    ///
    /// The flag is ours only where ssh's options are, before `--`. After
    /// it every word belongs to the command for the server, and a command
    /// that has `--print` among its own arguments must be run, not shown.
    static func takingPrintFlag(from rest: [String]) -> (rest: [String], asked: Bool) {
        let end = rest.firstIndex(of: "--") ?? rest.endIndex
        let options = rest[..<end].filter { $0 != "--print" }
        return (options + rest[end...], options.count != end)
    }

    /// The ssh command as a line a person can paste into a shell.
    ///
    /// Each word is quoted where a shell would otherwise read it as more
    /// than a word. Control characters are written out as text, so that
    /// nothing a record holds can drive the terminal the line is shown on.
    static func shellLine(_ arguments: [String]) -> String {
        let plain = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-+:@,")
        let words = arguments.map { word in
            !word.isEmpty && word.allSatisfy(plain.contains) ? word : GitSigningCommand.quoted(word)
        }
        return Printable.clean(words.joined(separator: " "))
    }

    /// The ssh command line for a record.
    static func arguments(for info: SSHInfo.Reply, rest: [String], ref: Ref) throws -> [String] {
        var arguments = ["ssh", "-o", "IdentityAgent=" + (try optionValue(info.agentSocket))]
        if let publicKey = info.publicKey {
            // Offer exactly this key. Without it ssh would try every key
            // the agent has, and servers cut that off after a few.
            let file = try writePublicKey(publicKey)
            arguments += ["-o", "IdentitiesOnly=yes", "-o", "IdentityFile=" + (try optionValue(file))]
        }
        if let port = info.port { arguments += ["-p", String(port)] }
        var extra = rest
        var remote: [String] = []
        if let separator = extra.firstIndex(of: "--") {
            remote = Array(extra[extra.index(after: separator)...])
            extra = Array(extra[..<separator])
        }
        arguments += extra
        if info.host.isEmpty {
            guard !extra.isEmpty else {
                throw CredValetError.invalid(
                    "\(ref) is a key, not a server. Say where to connect: \(Brand.cli) ssh \(ref.path) user@host")
            }
            // The destination is among the person's own words. What comes
            // after `--` is the command for the server, and stays one.
            return arguments + (remote.isEmpty ? [] : ["--"] + remote)
        }
        try checkDestination(info.host, field: "host", ref: ref)
        var destination = info.host
        if let user = info.user, !user.isEmpty {
            try checkDestination(user, field: "user", ref: ref)
            destination = "\(user)@\(info.host)"
        }
        // After `--` ssh reads no more options: the next word is where to
        // connect, and the rest is the command, whatever they look like.
        return arguments + ["--", destination] + remote
    }

    /// Refuses a host or user name that ssh would not read as one.
    ///
    /// Both come from a record and end up on ssh's command line. A host
    /// written `-oProxyCommand=…` would be an option there, and that
    /// option runs a program on this machine.
    static func checkDestination(_ text: String, field: String, ref: Ref) throws {
        let plain = !text.hasPrefix("-")
            && !text.unicodeScalars.contains(where: \.properties.isWhitespace)
            && Printable.clean(text) == text
        guard plain else {
            throw CredValetError.invalid(
                "the \(field) of \(ref) is '\(Printable.clean(text, limit: 60))', which ssh cannot be given: "
                + "a \(field) does not start with '-' and has no spaces or control characters in it. "
                + "Correct it with: \(Brand.cli) edit \(ref.path) --field \(field)=…")
        }
    }

    /// A path as the value of an ssh option.
    ///
    /// ssh splits what follows `-o` into words the way it splits a line of
    /// its configuration file, so a path with a space in it has to stand
    /// in quotes. Inside them a backslash protects a quote and another
    /// backslash. ssh also reads `%` in these two options as the start of
    /// a token, and `%%` as the sign itself.
    static func optionValue(_ path: String) throws -> String {
        // `${NAME}` is replaced by an environment variable, and ssh has no
        // way to write it that keeps it as it is.
        guard !path.contains("${"), Printable.clean(path) == path else {
            throw CredValetError.invalid(
                "ssh cannot be pointed at \(Printable.clean(path)): it reads '${' in a path as a variable, "
                + "and a path with control characters not at all. Keep the vault in another folder (\(Brand.environmentPrefix)_HOME).")
        }
        var escaped = ""
        for character in path {
            switch character {
            case "\"", "\\": escaped += "\\" + String(character)
            case "%": escaped += "%%"
            default: escaped.append(character)
            }
        }
        return "\"" + escaped + "\""
    }

    /// The part of a public key line that is the key: the Base64 text
    /// after the key type, decoded. The comment that follows is a label
    /// and can be the same on any number of keys.
    static func publicKeyBlob(_ line: String) -> Data? {
        let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard words.count >= 2, let blob = Data(base64Encoded: String(words[1])), !blob.isEmpty else { return nil }
        return blob
    }

    /// ssh wants the key to offer as a file. Public keys are not secret.
    ///
    /// The file is named after the SHA-256 of the key itself, so two keys
    /// never share one, and ssh is never handed another key than the one
    /// the record names.
    static func writePublicKey(_ key: String) throws -> String {
        let directory = CredValetPaths.resolve().home.appendingPathComponent("public-keys")
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // A line that is not in OpenSSH's form is named after all of it.
        let digest = SHA256.hash(data: publicKeyBlob(key) ?? Data(key.utf8))
        let name = digest.map { String(format: "%02x", $0) }.joined()
        let file = directory.appendingPathComponent("\(name).pub")
        do {
            try (key + "\n").write(to: file, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        } catch {
            throw CredValetError.storage("cannot write \(file.path): \(error.localizedDescription)")
        }
        return file.path
    }
}
