import ArgumentParser
import Foundation
import CredValetCore
import CredValetMCP

// Commands that connect agents to the vault.

extension Agent: NamedOption {}
extension AgentSetup.Part: NamedOption {}

struct SetupCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "setup", abstract: "Connect your coding agents to \(Brand.displayName).",
        discussion: """
            Does up to three things for each agent it finds: Claude Code, Codex, \
            Gemini CLI and OpenCode.

              mcp          registers \(Brand.displayName)'s MCP server, with the agent's own command
              rules        tells the agent, in the file it reads at the start of a
                           session, to use \(Brand.cli) and never to read or ask for a secret
              paste-guard  adds a hook that stops a message with a secret in it

              \(Brand.cli) setup                      every agent found on this machine
              \(Brand.cli) setup claude codex         only these
              \(Brand.cli) setup --print              show what would change, change nothing
              \(Brand.cli) setup --skip paste-guard   leave a part out
              \(Brand.cli) setup --remove             take it all out again

            A file that is changed is copied first and changed in one place only. A \
            file \(Brand.cli) cannot read with certainty is left alone, and you are shown \
            what to add.
            """)

    @Argument(help: "The agents to set up: \(Agent.choices). All that are found on this machine, if none is named.")
    var agents: [Agent] = []

    @Flag(name: .customLong("print"), help: "Show what would change, and change nothing.")
    var printOnly = false

    @Flag(help: "Take out what setup put in.")
    var remove = false

    @Option(name: .customLong("skip"), help: "Leave a part out: \(AgentSetup.Part.choices). Repeat for several.")
    var skipped: [AgentSetup.Part] = []

    @Option(help: "The \(Brand.cli) command the agents should run, if not this one. A full path.")
    var command: String?

    func run() throws {
        let variables = ProcessInfo.processInfo.environment
        let own: String
        if let command {
            let given = (command as NSString).expandingTildeInPath
            // Not read against the current folder: what the agents are
            // told to run must be the same program wherever they run it.
            guard given.hasPrefix("/") else {
                warn("\(Brand.cli): --command takes a full path, one that starts with /. '\(Printable.clean(command, limit: 200))' is not one.")
                throw ExitCode(64)
            }
            own = Self.absolute(given)
            guard Self.isProgram(own) else {
                warn("\(Brand.cli): \(Printable.clean(own, limit: 200)) is not a program that can be run")
                throw ExitCode(64)
            }
        } else {
            let found = Self.ownCommand(
                invoked: CommandLine.arguments.first ?? Brand.cli, searchPath: variables["PATH"], running: Self.runningProgram())
            guard let found else {
                warn("\(Brand.cli): cannot tell where this program is. Say it: \(Brand.cli) setup --command /full/path/to/\(Brand.cli)")
                throw ExitCode(64)
            }
            own = found
        }
        // Agents find their files through HOME, so setup does too.
        let home = variables["HOME"].flatMap { $0.isEmpty ? nil : $0 } ?? NSHomeDirectory()
        let backups = CredValetPaths.resolve().home
            .appendingPathComponent("backups", isDirectory: true)
            .appendingPathComponent(Self.stamp(Date()), isDirectory: true)
        let environment = AgentSetup.Environment(
            home: URL(fileURLWithPath: home, isDirectory: true), variables: variables, command: own, backups: backups,
            locate: { Self.locate($0, path: variables["PATH"]) }, run: { Self.run($0) })
        let setup = AgentSetup(environment: environment)

        var chosen = agents
        if chosen.isEmpty {
            chosen = setup.detected()
            guard !chosen.isEmpty else {
                print("No agent was found on this machine. To set one up anyway, name it: \(Brand.cli) setup claude")
                return
            }
        }
        chosen = Agent.allCases.filter(chosen.contains)

        if !remove {
            print("Agents will run: \(own)")
            if own.contains("/.build/") {
                print("That is a development build. Run setup again from where \(Brand.cli) is installed, or the agents keep pointing here.")
            }
            print("")
        }
        let parts = Set(AgentSetup.Part.allCases).subtracting(skipped)
        let report = setup.apply(agents: chosen, parts: parts, remove: remove, dryRun: printOnly)
        Self.show(report, agents: chosen)

        if printOnly {
            print("Nothing was changed. Run it without --print to do this.")
        } else {
            if let copies = report.backups {
                print("The files as they were: \(copies.path)")
            }
            if report.changed {
                print(remove
                    ? "Sessions that are open keep what they loaded. New ones start without \(Brand.displayName)."
                    : "Start a new session in each agent to pick this up. `\(Brand.cli) setup --remove` takes it out again.")
            }
        }
        if report.failed { throw ExitCode(1) }
    }

    static func show(_ report: AgentSetup.Report, agents: [Agent]) {
        let width = AgentSetup.Part.allCases.map(\.label.count).max() ?? 0
        for agent in agents {
            print(agent.displayName)
            for outcome in report.outcomes where outcome.agent == agent {
                let title = outcome.title.padding(toLength: max(width, outcome.title.count) + 2, withPad: " ", startingAt: 0)
                let summary = outcome.status == .failed ? "FAILED: " + outcome.summary : outcome.summary
                print("  " + title + summary)
                let indent = String(repeating: " ", count: title.count + 4)
                for line in outcome.details { print(indent + line) }
            }
            print("")
        }
    }

    // MARK: The machine

    /// The command the agents are told to run: this program.
    ///
    /// Which program this is, the system says (`running`). The name it
    /// was started by is only what the caller claims: a program can be
    /// started under any name, and the first `credvalet` on the path may
    /// be another one. Taken at its word, setup would write that other
    /// program into every agent's settings, to be run at each prompt.
    ///
    /// The name it was started by is still the better one to write down,
    /// if it leads here: a link such as /opt/homebrew/bin/credvalet stays
    /// right when what it points at moves with the next version. So it is
    /// used when following it ends at this program, and at no other time.
    ///
    /// - Parameter invoked: the name this program was started by.
    /// - Parameter running: the full path of this program with every
    ///   link followed, or nil if the system cannot say.
    /// - Returns: a full path to a program that can be run, or nil.
    static func ownCommand(invoked: String, searchPath: String?, running: String?) -> String? {
        let named = invoked.contains("/") ? absolute(invoked) : locate(invoked, path: searchPath)
        guard let running else {
            // Nothing to hold the name against. Never seen on macOS.
            return named.flatMap { isProgram($0) ? $0 : nil }
        }
        if let named, isProgram(named), realPath(named) == running { return named }
        return isProgram(running) ? running : nil
    }

    /// The full path of the program that is running, with every link
    /// followed, as the system has it. Not what the caller put first
    /// among the arguments.
    static func runningProgram() -> String? {
        var size: UInt32 = 0
        _ = _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size) + 1)
        guard _NSGetExecutablePath(&buffer, &size) == 0 else { return nil }
        return realPath(String(cString: buffer))
    }

    /// A path with every link in it followed. Nil if it leads nowhere.
    static func realPath(_ path: String) -> String? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    /// Whether a path is a full one and leads to a file that can be run.
    static func isProgram(_ path: String) -> Bool {
        var isDirectory: ObjCBool = false
        return path.hasPrefix("/") && FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory)
            && !isDirectory.boolValue && FileManager.default.isExecutableFile(atPath: path)
    }

    /// A path made absolute by reading it, without asking the file system
    /// where its links lead.
    static func absolute(_ path: String) -> String {
        let expanded = (path as NSString).expandingTildeInPath
        let full = expanded.hasPrefix("/") ? expanded : FileManager.default.currentDirectoryPath + "/" + expanded
        var parts: [Substring] = []
        for part in full.split(separator: "/") {
            switch part {
            case ".": continue
            case "..": if !parts.isEmpty { parts.removeLast() }
            default: parts.append(part)
            }
        }
        return "/" + parts.joined(separator: "/")
    }

    /// The first program of this name on the path. Entries that are not
    /// absolute are skipped, so that nothing is run out of the current
    /// directory because it happens to have the right name.
    static func locate(_ program: String, path: String?) -> String? {
        for directory in (path ?? "/usr/local/bin:/usr/bin:/bin").split(separator: ":") where directory.hasPrefix("/") {
            let candidate = (String(directory) as NSString).appendingPathComponent(program)
            var isDirectory: ObjCBool = false
            if FileManager.default.fileExists(atPath: candidate, isDirectory: &isDirectory), !isDirectory.boolValue,
               FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return nil
    }

    /// `2026-12-17T08-40-12Z`: a time that can be a folder name.
    static func stamp(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date).replacingOccurrences(of: ":", with: "-")
    }

    /// How long an agent's own command gets.
    static let commandTimeout: TimeInterval = 60

    /// Runs an agent's own command and returns what it printed. It gets
    /// no input, so a command that stops to ask a question fails instead
    /// of waiting for an answer nobody will give.
    static func run(_ arguments: [String]) -> AgentSetup.CommandResult {
        // Into a file, not a pipe: a pipe stays open for as long as
        // anything the command started holds on to it.
        let capture = FileManager.default.temporaryDirectory.appendingPathComponent("\(Brand.cli)-setup-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: capture.path, contents: nil, attributes: [.posixPermissions: 0o600]),
              let output = FileHandle(forWritingAtPath: capture.path) else {
            return AgentSetup.CommandResult(status: 127, output: "cannot create a temporary file")
        }
        defer {
            try? output.close()
            try? FileManager.default.removeItem(at: capture)
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: arguments[0])
        process.arguments = Array(arguments.dropFirst())
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = output
        do {
            try process.run()
        } catch {
            return AgentSetup.CommandResult(status: 127, output: "cannot run \(arguments[0]): \(error.localizedDescription)")
        }
        let watchdog = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + commandTimeout, execute: watchdog)
        process.waitUntilExit()
        watchdog.cancel()

        let printed = FileManager.default.contents(atPath: capture.path) ?? Data()
        var text = String(decoding: printed.prefix(64 * 1024), as: UTF8.self)
        if process.terminationReason == .uncaughtSignal {
            text += "\nstopped: it had not finished after \(Int(commandTimeout)) seconds"
            return AgentSetup.CommandResult(status: 124, output: text)
        }
        return AgentSetup.CommandResult(status: process.terminationStatus, output: text)
    }
}

struct MCPCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "mcp", abstract: "Serve the Model Context Protocol on standard input and output.",
        discussion: """
            This is what an agent starts to get \(Brand.displayName)'s tools: find a credential, run a \
            command or make an HTTP request with one, save a new one. None of them returns a secret.

            `\(Brand.cli) setup` registers it with the agents on this machine. To do it by hand, \
            give the agent this command as a local (stdio) MCP server:

              \(Brand.cli) mcp
            """)

    func run() throws {
        if Terminal.isTerminal(STDIN_FILENO) {
            warn("""
                \(Brand.cli) mcp is started by an agent, not typed: it reads Model Context Protocol messages \
                from standard input. `\(Brand.cli) setup` registers it. Press Control-D to leave.
                """)
        }
        // Before any thread starts: the umask can only be read by setting it.
        let configuration = MCPServer.Configuration.current()
        MCPServer(configuration: configuration).run()
    }
}

struct HookCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "hook", abstract: "What agents run as hooks. `\(Brand.cli) setup` puts them in place.",
        shouldDisplay: false, subcommands: [PasteGuardCommand.self])
}

struct PasteGuardCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "paste-guard", abstract: "Stop a prompt that has a secret in it before it reaches the model.",
        discussion: """
            An agent runs this each time you send it a message, with the message as JSON on \
            standard input. If the message has what looks like an API key, a token, a private \
            key or a password in it, the agent is told not to send it, and you are told what was \
            found and how to hand it to \(Brand.displayName) instead.

            It catches a slip. It is not a wall: it knows a set of formats, you can overrule it by \
            putting \(PasteGuard.overrideWord) first or last in the message, and what you typed may already \
            be in the agent's history files.
            """)

    // Not typed as `Agent`: the help would then list agents that have no
    // hook for prompts.
    @Option(name: .customLong("agent"), help: "The agent whose hook this is: \(Agent.withPromptHook.map(\.label).joined(separator: ", ")).")
    var agentName: String

    private var agent: Agent? {
        Agent(argument: agentName).flatMap { Agent.withPromptHook.contains($0) ? $0 : nil }
    }

    func validate() throws {
        guard agent != nil else {
            throw ValidationError("\(Brand.displayName) has a paste guard for \(Agent.withPromptHook.map(\.label).joined(separator: ", ")), not for '\(agentName)'.")
        }
    }

    func run() throws {
        guard !Terminal.isTerminal(STDIN_FILENO) else {
            warn("\(Brand.cli): this is run by an agent's hook, with the prompt on standard input. `\(Brand.cli) setup` puts it in place.")
            throw ExitCode(64)
        }
        guard let agent else { throw ExitCode(64) }
        let verdict = PasteGuard.check(input: Terminal.readStandardInput(), agent: agent)
        if let note = verdict.note { warn("\(Brand.cli): \(note)") }
        FileHandle.standardOutput.write(Data(verdict.output.utf8))
    }
}
