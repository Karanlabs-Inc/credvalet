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
        let environment = try Self.environment(command: command)
        let own = environment.command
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
        if !remove {
            // The agents' other servers are the next place keys lie about.
            let directory = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
            let found = ServerKeys(environment: environment, directory: directory).find(agents: chosen).movable.count
            if found > 0 {
                print("")
                print("""
                    \(found) other MCP server\(found == 1 ? " of these agents keeps a key" : "s of these agents keep keys") \
                    in plain text. `\(Brand.cli) mcp-keys --print` shows what moving them into the vault would change.
                    """)
            }
        }
        if report.failed { throw ExitCode(1) }
    }

    /// The machine as setup sees it: the home directory, the agents'
    /// programs and the \(Brand.cli) command they are told to run.
    static func environment(command: String?) throws -> AgentSetup.Environment {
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
            own = absolute(given)
            guard isProgram(own) else {
                warn("\(Brand.cli): \(Printable.clean(own, limit: 200)) is not a program that can be run")
                throw ExitCode(64)
            }
        } else {
            let found = ownCommand(
                invoked: CommandLine.arguments.first ?? Brand.cli, searchPath: variables["PATH"], running: runningProgram())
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
            .appendingPathComponent(stamp(Date()), isDirectory: true)
        return AgentSetup.Environment(
            home: URL(fileURLWithPath: home, isDirectory: true), variables: variables, command: own, backups: backups,
            locate: { locate($0, path: variables["PATH"]) }, run: { run($0) })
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

struct ServerKeysCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "mcp-keys", abstract: "Move the keys of your agents' other MCP servers into the vault.",
        discussion: """
            An agent lists its MCP servers in a settings file, and a server that needs a \
            key usually has it right there, in plain text. This finds those keys in the \
            lists of Claude Code, Codex and Gemini CLI, stores each as a record, and \
            changes the server so that the agent starts it through `\(Brand.cli) run`:

              "env": {"SEARCH_API_KEY": "…"}      becomes      -e SEARCH_API_KEY=credvalet://mcp/search

              \(Brand.cli) mcp-keys --print     show what would change, change nothing
              \(Brand.cli) mcp-keys             move every key that can be moved
              \(Brand.cli) mcp-keys claude      only this agent's servers

            It looks at the servers of every project and at those of the directory it \
            is run in. You approve the new records once, as a batch. A server is only \
            changed after its keys are in the vault. A file of the project, such as \
            .mcp.json, can add records and never replaces one that exists.

            The server gets the key in its environment, as it did before, so the key is \
            kept out of the agent's files and each start is asked about and logged. \
            It is not kept from the server itself. A key in a header of a remote \
            server, or in a server's arguments, cannot be moved this way and is pointed out.

            The old key may still be in copies the agent keeps of its own file, in the \
            copies `\(Brand.cli) setup` made of a file before it changed it, and in the \
            history of a project's repository. The copies are named and not deleted. \
            Replace a key that others could have read.
            """)

    @Argument(help: "The agents to look at: \(ServerKeys.agents.map(\.label).joined(separator: ", ")). All of them, if none is named.")
    var agents: [Agent] = []

    @Flag(name: .customLong("print"), help: "Show what would change, and change nothing.")
    var printOnly = false

    @Flag(help: "Replace the value of records that already exist. Needs approval.")
    var overwrite = false

    @Option(help: "First part of the new refs.")
    var project = "mcp"

    @Option(help: "Level for the new records.")
    var level: SecurityLevel?

    @Option(help: "How the server gets the key: environment, or auto (through the proxy when the record supports it).")
    var mode: RunMode = .environment

    @Option(help: "The \(Brand.cli) command the agents should run, if not this one.")
    var command: String?

    func validate() throws {
        for agent in agents where !ServerKeys.agents.contains(agent) {
            throw ValidationError("\(agent.displayName)'s servers cannot be looked at. Agents: \(ServerKeys.agents.map(\.label).joined(separator: ", ")).")
        }
        guard !Ref.slug(project).isEmpty else { throw ValidationError("--project needs a name.") }
    }

    func run() throws {
        var failed = false
        try attempt {
            let environment = try SetupCommand.environment(command: command)
            let directory = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
            let keys = ServerKeys(environment: environment, directory: directory)
            let chosen = agents.isEmpty ? ServerKeys.agents : agents
            let listing = keys.find(agents: chosen)
            let plan = try keys.plan(listing.servers, project: Ref.slug(project), level: level, mode: mode)

            guard !listing.servers.isEmpty else {
                print("No MCP server of \(Self.list(chosen.map(\.displayName))) keeps a key in plain text.")
                for note in listing.notes { print(note) }
                return
            }
            Self.show(listing, plan: plan)

            guard !plan.moves.isEmpty else {
                for note in listing.notes { print(note) }
                print("There is nothing here that can be moved.")
                return
            }
            if environment.command.contains("/.build/") {
                print("Servers would be started with \(environment.command), a development build. Run this from where \(Brand.cli) is installed.")
                print("")
            }

            let report = try keys.move(plan, mode: mode, dryRun: printOnly) { items in
                try connect().call(ImportRecords(items: items, overwrite: overwrite, addOnly: plan.addOnly))
            }
            for ref in report.added { print("added     \(ref.url)") }
            for ref in report.replaced { print("replaced  \(ref.url)") }
            for skipped in report.skipped { print("skipped   \(skipped.ref.url)  (\(Printable.clean(skipped.reason)))") }
            if !printOnly { print("") }
            for outcome in report.outcomes {
                let name = "\(outcome.agent.displayName): \(Printable.clean(outcome.server, limit: 80))"
                print("\(name)  \(outcome.status == .failed ? "FAILED: " : "")\(Printable.clean(outcome.summary))")
                for line in outcome.details { print("    " + line) }
            }
            failed = report.failed
            let changed = report.changed
            print("")
            // A record that exists is replaced for a list of the person's
            // own, when they say so, and never for a project's file.
            let foreign = report.existing.filter(plan.addOnly.contains)
            if report.existing.count > foreign.count {
                print("""
                    A record of that name is in the vault already, and nothing says it holds the same key. \
                    --overwrite puts the key from the file in it; --project stores under another name.
                    """)
            }
            if !foreign.isEmpty {
                print("""
                    \(foreign.map(\.path).joined(separator: ", ")): a record of that name is in the vault already, and a file \
                    that came with a project does not replace it, with --overwrite or without. --project stores its \
                    keys under another name. To put a new value in the record yourself: \(Brand.cli) set <ref>
                    """)
            }
            for note in listing.notes { print(note) }

            if printOnly {
                print("Nothing was changed. Run it without --print to do this.")
                return
            }
            guard changed else { return }
            print("""
                Start a new session in each agent to pick this up. When a server starts, you are \
                asked to allow its key, once for each session of the agent. If the agent gives up \
                waiting, allow it and connect the server again, or set the record's level: \
                \(Brand.cli) edit <ref> --level open
                At that level nobody is asked again: any agent on this Mac can then have the key \
                handed to a command of its choosing, and read it there. Do it for keys you would \
                give them all.
                """)
            let copies = keys.agentBackups()
            if !copies.isEmpty, plan.moves.contains(where: { $0.server.agent == .claude }) {
                print("""
                    Claude Code keeps copies of its file, and \(copies.count == 1 ? "the one" : "the \(copies.count)") in \
                    \(keys.display(copies[0].deletingLastPathComponent())) may still hold the old keys. Delete them once the servers work.
                    """)
            }
            // credvalet's own copies, from `setup`. They are named and
            // left where they are: the person's way back.
            for kept in report.copies {
                let several = kept.copies.count > 1
                print("""
                    `\(Brand.cli) setup` copied \(Printable.clean(kept.file, limit: 200)) before it changed it, and \
                    \(several ? "these copies still hold" : "this copy still holds") a key that was moved:
                    """)
                for copy in kept.copies { print("    " + Printable.clean(keys.display(copy), limit: 400)) }
                print("""
                    \(several ? "They are plain files" : "It is a plain file"), kept so that you can go back. \
                    Delete \(several ? "them" : "it") once the servers work.
                    """)
            }
            print("A key that was in a file others could read, or in a repository's history, is worth replacing.")
        }
        if failed { throw ExitCode(1) }
    }

    /// What was found, one server to a line.
    static func show(_ listing: ServerKeys.Listing, plan: ServerKeys.Plan) {
        for agent in Agent.allCases {
            let servers = listing.servers.filter { $0.agent == agent }
            guard !servers.isEmpty else { continue }
            print(agent.displayName)
            for server in servers {
                let bindings = plan.moves.first { $0.server.agent == agent && $0.server.name == server.name && $0.server.place == server.place }?.bindings ?? []
                var lines = bindings.map { "\($0.variable) → \($0.ref.url)" }
                // Not the person's own list: the key may be anybody's.
                if !bindings.isEmpty, server.projectFile != nil {
                    lines.append("the value is from \(server.place), a file of this project, which somebody else may have written")
                }
                if let hindrance = server.hindrance {
                    lines.append("\(server.variables.joined(separator: ", ")): not moved, \(hindrance)")
                }
                lines += server.elsewhere.map { "\($0): cannot be moved, stays where it is" }
                if lines.isEmpty, server.moved { lines = ["already started through \(Brand.cli)"] }
                // The name of a server is whatever somebody wrote in a file.
                print("  \(Printable.clean(server.name, limit: 80))  (\(Printable.clean(server.place, limit: 200)))")
                for line in lines { print("      " + Printable.clean(line, limit: 300)) }
            }
            print("")
        }
    }

    /// `a`, `a and b`, `a, b and c`.
    static func list(_ words: [String]) -> String {
        guard let last = words.last else { return "" }
        return words.count == 1 ? last : words.dropLast().joined(separator: ", ") + " and " + last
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
