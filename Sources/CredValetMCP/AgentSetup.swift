import Foundation
import CredValetCore

/// Connects coding agents to credvalet, and disconnects them again.
///
/// For each agent there are up to three things to do:
///
/// - register credvalet's MCP server, so the agent has the tools;
/// - put a short passage into the file the agent reads at the start of a
///   session, so it reaches for those tools and not for a `.env` file;
/// - add the paste guard as a hook on prompts.
///
/// These files belong to the person and to the agent, not to credvalet, so
/// setup treads lightly. The MCP server is registered through the agent's
/// own command wherever it has one. A file credvalet edits itself is copied
/// first, changed in one place and otherwise left byte for byte as it was.
/// A file credvalet cannot read with certainty is not touched: the person is
/// shown what to add by hand.
public struct AgentSetup: Sendable {
    /// What a program printed and how it ended.
    public struct CommandResult: Sendable {
        public var status: Int32
        public var output: String

        public init(status: Int32, output: String) {
            self.status = status
            self.output = output
        }
    }

    /// What setup takes from the machine it runs on. Tests hand it a home
    /// directory of their own.
    public struct Environment: Sendable {
        /// The person's home directory.
        public var home: URL
        /// The environment, for the variables that move an agent's files.
        public var variables: [String: String]
        /// The credvalet command the agents are told to run, as a full path.
        public var command: String
        /// A directory for copies of the files as they were. Made when
        /// the first copy is.
        public var backups: URL
        /// The full path of a program, if it is installed.
        public var locate: @Sendable (String) -> String?
        /// Runs a program, given as its full path and its arguments.
        public var run: @Sendable ([String]) -> CommandResult

        public init(
            home: URL, variables: [String: String], command: String, backups: URL,
            locate: @escaping @Sendable (String) -> String?, run: @escaping @Sendable ([String]) -> CommandResult
        ) {
            self.home = home
            self.variables = variables
            self.command = command
            self.backups = backups
            self.locate = locate
            self.run = run
        }
    }

    /// The things setup does for an agent.
    public enum Part: String, CaseIterable, Sendable {
        case mcp
        case rules
        case pasteGuard

        var title: String {
            switch self {
            case .mcp: return "MCP server"
            case .rules: return "rules"
            case .pasteGuard: return "paste guard"
            }
        }
    }

    /// How one part went for one agent.
    public struct Outcome: Equatable, Sendable {
        public enum Status: Equatable, Sendable {
            /// Done, or in a dry run: would be done.
            case changed
            /// Already as it should be.
            case unchanged
            /// Left for the person to do.
            case manual
            /// Tried, and it did not work.
            case failed
        }

        public var agent: Agent
        public var part: Part
        public var status: Status
        /// What happened, in a few words.
        public var summary: String
        /// More to show under it: a command to run by hand, the lines of
        /// a file that change, what a program said when it failed.
        public var details: [String]

        public var title: String { part.title }
    }

    public struct Report: Sendable {
        public var outcomes: [Outcome] = []
        /// Where the copies of changed files are, if any were made.
        public var backups: URL?

        public var failed: Bool { outcomes.contains { $0.status == .failed } }
        public var changed: Bool { outcomes.contains { $0.status == .changed } }
    }

    private let environment: Environment
    private let locations: AgentLocations

    public init(environment: Environment) {
        self.environment = environment
        locations = AgentLocations(home: environment.home, variables: environment.variables)
    }

    /// The agents that are installed here or have left their directory.
    public func detected() -> [Agent] {
        Agent.allCases.filter { agent in
            var isDirectory: ObjCBool = false
            let exists = FileManager.default.fileExists(atPath: locations.directory(agent).path, isDirectory: &isDirectory)
            return (exists && isDirectory.boolValue) || environment.locate(agent.program) != nil
        }
    }

    /// Sets the agents up, or with `remove` takes out what setup put in.
    /// A dry run reads everything and changes nothing.
    public func apply(agents: [Agent], parts: Set<Part> = Set(Part.allCases), remove: Bool = false, dryRun: Bool = false) -> Report {
        var run = Run(dryRun: dryRun)
        for agent in agents {
            for part in Part.allCases where parts.contains(part) {
                let outcomes: [Outcome]
                switch part {
                case .mcp: outcomes = [server(agent, remove: remove, run: &run)]
                case .rules: outcomes = rules(agent, remove: remove, run: &run)
                case .pasteGuard: outcomes = [pasteGuard(agent, remove: remove, run: &run)]
                }
                run.report.outcomes += outcomes
            }
        }
        return run.report
    }

    /// What one call of `apply` carries along.
    private struct Run {
        var dryRun: Bool
        var report = Report()
        /// Files seen to already, so that a file changed twice is kept as
        /// it was before the first change, and a file made in this run is
        /// not kept at all.
        var copied: Set<String> = []
    }

    // MARK: - The MCP server

    /// What an agent has registered under credvalet's name.
    private enum Registration: Equatable {
        case none
        /// credvalet's server, started with this command.
        case ours(command: String)
        /// Something else that goes by the same name.
        case other
        /// The agent's list could not be read.
        case unknown
    }

    private var serverName: String { Brand.cli }

    private func addArguments(_ agent: Agent) -> [String] {
        switch agent {
        case .claude: return ["mcp", "add", "--scope", "user", serverName, "--", environment.command, "mcp"]
        case .codex: return ["mcp", "add", serverName, "--", environment.command, "mcp"]
        case .gemini: return ["mcp", "add", "--scope", "user", serverName, environment.command, "mcp"]
        // Not run by credvalet: see `server`.
        case .opencode: return ["mcp", "add", serverName, "--global", "--", environment.command, "mcp"]
        }
    }

    private func removeArguments(_ agent: Agent) -> [String] {
        switch agent {
        case .claude, .gemini: return ["mcp", "remove", "--scope", "user", serverName]
        case .codex: return ["mcp", "remove", serverName]
        case .opencode: return ["mcp", "remove", serverName, "--global"]
        }
    }

    private func classify(command: String?, arguments: [String]) -> Registration {
        guard let command, arguments == ["mcp"], (command as NSString).lastPathComponent == Brand.cli else { return .other }
        return .ours(command: command)
    }

    private func registration(_ agent: Agent, program: String) -> Registration {
        func strings(_ value: JSON?) -> [String] {
            value?.array?.compactMap(\.string) ?? []
        }
        switch agent {
        case .codex:
            // Its list is a TOML file. Its own command reads it for us.
            let result = environment.run([program, "mcp", "get", serverName, "--json"])
            guard result.status == 0 else { return .none }
            guard let transport = (try? JSON.parse(result.output))?["transport"] else { return .unknown }
            return classify(command: transport["command"]?.string, arguments: strings(transport["args"]))
        case .claude, .gemini:
            guard let file = locations.serverFile(agent), let data = FileManager.default.contents(atPath: file.path) else { return .none }
            guard let settings = try? JSON.parse(data), settings.members != nil else { return .unknown }
            guard let entry = settings["mcpServers"]?[serverName] else { return .none }
            return classify(command: entry["command"]?.string, arguments: strings(entry["args"]))
        case .opencode:
            return .unknown
        }
    }

    private func server(_ agent: Agent, remove: Bool, run: inout Run) -> Outcome {
        func outcome(_ status: Outcome.Status, _ summary: String, _ details: [String] = []) -> Outcome {
            Outcome(agent: agent, part: .mcp, status: status, summary: summary, details: details)
        }
        let byHand = ShellWords.line([agent.program] + (remove ? removeArguments(agent) : addArguments(agent)))

        if agent == .opencode {
            // Its `mcp add` asks questions in one major version and takes
            // arguments in the next, and credvalet has been run against neither.
            return remove
                ? outcome(.manual, "not removed by \(Brand.cli). If you registered it:", [byHand])
                : outcome(.manual, "not registered by \(Brand.cli). In OpenCode 2, run:", [byHand])
        }
        guard let program = environment.locate(agent.program) else {
            return outcome(.manual, "the `\(agent.program)` command was not found. When it is installed, run:", [byHand])
        }

        let existing = registration(agent, program: program)
        if remove {
            switch existing {
            case .none: return outcome(.unchanged, "was not registered")
            case .other: return outcome(.unchanged, "another server named \"\(serverName)\" is registered, and was left alone")
            case .unknown: return outcome(.manual, "could not tell whether it is registered. To remove it:", [byHand])
            case .ours: break
            }
            if run.dryRun { return outcome(.changed, "would run: \(byHand)") }
            if let failure = keepServerFile(of: agent, before: byHand, run: &run) { return outcome(.failed, failure.summary, failure.details) }
            let result = environment.run([program] + removeArguments(agent))
            return result.status == 0 ? outcome(.changed, "removed") : outcome(.failed, "`\(byHand)` failed", Self.lines(of: result.output))
        }

        switch existing {
        case .ours(let command) where command == environment.command:
            return outcome(.unchanged, "already registered")
        case .other:
            return outcome(
                .manual, "another server named \"\(serverName)\" is registered, and was left alone. To replace it:",
                [ShellWords.line([agent.program] + removeArguments(agent)), byHand])
        case .ours, .none, .unknown:
            break
        }
        if run.dryRun { return outcome(.changed, "would run: \(byHand)") }
        if let failure = keepServerFile(of: agent, before: byHand, run: &run) { return outcome(.failed, failure.summary, failure.details) }
        // Claude Code refuses to add a name it has. The others replace it.
        if agent == .claude, case .ours = existing {
            _ = environment.run([program] + removeArguments(agent))
        }
        let result = environment.run([program] + addArguments(agent))
        return result.status == 0 ? outcome(.changed, "registered") : outcome(.failed, "`\(byHand)` failed", Self.lines(of: result.output))
    }

    /// Keeps the file an agent lists its servers in, before the agent's
    /// own command writes to it. Returns what went wrong, if the file
    /// could not be kept: the command is then not run.
    ///
    /// Only where that file is one credvalet changes as well, as with Gemini
    /// CLI, whose servers and hooks share a settings file. Its command
    /// writes the whole file anew, in its own order and spacing. A copy
    /// taken afterwards, when credvalet adds the hook, would not be the file as
    /// the person had it. A file that only the agent ever writes, such as
    /// the one Claude Code keeps its state in, is the agent's to look
    /// after: it changes all the time, and a copy of it here would be one
    /// more place for whatever it holds.
    private func keepServerFile(of agent: Agent, before command: String, run: inout Run) -> (summary: String, details: [String])? {
        guard let file = locations.serverFile(agent), file == locations.hookFile(agent) else { return nil }
        do {
            try keep(file.resolvingSymlinksInPath(), named: "\(agent.rawValue)-\(file.lastPathComponent)", run: &run)
            return nil
        } catch {
            return ("\(locations.shown(file)) could not be copied before `\(command)` changes it", [error.localizedDescription])
        }
    }

    /// The last few lines a program printed, without its colours and
    /// with nothing left that could drive the terminal they are shown on.
    private static func lines(of output: String) -> [String] {
        let plain = output.replacingOccurrences(of: "\u{1B}\\[[0-9;?]*[A-Za-z]", with: "", options: .regularExpression)
        return plain.split(whereSeparator: \.isNewline).suffix(6).map { Printable.clean(String($0)) }.filter { !$0.isEmpty }
    }

    // MARK: - The rules

    private func rules(_ agent: Agent, remove: Bool, run: inout Run) -> [Outcome] {
        let files = locations.instructionFiles(agent)
        /// The file's markers do not say where the passage is. It is
        /// left as it is, and the person is told what to put right.
        func damaged(_ file: URL, _ problem: Error) -> Outcome {
            let description = (problem as? InstructionBlock.Damaged)?.description
                ?? "could not be read for \(Brand.cli)'s passage, and was left alone."
            return Outcome(agent: agent, part: .rules, status: .manual, summary: "\(locations.shown(file)) \(description)", details: [])
        }
        if remove {
            // From every file it could be in: the one Codex reads may have
            // changed since setup ran.
            var outcomes: [Outcome] = []
            for file in files {
                let outcome = change(file, agent: agent, part: .rules, verbs: .removing, run: &run) { text in
                    guard let text else { return .same }
                    do {
                        guard let result = try InstructionBlock.remove(from: text) else { return .same }
                        return result.contains(where: { !$0.isWhitespace }) ? .write(result) : .delete(orLeave: "")
                    } catch {
                        return .refuse(damaged(file, error))
                    }
                }
                // One line for the file that had nothing in it is enough.
                if outcome.status != .unchanged || file == files[0] { outcomes.append(outcome) }
            }
            if outcomes.count > 1 { outcomes.removeAll { $0.status == .unchanged } }
            return outcomes
        }
        let file = files[0]
        return [
            change(file, agent: agent, part: .rules, verbs: .writing, run: &run) { text in
                do {
                    guard let result = try InstructionBlock.install(AgentRules.block, in: text) else { return .same }
                    return .write(result)
                } catch {
                    return .refuse(damaged(file, error))
                }
            },
        ]
    }

    // MARK: - The paste guard

    /// The command an agent's hook runs.
    private func guardCommand(_ agent: Agent) -> String {
        ShellWords.line([environment.command] + PasteGuard.arguments(for: agent))
    }

    /// Whether a hook command is credvalet's paste guard for this agent,
    /// wherever credvalet was installed when the hook was written.
    private func isGuard(_ command: String, _ agent: Agent) -> Bool {
        let suffix = " " + PasteGuard.arguments(for: agent).joined(separator: " ")
        guard command.hasSuffix(suffix) else { return false }
        let program = command.dropLast(suffix.count).trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
        return (program as NSString).lastPathComponent == Brand.cli
    }

    /// The entry in the agent's list of hooks. Each agent has its own
    /// fields, and its own unit for the time limit.
    private func handler(_ agent: Agent) -> JSON {
        let command = JSON.string(guardCommand(agent))
        switch agent {
        case .gemini:
            return [
                "name": "\(Brand.cli)-paste-guard",
                "type": "command",
                "command": command,
                "description": "Stops a prompt that has a secret in it.",
                "timeout": 10000,
            ]
        case .claude, .codex, .opencode:
            return ["type": "command", "command": command, "timeout": 10]
        }
    }

    private func pasteGuard(_ agent: Agent, remove: Bool, run: inout Run) -> Outcome {
        guard let event = agent.promptEvent, let file = locations.hookFile(agent) else {
            return Outcome(
                agent: agent, part: .pasteGuard, status: .unchanged,
                summary: "not available: \(Brand.cli) has no hook for \(agent.displayName)", details: [])
        }
        let handler = handler(agent)
        let snippet: JSON = ["hooks": .object([JSON.Member(event, [["hooks": [handler]]])])]
        func byHand(_ problem: String) -> Outcome {
            let summary = remove
                ? "\(locations.shown(file)) was left alone: \(problem)."
                : "\(locations.shown(file)) was left alone: \(problem). To add the hook yourself, merge this into it:"
            let details = remove ? [] : snippet.serialized(.pretty(indent: "", unit: "  ")).split(separator: "\n").map(String.init)
            return Outcome(agent: agent, part: .pasteGuard, status: .manual, summary: summary, details: details)
        }

        var outcome = change(file, agent: agent, part: .pasteGuard, verbs: remove ? .removing : .adding, run: &run) { text in
            do {
                if remove {
                    guard let text, let result = try HookSettings.remove(event: event, from: text, isOurs: { isGuard($0, agent) }) else { return .same }
                    return HookSettings.isEmptyObject(result) ? .delete(orLeave: result) : .write(result)
                }
                guard let result = try HookSettings.install(handler, event: event, in: text, isOurs: { isGuard($0, agent) }) else { return .same }
                return .write(result)
            } catch let error as HookSettings.ShapeError {
                return .refuse(byHand(error.description))
            } catch let error as JSONParseError {
                return .refuse(byHand("it is not plain JSON (\(error.message))"))
            } catch {
                return .refuse(byHand("\(error)"))
            }
        }
        if agent == .codex, !remove, outcome.status == .changed {
            // Codex runs a hook only after the person has looked at it.
            outcome.details.append("Codex runs a new hook only once you have reviewed it: open Codex and type /hooks.")
        }
        return outcome
    }

    // MARK: - Changing a file

    private enum Edit {
        case same
        case write(String)
        /// Nothing is left that the file is needed for. If the file is
        /// reached through a link, it is left with this text in it,
        /// because a link that points at nothing is worse than an empty
        /// file.
        case delete(orLeave: String)
        /// The file is not what was expected. Nothing is written.
        case refuse(Outcome)
    }

    /// How to say what was done to a file.
    private struct Verbs {
        var done: String
        var would: String
        var same: String

        static let writing = Verbs(done: "written to", would: "would be written to", same: "already in")
        static let adding = Verbs(done: "added to", would: "would be added to", same: "already in")
        static let removing = Verbs(done: "removed from", would: "would be removed from", same: "not in")
    }

    /// Changes one file through `edit`, which is given the text of the
    /// file, or nil if there is none.
    private func change(_ file: URL, agent: Agent, part: Part, verbs: Verbs, run: inout Run, edit: (String?) -> Edit) -> Outcome {
        let shown = locations.shown(file)
        func outcome(_ status: Outcome.Status, _ summary: String, _ details: [String] = []) -> Outcome {
            Outcome(agent: agent, part: part, status: status, summary: summary, details: details)
        }
        // A settings file is often a link into a repository of dotfiles.
        // The change goes to the file, and the link stays a link.
        let target = file.resolvingSymlinksInPath()
        var current: String?
        if let data = FileManager.default.contents(atPath: target.path) {
            guard let text = String(data: data, encoding: .utf8) else {
                return outcome(.manual, "\(shown) is not text \(Brand.cli) can read, and was left alone")
            }
            current = text
        }

        let isLink = (try? FileManager.default.destinationOfSymbolicLink(atPath: file.path)) != nil
        let result: String?
        switch edit(current) {
        case .same: return outcome(.unchanged, "\(verbs.same) \(shown)")
        case .refuse(let refusal): return refusal
        case .write(let text): result = text
        case .delete(let text): result = isLink ? text : nil
        }
        if run.dryRun {
            return outcome(.changed, "\(verbs.would) \(shown)", Self.difference(from: current ?? "", to: result ?? ""))
        }

        do {
            try keep(target, named: "\(agent.rawValue)-\(file.lastPathComponent)", run: &run)
            if let result {
                try write(result, to: target)
            } else {
                try FileManager.default.removeItem(at: target)
            }
        } catch {
            return outcome(.failed, "\(shown) could not be changed", [error.localizedDescription])
        }
        return outcome(.changed, "\(verbs.done) \(shown)")
    }

    /// Keeps a file as it is now, the first time this run comes to it.
    ///
    /// A file that is not there has nothing to keep. It is remembered all
    /// the same: whatever a later step finds in its place was made in this
    /// run, and is not what the person had.
    private func keep(_ file: URL, named name: String, run: inout Run) throws {
        guard !run.copied.contains(file.path) else { return }
        if FileManager.default.fileExists(atPath: file.path) {
            try copy(file, named: name)
            run.report.backups = environment.backups
        }
        run.copied.insert(file.path)
    }

    private func copy(_ file: URL, named name: String) throws {
        let manager = FileManager.default
        try manager.createDirectory(at: environment.backups, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let destination = environment.backups.appendingPathComponent(name)
        if manager.fileExists(atPath: destination.path) { try manager.removeItem(at: destination) }
        try manager.copyItem(at: file, to: destination)
        // A settings file can hold tokens of its own.
        try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
    }

    /// Writes a file so that at every moment it is either the old one or
    /// the new one, and keeps the permissions it had.
    private func write(_ text: String, to file: URL) throws {
        let manager = FileManager.default
        let directory = file.deletingLastPathComponent()
        try manager.createDirectory(at: directory, withIntermediateDirectories: true)
        let mode = (try? manager.attributesOfItem(atPath: file.path))?[.posixPermissions] as? NSNumber
        let temporary = directory.appendingPathComponent(".\(file.lastPathComponent).\(Brand.cli)-\(UUID().uuidString.prefix(8))")
        guard manager.createFile(atPath: temporary.path, contents: Data(text.utf8), attributes: [.posixPermissions: mode ?? 0o600]) else {
            throw CocoaError(.fileWriteUnknown, userInfo: [NSFilePathErrorKey: file.path])
        }
        guard rename(temporary.path, file.path) == 0 else {
            let code = errno
            try? manager.removeItem(at: temporary)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(code), userInfo: [NSFilePathErrorKey: file.path])
        }
    }

    /// What a change does to a text, for a person to read before it is
    /// made: `-` for what goes, `+` for what comes. The change is in one
    /// place.
    ///
    /// Only what the change itself takes out or puts in is shown. These
    /// are a person's own files, and a line that is there already can
    /// hold a token: the `env` block of an agent's settings, written on
    /// one line with everything else. So where part of a line changes,
    /// the rest of that line is shown as `…` and never as what it says.
    static func difference(from old: String, to new: String) -> [String] {
        // Not `split`: it would not break a file written on Windows into lines.
        let before = old.components(separatedBy: "\n")
        let after = new.components(separatedBy: "\n")
        var prefix = 0
        while prefix < before.count, prefix < after.count, before[prefix] == after[prefix] { prefix += 1 }
        var suffix = 0
        while suffix < before.count - prefix, suffix < after.count - prefix,
              before[before.count - 1 - suffix] == after[after.count - 1 - suffix] {
            suffix += 1
        }
        var gone = Array(before[prefix..<(before.count - suffix)])
        var come = Array(after[prefix..<(after.count - suffix)])
        if !gone.isEmpty, !come.isEmpty {
            // Lines that stay, with something put into them or taken out.
            (gone, come) = parts(of: gone.joined(separator: "\n"), thatAreNotIn: come.joined(separator: "\n"))
        }
        // What goes was in the file before, whoever wrote it there.
        if !gone.isEmpty { gone = masked(gone.joined(separator: "\n")).components(separatedBy: "\n") }
        return (gone.map { "- " + $0 } + come.map { "+ " + $0 }).map {
            Printable.clean($0.replacingOccurrences(of: "\t", with: "    ").replacingOccurrences(of: "\r", with: ""))
        }
    }

    /// Of two texts that differ in one place: what only the first has and
    /// what only the second has, as lines. Where such a part begins or
    /// ends in the middle of a line, `…` stands for the rest of the line.
    private static func parts(of old: String, thatAreNotIn new: String) -> (gone: [String], come: [String]) {
        let was = Array(old.unicodeScalars)
        let now = Array(new.unicodeScalars)
        var head = 0
        while head < was.count, head < now.count, was[head] == now[head] { head += 1 }
        var tail = 0
        while tail < was.count - head, tail < now.count - head, was[was.count - 1 - tail] == now[now.count - 1 - tail] { tail += 1 }

        // One value in place of another: `/old/bin/tool` for
        // `/new/tool` reads better whole than as the letters in which the
        // two differ. Only then. Where something is put in and nothing
        // goes, not a letter of what stands next to it is shown.
        let goes = was.count - head - tail > 0
        let comes = now.count - head - tail > 0
        if goes, comes {
            func isPartOfAWord(_ scalar: Unicode.Scalar) -> Bool {
                scalar.properties.isAlphabetic || ("0"..."9").contains(scalar) || "/._-~".unicodeScalars.contains(scalar)
            }
            while head > 0, isPartOfAWord(was[head - 1]) { head -= 1 }
            while tail > 0, isPartOfAWord(was[was.count - tail]) { tail -= 1 }
        }
        // White space is no content. The indentation before a part and
        // the return after it are shown with it.
        var start = head
        while start > 0, was[start - 1] == " " || was[start - 1] == "\t" { start -= 1 }
        if start == 0 || was[start - 1] == "\n" { head = start }
        var end = was.count - tail
        while end < was.count, was[end] == " " || was[end] == "\t" || was[end] == "\r" { end += 1 }
        if end == was.count || was[end] == "\n" { tail = was.count - end }

        let lead = head > 0 && was[head - 1] != "\n" ? "…" : ""
        let trail = tail > 0 && was[was.count - tail] != "\n" ? "…" : ""
        func lines(_ part: ArraySlice<Unicode.Scalar>) -> [String] {
            guard !part.isEmpty else { return [] }
            var text = String.UnicodeScalarView()
            text.append(contentsOf: part)
            var lines = String(text).components(separatedBy: "\n")
            lines[0] = lead + lines[0]
            lines[lines.count - 1] += trail
            return lines
        }
        return (goes ? lines(was[head..<(was.count - tail)]) : [], comes ? lines(now[head..<(now.count - tail)]) : [])
    }

    /// A text that was in a person's file, with `…` in place of what
    /// could be a secret: whatever the detector for pasted secrets
    /// reports, and the longer values of an `env` object, which is where
    /// settings files keep tokens.
    ///
    /// What setup takes out is what it once put in, and that holds no
    /// secret. This is for the case that somebody has added to it since.
    static func masked(_ text: String) -> String {
        var bytes = Array(withoutEnvironmentValues(text).utf8)
        let hidden = Array("…".utf8)
        for finding in SecretDetector.scan(String(decoding: bytes, as: UTF8.self), limit: 200).reversed()
        where finding.range.lowerBound >= 0 && finding.range.upperBound <= bytes.count {
            bytes.replaceSubrange(finding.range, with: hidden)
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// The longest value of an `env` object that is still shown.
    private static let shownValueLength = 12

    private static func withoutEnvironmentValues(_ text: String) -> String {
        let bytes = Array(text.utf8)
        let quote = UInt8(ascii: "\""), colon = UInt8(ascii: ":")
        let name = Array("\"env\"".utf8)
        func isSpace(_ byte: UInt8) -> Bool { byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D }
        func skippingSpace(from index: Int) -> Int {
            var index = index
            while index < bytes.count, isSpace(bytes[index]) { index += 1 }
            return index
        }

        var result: [UInt8] = []
        /// How deep inside an `env` object. Zero: not in one.
        var depth = 0
        var index = 0
        while index < bytes.count {
            let byte = bytes[index]
            guard byte == quote else {
                if depth > 0 {
                    if byte == UInt8(ascii: "{") || byte == UInt8(ascii: "[") { depth += 1 }
                    if byte == UInt8(ascii: "}") || byte == UInt8(ascii: "]") { depth -= 1 }
                }
                result.append(byte)
                index += 1
                continue
            }
            // A string, to the quote that closes it or to the end.
            var close = index + 1
            while close < bytes.count, bytes[close] != quote { close += bytes[close] == UInt8(ascii: "\\") ? 2 : 1 }
            close = min(close, bytes.count)
            let after = skippingSpace(from: close + 1)
            let isName = after < bytes.count && bytes[after] == colon
            let whole = bytes[index..<min(close + 1, bytes.count)]
            if depth > 0, !isName, close - index - 1 > shownValueLength {
                result += [quote] + Array("…".utf8) + [quote]
            } else {
                result += whole
            }
            if depth == 0, isName, Array(whole) == name {
                let open = skippingSpace(from: after + 1)
                if open < bytes.count, bytes[open] == UInt8(ascii: "{") {
                    result += bytes[(close + 1)...open]
                    depth = 1
                    index = open + 1
                    continue
                }
            }
            index = close + 1
        }
        return String(decoding: result, as: UTF8.self)
    }
}
