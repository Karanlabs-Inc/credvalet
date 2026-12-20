import XCTest
import CredValetCore
@testable import CredValetMCP

// `credvalet setup` against a home directory made for the test. The agents'
// own commands are played by `Machine`, which keeps their lists of MCP
// servers the way the real ones were seen to: Claude Code in a JSON file
// beside its directory, Gemini CLI in its settings file, Codex behind its
// own command.

/// A machine with a home directory and some agents installed.
private final class Machine: @unchecked Sendable {
    let home: URL
    let backups: URL
    private let lock = NSLock()
    private var programs: Set<String> = ["claude", "codex", "gemini"]
    private var ran: [[String]] = []
    private var codexServer: (command: String, arguments: [String])?
    private var broken: Set<String> = []

    init() throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("credvalet-setup-\(UUID().uuidString.prefix(8))")
        home = base.appendingPathComponent("home", isDirectory: true)
        backups = base.appendingPathComponent("credvalet/backups/stamp", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
    }

    deinit {
        try? FileManager.default.removeItem(at: home.deletingLastPathComponent())
    }

    /// Every command run so far, by the program's name: `["claude", "mcp", "add", …]`.
    var commands: [[String]] {
        lock.lock()
        defer { lock.unlock() }
        return ran
    }

    /// The commands that change something, as lines.
    var changes: [String] {
        commands.filter { !$0.contains("get") }.map { $0.joined(separator: " ") }
    }

    func forget() {
        lock.lock()
        ran = []
        lock.unlock()
    }

    func install(_ names: Set<String>) {
        lock.lock()
        programs = names
        lock.unlock()
    }

    /// Makes every command of this program fail from now on.
    func breakProgram(_ name: String) {
        lock.lock()
        broken.insert(name)
        lock.unlock()
    }

    func setup(command: String = "/opt/credvalet/bin/credvalet", variables: [String: String] = [:]) -> AgentSetup {
        AgentSetup(environment: AgentSetup.Environment(
            home: home, variables: variables, command: command, backups: backups,
            locate: { [self] name in
                lock.lock()
                defer { lock.unlock() }
                return programs.contains(name) ? "/fake/bin/\(name)" : nil
            },
            run: { [self] in run($0) }))
    }

    // MARK: Files

    func file(_ path: String) -> URL {
        home.appendingPathComponent(path)
    }

    func write(_ text: String, to path: String, mode: Int? = nil) throws {
        let url = file(path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
        if let mode { try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path) }
    }

    func read(_ path: String) -> String? {
        guard let data = FileManager.default.contents(atPath: file(path).path) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    func exists(_ path: String) -> Bool {
        FileManager.default.fileExists(atPath: file(path).path)
    }

    func mode(_ url: URL) -> Int? {
        ((try? FileManager.default.attributesOfItem(atPath: url.path))?[.posixPermissions] as? NSNumber)?.intValue
    }

    /// Every file under the home directory with its text.
    func snapshot() -> [String: String] {
        var result: [String: String] = [:]
        let prefix = home.resolvingSymlinksInPath().path + "/"
        let enumerator = FileManager.default.enumerator(at: home, includingPropertiesForKeys: [.isRegularFileKey])
        while let url = enumerator?.nextObject() as? URL {
            guard (try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true else { continue }
            let path = url.resolvingSymlinksInPath().path
            result[String(path.dropFirst(prefix.count))] = String(decoding: FileManager.default.contents(atPath: url.path) ?? Data(), as: UTF8.self)
        }
        return result
    }

    // MARK: The agents' own commands

    private func servers(in path: String) -> (all: [String: Any], servers: [String: Any]) {
        let data = FileManager.default.contents(atPath: file(path).path) ?? Data("{}".utf8)
        let all = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        return (all, all["mcpServers"] as? [String: Any] ?? [:])
    }

    private func save(_ all: [String: Any], servers: [String: Any], to path: String) {
        var all = all
        all["mcpServers"] = servers
        let data = try! JSONSerialization.data(withJSONObject: all, options: [.prettyPrinted, .sortedKeys])
        try! FileManager.default.createDirectory(at: file(path).deletingLastPathComponent(), withIntermediateDirectories: true)
        try! data.write(to: file(path))
    }

    private func run(_ arguments: [String]) -> AgentSetup.CommandResult {
        let program = (arguments[0] as NSString).lastPathComponent
        let rest = Array(arguments.dropFirst())
        lock.lock()
        ran.append([program] + rest)
        let isBroken = broken.contains(program)
        lock.unlock()
        if isBroken {
            return AgentSetup.CommandResult(status: 52, output: "\u{1B}[31mError in settings.json: Expected double-quoted property name\u{1B}[0m\nPlease fix the configuration file(s) and try again.\n")
        }

        switch program {
        case "claude":
            var (all, servers) = servers(in: ".claude.json")
            if rest.starts(with: ["mcp", "add", "--scope", "user"]), rest.count == 8, rest[5] == "--" {
                guard servers[rest[4]] == nil else {
                    return AgentSetup.CommandResult(status: 1, output: "MCP server \(rest[4]) already exists in user config\n")
                }
                servers[rest[4]] = ["type": "stdio", "command": rest[6], "args": [rest[7]], "env": [String: String]()] as [String: Any]
                save(all, servers: servers, to: ".claude.json")
                return AgentSetup.CommandResult(status: 0, output: "Added stdio MCP server \(rest[4])\n")
            }
            if rest.starts(with: ["mcp", "remove", "--scope", "user"]), rest.count == 5 {
                guard servers.removeValue(forKey: rest[4]) != nil else {
                    return AgentSetup.CommandResult(status: 1, output: "No MCP server named \"\(rest[4])\" in user scope\n")
                }
                all["mcpServers"] = servers
                save(all, servers: servers, to: ".claude.json")
                return AgentSetup.CommandResult(status: 0, output: "Removed MCP server \(rest[4]) from user config\n")
            }
        case "gemini":
            var (all, servers) = servers(in: ".gemini/settings.json")
            if rest.starts(with: ["mcp", "add", "--scope", "user"]), rest.count == 7 {
                servers[rest[4]] = ["command": rest[5], "args": [rest[6]]] as [String: Any]
                save(all, servers: servers, to: ".gemini/settings.json")
                return AgentSetup.CommandResult(status: 0, output: "MCP server \"\(rest[4])\" added to user settings. (stdio)\n")
            }
            if rest.starts(with: ["mcp", "remove", "--scope", "user"]), rest.count == 5 {
                servers.removeValue(forKey: rest[4])
                all["mcpServers"] = servers
                save(all, servers: servers, to: ".gemini/settings.json")
                return AgentSetup.CommandResult(status: 0, output: "Server \"\(rest[4])\" removed from user settings.\n")
            }
        case "codex":
            lock.lock()
            defer { lock.unlock() }
            if rest == ["mcp", "get", "credvalet", "--json"] {
                guard let server = codexServer else {
                    return AgentSetup.CommandResult(status: 1, output: "Error: No MCP server named 'credvalet' found.\n")
                }
                let reply: JSON = ["name": "credvalet", "enabled": true, "transport": [
                    "type": "stdio", "command": .string(server.command), "args": .array(server.arguments.map(JSON.string)), "env": nil,
                ]]
                return AgentSetup.CommandResult(status: 0, output: reply.serialized(.pretty(indent: "", unit: "  ")) + "\n")
            }
            if rest.starts(with: ["mcp", "add", "credvalet", "--"]), rest.count == 6 {
                codexServer = (rest[4], [rest[5]])
                return AgentSetup.CommandResult(status: 0, output: "Added global MCP server 'credvalet'.\n")
            }
            if rest == ["mcp", "remove", "credvalet"] {
                codexServer = nil
                return AgentSetup.CommandResult(status: 0, output: "Removed global MCP server 'credvalet'.\n")
            }
        default:
            break
        }
        return AgentSetup.CommandResult(status: 2, output: "unexpected arguments: \(rest.joined(separator: " "))\n")
    }

    /// Registers something under a name, as if the person had done it.
    func registerWithCodex(command: String, arguments: [String]) {
        lock.lock()
        codexServer = (command, arguments)
        lock.unlock()
    }

    var codexCommand: String? {
        lock.lock()
        defer { lock.unlock() }
        return codexServer?.command
    }
}

final class SetupTests: XCTestCase {
    private var machine: Machine!

    override func setUpWithError() throws {
        machine = try Machine()
    }

    override func tearDown() {
        machine = nil
    }

    private let agents: [Agent] = [.claude, .codex, .gemini]

    private func statuses(_ report: AgentSetup.Report) -> [String] {
        report.outcomes.map { "\($0.agent.rawValue) \($0.part.rawValue) \($0.status)" }
    }

    private func outcome(_ report: AgentSetup.Report, _ agent: Agent, _ part: AgentSetup.Part) throws -> AgentSetup.Outcome {
        try XCTUnwrap(report.outcomes.first { $0.agent == agent && $0.part == part })
    }

    private func hookCommands(_ path: String, _ event: String) throws -> [String] {
        let settings = try JSON.parse(try XCTUnwrap(machine.read(path)))
        let groups = settings["hooks"]?[event]?.array ?? []
        return groups.flatMap { $0["hooks"]?.array ?? [] }.compactMap { $0["command"]?.string }
    }

    // MARK: - Finding agents

    func testItFindsTheAgentsThatAreThere() throws {
        machine.install([])
        XCTAssertEqual(machine.setup().detected(), [])

        // A directory an agent left behind is enough.
        try machine.write("", to: ".codex/config.toml")
        XCTAssertEqual(machine.setup().detected(), [.codex])
        // So is the program.
        machine.install(["gemini"])
        XCTAssertEqual(machine.setup().detected(), [.codex, .gemini])

        // A directory that was moved is found where it was moved to.
        let moved = machine.file("elsewhere/claude")
        try FileManager.default.createDirectory(at: moved, withIntermediateDirectories: true)
        XCTAssertEqual(machine.setup(variables: ["CLAUDE_CONFIG_DIR": moved.path]).detected(), [.claude, .codex, .gemini])
        try FileManager.default.createDirectory(at: machine.file("xdg/opencode"), withIntermediateDirectories: true)
        XCTAssertEqual(machine.setup(variables: ["XDG_CONFIG_HOME": machine.file("xdg").path]).detected(), [.codex, .gemini, .opencode])
    }

    func testWhereEachAgentKeepsItsFiles() throws {
        let home = URL(fileURLWithPath: "/Users/someone", isDirectory: true)
        let usual = AgentLocations(home: home, variables: [:])
        XCTAssertEqual(usual.instructionFiles(.claude).map(\.path), ["/Users/someone/.claude/CLAUDE.md"])
        XCTAssertEqual(usual.instructionFiles(.codex).first?.path, "/Users/someone/.codex/AGENTS.md")
        XCTAssertEqual(usual.instructionFiles(.gemini).map(\.path), ["/Users/someone/.gemini/GEMINI.md"])
        XCTAssertEqual(usual.instructionFiles(.opencode).map(\.path), ["/Users/someone/.config/opencode/AGENTS.md"])
        XCTAssertEqual(usual.hookFile(.claude)?.path, "/Users/someone/.claude/settings.json")
        XCTAssertEqual(usual.hookFile(.codex)?.path, "/Users/someone/.codex/hooks.json")
        XCTAssertEqual(usual.hookFile(.gemini)?.path, "/Users/someone/.gemini/settings.json")
        XCTAssertNil(usual.hookFile(.opencode))
        // Claude Code keeps its list of servers beside its directory.
        XCTAssertEqual(usual.serverFile(.claude)?.path, "/Users/someone/.claude.json")
        XCTAssertEqual(usual.shown(home.appendingPathComponent(".claude/CLAUDE.md")), "~/.claude/CLAUDE.md")
        XCTAssertEqual(usual.shown(URL(fileURLWithPath: "/Users/someone-else/x")), "/Users/someone-else/x")

        let moved = AgentLocations(home: home, variables: [
            "CLAUDE_CONFIG_DIR": "/work/claude", "CODEX_HOME": "/work/codex", "XDG_CONFIG_HOME": "/work/config",
        ])
        XCTAssertEqual(moved.instructionFiles(.claude).map(\.path), ["/work/claude/CLAUDE.md"])
        XCTAssertEqual(moved.hookFile(.claude)?.path, "/work/claude/settings.json")
        // …and inside it once the directory has been moved.
        XCTAssertEqual(moved.serverFile(.claude)?.path, "/work/claude/.claude.json")
        XCTAssertEqual(moved.hookFile(.codex)?.path, "/work/codex/hooks.json")
        XCTAssertEqual(moved.instructionFiles(.opencode).map(\.path), ["/work/config/opencode/AGENTS.md"])
        XCTAssertEqual(AgentLocations(home: home, variables: ["CODEX_HOME": ""]).hookFile(.codex)?.path, "/Users/someone/.codex/hooks.json")
    }

    // MARK: - Setting up

    func testSetupDoesItsThreeThingsForEachAgent() throws {
        let report = machine.setup().apply(agents: agents)
        XCTAssertEqual(statuses(report), [
            "claude mcp changed", "claude rules changed", "claude pasteGuard changed",
            "codex mcp changed", "codex rules changed", "codex pasteGuard changed",
            "gemini mcp changed", "gemini rules changed", "gemini pasteGuard changed",
        ])
        XCTAssertFalse(report.failed)
        XCTAssertTrue(report.changed)

        // The servers were registered by the agents' own commands.
        XCTAssertEqual(machine.changes, [
            "claude mcp add --scope user credvalet -- /opt/credvalet/bin/credvalet mcp",
            "codex mcp add credvalet -- /opt/credvalet/bin/credvalet mcp",
            "gemini mcp add --scope user credvalet /opt/credvalet/bin/credvalet mcp",
        ])
        XCTAssertEqual(try outcome(report, .claude, .mcp).summary, "registered")

        // The rules are the whole of a file that was not there before.
        let block = AgentRules.block + "\n"
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), block)
        XCTAssertEqual(machine.read(".codex/AGENTS.md"), block)
        XCTAssertEqual(machine.read(".gemini/GEMINI.md"), block)
        XCTAssertEqual(try outcome(report, .claude, .rules).summary, "written to ~/.claude/CLAUDE.md")

        // Each agent's hook runs the guard in that agent's words.
        XCTAssertEqual(try hookCommands(".claude/settings.json", "UserPromptSubmit"), ["/opt/credvalet/bin/credvalet hook paste-guard --agent claude"])
        XCTAssertEqual(try hookCommands(".codex/hooks.json", "UserPromptSubmit"), ["/opt/credvalet/bin/credvalet hook paste-guard --agent codex"])
        XCTAssertEqual(try hookCommands(".gemini/settings.json", "BeforeAgent"), ["/opt/credvalet/bin/credvalet hook paste-guard --agent gemini"])
        XCTAssertEqual(try outcome(report, .claude, .pasteGuard).summary, "added to ~/.claude/settings.json")
        XCTAssertEqual(try outcome(report, .claude, .pasteGuard).details, [])
        // Codex will not run it until the person has looked at it.
        XCTAssertEqual(try outcome(report, .codex, .pasteGuard).details, ["Codex runs a new hook only once you have reviewed it: open Codex and type /hooks."])

        // Time limits are in each agent's own unit.
        let claude = try JSON.parse(try XCTUnwrap(machine.read(".claude/settings.json")))
        XCTAssertEqual(claude["hooks"]?["UserPromptSubmit"]?.array?.first?["hooks"]?.array?.first, [
            "type": "command", "command": "/opt/credvalet/bin/credvalet hook paste-guard --agent claude", "timeout": 10,
        ])
        let gemini = try JSON.parse(try XCTUnwrap(machine.read(".gemini/settings.json")))
        XCTAssertEqual(gemini["hooks"]?["BeforeAgent"]?.array?.first?["hooks"]?.array?.first, [
            "name": "credvalet-paste-guard", "type": "command", "command": "/opt/credvalet/bin/credvalet hook paste-guard --agent gemini",
            "description": "Stops a prompt that has a secret in it.", "timeout": 10000,
        ])
        // Gemini's own command wrote its server into the same file, and it is still there.
        XCTAssertEqual(gemini["mcpServers"]?["credvalet"]?["command"], "/opt/credvalet/bin/credvalet")

        // Only a file that was there before is copied, and none was. The
        // settings file Gemini's command had just made is not one.
        XCTAssertNil(report.backups)
        XCTAssertFalse(FileManager.default.fileExists(atPath: machine.backups.path))
    }

    /// Gemini CLI keeps its servers and its hooks in one file, and its own
    /// command writes that file anew before credvalet adds the hook to it.
    func testAFileAnAgentRewritesIsKeptAsItWasBeforeThat() throws {
        let mine = "{\n\t// my own notes\n\t\"ui\": {\"theme\": \"GitHub\"},   \"mcpServers\": {\"other\": {\"command\": \"/usr/bin/true\"}}\n}\n"
        try machine.write(mine, to: ".gemini/settings.json")

        let report = machine.setup().apply(agents: [.gemini], parts: [.mcp])
        XCTAssertEqual(try outcome(report, .gemini, .mcp).summary, "registered")
        // The agent's command changed more than one place.
        XCTAssertNotEqual(machine.read(".gemini/settings.json"), mine)
        XCTAssertEqual(report.backups, machine.backups)
        XCTAssertEqual(try String(contentsOf: machine.backups.appendingPathComponent("gemini-settings.json"), encoding: .utf8), mine)
    }

    func testAFileChangedTwiceIsKeptAsItWasBeforeTheFirstChange() throws {
        let mine = "{\n  \"ui\": {\"theme\": \"GitHub\"}\n}\n"
        try machine.write(mine, to: ".gemini/settings.json")

        // The server by Gemini's command, then the hook by credvalet.
        let report = machine.setup().apply(agents: [.gemini])
        XCTAssertEqual(try outcome(report, .gemini, .mcp).summary, "registered")
        XCTAssertEqual(try outcome(report, .gemini, .pasteGuard).summary, "added to ~/.gemini/settings.json")
        XCTAssertEqual(try String(contentsOf: machine.backups.appendingPathComponent("gemini-settings.json"), encoding: .utf8), mine)

        // And on the way out: the copy is the file with both in it.
        let installed = try XCTUnwrap(machine.read(".gemini/settings.json"))
        try FileManager.default.removeItem(at: machine.backups)
        let removed = machine.setup().apply(agents: [.gemini], remove: true)
        XCTAssertEqual(try outcome(removed, .gemini, .mcp).summary, "removed")
        XCTAssertEqual(try String(contentsOf: machine.backups.appendingPathComponent("gemini-settings.json"), encoding: .utf8), installed)
    }

    func testAnAgentsCommandIsNotRunWhenItsFileCannotBeKept() throws {
        try machine.write("{}\n", to: ".gemini/settings.json")
        // Something that is not a folder stands where the folders of copies go.
        let parent = machine.backups.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data().write(to: parent)

        let report = machine.setup().apply(agents: [.gemini], parts: [.mcp])
        let outcome = try outcome(report, .gemini, .mcp)
        XCTAssertEqual(outcome.status, .failed)
        XCTAssertTrue(outcome.summary.hasPrefix("~/.gemini/settings.json could not be copied before `gemini mcp add"), outcome.summary)
        XCTAssertEqual(machine.changes, [], "the command would have changed a file that was not kept")
        XCTAssertEqual(machine.read(".gemini/settings.json"), "{}\n")
    }

    func testCopiesOfOneRunAreNeverWrittenOverByAnother() throws {
        // Every run of this machine is given the same folder name, as two
        // runs in one second are.
        let mine = "{\n  \"ui\": {\"theme\": \"GitHub\"}\n}\n"
        try machine.write(mine, to: ".gemini/settings.json")
        func copy(in folder: URL) -> String? {
            try? String(contentsOf: folder.appendingPathComponent("gemini-settings.json"), encoding: .utf8)
        }
        func folder(_ number: Int) -> URL {
            machine.backups.deletingLastPathComponent().appendingPathComponent("stamp-\(number)", isDirectory: true)
        }

        let first = machine.setup().apply(agents: [.gemini], parts: [.pasteGuard])
        XCTAssertEqual(first.backups?.path, machine.backups.path)
        XCTAssertEqual(copy(in: machine.backups), mine)
        let installed = try XCTUnwrap(machine.read(".gemini/settings.json"))
        XCTAssertNotEqual(installed, mine)

        // The second run kept its copy in the same folder, under the same
        // name: the file as the person had it was gone.
        let second = machine.setup().apply(agents: [.gemini], parts: [.pasteGuard], remove: true)
        XCTAssertEqual(second.backups?.path, folder(2).path)
        XCTAssertEqual(copy(in: machine.backups), mine)
        XCTAssertEqual(copy(in: folder(2)), installed)
        XCTAssertEqual(machine.read(".gemini/settings.json"), mine)

        // Whatever stands where the next folder would go is left as it is:
        // a file, and a link to a folder somewhere else.
        try Data("not a folder".utf8).write(to: folder(3))
        let elsewhere = machine.file("elsewhere")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: folder(4), withDestinationURL: elsewhere)
        let third = machine.setup().apply(agents: [.gemini], parts: [.pasteGuard])
        XCTAssertEqual(try outcome(third, .gemini, .pasteGuard).status, .changed)
        XCTAssertEqual(third.backups?.path, folder(5).path)
        XCTAssertEqual(copy(in: folder(5)), mine)
        XCTAssertEqual(try String(contentsOf: folder(3), encoding: .utf8), "not a folder")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: elsewhere.path), [])
        XCTAssertEqual(copy(in: machine.backups), mine)
        XCTAssertEqual(copy(in: folder(2)), installed)

        // Each folder is the person's alone, and so is each copy.
        for folder in [machine.backups, folder(2), folder(5)] {
            XCTAssertEqual(machine.mode(folder), 0o700, folder.path)
            XCTAssertEqual(machine.mode(folder.appendingPathComponent("gemini-settings.json")), 0o600, folder.path)
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), ["gemini-settings.json"])
        }
    }

    func testASecondRunChangesNothing() throws {
        _ = machine.setup().apply(agents: agents)
        let before = machine.snapshot()
        // Nothing was there before the first run, so it kept nothing.
        XCTAssertFalse(FileManager.default.fileExists(atPath: machine.backups.path))
        machine.forget()

        let report = machine.setup().apply(agents: agents)
        XCTAssertEqual(Set(report.outcomes.map(\.status)), [.unchanged])
        XCTAssertFalse(report.changed)
        XCTAssertEqual(try outcome(report, .claude, .mcp).summary, "already registered")
        XCTAssertEqual(try outcome(report, .codex, .rules).summary, "already in ~/.codex/AGENTS.md")
        XCTAssertEqual(try outcome(report, .gemini, .pasteGuard).summary, "already in ~/.gemini/settings.json")
        XCTAssertEqual(machine.changes, [], "nothing should have been run but a question to Codex")
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertNil(report.backups)
        XCTAssertFalse(FileManager.default.fileExists(atPath: machine.backups.path))
    }

    func testOnlyThePartsAskedFor() throws {
        let report = machine.setup().apply(agents: [.claude], parts: [.rules])
        XCTAssertEqual(statuses(report), ["claude rules changed"])
        XCTAssertEqual(machine.commands, [])
        XCTAssertFalse(machine.exists(".claude/settings.json"))
        XCTAssertTrue(machine.exists(".claude/CLAUDE.md"))
    }

    // MARK: - Files that were there already

    /// Files as a person has them: their own words, their own settings,
    /// their own indentation.
    private func fill() throws -> [String: String] {
        try machine.write("# My rules\n\nAlways answer in Turkish.\n", to: ".claude/CLAUDE.md")
        try machine.write("""
            {
                "model": "opus",
                "permissions": { "allow": ["Bash(ls:*)"] },
                "hooks": {
                    "Stop": [
                        { "hooks": [{ "type": "command", "command": "afplay /System/Library/Sounds/Glass.aiff" }] }
                    ]
                }
            }

            """, to: ".claude/settings.json")
        try machine.write("Prefer small commits.", to: ".codex/AGENTS.md")
        try machine.write(#"{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"~/bin/log.sh"}]}]}}"#, to: ".codex/hooks.json")
        try machine.write("\n", to: ".gemini/GEMINI.md")
        try machine.write("{\n\t\"ui\": {\n\t\t\"theme\": \"GitHub\"\n\t}\n}\n", to: ".gemini/settings.json")
        return machine.snapshot()
    }

    func testRemovingPutsEveryFileBackAsItWas() throws {
        let original = try fill()
        let setup = machine.setup()
        let parts: Set<AgentSetup.Part> = [.rules, .pasteGuard]

        let installed = setup.apply(agents: agents, parts: parts)
        XCTAssertEqual(Set(installed.outcomes.map(\.status)), [.changed])
        let after = machine.snapshot()
        XCTAssertEqual(Set(after.keys), Set(original.keys), "no file should have been made: each one was there")
        for (path, text) in original { XCTAssertNotEqual(after[path], text, path) }

        // The person's own words stand, with the rules after them.
        XCTAssertEqual(after[".claude/CLAUDE.md"], "# My rules\n\nAlways answer in Turkish.\n\n" + AgentRules.block + "\n")
        XCTAssertEqual(after[".codex/AGENTS.md"], "Prefer small commits.\n\n" + AgentRules.block + "\n")
        XCTAssertEqual(after[".gemini/GEMINI.md"], AgentRules.block + "\n")
        // Their hooks stand, with ours beside them.
        XCTAssertEqual(try hookCommands(".claude/settings.json", "Stop"), ["afplay /System/Library/Sounds/Glass.aiff"])
        XCTAssertEqual(try hookCommands(".codex/hooks.json", "UserPromptSubmit"), ["~/bin/log.sh", "/opt/credvalet/bin/credvalet hook paste-guard --agent codex"])
        XCTAssertTrue(try XCTUnwrap(after[".claude/settings.json"]).hasPrefix("{\n    \"model\": \"opus\",\n    \"permissions\": { \"allow\": [\"Bash(ls:*)\"] },\n"))
        XCTAssertTrue(try XCTUnwrap(after[".gemini/settings.json"]).hasPrefix("{\n\t\"ui\": {\n\t\t\"theme\": \"GitHub\"\n\t},\n\t\"hooks\": {\n\t\t\"BeforeAgent\": [\n"))

        // Every file was copied before it was touched.
        let copies = try FileManager.default.contentsOfDirectory(atPath: machine.backups.path).sorted()
        XCTAssertEqual(copies, [
            "claude-CLAUDE.md", "claude-settings.json", "codex-AGENTS.md", "codex-hooks.json", "gemini-GEMINI.md", "gemini-settings.json",
        ])
        XCTAssertEqual(try String(contentsOf: machine.backups.appendingPathComponent("claude-settings.json"), encoding: .utf8), original[".claude/settings.json"])
        XCTAssertEqual(machine.mode(machine.backups), 0o700)
        XCTAssertEqual(machine.mode(machine.backups.appendingPathComponent("claude-settings.json")), 0o600)

        let removed = setup.apply(agents: agents, parts: parts, remove: true)
        XCTAssertEqual(Set(removed.outcomes.map(\.status)), [.changed])
        XCTAssertEqual(try outcome(removed, .claude, .rules).summary, "removed from ~/.claude/CLAUDE.md")
        var restored = machine.snapshot()
        // A file that did not end with a line break has one now. That is
        // the one byte setup does not take back.
        XCTAssertEqual(restored[".codex/AGENTS.md"], "Prefer small commits.\n")
        restored[".codex/AGENTS.md"] = original[".codex/AGENTS.md"]
        // A file that held nothing but the rules is gone, as it held nothing before.
        XCTAssertNil(restored[".gemini/GEMINI.md"])
        restored[".gemini/GEMINI.md"] = original[".gemini/GEMINI.md"]
        XCTAssertEqual(restored, original)

        let again = setup.apply(agents: agents, parts: parts, remove: true)
        XCTAssertEqual(Set(again.outcomes.map(\.status)), [.unchanged])
        XCTAssertEqual(try outcome(again, .claude, .rules).summary, "not in ~/.claude/CLAUDE.md")
        XCTAssertEqual(try outcome(again, .claude, .pasteGuard).summary, "not in ~/.claude/settings.json")
    }

    func testWhatSetupMadeIsGoneWhenItIsRemoved() throws {
        let setup = machine.setup()
        _ = setup.apply(agents: agents)
        XCTAssertEqual(machine.codexCommand, "/opt/credvalet/bin/credvalet")
        machine.forget()

        let report = setup.apply(agents: agents, remove: true)
        XCTAssertEqual(Set(report.outcomes.map(\.status)), [.changed])
        XCTAssertEqual(machine.changes, ["claude mcp remove --scope user credvalet", "codex mcp remove credvalet", "gemini mcp remove --scope user credvalet"])
        XCTAssertNil(machine.codexCommand)
        for path in [".claude/CLAUDE.md", ".claude/settings.json", ".codex/AGENTS.md", ".codex/hooks.json", ".gemini/GEMINI.md"] {
            XCTAssertFalse(machine.exists(path), path)
        }
        // Gemini's file still holds what Gemini's own command left in it.
        XCTAssertEqual(try JSON.parse(try XCTUnwrap(machine.read(".gemini/settings.json"))), ["mcpServers": [:]])

        machine.forget()
        let again = setup.apply(agents: agents, remove: true)
        XCTAssertEqual(Set(again.outcomes.map(\.status)), [.unchanged])
        XCTAssertEqual(try outcome(again, .codex, .mcp).summary, "was not registered")
        XCTAssertEqual(machine.changes, [])
    }

    func testPermissionsAreKept() throws {
        try machine.write("{}\n", to: ".claude/settings.json", mode: 0o640)
        try machine.write("mine\n", to: ".claude/CLAUDE.md", mode: 0o600)
        _ = machine.setup().apply(agents: [.claude, .codex], parts: [.rules, .pasteGuard])
        XCTAssertEqual(machine.mode(machine.file(".claude/settings.json")), 0o640)
        XCTAssertEqual(machine.mode(machine.file(".claude/CLAUDE.md")), 0o600)
        // What setup makes is private until somebody decides otherwise.
        XCTAssertEqual(machine.mode(machine.file(".codex/hooks.json")), 0o600)
        XCTAssertEqual(machine.mode(machine.file(".codex/AGENTS.md")), 0o600)
        // Nothing is left behind beside the files.
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: machine.file(".claude").path).sorted(), ["CLAUDE.md", "settings.json"])
    }

    func testAFileMadeWhereALinkLedNowhereIsPrivate() throws {
        // Links to files that are not there: a repository of dotfiles
        // that has not been checked out on this machine yet.
        for path in [".claude/settings.json", ".claude/CLAUDE.md"] {
            try FileManager.default.createDirectory(at: machine.file(".claude"), withIntermediateDirectories: true)
            try FileManager.default.createSymbolicLink(at: machine.file(path), withDestinationURL: machine.file("dotfiles/\(path)"))
            // What every link has for permissions, and what means nothing for it.
            XCTAssertEqual(machine.mode(machine.file(path)), 0o755)
        }
        let report = machine.setup().apply(agents: [.claude], parts: [.rules, .pasteGuard])
        XCTAssertEqual(report.outcomes.map(\.status), [.changed, .changed])
        for path in [".claude/settings.json", ".claude/CLAUDE.md"] {
            var status = stat()
            XCTAssertEqual(lstat(machine.file(path).path, &status), 0, path)
            XCTAssertEqual(status.st_mode & S_IFMT, S_IFREG, "\(path) is a file now")
            // The file made in the link's place had the link's
            // permissions: anybody on the machine could read it, and run it.
            XCTAssertEqual(Int(status.st_mode & 0o7777), 0o600, path)
        }
        XCTAssertEqual(try hookCommands(".claude/settings.json", "UserPromptSubmit"), ["/opt/credvalet/bin/credvalet hook paste-guard --agent claude"])
        XCTAssertFalse(machine.exists("dotfiles"))

        // A file that is there keeps what it has, reached through a link or not.
        try machine.write("{}\n", to: "dotfiles/gemini.json", mode: 0o640)
        try FileManager.default.createDirectory(at: machine.file(".gemini"), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: machine.file(".gemini/settings.json"), withDestinationURL: machine.file("dotfiles/gemini.json"))
        _ = machine.setup().apply(agents: [.gemini], parts: [.pasteGuard])
        XCTAssertEqual(machine.mode(machine.file("dotfiles/gemini.json")), 0o640)
        XCTAssertNotNil(try? FileManager.default.destinationOfSymbolicLink(atPath: machine.file(".gemini/settings.json").path))
    }

    func testALinkedFileStaysALink() throws {
        // Settings kept in a repository of dotfiles and linked into place.
        try machine.write("# Mine\n", to: "dotfiles/CLAUDE.md")
        try machine.write(" \n", to: "dotfiles/GEMINI.md")
        try FileManager.default.createDirectory(at: machine.file(".claude"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: machine.file(".gemini"), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: machine.file(".claude/CLAUDE.md"), withDestinationURL: machine.file("dotfiles/CLAUDE.md"))
        try FileManager.default.createSymbolicLink(at: machine.file(".gemini/GEMINI.md"), withDestinationURL: machine.file("dotfiles/GEMINI.md"))
        func isLink(_ path: String) -> Bool {
            (try? FileManager.default.destinationOfSymbolicLink(atPath: machine.file(path).path)) != nil
        }

        let setup = machine.setup()
        _ = setup.apply(agents: [.claude, .gemini], parts: [.rules])
        XCTAssertTrue(isLink(".claude/CLAUDE.md"))
        XCTAssertEqual(machine.read("dotfiles/CLAUDE.md"), "# Mine\n\n" + AgentRules.block + "\n")
        XCTAssertEqual(machine.read("dotfiles/GEMINI.md"), AgentRules.block + "\n")

        _ = setup.apply(agents: [.claude, .gemini], parts: [.rules], remove: true)
        XCTAssertTrue(isLink(".claude/CLAUDE.md"))
        XCTAssertEqual(machine.read("dotfiles/CLAUDE.md"), "# Mine\n")
        // Nothing is left in the other file. It stays, so the link has something to point at.
        XCTAssertTrue(isLink(".gemini/GEMINI.md"))
        XCTAssertEqual(machine.read("dotfiles/GEMINI.md"), "")
    }

    func testCodexReadsItsOverrideFileFirst() throws {
        let setup = machine.setup()
        _ = setup.apply(agents: [.codex], parts: [.rules])
        XCTAssertTrue(machine.exists(".codex/AGENTS.md"))
        XCTAssertFalse(machine.exists(".codex/AGENTS.override.md"))

        // With an override in use, Codex no longer reads the usual file.
        try machine.write("Only this for now.\n", to: ".codex/AGENTS.override.md")
        let report = setup.apply(agents: [.codex], parts: [.rules])
        XCTAssertEqual(try outcome(report, .codex, .rules).summary, "written to ~/.codex/AGENTS.override.md")
        XCTAssertEqual(machine.read(".codex/AGENTS.override.md"), "Only this for now.\n\n" + AgentRules.block + "\n")

        // Removing takes them out of both.
        let removed = setup.apply(agents: [.codex], parts: [.rules], remove: true)
        XCTAssertEqual(removed.outcomes.map(\.summary), ["removed from ~/.codex/AGENTS.override.md", "removed from ~/.codex/AGENTS.md"])
        XCTAssertEqual(machine.read(".codex/AGENTS.override.md"), "Only this for now.\n")
        XCTAssertFalse(machine.exists(".codex/AGENTS.md"))

        // An override file with nothing in it is not in use.
        try machine.write("\n", to: ".codex/AGENTS.override.md")
        _ = setup.apply(agents: [.codex], parts: [.rules])
        XCTAssertTrue(machine.exists(".codex/AGENTS.md"))
        XCTAssertEqual(machine.read(".codex/AGENTS.override.md"), "\n")
    }

    func testRulesFromAnOlderVersionAreReplacedWhereTheyStand() throws {
        let old = "<!-- credvalet:start: an older wording -->\nUse credvalet.\n<!-- credvalet:end -->"
        try machine.write("# Before\n\n\(old)\n\n# After\n", to: ".claude/CLAUDE.md")
        let report = machine.setup().apply(agents: [.claude], parts: [.rules])
        XCTAssertEqual(try outcome(report, .claude, .rules).status, .changed)
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), "# Before\n\n" + AgentRules.block + "\n\n# After\n")

        _ = machine.setup().apply(agents: [.claude], parts: [.rules], remove: true)
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), "# Before\n\n# After\n")
    }

    // MARK: - What setup will not do

    func testADryRunChangesNothing() throws {
        let original = try fill()
        let report = machine.setup().apply(agents: agents, dryRun: true)
        XCTAssertEqual(Set(report.outcomes.map(\.status)), [.changed])
        XCTAssertEqual(machine.snapshot(), original)
        XCTAssertEqual(machine.changes, [])
        XCTAssertNil(report.backups)
        XCTAssertFalse(FileManager.default.fileExists(atPath: machine.backups.path))

        XCTAssertEqual(try outcome(report, .claude, .mcp).summary, "would run: claude mcp add --scope user credvalet -- /opt/credvalet/bin/credvalet mcp")
        XCTAssertEqual(try outcome(report, .gemini, .mcp).summary, "would run: gemini mcp add --scope user credvalet /opt/credvalet/bin/credvalet mcp")
        let rules = try outcome(report, .claude, .rules)
        XCTAssertEqual(rules.summary, "would be written to ~/.claude/CLAUDE.md")
        // What it shows is what would be added, line for line.
        XCTAssertEqual(rules.details, AgentRules.block.split(separator: "\n", omittingEmptySubsequences: false).map { "+ " + $0 } + ["+ "])
        let hook = try outcome(report, .codex, .pasteGuard)
        XCTAssertEqual(hook.summary, "would be added to ~/.codex/hooks.json")
        XCTAssertTrue(hook.details.contains { $0.hasPrefix("+ ") && $0.contains("/opt/credvalet/bin/credvalet hook paste-guard --agent codex") }, "\(hook.details)")

        // The same for taking it out.
        _ = machine.setup().apply(agents: agents)
        let installed = machine.snapshot()
        machine.forget()
        let removal = machine.setup().apply(agents: agents, remove: true, dryRun: true)
        XCTAssertEqual(Set(removal.outcomes.map(\.status)), [.changed])
        XCTAssertEqual(machine.snapshot(), installed)
        XCTAssertEqual(machine.changes, [])
        XCTAssertEqual(try outcome(removal, .codex, .mcp).summary, "would run: codex mcp remove credvalet")
        XCTAssertEqual(try outcome(removal, .claude, .rules).summary, "would be removed from ~/.claude/CLAUDE.md")
        XCTAssertTrue(try outcome(removal, .claude, .rules).details.allSatisfy { $0.hasPrefix("- ") })
    }

    func testAFileItCannotReadSafelyIsLeftForThePerson() throws {
        // Gemini CLI reads comments. A strict reader cannot place a change in this.
        let commented = "{\n  // my settings\n  \"ui\": { \"theme\": \"GitHub\" }\n}\n"
        try machine.write(commented, to: ".gemini/settings.json")
        try machine.write("[1, 2, 3]", to: ".claude/settings.json")
        try FileManager.default.createDirectory(at: machine.file(".codex"), withIntermediateDirectories: true)
        try Data([0xFF, 0xFE, 0x00, 0x41]).write(to: machine.file(".codex/hooks.json"))

        let report = machine.setup().apply(agents: agents, parts: [.pasteGuard])
        XCTAssertEqual(Set(report.outcomes.map(\.status)), [.manual])
        XCTAssertFalse(report.failed)
        XCTAssertEqual(machine.read(".gemini/settings.json"), commented)
        XCTAssertEqual(machine.read(".claude/settings.json"), "[1, 2, 3]")
        XCTAssertFalse(FileManager.default.fileExists(atPath: machine.backups.path))

        let gemini = try outcome(report, .gemini, .pasteGuard)
        XCTAssertEqual(gemini.summary, "~/.gemini/settings.json was left alone: it is not plain JSON (expected a member name in quotes). To add the hook yourself, merge this into it:")
        // What to add is shown, and it is the entry setup would have written.
        let snippet = try JSON.parse(gemini.details.joined(separator: "\n"))
        XCTAssertEqual(snippet["hooks"]?["BeforeAgent"]?.array?.first?["hooks"]?.array?.first?["command"], "/opt/credvalet/bin/credvalet hook paste-guard --agent gemini")
        XCTAssertEqual(
            try outcome(report, .claude, .pasteGuard).summary,
            "~/.claude/settings.json was left alone: it does not hold a JSON object. To add the hook yourself, merge this into it:")
        XCTAssertEqual(try outcome(report, .codex, .pasteGuard).summary, "~/.codex/hooks.json is not text credvalet can read, and was left alone")

        // Taking out is refused the same way, without a recipe.
        let removal = machine.setup().apply(agents: [.gemini], parts: [.pasteGuard], remove: true)
        XCTAssertEqual(removal.outcomes.map(\.status), [.manual])
        XCTAssertEqual(removal.outcomes.first?.details, [])
        XCTAssertEqual(machine.read(".gemini/settings.json"), commented)
    }

    func testANameThatStandsTwiceIsNotGuessedAt() throws {
        // JSON does not say which of two members of one name counts. An
        // agent reads the last, and setup changed the first.
        let ours = "/opt/credvalet/bin/credvalet hook paste-guard --agent claude"
        let files: [(text: String, problem: String)] = [
            (
                "{\n  \"hooks\": {\"Stop\": []},\n  \"model\": \"opus\",\n  \"hooks\": {\"UserPromptSubmit\": []}\n}\n",
                "its \"hooks\" is there more than once"),
            (
                "{\"hooks\": {\"UserPromptSubmit\": [], \"Stop\": [], \"UserPromptSubmit\": []}}",
                "its \"hooks.UserPromptSubmit\" is there more than once"),
            (
                "{\"hooks\": {\"UserPromptSubmit\": [{\"hooks\": [], \"hooks\": [{\"type\": \"command\", \"command\": \"\(ours)\"}]}]}}",
                "the \"hooks\" of an entry in its \"hooks.UserPromptSubmit\" is there more than once"),
            (
                "{\"hooks\": {\"UserPromptSubmit\": [{\"hooks\": [{\"command\": \"~/bin/log.sh\", \"type\": \"command\", \"command\": \"\(ours)\"}]}]}}",
                "the \"command\" of a hook in its \"hooks.UserPromptSubmit\" is there more than once"),
        ]
        for (text, problem) in files {
            try machine.write(text, to: ".claude/settings.json")
            let report = machine.setup().apply(agents: [.claude], parts: [.pasteGuard])
            let added = try outcome(report, .claude, .pasteGuard)
            XCTAssertEqual(added.status, .manual, problem)
            XCTAssertEqual(
                added.summary,
                "~/.claude/settings.json was left alone: \(problem), and programs differ in which one they read. To add the hook yourself, merge this into it:")
            // What to add is shown, as for any file that cannot be read with certainty.
            XCTAssertEqual(
                try JSON.parse(added.details.joined(separator: "\n"))["hooks"]?["UserPromptSubmit"]?.array?.first?["hooks"]?.array?.first?["command"],
                .string(ours))
            XCTAssertEqual(machine.read(".claude/settings.json"), text, problem)

            let removal = machine.setup().apply(agents: [.claude], parts: [.pasteGuard], remove: true)
            XCTAssertEqual(removal.outcomes.map(\.status), [.manual], problem)
            XCTAssertEqual(
                removal.outcomes.first?.summary,
                "~/.claude/settings.json was left alone: \(problem), and programs differ in which one they read.")
            XCTAssertEqual(machine.read(".claude/settings.json"), text, problem)
            XCTAssertFalse(FileManager.default.fileExists(atPath: machine.backups.path))
        }

        // The same name in different objects is nothing unusual, and a
        // name twice somewhere setup does not go is not its business.
        let fine = "{\"env\": {\"A\": \"1\", \"A\": \"2\"}, \"hooks\": {\"Stop\": [{\"hooks\": [], \"hooks\": []}], \"UserPromptSubmit\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"~/bin/log.sh\"}]}]}}"
        try machine.write(fine, to: ".claude/settings.json")
        XCTAssertEqual(try outcome(machine.setup().apply(agents: [.claude], parts: [.pasteGuard]), .claude, .pasteGuard).status, .changed)
        XCTAssertEqual(try hookCommands(".claude/settings.json", "UserPromptSubmit"), ["~/bin/log.sh", ours])
        XCTAssertEqual(try outcome(machine.setup().apply(agents: [.claude], parts: [.pasteGuard], remove: true), .claude, .pasteGuard).status, .changed)
        XCTAssertEqual(machine.read(".claude/settings.json"), fine)
    }

    func testRulesThatLostTheirEndAreNotGuessedAt() throws {
        let damaged = "# Mine\n\n<!-- credvalet:start: written by `credvalet setup`, which replaces it when run again -->\n## Credentials\n\n# My own section, which must not be cut\n"
        try machine.write(damaged, to: ".claude/CLAUDE.md")
        for remove in [false, true] {
            let report = machine.setup().apply(agents: [.claude], parts: [.rules], remove: remove)
            XCTAssertEqual(report.outcomes.map(\.status), [.manual])
            XCTAssertEqual(
                report.outcomes.first?.summary,
                "~/.claude/CLAUDE.md has the start of credvalet's passage but not its end. Remove that line, then run setup again.")
            XCTAssertEqual(machine.read(".claude/CLAUDE.md"), damaged)
        }
    }

    func testAMarkerThatIsQuotedIsNoMarker() throws {
        let block = AgentRules.block
        let start = "<!-- credvalet:start: written by `credvalet setup`, which replaces it when run again -->"
        let end = "<!-- credvalet:end -->"
        let older = "<!-- credvalet:start: an older wording -->\nUse credvalet.\n\(end)"

        // A file that explains the marker in a code block, above the
        // passage itself. Everything from the quoted line to the real end
        // was taken for the passage: replaced by setup, deleted by --remove.
        let explained = "# How this file works\n\n```md\n\(start)\n```\n\nNever force-push.\n\n"
        try machine.write(explained + older + "\n\n# After\n", to: ".claude/CLAUDE.md")
        var report = machine.setup().apply(agents: [.claude], parts: [.rules])
        XCTAssertEqual(try outcome(report, .claude, .rules).status, .changed)
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), explained + block + "\n\n# After\n")
        XCTAssertEqual(try outcome(machine.setup().apply(agents: [.claude], parts: [.rules]), .claude, .rules).status, .unchanged)
        report = machine.setup().apply(agents: [.claude], parts: [.rules], remove: true)
        XCTAssertEqual(try outcome(report, .claude, .rules).status, .changed)
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), "# How this file works\n\n```md\n\(start)\n```\n\nNever force-push.\n\n# After\n")

        // An example of the whole passage in a code block, and no passage:
        // the example was replaced, or deleted.
        let example = "# Notes\n\n~~~\n\(start)\nwhat setup writes\n\(end)\n~~~\n"
        try machine.write(example, to: ".claude/CLAUDE.md")
        report = machine.setup().apply(agents: [.claude], parts: [.rules], remove: true)
        XCTAssertEqual(try outcome(report, .claude, .rules).status, .unchanged)
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), example)
        report = machine.setup().apply(agents: [.claude], parts: [.rules])
        XCTAssertEqual(try outcome(report, .claude, .rules).status, .changed)
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), example + "\n" + block + "\n")
        XCTAssertEqual(try outcome(machine.setup().apply(agents: [.claude], parts: [.rules]), .claude, .rules).status, .unchanged)
        _ = machine.setup().apply(agents: [.claude], parts: [.rules], remove: true)
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), example)

        // A code block inside a longer one, and one that is called something.
        let nested = "````markdown\n```\n\(start)\n```\n\(end)\n````\n"
        XCTAssertNil(try InstructionBlock.remove(from: nested))
        XCTAssertEqual(try InstructionBlock.install(block, in: nested), nested + "\n" + block + "\n")
        XCTAssertEqual(try InstructionBlock.remove(from: nested + "\n" + block + "\n"), nested)
        // Three backticks with code after them on the line open nothing.
        XCTAssertEqual(try InstructionBlock.remove(from: "```x``` is code\n\(older)\n"), "```x``` is code\n")

        // In the middle of a sentence, or with words after it, it is no marker either.
        for line in ["The line \(start) begins it.", "\(start) begins it.", "<!-- credvalet:started -->", "<!-- credvalet:start: a --> <!-- b -->"] {
            XCTAssertFalse(InstructionBlock.isStart(line), line)
            XCTAssertNil(try InstructionBlock.remove(from: "a\n\(line)\nmine\n\(end)\n"), line)
        }
        // The same for the line that ends it: this passage has no end.
        XCTAssertThrowsError(try InstructionBlock.remove(from: "a\n\(start)\nmine\nThe end is \(end)\n\(end) and more\n```\n\(end)\n```\n")) {
            XCTAssertEqual($0 as? InstructionBlock.Damaged, .noEnd)
        }
        for line in [start, "<!-- credvalet:start -->", "<!-- credvalet:start: old -->"] {
            XCTAssertTrue(InstructionBlock.isStart(line), line)
        }
    }

    func testMarkersThatDoNotMakeOnePassageAreNotGuessedAt() throws {
        let block = AgentRules.block
        let start = "<!-- credvalet:start: written by `credvalet setup`, which replaces it when run again -->"
        let end = "<!-- credvalet:end -->"
        let older = "<!-- credvalet:start: an older wording -->\nUse credvalet.\n\(end)"

        // Two passages, as after a merge of two copies of the file. The
        // first was brought up to date and the second left as it was, for
        // ever; --remove took one and left the other.
        let twice = "# Mine\n\n\(older)\n\nBetween them.\n\n\(block)\n"
        try machine.write(twice, to: ".claude/CLAUDE.md")
        for remove in [false, true] {
            let report = machine.setup().apply(agents: [.claude], parts: [.rules], remove: remove)
            XCTAssertEqual(report.outcomes.map(\.status), [.manual])
            XCTAssertEqual(
                report.outcomes.first?.summary,
                "~/.claude/CLAUDE.md has more than one start or end of credvalet's passage, and credvalet cannot tell which belong together. "
                    + "Take out all of them but one passage, then run setup again.")
            XCTAssertEqual(machine.read(".claude/CLAUDE.md"), twice)
            XCTAssertFalse(FileManager.default.fileExists(atPath: machine.backups.path))
        }

        func assertRefused(_ text: String, _ problem: InstructionBlock.Damaged, adding: Bool = true, removing: Bool = true, line: UInt = #line) {
            if adding {
                XCTAssertThrowsError(try InstructionBlock.install(block, in: text), line: line) { XCTAssertEqual($0 as? InstructionBlock.Damaged, problem, line: line) }
            }
            if removing {
                XCTAssertThrowsError(try InstructionBlock.remove(from: text), line: line) { XCTAssertEqual($0 as? InstructionBlock.Damaged, problem, line: line) }
            }
        }
        assertRefused("\(start)\na\n\(start)\nb\n\(end)\n", .several)
        assertRefused("\(start)\na\n\(end)\nmine\n\(end)\n", .several)
        assertRefused("\(end)\nmine\n\(start)\nb\n\(end)\n", .several)
        assertRefused("a\n\(start)\nno end\n", .noEnd)
        assertRefused("\(end)\nmine\n\(start)\n", .outOfOrder)
        // An end with no start is somebody's own line. There is nothing
        // to take out, but a passage after it would make two ends.
        assertRefused("a\n\(end)\n", .noStart, removing: false)
        XCTAssertNil(try InstructionBlock.remove(from: "a\n\(end)\n"))

        // A code block that is never closed: the rest of the file is code.
        assertRefused("a\n```\n\(older)\n", .openCodeBlock)
        assertRefused("a\n```\ncode\n", .openCodeBlock, removing: false)
        XCTAssertNil(try InstructionBlock.remove(from: "a\n```\ncode\n"))
        // The passage stands before it, whole: that much is certain.
        XCTAssertEqual(try InstructionBlock.install(block, in: "\(older)\n\n```\ncode\n"), "\(block)\n\n```\ncode\n")
        XCTAssertEqual(try InstructionBlock.remove(from: "a\n\(older)\n```\ncode\n"), "a\n```\ncode\n")

        // Each is said in words a person can act on.
        try machine.write("```\n\(older)\n", to: ".claude/CLAUDE.md")
        XCTAssertEqual(
            machine.setup().apply(agents: [.claude], parts: [.rules]).outcomes.first?.summary,
            "~/.claude/CLAUDE.md has a code block that is opened (``` or ~~~) and never closed, so credvalet cannot tell what in it is text. Close it, then run setup again.")
        try machine.write("\(end)\n\n\(start)\n", to: ".claude/CLAUDE.md")
        XCTAssertEqual(
            machine.setup().apply(agents: [.claude], parts: [.rules], remove: true).outcomes.first?.summary,
            "~/.claude/CLAUDE.md has the end of credvalet's passage before its start. Remove both lines, then run setup again.")
        try machine.write("mine\n\(end)\n", to: ".claude/CLAUDE.md")
        XCTAssertEqual(
            machine.setup().apply(agents: [.claude], parts: [.rules]).outcomes.first?.summary,
            "~/.claude/CLAUDE.md has the end of credvalet's passage (`<!-- credvalet:end -->`) but not its start. Remove that line, then run setup again.")
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), "mine\n\(end)\n")
    }

    func testAServerOfTheSameNameThatIsNotOursIsLeftAlone() throws {
        // Something else already goes by this name in each agent.
        try machine.write(#"{"mcpServers": {"credvalet": {"type": "stdio", "command": "uvx", "args": ["python-credvalet-mcp"]}}, "numStartups": 4}"#, to: ".claude.json")
        try machine.write(#"{"mcpServers": {"credvalet": {"command": "/opt/smart-plugs/credvalet", "args": ["serve"]}}}"#, to: ".gemini/settings.json")
        machine.registerWithCodex(command: "/usr/bin/python3", arguments: ["-m", "credvalet_mcp"])
        let before = machine.snapshot()

        let report = machine.setup().apply(agents: agents, parts: [.mcp])
        XCTAssertEqual(Set(report.outcomes.map(\.status)), [.manual])
        XCTAssertEqual(machine.changes, [])
        XCTAssertEqual(machine.snapshot(), before)
        let claude = try outcome(report, .claude, .mcp)
        XCTAssertEqual(claude.summary, "another server named \"credvalet\" is registered, and was left alone. To replace it:")
        XCTAssertEqual(claude.details, ["claude mcp remove --scope user credvalet", "claude mcp add --scope user credvalet -- /opt/credvalet/bin/credvalet mcp"])

        let removal = machine.setup().apply(agents: agents, parts: [.mcp], remove: true)
        XCTAssertEqual(Set(removal.outcomes.map(\.status)), [.unchanged])
        XCTAssertEqual(try outcome(removal, .codex, .mcp).summary, "another server named \"credvalet\" is registered, and was left alone")
        XCTAssertEqual(machine.changes, [])
        XCTAssertEqual(machine.codexCommand, "/usr/bin/python3")
    }

    func testAListOfServersItCannotReadIsNotGuessedAt() throws {
        try machine.write("{ this is not JSON", to: ".claude.json")
        // Adding goes ahead: the agent's own command knows its own file.
        let report = machine.setup().apply(agents: [.claude], parts: [.mcp])
        XCTAssertEqual(machine.changes, ["claude mcp add --scope user credvalet -- /opt/credvalet/bin/credvalet mcp"])
        XCTAssertEqual(report.outcomes.map(\.status), [.changed])

        // Removing does not: what is there may not be ours.
        try machine.write("{ this is not JSON", to: ".claude.json")
        machine.forget()
        let removal = machine.setup().apply(agents: [.claude], parts: [.mcp], remove: true)
        XCTAssertEqual(removal.outcomes.map(\.status), [.manual])
        XCTAssertEqual(removal.outcomes.first?.summary, "could not tell whether it is registered. To remove it:")
        XCTAssertEqual(removal.outcomes.first?.details, ["claude mcp remove --scope user credvalet"])
        XCTAssertEqual(machine.changes, [])
    }

    // MARK: - When credvalet moves

    func testAMovedCommandIsCorrectedEverywhere() throws {
        _ = machine.setup().apply(agents: agents)
        machine.forget()
        let rules = machine.read(".claude/CLAUDE.md")

        let report = machine.setup(command: "/usr/local/bin/credvalet").apply(agents: agents)
        XCTAssertEqual(statuses(report), [
            "claude mcp changed", "claude rules unchanged", "claude pasteGuard changed",
            "codex mcp changed", "codex rules unchanged", "codex pasteGuard changed",
            "gemini mcp changed", "gemini rules unchanged", "gemini pasteGuard changed",
        ])
        // Claude Code will not add a name it has, so the old entry goes first.
        XCTAssertEqual(machine.changes, [
            "claude mcp remove --scope user credvalet",
            "claude mcp add --scope user credvalet -- /usr/local/bin/credvalet mcp",
            "codex mcp add credvalet -- /usr/local/bin/credvalet mcp",
            "gemini mcp add --scope user credvalet /usr/local/bin/credvalet mcp",
        ])
        XCTAssertEqual(machine.codexCommand, "/usr/local/bin/credvalet")
        // One hook each, pointing at the new place.
        XCTAssertEqual(try hookCommands(".claude/settings.json", "UserPromptSubmit"), ["/usr/local/bin/credvalet hook paste-guard --agent claude"])
        XCTAssertEqual(try hookCommands(".codex/hooks.json", "UserPromptSubmit"), ["/usr/local/bin/credvalet hook paste-guard --agent codex"])
        XCTAssertEqual(try hookCommands(".gemini/settings.json", "BeforeAgent"), ["/usr/local/bin/credvalet hook paste-guard --agent gemini"])
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), rules)
    }

    func testAPathWithSpacesIsQuotedForTheShell() throws {
        let command = "/Users/someone/My Tools/it's here/credvalet"
        let setup = machine.setup(command: command)
        _ = setup.apply(agents: [.claude], parts: [.pasteGuard])
        // A hook is a line for a shell.
        XCTAssertEqual(try hookCommands(".claude/settings.json", "UserPromptSubmit"), [#"'/Users/someone/My Tools/it'\''s here/credvalet' hook paste-guard --agent claude"#])
        // It is still known as ours.
        XCTAssertEqual(setup.apply(agents: [.claude], parts: [.pasteGuard]).outcomes.map(\.status), [.unchanged])
        XCTAssertEqual(setup.apply(agents: [.claude], parts: [.pasteGuard], remove: true).outcomes.map(\.status), [.changed])
        XCTAssertFalse(machine.exists(".claude/settings.json"))

        // A server's command is not a shell line: it is passed as it is.
        _ = setup.apply(agents: [.claude], parts: [.mcp])
        XCTAssertEqual(machine.commands.last, ["claude", "mcp", "add", "--scope", "user", "credvalet", "--", command, "mcp"])
        // Shown to a person, it is quoted so that it can be pasted.
        let shown = setup.apply(agents: [.codex], parts: [.mcp], dryRun: true)
        XCTAssertEqual(shown.outcomes.first?.summary, #"would run: codex mcp add credvalet -- '/Users/someone/My Tools/it'\''s here/credvalet' mcp"#)
    }

    func testAHookOfSomebodyElseIsNeverTakenForOurs() throws {
        let theirs = [
            "/opt/other/guard hook paste-guard --agent claude",
            "echo credvalet hook paste-guard --agent claude # not really",
            "/opt/credvalet/bin/credvalet hook paste-guard --agent codex",
            "/opt/credvalet/bin/credvalet hook paste-guard --agent claude --verbose",
        ]
        let handlers = theirs.map { JSON.object([JSON.Member("type", "command"), JSON.Member("command", .string($0))]) }
        let settings: JSON = ["hooks": ["UserPromptSubmit": [["hooks": .array(handlers)]]]]
        try machine.write(settings.serialized(.pretty(indent: "", unit: "  ")) + "\n", to: ".claude/settings.json")
        let before = machine.read(".claude/settings.json")

        let setup = machine.setup()
        XCTAssertEqual(setup.apply(agents: [.claude], parts: [.pasteGuard], remove: true).outcomes.map(\.status), [.unchanged])
        XCTAssertEqual(machine.read(".claude/settings.json"), before)

        _ = setup.apply(agents: [.claude], parts: [.pasteGuard])
        XCTAssertEqual(try hookCommands(".claude/settings.json", "UserPromptSubmit"), theirs + ["/opt/credvalet/bin/credvalet hook paste-guard --agent claude"])
        _ = setup.apply(agents: [.claude], parts: [.pasteGuard], remove: true)
        XCTAssertEqual(machine.read(".claude/settings.json"), before)
    }

    // MARK: - When something is missing or goes wrong

    func testWithoutTheAgentsCommandThePersonIsTold() throws {
        machine.install([])
        try FileManager.default.createDirectory(at: machine.file(".claude"), withIntermediateDirectories: true)
        let report = machine.setup().apply(agents: [.claude])
        XCTAssertEqual(statuses(report), ["claude mcp manual", "claude rules changed", "claude pasteGuard changed"])
        let server = try outcome(report, .claude, .mcp)
        XCTAssertEqual(server.summary, "the `claude` command was not found. When it is installed, run:")
        XCTAssertEqual(server.details, ["claude mcp add --scope user credvalet -- /opt/credvalet/bin/credvalet mcp"])
        XCTAssertEqual(machine.commands, [])
    }

    func testOpenCodeGetsTheRulesAndAnHonestAnswerForTheRest() throws {
        machine.install(["opencode"])
        let report = machine.setup().apply(agents: [.opencode])
        XCTAssertEqual(statuses(report), ["opencode mcp manual", "opencode rules changed", "opencode pasteGuard unchanged"])
        XCTAssertEqual(machine.read(".config/opencode/AGENTS.md"), AgentRules.block + "\n")
        // Its command was not run: credvalet has not been tried against it.
        XCTAssertEqual(machine.commands, [])
        let server = try outcome(report, .opencode, .mcp)
        XCTAssertEqual(server.summary, "not registered by credvalet. In OpenCode 2, run:")
        XCTAssertEqual(server.details, ["opencode mcp add credvalet --global -- /opt/credvalet/bin/credvalet mcp"])
        XCTAssertEqual(try outcome(report, .opencode, .pasteGuard).summary, "not available: credvalet has no hook for OpenCode")

        let removal = machine.setup().apply(agents: [.opencode], remove: true)
        XCTAssertEqual(statuses(removal), ["opencode mcp manual", "opencode rules changed", "opencode pasteGuard unchanged"])
        XCTAssertFalse(machine.exists(".config/opencode/AGENTS.md"))
        XCTAssertEqual(machine.commands, [])
    }

    func testACommandThatFailsIsReportedWithWhatItSaid() throws {
        machine.breakProgram("gemini")
        let report = machine.setup().apply(agents: [.gemini, .codex], parts: [.mcp])
        XCTAssertTrue(report.failed)
        XCTAssertEqual(statuses(report), ["gemini mcp failed", "codex mcp changed"], "one agent's trouble should not stop the next")
        let failure = try outcome(report, .gemini, .mcp)
        XCTAssertEqual(failure.summary, "`gemini mcp add --scope user credvalet /opt/credvalet/bin/credvalet mcp` failed")
        // Its colours are gone, and nothing in it can drive a terminal.
        XCTAssertEqual(failure.details, [
            "Error in settings.json: Expected double-quoted property name",
            "Please fix the configuration file(s) and try again.",
        ])
    }

    func testAFileThatCannotBeWrittenIsAFailureAndNothingElse() throws {
        try machine.write("mine\n", to: ".claude/CLAUDE.md")
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: machine.file(".claude").path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: machine.file(".claude").path) }
        let report = machine.setup().apply(agents: [.claude], parts: [.rules])
        XCTAssertEqual(report.outcomes.map(\.status), [.failed])
        XCTAssertEqual(report.outcomes.first?.summary, "~/.claude/CLAUDE.md could not be changed")
        XCTAssertEqual(machine.read(".claude/CLAUDE.md"), "mine\n")
    }

    // MARK: - Small things it stands on

    func testTheRulesAnAgentIsGiven() {
        let block = AgentRules.block
        let lines = block.split(separator: "\n", omittingEmptySubsequences: false)
        XCTAssertEqual(lines.first, "<!-- credvalet:start: written by `credvalet setup`, which replaces it when run again -->")
        XCTAssertEqual(lines.last, "<!-- credvalet:end -->")
        XCTAssertEqual(lines[1], "## Credentials: use credvalet")
        for expected in ["`credvalet_find`", "`credvalet_http`", "`credvalet_run`", "`credvalet_save`", "`credvalet ssh <name>`", "`credvalet://myapp/stripe`", "`[redacted by credvalet]`", "Do not read `.env` files"] {
            XCTAssertTrue(block.contains(expected), expected)
        }
        // Every session of every agent pays for this text.
        XCTAssertLessThan(block.utf8.count, 1500)
        XCTAssertFalse(lines.contains { $0.hasSuffix(" ") }, "a line ends in white space")
    }

    func testABlockIsFoundAgainHoweverTheFileIsWritten() throws {
        let block = AgentRules.block
        // Nothing there: the block is the file.
        XCTAssertEqual(try InstructionBlock.install(block, in: nil), block + "\n")
        XCTAssertEqual(try InstructionBlock.install(block, in: "  \n\n"), block + "\n")
        XCTAssertNil(try InstructionBlock.install(block, in: block + "\n"))
        XCTAssertNil(try InstructionBlock.install(block, in: "a\n\n" + block + "\n\nb\n"))
        // Lines that end the way Windows ends them: found again, and written the same way.
        let windows = "a\r\n\r\n" + block.replacingOccurrences(of: "\n", with: "\r\n") + "\r\n"
        XCTAssertNil(try InstructionBlock.install(block, in: windows))
        XCTAssertEqual(try InstructionBlock.install(block, in: "a\r\n"), windows)
        XCTAssertEqual(try InstructionBlock.install(block, in: "a\r\n\r\n<!-- credvalet:start: old -->\r\nold\r\n<!-- credvalet:end -->\r\n"), windows)
        XCTAssertEqual(try InstructionBlock.install(block, in: "a\r\n\r\n<!-- credvalet:start: old -->\r\nold\r\n<!-- credvalet:end -->"), String(windows.dropLast()))
        XCTAssertEqual(try InstructionBlock.remove(from: windows), "a\r\n")
        // Indented, as inside a list.
        let indented = "a\n\n  <!-- credvalet:start: old -->\n  old\n  <!-- credvalet:end -->\n"
        XCTAssertEqual(try InstructionBlock.install(block, in: indented), "a\n\n" + block + "\n")

        XCTAssertNil(try InstructionBlock.remove(from: "nothing of ours\n"))
        XCTAssertEqual(try InstructionBlock.remove(from: block + "\n"), "")
        XCTAssertEqual(try InstructionBlock.remove(from: "a\n\n" + block + "\n"), "a\n")
        XCTAssertEqual(try InstructionBlock.remove(from: "a\n\n" + block + "\n\nb\n"), "a\n\nb\n")
        XCTAssertEqual(try InstructionBlock.remove(from: "a\n" + block + "\nb\n"), "a\nb\n")
        XCTAssertEqual(try InstructionBlock.remove(from: block + "\n\nb\n"), "\nb\n")
        XCTAssertThrowsError(try InstructionBlock.remove(from: "a\n<!-- credvalet:start: x -->\nno end\n"))
        XCTAssertThrowsError(try InstructionBlock.install(block, in: "a\n<!-- credvalet:start: x -->\nno end\n"))
        // An end with no start is somebody's own line.
        XCTAssertNil(try InstructionBlock.remove(from: "a\n<!-- credvalet:end -->\n"))
    }

    func testTheLinesThatChange() {
        XCTAssertEqual(AgentSetup.difference(from: "a\nb\nc\n", to: "a\nb\nX\nY\nc\n"), ["+ X", "+ Y"])
        XCTAssertEqual(AgentSetup.difference(from: "a\nb\nc\n", to: "a\nc\n"), ["- b"])
        XCTAssertEqual(AgentSetup.difference(from: "a\nb\nc\n", to: "a\nB\nc\n"), ["- b", "+ B"])
        XCTAssertEqual(AgentSetup.difference(from: "", to: "x\n"), ["+ x"])
        XCTAssertEqual(AgentSetup.difference(from: "same\n", to: "same\n"), [])
        XCTAssertEqual(AgentSetup.difference(from: "a\r\nb\r\n", to: "a\r\nX\r\nb\r\n"), ["+ X"])
        // What is shown cannot drive the terminal it is shown on.
        XCTAssertEqual(AgentSetup.difference(from: "", to: "\tx\u{1B}[2J\n"), ["+     x\\u{1B}[2J"])
    }

    func testOfALineThatStaysOnlyWhatChangesIsShown() {
        // Made up, and put together here so that no scanner takes them for real ones.
        let token = "ghp_" + String(repeating: "F4k3", count: 9)
        let line = "{\"env\": {\"GITHUB_TOKEN\": \"\(token)\"}"

        // Something joins the members of a line: the line is not repeated.
        XCTAssertEqual(AgentSetup.difference(from: line + "}\n", to: line + ", \"b\": [1]}\n"), ["+ …, \"b\": [1]…"])
        // The last member of an object gets a comma, and new lines follow.
        XCTAssertEqual(
            AgentSetup.difference(from: "{\n  \"a\": \"\(token)\"\n}\n", to: "{\n  \"a\": \"\(token)\",\n  \"b\": {\n    \"c\": 1\n  }\n}\n"),
            ["+ …,", "+   \"b\": {", "+     \"c\": 1", "+   }"])
        // Something leaves a line.
        XCTAssertEqual(AgentSetup.difference(from: line + ", \"b\": [1]}\n", to: line + "}\n"), ["- …, \"b\": [1]…"])
        // One value in place of another is shown whole, and nothing around it.
        XCTAssertEqual(
            AgentSetup.difference(
                from: "\(line), \"command\": \"/old/bin/credvalet hook\"}", to: "\(line), \"command\": \"/new/credvalet hook\"}"),
            ["- …/old/bin/credvalet…", "+ …/new/credvalet…"])
        // Indentation is shown as it is: it says nothing.
        XCTAssertEqual(AgentSetup.difference(from: "a\n    x: 1\nb\n", to: "a\n    y: 22\nb\n"), ["-     x: 1", "+     y: 22"])
        XCTAssertEqual(AgentSetup.difference(from: "a\r\n  x\r\nb\r\n", to: "a\r\n  x, y\r\nb\r\n"), ["+ …, y"])

        // A line that goes is one the person had. What could be a secret in it is not shown.
        let leaving = AgentSetup.difference(from: "a\nexport GITHUB_TOKEN=\(token)\nb\n", to: "a\nb\n")
        XCTAssertEqual(leaving.count, 1)
        XCTAssertFalse(leaving[0].contains(token), leaving[0])
        XCTAssertTrue(leaving[0].hasPrefix("- export GITHUB_TOKEN="), leaving[0])
        // Nor the longer values of an `env` object, whatever they look like.
        let plain = "correct-horse-battery-staple"
        XCTAssertEqual(
            AgentSetup.masked("{\"env\": {\"A\": \"\(plain)\", \"B\": \"short\", \"C\": [\"\(plain)\"], \"D\": {\"E\": \"\(plain)\"}}, \"note\": \"\(plain)\"}"),
            "{\"env\": {\"A\": \"…\", \"B\": \"short\", \"C\": [\"…\"], \"D\": {\"E\": \"…\"}}, \"note\": \"\(plain)\"}")
        XCTAssertEqual(AgentSetup.masked("{\n  \"env\" : {\n    \"A\": \"\(plain)\\\"x\"\n  }\n}"), "{\n  \"env\" : {\n    \"A\": \"…\"\n  }\n}")
        XCTAssertEqual(AgentSetup.masked("nothing of the kind"), "nothing of the kind")
        XCTAssertEqual(AgentSetup.masked("{\"mcpServers\": {\"x\": {\"headers\": {\"X-Api-Key\": \"\(plain)\"}}}}"), "{\"mcpServers\": {\"x\": {\"headers\": {\"X-Api-Key\": \"…\"}}}}")

        // Where a value begins is told from the beginning of the file, not
        // from the piece that is shown. Here the piece that leaves begins
        // inside a name, with its quotes out of step from there on.
        let ours = "\"hooks\":{\"env\":{\"A\":\"\(plain)\"},\"b\":\"\(plain)-shown\"}"
        let piece = AgentSetup.difference(from: "{\(ours),\"x\":1}", to: "{\"x\":1}")
        XCTAssertEqual(piece, ["- …hooks\":{\"env\":{\"A\":\"…\"},\"b\":\"\(plain)-shown\"},\"…"])
        // And the same for what comes.
        XCTAssertEqual(
            AgentSetup.difference(from: "{\"x\":1}", to: "{\(ours),\"x\":1}"),
            ["+ …hooks\":{\"env\":{\"A\":\"…\"},\"b\":\"\(plain)-shown\"},\"…"])
    }

    func testWhatSetupShowsHasNoneOfThePersonsSecrets() throws {
        // Made up, and put together here so that no scanner takes them for real ones.
        let anthropic = "sk-ant-" + "api03-" + String(repeating: "Fake0", count: 19)
        let github = "ghp_" + String(repeating: "F4k3", count: 9)
        let password = "correct-horse-battery-staple"
        let secrets = [anthropic, github, password]
        func shown(_ report: AgentSetup.Report) -> String {
            report.outcomes.flatMap { [$0.summary] + $0.details }.joined(separator: "\n")
        }
        func assertNoSecret(_ report: AgentSetup.Report, file: StaticString = #filePath, line: UInt = #line) {
            let text = shown(report)
            for secret in secrets { XCTAssertFalse(text.contains(secret), text, file: file, line: line) }
            XCTAssertFalse(text.contains("sk-ant"), text, file: file, line: line)
        }
        let environment = "\"env\":{\"ANTHROPIC_API_KEY\":\"\(anthropic)\",\"GITHUB_TOKEN\":\"\(github)\",\"DB\":\"\(password)\"}"

        // Settings on one line, as a program writes them. The hook joins
        // that line, and the line was printed whole, before and after.
        let oneLine = "{\(environment),\"model\":\"opus\"}"
        try machine.write(oneLine, to: ".claude/settings.json")
        var report = machine.setup().apply(agents: [.claude], parts: [.pasteGuard], dryRun: true)
        var hook = try outcome(report, .claude, .pasteGuard)
        XCTAssertEqual(hook.status, .changed)
        assertNoSecret(report)
        XCTAssertEqual(hook.details.count, 1, "\(hook.details)")
        XCTAssertTrue(hook.details[0].hasPrefix("+ …, \"hooks\": {\"UserPromptSubmit\": "), hook.details[0])
        XCTAssertTrue(hook.details[0].contains("/opt/credvalet/bin/credvalet hook paste-guard --agent claude"), hook.details[0])
        XCTAssertTrue(hook.details[0].hasSuffix("…"), hook.details[0])
        XCTAssertEqual(machine.read(".claude/settings.json"), oneLine)

        // Settings a person wrote, with the secrets in the last member:
        // that line gets a comma, and was printed for it.
        let pretty = "{\n  \"model\": \"opus\",\n  \(environment)\n}\n"
        try machine.write(pretty, to: ".claude/settings.json")
        report = machine.setup().apply(agents: [.claude], parts: [.pasteGuard], dryRun: true)
        hook = try outcome(report, .claude, .pasteGuard)
        assertNoSecret(report)
        XCTAssertEqual(Array(hook.details.prefix(3)), ["+ …,", "+   \"hooks\": {", "+     \"UserPromptSubmit\": ["])
        XCTAssertTrue(hook.details.allSatisfy { $0.hasPrefix("+ ") }, "\(hook.details)")

        // A rules file whose last line has no line break after it.
        try machine.write("# Mine\n\nThe deploy token is \(github)", to: ".claude/CLAUDE.md")
        report = machine.setup().apply(agents: [.claude], parts: [.rules], dryRun: true)
        assertNoSecret(report)
        XCTAssertTrue(try outcome(report, .claude, .rules).details.contains("+ ## Credentials: use credvalet"))

        // The same when it is taken out again, and when the command has moved.
        for settings in [oneLine, pretty] {
            try machine.write(settings, to: ".claude/settings.json")
            XCTAssertEqual(try outcome(machine.setup().apply(agents: [.claude], parts: [.pasteGuard]), .claude, .pasteGuard).status, .changed)

            report = machine.setup(command: "/somewhere/else/credvalet").apply(agents: [.claude], parts: [.pasteGuard], dryRun: true)
            assertNoSecret(report)
            hook = try outcome(report, .claude, .pasteGuard)
            XCTAssertTrue(hook.details.contains { $0.hasPrefix("- ") && $0.contains("/opt/credvalet/bin/credvalet") }, "\(hook.details)")
            XCTAssertTrue(hook.details.contains { $0.hasPrefix("+ ") && $0.contains("/somewhere/else/credvalet") }, "\(hook.details)")

            report = machine.setup().apply(agents: [.claude], parts: [.pasteGuard], remove: true, dryRun: true)
            assertNoSecret(report)
            hook = try outcome(report, .claude, .pasteGuard)
            XCTAssertEqual(hook.status, .changed)
            XCTAssertTrue(hook.details.allSatisfy { $0.hasPrefix("- ") }, "\(hook.details)")
            XCTAssertTrue(hook.details.contains { $0.contains("hook paste-guard --agent claude") }, "\(hook.details)")
        }

        // Somebody added to the entry setup wrote. It goes with the entry,
        // and is shown going, but not what it says.
        let added = "{\"hooks\":{\"UserPromptSubmit\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"/opt/credvalet/bin/credvalet hook paste-guard --agent claude\",\(environment)}]}]}}"
        try machine.write(added, to: ".claude/settings.json")
        report = machine.setup().apply(agents: [.claude], parts: [.pasteGuard], remove: true, dryRun: true)
        XCTAssertEqual(try outcome(report, .claude, .pasteGuard).status, .changed)
        assertNoSecret(report)
        XCTAssertTrue(shown(report).contains("\"ANTHROPIC_API_KEY\":\"…\""), shown(report))
        // With something of the person's own beside it, the file stays, and
        // what leaves it is a piece from the middle of its one line.
        try machine.write("{\"model\":\"opus\"," + added.dropFirst(), to: ".claude/settings.json")
        report = machine.setup().apply(agents: [.claude], parts: [.pasteGuard], remove: true, dryRun: true)
        XCTAssertEqual(try outcome(report, .claude, .pasteGuard).status, .changed)
        assertNoSecret(report)
        XCTAssertTrue(shown(report).contains("\"DB\":\"…\""), shown(report))
    }

    func testWordsForAShell() {
        XCTAssertEqual(ShellWords.quoted("/opt/homebrew/bin/credvalet"), "/opt/homebrew/bin/credvalet")
        XCTAssertEqual(ShellWords.quoted("--scope"), "--scope")
        XCTAssertEqual(ShellWords.quoted("two words"), "'two words'")
        XCTAssertEqual(ShellWords.quoted("it's"), #"'it'\''s'"#)
        XCTAssertEqual(ShellWords.quoted(""), "''")
        XCTAssertEqual(ShellWords.quoted("$HOME"), "'$HOME'")
        XCTAssertEqual(ShellWords.quoted("a;b"), "'a;b'")
        XCTAssertEqual(ShellWords.line(["credvalet", "run", "--", "echo", "a b"]), "credvalet run -- echo 'a b'")
    }
}
