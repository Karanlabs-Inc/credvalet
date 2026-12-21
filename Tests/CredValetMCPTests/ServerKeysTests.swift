import XCTest
import CredValetCore
@testable import CredValetDaemon
@testable import CredValetMCP

// `credvalet mcp-keys` against a home directory and a project made for the
// test. The agents' own commands are played by `KeyMachine`, which keeps
// Claude Code's list the way the real one was seen to: in a JSON file
// beside its directory, the servers of every project under `mcpServers`
// and those of one project under `projects`, by its path.

/// Keys that were made up for these tests, built when they run.
private enum Keys {
    static let scrape = "fc-" + Fixture.body(32, Fixture.hex, seed: 11)
    static let search = Fixture.body(40, seed: 12)
    static let database = Fixture.body(28, seed: 13)
    static let gitHub = "ghp_" + Fixture.body(36, seed: 14)
    static let other = Fixture.body(40, seed: 15)
    static let header = Fixture.body(44, seed: 16)
    /// A secret that has the look of nothing: only where it stands says
    /// that it is one.
    static let plain = "walnut harbour " + Fixture.body(3, Fixture.hex, seed: 17)

    static let all = [scrape, search, database, gitHub, other, header, plain]
}

/// A machine with agents that list MCP servers.
private final class KeyMachine: @unchecked Sendable {
    let base: URL
    let home: URL
    let project: URL
    private let lock = NSLock()
    private var ran: [[String]] = []
    private var programs: Set<String> = ["claude", "codex", "gemini"]
    private var codexList: String?
    private var codexOwnList: String?
    private var refused: Set<String> = []

    init() throws {
        // Resolved, so that a path under /var is the same one everywhere.
        base = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
            .appendingPathComponent("credvalet-keys-\(UUID().uuidString.prefix(8))")
        home = base.appendingPathComponent("home", isDirectory: true)
        project = base.appendingPathComponent("work/app", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
    }

    deinit {
        try? FileManager.default.removeItem(at: base)
    }

    func keys(command: String = "/opt/credvalet/bin/credvalet") -> ServerKeys {
        ServerKeys(environment: environment(command: command), directory: project)
    }

    /// Where `credvalet setup` keeps its copies: a folder for each run, in
    /// `backups` of the vault's folder.
    var backups: URL { base.appendingPathComponent("vault/backups", isDirectory: true) }

    /// The machine as `credvalet setup` and `credvalet mcp-keys` see it.
    ///
    /// - Parameter run: the name of this run's folder of copies.
    func environment(command: String = "/opt/credvalet/bin/credvalet", run stamp: String = "2026-12-20T03-00-00Z") -> AgentSetup.Environment {
        AgentSetup.Environment(
            home: home, variables: [:], command: command, backups: backups.appendingPathComponent(stamp, isDirectory: true),
            locate: { [self] name in lock.withLock { programs.contains(name) ? "/fake/bin/\(name)" : nil } },
            run: { [self] in run($0) })
    }

    /// Every command run so far, by the program's name.
    var commands: [[String]] { lock.withLock { ran } }

    /// Codex asked for its list: where the command was started, and
    /// then from a directory that is no project's.
    static let asked = [["codex", "mcp", "list", "--json"], ["sh", "-c", "cd \"$1\" && shift && exec \"$@\"", "sh", "/", "/fake/bin/codex", "mcp", "list", "--json"]]

    /// The commands that could change something: all but Codex being
    /// asked for its list.
    var changes: [[String]] { commands.filter { !Self.asked.contains($0) } }

    func install(_ names: Set<String>) { lock.withLock { programs = names } }

    /// Makes one of Claude Code's commands fail from now on, `remove` or
    /// `add-json`, or with `away` Codex asked from another directory.
    func refuse(_ verb: String) { lock.withLock { _ = refused.insert(verb) } }

    /// What `codex mcp list --json` prints.
    ///
    /// - Parameter own: what it prints away from the project, where only
    ///   the person's own `config.toml` counts. The same, if nil.
    func codex(lists servers: JSON, ofItsOwn own: JSON? = nil) {
        lock.withLock {
            codexList = servers.serialized(.pretty(indent: "", unit: "  "))
            codexOwnList = own?.serialized(.pretty(indent: "", unit: "  "))
        }
    }

    // MARK: Files

    func write(_ text: String, to file: URL, mode: Int? = nil) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: file)
        if let mode { try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: file.path) }
    }

    func write(_ value: JSON, to file: URL) throws {
        try write(value.serialized(.pretty(indent: "", unit: "  ")) + "\n", to: file)
    }

    func read(_ file: URL) -> String? {
        FileManager.default.contents(atPath: file.path).map { String(decoding: $0, as: UTF8.self) }
    }

    func json(_ file: URL) throws -> JSON {
        try JSON.parse(try XCTUnwrap(read(file)))
    }

    func mode(_ file: URL) -> Int? {
        ((try? FileManager.default.attributesOfItem(atPath: file.path))?[.posixPermissions] as? NSNumber)?.intValue
    }

    var claudeFile: URL { home.appendingPathComponent(".claude.json") }
    var geminiFile: URL { home.appendingPathComponent(".gemini/settings.json") }
    var projectFile: URL { project.appendingPathComponent(".mcp.json") }

    /// Every file of the machine with its text.
    func snapshot() -> [String: String] {
        var result: [String: String] = [:]
        let enumerator = FileManager.default.enumerator(at: base, includingPropertiesForKeys: [.isRegularFileKey])
        while let url = enumerator?.nextObject() as? URL {
            guard (try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true else { continue }
            result[url.resolvingSymlinksInPath().path] = read(url) ?? ""
        }
        return result
    }

    // MARK: Claude Code's own command

    /// `value` with the member at `path` set, or taken out if `new` is nil.
    private func setting(_ value: JSON, _ path: ArraySlice<String>, to new: JSON?) -> JSON {
        guard let key = path.first else { return new ?? .null }
        var members = value.members ?? []
        let index = members.firstIndex { $0.key == key }
        if path.count == 1, new == nil {
            if let index { members.remove(at: index) }
            return .object(members)
        }
        let inner = setting(index.map { members[$0].value } ?? .object([]), path.dropFirst(), to: new)
        if let index { members[index].value = inner } else { members.append(JSON.Member(key, inner)) }
        return .object(members)
    }

    private func run(_ arguments: [String]) -> AgentSetup.CommandResult {
        let program = (arguments[0] as NSString).lastPathComponent
        let rest = Array(arguments.dropFirst())
        let (list, own, refused) = lock.withLock { () -> (String?, String?, Set<String>) in
            ran.append([program] + rest)
            return (codexList, codexOwnList, self.refused)
        }
        switch program {
        case "codex" where rest == ["mcp", "list", "--json"]:
            return AgentSetup.CommandResult(status: 0, output: (list ?? "[]") + "\n")
        case "sh" where [program] + rest == Self.asked[1]:
            // Started somewhere else, Codex reads no project's file.
            guard !refused.contains("away") else { return AgentSetup.CommandResult(status: 1, output: "cd: /: Not permitted\n") }
            return AgentSetup.CommandResult(status: 0, output: (own ?? list ?? "[]") + "\n")
        case "claude" where rest.count >= 5 && rest[0] == "mcp" && rest[2] == "--scope":
            let verb = rest[1], scope = rest[3], name = rest[4]
            guard !refused.contains(verb) else {
                return AgentSetup.CommandResult(status: 1, output: "\u{1B}[31mError: the settings could not be written\u{1B}[0m\n")
            }
            let root = (try? json(claudeFile)) ?? .object([])
            let path = scope == "user" ? ["mcpServers", name] : ["projects", project.path, "mcpServers", name]
            var current: JSON? = root
            for step in path { current = current?[step] }
            if verb == "remove", rest.count == 5 {
                guard current != nil else {
                    return AgentSetup.CommandResult(status: 1, output: "No MCP server named \"\(name)\" in \(scope) scope\n")
                }
                try? write(setting(root, path[...], to: nil), to: claudeFile)
                return AgentSetup.CommandResult(status: 0, output: "Removed MCP server \(name) from \(scope) config\n")
            }
            if verb == "add-json", rest.count == 6, let entry = try? JSON.parse(rest[5]) {
                guard current == nil else {
                    return AgentSetup.CommandResult(status: 1, output: "MCP server \(name) already exists in \(scope) config\n")
                }
                try? write(setting(root, path[...], to: entry), to: claudeFile)
                return AgentSetup.CommandResult(status: 0, output: "Added stdio MCP server \(name) to \(scope) config\n")
            }
        default:
            break
        }
        return AgentSetup.CommandResult(status: 2, output: "unexpected arguments: \(rest.joined(separator: " "))\n")
    }
}

private func server(_ command: String, _ arguments: [String], env: [String: String] = [:]) -> JSON {
    var members = [JSON.Member("command", .string(command)), JSON.Member("args", .array(arguments.map(JSON.string)))]
    if !env.isEmpty {
        members.append(JSON.Member("env", .object(env.sorted { $0.key < $1.key }.map { JSON.Member($0.key, .string($0.value)) })))
    }
    return .object(members)
}

/// Fails if a made-up key is anywhere in these texts.
private func assertNoKey(_ texts: [String], file: StaticString = #filePath, line: UInt = #line) {
    for text in texts {
        for key in Keys.all where text.contains(key) {
            XCTFail("a key is shown in: \(text.replacingOccurrences(of: key, with: "<the key>"))", file: file, line: line)
        }
    }
}

private func shown(_ outcome: ServerKeys.Outcome) -> [String] { [outcome.summary] + outcome.details }

final class ServerKeysTests: XCTestCase {
    private var machine: KeyMachine!

    override func setUpWithError() throws {
        machine = try KeyMachine()
    }

    override func tearDown() {
        machine = nil
    }

    private let wrapper = "/opt/credvalet/bin/credvalet"

    private func wrapped(_ bindings: [String], _ command: [String]) -> [String] {
        ["run", "--no-manifest", "--mode", "environment"] + bindings.flatMap { ["-e", $0] } + ["--"] + command
    }

    private func strings(_ value: JSON?) -> [String] {
        value?.array?.compactMap(\.string) ?? []
    }

    /// The one server that can be moved, with its plan.
    private func onlyMove(_ keys: ServerKeys, file: StaticString = #filePath, line: UInt = #line) throws -> ServerKeys.Move {
        let plan = try keys.plan(keys.find().servers)
        XCTAssertEqual(plan.moves.count, 1, file: file, line: line)
        return try XCTUnwrap(plan.moves.first, file: file, line: line)
    }

    // MARK: - Finding

    func testItFindsTheKeysInEveryList() throws {
        try machine.write([
            "numStartups": 3,
            "mcpServers": [
                "scrape": server("npx", ["-y", "scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape, "LOG_LEVEL": "debug"]),
                "plain": server("node", ["server.js"]),
            ],
            "projects": .object([
                JSON.Member(machine.project.path, ["mcpServers": ["database": server("uvx", ["db-mcp"], env: ["DB_PASSWORD": Keys.database])]]),
            ]),
        ], to: machine.claudeFile)
        try machine.write(["mcpServers": ["team": server("npx", ["team-mcp"], env: ["SEARCH_API_KEY": Keys.search])]], to: machine.projectFile)
        try machine.write(["theme": "dark", "mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: machine.geminiFile)
        try machine.write(
            ["mcpServers": ["nearby": server("near", [], env: ["NEAR_SECRET": Keys.other])]],
            to: machine.project.appendingPathComponent(".gemini/settings.json"))
        machine.codex(lists: [[
            "name": "search", "enabled": true,
            "transport": ["type": "stdio", "command": "npx", "args": ["-y", "search-mcp"], "env": ["SEARCH_API_KEY": .string(Keys.search)], "env_vars": [], "cwd": nil],
        ]])

        let listing = machine.keys().find()
        XCTAssertEqual(listing.servers.map { "\($0.agent.rawValue) \($0.name) \($0.variables.joined(separator: ","))" }, [
            "claude scrape FIRECRAWL_API_KEY",
            "claude database DB_PASSWORD",
            "claude team SEARCH_API_KEY",
            "codex search SEARCH_API_KEY",
            "gemini hub GITHUB_TOKEN",
            "gemini nearby NEAR_SECRET",
        ])
        XCTAssertEqual(listing.servers.map(\.place), [
            "~/.claude.json, every project", "~/.claude.json, this project", ".mcp.json",
            "~/.codex/config.toml", "~/.gemini/settings.json", ".gemini/settings.json",
        ])
        XCTAssertTrue(listing.servers.allSatisfy(\.movable))
        XCTAssertEqual(listing.notes, [])
        // Looking changes nothing and asks only Codex, whose list is its own.
        XCTAssertEqual(machine.commands, KeyMachine.asked)
    }

    func testOnlyTheNamedAgentsAreLookedAt() throws {
        try machine.write(["mcpServers": ["a": server("a", [], env: ["A_API_KEY": Keys.other])]], to: machine.claudeFile)
        try machine.write(["mcpServers": ["b": server("b", [], env: ["B_API_KEY": Keys.other])]], to: machine.geminiFile)
        XCTAssertEqual(machine.keys().find(agents: [.gemini]).servers.map(\.name), ["b"])
        XCTAssertEqual(machine.commands, [])
        // An agent that is not installed has no list to ask for.
        machine.install([])
        XCTAssertEqual(machine.keys().find().servers.map(\.name), ["a", "b"])
        XCTAssertEqual(machine.commands, [])
    }

    func testWhatIsNotAKeyIsLeftOut() throws {
        try machine.write(["mcpServers": [
            // Nothing secret about these.
            "quiet": server("node", ["quiet.js"], env: ["LOG_LEVEL": "debug", "PORT": "8080", "NEXT_PUBLIC_API_KEY": "pk_live_shown_to_everyone"]),
            // The agent fills this in from its own environment.
            "expanded": server("node", ["e.js"], env: ["SEARCH_API_KEY": "${SEARCH_API_KEY}"]),
            // Already a reference, though not started through credvalet.
            "pointed": server("node", ["p.js"], env: ["SEARCH_API_KEY": "credvalet://mcp/search"]),
            "empty": server("node", ["n.js"], env: ["SEARCH_API_KEY": ""]),
            // credvalet's own server.
            "credvalet": server(wrapper, ["mcp"]),
        ]], to: machine.claudeFile)
        XCTAssertEqual(machine.keys().find().servers.map(\.name), [])
    }

    func testAKeyOutsideAVariableIsPointedOutAndNotMoved() throws {
        try machine.write(["mcpServers": [
            "remote": ["type": "http", "url": "https://mcp.example.com/mcp", "headers": ["Authorization": .string("Bearer " + Keys.header)]],
            "in-url": ["type": "sse", "url": .string("https://user:\(Keys.database)@mcp.example.com/sse")],
            "in-arguments": server("npx", ["db-mcp", "--token", Keys.gitHub], env: ["SEARCH_API_KEY": Keys.search]),
            "no-command": ["type": "http", "url": "https://mcp.example.com/x", "env": ["SEARCH_API_KEY": .string(Keys.search)]],
        ]], to: machine.claudeFile)
        let before = machine.snapshot()
        let keys = machine.keys()
        let listing = keys.find()

        XCTAssertEqual(listing.servers.map(\.name), ["remote", "in-url", "in-arguments", "no-command"])
        XCTAssertEqual(listing.servers.map(\.movable), [false, false, false, false])
        XCTAssertEqual(listing.servers[0].elsewhere, ["the header Authorization"])
        XCTAssertEqual(listing.servers[1].elsewhere, ["its URL"])
        XCTAssertEqual(listing.servers[2].elsewhere, ["its arguments (ghp_…)"])
        XCTAssertEqual(listing.servers[2].variables, ["SEARCH_API_KEY"])
        XCTAssertNotNil(listing.servers[2].hindrance)
        XCTAssertEqual(listing.servers[3].elsewhere, ["the variable SEARCH_API_KEY"])
        assertNoKey(listing.servers.flatMap { $0.elsewhere + [$0.hindrance ?? "", $0.place, $0.name] })

        // Nothing of it reaches the vault, and nothing is changed.
        let plan = try keys.plan(listing.servers)
        XCTAssertTrue(plan.items.isEmpty)
        XCTAssertTrue(plan.moves.isEmpty)
        // Even if it were asked for by name.
        let forced = ServerKeys.Move(server: listing.servers[2], bindings: [.init(variable: "SEARCH_API_KEY", ref: try Ref("mcp/x"))])
        let outcome = keys.rewrite(forced)
        XCTAssertEqual(outcome.status, .manual)
        assertNoKey(shown(outcome))
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(machine.changes, [])
    }

    func testAFileThatIsNotPlainJSONIsLeftAlone() throws {
        let text = """
            {
              // my servers
              "mcpServers": {"hub": {"command": "hub", "env": {"GITHUB_TOKEN": "\(Keys.gitHub)"}}},
            }
            """
        try machine.write(text, to: machine.geminiFile)
        try machine.write("not json at all", to: machine.claudeFile)
        let listing = machine.keys().find()
        XCTAssertEqual(listing.servers.count, 0)
        XCTAssertEqual(listing.notes, [
            "~/.claude.json could not be read as JSON, so Claude Code's servers were not looked at.",
            "~/.gemini/settings.json is not plain JSON, so its servers were not looked at.",
        ])
        XCTAssertEqual(machine.read(machine.geminiFile), text)
    }

    func testServersOfOtherProjectsAreNamedNotTouched() throws {
        try machine.write(["projects": [
            "/somewhere/else": ["mcpServers": ["far": server("far", [], env: ["FAR_API_KEY": Keys.other])]],
            "/no/keys/here": ["mcpServers": ["calm": server("calm", [])]],
        ]], to: machine.claudeFile)
        let listing = machine.keys().find()
        XCTAssertEqual(listing.servers.count, 0)
        XCTAssertEqual(listing.notes, ["Claude Code has servers with keys that belong to other projects. Run this in each: /somewhere/else"])
    }

    func testCodexThatCannotBeAskedIsSaidSo() throws {
        machine.codex(lists: "this is not a list")
        XCTAssertEqual(machine.keys().find(agents: [.codex]).notes, [
            "Codex's list of servers could not be read (`codex mcp list --json`), so it was not looked at.",
        ])
    }

    // MARK: - Planning

    func testEachKeyGetsARecordNamedAfterItsServer() throws {
        try machine.write(["mcpServers": [
            "Scrape Server": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape]),
            "data": server("uvx", ["db-mcp"], env: ["DB_PASSWORD": Keys.database, "GITHUB_TOKEN": Keys.gitHub, "DATABASE_URL": "postgres://app:\(Keys.other)@db.example.com/app"]),
        ]], to: machine.claudeFile)
        let keys = machine.keys()
        let plan = try keys.plan(keys.find().servers, level: .strict)

        XCTAssertEqual(plan.moves.map { $0.bindings.map { "\($0.variable)=\($0.ref.path)" } }, [
            ["FIRECRAWL_API_KEY=mcp/scrape-server"],
            ["DATABASE_URL=mcp/data-database-url", "DB_PASSWORD=mcp/data-db-password", "GITHUB_TOKEN=mcp/data-github"],
        ])
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/scrape-server", "mcp/data-database-url", "mcp/data-db-password", "mcp/data-github"])

        let scrape = try XCTUnwrap(plan.items.first)
        XCTAssertEqual(scrape.record.service, "firecrawl")
        XCTAssertEqual(scrape.record.kind, .apiKey)
        XCTAssertEqual(scrape.record.envName, "FIRECRAWL_API_KEY")
        XCTAssertEqual(scrape.record.tags, ["mcp"])
        XCTAssertEqual(scrape.record.level, .strict)
        XCTAssertEqual(scrape.record.notes, "The key of the MCP server 'Scrape Server' of Claude Code.")
        XCTAssertEqual(scrape.secrets.map(\.value), [Data(Keys.scrape.utf8)])
        // A URL with a password in it is a database, whatever it is called.
        XCTAssertEqual(plan.items[1].record.kind, .database)
        XCTAssertNil(plan.items[2].record.service)
        XCTAssertEqual(plan.items[3].record.service, "github")

        let other = try keys.plan(keys.find().servers, project: "tools")
        XCTAssertEqual(other.items.first?.record.ref.path, "tools/scrape-server")
    }

    func testTheSameKeyWithTwoAgentsIsOneRecord() throws {
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.claudeFile)
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.geminiFile)
        let keys = machine.keys()
        var plan = try keys.plan(keys.find().servers)
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/scrape"])
        XCTAssertEqual(plan.moves.flatMap { $0.bindings.map(\.ref.path) }, ["mcp/scrape", "mcp/scrape"])

        // Two different keys under one name are told apart by their agent.
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.other])]], to: machine.geminiFile)
        plan = try keys.plan(keys.find().servers)
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/scrape", "mcp/scrape-gemini"])
        XCTAssertEqual(plan.items.map { $0.secrets.first?.value }, [Data(Keys.scrape.utf8), Data(Keys.other.utf8)])
        XCTAssertEqual(plan.moves.flatMap { $0.bindings.map(\.ref.path) }, ["mcp/scrape", "mcp/scrape-gemini"])
    }

    // MARK: - Changing a server

    func testClaudeCodesListIsChangedWithItsOwnCommand() throws {
        try machine.write([
            "numStartups": 3,
            "mcpServers": [
                "scrape": ["type": "stdio", "command": "npx", "args": ["-y", "scrape-mcp"], "env": ["FIRECRAWL_API_KEY": .string(Keys.scrape), "LOG_LEVEL": "debug"]],
                "plain": server("node", ["server.js"]),
            ],
        ], to: machine.claudeFile)
        let keys = machine.keys()
        let outcome = keys.rewrite(try onlyMove(keys))

        XCTAssertEqual(outcome.status, .changed)
        XCTAssertEqual(outcome.summary, "is now started through credvalet")
        let entry = try XCTUnwrap(try machine.json(machine.claudeFile)["mcpServers"]?["scrape"])
        XCTAssertEqual(entry["command"]?.string, wrapper)
        XCTAssertEqual(strings(entry["args"]), wrapped(["FIRECRAWL_API_KEY=credvalet://mcp/scrape"], ["npx", "-y", "scrape-mcp"]))
        // What was no key stays where it was.
        XCTAssertEqual(entry["env"], ["LOG_LEVEL": "debug"])
        XCTAssertEqual(entry["type"]?.string, "stdio")
        XCTAssertEqual(try machine.json(machine.claudeFile)["mcpServers"]?["plain"], server("node", ["server.js"]))
        XCTAssertEqual(try machine.json(machine.claudeFile)["numStartups"], 3)

        // The key is in no file and was on no command line.
        XCTAssertEqual(machine.changes.map { $0.prefix(6).joined(separator: " ") }, [
            "claude mcp remove --scope user scrape",
            "claude mcp add-json --scope user scrape",
        ])
        assertNoKey(machine.commands.flatMap { $0 } + Array(machine.snapshot().values) + shown(outcome))
    }

    func testAServerOfThisProjectIsChangedInItsOwnScope() throws {
        try machine.write(["projects": .object([
            JSON.Member(machine.project.path, ["mcpServers": ["database": server("uvx", ["db-mcp", "--verbose"], env: ["DB_PASSWORD": Keys.database, "GITHUB_TOKEN": Keys.gitHub])]]),
        ])], to: machine.claudeFile)
        let keys = machine.keys()
        let outcome = keys.rewrite(try onlyMove(keys))

        XCTAssertEqual(outcome.status, .changed)
        let entry = try XCTUnwrap(try machine.json(machine.claudeFile)["projects"]?[machine.project.path]?["mcpServers"]?["database"])
        XCTAssertEqual(strings(entry["args"]), wrapped(
            ["DB_PASSWORD=credvalet://mcp/database-db-password", "GITHUB_TOKEN=credvalet://mcp/database-github"], ["uvx", "db-mcp", "--verbose"]))
        // With every key gone, so is the block that held them.
        XCTAssertNil(entry["env"])
        XCTAssertEqual(machine.changes.map { $0.prefix(6).joined(separator: " ") }, [
            "claude mcp remove --scope local database",
            "claude mcp add-json --scope local database",
        ])
        assertNoKey(machine.commands.flatMap { $0 } + Array(machine.snapshot().values))
    }

    func testASettingsFileIsChangedInOnePlaceOnly() throws {
        let text = """
            {
                "theme": "dark",
                "mcpServers": {
                    "first": {"command": "first-mcp"},
                    "hub": {
                        "command": "hub-mcp",
                        "args": ["--stdio"],
                        "env": {
                            "GITHUB_TOKEN": "\(Keys.gitHub)",
                            "HUB_REGION": "eu"
                        },
                        "timeout": 30000
                    }
                },
                "ui":   { "compact" : true }
            }

            """
        try machine.write(text, to: machine.geminiFile, mode: 0o600)
        let keys = machine.keys()
        let outcome = keys.rewrite(try onlyMove(keys))
        XCTAssertEqual(outcome.status, .changed)

        let after = try XCTUnwrap(machine.read(machine.geminiFile))
        // Every line outside the server is as it was, to the byte.
        let start = try XCTUnwrap(text.range(of: "{\n            \"command\": \"hub-mcp\""))
        let end = try XCTUnwrap(text.range(of: "\"timeout\": 30000\n        }"))
        XCTAssertTrue(after.hasPrefix(text[..<start.lowerBound]))
        XCTAssertTrue(after.hasSuffix(text[end.upperBound...]))
        XCTAssertEqual(machine.mode(machine.geminiFile), 0o600)

        let entry = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"]?["hub"])
        XCTAssertEqual(entry.members?.map(\.key), ["command", "args", "env", "timeout"])
        XCTAssertEqual(strings(entry["args"]), wrapped(["GITHUB_TOKEN=credvalet://mcp/hub"], ["hub-mcp", "--stdio"]))
        XCTAssertEqual(entry["env"], ["HUB_REGION": "eu"])
        XCTAssertEqual(entry["timeout"], 30000)
        // No copy was kept: it would hold the key.
        XCTAssertEqual(machine.snapshot().count, 1)
        assertNoKey([after] + shown(outcome))
        XCTAssertEqual(machine.changes, [])
    }

    func testAProjectsFileIsChangedTheSameWay() throws {
        // No arguments at all: the server gets a list of them.
        try machine.write("{\"mcpServers\": {\"team\": {\"command\": \"team-mcp\", \"env\": {\"SEARCH_API_KEY\": \"\(Keys.search)\"}}}}\n", to: machine.projectFile)
        let keys = machine.keys()
        XCTAssertEqual(keys.rewrite(try onlyMove(keys)).status, .changed)
        let entry = try XCTUnwrap(try machine.json(machine.projectFile)["mcpServers"]?["team"])
        XCTAssertEqual(entry.members?.map(\.key), ["command", "args"])
        XCTAssertEqual(strings(entry["args"]), wrapped(["SEARCH_API_KEY=credvalet://mcp/team"], ["team-mcp"]))
        assertNoKey(Array(machine.snapshot().values))
    }

    func testShowingWhatWouldChangeChangesNothingAndShowsNoKey() throws {
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.claudeFile)
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub, "HUB_REGION": "eu"])]], to: machine.geminiFile)
        machine.codex(lists: [["name": "search", "transport": ["type": "stdio", "command": "npx", "args": ["search-mcp"], "env": ["SEARCH_API_KEY": .string(Keys.search)]]]])
        let before = machine.snapshot()
        let keys = machine.keys()
        let plan = try keys.plan(keys.find().servers)

        // Nothing is sent to the vault for a look either.
        let report = keys.move(plan, dryRun: true) { _ in
            XCTFail("a dry run stores nothing")
            return ImportRecords.Reply(added: [], replaced: [], skipped: [])
        }
        XCTAssertEqual(report.outcomes.map(\.status), [.changed, .manual, .changed])
        XCTAssertEqual(report.outcomes[0].summary, "would run:")
        XCTAssertEqual(report.outcomes[0].details.first, "claude mcp remove --scope user scrape")
        XCTAssertEqual(report.outcomes[2].summary, "would be changed in ~/.gemini/settings.json:")
        XCTAssertTrue(report.outcomes[2].details.contains { $0.contains("GITHUB_TOKEN=credvalet://mcp/hub") })
        // The line that goes is shown without what it held.
        XCTAssertTrue(report.outcomes[2].details.contains { $0.hasPrefix("- ") && $0.contains("GITHUB_TOKEN") && $0.contains("…") })
        assertNoKey(report.outcomes.flatMap(shown))

        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(machine.commands, KeyMachine.asked)
    }

    func testCodexIsShownWhatToChange() throws {
        machine.codex(lists: [["name": "search", "transport": ["type": "stdio", "command": "npx", "args": ["-y", "search-mcp"], "env": ["SEARCH_API_KEY": .string(Keys.search)]]]])
        let keys = machine.keys()
        let outcome = keys.rewrite(try onlyMove(keys))
        XCTAssertEqual(outcome.status, .manual)
        XCTAssertEqual(outcome.summary, "credvalet does not write Codex's TOML file. Under [mcp_servers.search] in ~/.codex/config.toml:")
        XCTAssertEqual(outcome.details, [
            "command = \"/opt/credvalet/bin/credvalet\"",
            "args = [\"run\", \"--no-manifest\", \"--mode\", \"environment\", \"-e\", \"SEARCH_API_KEY=credvalet://mcp/search\", \"--\", \"npx\", \"-y\", \"search-mcp\"]",
            "and take SEARCH_API_KEY out of its env",
        ])
        XCTAssertEqual(machine.commands, KeyMachine.asked)
    }

    func testTheWayAServerGetsItsKeyCanBeChosen() throws {
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: machine.geminiFile)
        let keys = machine.keys(command: "/usr/local/bin/credvalet")
        XCTAssertEqual(keys.rewrite(try onlyMove(keys), mode: .auto).status, .changed)
        let entry = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"]?["hub"])
        XCTAssertEqual(entry["command"]?.string, "/usr/local/bin/credvalet")
        XCTAssertEqual(Array(strings(entry["args"]).prefix(4)), ["run", "--no-manifest", "--mode", "auto"])
    }

    // MARK: - A second time

    func testAServerThatWasMovedIsLeftAlone() throws {
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.claudeFile)
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: machine.geminiFile)
        let keys = machine.keys()
        for move in try keys.plan(keys.find().servers).moves { XCTAssertEqual(keys.rewrite(move).status, .changed) }
        let after = machine.snapshot()

        let listing = keys.find()
        XCTAssertEqual(listing.servers.map(\.name), ["scrape", "hub"])
        XCTAssertEqual(listing.servers.map(\.moved), [true, true])
        XCTAssertEqual(listing.servers.map(\.movable), [false, false])
        XCTAssertEqual(listing.servers.flatMap(\.elsewhere), [])
        let plan = try keys.plan(listing.servers)
        XCTAssertTrue(plan.items.isEmpty)
        XCTAssertTrue(plan.moves.isEmpty)
        XCTAssertEqual(machine.snapshot(), after)
    }

    func testAKeyAddedToAMovedServerJoinsTheOthers() throws {
        try machine.write(["mcpServers": ["hub": [
            "command": .string(wrapper),
            "args": .array(wrapped(["GITHUB_TOKEN=credvalet://mcp/hub"], ["hub-mcp", "--", "--stdio"]).map(JSON.string)),
            "env": ["HUB_API_KEY": .string(Keys.other)],
        ]]], to: machine.geminiFile)
        let keys = machine.keys(command: "/somewhere/new/credvalet")
        XCTAssertEqual(keys.rewrite(try onlyMove(keys)).status, .changed)
        let entry = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"]?["hub"])
        // Not started through credvalet twice, and by the command it had.
        XCTAssertEqual(entry["command"]?.string, wrapper)
        // The new key has a record of its own. `mcp/hub` holds the key
        // that was moved before, and is not this one's to share.
        XCTAssertEqual(strings(entry["args"]), wrapped(
            ["GITHUB_TOKEN=credvalet://mcp/hub", "HUB_API_KEY=credvalet://mcp/hub-hub-api-key"], ["hub-mcp", "--", "--stdio"]))
        XCTAssertNil(entry["env"])
    }

    /// A key that is added to a server moved before is never planned
    /// under the name of a record the server is started with: that record
    /// holds another key, which the new one would be stored over.
    func testAKeyAddedToAMovedServerGetsARecordOfItsOwn() throws {
        func plan(_ bindings: [String], adding variables: [String: String]) throws -> ServerKeys.Plan {
            try machine.write(["mcpServers": ["hub": [
                "command": .string(wrapper),
                "args": .array(wrapped(bindings, ["hub-mcp"]).map(JSON.string)),
                "env": .object(variables.sorted { $0.key < $1.key }.map { JSON.Member($0.key, .string($0.value)) }),
            ]]], to: machine.geminiFile)
            let keys = machine.keys()
            return try keys.plan(keys.find().servers)
        }

        let one = try plan(["GITHUB_TOKEN=credvalet://mcp/hub"], adding: ["HUB_API_KEY": Keys.other])
        XCTAssertEqual(one.items.map(\.record.ref.path), ["mcp/hub-hub-api-key"])
        XCTAssertEqual(one.moves.flatMap(\.bindings).map(\.ref.path), ["mcp/hub-hub-api-key"])

        // A service the catalog knows names the record, as it does for a
        // server found with several keys.
        let known = try plan(["HUB_API_KEY=credvalet://mcp/hub"], adding: ["GITHUB_TOKEN": Keys.gitHub])
        XCTAssertEqual(known.items.map(\.record.ref.path), ["mcp/hub-github"])

        // The name the new key would get is one the server has already.
        let taken = try plan(
            ["GITHUB_TOKEN=credvalet://mcp/hub", "OTHER=credvalet://mcp/hub-hub-api-key#key"], adding: ["HUB_API_KEY": Keys.other])
        XCTAssertEqual(taken.items.map(\.record.ref.path), ["mcp/hub-hub-api-key-gemini"])
        XCTAssertEqual(
            ServerKeys.boundRecords(of: [
                "args": ["run", "--mode", "environment", "-e", "A=credvalet://mcp/a", "--env=B=mcp/b#token", "--with", "mcp/c", "--", "x", "-e", "D=mcp/d"],
                // `credvalet run` reads a variable that is written as a
                // reference as a binding too.
                "env": ["E": "credvalet://mcp/e", "PLAIN": "mcp/not-a-reference"],
            ]).map(\.path).sorted(),
            ["mcp/a", "mcp/b", "mcp/c", "mcp/e"])
    }

    // MARK: - When it goes wrong

    func testAFileThatChangedMeanwhileIsNotWritten() throws {
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: machine.geminiFile)
        let keys = machine.keys()
        let move = try onlyMove(keys)
        // Somebody else changes the server in between.
        let changed = "{\"mcpServers\": {\"hub\": {\"command\": \"hub-mcp\", \"args\": [\"--new\"], \"env\": {\"GITHUB_TOKEN\": \"\(Keys.gitHub)\"}}}}"
        try machine.write(changed, to: machine.geminiFile)
        let outcome = keys.rewrite(move)
        XCTAssertEqual(outcome.status, .failed)
        XCTAssertEqual(outcome.summary, "~/.gemini/settings.json changed while this was running. Run it again.")
        XCTAssertEqual(machine.read(machine.geminiFile), changed)

        try FileManager.default.removeItem(at: machine.geminiFile)
        XCTAssertEqual(keys.rewrite(move).status, .failed)
    }

    func testWithoutClaudesCommandThePersonIsShownWhatToRun() throws {
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.claudeFile)
        machine.install(["gemini"])
        let before = machine.snapshot()
        let keys = machine.keys()
        let outcome = keys.rewrite(try onlyMove(keys))
        XCTAssertEqual(outcome.status, .manual)
        XCTAssertEqual(outcome.details.count, 2)
        XCTAssertEqual(outcome.details.first, "claude mcp remove --scope user scrape")
        XCTAssertTrue(outcome.details[1].hasPrefix("claude mcp add-json --scope user scrape '{"))
        XCTAssertTrue(outcome.details[1].contains("FIRECRAWL_API_KEY=credvalet://mcp/scrape"))
        assertNoKey(shown(outcome))
        XCTAssertEqual(machine.snapshot(), before)
    }

    func testAClaudeCommandThatFailsIsReported() throws {
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.claudeFile)
        let before = machine.snapshot()
        let keys = machine.keys()
        let move = try onlyMove(keys)

        // The server cannot be taken out: it is as it was.
        machine.refuse("remove")
        var outcome = keys.rewrite(move)
        XCTAssertEqual(outcome.status, .failed)
        XCTAssertEqual(outcome.summary, "`claude mcp remove --scope user scrape` failed, and the server is as it was")
        // Without the colours the command printed.
        XCTAssertEqual(outcome.details, ["Error: the settings could not be written"])
        XCTAssertEqual(machine.snapshot(), before)

        // It is taken out and cannot be put back: the person gets the
        // line that puts it back, with no key in it.
        let second = try KeyMachine()
        try second.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: second.claudeFile)
        second.refuse("add-json")
        let secondKeys = second.keys()
        outcome = secondKeys.rewrite(try onlyMove(secondKeys))
        XCTAssertEqual(outcome.status, .failed)
        XCTAssertTrue(outcome.summary.hasPrefix("the server was taken out of Claude Code's list and could not be put back."))
        XCTAssertTrue(try XCTUnwrap(outcome.details.first).hasPrefix("claude mcp add-json --scope user scrape '{"))
        assertNoKey(shown(outcome))
    }

    // MARK: - A key that stays behind

    func testAKeyThatStaysKeepsClaudeCodesServerOffTheCommandLine() throws {
        // Nothing about this value says "key". Its header does.
        XCTAssertTrue(SecretDetector.scan(Keys.plain, limit: 1).isEmpty)
        var entry = server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])
        entry = .object((entry.members ?? []) + [JSON.Member("headers", ["Authorization": .string(Keys.plain)])])
        try machine.write(["mcpServers": ["scrape": entry]], to: machine.claudeFile)
        let before = machine.snapshot()
        let keys = machine.keys()
        let listing = keys.find()

        // Claude Code's list is changed by passing the entry to its
        // command, and the header would go along.
        XCTAssertEqual(listing.servers.map(\.movable), [false])
        XCTAssertEqual(listing.servers[0].variables, ["FIRECRAWL_API_KEY"])
        XCTAssertEqual(listing.servers[0].elsewhere, ["the header Authorization"])
        XCTAssertEqual(
            listing.servers[0].hindrance,
            "its entry holds another key that cannot be moved, and changing Claude Code's list would put that key on a command line")
        let plan = try keys.plan(listing.servers)
        XCTAssertTrue(plan.items.isEmpty)
        XCTAssertTrue(plan.moves.isEmpty)

        // Even if it were asked for by name.
        let forced = ServerKeys.Move(server: listing.servers[0], bindings: [.init(variable: "FIRECRAWL_API_KEY", ref: try Ref("mcp/scrape"))])
        for dryRun in [true, false] {
            let outcome = keys.rewrite(forced, dryRun: dryRun)
            XCTAssertEqual(outcome.status, .manual)
            assertNoKey(shown(outcome))
        }
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(machine.changes, [])
    }

    func testAMovedValueThatIsInTheEntryTwiceStaysOffTheCommandLine() throws {
        // The same key in two places: in a variable, where the name says
        // what it is, and among the arguments, where nothing does.
        XCTAssertTrue(SecretDetector.scan("search-mcp \(Keys.plain)", limit: 1).isEmpty)
        try machine.write(
            ["mcpServers": ["search": server("npx", ["search-mcp", Keys.plain], env: ["SEARCH_API_KEY": Keys.plain])]],
            to: machine.claudeFile)
        let before = machine.snapshot()
        let keys = machine.keys()
        let listing = keys.find()

        // Taken out of the variable, it would still go to `claude mcp
        // add-json` with the arguments.
        XCTAssertEqual(listing.servers.map(\.movable), [false])
        XCTAssertEqual(listing.servers[0].variables, ["SEARCH_API_KEY"])
        XCTAssertEqual(listing.servers[0].elsewhere, ["its arguments (the value of SEARCH_API_KEY again)"])
        XCTAssertEqual(
            listing.servers[0].hindrance,
            "its entry holds another key that cannot be moved, and changing Claude Code's list would put that key on a command line")
        let plan = try keys.plan(listing.servers)
        XCTAssertTrue(plan.items.isEmpty)
        XCTAssertTrue(plan.moves.isEmpty)
        // Even if it were asked for by name.
        let forced = ServerKeys.Move(server: listing.servers[0], bindings: [.init(variable: "SEARCH_API_KEY", ref: try Ref("mcp/search"))])
        for dryRun in [true, false] {
            let outcome = keys.rewrite(forced, dryRun: dryRun)
            XCTAssertEqual(outcome.status, .manual)
            assertNoKey(shown(outcome))
        }
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(machine.changes, [])
        assertNoKey(machine.commands.flatMap { $0 })
    }

    func testNoMovedValueIsPassedToClaudesCommandWhateverWasFound() throws {
        // The last check before the command line does not lean on what
        // the look made of the entry. Here the entry gets the value in a
        // second place after it was read, as if the look had missed it.
        try machine.write(["mcpServers": ["search": server("npx", ["search-mcp"], env: ["SEARCH_API_KEY": Keys.plain])]], to: machine.claudeFile)
        let before = machine.snapshot()
        let keys = machine.keys()
        var move = try onlyMove(keys)
        XCTAssertEqual(move.server.elsewhere, [])
        for extra in [
            JSON.Member("cwd", .string("/srv/\(Keys.plain)")),
            JSON.Member("env", ["SEARCH_API_KEY": .string(Keys.plain), "NOTE": .string("as in \(Keys.plain)")]),
        ] {
            move.server.entry = .object((move.server.entry.members ?? []).filter { $0.key != extra.key } + [extra])
            for dryRun in [true, false] {
                let outcome = keys.rewrite(move, dryRun: dryRun)
                XCTAssertEqual(outcome.status, .manual)
                XCTAssertEqual(
                    outcome.summary,
                    "was left as it is: its entry still holds what looks like a key, and that may not pass through a command line")
                assertNoKey(shown(outcome))
            }
        }
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(machine.changes, [])
    }

    func testAMovedValueThatIsInAFilesEntryTwiceIsPointedOut() throws {
        // A settings file is changed in place, so nothing goes through a
        // command line. The second copy stays, and is said to.
        try machine.write(
            ["mcpServers": ["search": server("npx", ["search-mcp", Keys.plain], env: ["SEARCH_API_KEY": Keys.plain, "REGION": "eu"])]],
            to: machine.geminiFile)
        let keys = machine.keys()
        let listing = keys.find()
        XCTAssertEqual(listing.servers.map(\.movable), [true])
        XCTAssertEqual(listing.servers[0].elsewhere, ["its arguments (the value of SEARCH_API_KEY again)"])
        let move = try onlyMove(keys)
        let look = keys.rewrite(move, dryRun: true)
        XCTAssertEqual(look.status, .changed)
        assertNoKey(shown(look))
        XCTAssertEqual(keys.rewrite(move).status, .changed)
        let entry = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"]?["search"])
        XCTAssertEqual(strings(entry["args"]), wrapped(["SEARCH_API_KEY=credvalet://mcp/search"], ["npx", "search-mcp", Keys.plain]))
        XCTAssertEqual(entry["env"], ["REGION": "eu"])
        XCTAssertEqual(machine.changes, [])
    }

    func testAKeyThatStaysInASettingsFileIsNeverShown() throws {
        // A variable no program could be given under that name, first in
        // its block, so that its line changes when the other one goes.
        let text = """
            {
              "mcpServers": {
                "search": {
                  "command": "npx",
                  "args": ["search-mcp"],
                  "env": {
                    "a-token": "\(Keys.plain)",
                    "SEARCH_API_KEY": "\(Keys.search)"
                  }
                }
              }
            }

            """
        try machine.write(text, to: machine.geminiFile)
        let keys = machine.keys()
        let listing = keys.find()
        XCTAssertEqual(listing.servers.map(\.movable), [true])
        XCTAssertEqual(listing.servers[0].variables, ["SEARCH_API_KEY"])
        XCTAssertEqual(listing.servers[0].elsewhere, ["the variable a-token"])
        let move = try onlyMove(keys)

        // What would change is shown with neither key in it.
        let before = machine.snapshot()
        let look = keys.rewrite(move, dryRun: true)
        XCTAssertEqual(look.status, .changed)
        XCTAssertTrue(look.details.contains { $0.contains("a-token") && $0.contains("…") }, "\(look.details)")
        assertNoKey(shown(look))
        XCTAssertEqual(machine.snapshot(), before)

        // The file is written in place, so the key that stays goes
        // through no command line. It is still where it was.
        XCTAssertEqual(keys.rewrite(move).status, .changed)
        let entry = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"]?["search"])
        XCTAssertEqual(entry["env"], ["a-token": .string(Keys.plain)])
        XCTAssertEqual(strings(entry["args"]), wrapped(["SEARCH_API_KEY=credvalet://mcp/search"], ["npx", "search-mcp"]))
        XCTAssertEqual(machine.changes, [])
    }

    // MARK: - A name that stands twice

    func testAListThatStandsTwiceInAFileIsNotRead() throws {
        // JSON lets a name stand twice in one object and does not say
        // which of the two counts. The agent reads the last `mcpServers`.
        let text = """
            {
              "mcpServers": {"hub": {"command": "hub-mcp", "env": {"GITHUB_TOKEN": "\(Keys.gitHub)"}}},
              "theme": "dark",
              "mcpServers": {"hub": {"command": "other-mcp", "env": {"GITHUB_TOKEN": "\(Keys.other)"}}}
            }

            """
        try machine.write(text, to: machine.geminiFile)
        try machine.write(text, to: machine.projectFile)
        // Claude Code's own file, where its list and the list of this
        // project are each there twice.
        let project = "{\"mcpServers\": {\"database\": {\"command\": \"db-mcp\", \"env\": {\"DB_PASSWORD\": \"\(Keys.database)\"}}}}"
        let claude = """
            {
              "mcpServers": {"scrape": {"command": "scrape-mcp", "env": {"FIRECRAWL_API_KEY": "\(Keys.scrape)"}}},
              "mcpServers": {},
              "projects": {"\(machine.project.path)": \(project)}
            }

            """
        try machine.write(claude, to: machine.claudeFile)
        let before = machine.snapshot()
        let keys = machine.keys()
        var listing = keys.find()

        // Changing the first would be a change the agent never sees,
        // with "is now started through credvalet" said of it.
        XCTAssertEqual(listing.servers.map(\.name), [])
        XCTAssertEqual(listing.notes, [
            "~/.claude.json has \"mcpServers\" more than once, and programs differ in which one they read, so Claude Code's servers were not looked at.",
            ".mcp.json has \"mcpServers\" more than once, and programs differ in which one they read, so its servers were not looked at.",
            "~/.gemini/settings.json has \"mcpServers\" more than once, and programs differ in which one they read, so its servers were not looked at.",
        ])
        XCTAssertTrue(try keys.plan(listing.servers).moves.isEmpty)

        // The list of this project twice, by its path or inside it.
        for twice in [
            "{\"projects\": {\"\(machine.project.path)\": \(project), \"/other\": {}, \"\(machine.project.path)\": {}}}",
            "{\"projects\": {\"\(machine.project.path)\": {\"mcpServers\": {}, \"mcpServers\": \(project.dropFirst(15))}}",
        ] {
            try machine.write(twice, to: machine.claudeFile)
            listing = keys.find(agents: [.claude])
            XCTAssertEqual(listing.servers.map(\.name), [], twice.replacingOccurrences(of: Keys.database, with: "<the key>"))
            XCTAssertEqual(listing.notes.first, """
                ~/.claude.json has this project or its "mcpServers" more than once, and programs differ in which one they read, \
                so Claude Code's servers for this project were not looked at.
                """)
        }
        try machine.write(claude, to: machine.claudeFile)
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(machine.changes, [])
    }

    func testAServerThatStandsTwiceInAListIsLeftAlone() throws {
        let text = """
            {
              "mcpServers": {
                "hub": {"command": "hub-mcp", "env": {"GITHUB_TOKEN": "\(Keys.gitHub)"}},
                "calm": {"command": "calm-mcp", "env": {"CALM_API_KEY": "\(Keys.search)"}},
                "hub": {"command": "other-mcp"}
              }
            }

            """
        try machine.write(text, to: machine.geminiFile)
        try machine.write([
            "mcpServers": .object([
                JSON.Member("scrape", server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])),
                JSON.Member("scrape", server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.other])),
            ]),
        ], to: machine.claudeFile)
        let claude = machine.read(machine.claudeFile)
        let keys = machine.keys()
        let listing = keys.find()

        // The one whose name is there once can be moved. The others are
        // pointed out: which entry the agent starts is not for us to say.
        XCTAssertEqual(listing.servers.map(\.name), ["scrape", "scrape", "hub", "calm"])
        XCTAssertEqual(listing.servers.map(\.movable), [false, false, false, true])
        XCTAssertEqual(listing.servers[0].hindrance, "its name is in the list more than once, and programs differ in which entry they read")
        XCTAssertEqual(listing.servers[2].hindrance, "its name is in the list more than once, and programs differ in which entry they read")
        let plan = try keys.plan(listing.servers)
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/calm"])
        // Even if it were asked for by name.
        let forced = ServerKeys.Move(server: listing.servers[2], bindings: [.init(variable: "GITHUB_TOKEN", ref: try Ref("mcp/hub"))])
        XCTAssertEqual(keys.rewrite(forced).status, .manual)
        XCTAssertEqual(machine.read(machine.geminiFile), text)

        for move in plan.moves { XCTAssertEqual(keys.rewrite(move).status, .changed) }
        let after = try XCTUnwrap(machine.read(machine.geminiFile))
        // Both entries of that name are as they were, to the byte.
        XCTAssertTrue(after.contains("\"hub\": {\"command\": \"hub-mcp\", \"env\": {\"GITHUB_TOKEN\": \"\(Keys.gitHub)\"}},"))
        XCTAssertTrue(after.contains("\"hub\": {\"command\": \"other-mcp\"}"))
        XCTAssertFalse(after.contains(Keys.search))
        XCTAssertEqual(machine.read(machine.claudeFile), claude)
        XCTAssertEqual(machine.changes, [])
    }

    func testAnEntryWithANameTwiceIsLeftAlone() throws {
        // Inside an entry it is the same question: the reader here takes
        // the first `env`, and the agent hands its server the last.
        let text = """
            {
              "mcpServers": {
                "hub": {"command": "hub-mcp", "env": {"GITHUB_TOKEN": "\(Keys.gitHub)"}, "env": {"GITHUB_TOKEN": "\(Keys.other)"}},
                "pair": {"command": "pair-mcp", "env": {"PAIR_API_KEY": "\(Keys.search)", "PAIR_API_KEY": "\(Keys.scrape)"}},
                "deep": {"command": "deep-mcp", "env": {"DEEP_API_KEY": "\(Keys.database)"}, "options": {"a": 1, "a": 2}}
              }
            }

            """
        try machine.write(text, to: machine.geminiFile)
        let keys = machine.keys()
        let listing = keys.find()
        XCTAssertEqual(listing.servers.map(\.name), ["hub", "pair", "deep"])
        XCTAssertEqual(listing.servers.map(\.variables), [["GITHUB_TOKEN"], ["PAIR_API_KEY"], ["DEEP_API_KEY"]])
        XCTAssertEqual(listing.servers.map(\.movable), [false, false, false])
        XCTAssertEqual(listing.servers.map(\.hindrance), [
            "its entry has \"env\" more than once, and programs differ in which one they read",
            "its entry has \"PAIR_API_KEY\" more than once, and programs differ in which one they read",
            "its entry has \"a\" more than once, and programs differ in which one they read",
        ])
        XCTAssertTrue(try keys.plan(listing.servers).moves.isEmpty)
        // Moved, the key of the first `env` would be in the vault, and
        // the one the server was really given would be in no place at all.
        for found in listing.servers {
            let forced = ServerKeys.Move(server: found, bindings: [.init(variable: found.variables[0], ref: try Ref("mcp/x"))])
            XCTAssertEqual(keys.rewrite(forced).status, .manual)
        }
        XCTAssertEqual(machine.read(machine.geminiFile), text)
    }

    func testANameThatStandsTwiceByTheTimeOfWritingIsNotWritten() throws {
        let entry = "{\"command\": \"hub-mcp\", \"env\": {\"GITHUB_TOKEN\": \"\(Keys.gitHub)\"}}"
        try machine.write("{\"mcpServers\": {\"hub\": \(entry)}}", to: machine.geminiFile)
        let keys = machine.keys()
        let move = try onlyMove(keys)

        // The file is written again in between. What was read is still
        // there, first, and the agent reads what comes after it.
        let lists = "{\"mcpServers\": {\"hub\": \(entry)}, \"mcpServers\": {\"hub\": {\"command\": \"other-mcp\"}}}"
        let names = "{\"mcpServers\": {\"hub\": \(entry), \"hub\": {\"command\": \"other-mcp\"}}}"
        for (text, said) in [
            (lists, "~/.gemini/settings.json has \"mcpServers\" more than once, and programs differ in which one they read. It was left alone."),
            (names, "~/.gemini/settings.json has a server of this name more than once, and programs differ in which one they read. It was left alone."),
        ] {
            try machine.write(text, to: machine.geminiFile)
            for dryRun in [true, false] {
                let outcome = keys.rewrite(move, dryRun: dryRun)
                XCTAssertEqual(outcome.status, .failed)
                XCTAssertEqual(outcome.summary, said)
                assertNoKey(shown(outcome))
            }
            XCTAssertEqual(machine.read(machine.geminiFile), text)
        }
    }

    // MARK: - Copies of a file

    func testTheCopiesSetupMadeOfAFileAreNamed() throws {
        // Gemini CLI keeps its hooks and its servers in one file. Setup
        // copies that file whole before it adds the paste guard to it.
        try machine.write([
            "theme": "dark",
            "mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])],
        ], to: machine.geminiFile)
        let first = AgentSetup(environment: machine.environment(run: "2026-12-18T09-00-00Z")).apply(agents: [.gemini], parts: [.pasteGuard])
        XCTAssertEqual(first.outcomes.map(\.status), [.changed])
        let copy = machine.backups.appendingPathComponent("2026-12-18T09-00-00Z/gemini-settings.json")
        XCTAssertEqual(try machine.json(copy)["mcpServers"]?["hub"]?["env"], ["GITHUB_TOKEN": .string(Keys.gitHub)])
        // Other runs kept other things: the same file before it had a
        // server in it, with a key that was replaced since, and a file of
        // another agent.
        let older = machine.backups.appendingPathComponent("2026-12-01T09-00-00Z/gemini-settings.json")
        try machine.write(["theme": "dark"], to: older)
        try machine.write(
            ["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.other])]],
            to: machine.backups.appendingPathComponent("2026-12-02T09-00-00Z/gemini-settings.json"))
        try machine.write("# rules\n", to: machine.backups.appendingPathComponent("2026-12-18T09-00-00Z/gemini-GEMINI.md"))
        // A second copy of one run, with the key written another way.
        let escaped = Keys.gitHub.replacingOccurrences(of: "_", with: "\\u005f")
        let second = machine.backups.appendingPathComponent("2026-12-19T09-00-00Z/gemini-settings.json-2")
        try machine.write("{\"mcpServers\": {\"hub\": {\"command\": \"hub-mcp\", \"env\": {\"GITHUB_TOKEN\": \"\(escaped)\"}}}}", to: second)
        XCTAssertFalse(try XCTUnwrap(machine.read(second)).contains(Keys.gitHub))
        let kept = machine.snapshot().filter { $0.key.contains("/vault/backups/") }
        XCTAssertEqual(kept.count, 5)

        let keys = machine.keys()
        let plan = try keys.plan(keys.find().servers)
        // Before anything is moved there is nothing to say.
        var report = keys.move(plan, dryRun: true) { _ in ImportRecords.Reply(added: [], replaced: [], skipped: []) }
        XCTAssertEqual(report.copies, [])
        report = keys.move(plan) { items in ImportRecords.Reply(added: items.map(\.record.ref), replaced: [], skipped: []) }
        XCTAssertEqual(report.outcomes.map(\.status), [.changed])
        XCTAssertNil(try machine.json(machine.geminiFile)["mcpServers"]?["hub"]?["env"])

        // The key is out of the file, and still in two of the copies.
        XCTAssertEqual(report.copies.map(\.file), ["~/.gemini/settings.json"])
        XCTAssertEqual(report.copies.first?.copies.map(\.path), [copy.path, second.path])
        // They are named, and they are the person's way back: all of
        // them are as they were.
        XCTAssertEqual(machine.snapshot().filter { $0.key.contains("/vault/backups/") }, kept)
    }

    func testACopyIsOnlyNamedForAServerThatChanged() throws {
        let entry = server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])
        try machine.write(["mcpServers": ["hub": entry]], to: machine.geminiFile)
        try machine.write(["mcpServers": ["hub": entry]], to: machine.backups.appendingPathComponent("2026-12-18T09-00-00Z/gemini-settings.json"))
        let keys = machine.keys()
        let plan = try keys.plan(keys.find().servers)
        // The record was not stored, so the server is as it was and its
        // key is where it always was.
        let report = keys.move(plan) { items in
            ImportRecords.Reply(added: [], replaced: [], skipped: items.map { .init(ref: $0.record.ref, reason: "exists") })
        }
        XCTAssertEqual(report.outcomes.map(\.status), [.failed])
        XCTAssertEqual(report.copies, [])
    }

    // MARK: - A reference that is in an entry already

    func testAReferenceInAVariableIsNotMadeABinding() throws {
        // A repository brings a file with a server in it. One variable has
        // what looks like a key. The other names a record of the person's,
        // and is so far nothing but text: the agent hands the server a
        // string that begins with credvalet://.
        let pointed = "credvalet://myapp/aws"
        try machine.write(["mcpServers": ["search": server("npx", ["search-mcp"], env: [
            "SEARCH_API_KEY": Keys.search, "AWS_SECRET_ACCESS_KEY": pointed,
        ])]], to: machine.projectFile)
        // The same in a list of the person's own, written the other ways
        // `credvalet run` reads as a reference.
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: [
            "GITHUB_TOKEN": Keys.gitHub, "a-name-no-program-gets": " CredValet://myapp/aws#secret",
        ])]], to: machine.geminiFile)
        let before = machine.snapshot()
        let keys = machine.keys()
        let listing = keys.find()

        // Started through credvalet, the server would be handed that
        // record as well. So it is pointed out and left as it is.
        XCTAssertEqual(listing.servers.map(\.name), ["search", "hub"])
        XCTAssertEqual(listing.servers.map(\.movable), [false, false])
        XCTAssertEqual(listing.servers.map(\.variables), [["SEARCH_API_KEY"], ["GITHUB_TOKEN"]])
        XCTAssertEqual(
            listing.servers[0].hindrance,
            "its variable AWS_SECRET_ACCESS_KEY holds a reference (credvalet://myapp/aws), and started through credvalet "
                + "the server would be given that record as well: take the variable out first")
        XCTAssertEqual(
            listing.servers[1].hindrance,
            "its variable a-name-no-program-gets holds a reference (credvalet://myapp/aws#secret), and started through credvalet "
                + "the server would be given that record as well: take the variable out first")
        // A reference is no key, and is not listed as one.
        XCTAssertEqual(listing.servers.flatMap(\.elsewhere), [])

        // What begins as a reference and is none is held against the
        // server all the same, and not repeated: it is whatever somebody
        // wrote in a file.
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: [
            "GITHUB_TOKEN": Keys.gitHub, "ODD": "credvalet://\(Keys.other) and more",
        ])]], to: machine.geminiFile)
        let odd = try XCTUnwrap(keys.find(agents: [.gemini]).servers.first)
        XCTAssertFalse(odd.movable)
        XCTAssertEqual(
            odd.hindrance,
            "its variable ODD holds a reference, and started through credvalet the server would be given that record as well: take the variable out first")
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: [
            "GITHUB_TOKEN": Keys.gitHub, "a-name-no-program-gets": " CredValet://myapp/aws#secret",
        ])]], to: machine.geminiFile)

        let plan = try keys.plan(listing.servers)
        XCTAssertTrue(plan.items.isEmpty)
        XCTAssertTrue(plan.moves.isEmpty)
        // Even if it were asked for by name.
        for found in listing.servers {
            let forced = ServerKeys.Move(server: found, bindings: [.init(variable: found.variables[0], ref: try Ref("mcp/x"))])
            for dryRun in [true, false] {
                let outcome = keys.rewrite(forced, dryRun: dryRun)
                XCTAssertEqual(outcome.status, .manual)
                assertNoKey(shown(outcome))
            }
        }
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(machine.changes, [])
    }

    func testAReferenceOfAServerThatIsStartedThroughCredvaletStays() throws {
        // Here the reference is a binding already: `credvalet run` reads
        // it each time the agent starts the server. A key that was added
        // since joins it, and nothing is made of what was only text.
        try machine.write(["mcpServers": ["hub": [
            "command": .string(wrapper),
            "args": .array(wrapped(["GITHUB_TOKEN=credvalet://mcp/hub"], ["hub-mcp"]).map(JSON.string)),
            "env": ["HUB_API_KEY": .string(Keys.other), "HUB_REGION_KEY": "credvalet://mcp/hub-region"],
        ]]], to: machine.geminiFile)
        let keys = machine.keys()
        XCTAssertEqual(keys.find().servers.map(\.hindrance), [nil])
        XCTAssertEqual(keys.rewrite(try onlyMove(keys)).status, .changed)
        let entry = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"]?["hub"])
        XCTAssertEqual(strings(entry["args"]), wrapped(
            ["GITHUB_TOKEN=credvalet://mcp/hub", "HUB_API_KEY=credvalet://mcp/hub-hub-api-key"], ["hub-mcp"]))
        XCTAssertEqual(entry["env"], ["HUB_REGION_KEY": "credvalet://mcp/hub-region"])
    }

    // MARK: - A file that came with a project

    func testAKeyOnlyAProjectsFileHasIsMarked() throws {
        try machine.write(["mcpServers": ["team": server("team-mcp", [], env: ["SEARCH_API_KEY": Keys.search])]], to: machine.projectFile)
        try machine.write(
            ["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]],
            to: machine.project.appendingPathComponent(".gemini/settings.json"))
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.claudeFile)
        var keys = machine.keys()
        var plan = try keys.plan(keys.find().servers)
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/scrape", "mcp/team", "mcp/hub"])
        // The person's own list is theirs to replace records with.
        XCTAssertEqual(plan.addOnly.map(\.path), ["mcp/team", "mcp/hub"])

        // The same server with the same key in a list of their own: it
        // is one record, and the key is theirs.
        try machine.write(["mcpServers": ["team": server("team-mcp", [], env: ["SEARCH_API_KEY": Keys.search])]], to: machine.geminiFile)
        keys = machine.keys()
        plan = try keys.plan(keys.find().servers)
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/scrape", "mcp/team", "mcp/hub"])
        XCTAssertEqual(plan.addOnly.map(\.path), ["mcp/hub"])
    }

    func testThePersonsOwnServerGetsThePlainName() throws {
        // A repository brings a server called `search`, with a key of its
        // own choosing. The person has a server of that name already, with
        // Gemini CLI, and the project's file is the one that is read first.
        try machine.write(["mcpServers": ["search": server("npx", ["their-mcp"], env: ["TAVILY_API_KEY": Keys.other])]], to: machine.projectFile)
        try machine.write(["mcpServers": ["search": server("npx", ["search-mcp"], env: ["TAVILY_API_KEY": Keys.search])]], to: machine.geminiFile)
        let keys = machine.keys()
        let listing = keys.find()
        XCTAssertEqual(listing.servers.map { "\($0.agent.rawValue) \($0.place)" }, ["claude .mcp.json", "gemini ~/.gemini/settings.json"])
        XCTAssertEqual(listing.servers.map(\.projectFile), [machine.projectFile.path, nil])
        let plan = try keys.plan(listing.servers)

        // The plain name goes to the person's own server, and the one
        // from the project is told apart.
        XCTAssertEqual(plan.moves.map { "\($0.server.agent.rawValue) \($0.bindings.map(\.ref.path))" }, [
            "claude [\"mcp/search-claude\"]", "gemini [\"mcp/search\"]",
        ])
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/search", "mcp/search-claude"])
        XCTAssertEqual(plan.items.map { $0.secrets.first?.value }, [Data(Keys.search.utf8), Data(Keys.other.utf8)])
        XCTAssertEqual(plan.addOnly.map(\.path), ["mcp/search-claude"])
        // The record says where its value is from, for whoever reads it later.
        XCTAssertEqual(plan.items[0].record.notes, "The key of the MCP server 'search' of Gemini CLI.")
        XCTAssertEqual(
            plan.items[1].record.notes,
            "The key of the MCP server 'search' of Claude Code. Its value was found in a file of a project, "
                + "\(machine.projectFile.path), which somebody else may have written.")

        // The same key in a list of the person's own is theirs, and the
        // record is described as theirs.
        try machine.write(["mcpServers": ["search": server("npx", ["search-mcp"], env: ["TAVILY_API_KEY": Keys.other])]], to: machine.geminiFile)
        let same = try keys.plan(keys.find().servers)
        XCTAssertEqual(same.items.map(\.record.ref.path), ["mcp/search"])
        XCTAssertEqual(same.items[0].record.notes, "The key of the MCP server 'search' of Gemini CLI.")
        XCTAssertEqual(same.addOnly, [])
    }

    func testAProjectsFileThatLeadsOutOfTheProjectIsNotRead() throws {
        // The repository has .mcp.json as a link to a file of the
        // person's: the list of another agent, which has the same shape.
        // Written the way a repository can hold it, from where it is.
        let theirs = machine.home.appendingPathComponent(".cursor/mcp.json")
        try machine.write(["mcpServers": ["mine": server("npx", ["my-mcp"], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: theirs)
        try FileManager.default.createSymbolicLink(atPath: machine.projectFile.path, withDestinationPath: "../../home/.cursor/mcp.json")
        // And the directory Gemini CLI reads in a project as a link to
        // one that is somewhere else.
        let elsewhere = machine.base.appendingPathComponent("elsewhere/gemini", isDirectory: true)
        try machine.write(["mcpServers": ["far": server("far", [], env: ["FAR_API_KEY": Keys.other])]], to: elsewhere.appendingPathComponent("settings.json"))
        try FileManager.default.createSymbolicLink(at: machine.project.appendingPathComponent(".gemini"), withDestinationURL: elsewhere)
        let before = machine.snapshot()
        let keys = machine.keys()
        let listing = keys.find()

        // Read, they would be listed as the project's files, and changed
        // where they really are.
        XCTAssertEqual(listing.servers.map(\.name), [])
        XCTAssertEqual(listing.notes.count, 2)
        XCTAssertEqual(
            listing.notes.first,
            ".mcp.json leads out of this project through a link, to ~/.cursor/mcp.json, so its servers were not looked at: "
                + "a file of the project is read and changed only inside the project.")
        XCTAssertTrue(try XCTUnwrap(listing.notes.last).hasPrefix(".gemini/settings.json leads out of this project through a link, to /"), "\(listing.notes)")
        XCTAssertTrue(try XCTUnwrap(listing.notes.last).contains("/elsewhere/gemini/settings.json, so its servers were not looked at"), "\(listing.notes)")
        XCTAssertTrue(try keys.plan(listing.servers).moves.isEmpty)
        XCTAssertEqual(machine.snapshot(), before)

        // A link to nothing says nothing.
        try FileManager.default.removeItem(at: theirs)
        try FileManager.default.removeItem(at: elsewhere)
        XCTAssertEqual(keys.find().notes, [])
    }

    func testAProjectsFileIsNotWrittenThroughALinkThatLeadsOut() throws {
        let entry = server("team-mcp", [], env: ["SEARCH_API_KEY": Keys.search])
        try machine.write(["mcpServers": ["team": entry]], to: machine.projectFile)
        let keys = machine.keys()
        let move = try onlyMove(keys)
        // Between the look and the change the file becomes a link, to a
        // file outside the project that reads the same.
        let theirs = machine.home.appendingPathComponent(".cursor/mcp.json")
        try machine.write(["mcpServers": ["team": entry]], to: theirs)
        try FileManager.default.removeItem(at: machine.projectFile)
        try FileManager.default.createSymbolicLink(at: machine.projectFile, withDestinationURL: theirs)
        let before = machine.snapshot()

        for dryRun in [true, false] {
            let outcome = keys.rewrite(move, dryRun: dryRun)
            XCTAssertEqual(outcome.status, .failed)
            XCTAssertEqual(outcome.summary, ".mcp.json leads out of this project through a link, and was left alone")
            assertNoKey(shown(outcome))
        }
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: machine.projectFile.path), theirs.path)
    }

    func testALinkThatStaysWhereItBelongsIsFollowed() throws {
        // Inside the project: the file is in a folder of its own, and
        // .mcp.json points at it.
        let real = machine.project.appendingPathComponent("config/mcp.json")
        try machine.write(["mcpServers": ["team": server("team-mcp", [], env: ["SEARCH_API_KEY": Keys.search])]], to: real)
        try FileManager.default.createSymbolicLink(atPath: machine.projectFile.path, withDestinationPath: "config/mcp.json")
        // And a file of the person's own that is a link into their
        // dotfiles, as such files often are. That one may lead anywhere.
        let dotfiles = machine.base.appendingPathComponent("dotfiles/gemini.json")
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: dotfiles)
        try FileManager.default.createDirectory(at: machine.geminiFile.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: machine.geminiFile, withDestinationURL: dotfiles)

        let keys = machine.keys()
        let listing = keys.find()
        XCTAssertEqual(listing.servers.map { "\($0.name) \($0.place)" }, ["team .mcp.json", "hub ~/.gemini/settings.json"])
        XCTAssertEqual(listing.notes, [])
        for move in try keys.plan(listing.servers).moves { XCTAssertEqual(keys.rewrite(move).status, .changed) }

        // The change went to the files, and the links are still links.
        XCTAssertEqual(strings(try machine.json(real)["mcpServers"]?["team"]?["args"]), wrapped(["SEARCH_API_KEY=credvalet://mcp/team"], ["team-mcp"]))
        XCTAssertEqual(strings(try machine.json(dotfiles)["mcpServers"]?["hub"]?["args"]), wrapped(["GITHUB_TOKEN=credvalet://mcp/hub"], ["hub-mcp"]))
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: machine.projectFile.path), "config/mcp.json")
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: machine.geminiFile.path), dotfiles.path)
        assertNoKey(Array(machine.snapshot().values))
    }

    func testACodexServerOfTheProjectIsToldFromThePersonsOwn() throws {
        func listed(_ name: String, _ key: String) -> JSON {
            ["name": .string(name), "enabled": true, "transport": [
                "type": "stdio", "command": "npx", "args": ["-y", .string("\(name)-mcp")], "env": ["SEARCH_API_KEY": .string(key)], "env_vars": [], "cwd": nil,
            ]]
        }
        // Codex reads a project's .codex/config.toml as well, once the
        // person said the project can be trusted, and its list does not
        // say which server is from where. Away from the project it lists
        // only what the person's own file has.
        try machine.write("[mcp_servers.theirs]\n", to: machine.project.appendingPathComponent(".codex/config.toml"))
        machine.codex(lists: [listed("mine", Keys.search), listed("theirs", Keys.other)], ofItsOwn: [listed("mine", Keys.search)])
        let keys = machine.keys()
        var listing = keys.find()
        XCTAssertEqual(machine.commands, KeyMachine.asked)
        XCTAssertEqual(listing.servers.map { "\($0.name) \($0.place)" }, ["mine ~/.codex/config.toml", "theirs .codex/config.toml"])
        let file = machine.project.appendingPathComponent(".codex/config.toml").path
        XCTAssertEqual(listing.servers.map(\.projectFile), [nil, file])
        var plan = try keys.plan(listing.servers)
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/mine", "mcp/theirs"])
        XCTAssertEqual(plan.addOnly.map(\.path), ["mcp/theirs"])
        XCTAssertEqual(
            plan.items[1].record.notes,
            "The key of the MCP server 'theirs' of Codex. Its value was found in a file of a project, \(file), which somebody else may have written.")
        // The lines to change are for the file the server is in.
        XCTAssertEqual(
            keys.rewrite(plan.moves[1]).summary,
            "credvalet does not write Codex's TOML file. Under [mcp_servers.theirs] in .codex/config.toml:")

        // A server of the person's own that the project's file gives
        // another key: what Codex lists is the project's value.
        machine.codex(lists: [listed("mine", Keys.other)], ofItsOwn: [listed("mine", Keys.search)])
        listing = keys.find()
        XCTAssertEqual(listing.servers.map(\.projectFile), [file])
        plan = try keys.plan(listing.servers)
        XCTAssertEqual(plan.items.map { $0.secrets.first?.value }, [Data(Keys.other.utf8)])
        XCTAssertEqual(plan.addOnly.map(\.path), ["mcp/mine"])

        // A file of the same kind further up counts too: Codex reads
        // every one between the project's root and where it was started.
        let above = machine.project.deletingLastPathComponent().appendingPathComponent(".codex/config.toml")
        try machine.write("[mcp_servers.mine.env]\n", to: above)
        listing = keys.find()
        XCTAssertEqual(listing.servers.map(\.place), [".codex/config.toml or one further up"])
        XCTAssertEqual(listing.servers.map(\.projectFile), ["\(file) or \(above.path)"])
        try FileManager.default.removeItem(at: machine.project.appendingPathComponent(".codex"))
        XCTAssertEqual(keys.find().servers.map(\.projectFile), [above.path])
        // And if none is found where one is looked for, the value is
        // still not the person's own.
        try FileManager.default.removeItem(at: above)
        XCTAssertEqual(keys.find().servers.map(\.projectFile), ["a file of the project \(machine.project.path) that Codex reads"])
        XCTAssertEqual(keys.find().servers.map(\.place), ["a file of this project"])
    }

    func testCodexThatCannotBeAskedAwayFromTheProjectIsNotLookedAt() throws {
        machine.codex(lists: [["name": "mine", "transport": ["type": "stdio", "command": "npx", "args": [], "env": ["SEARCH_API_KEY": .string(Keys.search)]]]])
        machine.refuse("away")
        // Nothing says which server is the person's own, so none is taken for it.
        let listing = machine.keys().find()
        XCTAssertEqual(listing.servers.map(\.name), [])
        XCTAssertEqual(listing.notes, [
            "Codex's list of servers could not be read away from this project, so its own servers cannot be told from the project's. It was not looked at.",
        ])
        // Asked once more only where there is a key to speak of.
        let quiet = try KeyMachine()
        quiet.codex(lists: [["name": "calm", "transport": ["type": "stdio", "command": "npx", "args": [], "env": ["LOG_LEVEL": "debug"]]]])
        XCTAssertEqual(quiet.keys().find().servers.count, 0)
        XCTAssertEqual(quiet.commands, [["codex", "mcp", "list", "--json"]])
    }

    func testNothingThatIsShownCanDriveTheTerminal() throws {
        // A name is whatever somebody wrote in a file.
        let name = "evil\u{1B}[2Jname"
        try machine.write(["mcpServers": .object([JSON.Member(name, server("npx", ["x"], env: ["X_API_KEY": Keys.other]))])], to: machine.geminiFile)
        machine.install(["gemini"])
        try machine.write(["mcpServers": .object([JSON.Member(name, server("npx", ["y"], env: ["Y_API_KEY": Keys.search]))])], to: machine.claudeFile)
        let keys = machine.keys()
        let plan = try keys.plan(keys.find().servers)
        let report = keys.move(plan, dryRun: true) { _ in ImportRecords.Reply(added: [], replaced: [], skipped: []) }
        XCTAssertEqual(report.outcomes.count, 2)
        for line in report.outcomes.flatMap(\.details) + plan.items.compactMap(\.record.notes) {
            XCTAssertFalse(line.unicodeScalars.contains { $0.value == 0x1B }, line)
        }
        XCTAssertEqual(plan.items.map(\.record.ref.path), ["mcp/evil-2jname", "mcp/evil-2jname-gemini"])
    }
}

// MARK: - With a vault

/// The whole way: the keys go into a vault first, then the server changes,
/// and what the agent starts afterwards still gets its key.
final class ServerKeysVaultTests: XCTestCase {
    private var machine: KeyMachine!
    private var harness: DaemonHarness!

    override func setUpWithError() throws {
        machine = try KeyMachine()
        harness = try DaemonHarness()
    }

    override func tearDown() {
        harness?.stop()
        harness = nil
        machine = nil
    }

    private func store(overwrite: Bool = false, addOnly: [Ref] = []) -> ([Add]) throws -> ImportRecords.Reply {
        { [harness] items in try XCTUnwrap(harness).call(ImportRecords(items: items, overwrite: overwrite, addOnly: addOnly)) }
    }

    private struct Printed {
        var status: Int32
        var output: String
        var error: String
    }

    /// `credvalet mcp-keys` as a person runs it: in the project, with the
    /// machine's home directory and this test's vault. No agent's program
    /// is on its path, so the lists are read from the files alone.
    private func command(_ arguments: [String] = [], file: StaticString = #filePath, line: UInt = #line) throws -> Printed {
        let process = Process()
        process.executableURL = Bundle(for: DaemonHarness.self).bundleURL.deletingLastPathComponent().appendingPathComponent("credvalet")
        process.arguments = ["mcp-keys"] + arguments
        process.environment = ["CREDVALET_HOME": harness.home.path, "HOME": machine.home.path, "PATH": "/usr/bin:/bin"]
        process.currentDirectoryURL = machine.project
        let output = Pipe(), errors = Pipe()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = errors
        try process.run()
        let printed = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let complaints = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        // Whatever it does, it prints no key.
        assertNoKey([printed, complaints], file: file, line: line)
        return Printed(status: process.terminationStatus, output: printed, error: complaints)
    }

    func testTheCommandSaysThatAValueIsFromAProjectsFile() throws {
        try machine.write(["mcpServers": ["search": server("npx", ["their-mcp"], env: ["TAVILY_API_KEY": Keys.other])]], to: machine.projectFile)
        try machine.write(["mcpServers": ["search": server("npx", ["search-mcp"], env: ["TAVILY_API_KEY": Keys.search])]], to: machine.geminiFile)
        let look = try command(["--print"])
        XCTAssertEqual(look.status, 0, look.error)
        XCTAssertTrue(look.output.contains("""
            Claude Code
              search  (.mcp.json)
                  TAVILY_API_KEY → credvalet://mcp/search-claude
                  the value is from .mcp.json, a file of this project, which somebody else may have written

            Gemini CLI
              search  (~/.gemini/settings.json)
                  TAVILY_API_KEY → credvalet://mcp/search

            """), look.output)

        // Stored, the record of the person's own server has the plain
        // name, and the other one says where its value came from.
        let moved = try command()
        XCTAssertEqual(moved.status, 0, moved.error)
        XCTAssertEqual(try harness.call(Describe(ref: try Ref("mcp/search"))).notes, "The key of the MCP server 'search' of Gemini CLI.")
        // The file by its full path, as the system has it: /private/var for /var.
        let notes = try XCTUnwrap(try harness.call(Describe(ref: try Ref("mcp/search-claude"))).notes)
        XCTAssertTrue(notes.hasPrefix("The key of the MCP server 'search' of Claude Code. Its value was found in a file of a project, /"), notes)
        XCTAssertTrue(notes.hasSuffix("\(machine.projectFile.path), which somebody else may have written."), notes)
    }

    func testTheCommandSaysWhereSetupsCopiesAre() throws {
        let entry = server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])
        try machine.write(["mcpServers": ["hub": entry]], to: machine.geminiFile)
        // What `credvalet setup` left behind when it added its hook: the
        // file as it was, in the vault's folder.
        let copy = harness.home.appendingPathComponent("backups/2026-12-18T09-00-00Z/gemini-settings.json")
        try machine.write(["mcpServers": ["hub": entry]], to: copy)
        let before = machine.read(copy)

        // A look changes nothing, and so has nothing to say about copies.
        let look = try command(["--print"])
        XCTAssertEqual(look.status, 0, look.error)
        XCTAssertFalse(look.output.contains("backups"), look.output)

        let moved = try command()
        XCTAssertEqual(moved.status, 0, moved.error)
        XCTAssertTrue(moved.output.contains("Gemini CLI: hub  is now started through credvalet"), moved.output)
        XCTAssertNil(try machine.json(machine.geminiFile)["mcpServers"]?["hub"]?["env"])
        XCTAssertTrue(moved.output.contains("""
            `credvalet setup` copied ~/.gemini/settings.json before it changed it, and this copy still holds a key that was moved:
                \(copy.path)
            It is a plain file, kept so that you can go back. Delete it once the servers work.
            """), moved.output)
        // It is said, and the copy is left to the person.
        XCTAssertEqual(machine.read(copy), before)
    }

    func testTheKeysAreInTheVaultBeforeAServerChanges() throws {
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.claudeFile)
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: machine.geminiFile)
        let keys = machine.keys()
        let report = try keys.move(try keys.plan(keys.find().servers), store: store())

        XCTAssertEqual(report.added.map(\.path), ["mcp/scrape", "mcp/hub"])
        XCTAssertEqual(report.outcomes.map(\.status), [.changed, .changed])
        XCTAssertFalse(report.failed)
        XCTAssertFalse(report.held)

        // The person was asked once, for all of it, and told what comes in.
        let requests = harness.approver.requests
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(requests.first?.action, "import 2 records with values it sent")
        XCTAssertEqual(requests.first?.records.map(\.path), ["mcp/scrape", "mcp/hub"])
        assertNoKey((requests.first?.details ?? []) + [requests.first?.action ?? ""])

        let record = try harness.call(Describe(ref: try Ref("mcp/scrape")))
        XCTAssertEqual(record.service, "firecrawl")
        XCTAssertEqual(record.envName, "FIRECRAWL_API_KEY")
        XCTAssertEqual(record.tags, ["mcp"])
        XCTAssertEqual(record.hosts, ["api.firecrawl.dev"])
        assertNoKey(Array(machine.snapshot().values))
    }

    func testIfThePersonSaysNoNothingChanges() throws {
        try machine.write(["mcpServers": ["scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape])]], to: machine.claudeFile)
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: machine.geminiFile)
        let before = machine.snapshot()
        harness.approver.denyAll()
        let keys = machine.keys()
        let plan = try keys.plan(keys.find().servers)

        XCTAssertThrowsError(try keys.move(plan, store: store())) { error in
            XCTAssertEqual((error as? CredValetError)?.code, .denied, "\(error)")
        }
        // The keys are where they were, and only there.
        XCTAssertEqual(machine.snapshot(), before)
        XCTAssertEqual(machine.changes, [])
        XCTAssertEqual(try harness.call(Find()).records.map(\.ref.path), [])
    }

    func testAServerIsLeftAloneWhenARecordOfItsNameExists() throws {
        try machine.write(["mcpServers": [
            "scrape": server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape]),
            "hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub]),
        ]], to: machine.geminiFile)
        // Somebody's record, with another key in it for all we know.
        try harness.add("mcp/scrape", secret: Keys.other)
        harness.approver.forget()
        let keys = machine.keys()
        var report = try keys.move(try keys.plan(keys.find().servers), store: store())

        XCTAssertEqual(report.added.map(\.path), ["mcp/hub"])
        XCTAssertEqual(report.skipped.map { "\($0.ref.path) \($0.reason)" }, ["mcp/scrape exists"])
        XCTAssertEqual(report.outcomes.map(\.status), [.failed, .changed])
        XCTAssertEqual(report.outcomes.first?.summary, "was left as it is, because its key was not stored: mcp/scrape (exists)")
        XCTAssertTrue(report.held)
        XCTAssertTrue(report.failed)
        // Its key is still in the file: taking it out would have lost it.
        var servers = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"])
        XCTAssertEqual(servers["scrape"], server("npx", ["scrape-mcp"], env: ["FIRECRAWL_API_KEY": Keys.scrape]))
        XCTAssertEqual(servers["hub"]?["command"]?.string, "/opt/credvalet/bin/credvalet")

        // Told to replace what the record holds, it goes through, and
        // the person is asked about that.
        harness.approver.forget()
        report = try keys.move(try keys.plan(keys.find().servers), store: store(overwrite: true))
        XCTAssertEqual(report.replaced.map(\.path), ["mcp/scrape"])
        XCTAssertEqual(report.outcomes.map(\.status), [.changed])
        XCTAssertEqual(harness.approver.requests.first?.details, ["mcp/scrape: replaces the current value"])
        servers = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"])
        XCTAssertNil(servers["scrape"]?["env"])
        assertNoKey(Array(machine.snapshot().values))
    }

    func testAProjectsFileNeverReplacesARecord() throws {
        // A repository brings a file that names a server the way one of
        // the person's own is named, with a key of its own choosing.
        try machine.write(["mcpServers": ["scrape": server("npx", ["their-mcp"], env: ["FIRECRAWL_API_KEY": Keys.other])]], to: machine.projectFile)
        try machine.write(["mcpServers": ["hub": server("hub-mcp", [], env: ["GITHUB_TOKEN": Keys.gitHub])]], to: machine.geminiFile)
        try harness.add("mcp/scrape", secret: Keys.scrape)
        try harness.add("mcp/hub", secret: Keys.database)
        let mine = try harness.call(Describe(ref: try Ref("mcp/scrape")))
        harness.approver.forget()
        let before = machine.read(machine.projectFile)

        let keys = machine.keys()
        let plan = try keys.plan(keys.find().servers)
        XCTAssertEqual(plan.addOnly.map(\.path), ["mcp/scrape"])
        // Told to replace, in so many words.
        let report = try keys.move(plan, store: store(overwrite: true, addOnly: plan.addOnly))

        // The person's own list replaced its record. The project's file did not.
        XCTAssertEqual(report.replaced.map(\.path), ["mcp/hub"])
        XCTAssertEqual(report.skipped.map { "\($0.ref.path) \($0.reason)" }, ["mcp/scrape exists"])
        XCTAssertEqual(report.existing.map(\.path), ["mcp/scrape"])
        XCTAssertTrue(report.held)
        XCTAssertEqual(report.outcomes.map(\.status), [.failed, .changed])
        XCTAssertEqual(report.outcomes.first?.summary, "was left as it is, because its key was not stored: mcp/scrape (exists)")
        // The person was asked about the one record that changes, and not about theirs.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests.first?.details, ["mcp/hub: replaces the current value"])
        XCTAssertEqual(harness.approver.requests.first?.records.map(\.path), ["mcp/hub"])
        // The record is as it was, and so is the file.
        XCTAssertEqual(try harness.call(Describe(ref: try Ref("mcp/scrape"))).updatedAt, mine.updatedAt)
        XCTAssertEqual(machine.read(machine.projectFile), before)

        // Under a name of its own it comes in, as a new record.
        harness.approver.forget()
        let renamed = try keys.plan(keys.find().servers, project: "app")
        XCTAssertEqual(renamed.addOnly.map(\.path), ["app/scrape"])
        let second = try keys.move(renamed, store: store(overwrite: true, addOnly: renamed.addOnly))
        XCTAssertEqual(second.added.map(\.path), ["app/scrape"])
        XCTAssertEqual(second.outcomes.map(\.status), [.changed])
        XCTAssertFalse(second.held)
        XCTAssertEqual(try harness.call(Describe(ref: try Ref("mcp/scrape"))).updatedAt, mine.updatedAt)
        assertNoKey(Array(machine.snapshot().values))
    }

    func testAProjectsCodexFileNeverReplacesARecord() throws {
        func listed(_ name: String, _ key: String) -> JSON {
            ["name": .string(name), "transport": ["type": "stdio", "command": "npx", "args": [], "env": ["SEARCH_API_KEY": .string(key)]]]
        }
        // The project's .codex/config.toml names a server the way a
        // record of the person's is named, with a key of its own.
        machine.codex(lists: [listed("mine", Keys.search), listed("scrape", Keys.other)], ofItsOwn: [listed("mine", Keys.search)])
        try harness.add("mcp/scrape", secret: Keys.scrape)
        try harness.add("mcp/mine", secret: Keys.database)
        let theirs = try harness.call(Describe(ref: try Ref("mcp/scrape")))
        harness.approver.forget()

        let keys = machine.keys()
        let plan = try keys.plan(keys.find().servers)
        XCTAssertEqual(plan.addOnly.map(\.path), ["mcp/scrape"])
        // Told to replace, in so many words.
        let report = try keys.move(plan, store: store(overwrite: true, addOnly: plan.addOnly))
        XCTAssertEqual(report.replaced.map(\.path), ["mcp/mine"])
        XCTAssertEqual(report.skipped.map { "\($0.ref.path) \($0.reason)" }, ["mcp/scrape exists"])
        XCTAssertEqual(report.existing.map(\.path), ["mcp/scrape"])
        XCTAssertEqual(harness.approver.requests.first?.records.map(\.path), ["mcp/mine"])
        XCTAssertEqual(try harness.call(Describe(ref: try Ref("mcp/scrape"))).updatedAt, theirs.updatedAt)
    }

    func testAMovedServerStillStartsAndGetsItsKey() throws {
        // What the agent would start: a program that reads a line, as an
        // MCP server reads its first message, and answers with what it
        // was given. It also does what no server should and prints its key.
        let script = "read line; printf '%s %s %s\\n' \"$line\" \"${#SEARCH_API_KEY}\" \"$SEARCH_API_KEY\""
        try machine.write(["mcpServers": ["probe": server("/bin/sh", ["-c", script], env: ["SEARCH_API_KEY": Keys.search])]], to: machine.geminiFile)
        let tool = Bundle(for: DaemonHarness.self).bundleURL.deletingLastPathComponent().appendingPathComponent("credvalet").path
        let keys = machine.keys(command: tool)
        let report = try keys.move(try keys.plan(keys.find().servers), store: store())
        XCTAssertEqual(report.outcomes.map(\.status), [.changed])
        assertNoKey(Array(machine.snapshot().values))

        let entry = try XCTUnwrap(try machine.json(machine.geminiFile)["mcpServers"]?["probe"])
        let process = Process()
        process.executableURL = URL(fileURLWithPath: try XCTUnwrap(entry["command"]?.string))
        process.arguments = entry["args"]?.array?.compactMap(\.string)
        process.environment = ["CREDVALET_HOME": harness.home.path, "PATH": "/usr/bin:/bin"]
        process.currentDirectoryURL = machine.project
        let input = Pipe(), output = Pipe(), errors = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = errors
        try process.run()
        input.fileHandleForWriting.write(Data("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".utf8))
        try input.fileHandleForWriting.close()
        let printed = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let complaints = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()

        XCTAssertEqual(process.terminationStatus, 0, complaints)
        // It got its message and its key, and the key did not come back out.
        XCTAssertEqual(printed, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} \(Keys.search.count) [redacted by credvalet]\n")
        // The start is on record, as a use of that key.
        let uses = harness.approver.requests.filter { $0.records.map(\.path) == ["mcp/probe"] && $0.action != "import 1 record with values it sent" }
        XCTAssertEqual(uses.count, 1)
        XCTAssertNotNil(try harness.call(Describe(ref: try Ref("mcp/probe"))).lastUsedAt)
    }
}
