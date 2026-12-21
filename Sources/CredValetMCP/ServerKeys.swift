import Foundation
import CredValetCore

/// Finds the keys that agents' other MCP servers hold in plain text, and
/// moves them into the vault.
///
/// An agent lists its MCP servers in a settings file, and a server that
/// needs a key usually has it right there, in an `env` block:
///
///     "search": {"command": "npx", "args": ["-y", "search-mcp"], "env": {"SEARCH_API_KEY": "…"}}
///
/// Every program that runs as the person can read that file, the agent
/// first of all. After the move the key is a record in the vault, and the
/// agent starts the server through `credvalet run`, which is asked about,
/// logged, and hands the server the same variable it had before:
///
///     "search": {"command": "/usr/local/bin/credvalet",
///                "args": ["run", "--no-manifest", "--mode", "environment",
///                         "-e", "SEARCH_API_KEY=credvalet://mcp/search", "--", "npx", "-y", "search-mcp"]}
///
/// What is done to each list follows the rule `AgentSetup` keeps. A list
/// that is the agent's own to write, as Claude Code's is, is changed with
/// the agent's own command. A settings file is changed in one place and
/// left byte for byte alone everywhere else. A list credvalet cannot write
/// with certainty, as Codex's TOML file, is not touched: the person is
/// shown what to change.
///
/// No copy of a file is kept here. A copy would be one more place for the
/// keys that are being taken out of it.
///
/// Not everything can be moved. A key in a header of a remote server is
/// sent by the agent itself, and a key in a server's arguments is part of
/// its command line. Those are pointed out and left where they are.
///
/// Two things are kept to throughout. A key is never shown and never
/// passed on a command line: neither one that is being moved nor one that
/// stays behind in an entry. And a file that came with a project, which
/// somebody else may have written, can add records to the vault but never
/// change what a record holds.
public struct ServerKeys: Sendable {
    /// One MCP server an agent lists.
    public struct Server: Sendable {
        public var agent: Agent
        public var name: String
        /// Where it is listed, for a person to read: `~/.claude.json`,
        /// `.mcp.json`.
        public var place: String
        /// The variables that hold a secret. Names only.
        public var variables: [String]
        /// Secrets that are not in a variable, described: `the header
        /// Authorization`.
        public var elsewhere: [String]
        /// True if the agent already starts it through credvalet.
        public var moved: Bool
        /// Why its variables are left where they are, if they are.
        public var hindrance: String?

        var location: Location
        var entry: JSON
        var values: [String: String]
        /// The secrets that stay in the entry: what `elsewhere` describes.
        /// Kept so that they are never shown or passed on.
        var kept: [String] = []
        /// The file the server was found in, if that is a file of the
        /// project the command was started in, such as `.mcp.json`: its
        /// full path, for a person to read. Such a file may have come
        /// with a repository, written by somebody else.
        public internal(set) var projectFile: String?

        /// True if there is a key here that can be moved.
        public var movable: Bool { !variables.isEmpty && hindrance == nil }
    }

    /// How a server's entry is reached to change it.
    enum Location: Sendable, Equatable {
        /// Claude Code's own list, which its command writes.
        case claude(scope: String)
        /// A settings file that holds an object of servers at `key`.
        case file(URL, key: String)
        /// Codex's list, which nothing here writes.
        case codex
    }

    /// What was found.
    public struct Listing: Sendable {
        public var servers: [Server] = []
        /// What could not be looked at, and what else is worth knowing.
        public var notes: [String] = []

        /// The servers with a key that can be moved.
        public var movable: [Server] { servers.filter(\.movable) }
    }

    /// One variable of one server on its way into the vault.
    public struct Binding: Sendable, Equatable {
        public var variable: String
        public var ref: Ref
    }

    /// A server together with the records its keys become.
    public struct Move: Sendable {
        public var server: Server
        public var bindings: [Binding]
    }

    /// What to store, and what each server is rewritten to afterwards.
    public struct Plan: Sendable {
        /// The records to add. These carry the values.
        public var items: [Add]
        public var moves: [Move]
        /// The records whose value is only found in a file of the
        /// project. They may be added, and never replace a record that
        /// exists: send them as `ImportRecords.addOnly`.
        public var addOnly: [Ref] = []
    }

    /// How rewriting one server went.
    public struct Outcome: Sendable, Equatable {
        public var agent: Agent
        public var server: String
        public var status: AgentSetup.Outcome.Status
        public var summary: String
        public var details: [String]
    }

    /// A file a key was moved out of, with the copies of it that were made
    /// before and still hold the key.
    public struct Kept: Sendable, Equatable {
        /// The file, the way a person writes it: `~/.gemini/settings.json`.
        public var file: String
        /// The copies, the oldest first.
        public var copies: [URL]
    }

    /// How moving the keys of a plan went.
    public struct Report: Sendable {
        public var added: [Ref] = []
        public var replaced: [Ref] = []
        public var skipped: [ImportRecords.Reply.Skipped] = []
        public var outcomes: [Outcome] = []
        /// The copies `credvalet setup` made of the files that were
        /// changed, as far as a key that was moved is still in them.
        public var copies: [Kept] = []
        /// The records that exist already and kept a server from being
        /// moved: the names its keys would have got.
        public var existing: [Ref] = []
        /// True if a server was left alone because the vault already has a
        /// record under the name its key would get.
        public var held: Bool { !existing.isEmpty }

        public var changed: Bool { outcomes.contains { $0.status == .changed } }
        public var failed: Bool { outcomes.contains { $0.status == .failed } }
    }

    private let environment: AgentSetup.Environment
    private let locations: AgentLocations
    /// The directory the command was started in: a project, perhaps.
    private let directory: URL

    public init(environment: AgentSetup.Environment, directory: URL) {
        self.environment = environment
        self.directory = directory
        locations = AgentLocations(home: environment.home, variables: environment.variables)
    }

    /// The agents whose servers can be looked at.
    public static let agents: [Agent] = [.claude, .codex, .gemini]

    // MARK: - Finding

    /// The servers of these agents, as far as their lists can be read.
    public func find(agents: [Agent] = ServerKeys.agents) -> Listing {
        var listing = Listing()
        for agent in Agent.allCases where agents.contains(agent) {
            switch agent {
            case .claude: findClaude(&listing)
            case .gemini: findGemini(&listing)
            case .codex: findCodex(&listing)
            case .opencode: break
            }
        }
        return listing
    }

    /// What is said of a name that more than one member of an object has.
    ///
    /// JSON allows that, and does not say which of them counts. Most
    /// programs take the last, and the reader here takes the first. A
    /// key moved out of the one would still be in the one the agent
    /// reads, and "is now started through credvalet" would be said of a
    /// server the agent starts as it always did. `HookSettings` refuses
    /// such a file for the hooks, and so does everything here: a list or
    /// a server whose name is there twice is pointed out and not touched.
    private static let twice = "more than once, and programs differ in which one they read"

    private func findClaude(_ listing: inout Listing) {
        claude: if let file = locations.serverFile(.claude), let data = FileManager.default.contents(atPath: file.path) {
            if let root = try? JSON.parse(data), root.members != nil {
                let shown = locations.shown(file)
                if let name = ["mcpServers", "projects"].first(where: { root.count(of: $0) > 1 }) {
                    listing.notes.append("\(shown) has \"\(name)\" \(Self.twice), so Claude Code's servers were not looked at.")
                    break claude
                }
                add(root["mcpServers"], agent: .claude, place: "\(shown), every project", to: &listing) { _ in
                    .claude(scope: "user")
                }
                // Servers added for one project are kept under its path.
                let here = Set([directory.path, directory.resolvingSymlinksInPath().path])
                var elsewhere: [String] = []
                var unsure = false
                for project in root["projects"]?.members ?? [] {
                    if here.contains(project.key) {
                        guard root["projects"]?.count(of: project.key) == 1, project.value.count(of: "mcpServers") <= 1 else {
                            unsure = true
                            continue
                        }
                        add(project.value["mcpServers"], agent: .claude, place: "\(shown), this project", to: &listing) { _ in
                            .claude(scope: "local")
                        }
                    } else {
                        let theirs = servers(in: project.value["mcpServers"], agent: .claude, place: "", location: { _ in .claude(scope: "local") })
                        if theirs.contains(where: \.movable) { elsewhere.append(project.key) }
                    }
                }
                if unsure {
                    listing.notes.append(
                        "\(shown) has this project or its \"mcpServers\" \(Self.twice), so Claude Code's servers for this project were not looked at.")
                }
                if !elsewhere.isEmpty {
                    listing.notes.append(
                        "Claude Code has servers with keys that belong to other projects. Run this in each: "
                        + elsewhere.sorted().map { Printable.clean($0, limit: 200) }.joined(separator: ", "))
                }
            } else {
                listing.notes.append("\(locations.shown(file)) could not be read as JSON, so Claude Code's servers were not looked at.")
            }
        }
        addFile(directory.appendingPathComponent(".mcp.json"), agent: .claude, project: true, to: &listing)
    }

    private func findGemini(_ listing: inout Listing) {
        if let file = locations.serverFile(.gemini) { addFile(file, agent: .gemini, to: &listing) }
        let project = directory.appendingPathComponent(".gemini/settings.json")
        if project.path != locations.serverFile(.gemini)?.path { addFile(project, agent: .gemini, project: true, to: &listing) }
    }

    private func findCodex(_ listing: inout Listing) {
        guard let program = environment.locate(Agent.codex.program) else { return }
        let ask = [program, "mcp", "list", "--json"]
        func list(_ result: AgentSetup.CommandResult) -> [JSON]? {
            result.status == 0 ? (try? JSON.parse(result.output))?.array : nil
        }
        guard let here = list(environment.run(ask)) else {
            listing.notes.append("Codex's list of servers could not be read (`codex mcp list --json`), so it was not looked at.")
            return
        }
        let place = locations.shown(codexFile)
        var found: [Server] = []
        for item in here {
            guard let name = item["name"]?.string, let transport = item["transport"], transport.members != nil else { continue }
            if let server = server(name: name, entry: transport, agent: .codex, place: place, location: .codex) {
                found.append(server)
            }
        }
        // Nothing with a key in it: nothing whose origin matters.
        guard !found.isEmpty else { return }

        // Codex reads more than the person's own `config.toml`. In a
        // project they told it to trust, it also reads `.codex/config.toml`
        // of every directory from the project's root down to where it was
        // started, and what such a file says of a server comes on top of
        // what their own says. Its list is the sum, and does not say
        // which part is from where. (Seen with Codex 0.153.)
        //
        // So it is asked again from a directory that is no project's,
        // where the list is the person's own. A server that is not there,
        // or is not the same there, has something of the project's file
        // in it, and is treated as that file's: it may have come with a
        // repository, written by somebody else.
        guard let away = list(environment.run(Self.elsewhere(ask))) else {
            listing.notes.append(
                "Codex's list of servers could not be read away from this project, so its own servers cannot be told from the project's. It was not looked at.")
            return
        }
        var own: [String: JSON] = [:]
        for item in away {
            if let name = item["name"]?.string { own[name] = item["transport"] }
        }
        let files = codexProjectFiles()
        for index in found.indices where own[found[index].name] != found[index].entry {
            if files.isEmpty {
                found[index].place = "a file of this project"
                found[index].projectFile = "a file of the project \(directory.path) that Codex reads"
            } else {
                // Which of them, if there are several, only Codex knows.
                found[index].place = shown(files[0]) + (files.count > 1 ? " or one further up" : "")
                found[index].projectFile = files.map(locations.shown).joined(separator: " or ")
            }
        }
        listing.servers += found
    }

    /// Codex's own file of settings, the person's.
    private var codexFile: URL { locations.directory(.codex).appendingPathComponent("config.toml") }

    /// A command, started in another directory: one that is no project's.
    ///
    /// Codex has no option that keeps it from reading a project's file:
    /// neither `--cd` nor an override of the project's trust changed what
    /// `codex mcp list` printed. Where it is started is all that counts.
    /// The words of the command are handed to the shell as arguments and
    /// are never part of what it reads as its script.
    static func elsewhere(_ command: [String], directory: String = "/") -> [String] {
        ["/bin/sh", "-c", "cd \"$1\" && shift && exec \"$@\"", "sh", directory] + command
    }

    /// The files of this project that Codex may have read its servers
    /// from, the nearest first: `.codex/config.toml` here and in every
    /// directory above. Only for a person to read. Whether a server is
    /// from one of them is not decided by this.
    private func codexProjectFiles() -> [URL] {
        let own = Self.real(codexFile)
        var files: [URL] = []
        // The directory as it was given, so that a file in it is shown
        // by the project. At most as many steps as the path has parts.
        var folder = directory
        for _ in 0..<directory.pathComponents.count {
            let file = folder.appendingPathComponent(".codex/config.toml")
            if let real = Self.real(file), real != own { files.append(file) }
            if folder.path == "/" { break }
            folder = folder.deletingLastPathComponent()
        }
        return files
    }

    /// The servers of a settings file that holds them under `mcpServers`.
    ///
    /// - Parameter project: true for a file of the project, which may
    ///   have come with a repository.
    private func addFile(_ file: URL, agent: Agent, project: Bool = false, to listing: inout Listing) {
        var target = file.resolvingSymlinksInPath()
        if project {
            // Nothing there, or a link to nothing: no file to speak of.
            guard let real = Self.real(file) else { return }
            guard isInProject(real) else {
                listing.notes.append(
                    "\(shown(file)) leads out of this project through a link, to \(Printable.clean(shownReal(real), limit: 200)), "
                    + "so its servers were not looked at: a file of the project is read and changed only inside the project.")
                return
            }
            target = real
        }
        guard let data = FileManager.default.contents(atPath: target.path) else { return }
        guard let root = try? JSON.parse(data), root.members != nil else {
            // A file with comments in it, perhaps. Say so if it has the
            // look of holding servers at all.
            if String(decoding: data, as: UTF8.self).contains("mcpServers") {
                listing.notes.append("\(locations.shown(file)) is not plain JSON, so its servers were not looked at.")
            }
            return
        }
        guard root.count(of: "mcpServers") <= 1 else {
            listing.notes.append("\(shown(file)) has \"mcpServers\" \(Self.twice), so its servers were not looked at.")
            return
        }
        var found = servers(in: root["mcpServers"], agent: agent, place: shown(file)) { _ in
            .file(file, key: "mcpServers")
        }
        if project {
            for index in found.indices { found[index].projectFile = locations.shown(file) }
        }
        listing.servers += found
    }

    /// A path with every link on the way followed, as the system has it.
    /// Nil if it leads nowhere.
    private static func real(_ file: URL) -> URL? {
        guard let resolved = realpath(file.path, nil) else { return nil }
        defer { free(resolved) }
        return URL(fileURLWithPath: String(cString: resolved))
    }

    /// Whether a file, with its links followed, is inside the directory
    /// the command was started in.
    ///
    /// A file of the project is read as the project's and changed where
    /// it is. A repository can hold `.mcp.json` as a link, though, and a
    /// link can point at anything: at `~/.cursor/mcp.json`, say, which
    /// has the same shape. Followed, the person's own file would be
    /// listed as `.mcp.json`, its keys treated as the project's, and the
    /// file itself rewritten, far from the project. A link that stays
    /// inside the project is the project's own business. A file of the
    /// person's own is theirs to link wherever they keep it.
    private func isInProject(_ real: URL) -> Bool {
        guard let root = Self.real(directory) else { return false }
        let prefix = root.path.hasSuffix("/") ? root.path : root.path + "/"
        return real.path.hasPrefix(prefix)
    }

    /// A path that has its links followed, the way a person writes it.
    private func shownReal(_ real: URL) -> String {
        guard let home = Self.real(environment.home) else { return real.path }
        let prefix = home.path.hasSuffix("/") ? home.path : home.path + "/"
        return real.path.hasPrefix(prefix) ? "~/" + real.path.dropFirst(prefix.count) : real.path
    }

    /// A file the way a person writes it, by the project if it is in it.
    private func shown(_ file: URL) -> String {
        let prefix = directory.path.hasSuffix("/") ? directory.path : directory.path + "/"
        if file.path.hasPrefix(prefix) { return String(file.path.dropFirst(prefix.count)) }
        return locations.shown(file)
    }

    private func add(
        _ list: JSON?, agent: Agent, place: String, to listing: inout Listing, location: (String) -> Location
    ) {
        listing.servers += servers(in: list, agent: agent, place: place, location: location)
    }

    private func servers(in list: JSON?, agent: Agent, place: String, location: (String) -> Location) -> [Server] {
        (list?.members ?? []).compactMap { member in
            guard var found = server(name: member.key, entry: member.value, agent: agent, place: place, location: location(member.key)) else {
                return nil
            }
            // Which of the entries the agent starts is not for us to say,
            // so none of them is changed. See `twice`.
            if list?.count(of: member.key) != 1, !found.variables.isEmpty {
                found.hindrance = "its name is in the list more than once, and programs differ in which entry they read"
            }
            return found
        }
    }

    /// Reads one entry. Nil if it holds no secret anywhere and is not one
    /// that was moved before: such a server is nobody's concern here.
    private func server(name: String, entry: JSON, agent: Agent, place: String, location: Location) -> Server? {
        guard entry.members != nil else { return nil }
        // credvalet's own server is not one of the "other" servers.
        if name == Brand.cli { return nil }
        let arguments = entry["args"]?.array?.compactMap(\.string) ?? []
        let moved = isOurs(entry["command"]?.string) && arguments.first == "run"

        // Only a server that is started as a command can be started
        // through another one.
        let hasCommand = entry["command"]?.string?.isEmpty == false
        var variables: [String] = []
        var values: [String: String] = [:]
        var elsewhere: [String] = []
        var kept: [String] = []
        var references: [String] = []
        for member in entry["env"]?.members ?? [] {
            guard let value = member.value.string else { continue }
            // No key, and no plain text either, once credvalet starts the
            // server: see below.
            if !moved, SecretPointer.looksLikeReference(value) {
                // The record is named as `run` would read it. What does
                // not read as one is text from a file, and is not shown.
                let pointer = (try? SecretPointer(value)).map { " (\($0))" } ?? ""
                references.append("\(Printable.clean(member.key, limit: 60)) holds a reference\(pointer)")
            }
            guard Self.holdsSecret(name: member.key, value: value) else { continue }
            guard hasCommand, (try? Record.validateEnvironmentName(member.key)) != nil else {
                elsewhere.append("the variable \(Printable.clean(member.key, limit: 60))")
                kept.append(value)
                continue
            }
            if !variables.contains(member.key) { variables.append(member.key) }
            values[member.key] = value
        }

        for key in ["headers", "http_headers"] {
            for header in entry[key]?.members ?? [] {
                guard let value = header.value.string, Self.holdsSecret(name: header.key, value: value) else { continue }
                elsewhere.append("the header \(Printable.clean(header.key, limit: 60))")
                kept.append(value)
            }
        }
        // Read as one line, so that `--key` and the word after it are
        // seen together.
        var hindrance: String?
        if let finding = SecretDetector.scan(arguments.joined(separator: " "), limit: 1).first {
            elsewhere.append("its arguments (\(Printable.clean(finding.preview, limit: 40)))")
            // Changing the server would carry that key along, through a
            // command line or into what is shown here.
            hindrance = "its arguments hold a key as well: give that to the server in a variable first"
        }
        if let url = entry["url"]?.string, SecretHeuristics.urlCarriesCredentials(url) || !SecretDetector.scan(url, limit: 1).isEmpty {
            elsewhere.append("its URL")
            kept.append(url)
        }
        // A value that is about to be moved may be in the entry a second
        // time, in a place and a shape that nothing above takes for a
        // key: an argument that is one for no better reason than that a
        // variable holds the same text. Taking the variable out leaves
        // that copy where it is, so it is a key that stays.
        let rest = Self.without(variables, in: entry).allStrings
        for variable in variables.sorted() {
            guard let value = values[variable], rest.contains(where: { $0.contains(value) }) else { continue }
            let place = arguments.contains { $0.contains(value) } ? "its arguments" : "its entry"
            elsewhere.append("\(place) (the value of \(variable) again)")
            kept.append(value)
        }
        // Claude Code's list is changed by handing the whole entry to its
        // command. A key that stays in the entry would be on that command
        // line, whatever it looks like.
        if hindrance == nil, case .claude = location, !elsewhere.isEmpty {
            hindrance = "its entry holds another key that cannot be moved, and changing Claude Code's list would put that key on a command line"
        }
        // A name that is twice in the entry itself: two `env` blocks,
        // one variable twice. The first is what was read here and the
        // last is what the agent gives the server, so the key that would
        // go to the vault is not the one in use, and taking the variable
        // out would take that one out of the file for good. See `twice`.
        if let name = entry.repeatedName {
            hindrance = "its entry has \"\(Printable.clean(name, limit: 60))\" \(Self.twice)"
        }
        // A variable that is written as a reference is only text for as
        // long as the agent starts the server itself. `credvalet run`
        // reads every such variable as a binding, so starting the server
        // through it would hand the server a record that nobody chose to
        // give it here, and that nothing shown here would name. Whoever
        // wrote the file, a repository for one, would pick the record.
        if hindrance == nil, let first = references.first {
            let more = references.count > 1 ? ", and \(references.count - 1) more like it" : ""
            hindrance = "its variable \(first)\(more), and started through \(Brand.cli) "
                + "the server would be given that record as well: take the variable out first"
        }

        guard moved || !variables.isEmpty || !elsewhere.isEmpty else { return nil }
        return Server(
            agent: agent, name: name, place: place, variables: variables.sorted(), elsewhere: elsewhere,
            moved: moved, hindrance: variables.isEmpty ? nil : hindrance, location: location, entry: entry, values: values,
            kept: kept)
    }

    /// An entry without these variables in its `env`: what stays of it
    /// when they are moved.
    private static func without(_ variables: [String], in entry: JSON) -> JSON {
        .object((entry.members ?? []).map { member in
            guard member.key == "env", let env = member.value.members else { return member }
            return JSON.Member("env", .object(env.filter { !variables.contains($0.key) }))
        })
    }

    private func isOurs(_ command: String?) -> Bool {
        guard let command else { return false }
        return (command as NSString).lastPathComponent == Brand.cli
    }

    /// Whether a variable or a header holds a credential: by its name, as
    /// `.env` files are read, or by the look of the value.
    static func holdsSecret(name: String, value: String) -> Bool {
        if value.isEmpty || SecretPointer.looksLikeReference(value) { return false }
        // `${TOKEN}` is the agent's way to say "from my own environment".
        if value.contains("${") { return false }
        let upper = name.uppercased()
        if upper == "AUTHORIZATION" || upper == "PROXY-AUTHORIZATION" || upper == "COOKIE" { return true }
        if SecretHeuristics.looksSecret(name: name, value: value) { return true }
        return !SecretDetector.scan(value, limit: 1).isEmpty
    }

    // MARK: - Planning

    /// Names a record for every key and says what each server becomes.
    ///
    /// The same key listed with two agents becomes one record. Two keys
    /// that would get the same name are told apart by their agent.
    ///
    /// The servers of the person's own lists are named first, whatever
    /// order they were found in. A file of the project is read before
    /// some of those lists, and a repository can call its server what a
    /// server of the person's is called. Named in the order they were
    /// found, its key would get the plain name, `mcp/search`, and the
    /// person's own key the one with something added to it.
    ///
    /// A key that is only found in a file of the project is marked
    /// (`Plan.addOnly`): it becomes a new record or nothing. Its record
    /// says which file the value was found in.
    ///
    /// - Parameters:
    ///   - project: the first part of the new refs.
    ///   - mode: how the servers will get their keys. A server that is
    ///     handed its key needs a record that may be handed over, and a
    ///     record of a service the catalog knows is not one unless that
    ///     is asked for. It is asked for here, and so shown to the
    ///     person who approves the records.
    public func plan(
        _ servers: [Server], project: String = "mcp", level: SecurityLevel? = nil, mode: RunMode = .environment
    ) throws -> Plan {
        var items: [Add] = []
        var taken: [Ref: String] = [:]
        var vouchedFor = Set<Ref>()
        var fromProject: [Ref] = []
        var bindings: [Int: [Binding]] = [:]

        let movable = servers.indices.filter { servers[$0].movable }
        let own = movable.filter { servers[$0].projectFile == nil }
        for index in own + movable.filter({ servers[$0].projectFile != nil }) {
            let server = servers[index]
            // A server that was moved before is started with records
            // already. They hold keys that are not in its entry any more,
            // so nothing here can say that a key added since is the same
            // as one of them. It gets a record of its own: under the name
            // of one of those it would be stored over that key, or not
            // stored at all.
            let bound = server.moved ? Self.boundRecords(of: server.entry) : []
            for variable in server.variables {
                guard let value = server.values[variable] else { continue }
                let definition = ServiceCatalog.definition(forEnvironmentName: variable)
                var name = Ref.slug(server.name)
                if name.isEmpty { name = "server" }
                // One key: the server's name says it all. Several: each
                // gets the name of its service, or of its variable.
                if server.variables.count + bound.count > 1 { name += "-" + (definition?.id ?? Ref.slug(variable)) }

                var ref = try Ref("\(project)/\(name)")
                var attempt = 1
                while bound.contains(ref) || taken[ref].map({ $0 != value }) ?? false {
                    attempt += 1
                    ref = try Ref("\(project)/\(name)-\(attempt == 2 ? server.agent.rawValue : "\(server.agent.rawValue)-\(attempt)")")
                }
                if taken[ref] == nil {
                    taken[ref] = value
                    let isURL = SecretHeuristics.urlCarriesCredentials(value)
                    var notes = "The key of the MCP server '\(Printable.clean(server.name, limit: 80))' of \(server.agent.displayName)."
                    if let file = server.projectFile {
                        notes += " Its value was found in a file of a project, \(Printable.clean(file, limit: 600)), which somebody else may have written."
                    }
                    let draft = RecordDraft(
                        ref: ref, kind: definition?.kind ?? (isURL ? .database : .apiKey), service: definition?.id,
                        tags: ["mcp"], envName: variable, level: level,
                        allowEnvironment: mode == .environment ? true : nil, notes: notes)
                    items.append(Add(record: draft, secrets: [SecretInput(value: Data(value.utf8))]))
                }
                bindings[index, default: []].append(Binding(variable: variable, ref: ref))
                // The same key in a list of the person's own is theirs.
                if server.projectFile != nil {
                    if !fromProject.contains(ref) { fromProject.append(ref) }
                } else {
                    vouchedFor.insert(ref)
                }
            }
        }
        // The servers are changed in the order they were listed in.
        let moves = movable.map { Move(server: servers[$0], bindings: bindings[$0] ?? []) }
        return Plan(items: items, moves: moves, addOnly: fromProject.filter { !vouchedFor.contains($0) })
    }

    /// The records a server that is started through credvalet is given:
    /// what `-e NAME=ref` and `--with ref` name in its arguments, up to
    /// the `--` its own command begins after, and what a variable of its
    /// `env` names that is written as a reference, which `credvalet run`
    /// reads as a binding too.
    static func boundRecords(of entry: JSON) -> Set<Ref> {
        let arguments = entry["args"]?.array?.compactMap(\.string) ?? []
        var refs = Set<Ref>()
        for member in entry["env"]?.members ?? [] {
            guard let value = member.value.string, SecretPointer.looksLikeReference(value) else { continue }
            if let ref = try? SecretPointer(value).ref { refs.insert(ref) }
        }
        var index = 0
        while index < arguments.count, arguments[index] != "--" {
            let argument = arguments[index]
            index += 1
            var pointer: String?
            if argument == "-e" || argument == "--env" || argument == "--with" {
                guard index < arguments.count else { break }
                pointer = arguments[index]
                index += 1
            } else if let equals = argument.firstIndex(of: "="), ["--env", "--with"].contains(String(argument[..<equals])) {
                pointer = String(argument[argument.index(after: equals)...])
            }
            guard var text = pointer else { continue }
            // `NAME=ref` for a variable, the reference alone for `--with`.
            if argument.hasPrefix("-e") || argument.hasPrefix("--env"), let equals = text.firstIndex(of: "=") {
                text = String(text[text.index(after: equals)...])
            }
            if let ref = try? SecretPointer(text).ref { refs.insert(ref) }
        }
        return refs
    }

    /// The entry of a server once its keys are in the vault: started
    /// through credvalet, with the moved variables gone from `env`.
    func rewritten(_ move: Move, mode: RunMode) -> JSON {
        let entry = move.server.entry
        let command = entry["command"]?.string ?? ""
        let arguments = entry["args"]?.array ?? []
        var bindings: [JSON] = []
        for binding in move.bindings {
            bindings += ["-e", .string("\(binding.variable)=\(binding.ref.url)")]
        }
        var wrapped: [JSON]
        var program = environment.command
        if move.server.moved, let split = arguments.firstIndex(of: "--") {
            // Started through credvalet already, and a key was added to
            // it since: the new variable joins the ones before it.
            wrapped = Array(arguments[..<split]) + bindings + Array(arguments[split...])
            program = command
        } else {
            // The manifest of whatever directory the agent starts the
            // server in is none of the server's business.
            wrapped = ["run", "--no-manifest", "--mode", .string(mode.rawValue)] + bindings
            wrapped += ["--", .string(command)]
            wrapped += arguments
        }

        let names = Set(move.bindings.map(\.variable))
        var members: [JSON.Member] = []
        var placedArguments = false
        for member in entry.members ?? [] {
            switch member.key {
            case "command":
                members.append(JSON.Member("command", .string(program)))
            case "args":
                members.append(JSON.Member("args", .array(wrapped)))
                placedArguments = true
            case "env":
                let rest = (member.value.members ?? []).filter { !names.contains($0.key) }
                if !rest.isEmpty { members.append(JSON.Member("env", .object(rest))) }
            default:
                members.append(member)
            }
        }
        if !placedArguments {
            let index = members.firstIndex(where: { $0.key == "command" }).map { $0 + 1 } ?? members.count
            members.insert(JSON.Member("args", .array(wrapped)), at: index)
        }
        return .object(members)
    }

    // MARK: - Moving

    /// Stores the keys of a plan, then changes the servers whose keys are
    /// in the vault for certain. The order matters: what is taken out of
    /// an agent's file is kept nowhere else.
    ///
    /// A server is left as it is when one of its keys was not stored:
    /// because the person said no, which ends everything, or because a
    /// record of that name exists and nothing says it holds the same key.
    ///
    /// - Parameter store: sends the records to the daemon, which asks the
    ///   person once for all of them. Not called for a dry run. Send
    ///   `plan.addOnly` along: the daemon then leaves an existing record
    ///   alone that only a project's file has a value for.
    public func move(
        _ plan: Plan, mode: RunMode = .environment, dryRun: Bool = false,
        store: ([Add]) throws -> ImportRecords.Reply
    ) rethrows -> Report {
        var report = Report()
        var stored = Set(plan.items.map(\.record.ref))
        var reasons: [Ref: String] = [:]
        var changed: [Move] = []
        if !dryRun, !plan.items.isEmpty {
            let reply = try store(plan.items)
            report.added = reply.added
            report.replaced = reply.replaced
            report.skipped = reply.skipped
            stored = Set(reply.added + reply.replaced)
            for skipped in reply.skipped { reasons[skipped.ref] = skipped.reason }
        }
        for move in plan.moves {
            let missing = move.bindings.map(\.ref).filter { !stored.contains($0) }
            guard missing.isEmpty else {
                for ref in missing where reasons[ref] == "exists" && !report.existing.contains(ref) { report.existing.append(ref) }
                let named = missing.map { ref in reasons[ref].map { "\(ref.path) (\(Printable.clean($0, limit: 120)))" } ?? ref.path }
                report.outcomes.append(Outcome(
                    agent: move.server.agent, server: move.server.name, status: .failed,
                    summary: "was left as it is, because its key was not stored: \(named.joined(separator: ", "))", details: []))
                continue
            }
            let outcome = rewrite(move, mode: mode, dryRun: dryRun)
            if outcome.status == .changed, !dryRun { changed.append(move) }
            report.outcomes.append(outcome)
        }
        report.copies = copies(holdingKeysOf: changed)
        return report
    }

    // MARK: - Rewriting

    /// Changes how the agent starts one server. Call it once the server's
    /// keys are in the vault, and not before: what is taken out of the
    /// agent's file here is not kept anywhere else.
    public func rewrite(_ move: Move, mode: RunMode = .environment, dryRun: Bool = false) -> Outcome {
        let server = move.server
        func outcome(_ status: AgentSetup.Outcome.Status, _ summary: String, _ details: [String] = []) -> Outcome {
            Outcome(
                agent: server.agent, server: server.name, status: status, summary: summary,
                details: details.map { Printable.clean(Self.discreet($0, hiding: Array(server.values.values) + server.kept)) })
        }
        guard server.movable, server.entry["command"]?.string?.isEmpty == false else {
            return outcome(.manual, "was left as it is: \(server.hindrance ?? "it has no command to start")")
        }
        let entry = rewritten(move, mode: mode)

        switch server.location {
        case .claude(let scope):
            let text = entry.serialized(.compact)
            // What is passed here is on a command line, where every
            // program on the machine can read it. So the entry as it
            // will be passed is looked through once more, for the keys
            // that stay and for the very values that are being moved:
            // one of those may be in the entry a second time, and this
            // check does not lean on the look having noticed.
            let secrets = server.kept + Array(server.values.values)
            let stays = secrets.contains { !$0.isEmpty && (text.contains($0) || text.contains(Self.written($0))) }
            guard !stays, SecretDetector.scan(text, limit: 1).isEmpty else {
                return outcome(.manual, "was left as it is: its entry still holds what looks like a key, and that may not pass through a command line")
            }
            let remove = [Agent.claude.program, "mcp", "remove", "--scope", scope, server.name]
            let add = [Agent.claude.program, "mcp", "add-json", "--scope", scope, server.name, text]
            let byHand = [ShellWords.line(remove), ShellWords.line(add)]
            guard let program = environment.locate(Agent.claude.program) else {
                return outcome(.manual, "the `claude` command was not found. To change the server yourself:", byHand)
            }
            if dryRun { return outcome(.changed, "would run:", byHand) }
            let removed = environment.run([program] + remove.dropFirst())
            guard removed.status == 0 else {
                return outcome(.failed, "`\(byHand[0])` failed, and the server is as it was", Self.lines(of: removed.output))
            }
            let added = environment.run([program] + add.dropFirst())
            // Claude Code says "already exists" and still ends well, so
            // what counts is what its list holds now.
            let now = registered(server.name, scope: scope)
            guard added.status == 0, let now, now["command"] == entry["command"], now["args"] == entry["args"] else {
                return outcome(
                    .failed, "the server was taken out of Claude Code's list and could not be put back. Add it again with:",
                    [byHand[1]] + Self.lines(of: added.output))
            }
            return outcome(.changed, "is now started through \(Brand.cli)")

        case .file(let file, let key):
            var target = file.resolvingSymlinksInPath()
            if server.projectFile != nil {
                // Asked again, here where it is written: the link may be
                // newer than the look that found the server.
                guard let real = Self.real(file) else { return outcome(.failed, "\(shown(file)) can no longer be read") }
                guard isInProject(real) else {
                    return outcome(.failed, "\(shown(file)) leads out of this project through a link, and was left alone")
                }
                target = real
            }
            guard let data = FileManager.default.contents(atPath: target.path), let text = String(data: data, encoding: .utf8) else {
                return outcome(.failed, "\(shown(file)) can no longer be read")
            }
            do {
                var document = try JSONDocument(text)
                // The file as it is now, not as it was when the server
                // was found: every name on the way to the entry has to
                // be there once, or the entry that is changed may not be
                // the one the agent reads.
                guard document.root.count(of: key) <= 1 else {
                    return outcome(.failed, "\(shown(file)) has \"\(key)\" \(Self.twice). It was left alone.")
                }
                guard (document.node(at: [.key(key)])?.count(of: server.name) ?? 0) <= 1 else {
                    return outcome(.failed, "\(shown(file)) has a server of this name \(Self.twice). It was left alone.")
                }
                let path: [JSONDocument.Step] = [.key(key), .key(server.name)]
                // The file may have changed since it was read.
                guard document.node(at: path)?.json == server.entry else {
                    return outcome(.failed, "\(shown(file)) changed while this was running. Run it again.")
                }
                try document.set(entry, at: path)
                if dryRun {
                    return outcome(.changed, "would be changed in \(shown(file)):", AgentSetup.difference(from: text, to: document.text))
                }
                try AgentSetup.write(document.text, to: target)
            } catch {
                return outcome(.failed, "\(shown(file)) could not be changed", ["\(error)"])
            }
            return outcome(.changed, "is now started through \(Brand.cli)")

        case .codex:
            let arguments = (entry["args"]?.array ?? []).map { $0.serialized(.compact) }.joined(separator: ", ")
            return outcome(
                .manual,
                "\(Brand.cli) does not write Codex's TOML file. Under [mcp_servers.\(Printable.clean(server.name, limit: 80))] in \(server.place):",
                [
                    "command = \(JSON.string(environment.command).serialized(.compact))",
                    "args = [\(arguments)]",
                    "and take \(move.bindings.map(\.variable).joined(separator: ", ")) out of its env",
                ])
        }
    }

    /// What Claude Code lists under a name now.
    private func registered(_ name: String, scope: String) -> JSON? {
        guard let file = locations.serverFile(.claude), let data = FileManager.default.contents(atPath: file.path),
              let root = try? JSON.parse(data) else { return nil }
        if scope == "user" { return root["mcpServers"]?[name] }
        for path in Set([directory.path, directory.resolvingSymlinksInPath().path]) {
            if let entry = root["projects"]?[path]?["mcpServers"]?[name] { return entry }
        }
        return nil
    }

    /// A line that is about to be shown, with no key in it: neither one
    /// of the values that are being moved, nor anything else that has the
    /// look of a credential.
    static func discreet(_ line: String, hiding values: some Sequence<String>) -> String {
        var result = line
        for value in values where !value.isEmpty {
            result = result.replacingOccurrences(of: value, with: "…")
            let written = Self.written(value)
            if written != value { result = result.replacingOccurrences(of: written, with: "…") }
        }
        var bytes = Array(result.utf8)
        for finding in SecretDetector.scan(result).reversed() where finding.range.upperBound <= bytes.count {
            bytes.replaceSubrange(finding.range, with: Array("…".utf8))
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// A value as it stands in a file: inside a JSON string.
    private static func written(_ value: String) -> String {
        String(JSON.string(value).serialized(.compact).dropFirst().dropLast())
    }

    private static func lines(of output: String) -> [String] {
        let plain = output.replacingOccurrences(of: "\u{1B}\\[[0-9;?]*[A-Za-z]", with: "", options: .regularExpression)
        return plain.split(whereSeparator: \.isNewline).suffix(6).map { Printable.clean(String($0)) }.filter { !$0.isEmpty }
    }

    // MARK: - Afterwards

    /// Copies of Claude Code's own file that it keeps, which hold what the
    /// file held when they were made.
    public func agentBackups() -> [URL] {
        let directory = locations.directory(.claude).appendingPathComponent("backups", isDirectory: true)
        let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        return names.filter { $0.hasPrefix(".claude.json.backup") }.sorted().map { directory.appendingPathComponent($0) }
    }

    /// The copies `credvalet setup` keeps of the files these servers were
    /// listed in, as far as a key that was moved is still in them.
    ///
    /// Before setup changes a file it copies it whole into a folder of
    /// its own (`AgentSetup.keep`). Where an agent keeps its hooks and
    /// its servers in one file, as Gemini CLI does, that copy has the
    /// servers' keys in it. Taking a key out of the file leaves the copy
    /// as it was: a plain file with the key in it, in a place nobody
    /// thinks of.
    ///
    /// Nothing is deleted here. A copy is the person's way back, and
    /// theirs to delete. Only a copy that was read and found to hold one
    /// of these keys is named, so that what is said about it is true.
    func copies(holdingKeysOf moves: [Move]) -> [Kept] {
        var moved: [Agent: [String]] = [:]
        for move in moves {
            guard case .file = move.server.location else { continue }
            moved[move.server.agent, default: []] += move.bindings.compactMap { move.server.values[$0.variable] }
        }
        // One folder for each run of setup.
        let root = environment.backups.deletingLastPathComponent()
        var result: [Kept] = []
        for agent in Agent.allCases {
            // Setup copies the file an agent's hooks are in. A copy can
            // only hold a server's key where that is the file with the
            // servers too.
            guard let values = moved[agent], let file = locations.hookFile(agent), file == locations.serverFile(agent) else { continue }
            let name = "\(agent.rawValue)-\(file.lastPathComponent)"
            var copies: [URL] = []
            for folder in Self.names(in: root) {
                let directory = root.appendingPathComponent(folder, isDirectory: true)
                for copy in Self.names(in: directory) where Self.isCopy(copy, named: name) {
                    let url = directory.appendingPathComponent(copy)
                    guard let data = FileManager.default.contents(atPath: url.path), Self.holds(data, anyOf: values) else { continue }
                    copies.append(url)
                }
            }
            if !copies.isEmpty { result.append(Kept(file: locations.shown(file), copies: copies)) }
        }
        return result
    }

    private static func names(in directory: URL) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []).sorted()
    }

    /// Whether a file in one of setup's folders is a copy of the file it
    /// keeps under `name`: the second copy of one run has a number after
    /// the name.
    private static func isCopy(_ file: String, named name: String) -> Bool {
        if file == name { return true }
        guard file.hasPrefix(name + "-") else { return false }
        let number = file.dropFirst(name.count + 1)
        return !number.isEmpty && number.allSatisfy { $0.isASCII && $0.isNumber }
    }

    /// Whether one of these values stands in a file: as it is, or the way
    /// a JSON file may write it, with escapes.
    private static func holds(_ data: Data, anyOf values: [String]) -> Bool {
        let text = String(decoding: data, as: UTF8.self)
        let strings = (try? JSON.parse(data))?.allStrings ?? []
        return values.contains { value in
            !value.isEmpty && (text.contains(value) || text.contains(written(value)) || strings.contains { $0.contains(value) })
        }
    }

    /// A path the way a person writes it.
    public func display(_ file: URL) -> String { locations.shown(file) }
}
