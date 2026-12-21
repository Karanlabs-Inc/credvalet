import ArgumentParser
import Foundation
import CredValetCore

/// Where a secret's value comes from. Never from an argument: arguments are
/// visible to every process on the machine and end up in shell history.
struct SecretSourceOptions: ParsableArguments {
    @Flag(name: .long, help: "Read the value from standard input.")
    var stdin = false

    @Flag(name: .long, help: "Take the value from the clipboard, then clear the clipboard. The value never passes through this command.")
    var clipboard = false

    @Flag(name: .long, help: "Have \(Brand.displayName) ask the person at the keyboard to type the value. It never passes through this command.")
    var ask = false

    @Option(name: .customLong("from-env"), help: "Read the value from this environment variable.")
    var fromEnvironment: String?

    @Option(name: .customLong("from-file"), help: "Read the value from this file.")
    var fromFile: String?

    func validate() throws {
        let chosen = [stdin, clipboard, ask, fromEnvironment != nil, fromFile != nil].filter { $0 }.count
        guard chosen <= 1 else {
            throw ValidationError("Choose one of --stdin, --clipboard, --ask, --from-env and --from-file.")
        }
    }

    /// True if none of the flags was given.
    var isUnspecified: Bool {
        !stdin && !clipboard && !ask && fromEnvironment == nil && fromFile == nil
    }

    /// Builds the input for the daemon. Returns nil if no value was given
    /// and none can be asked for, which callers treat as "no secret yet".
    func resolve(field: String?, what: String) throws -> SecretInput? {
        if clipboard { return SecretInput(field: field, source: .clipboard) }
        if ask { return SecretInput(field: field, source: .prompt) }
        if let name = fromEnvironment {
            guard let value = ProcessInfo.processInfo.environment[name], !value.isEmpty else {
                throw CredValetError.invalid("the environment variable \(name) is not set")
            }
            return SecretInput(field: field, value: Data(value.utf8))
        }
        if let path = fromFile {
            guard let data = FileManager.default.contents(atPath: (path as NSString).expandingTildeInPath), !data.isEmpty else {
                throw CredValetError.invalid("cannot read \(path), or it is empty")
            }
            return SecretInput(field: field, value: data)
        }
        if stdin {
            var data = Terminal.readStandardInput()
            while let last = data.last, last == 0x0a || last == 0x0d { data.removeLast() }
            guard !data.isEmpty else { throw CredValetError.invalid("nothing on standard input") }
            return SecretInput(field: field, value: data)
        }
        // No flag: ask here if a person is at a terminal.
        guard Terminal.isTerminal(STDIN_FILENO) else { return nil }
        guard let typed = try Terminal.readHidden(prompt: "\(what) (hidden, paste or type, then Enter): "), !typed.isEmpty else {
            throw CredValetError.invalid("no value entered")
        }
        return SecretInput(field: field, value: Data(typed))
    }

    /// True if the value was typed or pasted at this command's own prompt.
    var asksHere: Bool {
        isUnspecified && Terminal.isTerminal(STDIN_FILENO)
    }

    /// How much was stored, for a person who could not see what they
    /// typed. A paste that was cut short shows here, and nowhere else.
    /// The value itself is never part of it.
    static func size(of value: Data) -> String {
        guard let text = String(data: value, encoding: .utf8) else { return "\(value.count) bytes" }
        let characters = text.unicodeScalars.count
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).count
        let count = "\(characters) character\(characters == 1 ? "" : "s")"
        return lines > 1 ? "\(count) in \(lines) lines" : count
    }

    /// What to tell whoever typed a value at this command's own prompt,
    /// if the record sends it in requests and it is short enough to be
    /// found by trying (`GuessableValue`).
    ///
    /// Said there and nowhere else. Whoever typed the value knows it, so
    /// this tells them nothing they could not count. A value that came
    /// another way was read by the daemon (`--clipboard`, `--ask`), which
    /// tells the person in its own prompt, or was handed in by the caller,
    /// which may be an agent: what an agent is told is the same for every
    /// value.
    static func guessableNote(for value: Data, storedIn record: RecordInfo) -> String? {
        guard record.kind.isSentInRequests, !record.hosts.isEmpty, GuessableValue.isGuessable(value) else { return nil }
        return GuessableValue.note
    }
}

/// Options that describe where a secret goes and how it is attached.
struct RecipeOptions: ParsableArguments {
    @Option(name: .customLong("host"), help: "A host the secret may be sent to. Repeat for several. Examples: api.example.com, *.example.com, http://localhost:3000.")
    var hosts: [String] = []

    @Option(name: .customLong("auth"), help: "How to attach the secret: \"bearer\", \"header:X-Api-Key\", \"header:Authorization=Token {secret}\", \"query:api_key\", \"basic:USERNAME\" or \"path:/bot{secret}\".")
    var auth: String?

    func recipe() throws -> AuthRecipe? {
        guard let auth else { return nil }
        let text = auth.trimmingCharacters(in: .whitespaces)
        let lower = text.lowercased()
        var recipe: AuthRecipe
        if lower == "bearer" {
            recipe = .bearer
        } else if lower.hasPrefix("header:") {
            let rest = String(text.dropFirst(7))
            if let equals = rest.firstIndex(of: "=") {
                recipe = AuthRecipe(headers: [String(rest[..<equals]): String(rest[rest.index(after: equals)...])])
            } else {
                recipe = .header(rest)
            }
        } else if lower.hasPrefix("query:") {
            recipe = .query(String(text.dropFirst(6)))
        } else if lower.hasPrefix("basic:") {
            recipe = AuthRecipe(basic: .init(username: String(text.dropFirst(6)), password: "{secret}"))
        } else if lower.hasPrefix("path:") {
            recipe = AuthRecipe(pathPrefix: String(text.dropFirst(5)))
        } else {
            throw CredValetError.invalid("--auth '\(auth)' is not understood (see `\(Brand.cli) add --help`)")
        }
        try recipe.validate()
        return recipe
    }
}

func parseFields(_ pairs: [String]) throws -> [String: String]? {
    guard !pairs.isEmpty else { return nil }
    var result: [String: String] = [:]
    for pair in pairs {
        guard let equals = pair.firstIndex(of: "="), equals != pair.startIndex else {
            throw CredValetError.invalid("--field '\(pair)' must be written name=value")
        }
        result[String(pair[..<equals])] = String(pair[pair.index(after: equals)...])
    }
    return result
}

struct AddCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "add", abstract: "Add a record.",
        discussion: """
            For a service \(Brand.displayName) knows (see `\(Brand.cli) services`), the ref is enough:

              \(Brand.cli) add myapp/anthropic --clipboard

            For anything else, say where the secret goes and how:

              \(Brand.cli) add myapp/internal-api --host api.internal.example.com --auth header:X-Api-Key --clipboard

            A server and its SSH key:

              \(Brand.cli) add keys/hetzner --generate-ssh-key
              \(Brand.cli) add hetzner/web1 --kind server --field host=203.0.113.7 --field user=root --field key=credvalet://keys/hetzner

            The value is read from a hidden prompt when you are at a terminal. An \
            agent uses --clipboard or --ask, so the value never enters its context.
            """)

    @Argument(help: "The new record's ref, for example myapp/stripe/prod.")
    var ref: Ref

    @Option(help: "The service this is a credential for. Fills in hosts and auth recipe.")
    var service: String?

    @Option(help: "What kind of record.")
    var kind: RecordKind?

    @Option(help: "A display name.")
    var title: String?

    @Option(name: [.customLong("environment"), .customShort("E")], help: "prod, dev, staging, ...")
    var environment: String?

    @Option(name: .customLong("tag"), help: "A tag. Repeat for several.")
    var tags: [String] = []

    @Option(name: .customLong("field"), help: "A plain (non-secret) field, as name=value. Repeat for several.")
    var fields: [String] = []

    @OptionGroup var recipe: RecipeOptions

    @Option(name: .customLong("env-name"), help: "The environment variable programs expect this in.")
    var envName: String?

    @Option(help: "How often agents must ask. Default: standard.")
    var level: SecurityLevel?

    @Option(name: .customLong("secret-field"), help: "Name of the secret field, if not the default for the kind.")
    var secretField: String?

    @Flag(name: .customLong("write-once"), help: "Never display the value again, not even in the app.")
    var writeOnce = false

    @Flag(name: .customLong("no-env"), help: "Never hand the value to a program. Usable through `http` and the proxy only. This is how a record with hosts and an auth recipe starts out.")
    var noEnvironment = false

    @Flag(name: .customLong("allow-env"), help: "Let the value be handed to a program, for a record that has hosts and an auth recipe. The program can read it, and the record's hosts and rules do not bind it.")
    var allowEnvironment = false

    @Flag(name: .customLong("generate-ssh-key"), help: "Generate a new Ed25519 SSH key in the vault.")
    var generateSSHKey = false

    @Option(help: "Free-text notes.")
    var notes: String?

    @Option(help: ArgumentHelp(stringLiteral: ExpiryOption.help), transform: ExpiryOption.init(parsing:))
    var expires: ExpiryOption?

    @OptionGroup var source: SecretSourceOptions
    @OptionGroup var output: OutputOptions

    func run() throws {
        try attempt {
            guard !(noEnvironment && allowEnvironment) else {
                throw CredValetError.invalid("--no-env and --allow-env say opposite things: give one of them")
            }
            var secrets: [SecretInput] = []
            if generateSSHKey {
                guard source.isUnspecified else {
                    throw CredValetError.invalid("--generate-ssh-key creates the value itself; drop the other source flag")
                }
                secrets.append(SecretInput(field: "privateKey", source: .generateSSHKey))
            } else if let input = try source.resolve(field: secretField, what: "Value for \(ref)") {
                secrets.append(input)
            } else if kind != .server {
                throw CredValetError.invalid(
                    "no value given: use --clipboard or --ask (the value never passes through this command), or --stdin")
            }

            let draft = RecordDraft(
                ref: ref, kind: kind ?? (generateSSHKey ? .sshKey : nil), title: title, service: service,
                environment: environment, tags: tags.isEmpty ? nil : tags, fields: try parseFields(fields),
                hosts: recipe.hosts.isEmpty ? nil : recipe.hosts, auth: try recipe.recipe(),
                envName: envName, level: level, writeOnce: writeOnce ? true : nil,
                allowEnvironment: noEnvironment ? false : (allowEnvironment ? true : nil), notes: notes,
                expiresAt: expires?.date)
            let record = try connect().call(Add(record: draft, secrets: secrets))
            if !generateSSHKey, source.asksHere, let value = secrets.first?.value {
                warn("Stored a value of \(SecretSourceOptions.size(of: value)).")
                if let note = SecretSourceOptions.guessableNote(for: value, storedIn: record) { warn(note) }
            }
            if output.json { return try Output.json(record) }
            print("Added \(record.ref.url)")
            Output.describe(record)
            if record.hosts.isEmpty, let example = record.service.flatMap({ ServiceCatalog.definition(id: $0) })?.hostToName {
                // Every customer of such a service has a host of their
                // own, and the key goes to that one only.
                warn("It has no host yet, so it can be handed to programs but not sent in requests. "
                    + "Name the host that is yours: `\(Brand.cli) edit \(record.ref.path) --host \(example)`")
            }
            if source.clipboard { warn("The clipboard was cleared.") }
        }
    }
}

struct SetCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "set", abstract: "Set or replace a secret value of an existing record.",
        discussion: """
            Replacing a value needs a person's approval. The record keeps its \
            hosts, rules and level, so this is also how a key is rotated:

              \(Brand.cli) set myapp/stripe --clipboard
              \(Brand.cli) rotate myapp/stripe --clipboard     (the same command under another name)

            An expiry date belongs to the value it was noted for. Replacing a \
            record's main secret clears it, unless --expires gives the new one.
            """,
        aliases: ["rotate"])

    @Argument(help: "The record.")
    var ref: Ref

    @Option(name: .customLong("field"), help: "The secret field to set. Default: the record's main secret.")
    var field: String?

    @Option(help: ArgumentHelp(stringLiteral: ExpiryOption.help), transform: ExpiryOption.init(parsing:))
    var expires: ExpiryOption?

    @OptionGroup var source: SecretSourceOptions
    @OptionGroup var output: OutputOptions

    func run() throws {
        try attempt {
            guard let input = try source.resolve(field: field, what: "New value for \(ref)") else {
                throw CredValetError.invalid(
                    "no value given: use --clipboard or --ask (the value never passes through this command), or --stdin")
            }
            let before = try? connect().call(Describe(ref: ref))
            let record = try connect().call(SetSecret(ref: ref, secret: input, expiresAt: expires?.date))
            if source.asksHere, let value = input.value {
                warn("Stored a value of \(SecretSourceOptions.size(of: value)).")
                if let note = SecretSourceOptions.guessableNote(for: value, storedIn: record) { warn(note) }
            }
            if output.json { return try Output.json(record) }
            print("Updated \(record.ref.url)")
            if let old = before?.expiresAt, record.expiresAt == nil {
                warn("The expiry date \(Timestamp.day(old)) was the old value's and was cleared. "
                    + "Note the new one with `\(Brand.cli) edit \(record.ref.path) --expires <date>`.")
            }
            if source.clipboard { warn("The clipboard was cleared.") }
        }
    }
}

struct EditCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "edit", abstract: "Change a record's details. Needs a person's approval.",
        discussion: """
            Every change is shown to a person before it is made, because a record's \
            hosts, auth recipe, level and rules decide where its secret can go.

              \(Brand.cli) edit myapp/stripe --level strict
              \(Brand.cli) edit myapp/stripe --rule "deny DELETE" --rule "allow GET /v1/**"
              \(Brand.cli) edit myapp/stripe --rename myapp/stripe/prod
              \(Brand.cli) edit myapp/github --expires 2027-01-31
            """)

    @Argument(help: "The record.")
    var ref: Ref

    @Option(help: "Give the record a new ref.")
    var rename: Ref?

    @Option(help: "What kind of record.")
    var kind: RecordKind?

    @Option(help: "A display name. Empty to clear.")
    var title: String?

    @Option(help: "The service. Empty to clear.")
    var service: String?

    @Option(name: [.customLong("environment"), .customShort("E")], help: "prod, dev, staging, ... Empty to clear.")
    var environment: String?

    @Option(name: .customLong("tag"), help: "Replace the tags with these. Repeat for several.")
    var tags: [String] = []

    @Flag(name: .customLong("clear-tags"), help: "Remove all tags.")
    var clearTags = false

    @Option(name: .customLong("field"), help: "Set a plain field, as name=value. Repeat for several.")
    var fields: [String] = []

    @Option(name: .customLong("remove-field"), help: "Remove a field. Repeat for several.")
    var removeFields: [String] = []

    @OptionGroup var recipe: RecipeOptions

    @Flag(name: .customLong("clear-hosts"), help: "Remove all hosts.")
    var clearHosts = false

    @Flag(name: .customLong("clear-auth"), help: "Remove the auth recipe.")
    var clearAuth = false

    @Option(name: .customLong("env-name"), help: "The environment variable programs expect this in. Empty to clear.")
    var envName: String?

    @Option(help: "open, standard, strict or offLimits.")
    var level: SecurityLevel?

    @Option(name: .customLong("rule"), help: "Replace the record's rules with these, in order. Example: \"deny DELETE /v1/**\". Repeat for several.")
    var rules: [String] = []

    @Flag(name: .customLong("clear-rules"), help: "Remove all rules.")
    var clearRules = false

    @Option(name: .customLong("write-once"), help: "true or false.")
    var writeOnce: Bool?

    @Option(name: .customLong("allow-env"), help: "true or false: whether the value may be handed to a program, which can then read it and is not bound by the record's hosts and rules.")
    var allowEnvironment: Bool?

    @Option(help: "Free-text notes. Empty to clear.")
    var notes: String?

    @Option(help: ArgumentHelp(stringLiteral: ExpiryOption.help + " `never` to clear."), transform: ExpiryOption.init(parsing:))
    var expires: ExpiryOption?

    @OptionGroup var output: OutputOptions

    func run() throws {
        try attempt {
            var changes = RecordChanges()
            changes.ref = rename
            changes.kind = kind
            changes.title = title
            changes.service = service
            changes.environment = environment
            changes.tags = clearTags ? [] : (tags.isEmpty ? nil : tags)
            changes.setFields = try parseFields(fields)
            changes.removeFields = removeFields.isEmpty ? nil : removeFields
            changes.hosts = clearHosts ? [] : (recipe.hosts.isEmpty ? nil : recipe.hosts)
            changes.auth = try recipe.recipe()
            changes.clearAuth = clearAuth ? true : nil
            changes.envName = envName
            changes.level = level
            changes.rules = clearRules ? [] : (rules.isEmpty ? nil : try rules.map { try AccessRule(parsing: $0) })
            changes.writeOnce = writeOnce
            changes.allowEnvironment = allowEnvironment
            changes.notes = notes
            if let expires {
                changes.expiresAt = expires.date
                changes.clearExpiry = expires.date == nil ? true : nil
            }
            guard !changes.isEmpty else { throw CredValetError.invalid("nothing to change: give at least one option") }

            let record = try connect().call(Edit(ref: ref, changes: changes))
            if output.json { return try Output.json(record) }
            print("Updated \(record.ref.url)")
            Output.describe(record)
        }
    }
}

struct RemoveCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "rm", abstract: "Delete a record. Needs a person's approval.", aliases: ["remove"])

    @Argument(help: "The record.")
    var ref: Ref

    func run() throws {
        try attempt {
            _ = try connect().call(Remove(ref: ref))
            print("Deleted \(ref.url)")
        }
    }
}

struct ImportCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "import", abstract: "Move the secrets of a .env file into the vault.",
        discussion: """
            Entries that look like credentials become records named \
            <project>/<name>. Everything else is left where it is. Nothing in the \
            file is changed.

            A \(Manifest.fileName) is written next to the file. It maps each variable that \
            was stored to its record, holds no secrets, is safe to commit, and makes \
            `\(Brand.cli) run -- <command>` work in that directory. If the file is \
            there already, lines are added at its end and none is changed.

            A record that already exists is not touched, and its variable is not \
            added to \(Manifest.fileName): the vault may hold another value than the \
            file. Use --overwrite to replace it.
            """)

    @Argument(help: "The file to import, for example .env.local.", completion: .file())
    var file: String

    @Option(help: "First part of the new refs. Default: the name of the file's directory.")
    var project: String?

    @Option(name: [.customLong("environment"), .customShort("E")], help: "Environment for the new records. Default: taken from the file name.")
    var environment: String?

    @Flag(help: "Import every entry, not only those that look like credentials.")
    var all = false

    @Flag(name: .customLong("dry-run"), help: "Show what would be imported, without doing it.")
    var dryRun = false

    @Flag(help: "Replace the value of records that already exist. Needs approval.")
    var overwrite = false

    @Flag(inversion: .prefixedNo, help: "Write a \(Manifest.fileName) next to the file.")
    var manifest = true

    @Option(help: "Level for the new records.")
    var level: SecurityLevel?

    @Flag(name: .customLong("allow-env"), help: "Let the new records be handed to a program, also those of services \(Brand.displayName) can send requests for. Such a program can read the value, and the record's hosts and rules do not bind it.")
    var allowEnvironment = false

    @OptionGroup var output: OutputOptions

    func run() throws {
        try attempt {
            let url = URL(fileURLWithPath: (file as NSString).expandingTildeInPath).standardizedFileURL
            guard let data = FileManager.default.contents(atPath: url.path), let text = String(data: data, encoding: .utf8) else {
                throw CredValetError.invalid("cannot read \(file)")
            }
            let directory = url.deletingLastPathComponent()
            let projectSlug = Ref.slug(project ?? directory.lastPathComponent)
            guard !projectSlug.isEmpty else { throw CredValetError.invalid("cannot derive a project name; pass --project") }
            let environmentName = environment ?? SecretHeuristics.environment(fromFileName: url.lastPathComponent)
            let source = Printable.clean(url.lastPathComponent)

            let plan = ImportPlan(
                entries: DotEnv.parse(text), project: projectSlug, environment: environmentName, all: all, level: level,
                allowEnvironment: allowEnvironment)
            for note in plan.notes { warn(note) }

            if dryRun {
                if output.json {
                    try Output.json(plan.items.map { ["variable": $0.variable, "ref": $0.ref.path] })
                } else {
                    Output.table(plan.items.map { [$0.variable, "→", $0.ref.url] })
                }
                if !plan.left.isEmpty { warn("Left in the file (not credentials): \(Self.list(plan.left))") }
                if !plan.unusable.isEmpty {
                    warn("Would not be stored: " + Self.list(plan.unusable.map { "\($0.variable) (\($0.reason))" }))
                }
                return
            }
            guard !plan.items.isEmpty else {
                if !plan.unusable.isEmpty {
                    warn("Not stored: " + Self.list(plan.unusable.map { "\($0.variable) (\($0.reason))" }))
                }
                return warn("Nothing in \(source) looks like a credential \(Brand.cli) can store. Use --all to import everything.")
            }

            // Read before anything is stored: a manifest that cannot be
            // added to should stop the import, not be found out after it.
            let target = directory.appendingPathComponent(Manifest.fileName, isDirectory: false)
            var existing: String?
            var bound = Manifest()
            if manifest, FileManager.default.fileExists(atPath: target.path) {
                guard let current = try? String(contentsOf: target, encoding: .utf8) else {
                    throw CredValetError.invalid(
                        "cannot read \(target.path), so nothing was imported. Correct the file, or pass --no-manifest.")
                }
                do {
                    bound = try Manifest(parsing: current)
                } catch let error as CredValetError {
                    throw CredValetError.invalid("\(error.message). Nothing was imported. Correct the file, or pass --no-manifest.")
                }
                existing = current
            }

            let reply = try connect().call(ImportRecords(items: plan.items.map(\.add), overwrite: overwrite))
            if output.json {
                try Output.json(reply)
            } else {
                for ref in reply.added { print("added     \(ref.url)") }
                for ref in reply.replaced { print("replaced  \(ref.url)") }
                for skipped in reply.skipped { print("skipped   \(skipped.ref.url)  (\(skipped.reason))") }
            }
            if !plan.left.isEmpty { warn("Left in the file (not credentials): \(Self.list(plan.left))") }

            // Each variable has a record of its own, so what the service
            // says of a record it says of one variable.
            let stored = Set(reply.added + reply.replaced)
            var reasons: [Ref: String] = [:]
            for skipped in reply.skipped { reasons[skipped.ref] = skipped.reason }
            let kept = plan.items.filter { stored.contains($0.ref) }
            let existed = plan.items.filter { !stored.contains($0.ref) && reasons[$0.ref] == "exists" }
            var missing = plan.unusable
            for item in plan.items where !stored.contains(item.ref) && reasons[item.ref] != "exists" {
                missing.append((item.variable, reasons[item.ref] ?? "the service did not say what became of it"))
            }

            if manifest {
                // Only what this import stored. Any other variable in the
                // manifest would hand a command a value from somewhere else.
                let addition = try Manifest.adding(
                    kept.map { EnvBinding(name: $0.variable, pointer: SecretPointer(ref: $0.ref)) }, to: existing)
                if let text = addition.text {
                    do {
                        try text.write(to: target, atomically: true, encoding: .utf8)
                        // A new file is the person's alone to write to.
                        // `\(Brand.cli) run` uses no other kind.
                        if existing == nil {
                            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: target.path)
                        }
                    } catch {
                        throw CredValetError.storage("cannot write \(target.path): \(error.localizedDescription)")
                    }
                    warn(existing == nil
                        ? "Wrote \(target.path). Run commands with `\(Brand.cli) run -- <command>`."
                        : "Added \(Self.list(addition.added)) to \(target.path). Run commands with `\(Brand.cli) run -- <command>`.")
                    if let reason = Manifest.distrust(of: target) {
                        warn("`\(Brand.cli) run` will pass that file over until this is put right: \(reason).")
                    }
                }
                for line in addition.kept {
                    let now = line.pointer.map { "points \(line.name) at \($0)" } ?? "sets \(line.name) to a text of its own"
                    let record = kept.first { $0.variable == line.name }?.ref.url ?? ""
                    warn("\(target.path) already \(now), and that line was left as it is. The imported value is in \(record).")
                }
            }

            if !existed.isEmpty {
                warn("Already in the vault, and not changed: " + Self.list(existed.map { "\($0.ref.path) (\($0.variable))" }))
                warn("The vault may hold other values for these than \(source) does. To replace them, run the import again with --overwrite.")
                let unbound = existed.filter { bound.entry(named: $0.variable)?.pointer != SecretPointer(ref: $0.ref) }
                if manifest, !unbound.isEmpty {
                    warn("They were not added to \(Manifest.fileName). To use what the vault holds, add the lines yourself:")
                    for item in unbound { warn("  \(item.variable)=\(item.ref.url)") }
                }
            }
            if !missing.isEmpty {
                warn("Not stored: " + Self.list(missing.map { "\($0.variable) (\($0.reason))" }))
            }
            if !kept.isEmpty {
                warn("The values are still in \(source). Once the vault copy works for you, remove these from the file: \(Self.list(kept.map(\.variable)))")
            }
            let staying = existed.map(\.variable) + missing.map(\.variable)
            if !staying.isEmpty {
                warn("Keep these in \(source), they are not in the vault from this import: \(Self.list(staying))")
            }
        }
    }

    /// Names from a file somebody else may have written, for a line on a terminal.
    static func list(_ names: [String]) -> String {
        names.map { Printable.clean($0) }.joined(separator: ", ")
    }
}

/// What an import makes of the entries of an environment file: which
/// become records, under which names, and which are left out and why.
///
/// Every variable gets a record of its own. Two variables can ask for the
/// same record name: `SERVICE_TOKEN` and `service_token`, or `GITHUB_TOKEN`
/// and `GH_TOKEN`, which are both the token of one service. Stored under
/// one name, the first would be kept and the others bound to it, and a
/// program would be handed another variable's value. So the later one is
/// given a name of its own.
struct ImportPlan {
    struct Item {
        var variable: String
        var ref: Ref
        var add: Add
    }

    /// The records to make, in the order of the file. No two share a ref
    /// or a variable.
    var items: [Item] = []
    /// Entries that do not look like credentials.
    var left: [String] = []
    /// Entries that look like credentials and cannot be stored.
    var unusable: [(variable: String, reason: String)] = []
    /// What a person should be told about the names that were chosen.
    var notes: [String] = []

    /// - Parameter allowEnvironment: whether the records are to be handed
    ///   to programs whatever they are. Left to the daemon otherwise,
    ///   which hands over only what cannot be used in another way.
    init(
        entries: [DotEnv.Entry], project: String, environment: String?, all: Bool, level: SecurityLevel?,
        allowEnvironment: Bool = false
    ) {
        // A variable that is set twice has the value a program reading
        // the file would end up with: the last one.
        var order: [String] = []
        var values: [String: String] = [:]
        for entry in entries {
            if values[entry.name] == nil {
                order.append(entry.name)
            } else if !notes.contains(where: { $0.hasPrefix("\(Printable.clean(entry.name)) is set more than once") }) {
                notes.append("\(Printable.clean(entry.name)) is set more than once. Its last value is the one that counts, as for a program that reads the file.")
            }
            values[entry.name] = entry.value
        }

        var taken: [String: String] = [:]
        for name in order {
            let value = values[name] ?? ""
            guard !value.isEmpty, all || SecretHeuristics.looksSecret(name: name, value: value) else {
                left.append(name)
                continue
            }
            // The record remembers the variable, and the manifest is
            // made of such names. One that neither can hold is left out
            // here, before anything is sent.
            guard (try? Record.validateEnvironmentName(name)) != nil else {
                unusable.append((name, "not a valid environment variable name"))
                continue
            }
            let definition = ServiceCatalog.definition(forEnvironmentName: name)
            // A known variable is named after its service; anything else
            // after the variable itself.
            let own = Ref.slug(name)
            var candidates = [definition?.id ?? own]
            if !own.isEmpty {
                if own != candidates[0] { candidates.append(own) }
                candidates += (2...99).map { "\(own)-\($0)" }
            }
            func path(_ part: String) -> String {
                project + "/" + part + (environment.map { "/" + $0 } ?? "")
            }
            guard let part = candidates.first(where: { !$0.isEmpty && taken[path($0)] == nil }) else {
                unusable.append((name, "no record name could be made for it"))
                continue
            }
            let ref: Ref
            do {
                ref = try Ref(path(part))
            } catch {
                unusable.append((name, (error as? CredValetError)?.message ?? "no record name could be made for it"))
                continue
            }
            if part != candidates[0], let other = taken[path(candidates[0])] {
                notes.append(
                    "\(name) and \(other) would both be \(path(candidates[0])). "
                    + "\(name) is stored as \(ref.path), so that each keeps its own value.")
            }
            taken[ref.path] = name

            let isURL = SecretHeuristics.urlCarriesCredentials(value)
            let draft = RecordDraft(
                ref: ref, kind: definition?.kind ?? (isURL ? .database : .apiKey),
                service: definition?.id, environment: environment,
                envName: name, level: level, allowEnvironment: allowEnvironment ? true : nil)
            items.append(Item(variable: name, ref: ref, add: Add(record: draft, secrets: [SecretInput(value: Data(value.utf8))])))
        }
    }
}
