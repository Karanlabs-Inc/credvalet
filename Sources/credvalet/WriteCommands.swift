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
        guard let typed = Terminal.readHidden(prompt: "\(what) (hidden): "), !typed.isEmpty else {
            throw CredValetError.invalid("no value entered")
        }
        return SecretInput(field: field, value: Data(typed.utf8))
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

    @Flag(name: .customLong("no-env"), help: "Never hand the value to a program. Usable through `http` and the proxy only.")
    var noEnvironment = false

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
                allowEnvironment: noEnvironment ? false : nil, notes: notes, expiresAt: expires?.date)
            let record = try connect().call(Add(record: draft, secrets: secrets))
            if output.json { return try Output.json(record) }
            print("Added \(record.ref.url)")
            Output.describe(record)
            if source.clipboard { warn("The clipboard was cleared.") }
        }
    }
}

struct SetCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "set", abstract: "Set or replace a secret value of an existing record.",
        discussion: """
            Replacing a value needs a person's approval.

            An expiry date belongs to the value it was noted for. Replacing a \
            record's main secret clears it, unless --expires gives the new one.
            """)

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

    @Option(name: .customLong("allow-env"), help: "true or false: whether the value may be handed to a program.")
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

            A \(Manifest.fileName) is written next to the file. It maps each variable to \
            its record, holds no secrets, is safe to commit, and makes \
            `\(Brand.cli) run -- <command>` work in that directory.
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

            var items: [Add] = []
            var names: [(variable: String, ref: Ref)] = []
            var left: [String] = []
            for entry in DotEnv.parse(text) {
                guard !entry.value.isEmpty, all || SecretHeuristics.looksSecret(name: entry.name, value: entry.value) else {
                    left.append(entry.name)
                    continue
                }
                let definition = ServiceCatalog.definition(forEnvironmentName: entry.name)
                // A known variable is named after its service; anything else
                // after the variable itself.
                var path = projectSlug + "/" + (definition?.id ?? Ref.slug(entry.name))
                if let environmentName { path += "/" + environmentName }
                let ref = try Ref(path)
                let isURL = SecretHeuristics.urlCarriesCredentials(entry.value)
                let draft = RecordDraft(
                    ref: ref, kind: definition?.kind ?? (isURL ? .database : .apiKey),
                    service: definition?.id, environment: environmentName,
                    envName: entry.name, level: level)
                items.append(Add(record: draft, secrets: [SecretInput(value: Data(entry.value.utf8))]))
                names.append((entry.name, ref))
            }

            if dryRun {
                if output.json {
                    return try Output.json(names.map { ["variable": $0.variable, "ref": $0.ref.path] })
                }
                Output.table(names.map { [$0.variable, "→", $0.ref.url] })
                if !left.isEmpty { warn("Left in the file (not credentials): \(left.joined(separator: ", "))") }
                return
            }
            guard !items.isEmpty else {
                return warn("Nothing in \(url.lastPathComponent) looks like a credential. Use --all to import everything.")
            }

            let reply = try connect().call(ImportRecords(items: items, overwrite: overwrite))
            if output.json {
                try Output.json(reply)
            } else {
                for ref in reply.added { print("added     \(ref.url)") }
                for ref in reply.replaced { print("replaced  \(ref.url)") }
                for skipped in reply.skipped { print("skipped   \(skipped.ref.url)  (\(skipped.reason))") }
                if !left.isEmpty { warn("Left in the file (not credentials): \(left.joined(separator: ", "))") }
            }

            if manifest {
                let target = directory.appendingPathComponent(Manifest.fileName)
                var current = Manifest()
                if let existing = try? String(contentsOf: target, encoding: .utf8) {
                    current = try Manifest(parsing: existing)
                }
                for (variable, ref) in names { current.set(variable, pointer: SecretPointer(ref: ref)) }
                try current.serialized.write(to: target, atomically: true, encoding: .utf8)
                warn("Wrote \(target.path). Run commands with `\(Brand.cli) run -- <command>`.")
            }
            if !reply.added.isEmpty || !reply.replaced.isEmpty {
                warn("The values are still in \(url.lastPathComponent). Remove them from the file once the vault copy works for you.")
            }
        }
    }
}
