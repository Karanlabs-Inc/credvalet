import ArgumentParser
import Foundation
import CredValetCore
import CredValetUpdate

struct StatusCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "status", abstract: "Show whether the daemon is running and how it sees you.")

    @OptionGroup var output: OutputOptions

    func run() throws {
        try attempt {
            let status = try connect().call(Status())
            if output.json { return try Output.json(status) }
            var rows = [
                ["version", status.version],
                ["daemon", "running (pid \(status.processID))"],
                ["vault", status.home],
                ["records", String(status.records)],
                ["master key", status.keyProvider],
                ["approvals", status.approver],
                ["you are", "\(status.requester.summary)\(status.requester.isAgent ? ", an agent" : "")"],
                ["ssh agent", status.sshAgentSocket ?? "off"],
                ["proxy", status.proxyPort.map { "127.0.0.1:\($0)" } ?? "off"],
            ]
            // What the last look found. Nothing is asked of GitHub here.
            if let newer = UpdateStore().read().newer(than: ReleaseVersion(status.version) ?? .current) {
                rows.insert(["update", "\(newer) is available: \(UpdateWording.command)"], at: 1)
            }
            Output.table(rows)
        }
    }
}

struct FindCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "find", abstract: "Search records by name, service, tag or host.",
        discussion: "Prints what is known about each match. Secret values are never shown.",
        aliases: ["list", "ls"])

    @Argument(help: "Words to look for. All of them must match.")
    var query: [String] = []

    @Option(help: "Only records of this service.")
    var service: String?

    @Option(name: [.customLong("environment"), .customShort("E")], help: "Only records of this environment.")
    var environment: String?

    @Option(help: "Only records of this kind.")
    var kind: RecordKind?

    @Option(help: "Only records with this tag.")
    var tag: String?

    @Option(help: "Show at most this many.")
    var limit: Int?

    @OptionGroup var output: OutputOptions

    func run() throws {
        try attempt {
            let reply = try connect().call(Find(
                query: query.isEmpty ? nil : query.joined(separator: " "), service: service,
                environment: environment, kind: kind, tag: tag, limit: limit))
            if output.json { return try Output.json(reply.records) }
            guard !reply.records.isEmpty else {
                warn(query.isEmpty ? "The vault is empty. Add a record with `\(Brand.cli) add`." : "No record matches.")
                return
            }
            // Dates are only worth a column when one of them says something.
            let notes = reply.records.map { Lifecycle.standard.notes(for: $0).first?.title }
            let noted = notes.contains { $0 != nil }
            Output.table(
                zip(reply.records, notes).map { record, note in
                    [
                        record.ref.path, record.kind.label, record.service ?? "-", record.level.label,
                        record.envName ?? "-", record.uses.joined(separator: ","),
                    ] + (noted ? [note ?? "-"] : [])
                },
                header: ["REF", "KIND", "SERVICE", "LEVEL", "ENV NAME", "USE WITH"] + (noted ? ["NOTE"] : []))
        }
    }
}

struct ReviewCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "review", abstract: "List the keys to replace or delete: expired, expiring, or left unused.",
        discussion: """
            Goes by the dates \(Brand.displayName) keeps with each record: the expiry date you \
            noted (`\(Brand.cli) edit <record> --expires <date>`) and the last time the \
            secret was used.

              \(Brand.cli) review
              \(Brand.cli) review --soon 14d --unused 6m

            A date is a note for you. Nothing is refused because of it, and only the \
            service knows whether a key still works: `\(Brand.cli) test <record>` asks it.

            Exits with 1 if a record has expired, and with 0 otherwise.
            """)

    @Option(help: "How long before its date a secret counts as expiring soon.")
    var soon = "30d"

    @Option(help: "How long a secret may go unused before it is listed.")
    var unused = "90d"

    @OptionGroup var output: OutputOptions

    func run() throws {
        var expired = false
        try attempt {
            let now = Date()
            let lifecycle = Lifecycle(
                soon: try Lifecycle.parseExpiry(soon, now: now).timeIntervalSince(now),
                idle: try Lifecycle.parseExpiry(unused, now: now).timeIntervalSince(now))
            let records = try connect().call(Find(limit: 1000)).records
            let review = lifecycle.review(records, now: now)
            expired = review.contains { item in item.notes.contains { if case .expired = $0 { return true } else { return false } } }

            if output.json {
                struct Row: Encodable {
                    var ref: String
                    var notes: [String]
                    var expiresAt: Date?
                    var lastUsedAt: Date?
                    var createdAt: Date
                }
                return try Output.json(review.map { item in
                    Row(
                        ref: item.record.ref.path, notes: item.notes.map(\.title), expiresAt: item.record.expiresAt,
                        lastUsedAt: item.record.lastUsedAt, createdAt: item.record.createdAt)
                })
            }
            guard !review.isEmpty else {
                let dated = records.filter { $0.expiresAt != nil }.count
                print("Nothing to review: no record has expired, expires soon or was left unused.")
                if dated == 0, !records.isEmpty {
                    warn("No record has an expiry date. Note one with `\(Brand.cli) edit <record> --expires <date>`.")
                }
                return
            }
            Output.table(
                review.map { item in
                    [item.record.ref.path, item.record.service ?? "-", item.notes.map { $0.summary(now: now) }.joined(separator: "; ")]
                },
                header: ["REF", "SERVICE", "WHAT"])
        }
        if expired { throw ExitCode(1) }
    }
}

struct ShowCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "show", abstract: "Show everything about one record except its secret values.",
        aliases: ["describe"])

    @Argument(help: "The record.")
    var ref: Ref

    @OptionGroup var output: OutputOptions

    func run() throws {
        try attempt {
            let record = try connect().call(Describe(ref: ref))
            if output.json { return try Output.json(record) }
            Output.describe(record)
        }
    }
}

struct ServicesCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "services", abstract: "List the services \(Brand.displayName) knows how to authenticate to.",
        discussion: "For these, `\(Brand.cli) add` needs nothing but the key: hosts and auth recipe are filled in.")

    @Argument(help: "Filter by name.")
    var query: String?

    @OptionGroup var output: OutputOptions

    func run() throws {
        var services = ServiceCatalog.all
        if let query = query?.lowercased() {
            services = services.filter { $0.id.contains(query) || $0.name.lowercased().contains(query) }
        }
        if output.json {
            struct Row: Encodable {
                var id: String
                var name: String
                var hosts: [String]
                var auth: AuthRecipe
                var environmentNames: [String]
                /// Whether `test` knows a request to ask this service with.
                var test: Bool
            }
            return try Output.json(services.map {
                Row(
                    id: $0.id, name: $0.name, hosts: $0.hosts, auth: $0.auth, environmentNames: $0.environmentNames,
                    test: ServiceCatalog.probe(forService: $0.id) != nil)
            })
        }
        Output.table(
            services.map {
                [
                    $0.id, $0.name, $0.hosts.joined(separator: ", "), $0.environmentNames.first ?? "-",
                    ServiceCatalog.probe(forService: $0.id) == nil ? "-" : "yes",
                ]
            },
            header: ["ID", "NAME", "HOSTS", "ENV NAME", "TEST"])
    }
}

struct GrantsCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "grants", abstract: "List or end current approvals.",
        subcommands: [List.self, Revoke.self], defaultSubcommand: List.self)

    struct List: ParsableCommand {
        static let configuration = CommandConfiguration(commandName: "list", abstract: "List current approvals.")
        @OptionGroup var output: OutputOptions

        func run() throws {
            try attempt {
                let grants = try connect().call(ListGrants()).grants
                if output.json { return try Output.json(grants) }
                guard !grants.isEmpty else { return warn("No approvals are in effect.") }
                Output.table(
                    grants.map {
                        [
                            $0.id, $0.ref.path, $0.requesterLabel,
                            $0.purpose ?? ($0.handsOver ? "requests, programs" : "requests"),
                            Output.relative($0.expiresAt), String($0.uses), $0.session ?? "-",
                        ]
                    },
                    header: ["ID", "RECORD", "FOR", "COVERS", "EXPIRES", "USES", "SESSION"])
            }
        }
    }

    struct Revoke: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "revoke", abstract: "End an approval, a session, or all of them.")
        @Argument(help: "A grant or session id. Without one, every approval is ended.")
        var id: String?

        func run() throws {
            try attempt {
                let reply = try connect().call(RevokeGrants(id: id))
                print("Ended \(reply.revoked) approval\(reply.revoked == 1 ? "" : "s").")
            }
        }
    }
}

struct SessionCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "session",
        abstract: "Ask once for the records a long task needs.",
        discussion: """
            A session is one approval that covers several records for a limited time, \
            so a task is not interrupted by a prompt halfway through.
            """,
        subcommands: [Start.self, End.self])

    struct Start: ParsableCommand {
        static let configuration = CommandConfiguration(commandName: "start", abstract: "Ask for a session.")
        @Argument(help: "The records the task needs.")
        var refs: [Ref]
        @Option(name: .customLong("for"), help: "How long, for example 30m or 2h.")
        var duration = "1h"
        @Option(help: "Extend this session instead of starting a new one.")
        var extend: String?
        @OptionGroup var output: OutputOptions

        func run() throws {
            try attempt {
                let seconds = try parseDuration(duration)
                let grants = try connect().call(StartSession(refs: refs, duration: seconds, session: extend)).grants
                if output.json { return try Output.json(grants) }
                let session = grants.first?.session ?? "-"
                let records = "\(grants.count) record\(grants.count == 1 ? "" : "s")"
                let ends = grants.first.map { ", ends \(Output.relative($0.expiresAt))" } ?? ""
                print("Session \(session): \(records)\(ends).")
                print("End it early with `\(Brand.cli) session end \(session)`.")
            }
        }
    }

    struct End: ParsableCommand {
        static let configuration = CommandConfiguration(commandName: "end", abstract: "End a session.")
        @Argument(help: "The session id.")
        var id: String

        func run() throws {
            try attempt {
                let reply = try connect().call(RevokeGrants(id: id))
                print("Ended \(reply.revoked) approval\(reply.revoked == 1 ? "" : "s").")
            }
        }
    }
}

struct RulesCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "rules",
        abstract: "Block, limit or require approval for requests, across all records.",
        discussion: """
            A rule is written as an action, methods and a path:

              \(Brand.cli) rules add "deny DELETE" --host api.stripe.com
              \(Brand.cli) rules add "ask POST /v1/charges" --host api.stripe.com
              \(Brand.cli) rules add "limit * /** 120/min"

            deny refuses, ask has a person approve each request, and limit refuses \
            requests beyond a rate. These rules can only take access away: to let \
            requests through without asking, put an allow rule on the record with \
            `\(Brand.cli) edit --rule`.

            Adding or removing a rule needs a person's approval.
            """,
        subcommands: [List.self, Add.self, Remove.self], defaultSubcommand: List.self)

    struct List: ParsableCommand {
        static let configuration = CommandConfiguration(commandName: "list", abstract: "List rules.")
        @OptionGroup var output: OutputOptions

        func run() throws {
            try attempt {
                let rules = try connect().call(ListRules()).rules
                if output.json { return try Output.json(rules) }
                guard !rules.isEmpty else { return warn("No rules.") }
                Output.table(rules.map { [$0.id, $0.host, $0.rule.summary] }, header: ["ID", "HOST", "RULE"])
            }
        }
    }

    struct Add: ParsableCommand {
        static let configuration = CommandConfiguration(commandName: "add", abstract: "Add a rule. Needs approval.")
        @Argument(help: "The rule, for example \"deny DELETE /v1/**\".")
        var rule: String
        @Option(help: "The host it applies to. Default: every host.")
        var host = "*"

        func run() throws {
            try attempt {
                let parsed = try AccessRule(parsing: rule)
                let rules = try connect().call(AddRule(host: host, rule: parsed)).rules
                print("Added. \(rules.count) rule\(rules.count == 1 ? "" : "s") in effect.")
            }
        }
    }

    struct Remove: ParsableCommand {
        static let configuration = CommandConfiguration(commandName: "rm", abstract: "Remove a rule. Needs approval.")
        @Argument(help: "The rule's id.")
        var id: String

        func run() throws {
            try attempt {
                _ = try connect().call(RemoveRule(id: id))
                print("Removed.")
            }
        }
    }
}

struct AuditCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "audit", abstract: "Show who used what, and check the log has not been altered.",
        subcommands: [Show.self, Verify.self], defaultSubcommand: Show.self)

    struct Show: ParsableCommand {
        static let configuration = CommandConfiguration(commandName: "show", abstract: "Show recent entries.")
        @Option(name: [.short, .long], help: "How many entries.")
        var limit = 30
        @Option(help: "Only entries about this record.")
        var ref: Ref?
        @OptionGroup var output: OutputOptions

        func run() throws {
            try attempt {
                let entries = try connect().call(ReadAudit(limit: limit, ref: ref)).entries
                if output.json { return try Output.json(entries) }
                guard !entries.isEmpty else { return warn("The log is empty.") }
                Output.table(
                    entries.map { entry in
                        [
                            Timestamp.local(entry.time),
                            entry.outcome.rawValue, entry.operation, entry.requester,
                            entry.records.joined(separator: ","),
                            [entry.target, entry.detail].compactMap { $0 }.joined(separator: " — "),
                        ]
                    },
                    header: ["TIME", "OUTCOME", "OPERATION", "BY", "RECORDS", "WHAT"])
            }
        }
    }

    struct Verify: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "verify", abstract: "Check that no entry was changed or removed.")
        @OptionGroup var output: OutputOptions

        func run() throws {
            try attempt {
                let result = try connect().call(VerifyAudit())
                if output.json {
                    try Output.json(result)
                } else if result.intact {
                    print("Intact: \(result.entries) entr\(result.entries == 1 ? "y" : "ies").")
                } else {
                    warn("The log has been altered: \(result.problem ?? "unknown problem")")
                }
                if !result.intact { throw ExitCode(1) }
            }
        }
    }
}
