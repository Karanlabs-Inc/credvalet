import Foundation
import CredValetCore

/// credvalet's tools, as the agent sees them.
///
/// The list is a plain table. To add a tool, write a property that returns
/// its `MCPTool` (name, description, schema, handler) and put it in `all`.
/// Names are built from `Brand.cli`, so renaming the product is one edit.
///
/// Every handler asks the daemon. None of the daemon's replies can hold a
/// secret value, so nothing here can leak one.
struct CredValetTools {
    let configuration: MCPServer.Configuration
    /// How long a command gets to stop when asked, before it is made to.
    var stopGrace: TimeInterval = 5

    var all: [MCPTool] { [find, describe, run, http, check, save, session, status] }

    static func name(_ short: String) -> String { "\(Brand.cli)_\(short)" }

    private static let product = Brand.displayName
    private static let scheme = Brand.referenceScheme
    private static let marker = String(decoding: Redactor.marker, as: UTF8.self)

    /// Said by every tool that can be refused.
    private static let onRefusal =
        "If the call is refused, stop and tell the person. Do not look for another way to get the secret."
    private static let mayWait =
        "A person may be asked to approve the call. It then waits for them, which can take minutes."

    private static let refDescription = "A reference such as \(scheme)://myapp/stripe, or myapp/stripe for short."

    // MARK: - Asking the daemon

    /// Asks the daemon one thing and waits for the answer, unless the call
    /// is cancelled first. Each question gets its own connection, so calls
    /// never wait for each other.
    func ask<Op: Request>(_ operation: Op, _ context: CallContext) throws -> Op.Reply {
        let call = DaemonCall<Op>(client: try Descriptors.connect(configuration.paths))
        call.start(operation)
        context.onCancel { call.wake() }
        while !call.wait(until: nil) {
            if context.isCancelled {
                call.hangUp()
                throw ToolFailure("The call was cancelled.")
            }
        }
        guard let result = call.result else { throw ToolFailure("The daemon did not answer.") }
        return try result.get()
    }

    // MARK: - Looking

    var find: MCPTool {
        MCPTool(
            name: Self.name("find"),
            title: "Find credentials",
            description: """
            Lists the credentials stored in \(Self.product), the local vault that holds this machine's secrets: API keys, tokens, \
            passwords, database URLs. Use it first whenever a task needs a credential, instead of asking the person for one or \
            reading .env files. It returns names and facts, never a secret value. Each entry has a reference \
            (\(Self.scheme)://app/name), a kind, the service it belongs to, the environment variable it usually goes in \
            (env_name), the hosts it may be sent to, and how it can be used: "run" means \(Self.name("run")) can give it to a \
            command, "http" means \(Self.name("http")) can send a request with it, "proxy" means \(Self.name("run")) can add it \
            to a command's HTTPS requests without the command ever holding it, "ssh" means it is used through the \
            `\(Brand.cli) ssh` command. All arguments are optional filters. With none, everything is listed.
            """,
            inputSchema: [
                "type": "object",
                "properties": [
                    "query": ["type": "string", "description": "Words to look for in names, services and titles, such as \"stripe myapp\"."],
                    "service": ["type": "string", "description": "Only credentials of this service, such as \"github\"."],
                    "environment": ["type": "string", "description": "Only credentials of this environment, such as \"prod\"."],
                    "kind": ["type": "string", "enum": .array(Self.kinds.map { .string($0.0) }), "description": "Only credentials of this kind."],
                    "limit": ["type": "integer", "minimum": 1, "maximum": 500, "description": "The most entries to return. 50 if not given."],
                ],
                "additionalProperties": false,
            ],
            readOnly: true
        ) { arguments, context in
            try arguments.allow(["query", "service", "environment", "kind", "limit"])
            let limit = min(max(try arguments.int("limit") ?? 50, 1), 500)
            let reply = try ask(
                Find(
                    query: try arguments.string("query"), service: try arguments.string("service"),
                    environment: try arguments.string("environment"), kind: try arguments.choice("kind", Self.kinds),
                    limit: limit),
                context)
            var payload: [JSON.Member] = [
                JSON.Member("count", .number(String(reply.records.count))),
                JSON.Member("records", .array(reply.records.map(Self.summary))),
            ]
            if reply.records.isEmpty {
                payload.append(JSON.Member("note", .string(
                    "Nothing matches. If the person has the credential, ask them to copy it and call \(Self.name("save")).")))
            } else if reply.records.count == limit {
                payload.append(JSON.Member("note", "There may be more. Narrow the search or raise limit."))
            }
            return ToolOutput(payload: .object(payload))
        }
    }

    var describe: MCPTool {
        MCPTool(
            name: Self.name("describe"),
            title: "Describe a credential",
            description: """
            Shows everything \(Self.product) records about one credential except its secret value: its fields (secret ones by \
            name only), the hosts it is limited to, how it is put into an HTTP request, the environment variable it usually \
            goes in, how it can be used, and how strictly it is protected. Use it when \(Self.name("find")) does not say \
            enough to decide how to use a credential.
            """,
            inputSchema: [
                "type": "object",
                "properties": ["ref": ["type": "string", "description": .string(Self.refDescription)]],
                "required": ["ref"],
                "additionalProperties": false,
            ],
            readOnly: true
        ) { arguments, context in
            try arguments.allow(["ref"])
            let record = try ask(Describe(ref: try Self.ref(arguments, "ref")), context)
            return ToolOutput(payload: try Self.details(record))
        }
    }

    var check: MCPTool {
        MCPTool(
            name: Self.name("check"),
            title: "Check whether a use is allowed",
            description: """
            Asks \(Self.product), the local vault that holds this machine's credentials, whether a use of one would be allowed, \
            without doing it and without asking anyone. The answer is \
            "allow" (it would go through), "ask" (a person would be asked to approve it first) or "deny" (it would be \
            refused), with the reason. Use it to plan, for example before a long task that should not stop half way to wait \
            for an approval. For an HTTP request give `url` (and `method`, and `ref` unless the host says which credential). \
            For a command give `ref`.
            """,
            inputSchema: [
                "type": "object",
                "properties": [
                    "use": [
                        "type": "string", "enum": ["http", "run", "proxy", "ssh"],
                        "description": "\"http\" for \(Self.name("http")), \"run\" for a command that gets the secret in its environment, \"proxy\" for a command whose requests get it added on the way out.",
                    ],
                    "ref": ["type": "string", "description": .string(Self.refDescription)],
                    "method": ["type": "string", "description": "The HTTP method. GET if not given."],
                    "url": ["type": "string", "description": "The URL the request would go to."],
                ],
                "required": ["use"],
                "additionalProperties": false,
            ],
            readOnly: true
        ) { arguments, context in
            try arguments.allow(["use", "ref", "method", "url"])
            let uses: [(String, SecretUse)] = [
                ("http", .http), ("run", .environment), ("proxy", .proxy), ("ssh", .ssh), ("environment", .environment),
            ]
            guard let use = try arguments.choice("use", uses) else { throw ToolFailure("\(Self.name("check")) needs \"use\".") }
            let ref = try arguments.ref("ref")
            let url = try arguments.string("url")
            guard ref != nil || url != nil else {
                throw ToolFailure("\(Self.name("check")) needs \"ref\", \"url\" or both.")
            }
            let method = try arguments.string("method")?.uppercased()
            let reply = try ask(Check(ref: ref, use: use, method: url == nil ? nil : method ?? "GET", url: url), context)
            let meaning: String
            switch reply.decision {
            case "allow": meaning = "It would go through without asking anyone."
            case "ask": meaning = "A person would be asked to approve it first."
            default: meaning = "It would be refused. Do not try another way round. Tell the person if you need it."
            }
            var payload: [JSON.Member] = [JSON.Member("decision", .string(reply.decision)), JSON.Member("meaning", .string(meaning))]
            if let reason = reply.reason { payload.append(JSON.Member("reason", .string(reason))) }
            if let ref = reply.ref { payload.append(JSON.Member("ref", .string(ref.url))) }
            return ToolOutput(payload: .object(payload))
        }
    }

    var status: MCPTool {
        MCPTool(
            name: Self.name("status"),
            title: "\(Self.product) status",
            description: """
            Reports whether \(Self.product) is running, its version, how many credentials it holds and how it sees you, the \
            program that is asking. Use it to check the setup or to work out why another call failed. Takes no arguments.
            """,
            inputSchema: ["type": "object", "additionalProperties": false],
            readOnly: true
        ) { arguments, context in
            try arguments.allow([])
            let reply = try ask(Status(), context)
            var payload: [JSON.Member] = [
                JSON.Member("running", true),
                JSON.Member("version", .string(reply.version)),
                JSON.Member("records", .number(String(reply.records))),
                JSON.Member("you", ["seen_as": .string(reply.requester.label), "treated_as_agent": .bool(reply.requester.isAgent)]),
                JSON.Member("approvals", .string(reply.approver)),
                JSON.Member("key_kept_in", .string(reply.keyProvider)),
                JSON.Member("home", .string(reply.home)),
            ]
            if let port = reply.proxyPort { payload.append(JSON.Member("proxy_port", .number(String(port)))) }
            if let socket = reply.sshAgentSocket { payload.append(JSON.Member("ssh_agent_socket", .string(socket))) }
            return ToolOutput(payload: .object(payload))
        }
    }

    // MARK: - Using

    var http: MCPTool {
        MCPTool(
            name: Self.name("http"),
            title: "HTTP request with a credential",
            description: """
            Sends one HTTP request with a credential that \(Self.product) puts in, and returns the status, headers and body. \
            The secret goes from the vault into the request and never passes through you: do not add an Authorization header \
            yourself. \(Self.product) knows from the credential's record how to send it (a bearer header, basic auth, a query \
            parameter) and only sends it to the hosts that record allows. Give `ref` to choose the credential. Without it, \
            \(Self.product) picks the one whose record covers the URL's host. Redirects are not followed. A body over 200 KiB \
            is cut to its start. \(Self.mayWait) \(Self.onRefusal)
            """,
            inputSchema: [
                "type": "object",
                "properties": [
                    "url": ["type": "string", "description": "The full URL, such as https://api.stripe.com/v1/charges?limit=3."],
                    "method": ["type": "string", "description": "GET if not given, POST if there is a body."],
                    "ref": ["type": "string", "description": .string(Self.refDescription)],
                    "headers": [
                        "type": "object", "additionalProperties": ["type": "string"],
                        "description": "Other headers to send, such as {\"Content-Type\": \"application/json\"}.",
                    ],
                    "body": ["type": "string", "description": "The request body, as text."],
                    "body_base64": ["type": "string", "description": "The request body in Base64, for bytes that are not text. Not together with body."],
                    "timeout_seconds": ["type": "number", "minimum": 1, "maximum": 600, "description": "How long to wait for the server. 60 if not given."],
                ],
                "required": ["url"],
                "additionalProperties": false,
            ],
            readOnly: false, openWorld: true
        ) { arguments, context in
            try arguments.allow(["url", "method", "ref", "headers", "body", "body_base64", "timeout_seconds"])
            let url = try arguments.required("url")
            var body: Data?
            if let text = try arguments.string("body") {
                guard !arguments.has("body_base64") else { throw ToolFailure("Give \"body\" or \"body_base64\", not both.") }
                body = Data(text.utf8)
            } else if let encoded = try arguments.string("body_base64") {
                // Line breaks and missing padding are common and harmless.
                // Anything else that is not Base64 is a mistake to report,
                // not bytes to drop.
                var compact = encoded.filter { !$0.isWhitespace }
                while compact.count % 4 != 0 { compact.append("=") }
                guard let decoded = Data(base64Encoded: compact) else {
                    throw ToolFailure("\"body_base64\" is not Base64.")
                }
                body = decoded
            }
            let method = try arguments.string("method")?.uppercased() ?? (body == nil ? "GET" : "POST")
            let headers = try arguments.pairs("headers")?.map { HeaderField(name: $0.name, value: $0.value) } ?? []
            if let timeout = try arguments.number("timeout_seconds"), timeout < 1 || timeout > 600 {
                throw ToolFailure("\"timeout_seconds\" must be between 1 and 600.")
            }
            let reply = try ask(
                HTTPCall(
                    ref: try arguments.ref("ref"), method: method, url: url, headers: headers, body: body,
                    timeout: try arguments.number("timeout_seconds")),
                context)
            return ToolOutput(payload: Self.response(reply))
        }
    }

    var session: MCPTool {
        MCPTool(
            name: Self.name("session"),
            title: "Ask for a working session",
            description: """
            Asks the person, once, to approve the use of some credentials kept in \(Self.product), the local vault, for a period, \
            so that the calls that follow go \
            through without a question each time. Use it at the start of a task that will use the same credentials many \
            times. The person sees which credentials and for how long, and may say no. Credentials that need approval on \
            every use cannot be part of a session. Returns what was granted. \(Self.onRefusal)
            """,
            inputSchema: [
                "type": "object",
                "properties": [
                    "refs": ["type": "array", "items": ["type": "string"], "minItems": 1, "description": "The credentials. \(Self.refDescription)"],
                    "minutes": ["type": "number", "minimum": 1, "maximum": 1440, "description": "How long the session lasts. Ask for what the task needs, not more."],
                ],
                "required": ["refs", "minutes"],
                "additionalProperties": false,
            ],
            readOnly: false
        ) { arguments, context in
            try arguments.allow(["refs", "minutes"])
            guard let names = try arguments.strings("refs"), !names.isEmpty else {
                throw ToolFailure("\(Self.name("session")) needs \"refs\": the credentials the session is for.")
            }
            guard let minutes = try arguments.number("minutes"), minutes >= 1, minutes <= 1440 else {
                throw ToolFailure("\"minutes\" must be between 1 and 1440.")
            }
            let refs = try names.map(ToolArguments.ref)
            let reply = try ask(StartSession(refs: refs, duration: minutes * 60), context)
            let grants: [JSON] = try reply.grants.map { grant in
                var members = [JSON.Member("ref", .string(grant.ref.url)), JSON.Member("until", try JSON(encoding: grant.expiresAt))]
                if let session = grant.session { members.append(JSON.Member("session", .string(session))) }
                return .object(members)
            }
            return ToolOutput(payload: [
                "granted": .array(grants),
                "note": .string(
                    "Until then, uses of these credentials by you go through without asking. The person can end the session at any time. "
                        + "A request to a plain-http port on this machine is still asked about when another program holds the port than the one the person was shown."),
            ])
        }
    }

    // MARK: - Saving

    static let saveArguments = ["ref", "source", "field", "kind", "service", "hosts", "auth", "env_name", "title", "environment", "tags"]

    /// What an agent that has the secret in hand would call the argument.
    private static let valueArguments: Set<String> = [
        "value", "secret", "password", "passphrase", "token", "key", "apikey", "credential", "text", "content", "data", "input",
    ]

    /// Why this tool has no argument for the secret.
    static var noInlineValue: String {
        """
        \(name("save")) has no way to take the secret itself, on purpose. A value passed as an argument has already been \
        through the model and its provider, which is what \(product) exists to prevent. If you have the secret in front of \
        you, treat it as exposed and tell the person so. To store one: ask the person to copy it and call \(name("save")) \
        with source "clipboard", or use source "prompt" and they are asked to type it into a \(product) window.
        """
    }

    /// The request a save turns into: a new record, or a new value for one
    /// that exists.
    enum SaveRequest {
        case add(Add)
        case replace(SetSecret, ignored: [String])
    }

    /// Checks the arguments of a save before anything is sent anywhere.
    static func checkSave(_ arguments: ToolArguments) throws {
        for member in arguments.json.members ?? [] {
            let name = member.key.lowercased().filter { $0 != "_" && $0 != "-" }
            if !saveArguments.contains(member.key), valueArguments.contains(name) { throw ToolFailure(noInlineValue) }
        }
        // A secret in the wrong argument is still a secret in an argument,
        // whether it is the argument, an item of a list such as `tags`, or
        // something further inside. Without this it would be stored as a
        // label and shown whenever the record is.
        for text in arguments.json.allStrings where !SecretDetector.scan(text, limit: 1).isEmpty {
            throw ToolFailure(noInlineValue)
        }
        try arguments.allow(saveArguments)
    }

    static func saveRequest(_ arguments: ToolArguments, exists: Bool) throws -> SaveRequest {
        try checkSave(arguments)
        let ref = try Self.ref(arguments, "ref")
        let sources: [(String, SecretSource)] = [("clipboard", .clipboard), ("prompt", .prompt)]
        guard let source = try arguments.choice("source", sources) else {
            throw ToolFailure("\(name("save")) needs \"source\": \"clipboard\" or \"prompt\".\n" + noInlineValue)
        }
        let secret = SecretInput(field: try arguments.string("field"), source: source)
        let details = ["kind", "service", "hosts", "auth", "env_name", "title", "environment", "tags"]
        // How the secret is attached is said in one word, as `--auth` of
        // the command line takes it. Read here, so that a slip is told
        // before a person is asked for anything.
        var recipe: AuthRecipe?
        if let text = try arguments.string("auth") {
            guard let read = AuthRecipe(shorthand: text) else {
                throw ToolFailure("\"auth\" is not understood. It is one of \(AuthRecipe.shorthandForms).")
            }
            try read.validate()
            recipe = read
        }
        if exists {
            return .replace(SetSecret(ref: ref, secret: secret), ignored: details.filter(arguments.has))
        }
        let draft = RecordDraft(
            ref: ref, kind: try arguments.choice("kind", kinds), title: try arguments.string("title"),
            service: try arguments.string("service"), environment: try arguments.string("environment"),
            tags: try arguments.strings("tags"), hosts: try arguments.strings("hosts"), auth: recipe,
            envName: try arguments.string("env_name"))
        return .add(Add(record: draft, secrets: [secret]))
    }

    var save: MCPTool {
        MCPTool(
            name: Self.name("save"),
            title: "Save a secret",
            description: """
            Stores a new secret in \(Self.product), or replaces the value of one that exists, without the value passing \
            through you. The value comes from the person: with source "clipboard" \(Self.product) takes what they last copied \
            and then clears the clipboard, with source "prompt" it opens its own window for them to type or paste into. There \
            is deliberately no argument for the value. A secret handed to this tool would already have been through the model \
            and its provider, which is what \(Self.product) exists to prevent. So never ask for a secret in the chat: ask the \
            person to copy it, then call this. If the reference is new, a record is created from the details you give. If it \
            exists, only the secret is replaced. The person is asked to confirm either way, and the call waits for them. \
            \(Self.onRefusal)
            """,
            inputSchema: [
                "type": "object",
                "properties": [
                    "ref": ["type": "string", "description": "The name to save it under, as app/name or service/account: myapp/stripe, github/work."],
                    "source": ["type": "string", "enum": ["clipboard", "prompt"], "description": "Where the value comes from: what the person copied, or a \(Self.product) window they type into."],
                    "field": ["type": "string", "description": "Which field of the record to set, for records with several secrets. The main one if not given."],
                    "kind": ["type": "string", "enum": .array(Self.kinds.map { .string($0.0) }), "description": "What it is. For a new record."],
                    "service": ["type": "string", "description": "The service it belongs to, such as \"stripe\". Known services fill in hosts and the way it is sent. For a new record."],
                    "hosts": ["type": "array", "items": ["type": "string"], "description": "The hosts it may be sent to, such as [\"api.stripe.com\"]. For a new record of a service \(Self.product) does not know, give \"auth\" with it: hosts alone do not say how the secret is sent."],
                    "auth": ["type": "string", "description": .string("How the secret is put into a request, for a new record of a service \(Self.product) does not know: \(AuthRecipe.shorthandForms). The secret itself is never written here: {secret} stands for it. Without hosts and this, the record cannot be used with \(Self.name("http")) or the proxy, only handed to a command.")],
                    "env_name": ["type": "string", "description": "The environment variable it usually goes in, such as STRIPE_API_KEY. For a new record."],
                    "title": ["type": "string", "description": "A short description for people. For a new record."],
                    "environment": ["type": "string", "description": "Which environment it is for, such as \"prod\". For a new record."],
                    "tags": ["type": "array", "items": ["type": "string"], "description": "Labels to find it by. For a new record."],
                ],
                "required": ["ref", "source"],
                "additionalProperties": false,
            ],
            readOnly: false
        ) { arguments, context in
            try Self.checkSave(arguments)
            let ref = try Self.ref(arguments, "ref")
            var exists = true
            do {
                _ = try ask(Describe(ref: ref), context)
            } catch let error as CredValetError where error.code == .notFound {
                exists = false
            }
            var payload: [JSON.Member] = [JSON.Member("saved", .string(ref.url))]
            let record: RecordInfo
            switch try Self.saveRequest(arguments, exists: exists) {
            case .add(let request):
                record = try ask(request, context)
                payload.append(JSON.Member("created", true))
                // Hosts say where a secret may go and not how it gets
                // there. A record with the one and not the other is not
                // what whoever named the hosts had in mind.
                if !record.hosts.isEmpty, !record.uses.contains("http") {
                    payload.append(JSON.Member("note", .string(
                        "The record names hosts but not how the secret is sent, so it cannot be used with \(Self.name("http")) or the proxy. "
                            + "The person can add that with `\(Brand.cli) edit \(ref.path) --auth …`.")))
                }
            case .replace(let request, let ignored):
                record = try ask(request, context)
                payload.append(JSON.Member("created", false))
                if !ignored.isEmpty {
                    payload.append(JSON.Member("not_applied", .array(ignored.map(JSON.string))))
                    payload.append(JSON.Member("note", .string(
                        "The record existed, so only its secret was replaced. To change its other details the person can use `\(Brand.cli) edit \(ref.path)`.")))
                }
            }
            payload.append(JSON.Member("record", Self.summary(record)))
            return ToolOutput(payload: .object(payload))
        }
    }

    // MARK: - What a record looks like to an agent

    /// Kinds as the command line writes them: `api-key`, `ssh-key`.
    static let kinds: [(String, RecordKind)] = RecordKind.allCases.map { (label($0.rawValue), $0) }

    /// `apiKey` becomes `api-key`.
    static func label(_ rawValue: String) -> String {
        var text = ""
        for character in rawValue {
            if character.isUppercase {
                text += "-" + character.lowercased()
            } else {
                text.append(character)
            }
        }
        return text
    }

    private static func ref(_ arguments: ToolArguments, _ name: String) throws -> Ref {
        try ToolArguments.ref(try arguments.required(name))
    }

    static func summary(_ record: RecordInfo) -> JSON {
        var members = [JSON.Member("ref", .string(record.ref.url)), JSON.Member("kind", .string(label(record.kind.rawValue)))]
        if let title = record.title { members.append(JSON.Member("title", .string(title))) }
        if let service = record.service { members.append(JSON.Member("service", .string(service))) }
        if let environment = record.environment { members.append(JSON.Member("environment", .string(environment))) }
        if let envName = record.envName { members.append(JSON.Member("env_name", .string(envName))) }
        if !record.hosts.isEmpty { members.append(JSON.Member("hosts", .array(record.hosts.map(JSON.string)))) }
        members.append(JSON.Member("uses", .array(record.uses.map(JSON.string))))
        // A key that is past its date or left unused is worth a word to
        // the person, and the agent is the one talking to them.
        let notes = Lifecycle.standard.notes(for: record)
        if !notes.isEmpty { members.append(JSON.Member("attention", .array(notes.map { .string($0.summary()) }))) }
        return .object(members)
    }

    static func details(_ record: RecordInfo) throws -> JSON {
        var members = summary(record).members ?? []
        if !record.tags.isEmpty { members.append(JSON.Member("tags", .array(record.tags.map(JSON.string)))) }
        members.append(JSON.Member("fields", .array(record.fields.map { field in
            var entry = [JSON.Member("name", .string(field.name)), JSON.Member("secret", .bool(field.secret))]
            if let value = field.value { entry.append(JSON.Member("value", .string(value))) }
            return .object(entry)
        })))
        if let auth = record.auth { members.append(JSON.Member("sent_as", try JSON(encoding: auth))) }
        members.append(JSON.Member("protection", .string(label(record.level.rawValue))))
        if !record.rules.isEmpty { members.append(JSON.Member("rules", try JSON(encoding: record.rules))) }
        members.append(JSON.Member("may_go_in_environment", .bool(record.allowEnvironment)))
        if let notes = record.notes { members.append(JSON.Member("notes", .string(notes))) }
        if let expires = record.expiresAt { members.append(JSON.Member("expires", try JSON(encoding: expires))) }
        if let used = record.lastUsedAt { members.append(JSON.Member("last_used", try JSON(encoding: used))) }
        members.append(JSON.Member("updated", try JSON(encoding: record.updatedAt)))
        return .object(members)
    }

    /// The most of a response body or an output stream that goes back.
    static let returnLimit = 200 * 1024

    static func response(_ reply: HTTPCall.Reply) -> JSON {
        var members = [JSON.Member("status", .number(String(reply.status))), JSON.Member("credential", .string(reply.ref.url))]
        // A header that comes twice is one header with a list in it.
        var headers: [JSON.Member] = []
        for header in reply.headers {
            if let index = headers.firstIndex(where: { $0.key.lowercased() == header.name.lowercased() }) {
                headers[index].value = .string((headers[index].value.string ?? "") + ", " + header.value)
            } else {
                headers.append(JSON.Member(header.name, .string(header.value)))
            }
        }
        members.append(JSON.Member("headers", .object(headers)))

        let shown = reply.body.prefix(returnLimit)
        if let text = String(data: reply.body, encoding: .utf8) {
            var text = shown.count == reply.body.count ? text : String(decoding: shown, as: UTF8.self)
            // The cut may have gone through a character.
            if shown.count != reply.body.count, text.unicodeScalars.last == "\u{FFFD}" { text.removeLast() }
            members.append(JSON.Member("body", .string(text)))
        } else {
            members.append(JSON.Member("body_base64", .string(shown.base64EncodedString())))
            members.append(JSON.Member("note", "The body is not UTF-8 text, so it is given in Base64."))
        }
        if shown.count != reply.body.count {
            members.append(JSON.Member("body_cut", .string("Showing the first \(shown.count) of \(reply.body.count) bytes.")))
        }
        if reply.truncated {
            members.append(JSON.Member("body_incomplete", "The response was larger than \(product) reads. The rest was dropped."))
        }
        return .object(members)
    }
}
