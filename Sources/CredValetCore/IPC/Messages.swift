import Foundation

// Everything a client can ask the daemon, and everything it can get back.
//
// This file is the place to check credvalet's central rule:
//
//     No operation offered to a client returns the value of a secret.
//
// Secret values appear here in one direction only, client to daemon, in
// `SecretInput`. No `Reply` type has a field that can hold one. `RecordInfo`,
// the view of a record that clients receive, is built by `RecordInfo.init`
// below, which copies plain fields and reduces a secret field to its name.
//
// If you add an operation, add it here, and keep that property.

/// A request with a typed reply.
public protocol Request: Codable, Sendable {
    associatedtype Reply: Codable & Sendable
    /// The operation's name on the wire.
    static var name: String { get }
}

/// For operations that have nothing to say but "done".
public struct Empty: Codable, Sendable, Equatable {
    public init() {}
}

// MARK: - What clients see of a record

/// A field as a client sees it.
public struct FieldInfo: Codable, Sendable, Equatable {
    public var name: String
    public var secret: Bool
    /// The value of a plain field. Always nil for a secret field.
    public var value: String?
    /// When a secret field's value was last set.
    public var updatedAt: Date?

    public init(name: String, secret: Bool, value: String?, updatedAt: Date? = nil) {
        self.name = name
        self.secret = secret
        self.value = value
        self.updatedAt = updatedAt
    }
}

/// A record as a client sees it: everything except secret values.
public struct RecordInfo: Codable, Sendable, Equatable, Identifiable {
    public var ref: Ref
    public var kind: RecordKind
    public var title: String?
    public var service: String?
    public var environment: String?
    public var tags: [String]
    public var fields: [FieldInfo]
    public var hosts: [String]
    public var auth: AuthRecipe?
    public var envName: String?
    public var level: SecurityLevel
    public var rules: [AccessRule]
    public var writeOnce: Bool
    public var allowEnvironment: Bool
    public var notes: String?
    public var createdAt: Date
    public var updatedAt: Date
    /// When the service stops taking the secret, if the person said so.
    public var expiresAt: Date?
    /// When the secret was last put to work. Nil if it never was.
    public var lastUsedAt: Date?

    public var id: String { ref.path }

    /// The projection from a stored record. A secret field contributes its
    /// name and the time it was set; its sealed value is not copied.
    public init(_ record: Record) {
        ref = record.ref
        kind = record.kind
        title = record.title
        service = record.service
        environment = record.environment
        tags = record.tags
        fields = record.fields.map { field in
            switch field.value {
            case .plain(let text):
                return FieldInfo(name: field.name, secret: false, value: text)
            case .secret(let sealed):
                return FieldInfo(name: field.name, secret: true, value: nil, updatedAt: sealed.updatedAt)
            }
        }
        hosts = record.hosts.map(\.description)
        auth = record.auth
        envName = record.envName
        level = record.level
        rules = record.rules
        writeOnce = record.writeOnce
        allowEnvironment = record.allowEnvironment
        notes = record.notes
        createdAt = record.createdAt
        updatedAt = record.updatedAt
        expiresAt = record.expiresAt
        lastUsedAt = record.lastUsedAt
    }

    /// The ways this record can be used, for display.
    public var uses: [String] {
        var result: [String] = []
        let hasSecret = fields.contains(where: \.secret)
        if hasSecret, kind.isSentInRequests, !hosts.isEmpty, auth != nil { result += ["http", "proxy"] }
        if hasSecret, allowEnvironment, kind != .sshKey { result.append("run") }
        if kind == .sshKey || kind == .server { result.append("ssh") }
        return result
    }
}

// MARK: - Read metadata

/// Is the daemon there, and who does it think I am?
public struct Status: Request {
    public static let name = "status"
    public init() {}

    public struct Reply: Codable, Sendable {
        public var version: String
        public var processID: Int32
        public var home: String
        /// Records visible to clients. Off-limits records are not counted.
        public var records: Int
        public var requester: Requester
        /// How approvals are decided: `app`, `terminal`, `dialog`, `all`, `none`.
        public var approver: String
        /// Where the master key is kept: `keychain` or `file`.
        public var keyProvider: String
        public var sshAgentSocket: String?
        public var proxyPort: Int?

        public init(
            version: String, processID: Int32, home: String, records: Int, requester: Requester,
            approver: String, keyProvider: String, sshAgentSocket: String?, proxyPort: Int?
        ) {
            self.version = version
            self.processID = processID
            self.home = home
            self.records = records
            self.requester = requester
            self.approver = approver
            self.keyProvider = keyProvider
            self.sshAgentSocket = sshAgentSocket
            self.proxyPort = proxyPort
        }
    }
}

/// Search records by what is known about them.
public struct Find: Request {
    public static let name = "find"
    /// Free text: words from the ref, service, tags, title, hosts.
    public var query: String?
    public var service: String?
    public var environment: String?
    public var kind: RecordKind?
    public var tag: String?
    public var limit: Int?

    public init(
        query: String? = nil, service: String? = nil, environment: String? = nil,
        kind: RecordKind? = nil, tag: String? = nil, limit: Int? = nil
    ) {
        self.query = query
        self.service = service
        self.environment = environment
        self.kind = kind
        self.tag = tag
        self.limit = limit
    }

    public struct Reply: Codable, Sendable {
        public var records: [RecordInfo]
        public init(records: [RecordInfo]) { self.records = records }
    }
}

/// Everything known about one record, except its secret values.
public struct Describe: Request {
    public static let name = "describe"
    public typealias Reply = RecordInfo
    public var ref: Ref
    public init(ref: Ref) { self.ref = ref }
}

/// Current approvals.
public struct ListGrants: Request {
    public static let name = "grants"
    public init() {}

    public struct Reply: Codable, Sendable {
        public var grants: [Grant]
        public init(grants: [Grant]) { self.grants = grants }
    }
}

/// Recent audit log entries.
public struct ReadAudit: Request {
    public static let name = "audit"
    public var limit: Int?
    public var ref: Ref?

    public init(limit: Int? = nil, ref: Ref? = nil) {
        self.limit = limit
        self.ref = ref
    }

    public struct Reply: Codable, Sendable {
        public var entries: [AuditEntry]
        public init(entries: [AuditEntry]) { self.entries = entries }
    }
}

/// Check the audit log's chain.
public struct VerifyAudit: Request {
    public static let name = "auditVerify"
    public typealias Reply = AuditVerification
    public init() {}
}

/// Rules that apply to every record.
public struct ListRules: Request {
    public static let name = "rules"
    public init() {}

    public struct Reply: Codable, Sendable {
        public var rules: [GlobalRule]
        public init(rules: [GlobalRule]) { self.rules = rules }
    }
}

// MARK: - Use

/// A variable for the child's environment and the secret that goes in it.
public struct EnvBinding: Codable, Sendable, Equatable {
    public var name: String
    public var pointer: SecretPointer

    public init(name: String, pointer: SecretPointer) {
        self.name = name
        self.pointer = pointer
    }
}

/// The size of the client's terminal.
public struct TerminalSize: Codable, Sendable, Equatable {
    public var columns: UInt16
    public var rows: UInt16

    public init(columns: UInt16, rows: UInt16) {
        self.columns = columns
        self.rows = rows
    }
}

/// How `run` gives a secret to the command.
public enum RunMode: String, Codable, Sendable {
    /// Through the proxy when the record supports it, otherwise in the
    /// environment.
    case auto
    /// Only through the proxy: the command gets a placeholder. Fails for
    /// records that have no hosts or recipe.
    case proxy
    /// Always in the environment.
    case environment
}

/// Start a command with secrets.
///
/// The client sends its standard input, output and error descriptors along
/// with this message. The daemon starts the command itself, so the values go
/// from the vault into the child without crossing the socket, and the
/// child's output passes through a redactor on its way back.
public struct Run: Request {
    public static let name = "run"
    /// The command and its arguments.
    public var arguments: [String]
    /// Working directory.
    public var directory: String
    /// The client's environment, which the command inherits.
    public var environment: [String: String]
    public var bindings: [EnvBinding]
    /// Set when the client's input and output are a terminal.
    public var terminal: TerminalSize?
    public var mode: RunMode
    /// Which of the three descriptors are terminals.
    public var terminalDescriptors: [Bool]
    /// The client's umask, so files the command creates get the
    /// permissions the client would have given them.
    public var fileModeMask: UInt16?

    public init(
        arguments: [String], directory: String, environment: [String: String],
        bindings: [EnvBinding], terminal: TerminalSize? = nil, mode: RunMode = .auto,
        terminalDescriptors: [Bool] = [false, false, false], fileModeMask: UInt16? = nil
    ) {
        self.arguments = arguments
        self.directory = directory
        self.environment = environment
        self.bindings = bindings
        self.terminal = terminal
        self.mode = mode
        self.terminalDescriptors = terminalDescriptors
        self.fileModeMask = fileModeMask
    }

    public struct Reply: Codable, Sendable {
        /// The command's exit status, or 128 plus the signal that ended it.
        public var exitCode: Int32
        public init(exitCode: Int32) { self.exitCode = exitCode }
    }
}

/// Sent by the daemon while a `run` is in progress.
public struct RunStarted: Codable, Sendable {
    /// True if the command runs on a pseudo-terminal, in which case the
    /// client should put its own terminal in raw mode.
    public var terminal: Bool
    /// For each binding, how the secret was delivered.
    public var delivery: [String: String]

    public init(terminal: Bool, delivery: [String: String]) {
        self.terminal = terminal
        self.delivery = delivery
    }
}

/// Sent by the client while a `run` is in progress.
public struct RunControl: Codable, Sendable {
    /// Deliver this signal to the command.
    public var signal: Int32?
    /// The terminal was resized.
    public var resize: TerminalSize?

    public init(signal: Int32? = nil, resize: TerminalSize? = nil) {
        self.signal = signal
        self.resize = resize
    }
}

/// One HTTP header.
public struct HeaderField: Codable, Sendable, Equatable {
    public var name: String
    public var value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

/// Have the daemon make an HTTP request with a record's credential.
///
/// The client describes the request; the daemon attaches the credential as
/// the record's recipe says and sends it, provided the URL's host is one of
/// the record's hosts. The reply is the response, with any echo of the
/// secret removed.
public struct HTTPCall: Request {
    public static let name = "http"
    /// The record to use. If nil, the daemon picks the one record whose
    /// hosts cover the URL.
    public var ref: Ref?
    public var method: String
    public var url: String
    public var headers: [HeaderField]
    public var body: Data?
    /// Seconds. Defaults to 60.
    public var timeout: Double?

    public init(
        ref: Ref? = nil, method: String = "GET", url: String,
        headers: [HeaderField] = [], body: Data? = nil, timeout: Double? = nil
    ) {
        self.ref = ref
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
        self.timeout = timeout
    }

    public struct Reply: Codable, Sendable {
        public var status: Int
        public var headers: [HeaderField]
        public var body: Data
        /// True if the body was longer than the daemon was willing to hold.
        public var truncated: Bool
        /// The record whose credential was used.
        public var ref: Ref

        public init(status: Int, headers: [HeaderField], body: Data, truncated: Bool, ref: Ref) {
            self.status = status
            self.headers = headers
            self.body = body
            self.truncated = truncated
            self.ref = ref
        }
    }
}

/// Ask what would happen, without doing it.
public struct Check: Request {
    public static let name = "check"
    public var ref: Ref?
    public var use: SecretUse
    /// For `http` and `proxy`.
    public var method: String?
    public var url: String?

    public init(ref: Ref? = nil, use: SecretUse, method: String? = nil, url: String? = nil) {
        self.ref = ref
        self.use = use
        self.method = method
        self.url = url
    }

    public struct Reply: Codable, Sendable {
        /// `allow`, `ask` or `deny`.
        public var decision: String
        public var reason: String?
        public var ref: Ref?

        public init(decision: String, reason: String?, ref: Ref?) {
            self.decision = decision
            self.reason = reason
            self.ref = ref
        }
    }
}

/// What is needed to open an SSH connection with a server record, or with
/// an SSH key record on its own.
public struct SSHInfo: Request {
    public static let name = "sshInfo"
    public var ref: Ref
    public init(ref: Ref) { self.ref = ref }

    public struct Reply: Codable, Sendable {
        /// Empty when the record is a key on its own: the caller then
        /// names the server.
        public var host: String
        public var port: Int?
        public var user: String?
        /// The daemon's ssh-agent socket.
        public var agentSocket: String
        /// The public key to offer, in `authorized_keys` form. Public keys
        /// are not secrets.
        public var publicKey: String?
        /// The record that holds the key.
        public var keyRef: Ref?

        public init(host: String, port: Int?, user: String?, agentSocket: String, publicKey: String?, keyRef: Ref?) {
            self.host = host
            self.port = port
            self.user = user
            self.agentSocket = agentSocket
            self.publicKey = publicKey
            self.keyRef = keyRef
        }
    }
}

// MARK: - Send in

/// Where the daemon should take a secret's value from when the client does
/// not send it.
public enum SecretSource: String, Codable, Sendable {
    /// The clipboard, read by the daemon. The client never sees it.
    case clipboard
    /// A person types it into a prompt shown by the daemon.
    case prompt
    /// The daemon generates a new Ed25519 SSH key.
    case generateSSHKey
}

/// A secret on its way into the vault.
///
/// This is the only message type that carries a secret value, and it only
/// travels from a client to the daemon.
public struct SecretInput: Codable, Sendable {
    /// The field to set. Nil means the record's primary secret.
    public var field: String?
    /// The value, if the client has it.
    public var value: Data?
    /// Otherwise, where the daemon should get it.
    public var source: SecretSource?

    public init(field: String? = nil, value: Data) {
        self.field = field
        self.value = value
        self.source = nil
    }

    public init(field: String? = nil, source: SecretSource) {
        self.field = field
        self.value = nil
        self.source = source
    }

    /// Whether a person types the value at a prompt of the daemon.
    public var isTyped: Bool { value == nil && source == .prompt }
}

/// The metadata of a record to create. Anything left out is filled in from
/// the service catalog or with a default.
public struct RecordDraft: Codable, Sendable {
    public var ref: Ref
    public var kind: RecordKind?
    public var title: String?
    public var service: String?
    public var environment: String?
    public var tags: [String]?
    /// Plain fields.
    public var fields: [String: String]?
    public var hosts: [String]?
    public var auth: AuthRecipe?
    public var envName: String?
    public var level: SecurityLevel?
    public var rules: [AccessRule]?
    public var writeOnce: Bool?
    public var allowEnvironment: Bool?
    public var notes: String?
    /// When the service stops taking the secret.
    public var expiresAt: Date?

    public init(
        ref: Ref, kind: RecordKind? = nil, title: String? = nil, service: String? = nil,
        environment: String? = nil, tags: [String]? = nil, fields: [String: String]? = nil,
        hosts: [String]? = nil, auth: AuthRecipe? = nil, envName: String? = nil,
        level: SecurityLevel? = nil, rules: [AccessRule]? = nil, writeOnce: Bool? = nil,
        allowEnvironment: Bool? = nil, notes: String? = nil, expiresAt: Date? = nil
    ) {
        self.ref = ref
        self.kind = kind
        self.title = title
        self.service = service
        self.environment = environment
        self.tags = tags
        self.fields = fields
        self.hosts = hosts
        self.auth = auth
        self.envName = envName
        self.level = level
        self.rules = rules
        self.writeOnce = writeOnce
        self.allowEnvironment = allowEnvironment
        self.notes = notes
        self.expiresAt = expiresAt
    }
}

/// Create a record.
public struct Add: Request {
    public static let name = "add"
    public typealias Reply = RecordInfo
    public var record: RecordDraft
    public var secrets: [SecretInput]

    public init(record: RecordDraft, secrets: [SecretInput] = []) {
        self.record = record
        self.secrets = secrets
    }
}

/// Set or replace one secret field of an existing record.
///
/// An expiry date belongs to the value it was noted for. Replacing the
/// record's main secret therefore puts `expiresAt` in its place: the new
/// date, or none.
public struct SetSecret: Request {
    public static let name = "setSecret"
    public typealias Reply = RecordInfo
    public var ref: Ref
    public var secret: SecretInput
    /// When the service stops taking the new value.
    public var expiresAt: Date?

    public init(ref: Ref, secret: SecretInput, expiresAt: Date? = nil) {
        self.ref = ref
        self.secret = secret
        self.expiresAt = expiresAt
    }
}

/// Create many records at once, as when importing an environment file.
public struct ImportRecords: Request {
    public static let name = "import"
    public var items: [Add]
    /// Replace the secret of records that already exist. Needs approval.
    public var overwrite: Bool
    /// The items that may only become new records. A record that exists
    /// under one of these names is left alone, `overwrite` or not. It is
    /// how a client says that a value comes from somewhere the person did
    /// not write, such as a file that came with a project: that may add
    /// to the vault, and never change what a record holds.
    public var addOnly: [Ref]?

    public init(items: [Add], overwrite: Bool = false, addOnly: [Ref]? = nil) {
        self.items = items
        self.overwrite = overwrite
        self.addOnly = addOnly
    }

    public struct Reply: Codable, Sendable {
        public var added: [Ref]
        public var replaced: [Ref]
        public var skipped: [Skipped]

        public struct Skipped: Codable, Sendable {
            public var ref: Ref
            public var reason: String
            public init(ref: Ref, reason: String) {
                self.ref = ref
                self.reason = reason
            }
        }

        public init(added: [Ref], replaced: [Ref], skipped: [Skipped]) {
            self.added = added
            self.replaced = replaced
            self.skipped = skipped
        }
    }
}

// MARK: - Manage

/// Changes to a record's metadata. Nil leaves a property as it is; an empty
/// string clears an optional text property.
public struct RecordChanges: Codable, Sendable {
    /// Rename the record.
    public var ref: Ref?
    public var kind: RecordKind?
    public var title: String?
    public var service: String?
    public var environment: String?
    public var tags: [String]?
    /// Plain fields to set.
    public var setFields: [String: String]?
    /// Fields to remove, plain or secret.
    public var removeFields: [String]?
    public var hosts: [String]?
    public var auth: AuthRecipe?
    /// Remove the auth recipe.
    public var clearAuth: Bool?
    public var envName: String?
    public var level: SecurityLevel?
    public var rules: [AccessRule]?
    public var writeOnce: Bool?
    public var allowEnvironment: Bool?
    public var notes: String?
    /// When the service stops taking the secret.
    public var expiresAt: Date?
    /// Remove the expiry date.
    public var clearExpiry: Bool?

    public init() {}

    /// True if nothing would change.
    public var isEmpty: Bool {
        ref == nil && kind == nil && title == nil && service == nil && environment == nil
            && tags == nil && setFields == nil && removeFields == nil && hosts == nil
            && auth == nil && clearAuth == nil && envName == nil && level == nil
            && rules == nil && writeOnce == nil && allowEnvironment == nil && notes == nil
            && expiresAt == nil && clearExpiry == nil
    }

    /// True if the change affects where a secret can go or how freely it can
    /// be used. These are the properties an agent must not be able to change
    /// on its own.
    public var touchesPolicy: Bool {
        hosts != nil || auth != nil || clearAuth != nil || level != nil || rules != nil
            || writeOnce != nil || allowEnvironment != nil || setFields != nil || removeFields != nil
    }
}

/// Change a record's metadata. Needs a person's approval.
public struct Edit: Request {
    public static let name = "edit"
    public typealias Reply = RecordInfo
    public var ref: Ref
    public var changes: RecordChanges

    public init(ref: Ref, changes: RecordChanges) {
        self.ref = ref
        self.changes = changes
    }
}

/// Delete a record. Needs a person's approval.
public struct Remove: Request {
    public static let name = "remove"
    public typealias Reply = Empty
    public var ref: Ref
    public init(ref: Ref) { self.ref = ref }
}

/// End approvals early. Never needs approval: it only takes access away.
public struct RevokeGrants: Request {
    public static let name = "revokeGrants"
    /// A grant id or a session id. Nil revokes every grant.
    public var id: String?

    public init(id: String? = nil) { self.id = id }

    public struct Reply: Codable, Sendable {
        public var revoked: Int
        public init(revoked: Int) { self.revoked = revoked }
    }
}

/// Ask for a time-limited approval for a set of records in one prompt, so a
/// long task is not interrupted later. Needs a person's approval.
public struct StartSession: Request {
    public static let name = "startSession"
    public typealias Reply = ListGrants.Reply
    public var refs: [Ref]
    /// Seconds.
    public var duration: Double
    /// Extend this session instead of starting a new one.
    public var session: String?

    public init(refs: [Ref], duration: Double, session: String? = nil) {
        self.refs = refs
        self.duration = duration
        self.session = session
    }
}

/// Add a rule for all records. Rules can only block, ask or limit, so adding
/// one never widens access.
public struct AddRule: Request {
    public static let name = "addRule"
    public typealias Reply = ListRules.Reply
    public var host: String
    public var rule: AccessRule

    public init(host: String, rule: AccessRule) {
        self.host = host
        self.rule = rule
    }
}

/// Remove a rule. Needs a person's approval.
public struct RemoveRule: Request {
    public static let name = "removeRule"
    public typealias Reply = ListRules.Reply
    public var id: String
    public init(id: String) { self.id = id }
}

// MARK: - Envelopes

/// A request on the wire: `{"op": "...", "args": {...}}`.
public struct RequestEnvelope<Op: Request>: Codable {
    public var op: String
    public var args: Op

    public init(_ operation: Op) {
        op = Op.name
        args = operation
    }
}

/// Just enough of a request to route it.
public struct RequestHeader: Codable {
    public var op: String
}

/// A reply on the wire. Exactly one of `result`, `error` and `event` is set.
/// An `event` is an interim message; the exchange ends with a result or an
/// error.
public struct ReplyEnvelope<Result: Codable>: Codable {
    public var result: Result?
    public var error: CredValetError?
    public var event: RunStarted?

    public init(result: Result) { self.result = result }

    public init(error: CredValetError) { self.error = error }

    public init(event: RunStarted) { self.event = event }
}
