import Foundation

/// What a record holds. The kind picks sensible field names and decides how
/// the record is shown; it does not change how the record is protected.
public enum RecordKind: String, Codable, Sendable, CaseIterable {
    case apiKey
    case token
    case login
    case server
    case sshKey
    case privateKey
    case database
    case recoveryCodes
    case custom

    /// The name of the field that holds this kind's main secret.
    public var primarySecretName: String {
        switch self {
        case .apiKey: return "key"
        case .token: return "token"
        case .login, .server: return "password"
        case .sshKey: return "privateKey"
        case .privateKey: return "key"
        case .database: return "url"
        case .recoveryCodes: return "codes"
        case .custom: return "value"
        }
    }

    /// Whether a secret of this kind is something a service is shown in a
    /// request.
    ///
    /// A key that signs is used by signing with it, recovery codes are for
    /// a person to type, and a server record says where a machine is. None
    /// of these is ever a credential in an HTTP request, so records of
    /// these kinds have no hosts and no auth recipe, and the brokers refuse
    /// them whatever the record says.
    public var isSentInRequests: Bool {
        switch self {
        case .apiKey, .token, .login, .database, .custom: return true
        case .server, .sshKey, .privateKey, .recoveryCodes: return false
        }
    }

    /// Plain fields a person usually fills in for this kind.
    public var suggestedPlainFields: [String] {
        switch self {
        case .login: return ["username", "url"]
        case .server: return ["host", "port", "user"]
        case .sshKey: return ["publicKey", "fingerprint"]
        case .database: return ["host", "database"]
        default: return []
        }
    }

    public var displayName: String {
        switch self {
        case .apiKey: return "API key"
        case .token: return "Token"
        case .login: return "Login"
        case .server: return "Server"
        case .sshKey: return "SSH key"
        case .privateKey: return "Private key"
        case .database: return "Database"
        case .recoveryCodes: return "Recovery codes"
        case .custom: return "Note"
        }
    }
}

/// How often a person has to approve an agent's use of a record.
public enum SecurityLevel: String, Codable, Sendable, CaseIterable, Comparable {
    /// Use is allowed and logged.
    case open
    /// A person approves once; the approval lasts for a while for that agent.
    case standard
    /// A person approves every use.
    case strict
    /// Never usable by an agent, and not listed to clients.
    case offLimits

    private var rank: Int {
        switch self {
        case .open: return 0
        case .standard: return 1
        case .strict: return 2
        case .offLimits: return 3
        }
    }

    public static func < (lhs: SecurityLevel, rhs: SecurityLevel) -> Bool { lhs.rank < rhs.rank }

    public var displayName: String {
        switch self {
        case .open: return "Open"
        case .standard: return "Standard"
        case .strict: return "Strict"
        case .offLimits: return "Off limits"
        }
    }
}

/// A secret value as it is kept in the vault: sealed with a key that only
/// the daemon can derive. Holding one tells you a value exists and when it
/// last changed, nothing else.
public struct SealedSecret: Codable, Sendable, Equatable {
    /// Random per-value salt for key derivation.
    public var salt: Data
    /// ChaCha20-Poly1305 nonce, ciphertext and tag.
    public var box: Data
    public var updatedAt: Date

    public init(salt: Data, box: Data, updatedAt: Date) {
        self.salt = salt
        self.box = box
        self.updatedAt = updatedAt
    }
}

/// The value of one field.
public enum FieldValue: Sendable, Equatable {
    /// Visible to clients: a host name, a user name, a port.
    case plain(String)
    /// Never visible to clients.
    case secret(SealedSecret)
}

/// A named value inside a record.
public struct Field: Sendable, Equatable {
    public var name: String
    public var value: FieldValue

    public init(name: String, value: FieldValue) {
        self.name = name
        self.value = value
    }

    public var isSecret: Bool {
        if case .secret = value { return true }
        return false
    }

    public var plainValue: String? {
        if case .plain(let text) = value { return text }
        return nil
    }

    public var sealed: SealedSecret? {
        if case .secret(let sealed) = value { return sealed }
        return nil
    }

    public static func validateName(_ name: String) throws {
        guard !name.isEmpty, name.count <= 64,
              name.unicodeScalars.allSatisfy({ scalar in
                  scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || scalar == "_" || scalar == "-" || scalar == ".")
              })
        else {
            throw CredValetError.invalid("field name '\(name)' must be 1-64 characters of a-z, A-Z, 0-9, '_', '-' or '.'")
        }
    }
}

extension Field: Codable {
    private enum CodingKeys: String, CodingKey { case name, value, sealed }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        name = try container.decode(String.self, forKey: .name)
        if let sealed = try container.decodeIfPresent(SealedSecret.self, forKey: .sealed) {
            value = .secret(sealed)
        } else {
            value = .plain(try container.decode(String.self, forKey: .value))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(name, forKey: .name)
        switch value {
        case .plain(let text): try container.encode(text, forKey: .value)
        case .secret(let sealed): try container.encode(sealed, forKey: .sealed)
        }
    }
}

/// One credential and what is needed to use it.
public struct Record: Codable, Sendable, Equatable, Identifiable {
    /// Stable identity. Secret values are bound to it, so a record can be
    /// renamed without re-encrypting, and a sealed value cannot be moved to
    /// another record.
    public var id: UUID
    public var ref: Ref
    public var kind: RecordKind
    public var title: String?
    public var service: String?
    public var environment: String?
    public var tags: [String]
    public var fields: [Field]
    /// Where the secret may be sent.
    public var hosts: [HostPattern]
    /// How the secret is attached to a request.
    public var auth: AuthRecipe?
    /// The environment variable programs expect this secret in.
    public var envName: String?
    public var level: SecurityLevel
    public var rules: [AccessRule]
    /// If set, the value is never displayed again, not even in the app.
    public var writeOnce: Bool
    /// If false, the value is never placed in a child process's environment.
    /// The record can then only be used through `credvalet http` or the proxy.
    public var allowEnvironment: Bool
    public var notes: String?
    public var createdAt: Date
    public var updatedAt: Date
    /// When the service stops taking the secret, if the person said so. It
    /// is a note for people: nothing is refused because of it, since only
    /// the service knows whether a key still works.
    public var expiresAt: Date?
    /// When the record's secret was last put to work: sent in a request,
    /// handed to a program, signed with, shown or copied. Kept to within
    /// `Record.lastUsePrecision`. Nil if it never was.
    public var lastUsedAt: Date?

    /// How far the stored time of the last use may lag behind. A record
    /// in steady use would otherwise have the vault written for every
    /// request, and what the time is for is counted in days.
    public static let lastUsePrecision: TimeInterval = 60 * 60

    public init(
        id: UUID = UUID(), ref: Ref, kind: RecordKind, title: String? = nil,
        service: String? = nil, environment: String? = nil, tags: [String] = [],
        fields: [Field] = [], hosts: [HostPattern] = [], auth: AuthRecipe? = nil,
        envName: String? = nil, level: SecurityLevel = .standard, rules: [AccessRule] = [],
        writeOnce: Bool = false, allowEnvironment: Bool = true, notes: String? = nil,
        createdAt: Date = Date(), updatedAt: Date = Date(), expiresAt: Date? = nil, lastUsedAt: Date? = nil
    ) {
        self.id = id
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
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.expiresAt = expiresAt
        self.lastUsedAt = lastUsedAt
    }

    public func field(_ name: String) -> Field? {
        fields.first { $0.name == name }
    }

    public var secretFields: [Field] { fields.filter(\.isSecret) }

    /// The field `{secret}` and a bare `credvalet://ref` point at: the one named
    /// after the kind if present, otherwise the first secret field.
    public var primarySecretField: Field? {
        if let field = field(kind.primarySecretName), field.isSecret { return field }
        return secretFields.first
    }

    /// Resolves a field name, where nil means the primary secret.
    public func resolveField(_ name: String?) throws -> Field {
        if let name {
            guard let field = field(name) else {
                throw CredValetError.notFound("record \(ref) has no field '\(name)'")
            }
            return field
        }
        guard let field = primarySecretField else {
            throw CredValetError.notFound("record \(ref) has no secret")
        }
        return field
    }

    /// Replaces a field or appends it.
    public mutating func setField(_ field: Field) {
        if let index = fields.firstIndex(where: { $0.name == field.name }) {
            fields[index] = field
        } else {
            fields.append(field)
        }
    }

    public mutating func removeField(_ name: String) {
        fields.removeAll { $0.name == name }
    }

    /// Whether a request to this destination is one the record's secret may
    /// travel with.
    public func allowsHost(scheme: String, host: String, port: Int?) -> Bool {
        hosts.contains { $0.matches(scheme: scheme, host: host, port: port) }
    }

    /// Whether a new record is handed to programs when nobody says.
    ///
    /// Not if there is another way to use it: an SSH key signs, and a key
    /// with hosts and a recipe is sent by the daemon or put in by the
    /// proxy. Either way no program holds the value, so none can read it
    /// or use it where the record's hosts and rules do not reach. A
    /// record with no such way can only be handed over, and is.
    public static func handsOverByDefault(kind: RecordKind, sentInRequests: Bool) -> Bool {
        kind != .sshKey && !sentInRequests
    }

    /// True if the record can be used without the secret entering the
    /// caller's process: it says where the secret goes and how.
    public var supportsBrokeredHTTP: Bool {
        guard kind.isSentInRequests, let auth, !auth.isEmpty, !hosts.isEmpty else { return false }
        return primarySecretField != nil
    }

    public func validate() throws {
        if let title, title.count > 200 { throw CredValetError.invalid("a title cannot be longer than 200 characters") }
        if let notes, notes.utf8.count > 16_384 { throw CredValetError.invalid("notes cannot be longer than 16 KB") }
        var seen = Set<String>()
        for field in fields {
            try Field.validateName(field.name)
            guard seen.insert(field.name).inserted else {
                throw CredValetError.invalid("record \(ref) has two fields named '\(field.name)'")
            }
        }
        if let envName { try Self.validateEnvironmentName(envName) }
        try auth?.validate()
        if !kind.isSentInRequests, !hosts.isEmpty || !(auth?.isEmpty ?? true) {
            throw CredValetError.invalid(
                "a record of kind '\(kind.displayName)' is never sent in a request, "
                + "so it cannot have hosts or an auth recipe")
        }
        for rule in rules { try rule.validate() }
        guard tags.count <= 32, tags.allSatisfy({ !$0.isEmpty && $0.count <= 64 }) else {
            throw CredValetError.invalid("a record can have up to 32 tags of up to 64 characters")
        }
    }

    public static func validateEnvironmentName(_ name: String) throws {
        guard let first = name.unicodeScalars.first,
              first.isASCII, CharacterSet.letters.contains(first) || first == "_",
              name.unicodeScalars.allSatisfy({ scalar in
                  scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || scalar == "_")
              }),
              name.count <= 128
        else {
            throw CredValetError.invalid("'\(name)' is not a valid environment variable name")
        }
    }
}
