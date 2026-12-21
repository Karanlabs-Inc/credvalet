import Foundation

/// How a secret is attached to an HTTP request.
///
/// Every value is a template. `{secret}` stands for the record's primary
/// secret and `{field:NAME}` for one of its fields, so a recipe describes
/// where a value goes without containing it. Recipes are metadata: clients
/// can read them.
public struct AuthRecipe: Codable, Sendable, Equatable {
    /// Header name to template, for example `Authorization: Bearer {secret}`.
    public var headers: [String: String]
    /// Query parameter name to template, for example `api_key: {secret}`.
    public var query: [String: String]
    /// A prefix for the path, for services that put the token in the URL
    /// (Telegram: `/bot{secret}`).
    public var pathPrefix: String?
    /// HTTP basic authentication.
    public var basic: Basic?

    public struct Basic: Codable, Sendable, Equatable {
        public var username: String
        public var password: String

        public init(username: String, password: String) {
            self.username = username
            self.password = password
        }
    }

    public init(
        headers: [String: String] = [:], query: [String: String] = [:],
        pathPrefix: String? = nil, basic: Basic? = nil
    ) {
        self.headers = headers
        self.query = query
        self.pathPrefix = pathPrefix
        self.basic = basic
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        headers = try container.decodeIfPresent([String: String].self, forKey: .headers) ?? [:]
        query = try container.decodeIfPresent([String: String].self, forKey: .query) ?? [:]
        pathPrefix = try container.decodeIfPresent(String.self, forKey: .pathPrefix)
        basic = try container.decodeIfPresent(Basic.self, forKey: .basic)
    }

    /// `Authorization: Bearer {secret}`
    public static let bearer = AuthRecipe(headers: ["Authorization": "Bearer {secret}"])

    /// A single header that carries the secret as its whole value.
    public static func header(_ name: String, prefix: String = "") -> AuthRecipe {
        AuthRecipe(headers: [name: prefix + "{secret}"])
    }

    /// A single query parameter that carries the secret.
    public static func query(_ name: String) -> AuthRecipe {
        AuthRecipe(query: [name: "{secret}"])
    }

    /// The forms `init(shorthand:)` reads, for help texts and messages.
    public static let shorthandForms =
        "\"bearer\", \"header:X-Api-Key\", \"header:Authorization=Token {secret}\", \"query:api_key\", "
        + "\"basic:USERNAME\" or \"path:/bot{secret}\""

    /// Reads a recipe written in one word, the way `--auth` takes it:
    /// `bearer`, `header:NAME`, `header:NAME=TEXT {secret}`, `query:NAME`,
    /// `basic:USERNAME` or `path:/PREFIX{secret}`. Nil if the text is none
    /// of these. The recipe is not validated here.
    public init?(shorthand text: String) {
        let text = text.trimmingCharacters(in: .whitespaces)
        let lower = text.lowercased()
        if lower == "bearer" {
            self = .bearer
        } else if lower.hasPrefix("header:") {
            let rest = String(text.dropFirst(7))
            if let equals = rest.firstIndex(of: "=") {
                self = AuthRecipe(headers: [String(rest[..<equals]): String(rest[rest.index(after: equals)...])])
            } else {
                self = .header(rest)
            }
        } else if lower.hasPrefix("query:") {
            self = .query(String(text.dropFirst(6)))
        } else if lower.hasPrefix("basic:") {
            self = AuthRecipe(basic: .init(username: String(text.dropFirst(6)), password: "{secret}"))
        } else if lower.hasPrefix("path:") {
            self = AuthRecipe(pathPrefix: String(text.dropFirst(5)))
        } else {
            return nil
        }
    }

    public var isEmpty: Bool {
        headers.isEmpty && query.isEmpty && pathPrefix == nil && basic == nil
    }

    /// Every template in the recipe.
    public var templates: [String] {
        var all = Array(headers.values) + Array(query.values)
        if let pathPrefix { all.append(pathPrefix) }
        if let basic { all += [basic.username, basic.password] }
        return all
    }

    /// Header names the recipe sets, lowercased. A client may not override
    /// these, or it could replace the credential with one of its own choosing
    /// and still have the request look approved.
    public var reservedHeaderNames: Set<String> {
        var names = Set(headers.keys.map { $0.lowercased() })
        if basic != nil { names.insert("authorization") }
        return names
    }

    public func validate() throws {
        for (name, _) in headers {
            guard Self.isToken(name) else {
                throw CredValetError.invalid("'\(name)' is not a valid header name")
            }
            guard !Self.forbiddenHeaders.contains(name.lowercased()) else {
                throw CredValetError.invalid("an auth recipe cannot set the '\(name)' header")
            }
        }
        for (name, _) in query where name.isEmpty {
            throw CredValetError.invalid("a query parameter in an auth recipe needs a name")
        }
        if let pathPrefix, !pathPrefix.hasPrefix("/") {
            throw CredValetError.invalid("a path prefix must start with '/'")
        }
        for template in templates {
            _ = try Template(template)
        }
    }

    /// Headers neither a recipe nor a client may set. They decide where a
    /// request goes or how it is framed, or they tell some servers to treat
    /// the request as another method or path than the one the rules were
    /// checked against.
    public static let forbiddenHeaders: Set<String> = rewritingHeaders.union([
        "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer",
        "keep-alive", "proxy-authorization", "proxy-connection", "expect",
    ])

    /// Headers that tell some servers to treat a request as another method,
    /// path or host than the one on its first line, which is the one the
    /// rules were checked against. `X-HTTP-Method-Override: DELETE` on a
    /// POST gets past a rule that denies DELETE.
    ///
    /// A request that carries a credential is not sent with any of these,
    /// whether it was written by `http` or came through the proxy, where a
    /// client writes all its other headers itself.
    public static let rewritingHeaders: Set<String> = [
        "x-http-method-override", "x-http-method", "x-method-override",
        "x-original-url", "x-original-uri", "x-rewrite-url", "x-forwarded-uri", "x-forwarded-prefix",
        "x-forwarded-host", "x-forwarded-server", "x-host", "forwarded",
    ]

    /// One line for prompts and listings: `header x-api-key: {secret}`.
    public var summary: String {
        var parts: [String] = []
        for (name, template) in headers.sorted(by: { $0.key < $1.key }) { parts.append("header \(name): \(template)") }
        for (name, template) in query.sorted(by: { $0.key < $1.key }) { parts.append("query \(name)=\(template)") }
        if let pathPrefix { parts.append("path prefix \(pathPrefix)") }
        if let basic { parts.append("basic \(basic.username):\(basic.password)") }
        return parts.joined(separator: "; ")
    }

    /// True if `text` is a valid HTTP header name.
    public static func isToken(_ text: String) -> Bool {
        !text.isEmpty && text.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && scalar.value > 32 && scalar.value < 127
                && !"()<>@,;:\\\"/[]?={}".unicodeScalars.contains(scalar)
        }
    }
}

/// A parsed template such as `Bearer {secret}`.
public struct Template: Sendable, Equatable {
    public enum Part: Sendable, Equatable {
        case literal(String)
        /// The record's primary secret.
        case secret
        /// A named field of the record.
        case field(String)
    }

    public let parts: [Part]

    /// A template of parts that are already known.
    public init(parts: [Part]) {
        self.parts = parts
    }

    public init(_ text: String) throws {
        var parts: [Part] = []
        var literal = ""
        var index = text.startIndex
        while index < text.endIndex {
            let character = text[index]
            if character == "{" {
                guard let close = text[index...].firstIndex(of: "}") else {
                    throw CredValetError.invalid("template '\(text)' has an unclosed '{'")
                }
                let name = String(text[text.index(after: index)..<close])
                if !literal.isEmpty {
                    parts.append(.literal(literal))
                    literal = ""
                }
                if name == "secret" {
                    parts.append(.secret)
                } else if name.hasPrefix("field:"), name.count > 6 {
                    parts.append(.field(String(name.dropFirst(6))))
                } else {
                    throw CredValetError.invalid(
                        "template '\(text)': unknown placeholder '{\(name)}' (use {secret} or {field:NAME})")
                }
                index = text.index(after: close)
            } else {
                literal.append(character)
                index = text.index(after: index)
            }
        }
        if !literal.isEmpty { parts.append(.literal(literal)) }
        self.parts = parts
    }

    /// True if rendering needs the primary secret or any field.
    public var referencesValues: Bool {
        parts.contains { if case .literal = $0 { return false } else { return true } }
    }

    /// Fills the template in. `resolve` receives nil for `{secret}` and the
    /// field name otherwise.
    public func render(_ resolve: (String?) throws -> String) rethrows -> String {
        var result = ""
        for part in parts {
            switch part {
            case .literal(let text): result += text
            case .secret: result += try resolve(nil)
            case .field(let name): result += try resolve(name)
            }
        }
        return result
    }
}
