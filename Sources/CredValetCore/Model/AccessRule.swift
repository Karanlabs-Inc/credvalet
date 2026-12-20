import Foundation

/// What a matching rule does.
public enum RuleAction: String, Codable, Sendable, CaseIterable {
    /// The request goes through without asking, whatever the record's level.
    case allow
    /// A person approves this request, every time.
    case ask
    /// The request is refused.
    case deny
    /// The request is counted, and refused once the rule's limit is used
    /// up. Below the limit the rule has no say in the matter: the rules
    /// after it and the record's level decide.
    case limit
}

/// A rule about one kind of request made with a record's credential.
///
/// Rules are evaluated in order and the first match wins, except that a
/// `limit` rule only counts and lets the search go on. A record with no
/// matching rule falls back to its level.
public struct AccessRule: Codable, Sendable, Equatable {
    /// HTTP methods, uppercase. Empty means any method.
    public var methods: [String]
    /// Path pattern. `*` matches within one segment, `**` matches across
    /// segments, and a pattern without wildcards matches as a prefix on
    /// segment boundaries.
    ///
    /// Written with the characters themselves, not with percent escapes:
    /// the path of a request is decoded before the two are compared, so
    /// `/my%20files` matches nothing. `init(parsing:)` refuses one.
    public var path: String
    public var action: RuleAction
    /// Refuse the request once this many matching requests were made in the
    /// last minute. Nil means no limit.
    public var limitPerMinute: Int?
    public var note: String?

    public init(
        methods: [String] = [], path: String = "/**", action: RuleAction,
        limitPerMinute: Int? = nil, note: String? = nil
    ) {
        self.methods = methods.map { $0.uppercased() }
        self.path = path
        self.action = action
        self.limitPerMinute = limitPerMinute
        self.note = note
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        methods = (try container.decodeIfPresent([String].self, forKey: .methods) ?? []).map { $0.uppercased() }
        path = try container.decodeIfPresent(String.self, forKey: .path) ?? "/**"
        action = try container.decode(RuleAction.self, forKey: .action)
        limitPerMinute = try container.decodeIfPresent(Int.self, forKey: .limitPerMinute)
        note = try container.decodeIfPresent(String.self, forKey: .note)
    }

    /// Parses the short form used on the command line:
    /// `deny DELETE /v1/**`, `ask POST,PUT /v1/charges`, `allow GET`,
    /// `allow * /v1/** 60/min`, `limit * /** 120/min`.
    ///
    /// A rule has one path and one limit. A second one is refused: it
    /// used to replace the first without a word, so `deny DELETE /a /b`
    /// left `/a` open.
    public init(parsing text: String) throws {
        let words = text.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard let first = words.first, let action = RuleAction(rawValue: first.lowercased()) else {
            throw CredValetError.invalid("rule '\(text)' must start with allow, ask, deny or limit")
        }
        var methods: [String] = []
        var anyMethod = false
        var path: String?
        var limit: (value: Int, word: String)?
        for word in words.dropFirst() {
            if word.utf8.first == UInt8(ascii: "/") {
                if let path {
                    throw CredValetError.invalid(
                        "rule '\(text)' has two paths, '\(path)' and '\(word)'. A rule has one: write a second rule for the other path")
                }
                path = word
            } else if word.lowercased().hasSuffix("/min") {
                guard let value = Int(word.dropLast(4)), value > 0 else {
                    throw CredValetError.invalid("rule '\(text)': '\(word)' is not a valid limit (use for example 60/min)")
                }
                if let limit {
                    throw CredValetError.invalid(
                        "rule '\(text)' has two limits, '\(limit.word)' and '\(word)'. A rule has one")
                }
                limit = (value, word)
            } else if word == "*" {
                anyMethod = true
            } else {
                let names = word.split(separator: ",").map { $0.uppercased() }
                guard names.allSatisfy({ name in name.allSatisfy { $0.isLetter && $0.isASCII } }) else {
                    throw CredValetError.invalid("rule '\(text)': '\(word)' is not a method, a path or a limit")
                }
                methods += names
            }
        }
        if anyMethod, let named = methods.first {
            throw CredValetError.invalid(
                "rule '\(text)' has both '*', which stands for every method, and '\(named)'. Write one or the other")
        }
        if let path, let escape = Self.firstEscape(in: path) {
            // The request's path is decoded before it is compared, the
            // pattern is not: `/my%20files` would match nothing.
            throw CredValetError.invalid(
                "rule '\(text)': the path has '\(escape)' in it. A rule is compared with the path of a request after "
                + "its %-escapes are decoded, so this would never match. Write the character itself, "
                + "or '*' where it cannot be written, as for a space")
        }
        self.init(methods: methods, path: path ?? "/**", action: action, limitPerMinute: limit?.value)
        try validate()
    }

    /// The first percent escape in a pattern, `%2F` in `/a%2Fb`, or nil. A
    /// `%` that is not followed by two hex digits is a percent sign.
    private static func firstEscape(in pattern: String) -> String? {
        let bytes = Array(pattern.utf8)
        func isHexDigit(_ byte: UInt8) -> Bool {
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x46) || (byte >= 0x61 && byte <= 0x66)
        }
        var index = 0
        while index + 2 < bytes.count {
            if bytes[index] == UInt8(ascii: "%"), isHexDigit(bytes[index + 1]), isHexDigit(bytes[index + 2]) {
                return String(decoding: bytes[index...index + 2], as: UTF8.self)
            }
            index += 1
        }
        return nil
    }

    public static let maximumPathLength = 512

    public func validate() throws {
        let bytes = Array(path.utf8)
        guard bytes.first == UInt8(ascii: "/") else {
            throw CredValetError.invalid("rule path '\(path)' must start with '/'")
        }
        guard bytes.count <= Self.maximumPathLength else {
            throw CredValetError.invalid("a rule path cannot be longer than \(Self.maximumPathLength) bytes")
        }
        // Rules look at the path only. A pattern with a query string would
        // never match, and its author would believe it does.
        guard !bytes.contains(where: { $0 < 0x20 || $0 == 0x7f || $0 == UInt8(ascii: "?") || $0 == UInt8(ascii: "#") }) else {
            throw CredValetError.invalid("rule path '\(path)' must not contain '?', '#' or control characters")
        }
        for method in methods {
            guard !method.isEmpty, method.utf8.allSatisfy({ $0 >= UInt8(ascii: "A") && $0 <= UInt8(ascii: "Z") }) else {
                throw CredValetError.invalid("'\(method)' is not an HTTP method")
            }
        }
        if let limitPerMinute, limitPerMinute <= 0 {
            throw CredValetError.invalid("a rate limit must be positive")
        }
        switch (action, limitPerMinute) {
        case (.deny, .some):
            // Read as "deny beyond this rate" by whoever writes it, and
            // as "deny" by the policy. Better to say so than to block
            // everything in silence.
            throw CredValetError.invalid(
                "a deny rule refuses every request it matches, so a rate on it means nothing. "
                + "To refuse requests only beyond a rate, start the rule with 'limit' instead")
        case (.limit, .none):
            throw CredValetError.invalid("a limit rule needs a rate, for example 'limit * /** 120/min'")
        default:
            break
        }
    }

    /// Whether this rule applies to the given request.
    ///
    /// The path is read two ways (see `RequestPath`), literally and as the
    /// most lenient server would, and the rule errs on the side of less
    /// access. A rule that restricts (`deny`, `ask`, `limit`) applies if
    /// either reading matches, comparing loosely. A rule that permits
    /// (`allow`) applies only if both do, comparing exactly.
    public func matches(method: String, path requestPath: String) -> Bool {
        if !methods.isEmpty {
            let wanted = Array(method.uppercased().utf8)
            guard methods.contains(where: { Array($0.utf8) == wanted }) else { return false }
        }
        let literal = RequestPath.literal(requestPath)
        // Nil means the path cannot be read with confidence. That counts
        // as a match for a restricting rule and as no match for a
        // permitting one.
        let lenient = RequestPath.lenient(requestPath)
        switch action {
        case .allow:
            guard let lenient else { return false }
            return RequestPath.matches(pattern: path, path: literal, comparison: .exact)
                && RequestPath.matches(pattern: path, path: lenient, comparison: .normalized)
        case .ask, .deny, .limit:
            guard let lenient else { return true }
            return RequestPath.matches(pattern: path, path: literal, comparison: .folded)
                || RequestPath.matches(pattern: path, path: lenient, comparison: .folded)
        }
    }

    /// The short form, as accepted by `init(parsing:)`.
    public var summary: String {
        var text = action.rawValue
        text += " " + (methods.isEmpty ? "*" : methods.joined(separator: ","))
        text += " " + path
        if let limitPerMinute { text += " \(limitPerMinute)/min" }
        return text
    }

    /// Matches a request path against a pattern, reading the path
    /// literally. `matches(method:path:)` is what policy uses; this is the
    /// building block.
    public static func pathMatches(pattern: String, path: String) -> Bool {
        RequestPath.matches(pattern: pattern, path: RequestPath.literal(path), comparison: .exact)
    }

    /// The literal reading of a path, for display and tests.
    public static func segments(of path: String) -> [String] {
        RequestPath.literal(path).map { String(decoding: $0, as: UTF8.self) }
    }

    /// The lenient reading of a path, or nil if it cannot be read with
    /// confidence. For display and tests.
    public static func lenientSegments(of path: String) -> [String]? {
        RequestPath.lenient(path)?.map { String(decoding: $0, as: UTF8.self) }
    }
}

/// A rule that applies to every record: block, require approval for, or
/// rate-limit a host, a method or a path for all agents at once.
///
/// Global rules only ever restrict. Every matching rule is applied and the
/// strictest outcome wins, so the order they were added in does not matter
/// and no rule can shadow another.
public struct GlobalRule: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    /// Host pattern text as accepted by `HostPattern`, or `*` for any host.
    public var host: String
    public var rule: AccessRule

    public init(id: String = GlobalRule.makeID(), host: String, rule: AccessRule) {
        self.id = id
        self.host = host
        self.rule = rule
    }

    public static func makeID() -> String {
        String(UUID().uuidString.prefix(8)).lowercased()
    }

    public func validate() throws {
        if host != "*" { _ = try HostPattern(host) }
        try rule.validate()
        // A rule for all records can only take access away. An "allow"
        // here would open every record in the vault with one line.
        guard rule.action != .allow else {
            throw CredValetError.invalid("a rule for all records can only deny, ask or limit; put allow rules on a record")
        }
    }

    public func matches(scheme: String, host requestHost: String, port: Int?, method: String, path: String) -> Bool {
        if host != "*" {
            guard let pattern = try? HostPattern(host),
                  pattern.matches(scheme: scheme, host: requestHost, port: port) else { return false }
        }
        return rule.matches(method: method, path: path)
    }

    public var summary: String { "\(rule.summary) on \(host)" }
}
