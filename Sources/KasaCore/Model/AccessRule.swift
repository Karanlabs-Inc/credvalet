import Foundation

/// What a matching rule does.
public enum RuleAction: String, Codable, Sendable, CaseIterable {
    /// The request goes through without asking, whatever the record's level.
    case allow
    /// A person approves this request, every time.
    case ask
    /// The request is refused.
    case deny
}

/// A rule about one kind of request made with a record's credential.
///
/// Rules are evaluated in order and the first match wins. A record with no
/// matching rule falls back to its level.
public struct AccessRule: Codable, Sendable, Equatable {
    /// HTTP methods, uppercase. Empty means any method.
    public var methods: [String]
    /// Path pattern. `*` matches within one segment, `**` matches across
    /// segments, and a pattern without wildcards matches as a prefix on
    /// segment boundaries.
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
    /// `allow * /v1/** 60/min`.
    public init(parsing text: String) throws {
        let words = text.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard let first = words.first, let action = RuleAction(rawValue: first.lowercased()) else {
            throw KasaError.invalid("rule '\(text)' must start with allow, ask or deny")
        }
        var methods: [String] = []
        var path = "/**"
        var limit: Int?
        for word in words.dropFirst() {
            if word.hasPrefix("/") {
                path = word
            } else if word.lowercased().hasSuffix("/min") {
                guard let value = Int(word.dropLast(4)), value > 0 else {
                    throw KasaError.invalid("rule '\(text)': '\(word)' is not a valid limit (use for example 60/min)")
                }
                limit = value
            } else if word == "*" {
                methods = []
            } else {
                let names = word.split(separator: ",").map { $0.uppercased() }
                guard names.allSatisfy({ name in name.allSatisfy { $0.isLetter && $0.isASCII } }) else {
                    throw KasaError.invalid("rule '\(text)': '\(word)' is not a method, a path or a limit")
                }
                methods += names
            }
        }
        self.init(methods: methods, path: path, action: action, limitPerMinute: limit)
        try validate()
    }

    public func validate() throws {
        guard path.hasPrefix("/") else {
            throw KasaError.invalid("rule path '\(path)' must start with '/'")
        }
        if let limitPerMinute, limitPerMinute <= 0 {
            throw KasaError.invalid("a rate limit must be positive")
        }
    }

    /// Whether this rule applies to the given request.
    ///
    /// Servers disagree about what a path means: whether `%2F` is a slash,
    /// whether `;x=1` belongs to a segment, whether case matters. A rule
    /// must not depend on guessing right, so the path is read both ways,
    /// literally and as the most lenient server would, and the rule errs on
    /// the side of less access. A rule that restricts (`deny`, `ask`)
    /// applies if either reading matches. A rule that permits (`allow`)
    /// applies only if both do.
    public func matches(method: String, path requestPath: String) -> Bool {
        if !methods.isEmpty, !methods.contains(method.uppercased()) { return false }
        let literal = Self.segments(of: requestPath)
        // Nil means the path cannot be read with confidence. That counts
        // as a match for a restricting rule and as no match for a
        // permitting one.
        let lenient = Self.lenientSegments(of: requestPath)
        switch action {
        case .allow:
            guard let lenient else { return false }
            return Self.pathMatches(pattern: path, segments: literal, ignoringCase: false)
                && Self.pathMatches(pattern: path, segments: lenient, ignoringCase: false)
        case .ask, .deny:
            guard let lenient else { return true }
            return Self.pathMatches(pattern: path, segments: literal, ignoringCase: true)
                || Self.pathMatches(pattern: path, segments: lenient, ignoringCase: true)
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
        pathMatches(pattern: pattern, segments: segments(of: path), ignoringCase: false)
    }

    static func pathMatches(pattern: String, segments pathSegments: [String], ignoringCase: Bool) -> Bool {
        var patternSegments = pattern.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        var pathSegments = pathSegments
        if ignoringCase {
            patternSegments = patternSegments.map { $0.lowercased() }
            pathSegments = pathSegments.map { $0.lowercased() }
        }
        return match(patternSegments[...], pathSegments[...], prefix: !pattern.contains("*"))
    }

    /// The literal reading: split on `/`, then percent-decode each segment
    /// once. An encoded slash stays inside its segment.
    public static func segments(of path: String) -> [String] {
        resolveDotSegments(stripQuery(path).split(separator: "/", omittingEmptySubsequences: true).map {
            String(decoding: percentDecodeOnce(Array($0.utf8)), as: UTF8.self)
        })
    }

    /// The lenient reading, as a server that normalizes aggressively would
    /// see the path: percent-decoding, folding of look-alike characters to
    /// ASCII and backslash-to-slash conversion, applied together until
    /// nothing changes, then `;` parameters dropped from each segment.
    ///
    /// The steps feed each other (a fullwidth "％" folds to "%" and starts
    /// a new escape; `%5C` decodes to a backslash), so they run as one loop
    /// to a fixed point instead of one after the other.
    ///
    /// Returns nil if the path cannot be read with confidence: it does not
    /// settle within eight rounds, it holds bytes that are not UTF-8 or
    /// control characters, or normalizing it produces a `?` or `#`, which
    /// some servers would take as the end of the path. Callers must treat
    /// nil as the worst case.
    public static func lenientSegments(of path: String) -> [String]? {
        var text = stripQuery(path)
        var settled = false
        for _ in 0..<8 {
            let decoded = percentDecodeOnce(Array(text.utf8))
            // A server may cut the path at a NUL or mangle other control
            // characters, and invalid UTF-8 is decoded differently
            // everywhere.
            guard !decoded.contains(where: { $0 < 0x20 || $0 == 0x7f }),
                  let string = String(bytes: decoded, encoding: .utf8) else { return nil }
            let folded = string.precomposedStringWithCompatibilityMapping
                .replacingOccurrences(of: "\\", with: "/")
            if folded == text {
                settled = true
                break
            }
            text = folded
        }
        guard settled, !text.contains("?"), !text.contains("#") else { return nil }
        let segments = text.split(separator: "/", omittingEmptySubsequences: true).map { segment -> String in
            if let semicolon = segment.firstIndex(of: ";") { return String(segment[..<semicolon]) }
            return String(segment)
        }
        return resolveDotSegments(segments.filter { !$0.isEmpty })
    }

    /// Decodes each well-formed `%XX` once and leaves everything else as it
    /// is. Unlike `removingPercentEncoding`, one malformed escape does not
    /// stop the rest of the path from being decoded.
    static func percentDecodeOnce(_ bytes: [UInt8]) -> [UInt8] {
        var result = [UInt8]()
        result.reserveCapacity(bytes.count)
        var index = 0
        while index < bytes.count {
            if bytes[index] == 0x25, index + 2 < bytes.count,
               let high = hexValue(bytes[index + 1]), let low = hexValue(bytes[index + 2]) {
                result.append(high << 4 | low)
                index += 3
            } else {
                result.append(bytes[index])
                index += 1
            }
        }
        return result
    }

    private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte - 0x30
        case 0x41...0x46: return byte - 0x37
        case 0x61...0x66: return byte - 0x57
        default: return nil
        }
    }

    private static func stripQuery(_ path: String) -> String {
        var text = path
        if let question = text.firstIndex(of: "?") { text = String(text[..<question]) }
        if let hash = text.firstIndex(of: "#") { text = String(text[..<hash]) }
        return text
    }

    private static func resolveDotSegments(_ segments: [String]) -> [String] {
        var result: [String] = []
        for segment in segments {
            if segment == "." { continue }
            if segment == ".." {
                if !result.isEmpty { result.removeLast() }
                continue
            }
            result.append(segment)
        }
        return result
    }

    private static func match(_ pattern: ArraySlice<String>, _ path: ArraySlice<String>, prefix: Bool) -> Bool {
        guard let head = pattern.first else {
            return prefix || path.isEmpty
        }
        if head == "**" {
            let rest = pattern.dropFirst()
            if rest.isEmpty { return true }
            var remaining = path
            while true {
                if match(rest, remaining, prefix: prefix) { return true }
                if remaining.isEmpty { return false }
                remaining = remaining.dropFirst()
            }
        }
        guard let segment = path.first else { return false }
        guard segmentMatches(pattern: head, segment: segment) else { return false }
        return match(pattern.dropFirst(), path.dropFirst(), prefix: prefix)
    }

    /// `*` inside a segment matches any run of characters.
    private static func segmentMatches(pattern: String, segment: String) -> Bool {
        if !pattern.contains("*") { return pattern == segment }
        let pieces = pattern.split(separator: "*", omittingEmptySubsequences: false).map(String.init)
        var rest = Substring(segment)
        for (index, piece) in pieces.enumerated() {
            if index == 0 {
                guard rest.hasPrefix(piece) else { return false }
                rest = rest.dropFirst(piece.count)
            } else if index == pieces.count - 1 {
                return rest.hasSuffix(piece)
            } else if !piece.isEmpty {
                guard let range = rest.range(of: piece) else { return false }
                rest = rest[range.upperBound...]
            }
        }
        return true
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
        // A global rule can be added without a person's approval because it
        // can only take access away. An "allow" would break that promise.
        guard rule.action != .allow else {
            throw KasaError.invalid("a rule for all records can only deny, ask or limit; put allow rules on a record")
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
