import Foundation

/// A place a secret may be sent: `api.example.com`, `*.supabase.co`,
/// `host:8443` or `http://localhost:3000`.
///
/// Patterns are deliberately strict. Without a scheme the pattern means HTTPS;
/// without a port it means the scheme's default port. Plain HTTP is accepted
/// for loopback addresses only, so a key cannot be sent over the network in
/// the clear.
public struct HostPattern: Hashable, Sendable, CustomStringConvertible {
    public let scheme: String
    /// Lowercase host. A leading `*.` matches any number of subdomain labels.
    public let host: String
    /// Nil means the default port of the scheme.
    public let port: Int?

    public init(_ raw: String) throws {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !text.isEmpty else { throw CredValetError.invalid("a host pattern cannot be empty") }

        var scheme = "https"
        if let range = text.range(of: "://") {
            scheme = String(text[..<range.lowerBound])
            text = String(text[range.upperBound...])
        }
        guard scheme == "https" || scheme == "http" else {
            throw CredValetError.invalid("host pattern '\(raw)': only https and http are supported")
        }
        if let slash = text.firstIndex(of: "/") {
            guard text[slash...] == "/" else {
                throw CredValetError.invalid("host pattern '\(raw)' must not contain a path")
            }
            text = String(text[..<slash])
        }
        guard !text.contains("@"), !text.contains("?"), !text.contains("#") else {
            throw CredValetError.invalid("host pattern '\(raw)' must be a host name with an optional port")
        }

        var host = text
        var port: Int?
        if text.hasPrefix("[") {
            // Bracketed IPv6 literal, optionally followed by a port.
            guard let close = text.firstIndex(of: "]") else {
                throw CredValetError.invalid("host pattern '\(raw)' has an unclosed '['")
            }
            host = String(text[text.index(after: text.startIndex)..<close])
            let rest = text[text.index(after: close)...]
            if !rest.isEmpty {
                guard rest.hasPrefix(":"), let value = Int(rest.dropFirst()) else {
                    throw CredValetError.invalid("host pattern '\(raw)' has an invalid port")
                }
                port = value
            }
        } else if let colon = text.lastIndex(of: ":"), text.filter({ $0 == ":" }).count == 1 {
            guard let value = Int(text[text.index(after: colon)...]) else {
                throw CredValetError.invalid("host pattern '\(raw)' has an invalid port")
            }
            host = String(text[..<colon])
            port = value
        }
        if let port, !(1...65535).contains(port) {
            throw CredValetError.invalid("host pattern '\(raw)' has a port out of range")
        }
        while host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty else { throw CredValetError.invalid("host pattern '\(raw)' has no host") }

        if host.hasPrefix("*.") {
            let suffix = host.dropFirst(2)
            guard !suffix.contains("*") else {
                throw CredValetError.invalid("host pattern '\(raw)': '*' is only allowed as the first label")
            }
            // `*.com` would match most of the internet.
            guard suffix.split(separator: ".").count >= 2 else {
                throw CredValetError.invalid("host pattern '\(raw)' is too broad: name at least a domain after '*.'")
            }
        } else if host.contains("*") {
            throw CredValetError.invalid("host pattern '\(raw)': '*' is only allowed as the first label, as in '*.example.com'")
        }
        guard host.unicodeScalars.allSatisfy(Self.isHostCharacter) else {
            throw CredValetError.invalid("host pattern '\(raw)' contains characters that cannot appear in a host name")
        }
        if scheme == "http", !Self.isLoopback(host) {
            throw CredValetError.invalid(
                "host pattern '\(raw)': plain http is only allowed for localhost, because the secret would travel unencrypted")
        }

        self.scheme = scheme
        self.host = host
        self.port = port
    }

    /// Whether the pattern stands for every host under a domain.
    public var isWildcard: Bool { host.hasPrefix("*.") }

    /// The port this pattern accepts.
    public var effectivePort: Int { port ?? Self.defaultPort(for: scheme) }

    public static func defaultPort(for scheme: String) -> Int { scheme == "http" ? 80 : 443 }

    /// Whether a request to this scheme, host and port is covered.
    public func matches(scheme: String, host: String, port: Int?) -> Bool {
        let scheme = scheme.lowercased()
        guard scheme == self.scheme else { return false }
        guard (port ?? Self.defaultPort(for: scheme)) == effectivePort else { return false }
        return matches(host: host)
    }

    /// Whether the host name alone is covered, ignoring scheme and port.
    public func matches(host candidate: String) -> Bool {
        var candidate = candidate.lowercased()
        if candidate.hasPrefix("["), candidate.hasSuffix("]") {
            candidate = String(candidate.dropFirst().dropLast())
        }
        while candidate.hasSuffix(".") { candidate.removeLast() }
        // A pattern holds plain ASCII only. Refusing anything else here
        // means no look-alike or combining character can make another name
        // compare equal to it.
        guard candidate.unicodeScalars.allSatisfy({ Self.isHostCharacter($0) && $0 != "*" }) else { return false }
        let name = Array(candidate.utf8)
        if host.hasPrefix("*.") {
            let suffix = Array(host.utf8.dropFirst(1))  // ".example.com"
            return name.count > suffix.count && name.suffix(suffix.count).elementsEqual(suffix)
        }
        return name == Array(host.utf8)
    }

    public var description: String {
        let bracketed = host.contains(":") ? "[\(host)]" : host
        var text = scheme == "https" ? bracketed : "\(scheme)://\(bracketed)"
        if let port { text += ":\(port)" }
        return text
    }

    /// True for `localhost`, `::1` and literal `127.x.y.z` addresses. A name
    /// such as `127.example.com` is not loopback, so the check looks at the
    /// whole address and never at a prefix.
    public static func isLoopback(_ host: String) -> Bool {
        let host = host.lowercased()
        if host == "localhost" || host == "::1" { return true }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4, parts[0] == "127" else { return false }
        return parts.allSatisfy { part in
            guard !part.isEmpty, part.count <= 3, part.allSatisfy(\.isASCII),
                  part.allSatisfy(\.isNumber), let value = Int(part) else { return false }
            return value <= 255
        }
    }

    private static func isHostCharacter(_ scalar: Unicode.Scalar) -> Bool {
        (scalar >= "a" && scalar <= "z") || (scalar >= "0" && scalar <= "9")
            || scalar == "." || scalar == "-" || scalar == "_" || scalar == "*" || scalar == ":"
    }
}

extension HostPattern: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        do {
            try self.init(try container.decode(String.self))
        } catch let error as CredValetError {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: error.message)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}
