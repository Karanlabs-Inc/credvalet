import Foundation

/// The address of a record: a short path such as `layerten/anthropic/prod`.
///
/// Refs are what people say out loud to an agent ("use the anthropic key of
/// layerten"), so they are lowercase, free of spaces and easy to type.
public struct Ref: Hashable, Sendable, Comparable, CustomStringConvertible {
    /// The path without a scheme, for example `layerten/anthropic/prod`.
    public let path: String

    public static let maximumLength = 200
    public static let maximumSegments = 8

    /// Parses `a/b/c` or `credvalet://a/b/c`. Uppercase letters are lowered.
    public init(_ raw: String) throws {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let scheme = Brand.referenceScheme + "://"
        if text.hasPrefix(scheme) { text.removeFirst(scheme.count) }
        while text.hasSuffix("/") { text.removeLast() }

        guard !text.isEmpty else { throw CredValetError.invalid("a ref cannot be empty") }
        guard text.utf8.count <= Self.maximumLength else {
            throw CredValetError.invalid("a ref cannot be longer than \(Self.maximumLength) characters")
        }
        let segments = text.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard segments.count <= Self.maximumSegments else {
            throw CredValetError.invalid("a ref cannot have more than \(Self.maximumSegments) parts")
        }
        for segment in segments {
            guard !segment.isEmpty else { throw CredValetError.invalid("ref '\(text)' has an empty part") }
            guard segment != ".", segment != ".." else {
                throw CredValetError.invalid("ref '\(text)' cannot contain '.' or '..'")
            }
            guard let first = segment.unicodeScalars.first, Self.isAlphanumeric(first) else {
                throw CredValetError.invalid("each part of ref '\(text)' must start with a letter or digit")
            }
            guard segment.unicodeScalars.allSatisfy(Self.isAllowed) else {
                throw CredValetError.invalid(
                    "ref '\(text)' may only contain a-z, 0-9, '.', '_' and '-', separated by '/'")
            }
        }
        self.path = text
    }

    /// The parts between the slashes.
    public var segments: [String] { path.split(separator: "/").map(String.init) }

    /// The last part, which usually names the credential itself.
    public var name: String { segments.last ?? path }

    /// `credvalet://layerten/anthropic/prod`
    public var url: String { "\(Brand.referenceScheme)://\(path)" }

    public var description: String { path }

    public static func < (lhs: Ref, rhs: Ref) -> Bool { lhs.path < rhs.path }

    /// Turns free text into something usable as one part of a ref.
    public static func slug(_ text: String) -> String {
        var result = ""
        var lastWasSeparator = true
        // Decomposing first turns "é" into "e" plus a combining accent,
        // which is then dropped, so most accented letters need no table.
        for scalar in text.lowercased().decomposedStringWithCanonicalMapping.unicodeScalars {
            if scalar.properties.generalCategory == .nonspacingMark { continue }
            if isAlphanumeric(scalar) {
                result.unicodeScalars.append(scalar)
                lastWasSeparator = false
            } else if let folded = foldings[scalar] {
                result += folded
                lastWasSeparator = false
            } else if !lastWasSeparator {
                result += "-"
                lastWasSeparator = true
            }
        }
        while result.hasSuffix("-") { result.removeLast() }
        return result
    }

    private static func isAlphanumeric(_ scalar: Unicode.Scalar) -> Bool {
        (scalar >= "a" && scalar <= "z") || (scalar >= "0" && scalar <= "9")
    }

    private static func isAllowed(_ scalar: Unicode.Scalar) -> Bool {
        isAlphanumeric(scalar) || scalar == "." || scalar == "_" || scalar == "-"
    }

    /// Letters with an obvious ASCII spelling that do not decompose into a
    /// base letter and an accent.
    private static let foldings: [Unicode.Scalar: String] = [
        "ı": "i", "ß": "ss", "ø": "o", "æ": "ae", "œ": "oe", "ł": "l", "đ": "d", "þ": "th",
    ]
}

extension Ref: Codable {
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
        try container.encode(path)
    }
}

/// A ref plus, optionally, the name of one field: `credvalet://db/main#password`.
///
/// Without a field it points at the record's primary secret.
public struct SecretPointer: Hashable, Sendable, CustomStringConvertible {
    public let ref: Ref
    public let field: String?

    public init(ref: Ref, field: String? = nil) {
        self.ref = ref
        self.field = field
    }

    public init(_ raw: String) throws {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let hash = text.firstIndex(of: "#") {
            let field = String(text[text.index(after: hash)...])
            guard !field.isEmpty else { throw CredValetError.invalid("'\(text)' names an empty field") }
            self.ref = try Ref(String(text[..<hash]))
            self.field = field
        } else {
            self.ref = try Ref(text)
            self.field = nil
        }
    }

    /// True if the text is written as a `credvalet://` reference.
    public static func looksLikeReference(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespaces).lowercased().hasPrefix(Brand.referenceScheme + "://")
    }

    public var description: String {
        field.map { "\(ref.url)#\($0)" } ?? ref.url
    }
}

extension SecretPointer: Codable {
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
