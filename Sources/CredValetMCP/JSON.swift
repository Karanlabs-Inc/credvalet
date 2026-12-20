import Foundation

/// A JSON value that keeps what Foundation's JSON support throws away: the
/// order of an object's members and the text of a number.
///
/// Two things here need that. A protocol reply should come out with its
/// members in the order they were written, and with the request id exactly
/// as it came in. And a settings file that belongs to somebody else has to
/// be edited without shuffling their keys.
enum JSON: Equatable, Sendable {
    case null
    case bool(Bool)
    /// A number, as it is written: `1`, `2.50`, `1e9`.
    case number(String)
    case string(String)
    case array([JSON])
    case object([Member])

    struct Member: Equatable, Sendable {
        var key: String
        var value: JSON

        init(_ key: String, _ value: JSON) {
            self.key = key
            self.value = value
        }
    }

    static func number(_ value: Int) -> JSON { .number(String(value)) }

    // MARK: Reading

    /// The first member with this name, if the value is an object.
    subscript(key: String) -> JSON? {
        guard case .object(let members) = self else { return nil }
        return members.first(where: { $0.key == key })?.value
    }

    /// How many members have this name, if the value is an object.
    ///
    /// JSON lets a name stand twice in one object and does not say which
    /// of the two counts. The subscript takes the first, and most
    /// programs take the last. Whoever is about to act on a member, or
    /// to change it, asks here first whether there is only one.
    func count(of key: String) -> Int {
        (members ?? []).reduce(0) { $0 + ($1.key == key ? 1 : 0) }
    }

    /// The first name that more than one member of an object has, in
    /// this value or in anything inside it. Nil if every name is there
    /// once.
    var repeatedName: String? {
        switch self {
        case .null, .bool, .number, .string:
            return nil
        case .array(let values):
            return values.lazy.compactMap(\.repeatedName).first
        case .object(let members):
            var seen = Set<String>()
            for member in members where !seen.insert(member.key).inserted { return member.key }
            return members.lazy.compactMap(\.value.repeatedName).first
        }
    }

    var string: String? {
        if case .string(let value) = self { return value }
        return nil
    }

    var bool: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    var array: [JSON]? {
        if case .array(let value) = self { return value }
        return nil
    }

    var members: [Member]? {
        if case .object(let value) = self { return value }
        return nil
    }

    /// A whole number. `2.0` and `2e0` count, `2.5` does not.
    var int: Int? {
        guard case .number(let text) = self else { return nil }
        if let value = Int(text) { return value }
        guard let value = Double(text), value.rounded() == value, abs(value) < 9.0e15 else { return nil }
        return Int(value)
    }

    var double: Double? {
        guard case .number(let text) = self, let value = Double(text), value.isFinite else { return nil }
        return value
    }

    var isNull: Bool { self == .null }

    /// Every piece of text anywhere inside the value: strings, the items of
    /// lists, and the names and values of members, however deep.
    var allStrings: [String] {
        switch self {
        case .null, .bool, .number: return []
        case .string(let value): return [value]
        case .array(let values): return values.flatMap(\.allStrings)
        case .object(let members): return members.flatMap { [$0.key] + $0.value.allStrings }
        }
    }

    /// What kind of value this is, for error messages.
    var typeName: String {
        switch self {
        case .null: return "null"
        case .bool: return "a boolean"
        case .number: return "a number"
        case .string: return "a string"
        case .array: return "an array"
        case .object: return "an object"
        }
    }

    // MARK: Writing

    enum Style {
        /// One line, no spaces. What goes on the wire.
        case compact
        /// One line, with a space after each comma and colon.
        case oneLine
        /// One member per line. `indent` is the indentation of the line the
        /// value starts on, `unit` one more level of it.
        case pretty(indent: String, unit: String)
    }

    func serialized(_ style: Style = .compact) -> String {
        var output = ""
        write(to: &output, style: style)
        return output
    }

    private func write(to output: inout String, style: Style) {
        switch self {
        case .null: output += "null"
        case .bool(let value): output += value ? "true" : "false"
        case .number(let text): output += text
        case .string(let text): Self.write(string: text, to: &output)
        case .array(let elements):
            writeList(count: elements.count, open: "[", close: "]", to: &output, style: style) { index, output, style in
                elements[index].write(to: &output, style: style)
            }
        case .object(let members):
            writeList(count: members.count, open: "{", close: "}", to: &output, style: style) { index, output, style in
                Self.write(string: members[index].key, to: &output)
                if case .compact = style { output += ":" } else { output += ": " }
                members[index].value.write(to: &output, style: style)
            }
        }
    }

    private func writeList(
        count: Int, open: String, close: String, to output: inout String, style: Style,
        item: (Int, inout String, Style) -> Void
    ) {
        output += open
        guard count > 0 else {
            output += close
            return
        }
        switch style {
        case .compact, .oneLine:
            for index in 0..<count {
                if index > 0 {
                    if case .compact = style { output += "," } else { output += ", " }
                }
                item(index, &output, style)
            }
        case .pretty(let indent, let unit):
            let inner = indent + unit
            for index in 0..<count {
                output += index > 0 ? ",\n" : "\n"
                output += inner
                item(index, &output, .pretty(indent: inner, unit: unit))
            }
            output += "\n" + indent
        }
        output += close
    }

    /// Writes a string so that the result never contains a raw newline or
    /// any other control character. The line-based transport relies on it.
    private static func write(string: String, to output: inout String) {
        output += "\""
        for scalar in string.unicodeScalars {
            switch scalar {
            case "\"": output += "\\\""
            case "\\": output += "\\\\"
            case "\n": output += "\\n"
            case "\r": output += "\\r"
            case "\t": output += "\\t"
            default:
                if scalar.value < 0x20 || scalar.value == 0x7F || scalar.value == 0x2028 || scalar.value == 0x2029 {
                    let hex = String(scalar.value, radix: 16)
                    output += "\\u" + String(repeating: "0", count: 4 - hex.count) + hex
                } else {
                    output.unicodeScalars.append(scalar)
                }
            }
        }
        output += "\""
    }
}

// MARK: - Literals

// These let a schema or a reply be written the way it will look:
// `["type": "object", "required": ["ref"]]`. A dictionary literal keeps the
// order it was written in.
extension JSON: ExpressibleByNilLiteral, ExpressibleByBooleanLiteral, ExpressibleByIntegerLiteral,
    ExpressibleByStringInterpolation, ExpressibleByArrayLiteral, ExpressibleByDictionaryLiteral
{
    init(nilLiteral: ()) { self = .null }
    init(booleanLiteral value: Bool) { self = .bool(value) }
    init(integerLiteral value: Int) { self = .number(String(value)) }
    init(stringLiteral value: String) { self = .string(value) }
    init(arrayLiteral elements: JSON...) { self = .array(elements) }
    init(dictionaryLiteral elements: (String, JSON)...) { self = .object(elements.map { Member($0.0, $0.1) }) }
}

// MARK: - Parsing

struct JSONParseError: Error, Equatable, CustomStringConvertible {
    var message: String
    /// The byte the parser stopped at.
    var offset: Int

    var description: String { "\(message) at byte \(offset)" }
}

/// A parsed value together with where it stood in the text, so that a file
/// can be changed in one place and left byte for byte alone everywhere else.
struct JSONNode: Equatable {
    enum Content: Equatable {
        case scalar(JSON)
        case array([JSONNode])
        case object([Entry])
    }

    struct Entry: Equatable {
        var key: String
        /// The key with its quotes.
        var keyRange: Range<Int>
        var value: JSONNode
    }

    /// The bytes of the value, from its first character to its last.
    var range: Range<Int>
    var content: Content

    /// The value without the positions.
    var json: JSON {
        switch content {
        case .scalar(let value): return value
        case .array(let elements): return .array(elements.map(\.json))
        case .object(let entries): return .object(entries.map { JSON.Member($0.key, $0.value.json) })
        }
    }

    var entries: [Entry]? {
        if case .object(let entries) = content { return entries }
        return nil
    }

    var elements: [JSONNode]? {
        if case .array(let elements) = content { return elements }
        return nil
    }

    /// The first member with this name. See `count(of:)`.
    func entry(_ key: String) -> Entry? {
        entries?.first(where: { $0.key == key })
    }

    /// How many members have this name, if the value is an object. More
    /// than one, and `entry` is not the one every program reads.
    func count(of key: String) -> Int {
        (entries ?? []).reduce(0) { $0 + ($1.key == key ? 1 : 0) }
    }
}

extension JSON {
    /// Parses one JSON document. Strict: no comments, no trailing commas,
    /// nothing after the value but white space.
    static func parse(_ data: Data) throws -> JSON {
        try JSONParser.parse(Array(data)).json
    }

    static func parse(_ text: String) throws -> JSON {
        try JSONParser.parse(Array(text.utf8)).json
    }
}

struct JSONParser {
    /// Deeper than any real message or settings file, shallow enough that
    /// hostile input cannot run the stack out.
    static let maximumDepth = 200

    private let bytes: [UInt8]
    private var index = 0
    private var depth = 0

    static func parse(_ bytes: [UInt8]) throws -> JSONNode {
        var parser = JSONParser(bytes: bytes)
        // Some editors put a byte order mark at the start of a file.
        if bytes.starts(with: [0xEF, 0xBB, 0xBF]) { parser.index = 3 }
        parser.skipWhiteSpace()
        let node = try parser.value()
        parser.skipWhiteSpace()
        guard parser.index == bytes.count else { throw parser.error("unexpected text after the value") }
        return node
    }

    private init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    private func error(_ message: String) -> JSONParseError {
        JSONParseError(message: message, offset: index)
    }

    private mutating func skipWhiteSpace() {
        while index < bytes.count, bytes[index] == 0x20 || bytes[index] == 0x0A || bytes[index] == 0x0D || bytes[index] == 0x09 {
            index += 1
        }
    }

    private mutating func value() throws -> JSONNode {
        guard index < bytes.count else { throw error("the text ends where a value should be") }
        let start = index
        switch bytes[index] {
        case 0x7B: return try object()
        case 0x5B: return try array()
        case 0x22:
            let text = try string()
            return JSONNode(range: start..<index, content: .scalar(.string(text)))
        case 0x74:
            try literal("true")
            return JSONNode(range: start..<index, content: .scalar(.bool(true)))
        case 0x66:
            try literal("false")
            return JSONNode(range: start..<index, content: .scalar(.bool(false)))
        case 0x6E:
            try literal("null")
            return JSONNode(range: start..<index, content: .scalar(.null))
        case 0x2D, 0x30...0x39:
            let text = try number()
            return JSONNode(range: start..<index, content: .scalar(.number(text)))
        default:
            throw error("unexpected character")
        }
    }

    private mutating func literal(_ word: String) throws {
        let expected = Array(word.utf8)
        guard index + expected.count <= bytes.count, Array(bytes[index..<index + expected.count]) == expected else {
            throw error("unexpected character")
        }
        index += expected.count
    }

    private mutating func number() throws -> String {
        let start = index
        if bytes[index] == 0x2D { index += 1 }
        guard index < bytes.count, bytes[index] >= 0x30, bytes[index] <= 0x39 else { throw error("a number needs a digit") }
        if bytes[index] == 0x30 {
            index += 1
        } else {
            digits()
        }
        if index < bytes.count, bytes[index] == 0x2E {
            index += 1
            guard digits() > 0 else { throw error("a number needs a digit after the point") }
        }
        if index < bytes.count, bytes[index] == 0x65 || bytes[index] == 0x45 {
            index += 1
            if index < bytes.count, bytes[index] == 0x2B || bytes[index] == 0x2D { index += 1 }
            guard digits() > 0 else { throw error("a number needs a digit in its exponent") }
        }
        return String(decoding: bytes[start..<index], as: UTF8.self)
    }

    @discardableResult
    private mutating func digits() -> Int {
        let start = index
        while index < bytes.count, bytes[index] >= 0x30, bytes[index] <= 0x39 { index += 1 }
        return index - start
    }

    private mutating func string() throws -> String {
        index += 1
        var buffer: [UInt8] = []
        while true {
            guard index < bytes.count else { throw error("a string is not closed") }
            let byte = bytes[index]
            if byte == 0x22 {
                index += 1
                return String(decoding: buffer, as: UTF8.self)
            }
            if byte < 0x20 { throw error("a control character inside a string") }
            if byte != 0x5C {
                buffer.append(byte)
                index += 1
                continue
            }
            index += 1
            guard index < bytes.count else { throw error("a string is not closed") }
            let escape = bytes[index]
            index += 1
            switch escape {
            case 0x22, 0x5C, 0x2F: buffer.append(escape)
            case 0x62: buffer.append(0x08)
            case 0x66: buffer.append(0x0C)
            case 0x6E: buffer.append(0x0A)
            case 0x72: buffer.append(0x0D)
            case 0x74: buffer.append(0x09)
            case 0x75:
                var scalar = try hexQuad()
                // Characters outside the basic plane come as two escapes.
                if scalar >= 0xD800, scalar <= 0xDBFF, index + 1 < bytes.count, bytes[index] == 0x5C, bytes[index + 1] == 0x75 {
                    let saved = index
                    index += 2
                    let low = try hexQuad()
                    if low >= 0xDC00, low <= 0xDFFF {
                        scalar = 0x10000 + ((scalar - 0xD800) << 10) + (low - 0xDC00)
                    } else {
                        index = saved
                    }
                }
                // Half a pair on its own is not a character.
                let character = Unicode.Scalar(scalar) ?? "\u{FFFD}"
                buffer.append(contentsOf: Array(String(character).utf8))
            default:
                index -= 1
                throw error("an unknown escape in a string")
            }
        }
    }

    private mutating func hexQuad() throws -> UInt32 {
        guard index + 4 <= bytes.count else { throw error("a \\u escape needs four hex digits") }
        var value: UInt32 = 0
        for _ in 0..<4 {
            let byte = bytes[index]
            let digit: UInt32
            switch byte {
            case 0x30...0x39: digit = UInt32(byte - 0x30)
            case 0x41...0x46: digit = UInt32(byte - 0x41 + 10)
            case 0x61...0x66: digit = UInt32(byte - 0x61 + 10)
            default: throw error("a \\u escape needs four hex digits")
            }
            value = value << 4 | digit
            index += 1
        }
        return value
    }

    private mutating func array() throws -> JSONNode {
        let start = index
        try enter()
        index += 1
        var elements: [JSONNode] = []
        skipWhiteSpace()
        if index < bytes.count, bytes[index] == 0x5D {
            index += 1
        } else {
            while true {
                skipWhiteSpace()
                elements.append(try value())
                skipWhiteSpace()
                guard index < bytes.count else { throw error("an array is not closed") }
                if bytes[index] == 0x2C {
                    index += 1
                } else if bytes[index] == 0x5D {
                    index += 1
                    break
                } else {
                    throw error("expected ',' or ']'")
                }
            }
        }
        depth -= 1
        return JSONNode(range: start..<index, content: .array(elements))
    }

    private mutating func object() throws -> JSONNode {
        let start = index
        try enter()
        index += 1
        var entries: [JSONNode.Entry] = []
        skipWhiteSpace()
        if index < bytes.count, bytes[index] == 0x7D {
            index += 1
        } else {
            while true {
                skipWhiteSpace()
                guard index < bytes.count, bytes[index] == 0x22 else { throw error("expected a member name in quotes") }
                let keyStart = index
                let key = try string()
                let keyRange = keyStart..<index
                skipWhiteSpace()
                guard index < bytes.count, bytes[index] == 0x3A else { throw error("expected ':' after a member name") }
                index += 1
                skipWhiteSpace()
                entries.append(JSONNode.Entry(key: key, keyRange: keyRange, value: try value()))
                skipWhiteSpace()
                guard index < bytes.count else { throw error("an object is not closed") }
                if bytes[index] == 0x2C {
                    index += 1
                } else if bytes[index] == 0x7D {
                    index += 1
                    break
                } else {
                    throw error("expected ',' or '}'")
                }
            }
        }
        depth -= 1
        return JSONNode(range: start..<index, content: .object(entries))
    }

    private mutating func enter() throws {
        depth += 1
        guard depth <= Self.maximumDepth else { throw error("nested too deeply") }
    }
}
