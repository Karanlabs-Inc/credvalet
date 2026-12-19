import Foundation

/// Removes secret values from a stream of bytes.
///
/// The daemon puts one of these between a child process and whoever reads
/// its output. It looks for each secret as it is, and in the encodings a
/// value most often takes on its way to a terminal: Base64, hex and
/// percent-encoding.
///
/// This is a seat belt, not a wall. It catches a key printed by accident, by
/// a verbose HTTP client or by `env`. A program that sets out to disguise
/// the value (reversing it, splitting it across lines) will get it through.
/// Keeping a secret away from a program altogether is the proxy's job.
public struct Redactor: Sendable {
    /// What a redacted value is replaced with.
    public static let marker = Data("[redacted by credvalet]".utf8)

    /// Values shorter than this are not searched for. A four-character
    /// password would match ordinary words in the output.
    public static let minimumSecretLength = 6

    /// Lines of a multi-line secret (a PEM key, say) are also searched for
    /// on their own when they are at least this long.
    static let minimumLineLength = 20

    private let patterns: [[UInt8]]
    /// For each possible first byte, the patterns that start with it,
    /// longest first so the longest match wins.
    private let byFirstByte: [[Int]]
    private let longest: Int

    /// Bytes held back because they might be the start of a secret that
    /// continues in the next chunk.
    private var pending: [UInt8] = []

    public init(secrets: [Data]) {
        var seen = Set<[UInt8]>()
        var patterns: [[UInt8]] = []
        for secret in secrets {
            for pattern in Self.variants(of: secret) where seen.insert(pattern).inserted {
                patterns.append(pattern)
            }
        }
        var table = [[Int]](repeating: [], count: 256)
        for (index, pattern) in patterns.enumerated() {
            table[Int(pattern[0])].append(index)
        }
        for byte in 0..<256 {
            table[byte].sort { patterns[$0].count > patterns[$1].count }
        }
        self.patterns = patterns
        self.byFirstByte = table
        self.longest = patterns.map(\.count).max() ?? 0
    }

    /// True if there is nothing to look for.
    public var isEmpty: Bool { patterns.isEmpty }

    /// Feeds the next chunk and returns what is safe to pass on. The result
    /// may be shorter than the input if the chunk ends in what could be the
    /// beginning of a secret.
    public mutating func process(_ chunk: Data) -> Data {
        guard !patterns.isEmpty else { return chunk }
        pending.append(contentsOf: chunk)
        return drain(final: false)
    }

    /// Returns whatever is still held back. Call when the stream ends.
    public mutating func finish() -> Data {
        guard !patterns.isEmpty else { return Data() }
        return drain(final: true)
    }

    /// Redacts a complete buffer in one go.
    public func redacting(_ data: Data) -> Data {
        var copy = self
        copy.pending = []
        var output = copy.process(data)
        output.append(copy.finish())
        return output
    }

    /// Redacts a complete string.
    public func redacting(_ text: String) -> String {
        String(decoding: redacting(Data(text.utf8)), as: UTF8.self)
    }

    private mutating func drain(final: Bool) -> Data {
        var output = [UInt8]()
        output.reserveCapacity(pending.count)
        let count = pending.count
        var index = 0
        var holdFrom = count

        scan: while index < count {
            let candidates = byFirstByte[Int(pending[index])]
            if !candidates.isEmpty {
                let available = count - index
                var matched: Int?
                var couldContinue = false
                for candidate in candidates {
                    let pattern = patterns[candidate]
                    if pattern.count <= available {
                        // Candidates are sorted longest first, so the first
                        // full match is the longest one.
                        if matched == nil, matches(pattern, at: index, length: pattern.count) {
                            matched = pattern.count
                        }
                    } else if !final, matches(pattern, at: index, length: available) {
                        // The buffer ends inside a possible longer match.
                        couldContinue = true
                    }
                }
                // Waiting for more input beats replacing a shorter match
                // now and letting the rest of a longer one through.
                if couldContinue {
                    holdFrom = index
                    break scan
                }
                if let matched {
                    output.append(contentsOf: Self.marker)
                    index += matched
                    continue scan
                }
            }
            output.append(pending[index])
            index += 1
        }

        if holdFrom < count {
            pending = Array(pending[holdFrom...])
        } else {
            pending = []
        }
        return Data(output)
    }

    private func matches(_ pattern: [UInt8], at offset: Int, length: Int) -> Bool {
        var position = 0
        while position < length {
            if pending[offset + position] != pattern[position] { return false }
            position += 1
        }
        return true
    }

    /// The byte strings searched for on behalf of one secret: the value and
    /// the encodings it is commonly echoed in. For code that removes
    /// secrets from a stream by other means, such as the proxy.
    public static func forms(of secret: Data) -> [Data] {
        variants(of: secret).map { Data($0) }
    }

    /// A percent-encoded text and the same with its escapes in lower case
    /// (`%2f` for `%2F`), which is how some servers write them when they
    /// repeat a URL. Nothing if the encoding changes nothing: that text is
    /// searched for as it is.
    ///
    /// For code that writes a secret into a URL with a character set of
    /// its own. A path escapes fewer characters than a query does, so the
    /// form a secret takes there is not one that can be worked out here.
    public static func escapedForms(of text: String, allowing allowed: CharacterSet) -> [Data] {
        guard let encoded = text.addingPercentEncoding(withAllowedCharacters: allowed), encoded != text else { return [] }
        return [Data(encoded.utf8), Data(lowercasingEscapes(encoded).utf8)]
    }

    /// `text` with the two hex digits of each percent escape in lower case.
    static func lowercasingEscapes(_ text: String) -> String {
        var bytes = Array(text.utf8)
        var index = 0
        while index + 2 < bytes.count {
            if bytes[index] == UInt8(ascii: "%"), isHexDigit(bytes[index + 1]), isHexDigit(bytes[index + 2]) {
                for offset in 1...2 where bytes[index + offset] >= UInt8(ascii: "A") && bytes[index + offset] <= UInt8(ascii: "F") {
                    bytes[index + offset] += 0x20
                }
                index += 3
            } else {
                index += 1
            }
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func isHexDigit(_ byte: UInt8) -> Bool {
        (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
            || (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "F"))
            || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "f"))
    }

    /// The byte strings searched for on behalf of one secret.
    static func variants(of secret: Data) -> [[UInt8]] {
        var trimmed = [UInt8](secret)
        // A trailing newline is usually an artifact of how the value was
        // stored, and output rarely reproduces it.
        while let last = trimmed.last, last == 0x0a || last == 0x0d { trimmed.removeLast() }
        guard trimmed.count >= minimumSecretLength else { return [] }

        var result: [[UInt8]] = [trimmed]
        let data = Data(trimmed)

        // Base64 of the value on its own, standard and URL-safe.
        let base64 = data.base64EncodedString()
        result.append(Array(base64.utf8))
        result.append(Array(data.base64URLString.utf8))
        // Base64 of the value inside something longer, as in
        // `Authorization: Basic base64(user:secret)`. Which characters the
        // value turns into depends on where it starts, modulo three, so
        // search for the stable middle of all three alignments.
        if trimmed.count >= 12 {
            for offset in 1...2 {
                let padded = Data(repeating: 0, count: offset) + data
                let encoded = Array(padded.base64EncodedString().utf8)
                let leading = offset == 1 ? 2 : 3
                let usable = ((offset + trimmed.count) / 3) * 4
                if usable > leading + 8 {
                    let core = Array(encoded[leading..<usable])
                    result.append(core)
                    result.append(core.map { $0 == 0x2b ? 0x2d : ($0 == 0x2f ? 0x5f : $0) })
                }
            }
            let whole = (trimmed.count / 3) * 4
            if whole >= 12, whole < base64.utf8.count {
                result.append(Array(base64.utf8.prefix(whole)))
            }
        }

        // Hex, as `xxd` and many debug logs print bytes.
        let hex = data.hexString
        result.append(Array(hex.utf8))
        result.append(Array(hex.uppercased().utf8))

        // Percent-encoding, as in a URL or a form body.
        if let text = String(data: data, encoding: .utf8) {
            var unreserved = CharacterSet.alphanumerics
            unreserved.insert(charactersIn: "-._~")
            if let encoded = text.addingPercentEncoding(withAllowedCharacters: unreserved), encoded != text {
                for form in [encoded, encoded.replacingOccurrences(of: "%20", with: "+")] {
                    result.append(Array(form.utf8))
                    result.append(Array(lowercasingEscapes(form).utf8))
                }
            }
            // JSON string escaping, when it changes the value.
            if let json = try? JSONEncoder().encode([text]),
               let quoted = String(data: json, encoding: .utf8) {
                let inner = String(quoted.dropFirst(2).dropLast(2))
                if inner != text { result.append(Array(inner.utf8)) }
            }
            // Each long line of a multi-line value.
            let lines = text.split(whereSeparator: \.isNewline)
            if lines.count > 1 {
                for line in lines.prefix(200) where line.utf8.count >= minimumLineLength && !line.hasPrefix("-----") {
                    result.append(Array(line.utf8))
                }
            }
        }
        return result.filter { $0.count >= minimumSecretLength }
    }
}
