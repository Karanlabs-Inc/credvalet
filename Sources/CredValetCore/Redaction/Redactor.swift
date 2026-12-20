import Foundation

/// Removes secret values from a stream of bytes.
///
/// The daemon puts one of these between a child process and whoever reads
/// its output. It looks for each secret as it is, and in the encodings a
/// value most often takes on its way to a terminal: Base64 with and
/// without padding, hex with and without separators, and percent-encoding
/// as the common encoders write it. Where two secrets overlap, both go.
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

    /// Every pattern, one after the other: those with the same first
    /// byte together, and among them the longest first so the longest
    /// match wins.
    private let patternBytes: [UInt8]
    /// Where each pattern ends in `patternBytes`. The first one begins at
    /// 0, every other where the one before it ends.
    private let patternEnds: [Int]
    /// For each possible first byte, the patterns that begin with it:
    /// those from `firstPattern[byte]` up to `firstPattern[byte + 1]`.
    private let firstPattern: [Int]
    /// The length of the longest pattern. What is held back between two
    /// chunks is always shorter than this.
    private let longest: Int

    /// Bytes held back because they might be the start of a secret that
    /// continues in the next chunk.
    private var pending: [UInt8] = []
    /// How many of the held bytes, counted from the first, are part of a
    /// match whose marker has been written already. They are kept because
    /// a second secret may begin in them and end in the next chunk.
    private var covered = 0

    /// How many stretches of the stream have been replaced by the marker
    /// so far. Taking a value out says nothing to whoever has to know
    /// that it was there: a service that sends a secret back is worth
    /// writing down, and this is how the caller finds out.
    public private(set) var replacements = 0

    public init(secrets: [Data]) {
        var seen = Set<[UInt8]>()
        var patterns: [[UInt8]] = []
        for secret in secrets {
            for pattern in Self.variants(of: secret) where seen.insert(pattern).inserted {
                patterns.append(pattern)
            }
        }
        var byFirstByte = [[[UInt8]]](repeating: [], count: 256)
        for pattern in patterns {
            byFirstByte[Int(pattern[0])].append(pattern)
        }
        var bytes: [UInt8] = []
        var ends: [Int] = []
        var first: [Int] = []
        for group in byFirstByte {
            first.append(ends.count)
            for pattern in group.sorted(by: { $0.count > $1.count }) {
                bytes.append(contentsOf: pattern)
                ends.append(bytes.count)
            }
        }
        first.append(ends.count)
        self.patternBytes = bytes
        self.patternEnds = ends
        self.firstPattern = first
        self.longest = patterns.map(\.count).max() ?? 0
    }

    /// True if there is nothing to look for.
    public var isEmpty: Bool { patternEnds.isEmpty }

    /// Feeds the next chunk and returns what is safe to pass on. The result
    /// may be shorter than the input if the chunk ends in what could be the
    /// beginning of a secret.
    public mutating func process(_ chunk: Data) -> Data {
        guard !isEmpty else { return chunk }
        pending.append(contentsOf: chunk)
        return drain(final: false)
    }

    /// Returns whatever is still held back. Call when the stream ends.
    public mutating func finish() -> Data {
        guard !isEmpty else { return Data() }
        return drain(final: true)
    }

    /// Redacts a complete buffer in one go.
    public func redacting(_ data: Data) -> Data {
        var replaced = 0
        return redacting(data, replaced: &replaced)
    }

    /// Redacts a complete string.
    public func redacting(_ text: String) -> String {
        String(decoding: redacting(Data(text.utf8)), as: UTF8.self)
    }

    /// Redacts a complete buffer in one go, and adds the number of
    /// stretches that were replaced in it to `replaced`.
    public func redacting(_ data: Data, replaced: inout Int) -> Data {
        var copy = self
        copy.pending = []
        copy.covered = 0
        copy.replacements = 0
        var output = copy.process(data)
        output.append(copy.finish())
        replaced += copy.replacements
        return output
    }

    /// Redacts a complete string, and adds the number of stretches that
    /// were replaced in it to `replaced`.
    public func redacting(_ text: String, replaced: inout Int) -> String {
        String(decoding: redacting(Data(text.utf8), replaced: &replaced), as: UTF8.self)
    }

    /// Writes out what can be decided and keeps the rest.
    ///
    /// Every place where a pattern occurs is removed, also where two of
    /// them overlap: of `abcdefgh` and `efghijkl` in `abcdefghijkl`
    /// nothing is left. One marker stands for the whole stretch. So the
    /// search goes on inside a match, for one that begins there and ends
    /// further on.
    private mutating func drain(final: Bool) -> Data {
        let bytes = pending
        let count = bytes.count
        let (patternBytes, patternEnds, firstPattern) = (self.patternBytes, self.patternEnds, self.firstPattern)
        var output = [UInt8]()
        output.reserveCapacity(count)
        // Everything before this is part of a match, and the marker for it
        // is written. From here on nothing is written yet.
        var matchedUntil = covered
        var index = 0
        var holdFrom = count

        scan: while index < count {
            let first = Int(bytes[index])
            var pattern = firstPattern[first]
            let lastPattern = firstPattern[first + 1]
            if pattern < lastPattern {
                let available = count - index
                var matched = 0
                while pattern < lastPattern {
                    let start = pattern == 0 ? 0 : patternEnds[pattern - 1]
                    let length = patternEnds[pattern] - start
                    pattern += 1
                    // A pattern longer than what is left of the buffer
                    // may be the beginning of a match, unless the stream
                    // ends here.
                    if length > available, final { continue }
                    var position = 1
                    let compared = min(length, available)
                    while position < compared, bytes[index + position] == patternBytes[start + position] { position += 1 }
                    guard position == compared else { continue }
                    if length > available {
                        // The buffer ends inside a possible longer match.
                        // Waiting for more input beats replacing a shorter
                        // match now and letting the rest of a longer one
                        // through.
                        holdFrom = index
                        break scan
                    }
                    // The longest come first, so this is the longest match
                    // here. The shorter ones all fit in the buffer too.
                    matched = length
                    break
                }
                if matched > 0 {
                    if index >= matchedUntil {
                        output.append(contentsOf: bytes[matchedUntil..<index])
                        output.append(contentsOf: Self.marker)
                        replacements += 1
                    }
                    matchedUntil = max(matchedUntil, index + matched)
                }
            }
            index += 1
        }
        if matchedUntil < holdFrom { output.append(contentsOf: bytes[matchedUntil..<holdFrom]) }

        if holdFrom < count {
            // From the first place a pattern may still begin: fewer bytes
            // than the longest pattern has, and all of those that could
            // belong to a match that is not complete yet.
            pending = Array(bytes[holdFrom...])
            covered = max(0, matchedUntil - holdFrom)
            assert(pending.count < longest)
        } else {
            pending = []
            covered = 0
        }
        return Data(output)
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

    /// The byte strings searched for on behalf of one secret, each once.
    ///
    /// How many: a value of letters, digits, `-` and `_` has 12 to 18
    /// (itself, 5 to 11 of Base64, 6 of hex). One with other characters
    /// in it has up to 14 more for the ways it is percent-encoded and one
    /// for JSON, 33 at most. A value of several lines has one more for
    /// each long line. Every pattern is a little more to compare the
    /// output with, so a form belongs here only if a common tool writes it.
    static func variants(of secret: Data) -> [[UInt8]] {
        var trimmed = [UInt8](secret)
        // A trailing newline is usually an artifact of how the value was
        // stored, and output rarely reproduces it.
        while let last = trimmed.last, last == 0x0a || last == 0x0d { trimmed.removeLast() }
        guard trimmed.count >= minimumSecretLength else { return [] }

        var result: [[UInt8]] = [trimmed]
        result += base64Forms(of: trimmed)
        result += hexForms(of: trimmed)
        result += percentForms(of: trimmed)

        if let text = String(data: Data(trimmed), encoding: .utf8) {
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

        var seen = Set<[UInt8]>()
        return result.filter { $0.count >= minimumSecretLength && seen.insert($0).inserted }
    }

    /// The value in Base64, with the standard alphabet and the URL-safe
    /// one: on its own, and inside something longer, as in
    /// `Authorization: Basic base64(user:secret)`.
    ///
    /// Which characters a value turns into depends on where it starts,
    /// modulo three, so there are three alignments. For each:
    ///
    /// - the stable middle: the characters that are the value's alone,
    ///   whatever stands before and after it,
    /// - the same up to the end of the encoding, for a value that is the
    ///   last thing encoded. Without this the last two or three
    ///   characters, which are the end of the value, stayed behind after
    ///   the marker whenever the `=` padding was left off.
    ///
    /// The `=` signs are part of the pattern only for the value on its
    /// own in the standard alphabet. Elsewhere they stay behind, and say
    /// nothing.
    private static func base64Forms(of value: [UInt8]) -> [[UInt8]] {
        var forms: [[UInt8]] = []
        for offset in 0...2 {
            // A short value inside something longer leaves too few
            // characters of its own to search for.
            if offset > 0, value.count < 12 { break }
            let encoded = Array((Data(repeating: 0, count: offset) + Data(value)).base64EncodedString().utf8)
            // The characters before this one also carry what stands
            // before the value.
            let leading = [0, 2, 3][offset]
            // The characters from here on also carry what follows it.
            let stable = ((offset + value.count) / 3) * 4
            var unpadded = encoded.count
            while unpadded > 0, encoded[unpadded - 1] == 0x3d { unpadded -= 1 }

            if offset == 0 {
                forms.append(encoded)
            } else if stable <= leading + 8 {
                continue
            }
            var ends = [unpadded]
            if offset > 0 || (value.count >= 12 && stable >= 12) { ends.append(stable) }
            for end in ends {
                let form = Array(encoded[leading..<end])
                forms.append(form)
                forms.append(form.map { $0 == 0x2b ? 0x2d : ($0 == 0x2f ? 0x5f : $0) })
            }
        }
        return forms
    }

    /// The value in hex, in lower and upper case: run together as `xxd -p`
    /// and many debug logs print bytes, with a colon between them as in a
    /// fingerprint, and with a space as `od` and `hexdump` do.
    private static func hexForms(of value: [UInt8]) -> [[UInt8]] {
        var forms: [[UInt8]] = []
        for separator: UInt8? in [nil, 0x3a, 0x20] {
            for digits in [Array("0123456789abcdef".utf8), Array("0123456789ABCDEF".utf8)] {
                var form: [UInt8] = []
                form.reserveCapacity(value.count * 3)
                for (index, byte) in value.enumerated() {
                    if index > 0, let separator { form.append(separator) }
                    form.append(digits[Int(byte >> 4)])
                    form.append(digits[Int(byte & 0x0f)])
                }
                forms.append(form)
            }
        }
        return forms
    }

    /// One way of percent-encoding: the characters besides letters and
    /// digits that it leaves as they are, and what it makes of a space.
    private struct PercentStyle {
        let unescaped: [UInt8]
        let plusForSpace: Bool

        init(_ unescaped: String, plusForSpace: Bool = false) {
            self.unescaped = Array(unescaped.utf8)
            self.plusForSpace = plusForSpace
        }
    }

    /// The encoders differ in what they leave alone. A value with `!` or
    /// `/` in it comes out of each of these in a form of its own.
    private static let percentStyles = [
        // RFC 3986: curl, Swift, Python's quote(safe="").
        PercentStyle("-._~"),
        // Python's quote_plus, Go's QueryEscape, Ruby's CGI.escape.
        PercentStyle("-._~", plusForSpace: true),
        // JavaScript's encodeURIComponent.
        PercentStyle("-_.!~*'()"),
        // Python's urllib.parse.quote as it is called by default.
        PercentStyle("-._~/"),
        // A form as a browser sends it, URLSearchParams, Java's URLEncoder.
        PercentStyle("-._*", plusForSpace: true),
        // PHP's urlencode.
        PercentStyle("-._", plusForSpace: true),
        // .NET's UrlEncode.
        PercentStyle("-_.!*()", plusForSpace: true),
    ]

    /// The value percent-encoded as in a URL or a form body, each way with
    /// its escapes in upper case (`%2F`) and in lower case (`%2f`).
    /// Nothing for a value of letters, digits, `-`, `.` and `_`: every
    /// encoder leaves it as it is.
    private static func percentForms(of value: [UInt8]) -> [[UInt8]] {
        let upper = Array("0123456789ABCDEF".utf8)
        let lower = Array("0123456789abcdef".utf8)
        var forms: [[UInt8]] = []
        for style in percentStyles {
            for digits in [upper, lower] {
                var form: [UInt8] = []
                form.reserveCapacity(value.count * 3)
                for byte in value {
                    if byte.isASCIILetterOrDigit || style.unescaped.contains(byte) {
                        form.append(byte)
                    } else if byte == 0x20, style.plusForSpace {
                        form.append(0x2b)
                    } else {
                        form.append(0x25)
                        form.append(digits[Int(byte >> 4)])
                        form.append(digits[Int(byte & 0x0f)])
                    }
                }
                if form != value { forms.append(form) }
            }
        }
        return forms
    }
}

private extension UInt8 {
    var isASCIILetterOrDigit: Bool {
        (self >= 0x30 && self <= 0x39) || (self >= 0x41 && self <= 0x5a) || (self >= 0x61 && self <= 0x7a)
    }
}
