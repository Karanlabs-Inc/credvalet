import Foundation

/// Reads request paths for matching against access rules.
///
/// Servers disagree about what a path means: whether `%2F` is a slash,
/// whether `;x=1` belongs to a segment, whether case matters. A rule must
/// not depend on guessing right, so a path is read two ways, literally and
/// as the most lenient server would, and `AccessRule` combines the two
/// readings so that a mistake means less access, never more.
///
/// Everything here works on bytes. A Swift `Character` is a grapheme
/// cluster: a combining mark after `/` or `?` joins it into one character
/// that no longer equals the plain one, so splitting or searching by
/// character would miss separators that every server sees.
enum RequestPath {
    typealias Segment = [UInt8]

    /// How a pattern segment is compared with a path segment.
    enum Comparison {
        /// Byte for byte.
        case exact
        /// Byte for byte, after bringing the pattern to the normalization
        /// form the lenient reading is in.
        case normalized
        /// Ignoring case, accents, look-alike forms, and trailing dots and
        /// spaces. For rules that restrict, where matching too much is the
        /// safe mistake.
        case folded
    }

    /// Paths longer than this are not read leniently.
    static let maximumLength = 16 * 1024

    private static let slash = UInt8(ascii: "/")
    private static let backslash = UInt8(ascii: "\\")
    private static let question = UInt8(ascii: "?")
    private static let hash = UInt8(ascii: "#")
    private static let semicolon = UInt8(ascii: ";")
    private static let percent = UInt8(ascii: "%")
    private static let dot = UInt8(ascii: ".")
    private static let star = UInt8(ascii: "*")
    private static let space = UInt8(ascii: " ")

    // MARK: Readings

    /// The literal reading: split on `/`, then percent-decode each segment
    /// once. An encoded slash stays inside its segment.
    static func literal(_ path: String) -> [Segment] {
        resolveDotSegments(split(withoutQuery(path)).map(percentDecodeOnce))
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
    /// Returns nil if the path cannot be read with confidence: it is very
    /// long, it does not settle within eight rounds, it holds bytes that
    /// are not UTF-8, characters a server might drop or cut the path at,
    /// or a combining mark attached to a separator, or normalizing it
    /// produces a `?` or `#`. Callers must treat nil as the worst case.
    static func lenient(_ path: String) -> [Segment]? {
        var bytes = Array(withoutQuery(path))
        guard bytes.count <= maximumLength else { return nil }
        var settled = false
        for _ in 0..<8 {
            let decoded = percentDecodeOnce(bytes)
            guard let text = String(bytes: decoded, encoding: .utf8), isPlain(text) else { return nil }
            var folded = Array(text.precomposedStringWithCompatibilityMapping.utf8)
            for index in folded.indices where folded[index] == backslash { folded[index] = slash }
            if folded == bytes {
                settled = true
                break
            }
            bytes = folded
        }
        guard settled, !bytes.contains(question), !bytes.contains(hash) else { return nil }
        let segments = split(bytes[...]).compactMap { segment -> Segment? in
            let name = Array(segment.prefix(while: { $0 != semicolon }))
            return name.isEmpty ? nil : name
        }
        return resolveDotSegments(segments)
    }

    /// Whether some reading of the path has a part that is `.` or `..`, or
    /// that software which trims names would turn into one or drop: a part
    /// made only of dots, spaces and invisible characters, such as `.. `
    /// or `...`.
    ///
    /// Servers resolve such parts differently, and a person asked to
    /// approve `/public/../admin` may not see where it leads. No client
    /// needs them, so requests that have them are refused instead of
    /// interpreted.
    static func hasDotSegment(_ path: String) -> Bool {
        let raw = split(withoutQuery(path))
        if raw.contains(where: isDotLike) || raw.map(percentDecodeOnce).contains(where: isDotLike) { return true }
        // The deepest reading, without the checks that make `lenient` give
        // up: a path that cannot be read with confidence can still be
        // searched for dots.
        var bytes = Array(withoutQuery(path))
        guard bytes.count <= maximumLength else { return true }
        for _ in 0..<8 {
            var next = percentDecodeOnce(bytes)
            if let text = String(bytes: next, encoding: .utf8) {
                next = Array(text.precomposedStringWithCompatibilityMapping.utf8)
            }
            for index in next.indices where next[index] == backslash { next[index] = slash }
            if next == bytes {
                // After decoding, a "?" or "#" may end the path for the
                // server, so what stands before one counts as a part too.
                return split(bytes[...]).contains { segment in
                    isDotLike(Array(segment.prefix(while: { $0 != semicolon && $0 != question && $0 != hash })))
                }
            }
            bytes = next
        }
        return true
    }

    private static func isDotLike(_ segment: Segment) -> Bool {
        guard !segment.isEmpty else { return false }
        return String(decoding: segment, as: UTF8.self).unicodeScalars.allSatisfy { scalar in
            if scalar == "." || scalar.properties.isWhitespace { return true }
            switch scalar.properties.generalCategory {
            case .control, .format: return true
            default: return false
            }
        }
    }

    /// Whether the two readings of the path differ, or it cannot be read
    /// with confidence: it has encoded separators, `;` parameters,
    /// look-alike or invisible characters. Worth telling the person who is
    /// asked to approve it.
    static func isUnusual(_ path: String) -> Bool {
        guard let lenient = lenient(path) else { return true }
        return lenient != literal(path)
    }

    /// Whether the text holds only characters that every server keeps and
    /// reads in place.
    ///
    /// Control and format characters (NUL, zero-width spaces, direction
    /// overrides) are dropped by some servers and end the path for others.
    /// A combining mark right after a separator is rejected as well: some
    /// software attaches it to the separator and some does not.
    private static func isPlain(_ text: String) -> Bool {
        var afterSeparator = true
        for scalar in text.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator:
                return false
            case .nonspacingMark, .spacingMark, .enclosingMark:
                if afterSeparator { return false }
            default:
                break
            }
            afterSeparator = scalar.isASCII && isSeparator(UInt8(scalar.value))
        }
        return true
    }

    private static func isSeparator(_ byte: UInt8) -> Bool {
        byte == slash || byte == backslash || byte == question || byte == hash
            || byte == semicolon || byte == percent || byte == dot
    }

    /// The bytes of the path, up to the query string or fragment.
    static func withoutQuery(_ path: String) -> ArraySlice<UInt8> {
        let bytes = Array(path.utf8)
        let end = bytes.firstIndex(where: { $0 == question || $0 == hash }) ?? bytes.endIndex
        return bytes[..<end]
    }

    private static func split(_ bytes: ArraySlice<UInt8>) -> [Segment] {
        bytes.split(separator: slash, omittingEmptySubsequences: true).map { Array($0) }
    }

    /// Decodes each well-formed `%XX` once and leaves everything else as it
    /// is. Unlike `removingPercentEncoding`, one malformed escape does not
    /// stop the rest of the path from being decoded.
    static func percentDecodeOnce(_ bytes: [UInt8]) -> [UInt8] {
        var result = [UInt8]()
        result.reserveCapacity(bytes.count)
        var index = 0
        while index < bytes.count {
            if bytes[index] == percent, index + 2 < bytes.count,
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

    private static func resolveDotSegments(_ segments: [Segment]) -> [Segment] {
        var result: [Segment] = []
        for segment in segments {
            if segment == [dot] { continue }
            if segment == [dot, dot] {
                if !result.isEmpty { result.removeLast() }
                continue
            }
            result.append(segment)
        }
        return result
    }

    // MARK: Matching

    /// Whether a rule's pattern matches a path that was read into segments.
    ///
    /// `*` matches within one segment and `**` across segments. A pattern
    /// without wildcards matches as a prefix on segment boundaries.
    static func matches(pattern: String, path: [Segment], comparison: Comparison) -> Bool {
        let raw = Array(pattern.utf8)
        var pieces = split(raw[...])
        var path = path
        switch comparison {
        case .exact:
            break
        case .normalized:
            pieces = pieces.map(normalize)
        case .folded:
            pieces = pieces.map(fold)
            path = path.map(fold)
        }
        return matches(pieces: pieces, path: path, prefix: !raw.contains(star))
    }

    /// Matches whole segments. Runs in time proportional to pattern length
    /// times path length, whatever the pattern, so a rule with many `**`
    /// cannot be used to stall the daemon.
    private static func matches(pieces: [Segment], path: [Segment], prefix: Bool) -> Bool {
        // reachable[n]: the pieces seen so far can match the first n
        // segments of the path.
        var reachable = [Bool](repeating: false, count: path.count + 1)
        reachable[0] = true
        for piece in pieces {
            var next = [Bool](repeating: false, count: path.count + 1)
            if piece == [star, star] {
                var seen = false
                for count in 0...path.count {
                    seen = seen || reachable[count]
                    next[count] = seen
                }
            } else {
                for count in 0..<path.count where reachable[count] && glob(piece, path[count]) {
                    next[count + 1] = true
                }
            }
            reachable = next
        }
        return prefix ? reachable.contains(true) : reachable[path.count]
    }

    /// Matches one segment. `*` stands for any run of bytes.
    static func glob(_ pattern: Segment, _ text: Segment) -> Bool {
        var patternIndex = 0
        var textIndex = 0
        var lastStar = -1
        var resume = 0
        while textIndex < text.count {
            if patternIndex < pattern.count, pattern[patternIndex] == star {
                lastStar = patternIndex
                resume = textIndex
                patternIndex += 1
            } else if patternIndex < pattern.count, pattern[patternIndex] == text[textIndex] {
                patternIndex += 1
                textIndex += 1
            } else if lastStar >= 0 {
                patternIndex = lastStar + 1
                resume += 1
                textIndex = resume
            } else {
                return false
            }
        }
        while patternIndex < pattern.count, pattern[patternIndex] == star { patternIndex += 1 }
        return patternIndex == pattern.count
    }

    private static func normalize(_ segment: Segment) -> Segment {
        Array(String(decoding: segment, as: UTF8.self).precomposedStringWithCompatibilityMapping.utf8)
    }

    /// The form two segments are compared in when a rule restricts.
    private static func fold(_ segment: Segment) -> Segment {
        var folded = Array(
            String(decoding: segment, as: UTF8.self)
                .precomposedStringWithCompatibilityMapping
                .folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
                .utf8)
        // Windows drops trailing dots and spaces from names, so "admin."
        // can be the same place as "admin".
        while folded.count > 1, let last = folded.last, last == dot || last == space {
            folded.removeLast()
        }
        return folded
    }

    // MARK: Display

    /// The longest path that is shown in full.
    static let displayLimit = 512

    /// Whether `display` shows the whole path. A request that needs a
    /// person's approval is refused when it does not: the part that
    /// matters could be the part that was cut.
    static func isShownInFull(_ path: String) -> Bool {
        withoutQuery(path).count <= displayLimit
    }

    /// The path as it is shown to a person: without the query string,
    /// which may carry data that does not belong in a prompt or a log, and
    /// with everything but printable ASCII percent-encoded, so no invisible
    /// or direction-changing character can make it read as another path.
    static func display(_ path: String, limit: Int = displayLimit) -> String {
        let bytes = withoutQuery(path)
        if bytes.isEmpty { return "/" }
        var text = ""
        for byte in bytes.prefix(limit) {
            if byte > 0x20, byte < 0x7f {
                text.unicodeScalars.append(Unicode.Scalar(byte))
            } else {
                text += "%" + String(byte, radix: 16, uppercase: true).leftPadded(to: 2)
            }
        }
        if bytes.count > limit { text += "… (\(bytes.count - limit) more bytes)" }
        return text
    }
}

private extension String {
    func leftPadded(to length: Int) -> String {
        count >= length ? self : String(repeating: "0", count: length - count) + self
    }
}
