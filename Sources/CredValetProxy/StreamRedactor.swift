import Foundation
import NIOCore

/// Replaces byte strings in a stream with a marker, wherever the stream
/// happens to be cut into chunks.
///
/// The result is the same as replacing in the whole stream at once, taking
/// the leftmost match and, among needles that start at the same place, the
/// longest.
///
/// How much of a piece is passed on at once does not depend on what the
/// needles are. The end of every piece is held back until more arrives or
/// the stream ends, by an amount that is the same whatever the bytes say,
/// and a line feed lets everything before it through. Holding back only
/// what agrees with the beginning of a needle would pass more through
/// sooner, and would tell whoever chooses the bytes and watches where the
/// output is cut whether their guess at the next byte of a needle was
/// right: one request a guess, the whole value in a few hundred.
struct StreamRedactor {
    /// What a redacted value is replaced with.
    static let marker = "[REDACTED]"

    private let needles: [[UInt8]]
    private let marker: [UInt8]
    private let longest: Int
    /// How many bytes at the end of a piece wait for the next one. At least
    /// one less than the longest needle, and rounded up so that the cut
    /// does not give that length away either.
    private let holdBack: Int
    /// Some needle has a line feed in it, so a line feed in the stream is
    /// no place where a match cannot be under way.
    private let hasNeedleWithLineFeed: Bool
    /// Some needle is not UTF-8.
    private let hasNeedleThatIsNotText: Bool
    /// The end of the input so far that may be the beginning of a needle.
    private var carry: [UInt8] = []

    /// The held-back end of a piece is a multiple of this.
    static let holdBackStep = 256

    /// Returns nil when there is nothing to look for.
    init?(needles: [Data], marker: String = StreamRedactor.marker) {
        var unique: [[UInt8]] = []
        for needle in needles where !needle.isEmpty {
            let bytes = [UInt8](needle)
            if !unique.contains(bytes) { unique.append(bytes) }
        }
        guard let longest = unique.map(\.count).max() else { return nil }
        self.needles = unique
        self.marker = Array(marker.utf8)
        self.longest = longest
        self.holdBack = ((longest - 1) / Self.holdBackStep + 1) * Self.holdBackStep
        self.hasNeedleWithLineFeed = unique.contains { $0.contains(UInt8(ascii: "\n")) }
        // Decoding repairs what is not UTF-8, so only text comes back as
        // the bytes that went in.
        self.hasNeedleThatIsNotText = unique.contains { !String(decoding: $0, as: UTF8.self).utf8.elementsEqual($0) }
    }

    /// Takes the next piece of the stream and returns what may be passed on.
    mutating func process(_ input: ByteBuffer, allocator: ByteBufferAllocator) -> ByteBuffer {
        var output = allocator.buffer(capacity: self.carry.count + input.readableBytes)
        if self.carry.isEmpty {
            input.withUnsafeReadableBytes { bytes in
                let consumed = self.scan(bytes, final: false, into: &output)
                self.carry = Array(bytes[consumed...])
            }
        } else {
            var work = self.carry
            input.withUnsafeReadableBytes { work.append(contentsOf: $0) }
            work.withUnsafeBytes { bytes in
                let consumed = self.scan(bytes, final: false, into: &output)
                self.carry = Array(bytes[consumed...])
            }
        }
        return output
    }

    /// Ends the stream and returns what was still held back.
    mutating func finish(allocator: ByteBufferAllocator) -> ByteBuffer {
        var output = allocator.buffer(capacity: self.carry.count)
        self.carry.withUnsafeBytes { _ = self.scan($0, final: true, into: &output) }
        self.carry = []
        return output
    }

    /// Replaces in a complete string, for header values.
    ///
    /// A header value arrives here as text: the HTTP parser has put U+FFFD
    /// in the place of whatever was not UTF-8 in it. A needle that is itself
    /// not UTF-8 can no longer be found in a value that went through that,
    /// so such a value is replaced as a whole. A value without U+FFFD is
    /// byte for byte what was sent, and is searched like a body.
    func redact(_ text: String) -> String {
        if self.hasNeedleThatIsNotText, text.unicodeScalars.contains("\u{FFFD}") {
            return String(decoding: self.marker, as: UTF8.self)
        }
        var output = ByteBufferAllocator().buffer(capacity: text.utf8.count)
        var copy = text
        copy.withUTF8 { _ = self.scan(UnsafeRawBufferPointer($0), final: true, into: &output) }
        return String(buffer: output)
    }

    /// Whether a complete string contains any of the needles.
    func matches(_ text: String) -> Bool {
        var copy = text
        return copy.withUTF8 { bytes in
            self.needles.contains { Self.find($0, in: UnsafeRawBufferPointer(bytes), from: 0) != nil }
        }
    }

    /// Copies `bytes` to `output` with matches replaced and returns how many
    /// bytes were dealt with. Unless `final`, the rest may hold the
    /// beginning of a needle and has to be offered again with more input.
    private func scan(_ bytes: UnsafeRawBufferPointer, final: Bool, into output: inout ByteBuffer) -> Int {
        let count = bytes.count
        guard count > 0, let base = bytes.baseAddress else { return 0 }

        // Before `limit`, whether a needle starts at a position is settled
        // by the bytes at hand. That is so for everything but the end of
        // the piece, where a needle may have begun that the next piece
        // completes, and for everything up to a line feed, which no needle
        // has in it. Neither depends on what the needles say.
        var limit = count
        if !final {
            limit = max(0, count - self.holdBack)
            if !self.hasNeedleWithLineFeed {
                var position = count
                while position > limit {
                    if bytes[position - 1] == UInt8(ascii: "\n") {
                        limit = position
                        break
                    }
                    position -= 1
                }
            }
        }

        var cursor = 0
        // Per needle, its first match at or after the cursor: -1 if not yet
        // searched, `Int.max` if there is none.
        var nextMatch = [Int](repeating: -1, count: self.needles.count)

        while true {
            var matchPosition = Int.max
            var matchLength = 0
            for (index, needle) in self.needles.enumerated() {
                if nextMatch[index] < cursor {
                    nextMatch[index] = Self.find(needle, in: bytes, from: cursor) ?? Int.max
                }
                let position = nextMatch[index]
                guard position != Int.max else { continue }
                if position < matchPosition || (position == matchPosition && needle.count > matchLength) {
                    matchPosition = position
                    matchLength = needle.count
                }
            }

            // A match that starts at or after the limit is not decided
            // yet: more input may reveal a longer one at the same place.
            guard matchPosition < limit else {
                let end = max(cursor, limit)
                output.writeBytes(UnsafeRawBufferPointer(rebasing: bytes[cursor..<end]))
                return end
            }
            output.writeBytes(UnsafeRawBufferPointer(rebasing: bytes[cursor..<matchPosition]))
            output.writeBytes(self.marker)
            cursor = matchPosition + matchLength
        }
    }

    private static func find(_ needle: [UInt8], in bytes: UnsafeRawBufferPointer, from start: Int) -> Int? {
        guard let base = bytes.baseAddress, start <= bytes.count, bytes.count - start >= needle.count else {
            return nil
        }
        return needle.withUnsafeBytes { needleBytes -> Int? in
            guard let found = memmem(base + start, bytes.count - start, needleBytes.baseAddress, needleBytes.count)
            else { return nil }
            return base.distance(to: UnsafeRawPointer(found))
        }
    }
}
