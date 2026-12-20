import Foundation
import NIOCore

/// Replaces byte strings in a stream with a marker, wherever the stream
/// happens to be cut into chunks.
///
/// The result is the same as replacing in the whole stream at once. Every
/// place where a needle is found is taken out, and places that overlap
/// are taken out as one: where one needle begins inside another and ends
/// after it, the end of the second is not passed on either.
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
    /// For each needle, the places it had in the list this was made from.
    /// The same bytes given twice are looked for once, and stand for both.
    private let places: [[Int]]
    /// The needles that have been found in the stream at some point.
    private var wasFound: [Bool]
    /// Those of them `takeFound` has not handed out yet.
    private var unreported: [Int] = []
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
    /// How many bytes at the start of `carry` are part of a value that has
    /// been replaced already. They are kept only so that a needle which
    /// begins inside them is found, and are not passed on.
    private var covered = 0

    /// The held-back end of a piece is a multiple of this.
    static let holdBackStep = 256

    /// Returns nil when there is nothing to look for.
    init?(needles: [Data], marker: String = StreamRedactor.marker) {
        var unique: [[UInt8]] = []
        var places: [[Int]] = []
        for (place, needle) in needles.enumerated() where !needle.isEmpty {
            let bytes = [UInt8](needle)
            if let index = unique.firstIndex(of: bytes) {
                places[index].append(place)
            } else {
                unique.append(bytes)
                places.append([place])
            }
        }
        guard let longest = unique.map(\.count).max() else { return nil }
        self.needles = unique
        self.places = places
        self.wasFound = [Bool](repeating: false, count: unique.count)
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
        var found: [Int] = []
        if self.carry.isEmpty {
            input.withUnsafeReadableBytes { bytes in
                let done = self.scan(bytes, covered: 0, final: false, into: &output, found: &found)
                self.carry = Array(bytes[done.consumed...])
                self.covered = done.covered
            }
        } else {
            var work = self.carry
            input.withUnsafeReadableBytes { work.append(contentsOf: $0) }
            work.withUnsafeBytes { bytes in
                let done = self.scan(bytes, covered: self.covered, final: false, into: &output, found: &found)
                self.carry = Array(bytes[done.consumed...])
                self.covered = done.covered
            }
        }
        self.note(found)
        return output
    }

    /// Ends the stream and returns what was still held back.
    mutating func finish(allocator: ByteBufferAllocator) -> ByteBuffer {
        var output = allocator.buffer(capacity: self.carry.count)
        var found: [Int] = []
        self.carry.withUnsafeBytes { _ = self.scan($0, covered: self.covered, final: true, into: &output, found: &found) }
        self.carry = []
        self.covered = 0
        self.note(found)
        return output
    }

    // MARK: What was found

    // Taking a value out says nothing to whoever has to know that it was
    // there. A service that sends a secret back is worth noticing: it
    // tells whoever chose what else it sent whether a guess was right.

    /// The needles that were found and replaced since this was last asked,
    /// as their places in the list given to `init`, in rising order.
    ///
    /// Each is named once, the first time it is found, however often it
    /// comes after that. A needle counts as found when its replacement is
    /// in what `process`, `finish` or the header functions that note
    /// returned: one that may still be beginning in the held-back end of a
    /// piece is not found yet. A header value that was replaced as a whole
    /// because it could not be read names no needle. Nobody knows that
    /// one was in it.
    mutating func takeFound() -> [Int] {
        guard !self.unreported.isEmpty else { return [] }
        defer { self.unreported = [] }
        return self.unreported.flatMap { self.places[$0] }.sorted()
    }

    private mutating func note(_ found: [Int]) {
        for index in found where !self.wasFound[index] {
            self.wasFound[index] = true
            self.unreported.append(index)
        }
    }

    /// `redact`, and what was found is kept for `takeFound`.
    mutating func redactAndNote(_ text: String) -> String {
        var found: [Int] = []
        let result = self.redact(text, found: &found)
        self.note(found)
        return result
    }

    /// `matches`, and what was found is kept for `takeFound`.
    mutating func matchesAndNote(_ text: String) -> Bool {
        let found = self.needlesFound(in: text)
        self.note(found)
        return !found.isEmpty
    }

    /// Replaces in a complete string, for header values.
    ///
    /// A header value arrives here as text: the HTTP parser has put U+FFFD
    /// in the place of whatever was not UTF-8 in it. A needle that is itself
    /// not UTF-8 can no longer be found in a value that went through that,
    /// so such a value is replaced as a whole. A value without U+FFFD is
    /// byte for byte what was sent, and is searched like a body.
    func redact(_ text: String) -> String {
        var found: [Int] = []
        return self.redact(text, found: &found)
    }

    private func redact(_ text: String, found: inout [Int]) -> String {
        if self.hasNeedleThatIsNotText, text.unicodeScalars.contains("\u{FFFD}") {
            return String(decoding: self.marker, as: UTF8.self)
        }
        var output = ByteBufferAllocator().buffer(capacity: text.utf8.count)
        var copy = text
        copy.withUTF8 { _ = self.scan(UnsafeRawBufferPointer($0), covered: 0, final: true, into: &output, found: &found) }
        return String(buffer: output)
    }

    /// Whether a complete string contains any of the needles.
    func matches(_ text: String) -> Bool {
        !self.needlesFound(in: text).isEmpty
    }

    /// The needles a complete string contains.
    private func needlesFound(in text: String) -> [Int] {
        var copy = text
        return copy.withUTF8 { bytes in
            self.needles.indices.filter { Self.find(self.needles[$0], in: UnsafeRawBufferPointer(bytes), from: 0) != nil }
        }
    }

    /// Copies `bytes` to `output` with matches replaced and returns how many
    /// bytes were dealt with. Unless `final`, the rest may hold the
    /// beginning of a needle and has to be offered again with more input.
    ///
    /// - Parameter covered: how many bytes at the start are part of a value
    ///   that was replaced before. Nothing is written for them.
    /// - Parameter found: the needles that were found and replaced are
    ///   added to this, each once.
    /// - Returns: the bytes dealt with, and how many of the bytes after
    ///   them are part of a value that has been replaced here.
    private func scan(
        _ bytes: UnsafeRawBufferPointer, covered: Int, final: Bool, into output: inout ByteBuffer, found: inout [Int]
    ) -> (consumed: Int, covered: Int) {
        let count = bytes.count
        guard count > 0 else { return (0, 0) }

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

        // Bytes before `replacedEnd` belong to a value that was found, and
        // the marker for it has been written. Bytes before `written` have
        // been written or left out.
        var replacedEnd = min(covered, count)
        var written = replacedEnd
        // Every match is looked at, also one that starts inside another.
        // Stepping past a match as a whole would pass on the end of a
        // second value that begins inside the first.
        var searchFrom = 0
        // Per needle, its first match at or after `searchFrom`: -1 if not
        // yet searched, `Int.max` if there is none.
        var nextMatch = [Int](repeating: -1, count: self.needles.count)

        while true {
            var matchPosition = Int.max
            var matchLength = 0
            for (index, needle) in self.needles.enumerated() {
                if nextMatch[index] < searchFrom {
                    nextMatch[index] = Self.find(needle, in: bytes, from: searchFrom) ?? Int.max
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
            guard matchPosition < limit else { break }
            // Every needle that stands here, not only the longest: each
            // of them was in the stream.
            for index in self.needles.indices where nextMatch[index] == matchPosition && !found.contains(index) {
                found.append(index)
            }
            if matchPosition >= replacedEnd {
                output.writeBytes(UnsafeRawBufferPointer(rebasing: bytes[written..<matchPosition]))
                output.writeBytes(self.marker)
            }
            replacedEnd = max(replacedEnd, matchPosition + matchLength)
            written = replacedEnd
            searchFrom = matchPosition + 1
        }
        if written < limit {
            output.writeBytes(UnsafeRawBufferPointer(rebasing: bytes[written..<limit]))
        }
        // What is kept starts at the limit, wherever the last match ended:
        // a needle may begin inside that match and end in the next piece.
        return (limit, max(0, replacedEnd - limit))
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
