import Foundation
import NIOCore

/// Replaces byte strings in a stream with a marker, wherever the stream
/// happens to be cut into chunks.
///
/// The result is the same as replacing in the whole stream at once, taking
/// the leftmost match and, among needles that start at the same place, the
/// longest. Bytes are held back only while they could still turn out to be
/// the beginning of a needle, so a stream that does not end on such a prefix
/// passes through without delay.
struct StreamRedactor {
    /// What a redacted value is replaced with.
    static let marker = "[REDACTED]"

    private let needles: [[UInt8]]
    private let marker: [UInt8]
    private let longest: Int
    /// Some needle is not UTF-8.
    private let hasNeedleThatIsNotText: Bool
    /// The end of the input so far that may be the beginning of a needle.
    private var carry: [UInt8] = []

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
    /// bytes were dealt with. Unless `final`, the rest is a possible
    /// beginning of a needle and has to be offered again with more input.
    private func scan(_ bytes: UnsafeRawBufferPointer, final: Bool, into output: inout ByteBuffer) -> Int {
        let count = bytes.count
        guard count > 0, let base = bytes.baseAddress else { return 0 }

        // Positions from which the input runs out while still agreeing with a
        // needle. A match can start there once more input arrives.
        var openPositions: [Int] = []
        if !final {
            for position in max(0, count - (self.longest - 1))..<count {
                let remaining = count - position
                let open = self.needles.contains { needle in
                    needle.count > remaining && needle.withUnsafeBytes { memcmp(base + position, $0.baseAddress, remaining) == 0 }
                }
                if open { openPositions.append(position) }
            }
        }

        var cursor = 0
        var openIndex = 0
        // Per needle, its first match at or after the cursor: -1 if not yet
        // searched, `Int.max` if there is none.
        var nextMatch = [Int](repeating: -1, count: self.needles.count)

        while true {
            while openIndex < openPositions.count, openPositions[openIndex] < cursor { openIndex += 1 }
            let open = openIndex < openPositions.count ? openPositions[openIndex] : count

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

            // A match that starts at or after an open position cannot be
            // decided yet: more input may reveal an earlier or a longer one.
            guard matchPosition < open else {
                output.writeBytes(UnsafeRawBufferPointer(rebasing: bytes[cursor..<open]))
                return open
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
