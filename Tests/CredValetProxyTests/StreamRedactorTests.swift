import Foundation
import NIOCore
import XCTest

@testable import CredValetProxy

final class StreamRedactorTests: XCTestCase {
    private let allocator = ByteBufferAllocator()

    /// Feeds `pieces` one by one and returns what comes out of each, plus
    /// what the end of the stream releases.
    private func run(_ needles: [String], _ pieces: [String], marker: String = "[X]") throws -> [String] {
        var redactor = try XCTUnwrap(StreamRedactor(needles: needles.map { Data($0.utf8) }, marker: marker))
        var outputs = pieces.map { piece -> String in
            var buffer = self.allocator.buffer(capacity: piece.utf8.count)
            buffer.writeString(piece)
            return String(buffer: redactor.process(buffer, allocator: self.allocator))
        }
        outputs.append(String(buffer: redactor.finish(allocator: self.allocator)))
        return outputs
    }

    func testNothingToLookForMeansNoRedactor() {
        XCTAssertNil(StreamRedactor(needles: []))
        XCTAssertNil(StreamRedactor(needles: [Data()]))
    }

    func testMatchesInsideOnePiece() throws {
        XCTAssertEqual(try self.run(["secret"], ["a secret and a secret"]).joined(), "a [X] and a [X]")
        XCTAssertEqual(try self.run(["secret"], ["secretsecret"]).joined(), "[X][X]")
        XCTAssertEqual(try self.run(["secret"], ["nothing here"]).joined(), "nothing here")
    }

    func testMatchAcrossPieces() throws {
        XCTAssertEqual(try self.run(["secret"], ["a sec", "ret b"]).joined(), "a [X] b")
        XCTAssertEqual(try self.run(["secret"], ["s", "e", "c", "r", "e", "t", "!"]).joined(), "[X]!")
    }

    /// The end of a piece waits, whatever is in it. A line feed, which no
    /// needle here has in it, lets everything before it through at once.
    func testTheEndOfAPieceWaitsAndALineFeedReleases() throws {
        XCTAssertEqual(try self.run(["secret"], ["data: one\n\nse"]), ["data: one\n\n", "se"])
        XCTAssertEqual(try self.run(["secret"], ["data: one\n\nxy"]), ["data: one\n\n", "xy"])
        // Events of a stream pass as they come.
        XCTAssertEqual(try self.run(["secret"], ["data: one\n\n", "data: two\n\n"]), ["data: one\n\n", "data: two\n\n", ""])
        // Without a line feed nothing of a short piece goes out before the
        // next one or the end.
        XCTAssertEqual(try self.run(["secret"], ["plain"]), ["", "plain"])
        XCTAssertEqual(try self.run(["secret"], ["plain", " text"]), ["", "", "plain text"])
        // A long piece goes out but for its end.
        let long = String(repeating: "a", count: 1000)
        let outputs = try self.run(["secret"], [long])
        XCTAssertEqual(outputs.map(\.count), [1000 - StreamRedactor.holdBackStep, StreamRedactor.holdBackStep])
        // A needle with a line feed in it: a line feed is then no place
        // where no match can be under way.
        XCTAssertEqual(try self.run(["sec\nret"], ["a sec\n", "ret b"]), ["", "", "a [X] b"])
    }

    /// Where the output is cut says nothing about the needles.
    ///
    /// Holding back only a piece's end that agrees with the beginning of a
    /// needle would tell whoever chooses the bytes whether a guess at the
    /// next byte was right.
    func testWhereTheOutputIsCutDoesNotDependOnTheNeedles() throws {
        let inputs: [[String]] = [
            ["!s"], ["!se"], ["!sec"], ["!x"], ["!secre"], ["line\n!se"], ["line\n!xx"],
            [String(repeating: "p", count: 700) + "secre"], [String(repeating: "p", count: 700) + "zzzzz"],
            ["a", "s", "e", "c"], ["a", "q", "q", "q"],
        ]
        for pieces in inputs {
            let right = try self.run(["secret"], pieces).map(\.utf8.count)
            let wrong = try self.run(["zyxwvu"], pieces).map(\.utf8.count)
            XCTAssertEqual(right, wrong, "\(pieces)")
        }
        // Nor does it give away how long a needle is.
        let piece = [String(repeating: "p", count: 900)]
        XCTAssertEqual(
            try self.run(["secret"], piece).map(\.count),
            try self.run([String(repeating: "k", count: 200)], piece).map(\.count))
    }

    func testFalseStartIsReleased() throws {
        XCTAssertEqual(try self.run(["secret"], ["a sec", "ond b"]).joined(), "a second b")
        XCTAssertEqual(try self.run(["secret"], ["sesecret"]).joined(), "se[X]")
        XCTAssertEqual(try self.run(["aab"], ["aa", "ab"]).joined(), "a[X]")
    }

    func testLongestNeedleWinsAtTheSamePosition() throws {
        XCTAssertEqual(try self.run(["abc", "abcdef"], ["xxabcdefyy"]).joined(), "xx[X]yy")
        // Decided only once the longer one is ruled in or out.
        XCTAssertEqual(try self.run(["abc", "abcdef"], ["xxabc", "defyy"]).joined(), "xx[X]yy")
        XCTAssertEqual(try self.run(["abc", "abcdef"], ["xxabc", "dzz"]).joined(), "xx[X]dzz")
        XCTAssertEqual(try self.run(["abc", "abcdef"], ["xxabc"]).joined(), "xx[X]")
        // Also when a line feed follows the shorter one.
        XCTAssertEqual(try self.run(["abc", "abcdef"], ["xxabc\n", "def"]), ["xx[X]\n", "", "def"])
    }

    func testLeftmostMatchWinsWhenNeedlesOverlap() throws {
        XCTAssertEqual(try self.run(["bc", "abcdef"], ["xabc", "def"]).joined(), "x[X]")
        XCTAssertEqual(try self.run(["bc", "abcdef"], ["xabc", "zzz"]).joined(), "xa[X]zzz")
        XCTAssertEqual(try self.run(["xab", "abcd"], ["xab", "cd"]).joined(), "[X]cd")
    }

    func testChunkingNeverChangesTheResult() throws {
        let needles = ["sk-live-0123456789", "0123", "89ab", "tokentoken"]
        var generator = SplitMix(seed: 42)
        let alphabet = Array("sk-live0123456789abtoken ")
        for _ in 0..<300 {
            let text = String((0..<Int.random(in: 0..<200, using: &generator)).map { _ in
                alphabet[Int.random(in: 0..<alphabet.count, using: &generator)]
            }) + (Bool.random(using: &generator) ? "sk-live-0123456789" : "")
            let whole = try self.run(needles, [text]).joined()
            XCTAssertEqual(whole, Self.reference(needles, text), "text: \(text)")

            var pieces: [String] = []
            var rest = Substring(text)
            while !rest.isEmpty {
                let length = Int.random(in: 1...max(1, min(rest.count, 40)), using: &generator)
                pieces.append(String(rest.prefix(length)))
                rest = rest.dropFirst(length)
            }
            XCTAssertEqual(try self.run(needles, pieces).joined(), whole, "pieces: \(pieces)")
            XCTAssertFalse(whole.contains("sk-live-0123456789"))
        }
    }

    /// Leftmost match first and, at one position, the longest needle: the
    /// plain way to say what the redactor has to produce.
    private static func reference(_ needles: [String], _ text: String, marker: String = "[X]") -> String {
        let bytes = Array(text.utf8)
        let patterns = needles.map { Array($0.utf8) }.sorted { $0.count > $1.count }
        var output: [UInt8] = []
        var position = 0
        while position < bytes.count {
            if let match = patterns.first(where: { bytes[position...].starts(with: $0) }) {
                output.append(contentsOf: marker.utf8)
                position += match.count
            } else {
                output.append(bytes[position])
                position += 1
            }
        }
        return String(decoding: output, as: UTF8.self)
    }

    func testBinaryData() throws {
        var redactor = try XCTUnwrap(StreamRedactor(needles: [Data([0x00, 0xFF, 0x00])], marker: "?"))
        var buffer = self.allocator.buffer(capacity: 8)
        buffer.writeBytes([0x01, 0x00, 0xFF, 0x00, 0x02, 0x00, 0xFF])
        var output = redactor.process(buffer, allocator: self.allocator)
        var rest = redactor.finish(allocator: self.allocator)
        output.writeBuffer(&rest)
        XCTAssertEqual(output.readBytes(length: output.readableBytes), [0x01, 0x3F, 0x02, 0x00, 0xFF])
    }

    func testCompleteStrings() throws {
        let redactor = try XCTUnwrap(StreamRedactor(needles: [Data("secret".utf8)], marker: "[X]"))
        XCTAssertEqual(redactor.redact("Bearer secret"), "Bearer [X]")
        XCTAssertEqual(redactor.redact("sec"), "sec")
        XCTAssertTrue(redactor.matches("x-secret-header"))
        XCTAssertFalse(redactor.matches("x-secre"))
    }

    func testAStringThatLostBytesIsReplacedAsAWholeWhenANeedleIsNotText() throws {
        let redactor = try XCTUnwrap(
            StreamRedactor(needles: [Data([0x41, 0xFF, 0x42]), Data("text".utf8)], marker: "[X]")
        )
        // What `A`, 0xFF, `B` has become by the time a header value is a
        // string: the needle is not in it any more.
        XCTAssertEqual(redactor.redact("x A\u{FFFD}B y"), "[X]")
        XCTAssertEqual(redactor.redact("\u{FFFD}"), "[X]")
        // Nothing was replaced in these, so they are the bytes that were
        // sent and can be searched.
        XCTAssertEqual(redactor.redact("x AB y"), "x AB y")
        XCTAssertEqual(redactor.redact("a text b"), "a [X] b")
        XCTAssertEqual(redactor.redact(""), "")

        // A needle that is half a character is still found in the bytes of
        // a whole one.
        let half = try XCTUnwrap(StreamRedactor(needles: [Data([0xC3])], marker: "[X]"))
        XCTAssertEqual(Array(half.redact("caf\u{00E9}").utf8), Array("caf[X]\u{FFFD}".utf8))

        // With only text to look for, a string that lost bytes is searched
        // like any other: text survives the loss.
        let textOnly = try XCTUnwrap(
            StreamRedactor(needles: [Data("text".utf8), Data("caf\u{00E9}".utf8), Data("\u{FFFD}!".utf8)], marker: "[X]")
        )
        XCTAssertEqual(textOnly.redact("A\u{FFFD}B text"), "A\u{FFFD}B [X]")
        XCTAssertEqual(textOnly.redact("un caf\u{00E9}"), "un [X]")
        XCTAssertEqual(textOnly.redact("\u{FFFD}!"), "[X]")
    }
}

/// A small deterministic generator, so that a failure can be reproduced.
struct SplitMix: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        self.state = seed
    }

    mutating func next() -> UInt64 {
        self.state &+= 0x9E37_79B9_7F4A_7C15
        var value = self.state
        value = (value ^ (value >> 30)) &* 0xBF58_476D_1CE4_E5B9
        value = (value ^ (value >> 27)) &* 0x94D0_49BB_1331_11EB
        return value ^ (value >> 31)
    }
}
