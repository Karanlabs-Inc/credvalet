import XCTest
import CredValetCore
@testable import CredValetApp

/// What stands in front of a record in a list: the letter of its service,
/// or the picture of its kind.
@MainActor
final class RecordEmblemTests: XCTestCase {
    private func record(_ path: String, kind: RecordKind = .apiKey, service: String? = nil) throws -> RecordInfo {
        RecordInfo(Record(ref: try Ref(path), kind: kind, service: service))
    }

    func testAServiceIsShownByItsFirstLetter() throws {
        XCTAssertEqual(RecordEmblem.of(try record("myapp/stripe", service: "stripe")), .monogram("S", tone: 4))
        XCTAssertEqual(RecordEmblem.of(try record("shop/github", kind: .token, service: "github")), .monogram("G", tone: 2))
        // The name in the catalogue, not the identifier: OpenAI, not openai.
        XCTAssertEqual(RecordEmblem.of(try record("blog/openai", service: "openai")), .monogram("O", tone: 3))
    }

    func testAServiceTheCatalogueDoesNotKnowIsShownByItsOwnName() throws {
        XCTAssertEqual(
            RecordEmblem.of(try record("ops/billing", service: "acme-internal")), .monogram("A", tone: 3))
        XCTAssertEqual(RecordEmblem.of(try record("ops/pager", service: "  9lives ")), RecordEmblem.of(
            try record("other/pager", service: "9lives")), "the space around a name is not part of it")
        guard case .monogram(let letter, _) = RecordEmblem.of(try record("ops/pager", service: "9lives")) else {
            return XCTFail("a name that starts with a digit is shown by the digit")
        }
        XCTAssertEqual(letter, "9")
    }

    func testARecordWithoutAServiceIsShownByItsKind() throws {
        XCTAssertEqual(RecordEmblem.of(try record("internal/metrics")), .kind)
        XCTAssertEqual(RecordEmblem.of(try record("ops/web1", kind: .server)), .kind)
        XCTAssertEqual(RecordEmblem.of(try record("a/b", service: "")), .kind)
        XCTAssertEqual(RecordEmblem.of(try record("a/b", service: "   ")), .kind)
        XCTAssertEqual(RecordEmblem.of(try record("a/b", service: "--")), .kind, "there is no letter to show")
    }

    func testAServiceKeepsItsColour() {
        XCTAssertEqual(RecordEmblem.tone(of: "stripe"), 4)
        XCTAssertEqual(RecordEmblem.tone(of: "Stripe"), 4, "however it is written")
        XCTAssertEqual(RecordEmblem.tone(of: "anthropic"), 3)
        for service in ["", "a", "stripe", "some-service-with-a-long-name", "şifre"] {
            XCTAssertTrue((0..<RecordEmblem.tones).contains(RecordEmblem.tone(of: service)), service)
        }
        XCTAssertEqual(Theme.monogramTones.count, RecordEmblem.tones, "a colour for every number")
    }
}
