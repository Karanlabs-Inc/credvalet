import XCTest
import CredValetCore
@testable import CredValetApp

/// What stands in front of a record in a list: the logo of its service,
/// the letter of its service, or the picture of its kind.
@MainActor
final class RecordEmblemTests: XCTestCase {
    private func record(_ path: String, kind: RecordKind = .apiKey, service: String? = nil) throws -> RecordInfo {
        RecordInfo(Record(ref: try Ref(path), kind: kind, service: service))
    }

    func testAServiceIsShownByItsLogo() throws {
        XCTAssertEqual(RecordEmblem.of(try record("myapp/stripe", service: "stripe")), .logo(.stripe))
        XCTAssertEqual(RecordEmblem.of(try record("shop/github", kind: .token, service: "github")), .logo(.github))
        // Two entries of the catalogue that are one company.
        XCTAssertEqual(
            RecordEmblem.of(try record("app/admin", kind: .token, service: "supabase-management")), .logo(.supabase))
        // However a person wrote it.
        XCTAssertEqual(RecordEmblem.of(try record("ml/models", service: "Hugging Face")), .logo(.huggingface))
        XCTAssertEqual(RecordEmblem.of(try record("blog/ai", service: "  OpenAI ")), .logo(.openai))
        // A place the catalogue has no entry for has a logo all the same.
        XCTAssertEqual(RecordEmblem.of(try record("infra/deploy", service: "aws")), .logo(.aws))
    }

    func testAServiceWithoutALogoIsShownByItsFirstLetter() throws {
        XCTAssertEqual(RecordEmblem.of(try record("search/index", service: "pinecone")), .monogram("P", tone: 4))
        XCTAssertEqual(
            RecordEmblem.of(try record("ops/billing", service: "acme-internal")), .monogram("A", tone: 3))
        XCTAssertEqual(RecordEmblem.of(try record("ops/pager", service: "  9lives ")), RecordEmblem.of(
            try record("other/pager", service: "9lives")), "the space around a name is not part of it")
        guard case .monogram(let letter, _) = RecordEmblem.of(try record("ops/pager", service: "9lives")) else {
            return XCTFail("a name that starts with a digit is shown by the digit")
        }
        XCTAssertEqual(letter, "9")
    }

    func testARecordThatNamesNoServiceIsShownByTheOneItsNameSays() throws {
        XCTAssertEqual(RecordEmblem.of(try record("infra/aws")), .logo(.aws))
        XCTAssertEqual(RecordEmblem.of(try record("keys/hetzner", kind: .sshKey)), .logo(.hetzner))
        XCTAssertEqual(RecordEmblem.of(try record("myapp/stripe", service: "  ")), .logo(.stripe))
        // The last part that says one, as the catalogue reads a name.
        XCTAssertEqual(RecordEmblem.of(try record("github/vercel/deploy-hook")), .logo(.vercel))
        // A part is a service or it is not: `stripes` is not Stripe.
        XCTAssertEqual(RecordEmblem.of(try record("myapp/stripes")), .kind)
    }

    func testTheServiceARecordNamesIsNotOverruledByItsName() throws {
        XCTAssertEqual(RecordEmblem.of(try record("infra/aws", service: "acme")), .monogram("A", tone: 7))
        XCTAssertEqual(RecordEmblem.of(try record("infra/aws", service: "github")), .logo(.github))
    }

    func testARecordWithoutAServiceIsShownByItsKind() throws {
        XCTAssertEqual(RecordEmblem.of(try record("internal/metrics")), .kind)
        XCTAssertEqual(RecordEmblem.of(try record("ops/web1", kind: .server)), .kind)
        XCTAssertEqual(RecordEmblem.of(try record("a/b", service: "")), .kind)
        XCTAssertEqual(RecordEmblem.of(try record("a/b", service: "   ")), .kind)
        XCTAssertEqual(RecordEmblem.of(try record("a/b", service: "--")), .kind, "there is no letter to show")
    }

    func testAServiceByItselfHasALogoOrALetter() {
        XCTAssertEqual(RecordEmblem.of(service: "stripe"), .logo(.stripe))
        XCTAssertEqual(RecordEmblem.of(service: "polar"), .monogram("P", tone: 7))
        XCTAssertNil(RecordEmblem.of(service: ""))
        XCTAssertNil(RecordEmblem.of(service: "--"))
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
