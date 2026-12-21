import Foundation
import XCTest
import CredValetCore
@testable import CredValetUpdate

final class ReleaseVersionTests: XCTestCase {
    func testAVersionIsThreeNumbers() {
        XCTAssertEqual(ReleaseVersion("0.2.0"), ReleaseVersion(0, 2, 0))
        XCTAssertEqual(ReleaseVersion("v1.20.300"), ReleaseVersion(1, 20, 300))
        XCTAssertEqual(ReleaseVersion("1.2.3")?.description, "1.2.3")
    }

    /// The text ends up in a sentence shown to a person and in an address
    /// that is downloaded from.
    func testAnythingElseIsNoVersion() {
        for text in [
            "", "1", "1.2", "1.2.3.4", "1.2.x", "1.2.3-beta", "1.2.3 ", " 1.2.3", "V1.2.3", "vv1.2.3", "1..3",
            "-1.2.3", "+1.2.3", "1.2.3/../x", "1.2.3\n", "٠.٢.٣", "1234567.0.0", "1.2.3\u{0}",
        ] {
            XCTAssertNil(ReleaseVersion(text), "'\(text)' was read as a version")
        }
    }

    func testVersionsAreComparedAsNumbers() {
        XCTAssertLessThan(ReleaseVersion(0, 2, 0), ReleaseVersion(0, 10, 0))
        XCTAssertLessThan(ReleaseVersion(0, 9, 9), ReleaseVersion(1, 0, 0))
        XCTAssertLessThan(ReleaseVersion(1, 0, 0), ReleaseVersion(1, 0, 1))
        XCTAssertFalse(ReleaseVersion(1, 0, 0) < ReleaseVersion(1, 0, 0))
    }

    func testTheVersionOfTheBrandIsOne() {
        XCTAssertEqual(ReleaseVersion(Brand.version), ReleaseVersion.current)
        XCTAssertNotNil(ReleaseVersion(Brand.version), "Brand.version has to be three numbers: updates compare it")
    }
}

final class ReleaseSourceTests: XCTestCase {
    private let source = ReleaseSource(repository: "Example-Org/thing")

    func testTheAddressesAreTheOnesTheInstallerUses() {
        XCTAssertEqual(source.latest.absoluteString, "https://github.com/Example-Org/thing/releases/latest")
        XCTAssertEqual(
            source.files(for: ReleaseVersion(1, 2, 3)).absoluteString,
            "https://github.com/Example-Org/thing/releases/download/v1.2.3")
        XCTAssertEqual(
            source.page(for: ReleaseVersion(1, 2, 3)).absoluteString,
            "https://github.com/Example-Org/thing/releases/tag/v1.2.3")
        XCTAssertEqual(ReleaseSource.standard.repository, Brand.repository)
    }

    func testTheVersionIsReadOutOfTheAddressOfTheRelease() throws {
        let page = try XCTUnwrap(URL(string: "https://github.com/Example-Org/thing/releases/tag/v0.3.0"))
        XCTAssertEqual(source.version(at: page), ReleaseVersion(0, 3, 0))
        // GitHub does not go by upper and lower case in these names.
        let lower = try XCTUnwrap(URL(string: "https://github.com/example-org/Thing/releases/tag/v0.3.0"))
        XCTAssertEqual(source.version(at: lower), ReleaseVersion(0, 3, 0))
    }

    func testAnAddressThatIsNotAReleaseOfThisRepositoryNamesNone() throws {
        for address in [
            // No release yet: GitHub sends on to the list.
            "https://github.com/Example-Org/thing/releases",
            "https://github.com/Example-Org/thing/releases/latest",
            // Another repository, another host, no https.
            "https://github.com/Somebody/thing/releases/tag/v9.9.9",
            "https://github.com.example.net/Example-Org/thing/releases/tag/v9.9.9",
            "https://example.net/Example-Org/thing/releases/tag/v9.9.9",
            "http://github.com/Example-Org/thing/releases/tag/v9.9.9",
            // Not a version.
            "https://github.com/Example-Org/thing/releases/tag/nightly",
            "https://github.com/Example-Org/thing/releases/tag/9.9.9",
            "https://github.com/Example-Org/thing/releases/tag/v9.9.9-rc1",
            "https://github.com/Example-Org/thing/releases/tag/v9.9.9/extra",
        ] {
            let url = try XCTUnwrap(URL(string: address))
            XCTAssertNil(source.version(at: url), address)
        }
    }

    func testTheNetworkIsNotAskedForAnythingButHTTPS() async throws {
        let plain = try XCTUnwrap(URL(string: "http://github.com/Example-Org/thing/releases/latest"))
        do {
            _ = try await NetworkTransport().destination(of: plain)
            XCTFail("a plain http address was asked")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .invalid)
        }
        let folder = try TestFolder()
        defer { folder.remove() }
        do {
            try await NetworkTransport().download(plain, to: folder.url.appendingPathComponent("x"), limit: 10, progress: nil)
            XCTFail("a plain http address was downloaded from")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .invalid)
        }
    }
}
