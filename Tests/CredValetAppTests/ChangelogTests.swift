import CredValetCore
import Foundation
import XCTest
@testable import CredValetApp

final class ChangelogTests: XCTestCase {
    func testParsesKeepAChangelogFormat() {
        let sample = """
        # Changelog

        Intro text ignored.

        ## [Unreleased]

        ### Added

        - Something not shipped yet.

        ## [1.2.0] - 2026-12-21

        A short release summary.

        ### Changed

        - Default changed for `credvalet run`.
          Wrapped onto a second line.

        ### Fixed

        - Fixed a crash in **proxy** mode.

        ### Added

        - Added `credvalet test`.

        ## [1.1.0] - 2026-11-05

        ### Security

        - Hardened redaction.

        [Unreleased]: https://example.com/compare/v1.2.0...HEAD
        [1.2.0]: https://example.com/compare/v1.1.0...v1.2.0
        [1.1.0]: https://example.com/releases/tag/v1.1.0
        """

        let published = Changelog.parse(sample)
        XCTAssertEqual(published.map(\.version), ["1.2.0", "1.1.0"])

        let latest = published[0]
        XCTAssertEqual(latest.date, "2026-12-21")
        XCTAssertEqual(latest.formattedDate, "Dec 21, 2026")
        XCTAssertEqual(latest.summary, "A short release summary.")
        XCTAssertEqual(latest.sections.map(\.title), ["Changed", "Fixed", "Added"])
        XCTAssertEqual(latest.sections.map(\.kind), [.changed, .fixed, .added])
        XCTAssertEqual(
            latest.sections[0].items,
            ["Default changed for `credvalet run`. Wrapped onto a second line."]
        )
        XCTAssertEqual(latest.sections[1].items, ["Fixed a crash in **proxy** mode."])
        XCTAssertEqual(latest.sections[2].items, ["Added `credvalet test`."])

        let earlier = published[1]
        XCTAssertEqual(earlier.formattedDate, "Nov 5, 2026")
        XCTAssertNil(earlier.summary)
        XCTAssertEqual(earlier.sections.map(\.kind), [.security])

        let withUnreleased = Changelog.parse(sample, includeUnreleased: true)
        XCTAssertEqual(withUnreleased.map(\.version), ["Unreleased", "1.2.0", "1.1.0"])
    }

    func testBundledChangelogMatchesRepoFileAndCurrentVersion() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let changelogURL = repoRoot.appendingPathComponent("CHANGELOG.md")
        let repoMarkdown = try String(contentsOf: changelogURL, encoding: .utf8)

        let repoReleases = Changelog.parse(repoMarkdown)
        let bundledReleases = Changelog.parse(Changelog.bundledMarkdown)

        XCTAssertFalse(repoReleases.isEmpty, "CHANGELOG.md must contain at least one published release")
        XCTAssertEqual(
            bundledReleases,
            repoReleases,
            "Changelog.bundledMarkdown is out of step with CHANGELOG.md"
        )
        XCTAssertEqual(
            repoReleases.first?.version,
            Brand.version,
            "The latest release in CHANGELOG.md must match Brand.version"
        )
        XCTAssertTrue(repoReleases.first?.isCurrent == true)
    }

    func testInlineFormattingPreservesText() {
        let rendered = ChangelogInline.attributed("Use `credvalet run` and read **Changed** carefully.")
        XCTAssertEqual(String(rendered.characters), "Use credvalet run and read Changed carefully.")
    }
}
