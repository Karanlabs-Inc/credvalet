import AppKit
import XCTest
@testable import CredValetApp

/// How much room the search panel takes, what it puts in the menu bar and
/// what it stands on.
@MainActor
final class QuickAccessTests: XCTestCase {
    // MARK: Room

    func testTheMenuBarPanelIsAsTallAsItsVaultNeeds() {
        let row = QuickAccessLayout.rowPitch
        let around = 2 * QuickAccessLayout.listPadding
        XCTAssertEqual(QuickAccessLayout.menuListHeight(records: 0, listsRecent: false), QuickAccessLayout.emptyHeight)
        XCTAssertEqual(QuickAccessLayout.menuListHeight(records: 1, listsRecent: false), 5 * row + around)
        XCTAssertEqual(QuickAccessLayout.menuListHeight(records: 7, listsRecent: false), 7 * row + around)
        XCTAssertEqual(
            QuickAccessLayout.menuListHeight(records: 7, listsRecent: true),
            7 * row + around + 2 * QuickAccessLayout.headingHeight)
        XCTAssertEqual(
            QuickAccessLayout.menuListHeight(records: 500, listsRecent: false), 10 * row + around,
            "a large vault scrolls")
    }

    func testThePanelUnderTheMenuBarIsNarrowerThanThePalette() {
        XCTAssertLessThan(QuickAccessStyle.menuBar.width, QuickAccessStyle.palette.width)
        XCTAssertFalse(QuickAccessStyle.menuBar.showsKeys)
        XCTAssertTrue(QuickAccessStyle.palette.showsKeys)
    }

    // MARK: The menu bar and the palette's window

    func testThePicturesOfTheMenuBarAreTemplatesThatFitIt() {
        let pictures = [MenuBarIcon.key, MenuBarIcon.failed, MenuBarIcon.done, MenuBarIcon.warning, MenuBarIcon.waiting]
        for picture in pictures {
            XCTAssertTrue(picture.isTemplate, "the menu bar colours it, light or dark")
            XCTAssertGreaterThan(picture.size.width, 0)
            XCTAssertLessThanOrEqual(picture.size.height, 22, "it fits the menu bar")
        }
    }

    func testTheDottedIconHasRoomForItsDot() {
        let dotted = MenuBarIcon.dotted(.key)

        XCTAssertTrue(dotted.isTemplate)
        XCTAssertGreaterThan(dotted.size.width, MenuBarIcon.key.size.width)
        XCTAssertEqual(dotted.size.height, MenuBarIcon.key.size.height)
    }

    func testAPanelHonorsAppearanceAndIsAsLargeAsItsContent() {
        let content = NSViewController()
        content.view = NSView(frame: NSRect(x: 0, y: 0, width: 40, height: 30))
        let size = NSSize(width: 468, height: 430)

        // Never shown here.
        let panel = FloatingPanel.make(size: size, content: content, appearance: AppAppearance.light.nsAppearance)
        defer { panel.close() }
        panel.layoutIfNeeded()

        XCTAssertEqual(panel.frame.size, size)
        XCTAssertEqual(content.view.frame.size, size)
        XCTAssertEqual(panel.effectiveAppearance.name, .aqua)

        panel.appearance = AppAppearance.dark.nsAppearance
        XCTAssertEqual(panel.effectiveAppearance.name, .darkAqua)

        panel.appearance = AppAppearance.system.nsAppearance
        XCTAssertNil(panel.appearance)
        XCTAssertFalse(panel.isVisible)
    }
}
