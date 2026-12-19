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

    // MARK: The menu bar and the palette's background

    func testTheDottedIconIsATemplateWithRoomForItsDot() throws {
        let plain = try XCTUnwrap(NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil)?
            .withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 15, weight: .regular)))
        let dotted = MenuBarIcon.dotted("key.fill")

        XCTAssertTrue(dotted.isTemplate, "the menu bar colours it, light or dark")
        XCTAssertGreaterThan(dotted.size.width, plain.size.width)
        XCTAssertLessThanOrEqual(dotted.size.height, 22, "it fits the menu bar")
        XCTAssertTrue(MenuBarIcon.waiting.isTemplate)

        // A name the system does not have gives nothing, not a crash.
        XCTAssertEqual(MenuBarIcon.dotted("credvalet.no.such.symbol").size, .zero)
    }

    func testThePaletteStandsOnTheMaterialOfAPopover() throws {
        let content = NSViewController()
        content.view = NSView(frame: NSRect(x: 0, y: 0, width: 40, height: 30))
        let size = NSSize(width: 468, height: 430)

        let container = MaterialBackdrop.controller(around: content, size: size)

        let backdrop = try XCTUnwrap(container.view as? NSVisualEffectView)
        XCTAssertEqual(backdrop.material, .popover)
        XCTAssertEqual(backdrop.blendingMode, .behindWindow)
        XCTAssertEqual(backdrop.state, .active, "a panel over another app is never the active window")
        XCTAssertTrue(content.view.superview === backdrop)
        XCTAssertTrue(container.children.contains(content))
        XCTAssertEqual(content.view.frame.size, size)

        // In its panel, which is never shown here, the content fills the
        // backdrop and the backdrop fills the panel.
        let panel = FloatingPanel.make(size: size, content: container)
        defer { panel.close() }
        panel.layoutIfNeeded()
        XCTAssertEqual(panel.frame.size, size)
        XCTAssertEqual(backdrop.frame.size, size)
        XCTAssertEqual(content.view.frame.size, size)
        XCTAssertFalse(panel.isVisible)
    }
}
