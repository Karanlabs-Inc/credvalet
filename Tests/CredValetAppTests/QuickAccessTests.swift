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

    /// The panel the shortcut opens was made with no size at all, so the
    /// shortcut seemed to do nothing while an unseen panel took the keys.
    func testThePaletteIsMadeAsLargeAsWhatIsInIt() {
        let store = AppStore()
        let model = QuickAccessModel(search: { _ in [] })

        // Never shown here.
        let made = QuickAccessPanelController.makePanel(
            store: store, model: model, appearance: nil, onClose: {}, onOpen: { _ in })
        defer { made.panel.close() }

        let parts = QuickAccessStyle.palette.searchHeight + QuickAccessLayout.paletteListHeight
        XCTAssertEqual(made.panel.frame.width, QuickAccessStyle.palette.width)
        XCTAssertGreaterThanOrEqual(made.panel.frame.height, parts, "the search field and the list fit")
        XCTAssertLessThan(made.panel.frame.height, parts + 120, "and no more than the footer besides")
    }

    func testThePaletteHasRoomForTheWarningOfAnUnsafeStart() {
        let safe = QuickAccessPanelController.makePanel(
            store: AppStore(), model: QuickAccessModel(search: { _ in [] }), appearance: nil,
            onClose: {}, onOpen: { _ in })
        let unsafe = QuickAccessPanelController.makePanel(
            store: AppStore(options: LaunchOptions(insecureFileKey: true, noPresence: true)),
            model: QuickAccessModel(search: { _ in [] }), appearance: nil, onClose: {}, onOpen: { _ in })
        defer {
            safe.panel.close()
            unsafe.panel.close()
        }

        // Three lines of warning, none of them cut short.
        XCTAssertGreaterThan(unsafe.panel.frame.height, safe.panel.frame.height + 40)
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

    // MARK: Shortcut

    func testTheDefaultShortcutIsControlOptionCommandK() {
        XCTAssertEqual(Hotkey.standard.keyCode, 40)
        XCTAssertEqual(Hotkey.standard.modifiers, [.control, .option, .command])
        XCTAssertEqual(Hotkey.standard.key, "K")
        XCTAssertEqual(Hotkey.standard.display, "⌃⌥⌘K")
        XCTAssertEqual(Hotkey.standard.spokenDisplay, "Control-Option-Command-K")
    }

    func testShortcutSettingPersistsAndFallsBackToStandard() {
        let settings = TestSettings()
        defer { settings.remove() }
        let defaults = settings.defaults

        XCTAssertEqual(HotkeySetting.load(from: defaults), .standard)

        let custom = Hotkey(keyCode: 9, modifiers: [.control, .option, .command], key: "V")
        HotkeySetting.custom(custom).save(to: defaults)
        XCTAssertEqual(HotkeySetting.load(from: defaults), .custom(custom))

        HotkeySetting.off.save(to: defaults)
        XCTAssertEqual(HotkeySetting.load(from: defaults), .off)

        HotkeySetting.standard.save(to: defaults)
        XCTAssertNil(defaults.object(forKey: HotkeySetting.preferencesKey))
        XCTAssertEqual(HotkeySetting.load(from: defaults), .standard)

        // A stored shortcut matching the standard one reads back as standard.
        defaults.set(Hotkey.standard.stored, forKey: HotkeySetting.preferencesKey)
        XCTAssertEqual(HotkeySetting.load(from: defaults), .standard)

        // Unreadable preferences fall back to standard rather than turning off.
        defaults.set(["keyCode": 40, "modifiers": 0, "key": "K"], forKey: HotkeySetting.preferencesKey)
        XCTAssertEqual(HotkeySetting.load(from: defaults), .standard)
    }

    func testShortcutInputRequiresCommandControlOrOptionAndRefusesEscape() {
        let accepted = Hotkey(keyCode: 40, flags: [.control, .option, .command], characters: "k")
        XCTAssertEqual(accepted, .standard)

        XCTAssertNil(Hotkey(keyCode: 40, flags: [], characters: "k"))
        XCTAssertNil(Hotkey(keyCode: 40, flags: [.shift], characters: "K"))
        XCTAssertNil(Hotkey(keyCode: 53, flags: [.command], characters: "\u{1B}"))
    }
}
