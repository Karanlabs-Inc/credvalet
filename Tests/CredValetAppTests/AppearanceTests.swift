import AppKit
import SwiftUI
import XCTest
@testable import CredValetApp

@MainActor
final class AppearanceTests: XCTestCase {
    private var suite: String!
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        suite = "credvalet-appearance-tests-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)!
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suite)
        defaults = nil
        suite = nil
        super.tearDown()
    }

    func testDefaultsToSystemWhenUnsetOrUnknown() {
        XCTAssertEqual(AppAppearance.load(from: defaults), .system)
        defaults.set("sepia", forKey: AppAppearance.preferencesKey)
        XCTAssertEqual(AppAppearance.load(from: defaults), .system)
    }

    func testPersistenceRoundTrip() {
        AppAppearance.dark.save(to: defaults)
        XCTAssertEqual(AppAppearance.load(from: defaults), .dark)

        AppAppearance.light.save(to: defaults)
        XCTAssertEqual(AppAppearance.load(from: defaults), .light)

        AppAppearance.system.save(to: defaults)
        XCTAssertNil(defaults.object(forKey: AppAppearance.preferencesKey))
        XCTAssertEqual(AppAppearance.load(from: defaults), .system)
    }

    func testNSAppearanceMapping() {
        XCTAssertNil(AppAppearance.system.nsAppearance)
        XCTAssertEqual(AppAppearance.light.nsAppearance?.name, .aqua)
        XCTAssertEqual(AppAppearance.dark.nsAppearance?.name, .darkAqua)
    }

    func testControllerPersistsAndNotifiesOnlyOnChange() {
        let controller = AppearanceController(defaults: defaults)
        XCTAssertEqual(controller.setting, .system)

        var changes: [AppAppearance] = []
        controller.onChange = { changes.append($0) }

        controller.change(to: .system)
        XCTAssertTrue(changes.isEmpty)

        controller.change(to: .dark)
        XCTAssertEqual(controller.setting, .dark)
        XCTAssertEqual(changes, [.dark])
        XCTAssertEqual(AppAppearance.load(from: defaults), .dark)

        controller.change(to: .dark)
        XCTAssertEqual(changes, [.dark])

        let reloaded = AppearanceController(defaults: defaults)
        XCTAssertEqual(reloaded.setting, .dark)
    }

    func testDynamicThemeColorsAdaptBetweenLightAndDark() {
        let tokens: [(String, Color)] = [
            ("canvasBg", Theme.canvasBg),
            ("sidebarBg", Theme.sidebarBg),
            ("cardBg", Theme.cardBg),
            ("textPrimary", Theme.textPrimary),
            ("textSecondary", Theme.textSecondary),
            ("accent", Theme.accent),
            ("accentFill", Theme.accentFill),
            ("caution", Theme.caution),
            ("danger", Theme.danger),
            ("monogramTones[0]", Theme.monogramTones[0]),
        ]
        for (name, color) in tokens {
            let light = Theme.resolvedNSColor(color, for: .light)
            let dark = Theme.resolvedNSColor(color, for: .dark)
            XCTAssertNotEqual(light, dark, "\(name) should adapt between light and dark appearances")
        }

        // Light canvas is bright; dark canvas is dark.
        let lightCanvas = Theme.resolvedNSColor(Theme.canvasBg, for: .light)
        let darkCanvas = Theme.resolvedNSColor(Theme.canvasBg, for: .dark)
        XCTAssertGreaterThan(lightCanvas.brightnessComponent, 0.9)
        XCTAssertLessThan(darkCanvas.brightnessComponent, 0.2)
    }
}
