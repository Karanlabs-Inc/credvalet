import AppKit
import CredValetCore
import SwiftUI
import XCTest
@testable import CredValetApp

/// The icons the app draws itself, from the paths in `IconDrawings.swift`.
@MainActor
final class IconTests: XCTestCase {
    func testAPathIsReadAsItIsWritten() {
        let path = IconDrawing.path("M1 2L3 4C5 6 7 8 9 10Z")

        var seen: [String] = []
        path.forEach { element in
            switch element {
            case .move(let to): seen.append("M \(to.x) \(to.y)")
            case .line(let to): seen.append("L \(to.x) \(to.y)")
            case .curve(let to, let first, let second):
                seen.append("C \(first.x) \(first.y) \(second.x) \(second.y) \(to.x) \(to.y)")
            case .quadCurve: seen.append("Q")
            case .closeSubpath: seen.append("Z")
            }
        }
        XCTAssertEqual(seen, ["M 1.0 2.0", "L 3.0 4.0", "C 5.0 6.0 7.0 8.0 9.0 10.0", "Z"])
    }

    func testWhatIsNotAPathGivesNothingAndDoesNotCrash() {
        XCTAssertTrue(IconDrawing.path("").isEmpty)
        XCTAssertTrue(IconDrawing.path("hello").isEmpty)
        // A command with too few numbers is left out; the rest is drawn.
        let path = IconDrawing.path("L3M5 6L7 8C1 2 3Z")
        XCTAssertEqual(path.boundingRect, CGRect(x: 5, y: 6, width: 2, height: 2))
    }

    func testEveryIconHasADrawingInsideItsBox() {
        let box = CGRect(x: 0, y: 0, width: IconDrawing.box, height: IconDrawing.box).insetBy(dx: -0.01, dy: -0.01)
        for icon in Icon.allCases {
            let drawing = icon.drawing
            XCTAssertFalse(drawing.lines.isEmpty && drawing.shapes.isEmpty, "\(icon.rawValue) is empty")
            for path in [drawing.lines, drawing.shapes] where !path.isEmpty {
                XCTAssertTrue(box.contains(path.boundingRect), "\(icon.rawValue) leaves its box: \(path.boundingRect)")
            }
        }
    }

    func testNoTwoIconsAreTheSameDrawing() {
        let sources = Icon.allCases.map { $0.source.lines + "|" + $0.source.shapes }
        XCTAssertEqual(Set(sources).count, Icon.allCases.count)
    }

    func testATemplateIsAsLargeAsAsked() {
        let image = Icon.key.template(size: 18, line: 1.5)
        XCTAssertTrue(image.isTemplate)
        XCTAssertEqual(image.size, NSSize(width: 18, height: 18))
    }

    func testEveryKindAndEveryLevelHasItsOwnIcon() {
        let kinds = RecordKind.allCases
        XCTAssertEqual(Set(kinds.map(\.icon)).count, kinds.count)
        let levels: [SecurityLevel] = [.open, .standard, .strict, .offLimits]
        XCTAssertEqual(Set(levels.map(LevelInfo.icon)).count, levels.count)
    }
}
