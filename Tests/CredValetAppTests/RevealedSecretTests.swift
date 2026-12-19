import AppKit
import SwiftUI
import XCTest
@testable import CredValetApp

/// What a value on screen gives to anything but the eyes of the person in
/// front of it.
///
/// A program that operates the Mac for somebody reads windows through
/// accessibility. These tests read the view the same way: everything every
/// element says about itself. The view is in a window that is never
/// shown, and nothing outside this process is asked.
@MainActor
final class RevealedSecretTests: XCTestCase {
    private let secret = TestVault.madeUpSecret("shown-on-screen-0123456789")
    /// Ordinary text next to the value. If the reader does not find this,
    /// it found nothing, and not finding the secret would mean nothing.
    private static let ordinary = "ordinary text beside it"

    override func setUp() async throws {
        AccessibilityTree.switchOn(true)
    }

    override func tearDown() async throws {
        AccessibilityTree.switchOn(false)
    }

    func testAValueOnScreenIsNotInTheAccessibilityTree() async throws {
        let tree = try await AccessibilityTree.read(
            VStack {
                Text(verbatim: Self.ordinary)
                RevealedSecretText(text: secret)
            })
        try XCTSkipUnless(tree.mentions(Self.ordinary), "SwiftUI built no accessibility tree here")

        XCTAssertFalse(tree.mentions(secret), tree.text)
        XCTAssertTrue(tree.mentions(RevealedSecretText.spokenLabel), tree.text)
    }

    /// Text that can be selected can be copied with Command-C and dragged
    /// out of the window, and it is handed to accessibility as it stands.
    /// A view further out that makes its text selectable, as several in
    /// the app do for names and hosts, must not reach the value.
    func testAViewFurtherOutCannotMakeTheValueSelectable() async throws {
        let tree = try await AccessibilityTree.read(
            VStack {
                Text(verbatim: Self.ordinary)
                RevealedSecretText(text: secret)
            }
            .textSelection(.enabled))
        try XCTSkipUnless(tree.mentions(Self.ordinary), "SwiftUI built no accessibility tree here")

        XCTAssertFalse(tree.mentions(secret), tree.text)
        XCTAssertTrue(tree.mentions(RevealedSecretText.spokenLabel), tree.text)
    }

    /// The reader does see a value that is shown the way it used to be.
    /// Without this, the two tests above could pass by looking in the
    /// wrong place.
    func testTheReaderFindsAValueShownAsSelectableText() async throws {
        let tree = try await AccessibilityTree.read(
            VStack {
                Text(verbatim: Self.ordinary)
                Text(verbatim: secret).textSelection(.enabled)
            })
        try XCTSkipUnless(tree.mentions(Self.ordinary), "SwiftUI built no accessibility tree here")

        XCTAssertTrue(tree.mentions(secret), tree.text)
    }

    /// Nor is leaving out the selection enough by itself: plain text is
    /// in the tree as well.
    func testTheReaderFindsAValueShownAsPlainText() async throws {
        let tree = try await AccessibilityTree.read(
            VStack {
                Text(verbatim: Self.ordinary)
                Text(verbatim: secret)
            })
        try XCTSkipUnless(tree.mentions(Self.ordinary), "SwiftUI built no accessibility tree here")

        XCTAssertTrue(tree.mentions(secret), tree.text)
    }
}

/// Everything the accessibility elements of a view say about themselves.
@MainActor
struct AccessibilityTree {
    /// One line an element.
    let text: String

    func mentions(_ words: String) -> Bool {
        text.contains(words)
    }

    /// SwiftUI builds its accessibility tree only once somebody wants it.
    /// Assistive software says so by setting this attribute on the app,
    /// and so does a test. The method is an old one that AppKit still
    /// answers, so it is called by name.
    static func switchOn(_ on: Bool) {
        NSApplication.shared.perform(
            NSSelectorFromString("accessibilitySetValue:forAttribute:"), with: on as NSNumber,
            with: "AXEnhancedUserInterface" as NSString)
    }

    /// Puts a view into a window that is never shown and reads its tree.
    static func read(_ view: some View) async throws -> AccessibilityTree {
        let host = NSHostingController(rootView: view.frame(width: 420, height: 160))
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 420, height: 160), styleMask: [.titled], backing: .buffered,
            defer: false)
        window.isReleasedWhenClosed = false
        window.contentViewController = host
        defer { window.close() }
        window.layoutIfNeeded()
        try await Task.sleep(for: .milliseconds(200))
        window.layoutIfNeeded()

        var lines: [String] = []
        var seen: Set<ObjectIdentifier> = []
        read(host.view, depth: 0, seen: &seen, into: &lines)
        return AccessibilityTree(text: lines.joined(separator: "\n"))
    }

    /// Where an element leads back up, which is not something it says
    /// about itself.
    private static let ways = ["AXParent", "AXWindow", "AXTopLevelUIElement"]
    private static let childLists = ["AXChildren", "AXVisibleChildren", "AXChildrenInNavigationOrder"]
    /// The newer methods that give text. All of them return an object.
    private static let methods = [
        "accessibilityLabel", "accessibilityTitle", "accessibilityValue", "accessibilityHelp",
        "accessibilityRole", "accessibilityRoleDescription", "accessibilityValueDescription",
        "accessibilitySelectedText", "accessibilityPlaceholderValue", "accessibilityIdentifier",
    ]

    private static func read(
        _ element: Any, depth: Int, seen: inout Set<ObjectIdentifier>, into lines: inout [String]
    ) {
        guard depth < 40, let object = element as? NSObject, seen.insert(ObjectIdentifier(object)).inserted else {
            return
        }
        var said = [String(describing: type(of: object))]
        var children: [Any] = []

        // The older way: a list of attributes, each with a value. It has
        // every attribute there is, whatever it is called.
        let names = NSSelectorFromString("accessibilityAttributeNames")
        let value = NSSelectorFromString("accessibilityAttributeValue:")
        if object.responds(to: names), object.responds(to: value),
           let attributes = object.perform(names)?.takeUnretainedValue() as? [String] {
            for attribute in attributes where !ways.contains(attribute) {
                guard let found = object.perform(value, with: attribute)?.takeUnretainedValue() else { continue }
                if childLists.contains(attribute) {
                    children += found as? [Any] ?? []
                } else {
                    said.append("\(attribute)=\(found)")
                }
            }
            // The text itself, for elements that give it out a range at
            // a time.
            let ranged = NSSelectorFromString("accessibilityAttributeValue:forParameter:")
            if object.responds(to: ranged),
               let count = object.perform(value, with: "AXNumberOfCharacters")?.takeUnretainedValue() as? Int,
               count > 0, count < 1_000_000 {
                let whole = NSValue(range: NSRange(location: 0, length: count))
                if let found = object.perform(ranged, with: "AXStringForRange", with: whole)?.takeUnretainedValue() {
                    said.append("AXStringForRange=\(found)")
                }
            }
        }

        // The newer way, which is what SwiftUI's own elements answer.
        for method in methods {
            let selector = NSSelectorFromString(method)
            if object.responds(to: selector), let found = object.perform(selector)?.takeUnretainedValue() {
                said.append("\(method)=\(found)")
            }
        }
        let list = NSSelectorFromString("accessibilityChildren")
        if object.responds(to: list), let found = object.perform(list)?.takeUnretainedValue() as? [Any] {
            children += found
        }
        // And the views below a view, whether it lists them or not.
        if let view = object as? NSView {
            children += view.subviews
        }

        lines.append(String(repeating: "  ", count: depth) + said.joined(separator: " | "))
        for child in children {
            read(child, depth: depth + 1, seen: &seen, into: &lines)
        }
    }
}
