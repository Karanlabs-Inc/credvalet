import AppKit
import CredValetCore
import SwiftUI

/// A panel that can take the keyboard without making the app the active
/// one: the person stays in whatever they were doing.
final class FloatingPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    /// A panel above other windows, on whichever space is in front,
    /// full-screen apps included.
    ///
    /// - Parameter title: shown in a title bar. Without one the panel has
    ///   no visible title bar or window buttons, and its content fills it.
    static func make(
        size: NSSize, content: NSViewController, title: String? = nil, appearance: NSAppearance? = nil
    ) -> FloatingPanel {
        let panel = FloatingPanel(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: title == nil
                ? [.titled, .nonactivatingPanel, .fullSizeContentView]
                : [.titled, .nonactivatingPanel],
            backing: .buffered, defer: false)
        if let title {
            panel.title = title
        } else {
            panel.titleVisibility = .hidden
            panel.titlebarAppearsTransparent = true
            for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
                panel.standardWindowButton(button)?.isHidden = true
            }
        }
        panel.appearance = appearance
        panel.isMovableByWindowBackground = true
        // Floating, not higher: the system's own dialog for Touch ID has
        // to be able to come up in front.
        panel.level = .floating
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isReleasedWhenClosed = false
        panel.isRestorable = false
        panel.animationBehavior = .utilityWindow
        panel.contentViewController = content
        if title == nil {
            panel.setFrame(NSRect(origin: .zero, size: size), display: false)
        } else {
            panel.setContentSize(size)
        }
        return panel
    }

    /// Puts the panel in the upper middle of the screen the pointer is
    /// on, which is the screen the person is looking at.
    func placeOnActiveScreen() {
        let pointer = NSEvent.mouseLocation
        let screen = NSScreen.screens.first { $0.frame.contains(pointer) } ?? NSScreen.main ?? NSScreen.screens.first
        guard let visible = screen?.visibleFrame else {
            center()
            return
        }
        let origin = NSPoint(
            x: visible.midX - frame.width / 2,
            y: visible.minY + (visible.height - frame.height) * 0.68)
        setFrameOrigin(origin)
    }
}

/// Shows the approval panel while a request is waiting and takes it down
/// when the last one is answered.
@MainActor
final class ApprovalPanelController {
    private let center: ApprovalCenter
    private let options: LaunchOptions
    private let appearance: AppearanceController
    private var panel: FloatingPanel?
    /// The request the panel was last brought forward for.
    private var shown: UUID?

    init(center: ApprovalCenter, options: LaunchOptions, appearance: AppearanceController? = nil) {
        self.center = center
        self.options = options
        self.appearance = appearance ?? AppearanceController()
        center.onChange = { [weak self] in self?.sync() }
    }

    /// True while the panel is on screen.
    var isVisible: Bool { panel?.isVisible ?? false }

    func apply(appearance: NSAppearance?) {
        panel?.appearance = appearance
    }

    private func sync() {
        guard let current = center.current else {
            shown = nil
            panel?.orderOut(nil)
            return
        }
        guard shown != current.id else { return }
        shown = current.id

        let panel = self.panel ?? makePanel()
        self.panel = panel
        if !panel.isVisible { panel.placeOnActiveScreen() }

        // Nothing is focused when a request appears. Return and Space do
        // nothing, and a value is not typed into the field by accident.
        panel.makeFirstResponder(nil)
        switch current.content {
        case .decision:
            // Takes the keyboard, so Escape denies.
            panel.makeKeyAndOrderFront(nil)
        case .secret:
            // Does not: what the person is typing elsewhere must not land
            // in a field whose content is stored as a secret.
            break
        }
        panel.orderFrontRegardless()
    }

    private func makePanel() -> FloatingPanel {
        let host = NSHostingController(
            rootView: ApprovalRootView(center: center, options: options))
        host.safeAreaRegions = []
        host.sizingOptions = []
        return FloatingPanel.make(
            size: NSSize(width: ApprovalLayout.width, height: ApprovalLayout.height), content: host,
            title: nil, appearance: appearance.setting.nsAppearance)
    }
}
