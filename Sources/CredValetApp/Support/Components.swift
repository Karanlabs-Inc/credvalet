import AppKit
import CredValetCore
import SwiftUI

/// The warning that stays on screen while the app runs with a development
/// switch. It is part of every window: a person who opens any of them
/// should not be able to miss that this vault is not protected.
struct DevelopmentBanner: View {
    let options: LaunchOptions

    var body: some View {
        if options.isDevelopment {
            HStack(alignment: .top, spacing: 9) {
                Glyph(.warningTriangle, size: 14, line: 1.5)
                    .padding(.top, 1)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    // A warning is never cut short, however little room
                    // the window around it offers.
                    Text("Development mode — do not store real secrets here.")
                        .font(.system(size: 11.5, weight: .semibold))
                        .fixedSize(horizontal: false, vertical: true)
                    ForEach(options.warnings, id: \.self) { warning in
                        Text(verbatim: warning)
                            .font(.system(size: 11))
                            .opacity(0.9)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 0)
            }
            .foregroundStyle(.white)
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.cautionBannerBg)
            .accessibilityElement(children: .combine)
        }
    }
}

/// A small rounded tag: a kind, a level, a label, "Agent".
struct Chip: View {
    let text: String
    var icon: Icon?
    var tone: Tone = .neutral
    var monospaced: Bool = false

    var body: some View {
        HStack(spacing: 4) {
            if let icon {
                Glyph(icon, size: 12, line: 1.3)
                    .accessibilityHidden(true)
            }
            Text(verbatim: text)
        }
        .font(.system(size: 11.5, weight: .medium, design: monospaced ? .monospaced : .default))
        .lineLimit(1)
        .padding(.horizontal, 9)
        .frame(height: 23)
        .foregroundStyle(tone.ink)
        .background(tone.soft, in: Capsule())
    }
}

/// A short value in the writing of code, set into the ground: a host, a
/// variable name, a process number.
struct CodeTag: View {
    let text: String
    var selectable: Bool = true

    var body: some View {
        let label = Text(verbatim: text)
            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
            .foregroundStyle(Theme.textPrimary)
            .lineLimit(1)
            .truncationMode(.middle)
        Group {
            if selectable {
                label.textSelection(.enabled)
            } else {
                label
            }
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }
}

/// A line of text that is not a secret, with a button that copies it: a
/// reference, a command, a path.
struct CopyableLine: View {
    @Environment(AppStore.self) private var store
    let text: String
    /// What the copied thing is called in the confirmation.
    var what: String = "text"
    /// Optional subtle visual prompt prefix (e.g. "$"), never copied.
    var promptPrefix: String? = nil

    @State private var copied = false

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                if let promptPrefix {
                    Text(verbatim: promptPrefix)
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .foregroundStyle(Theme.textTertiary)
                        .accessibilityHidden(true)
                }
                Text(verbatim: text)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(Theme.textPrimary)
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 6)
            Button {
                store.copyText(text, saying: "Copied the \(what).")
                copied = true
                Task {
                    try? await Task.sleep(for: .seconds(1.4))
                    copied = false
                }
            } label: {
                Glyph(copied ? .check : .copy, size: 14)
                    .foregroundStyle(copied ? Theme.good : Theme.textSecondary)
                    .frame(width: 24, height: 24)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Copy")
            .accessibilityLabel("Copy the \(what)")
        }
        .padding(.leading, 11)
        .padding(.trailing, 6)
        .padding(.vertical, 6)
        .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous))
    }
}

/// The line that says what the app just did, or why it could not.
struct FlashLine: View {
    let flash: AppStore.Flash

    var body: some View {
        HStack(spacing: 7) {
            Glyph(flash.kind == .done ? .checkCircle : .warningTriangle, size: 14, line: 1.5)
                .foregroundStyle(flash.kind == .done ? Theme.good : Theme.caution)
                .accessibilityHidden(true)
            Text(verbatim: flash.text)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Theme.textPrimary)
                .lineLimit(2)
        }
    }
}

/// Text that explains a failure, in the place where it happened.
struct ProblemText: View {
    let message: String?

    var body: some View {
        if let message {
            HStack(alignment: .top, spacing: 8) {
                Glyph(.warningTriangle, size: 14, line: 1.5)
                    .padding(.top, 1)
                    .accessibilityHidden(true)
                Text(verbatim: message)
                    .font(.system(size: 12, weight: .medium))
                    .fixedSize(horizontal: false, vertical: true)
            }
            .foregroundStyle(Theme.caution)
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.cautionSoft, in: RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous)
                    .strokeBorder(Theme.cautionLine, lineWidth: 1)
            )
        }
    }
}

/// Finds the window a view is shown in.
struct WindowReader: NSViewRepresentable {
    var onChange: (NSWindow?) -> Void

    func makeNSView(context: Context) -> ReaderView {
        let view = ReaderView()
        view.onChange = onChange
        return view
    }

    func updateNSView(_ view: ReaderView, context: Context) {
        view.onChange = onChange
    }

    final class ReaderView: NSView {
        var onChange: ((NSWindow?) -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            let window = self.window
            // Not during the view update that put this view in place.
            DispatchQueue.main.async { [weak self] in self?.onChange?(window) }
        }
    }
}

/// Sees key presses in the window a view is in, before the focused control
/// does.
///
/// A search field keeps the arrow keys and Return for itself. A list next
/// to it that should follow those keys has to look at them first.
struct KeyDownMonitor: NSViewRepresentable {
    /// Returns true if the key press was used up.
    var handler: (NSEvent) -> Bool

    func makeNSView(context: Context) -> MonitorView {
        let view = MonitorView()
        view.handler = handler
        return view
    }

    func updateNSView(_ view: MonitorView, context: Context) {
        view.handler = handler
    }

    final class MonitorView: NSView {
        var handler: ((NSEvent) -> Bool)?
        private var monitor: Any?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor {
                NSEvent.removeMonitor(monitor)
                self.monitor = nil
            }
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                guard let self, let window = self.window, event.window === window else { return event }
                // While an input method is composing, the keys are its.
                if let editor = window.firstResponder as? NSTextView, editor.hasMarkedText() { return event }
                return self.handler?(event) == true ? nil : event
            }
        }
    }
}
