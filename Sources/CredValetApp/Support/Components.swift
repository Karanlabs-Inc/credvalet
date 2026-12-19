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
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .padding(.top, 1)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Development mode — do not store real secrets here.")
                        .font(.system(size: 11.5, weight: .semibold))
                    ForEach(options.warnings, id: \.self) { warning in
                        Text(verbatim: warning)
                            .font(.system(size: 11))
                            .opacity(0.88)
                    }
                }
                Spacer(minLength: 0)
            }
            .foregroundStyle(Color(nsColor: NSColor(srgbRed: 0.25, green: 0.14, blue: 0.0, alpha: 1)))
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: NSColor(srgbRed: 0.99, green: 0.84, blue: 0.32, alpha: 1)))
            .overlay(alignment: .bottom) {
                Rectangle().fill(Color.black.opacity(0.12)).frame(height: 1)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

/// A small rounded pill: a kind, a level, a tag, "Agent".
struct Chip: View {
    let text: String
    var symbol: String?
    var tint: Color = Theme.textSecondary
    var monospaced: Bool = false

    var body: some View {
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.system(size: 10, weight: .semibold))
                    .accessibilityHidden(true)
            }
            Text(verbatim: text)
        }
        .font(.system(size: 11, weight: .medium, design: monospaced ? .monospaced : .default))
        .lineLimit(1)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .foregroundStyle(tint)
        .background(tint.opacity(0.11), in: Capsule())
        .overlay(Capsule().strokeBorder(tint.opacity(0.18), lineWidth: 0.75))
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
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(copied ? Theme.emerald : Theme.textSecondary)
                    .frame(width: 22, height: 22)
            }
            .buttonStyle(.plain)
            .background(Theme.hoverBg.opacity(copied ? 1 : 0.6), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
            .help("Copy")
            .accessibilityLabel("Copy the \(what)")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(Theme.subtleDivider, lineWidth: 1)
        )
    }
}

/// The line that says what the app just did, or why it could not.
struct FlashLine: View {
    let flash: AppStore.Flash

    var body: some View {
        HStack(spacing: 7) {
            Image(systemName: flash.kind == .done ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(flash.kind == .done ? Theme.emerald : Theme.amber)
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
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Theme.crimson)
                    .padding(.top, 1)
                    .accessibilityHidden(true)
                Text(verbatim: message)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Theme.crimson)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.crimsonSoft, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Theme.crimson.opacity(0.25), lineWidth: 1)
            )
        }
    }
}

extension RecordKind {
    var symbol: String {
        switch self {
        case .apiKey: return "key"
        case .token: return "ticket"
        case .login: return "person.badge.key"
        case .server: return "server.rack"
        case .sshKey: return "terminal"
        case .privateKey: return "lock.doc"
        case .database: return "cylinder.split.1x2"
        case .recoveryCodes: return "list.number"
        case .custom: return "note.text"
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
