import AppKit
import KasaCore
import SwiftUI

/// The warning that stays on screen while the app runs with a development
/// switch. It is part of every window: a person who opens any of them
/// should not be able to miss that this vault is not protected.
struct DevelopmentBanner: View {
    let options: LaunchOptions

    var body: some View {
        if options.isDevelopment {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Development mode. Do not keep real secrets here.")
                        .fontWeight(.semibold)
                    ForEach(options.warnings, id: \.self) { warning in
                        Text(verbatim: warning)
                    }
                }
                Spacer(minLength: 0)
            }
            .font(.caption)
            .foregroundStyle(.black)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.yellow)
            .accessibilityElement(children: .combine)
        }
    }
}

/// A small rounded label: a kind, a level, "Agent".
struct Chip: View {
    let text: String
    var symbol: String?
    var tint: Color = .secondary

    var body: some View {
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol).accessibilityHidden(true)
            }
            Text(verbatim: text)
        }
        .font(.caption.weight(.medium))
        .lineLimit(1)
        .padding(.horizontal, 7)
        .padding(.vertical, 2)
        .foregroundStyle(tint)
        .background(tint.opacity(0.14), in: Capsule())
    }
}

/// A line of text that is not a secret, with a button that copies it: a
/// reference, a command, a path.
struct CopyableLine: View {
    @Environment(AppStore.self) private var store
    let text: String
    /// What the copied thing is called in the confirmation.
    var what: String = "text"

    var body: some View {
        HStack(spacing: 8) {
            Text(verbatim: text)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(2)
                .truncationMode(.middle)
            Spacer(minLength: 4)
            Button {
                store.copyText(text, saying: "Copied the \(what).")
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .buttonStyle(.borderless)
            .help("Copy")
            .accessibilityLabel("Copy the \(what)")
        }
    }
}

/// The line that says what the app just did, or why it could not.
struct FlashLine: View {
    let flash: AppStore.Flash

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: flash.kind == .done ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(flash.kind == .done ? Color.green : Color.orange)
                .accessibilityHidden(true)
            Text(verbatim: flash.text)
                .lineLimit(2)
        }
        .font(.callout)
    }
}

/// Text that explains a failure, in the place where it happened.
struct ProblemText: View {
    let message: String?

    var body: some View {
        if let message {
            Label {
                Text(verbatim: message)
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
            }
            .font(.callout)
            .foregroundStyle(.red)
            .fixedSize(horizontal: false, vertical: true)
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
