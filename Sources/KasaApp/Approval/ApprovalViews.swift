import AppKit
import KasaCore
import KasaDaemon
import SwiftUI

/// The size of the approval panel.
///
/// It is the same for every request. A long command, a hundred detail
/// lines or a record list in the thousands scroll inside it; they cannot
/// make the panel taller or push a button to where the person's pointer
/// happens to be.
enum ApprovalLayout {
    static let width: CGFloat = 540
    static let height: CGFloat = 460
    /// The most detail lines drawn. The daemon sends fewer.
    static let maximumDetails = 60
    /// How long the buttons that say yes stay off after a request appears,
    /// so a click meant for whatever was under the pointer does not land
    /// on one. That goes for a prompt for a value as well: its buttons
    /// store something.
    static let armingDelay: Duration = .milliseconds(700)
}

/// What the approval panel shows: the request at the head of the queue.
///
/// Everything a request carries was written by a client and may be
/// hostile, so every such string is drawn with `Text(verbatim:)` after
/// `Shown.line`: nothing is read as markup, looked up as a translation, or
/// able to change the direction or the order of what is on screen.
struct ApprovalRootView: View {
    let center: ApprovalCenter
    let options: LaunchOptions

    var body: some View {
        ZStack {
            if let pending = center.current {
                switch pending.content {
                // Each view is made for one request and answers for that
                // one only. A new request gets a new view: nothing typed
                // or armed for the last one carries over.
                case .decision(let request):
                    DecisionView(center: center, id: pending.id, request: request, options: options)
                        .id(pending.id)
                case .secret(let prompt):
                    SecretPromptView(center: center, id: pending.id, prompt: prompt, options: options)
                        .id(pending.id)
                }
            }
        }
        .frame(width: ApprovalLayout.width, height: ApprovalLayout.height)
    }
}

/// Who is asking, at the top of the panel.
private struct RequesterHeader: View {
    let requester: Requester
    /// What they want, as the rest of the sentence: "wants to".
    let verb: String

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "key.fill")
                .font(.title)
                .foregroundStyle(.tint)
                .frame(width: 36)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(verbatim: Shown.line(requester.summary, limit: 80))
                        .font(.title3.weight(.semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Chip(
                        text: ApprovalWording.requesterKind(requester),
                        symbol: requester.isAgent ? "cpu" : "questionmark.circle",
                        tint: requester.isAgent ? .accentColor : .secondary)
                    .fixedSize()
                }
                Text(verbatim: verb)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A request to say yes or no to.
private struct DecisionView: View {
    let center: ApprovalCenter
    /// The request this view answers for.
    let id: UUID
    let request: ApprovalRequest
    let options: LaunchOptions
    /// False for a moment after the request appears.
    @State private var armed = false

    var body: some View {
        VStack(spacing: 0) {
            DevelopmentBanner(options: options)
            RequesterHeader(requester: request.requester, verb: "wants to")
            Divider()
            ScrollView {
                details
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            footer
        }
        .task {
            try? await Task.sleep(for: ApprovalLayout.armingDelay)
            armed = true
        }
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(verbatim: Shown.line(request.action, limit: 800))
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)

            if !request.details.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(Array(request.details.prefix(ApprovalLayout.maximumDetails).enumerated()), id: \.offset) { item in
                        Text(verbatim: Shown.line(item.element, limit: 500))
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            if !request.records.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: request.records.count == 1 ? "Record" : "Records (\(request.records.count))")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    // Lazy: an import can name two thousand records.
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(request.records.enumerated()), id: \.offset) { item in
                            Text(verbatim: item.element.path)
                                .font(.system(.callout, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let explanation = ApprovalWording.rememberExplanation(for: request) {
                Text(verbatim: explanation)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
            }
            StatusLines(center: center)
            HStack(spacing: 10) {
                // Escape denies. No button answers to Return: a yes takes
                // a deliberate click and then a fingerprint.
                Button("Deny") { center.deny(id) }
                    .keyboardShortcut(.cancelAction)
                if center.waitingCount > 0 {
                    Button("Deny All") { center.denyAll() }
                }
                Spacer(minLength: 0)
                Button(ApprovalWording.allowTitle(for: request)) { center.allow(id, remember: false) }
                    .disabled(!canAllow)
                if let title = ApprovalWording.rememberTitle(for: request) {
                    Button(title) { center.allow(id, remember: true) }
                        .disabled(!canAllow)
                        .help(ApprovalWording.rememberScope(for: request) ?? "")
                }
            }
            .controlSize(.large)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var canAllow: Bool { armed && center.stage == .asking }
}

/// What is going on with the request on screen: a presence check under
/// way, one that failed, and how many requests wait behind it.
private struct StatusLines: View {
    let center: ApprovalCenter

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if center.stage == .confirming {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Confirm that it is you with Touch ID or your password.")
                }
                .font(.callout)
            }
            if let notice = center.notice {
                Text(verbatim: notice)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let waiting = ApprovalWording.waitingLine(center.waitingCount) {
                Label {
                    Text(verbatim: waiting)
                } icon: {
                    Image(systemName: "tray.full")
                }
                .font(.callout)
                .foregroundStyle(.secondary)
            }
        }
    }
}

/// A request to type a value, so that it reaches the vault without
/// passing through the program that asked for it to be stored.
///
/// Entering a value here is a yes: it creates the record the requester
/// described, or replaces a secret that was there. So this view is as
/// careful as the one with the allow buttons. Its buttons stay off for a
/// moment after it appears, and what they store is stored only after the
/// person has confirmed that they are there.
private struct SecretPromptView: View {
    let center: ApprovalCenter
    /// The request this view answers for.
    let id: UUID
    let prompt: SecretPrompt
    let options: LaunchOptions
    @State private var text = ""
    @State private var problem: String?
    @State private var clipboardHasText = false
    /// False for a moment after the request appears.
    @State private var armed = false

    var body: some View {
        VStack(spacing: 0) {
            DevelopmentBanner(options: options)
            RequesterHeader(requester: prompt.requester, verb: "asks you to enter a value")
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    row("Record", prompt.ref.path)
                    row("Field", Shown.line(prompt.field, limit: 100))
                    if !prompt.details.isEmpty {
                        VStack(alignment: .leading, spacing: 5) {
                            ForEach(Array(prompt.details.prefix(ApprovalLayout.maximumDetails).enumerated()), id: \.offset) { item in
                                Text(verbatim: Shown.line(item.element, limit: 500))
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            footer
        }
        .onAppear { clipboardHasText = NSPasteboard.general.availableType(from: [.string]) != nil }
        .task {
            try? await Task.sleep(for: ApprovalLayout.armingDelay)
            armed = true
        }
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(verbatim: label)
                .foregroundStyle(.secondary)
                .frame(width: 60, alignment: .leading)
            Text(verbatim: value)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(2)
                .truncationMode(.middle)
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 8) {
            // Return saves only from inside the field, which a person has
            // to click first. A key press meant for another window cannot
            // end up stored as a secret.
            SecureField("Click here, then type or paste the value", text: $text)
                .textFieldStyle(.roundedBorder)
                .onSubmit(save)
                .disabled(center.stage != .asking)
            Text("The value goes straight into the vault. The program that asked does not see it.")
                .font(.caption)
                .foregroundStyle(.secondary)
            if let problem {
                Text(verbatim: problem)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .lineLimit(2)
            }
            StatusLines(center: center)
            HStack(spacing: 10) {
                Button("Cancel") { center.deny(id) }
                    .keyboardShortcut(.cancelAction)
                Spacer(minLength: 0)
                Button("Use the Clipboard") { useClipboard() }
                    .disabled(!canStore || !clipboardHasText)
                    .help("Store what is on the clipboard, for a value with several lines such as a private key. It is not shown, and the clipboard is cleared afterwards.")
                Button("Save") { save() }
                    .disabled(!canStore || SecretEntry.bytes(typed: text) == nil)
            }
            .controlSize(.large)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var canStore: Bool { armed && center.stage == .asking }

    private func save() {
        guard canStore, let bytes = SecretEntry.bytes(typed: text) else { return }
        problem = nil
        // The field keeps what was typed until the request is answered: a
        // fingerprint that is not read the first time must not cost the
        // person the value. The view, and the field with it, goes away
        // with the request.
        center.submitSecret(bytes, for: id)
    }

    private func useClipboard() {
        guard canStore else { return }
        // Read now, so that what is confirmed is what was on the clipboard
        // when the button was clicked, and not what a program put there
        // while the system's dialog was up.
        let content = Clipboard.readString()
        guard let bytes = SecretEntry.bytes(clipboard: content) else {
            problem = "The clipboard is empty or does not hold text."
            return
        }
        problem = nil
        center.submitSecret(bytes, for: id, fromClipboard: true) {
            // The value is on its way into the vault. A copy left on the
            // clipboard would stay readable by every program.
            if let content { Clipboard.clear(ifStillContains: content) }
        }
    }
}
