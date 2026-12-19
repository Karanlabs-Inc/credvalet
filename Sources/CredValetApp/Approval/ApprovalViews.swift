import AppKit
import CredValetCore
import CredValetDaemon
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
        .background(Theme.panelBg)
    }
}

/// Who is asking, at the top of the panel.
private struct RequesterHeader: View {
    let requester: Requester
    /// What they want, as the rest of the sentence: "wants to".
    let verb: String
    /// Elevated warning icon tint when the raw secret is handed to a subprocess.
    var elevated: Bool = false
    var iconSymbol: String = "key.fill"

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            IconBadge(
                symbol: iconSymbol,
                tint: elevated ? Theme.amber : Theme.accent,
                size: 38,
                iconSize: 16
            )

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 7) {
                    Text(verbatim: Shown.line(requester.rootProcessID > 0 ? requester.label : requester.summary, limit: 60))
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    if requester.rootProcessID > 0 {
                        Text(verbatim: "pid \(requester.rootProcessID)")
                            .font(.system(size: 11, weight: .medium, design: .monospaced))
                            .foregroundStyle(Theme.textTertiary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Theme.searchWellBg, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                            .fixedSize()
                    }

                    Chip(
                        text: ApprovalWording.requesterKind(requester),
                        symbol: requester.isAgent ? "cpu" : "questionmark.circle",
                        tint: requester.isAgent ? Theme.accent : Theme.amber
                    )
                    .fixedSize()
                }
                Text(verbatim: verb)
                    .font(.system(size: 12.5))
                    .foregroundStyle(Theme.textSecondary)
            }

            Spacer(minLength: 8)

            HStack(spacing: 5) {
                CredValetBrandMark(size: 16)
                Text(verbatim: Brand.displayName)
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(Theme.textTertiary)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 15)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.panelBg)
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
            RequesterHeader(
                requester: request.requester,
                verb: "Wants permission to use a secret",
                elevated: request.handsOver,
                iconSymbol: request.handsOver ? "exclamationmark.shield.fill" : "key.fill"
            )
            Hairline()

            ScrollView {
                details
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Theme.canvasBg)

            Hairline()
            footer
        }
        .task {
            try? await Task.sleep(for: ApprovalLayout.armingDelay)
            armed = true
        }
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Action card
            VStack(alignment: .leading, spacing: 0) {
                CredValetSectionHeader(title: "Requested Action")
                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .top, spacing: 9) {
                        Image(systemName: request.kind == .change ? "slider.horizontal.3" : "terminal.fill")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(Theme.accent)
                            .padding(.top, 2)
                            .accessibilityHidden(true)

                        Text(verbatim: Shown.line(request.action, limit: 800))
                            .font(.system(size: 13.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(Theme.textPrimary)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    if !contextDetails.isEmpty {
                        Hairline(color: Theme.subtleDivider)
                        VStack(alignment: .leading, spacing: 5) {
                            ForEach(Array(contextDetails.enumerated()), id: \.offset) { item in
                                HStack(alignment: .top, spacing: 7) {
                                    Image(systemName: item.element.hasPrefix("in /") ? "folder" : "info.circle")
                                        .font(.system(size: 11, weight: .medium))
                                        .foregroundStyle(Theme.textTertiary)
                                        .padding(.top, 2)
                                        .accessibilityHidden(true)
                                    Text(verbatim: Shown.line(item.element, limit: 500))
                                        .font(.system(size: 12))
                                        .foregroundStyle(Theme.textSecondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                    }
                }
                .padding(13)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(Theme.cardBorder, lineWidth: 1)
                )
            }

            // Security callout when the subprocess receives the raw secret
            if request.handsOver {
                HStack(alignment: .top, spacing: 9) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(Theme.amber)
                        .padding(.top, 1)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Secret value handed to program")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(Theme.amber)
                        Text(verbatim: handsOverDetailText)
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.textSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.amberSoft, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(Theme.amber.opacity(0.26), lineWidth: 1)
                )
            }

            // Target records
            if !request.records.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    CredValetSectionHeader(
                        title: request.records.count == 1 ? "Record" : "Records",
                        trailing: request.records.count > 1 ? "\(request.records.count)" : nil
                    )
                    CredValetCard {
                        // Lazy: an import can name two thousand records.
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(Array(request.records.enumerated()), id: \.offset) { item in
                                if item.offset > 0 { Hairline(color: Theme.subtleDivider) }
                                HStack(spacing: 9) {
                                    IconBadge(symbol: "key.fill", tint: Theme.accent, size: 22, iconSize: 10)
                                    RefPathText(ref: item.element, fontSize: 12.5, monospaced: true)
                                    Spacer(minLength: 4)
                                }
                                .padding(.horizontal, 11)
                                .padding(.vertical, 8)
                            }
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var limitedDetails: [String] {
        Array(request.details.prefix(ApprovalLayout.maximumDetails))
    }

    /// Separates the daemon's raw-value warning line into the dedicated amber callout
    /// so it is never shown twice while still preserving every other detail line verbatim.
    private var contextDetails: [String] {
        guard request.handsOver else { return limitedDetails }
        return limitedDetails.filter { !$0.contains("receives the value itself") }
    }

    private var handsOverDetailText: String {
        if let line = limitedDetails.first(where: { $0.contains("receives the value itself") }) {
            let cleaned = Shown.line(line, limit: 500)
            return cleaned.prefix(1).uppercased() + cleaned.dropFirst()
        }
        return "The program receives the raw value in its environment and can read or forward it."
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let explanation = ApprovalWording.rememberExplanation(for: request) {
                Text(verbatim: explanation)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textSecondary)
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
            }

            StatusLines(center: center)

            HStack(spacing: 9) {
                // Escape denies. No button answers to Return: a yes takes
                // a deliberate click and then a fingerprint.
                Button {
                    center.deny(id)
                } label: {
                    HStack(spacing: 6) {
                        Text("Deny")
                        Keycap(text: "esc", fontSize: 9.5)
                    }
                }
                .credValetButton(.secondary, size: .large)
                .keyboardShortcut(.cancelAction)

                if center.waitingCount > 0 {
                    Button("Deny All") { center.denyAll() }
                        .credValetButton(.ghost, size: .large)
                }

                Spacer(minLength: 6)

                Button(ApprovalWording.allowTitle(for: request)) { center.allow(id, remember: false) }
                    .credValetButton(.primary, size: .large)
                    .disabled(!canAllow)

                if let title = ApprovalWording.rememberTitle(for: request) {
                    Button(title) { center.allow(id, remember: true) }
                        .credValetButton(.secondary, size: .large)
                        .disabled(!canAllow)
                        .help(ApprovalWording.rememberScope(for: request) ?? "")
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.panelFooterBg)
    }

    private var canAllow: Bool { armed && center.stage == .asking }
}

/// What is going on with the request on screen: a presence check under
/// way, one that failed, and how many requests wait behind it.
private struct StatusLines: View {
    let center: ApprovalCenter

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if center.stage == .confirming {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Confirm with Touch ID or your password…")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Theme.textPrimary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.accentSoft, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            if let notice = center.notice {
                ProblemText(message: notice)
            }
            if let waiting = ApprovalWording.waitingLine(center.waitingCount) {
                HStack(spacing: 6) {
                    Image(systemName: "tray.full")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Theme.textTertiary)
                    Text(verbatim: waiting)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                }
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
            RequesterHeader(
                requester: prompt.requester,
                verb: "Asks you to enter a secret directly into your vault",
                iconSymbol: "lock.badge.clock.fill"
            )
            Hairline()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Destination")
                        CredValetCard {
                            HStack(spacing: 12) {
                                Text("Record")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(Theme.textSecondary)
                                    .frame(width: 54, alignment: .leading)
                                RefPathText(ref: prompt.ref, fontSize: 13, monospaced: true)
                                Spacer(minLength: 4)
                            }
                            .padding(.horizontal, 13)
                            .padding(.vertical, 10)

                            Hairline(color: Theme.subtleDivider)

                            HStack(spacing: 12) {
                                Text("Field")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(Theme.textSecondary)
                                    .frame(width: 54, alignment: .leading)
                                Text(verbatim: Shown.line(prompt.field, limit: 100))
                                    .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                                    .foregroundStyle(Theme.textPrimary)
                                    .textSelection(.enabled)
                                Spacer(minLength: 4)
                            }
                            .padding(.horizontal, 13)
                            .padding(.vertical, 10)
                        }
                    }

                    if !prompt.details.isEmpty {
                        VStack(alignment: .leading, spacing: 0) {
                            CredValetSectionHeader(title: "Details")
                            CredValetCard(padding: 12) {
                                VStack(alignment: .leading, spacing: 5) {
                                    ForEach(Array(prompt.details.prefix(ApprovalLayout.maximumDetails).enumerated()), id: \.offset) { item in
                                        Text(verbatim: Shown.line(item.element, limit: 500))
                                            .font(.system(size: 12))
                                            .foregroundStyle(Theme.textSecondary)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                            }
                        }
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Theme.canvasBg)

            Hairline()
            footer
        }
        .onAppear { clipboardHasText = NSPasteboard.general.availableType(from: [.string]) != nil }
        .task {
            try? await Task.sleep(for: ApprovalLayout.armingDelay)
            armed = true
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Return saves only from inside the field, which a person has
            // to click first. A key press meant for another window cannot
            // end up stored as a secret.
            CredValetFieldBox {
                HStack(spacing: 8) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(Theme.textTertiary)
                        .accessibilityHidden(true)
                    SecureField(
                        "",
                        text: $text,
                        prompt: Text("Click here, then type or paste the secret").foregroundStyle(Theme.textTertiary)
                    )
                    .textFieldStyle(.plain)
                    .font(.system(size: 12.5, design: .monospaced))
                    .onSubmit(save)
                    .disabled(center.stage != .asking)
                }
            }

            HStack(spacing: 6) {
                Image(systemName: "checkmark.shield")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(Theme.emerald)
                    .accessibilityHidden(true)
                Text("Stored directly in your vault. The requesting program never sees it.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textSecondary)
            }

            ProblemText(message: problem)
            StatusLines(center: center)

            HStack(spacing: 9) {
                Button("Cancel") { center.deny(id) }
                    .credValetButton(.secondary, size: .large)
                    .keyboardShortcut(.cancelAction)
                Spacer(minLength: 6)
                Button {
                    useClipboard()
                } label: {
                    Label("Use Clipboard", systemImage: "doc.on.clipboard")
                }
                .credValetButton(.secondary, size: .large)
                .disabled(!canStore || !clipboardHasText)
                .help("Store what is on the clipboard, for a value with several lines such as a private key. It is not shown, and the clipboard is cleared afterwards.")

                Button("Save") { save() }
                    .credValetButton(.primary, size: .large)
                    .disabled(!canStore || SecretEntry.bytes(typed: text) == nil)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.panelFooterBg)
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
