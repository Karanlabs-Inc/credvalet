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
        .tint(Theme.accent)
    }
}

/// Who is asking, at the top of the panel.
private struct RequesterHeader: View {
    let requester: Requester
    /// What they want, as the rest of the sentence: "wants to".
    let verb: String
    /// True when the secret itself is handed to a program: the picture
    /// warns.
    var elevated: Bool = false
    var icon: Icon = .key

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            IconBadge(icon: icon, tone: elevated ? .caution : .accent, size: 40, iconSize: 21)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 7) {
                    Text(verbatim: Shown.line(requester.rootProcessID > 0 ? requester.label : requester.summary, limit: 60))
                        .font(.system(size: 16, weight: .bold))
                        .foregroundStyle(Theme.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    if requester.rootProcessID > 0 {
                        Text(verbatim: "pid \(requester.rootProcessID)")
                            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(Theme.textSecondary)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(Theme.searchWellBg, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                            .fixedSize()
                    }

                    Chip(
                        text: ApprovalWording.requesterKind(requester),
                        icon: requester.isAgent ? .cpu : .helpCircle,
                        tone: requester.isAgent ? .accent : .caution
                    )
                    .fixedSize()
                }
                Text(verbatim: verb)
                    .font(.system(size: 12.5))
                    .foregroundStyle(Theme.textSecondary)
            }

            Spacer(minLength: 8)

            HStack(spacing: 6) {
                CredValetBrandMark(size: 18)
                Text(verbatim: Brand.displayName)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Theme.textTertiary)
            }
            .frame(maxHeight: .infinity, alignment: .top)
            .fixedSize(horizontal: true, vertical: false)
        }
        .padding(.horizontal, 20)
        .padding(.top, 18)
        .padding(.bottom, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .fixedSize(horizontal: false, vertical: true)
        .background(Theme.panelBg)
    }
}

/// Why the request on screen can only be dismissed.
///
/// The words are the daemon's own (`ApprovalRequest.notice`). They stand
/// above the part that scrolls, where nothing a client wrote can push
/// them out of sight.
private struct NoticeCallout: View {
    let title: String
    let text: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Glyph(.lock, size: 17, line: 1.5)
                .foregroundStyle(Theme.caution)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Theme.caution)
                Text(verbatim: Shown.line(text, limit: 700))
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.textSecondary)
                    .lineLimit(6)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.cautionSoft, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(Theme.cautionLine, lineWidth: 1)
        )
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
                verb: ApprovalWording.headline(for: request),
                elevated: request.handsOver,
                icon: request.handsOver ? .shieldAlert : .key
            )

            // Above the part that scrolls. A long command line or a deep
            // working directory can push anything below it out of sight,
            // and this is the one line that must be read.
            if let warning = request.handOverWarning {
                handOverCallout(warning)
                    .padding(.horizontal, 20)
                    .padding(.bottom, 10)
            }
            if let notice = request.notice {
                NoticeCallout(title: ApprovalWording.noticeTitle, text: notice)
                    .padding(.horizontal, 20)
                    .padding(.bottom, 10)
            }

            ScrollView {
                details
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Theme.panelBg)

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
                    HStack(alignment: .top, spacing: 10) {
                        Glyph(request.kind == .change ? .controlSlider : .terminal, size: 16)
                            .foregroundStyle(Theme.accent)
                            .padding(.top, 1)
                            .accessibilityHidden(true)

                        // Whole: the daemon refuses what is too long
                        // to show, and never sends a line cut short.
                        Text(verbatim: Shown.line(request.action, limit: 4000))
                            .font(.system(size: 13, weight: .medium, design: .monospaced))
                            .foregroundStyle(Theme.textPrimary)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    if !limitedDetails.isEmpty {
                        Hairline()
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(limitedDetails.enumerated()), id: \.offset) { item in
                                HStack(alignment: .top, spacing: 10) {
                                    Glyph(item.element.hasPrefix("in /") ? .folder : .infoCircle, size: 15)
                                        .foregroundStyle(Theme.textTertiary)
                                        .padding(.top, 1)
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
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            }

            // Target records
            if !request.records.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    CredValetSectionHeader(
                        title: request.records.count == 1 ? "Record" : "Records",
                        trailing: request.records.count > 1 ? "\(request.records.count)" : nil
                    )
                    // Lazy: an import can name two thousand records.
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(request.records.enumerated()), id: \.offset) { item in
                            if item.offset > 0 { Hairline() }
                            HStack(spacing: 10) {
                                IconBadge(icon: .key, tone: .accent, size: 26, iconSize: 14)
                                RefPathText(ref: item.element, fontSize: 13)
                                Spacer(minLength: 4)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                        }
                    }
                    .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 2)
        .padding(.bottom, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var limitedDetails: [String] {
        Array(request.details.prefix(ApprovalLayout.maximumDetails))
    }

    /// The warning that a value is handed to a program.
    ///
    /// Its words are the daemon's (`ApprovalRequest.handOverWarning`),
    /// made from the names of the variables and nothing else. They are
    /// not looked for among the detail lines: those quote a directory
    /// and a program path, which the one asking picks.
    private func handOverCallout(_ warning: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Glyph(.warningTriangle, size: 17, line: 1.5)
                .foregroundStyle(Theme.caution)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("Secret value handed to program")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Theme.caution)
                Text(verbatim: Shown.line(warning, limit: 500))
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.textSecondary)
                    .lineLimit(4)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.cautionSoft, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(Theme.cautionLine, lineWidth: 1)
        )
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
                        // With a notice there is nothing to deny: the
                        // answer is no already.
                        Text(request.notice == nil ? "Deny" : "Dismiss")
                        Keycap(text: "esc", fontSize: 10)
                    }
                }
                .credValetButton(.secondary, size: .large)
                .keyboardShortcut(.cancelAction)

                if center.waitingCount > 0 {
                    Button("Deny All") { center.denyAll() }
                        .credValetButton(.ghost, size: .large)
                }

                Spacer(minLength: 6)

                // And nothing to allow.
                if request.notice == nil {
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
        }
        .padding(.horizontal, 20)
        .padding(.top, 12)
        .padding(.bottom, 16)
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
                .background(Theme.accentSoft, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            }
            if let notice = center.notice {
                ProblemText(message: notice)
            }
            if let waiting = ApprovalWording.waitingLine(center.waitingCount) {
                HStack(spacing: 6) {
                    Glyph(.multiplePages, size: 14)
                        .foregroundStyle(Theme.textTertiary)
                        .accessibilityHidden(true)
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
    /// What there is to say about a value taken from the clipboard, which
    /// is never in the field.
    @State private var clipboardNote: String?
    /// False for a moment after the request appears.
    @State private var armed = false

    /// The value is there only now, so this is where the person hears
    /// that it could be found by trying. The requester does not.
    private var guessableNote: String? {
        clipboardNote ?? GuessableNote.text(typed: text, for: prompt)
    }

    var body: some View {
        VStack(spacing: 0) {
            DevelopmentBanner(options: options)
            RequesterHeader(
                requester: prompt.requester,
                verb: "Asks you to enter a secret directly into your vault",
                icon: .passwordCursor
            )

            if let notice = prompt.notice {
                NoticeCallout(title: ApprovalWording.secretNoticeTitle, text: notice)
                    .padding(.horizontal, 20)
                    .padding(.bottom, 10)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Destination")
                        CredValetCard {
                            HStack(spacing: 12) {
                                Text("Record")
                                    .font(.system(size: 12.5, weight: .medium))
                                    .foregroundStyle(Theme.textSecondary)
                                    .frame(width: 54, alignment: .leading)
                                RefPathText(ref: prompt.ref, fontSize: 13)
                                Spacer(minLength: 4)
                            }
                            .padding(.horizontal, 13)
                            .padding(.vertical, 10)

                            Hairline()

                            HStack(spacing: 12) {
                                Text("Field")
                                    .font(.system(size: 12.5, weight: .medium))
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
                .padding(.top, 2)
                .padding(.bottom, 16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Theme.panelBg)

            Hairline()
            footer
        }
        // The person usually copies the value after this prompt has come
        // up: the prompt is what tells them to. So "Use Clipboard" follows
        // the clipboard for as long as the prompt is there, and looks at
        // once when the person comes back to this window. Only the kind
        // of thing on the clipboard is asked for. What it is stays unread
        // until the button is clicked.
        .task {
            // Nothing is taken from the clipboard for a prompt that
            // stores nothing, so it is not looked at either.
            guard prompt.notice == nil else { return }
            var watch = ClipboardWatch()
            while !Task.isCancelled {
                let holdsText = watch.look()
                if holdsText != clipboardHasText { clipboardHasText = holdsText }
                try? await Task.sleep(for: ClipboardWatch.interval)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            clipboardHasText = Clipboard.holdsText
        }
        .task {
            try? await Task.sleep(for: ApprovalLayout.armingDelay)
            armed = true
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 10) {
            if prompt.notice == nil { entry }
            StatusLines(center: center)

            HStack(spacing: 9) {
                Button(prompt.notice == nil ? "Cancel" : "Dismiss") { center.deny(id) }
                    .credValetButton(.secondary, size: .large)
                    .keyboardShortcut(.cancelAction)
                Spacer(minLength: 6)
                // A prompt with a notice has no field and nothing that
                // stores: it is read and dismissed.
                if prompt.notice == nil {
                    Button {
                        useClipboard()
                    } label: {
                        GlyphLabel("Use Clipboard", .pasteClipboard)
                    }
                    .credValetButton(.secondary, size: .large)
                    .disabled(!canStore || !clipboardHasText)
                    .help("Store what is on the clipboard, for a value with several lines such as a private key. It is not shown, and the clipboard is cleared afterwards.")

                    Button("Save") { save() }
                        .credValetButton(.primary, size: .large)
                        .disabled(!canStore || SecretEntry.bytes(typed: text) == nil)
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 12)
        .padding(.bottom, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.panelFooterBg)
    }

    /// The field the value is typed into, and what is said about it.
    @ViewBuilder private var entry: some View {
        // Return saves only from inside the field, which a person has
        // to click first. A key press meant for another window cannot
        // end up stored as a secret.
        CredValetFieldBox {
            HStack(spacing: 8) {
                Glyph(.lock, size: 14)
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
            Glyph(.shieldCheck, size: 14)
                .foregroundStyle(Theme.good)
                .accessibilityHidden(true)
            Text("Stored directly in your vault. The requesting program never sees it.")
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.textSecondary)
        }

        ProblemText(message: guessableNote)
        ProblemText(message: problem)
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
        clipboardNote = prompt.note(about: bytes)
        center.submitSecret(bytes, for: id, fromClipboard: true) {
            // The value is on its way into the vault. A copy left on the
            // clipboard would stay readable by every program.
            if let content { Clipboard.clear(ifStillContains: content) }
        }
    }
}
