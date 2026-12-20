import AppKit
import CredValetCore
import SwiftUI

/// Everything about one record: what it holds, where its secret may go,
/// how freely agents may use it, and how to use it.
///
/// This is the only place where a person can see a secret's value. The
/// daemon asks for Touch ID or the password before it hands one over, and
/// the value goes off screen again after half a minute or as soon as the
/// window is no longer the one in front.
struct RecordDetailView: View {
    @Environment(AppStore.self) private var store
    let record: RecordInfo
    /// Called with the new name after the record was renamed.
    var onRename: (Ref) -> Void

    @State private var reveal = RevealState()
    @State private var isEditing = false
    @State private var isConfirmingDelete = false
    @State private var replacing: ReplaceTarget?
    @State private var problem: String?
    @State private var window: NSWindow?
    @State private var copiedRef = false

    var body: some View {
        Group {
            if isEditing {
                RecordEditorView(record: record) { saved in
                    isEditing = false
                    if let saved, saved.ref != record.ref { onRename(saved.ref) }
                }
            } else {
                summary
            }
        }
        .background(WindowReader { window = $0 })
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didResignKeyNotification)) { notification in
            guard let window, (notification.object as? NSWindow) === window else { return }
            reveal.hideAll()
        }
        .onChange(of: reveal.isRevealing) { _, revealing in
            // Where the system honours it, a window showing a secret is
            // left out of screenshots and screen sharing.
            window?.sharingType = revealing ? .none : .readOnly
            if revealing { hideUnlessInFront() }
        }
        .onDisappear {
            reveal.reset()
            window?.sharingType = .readOnly
        }
        .confirmationDialog(
            Text(verbatim: "Delete \(record.ref.path)?"), isPresented: $isConfirmingDelete, titleVisibility: .visible
        ) {
            Button("Delete", role: .destructive, action: delete)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The record and its secret are removed from the vault. Approvals for it end. This cannot be undone.")
        }
        .sheet(item: $replacing) { target in
            ReplaceSecretSheet(record: record, field: target.field)
                .environment(store)
        }
    }

    /// A value can arrive while the person is somewhere else, because
    /// they left during the system's dialog. Nobody is looking then.
    private func hideUnlessInFront() {
        Task {
            try? await Task.sleep(for: .seconds(1))
            if window?.isKeyWindow != true { reveal.hideAll() }
        }
    }

    private func delete() {
        problem = nil
        Task {
            do {
                try await store.remove(record.ref)
            } catch {
                problem = CredValetError.wrap(error).message
            }
        }
    }

    // MARK: Reading

    private var summary: some View {
        VStack(spacing: 0) {
            topBar

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    heroHeader

                    if let message = problem ?? reveal.error {
                        ProblemText(message: message)
                    }

                    fieldsSection
                    destinationSection
                    policySection
                    lifetimeSection

                    if !record.rules.isEmpty {
                        rulesSection
                    }

                    if let notes = record.notes, !notes.isEmpty {
                        notesSection(notes)
                    }

                    usageSection
                    timestampsFooter
                }
                .padding(.horizontal, 24)
                .padding(.top, 4)
                .padding(.bottom, 24)
                .frame(maxWidth: 720, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Theme.canvasBg)
    }

    private var topBar: some View {
        HStack(spacing: 8) {
            Button {
                store.copyText(UsageHints.reference(record.ref), saying: "Copied the reference to \(record.ref.path).")
                copiedRef = true
                Task {
                    try? await Task.sleep(for: .seconds(1.4))
                    copiedRef = false
                }
            } label: {
                HStack(spacing: 8) {
                    Glyph(.link, size: 14)
                        .foregroundStyle(Theme.accent)
                    Text(verbatim: UsageHints.reference(record.ref))
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Glyph(copiedRef ? .check : .copy, size: 13)
                        .foregroundStyle(copiedRef ? Theme.good : Theme.textTertiary)
                }
                .padding(.horizontal, 10)
                .frame(height: 30)
                .background(Theme.searchWellBg, in: RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous))
                .contentShape(RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous))
            }
            .buttonStyle(.plain)
            .help("Copy safe credvalet:// reference")
            .accessibilityLabel("Copy the reference")

            Spacer(minLength: 12)

            Button {
                isEditing = true
            } label: {
                GlyphLabel("Edit", .editPencil)
            }
            .credValetButton(.secondary, size: .regular)

            Button {
                isConfirmingDelete = true
            } label: {
                Glyph(.trash, size: 14)
            }
            .credValetButton(.subtleDestructive, size: .regular)
            .help("Delete \(record.ref.path)…")
            .accessibilityLabel("Delete…")
        }
        .padding(.leading, 24)
        .padding(.trailing, 20)
        .frame(height: Theme.headerHeight)
    }

    private var heroHeader: some View {
        HStack(alignment: .top, spacing: 14) {
            RecordBadge(record: record, size: 52, iconSize: 24)

            VStack(alignment: .leading, spacing: 0) {
                RefPathText(ref: record.ref, fontSize: 22, weight: .bold)
                    .tracking(-0.4)
                    .textSelection(.enabled)

                if let title = record.title, !title.isEmpty {
                    Text(verbatim: Shown.line(title, limit: 200))
                        .font(.system(size: 13.5))
                        .foregroundStyle(Theme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 2)
                }

                HStack(spacing: 6) {
                    Chip(text: record.kind.displayName, icon: record.kind.icon, tone: .accent)
                    if let service = record.service, !service.isEmpty {
                        Chip(text: ServiceCatalog.definition(id: service)?.name ?? Shown.line(service, limit: 60))
                    }
                    if let environment = record.environment, !environment.isEmpty {
                        Chip(text: Shown.line(environment, limit: 40), tone: .good)
                    }
                    ForEach(record.tags.prefix(6), id: \.self) { tag in
                        Chip(text: Shown.line(tag, limit: 40), icon: .label)
                    }
                    // A date that has passed or is near is said up here,
                    // where it is seen without scrolling.
                    if let mark = KeyDates.mark(for: record) {
                        Chip(text: mark.chip, icon: mark.icon, tone: mark.tone)
                            .help(mark.help)
                    }
                }
                .padding(.top, 10)
            }
        }
    }

    private var fieldsSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Fields")
            CredValetCard {
                if record.fields.isEmpty {
                    Text("This record has no fields.")
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.textSecondary)
                        .padding(14)
                } else {
                    ForEach(Array(record.fields.enumerated()), id: \.element.name) { index, field in
                        if index > 0 { Hairline() }
                        if field.secret {
                            SecretFieldRow(
                                record: record, field: field, reveal: reveal,
                                onReplace: { replacing = ReplaceTarget(field: field) })
                        } else {
                            PlainFieldRow(name: field.name, value: Shown.line(field.value ?? "", limit: 2000))
                        }
                    }
                }
            }
        }
    }

    private var destinationSection: some View {
        let hasHosts = !record.hosts.isEmpty
        let hasAuth = record.auth.map { !$0.isEmpty } ?? false

        return VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Where the Secret May Be Sent")
            CredValetCard {
                if !hasHosts && !hasAuth {
                    HStack(spacing: 9) {
                        Glyph(.wifiOff, size: 15)
                            .foregroundStyle(Theme.textTertiary)
                            .accessibilityHidden(true)
                        Text("Never sent in HTTP requests.")
                            .font(.system(size: 12.5))
                            .foregroundStyle(Theme.textSecondary)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 12)
                } else {
                    VStack(alignment: .leading, spacing: 0) {
                        HStack(alignment: .center, spacing: 12) {
                            Text("Allowed hosts")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(Theme.textPrimary)
                            Spacer(minLength: 12)
                            if hasHosts {
                                HStack(spacing: 6) {
                                    ForEach(record.hosts, id: \.self) { host in
                                        CodeTag(text: host)
                                    }
                                }
                            } else {
                                Text("None")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(Theme.textTertiary)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 11)

                        Hairline()

                        HStack(alignment: .center, spacing: 12) {
                            Text("Attached as")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(Theme.textPrimary)
                            Spacer(minLength: 12)
                            if let auth = record.auth, !auth.isEmpty {
                                CodeTag(text: Shown.line(auth.summary, limit: 600))
                            } else {
                                Text("Not attached")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(Theme.textTertiary)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 11)

                        if hasHosts != hasAuth {
                            Hairline()
                            HStack(spacing: 8) {
                                Glyph(.wifiOff, size: 13)
                                    .foregroundStyle(Theme.textTertiary)
                                    .accessibilityHidden(true)
                                Text(hasHosts
                                    ? "Not sent in HTTP requests until how it is sent is set."
                                    : "Not sent in HTTP requests until at least one allowed host is added.")
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(Theme.textTertiary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 9)
                        }
                    }
                }
            }
        }
    }

    private var policySection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "How Agents May Use It")
            CredValetCard {
                policyRow(
                    title: "Level",
                    explanation: LevelInfo.explanation(record.level)
                ) {
                    Chip(
                        text: LevelInfo.title(record.level),
                        icon: LevelInfo.icon(record.level),
                        tone: record.level.tone
                    )
                }

                Hairline()

                policyRow(
                    title: LevelInfo.handOverTitle,
                    explanation: LevelInfo.handOverExplanation
                ) {
                    Chip(
                        text: record.allowEnvironment ? "Yes" : "Vault only",
                        icon: record.allowEnvironment ? .terminal : .lock,
                        tone: record.allowEnvironment ? .caution : .good
                    )
                }

                Hairline()

                policyRow(
                    title: LevelInfo.writeOnceTitle,
                    explanation: LevelInfo.writeOnceExplanation
                ) {
                    Chip(
                        text: record.writeOnce ? "Enabled" : "No",
                        icon: record.writeOnce ? .eyeClosed : nil,
                        tone: record.writeOnce ? .accent : .neutral
                    )
                }

                if let envName = record.envName, !envName.isEmpty {
                    Hairline()
                    HStack(spacing: 12) {
                        Text("Usual variable name")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Spacer(minLength: 12)
                        CodeTag(text: envName)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 11)
                }
            }
        }
    }

    private var lifetimeSection: some View {
        let expiry = KeyDates.expiry(of: record)
        let lastUse = KeyDates.lastUse(of: record)
        return VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Lifetime")
            CredValetCard {
                policyRow(title: "Expires", explanation: expiry.explanation) {
                    Chip(text: expiry.chip, icon: expiry.tone == .danger ? .warningTriangle : .hourglass, tone: expiry.tone)
                }

                Hairline()

                policyRow(title: "Last used", explanation: lastUse.explanation) {
                    Chip(text: lastUse.chip, icon: .clockRotateRight, tone: lastUse.tone)
                }
            }
        }
    }

    private func policyRow<Badge: View>(
        title: String,
        explanation: String,
        @ViewBuilder badge: () -> Badge
    ) -> some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Theme.textPrimary)
                Text(verbatim: explanation)
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            badge()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var rulesSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Rules for This Record")
            CredValetCard {
                ForEach(Array(record.rules.enumerated()), id: \.offset) { index, rule in
                    if index > 0 { Hairline() }
                    VStack(alignment: .leading, spacing: 4) {
                        RuleSyntaxLine(summary: Shown.line(rule.summary, limit: 600))
                        if let note = rule.note, !note.isEmpty {
                            Text(verbatim: Shown.line(note, limit: 300))
                                .font(.system(size: 11.5))
                                .foregroundStyle(Theme.textSecondary)
                        }
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                }
            }
        }
    }

    private func notesSection(_ notes: String) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Notes")
            CredValetCard(padding: 14) {
                Text(verbatim: Shown.block(notes))
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textPrimary)
                    .lineSpacing(3)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private var usageSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "How to Use It")
            CredValetCard {
                let hints = UsageHints.hints(for: record)
                ForEach(Array(hints.enumerated()), id: \.element.id) { index, hint in
                    if index > 0 { Hairline() }
                    VStack(alignment: .leading, spacing: 6) {
                        Text(verbatim: hint.title)
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(Theme.textSecondary)
                        CopyableLine(
                            text: hint.command,
                            what: "line",
                            promptPrefix: hint.command.hasPrefix("\(Brand.cli) ") ? "$" : nil
                        )
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 11)
                }
            }
        }
    }

    private var timestampsFooter: some View {
        HStack(spacing: 8) {
            Text(verbatim: "Created \(Formatting.day(record.createdAt))")
            Text("·")
            Text(verbatim: "Changed \(Formatting.day(record.updatedAt))")
        }
        .font(.system(size: 11.5))
        .foregroundStyle(Theme.textTertiary)
        .padding(.horizontal, 2)
        .padding(.top, 2)
    }
}

/// Renders an access rule like `ask POST /v1/charges` with a semantic verb pill.
struct RuleSyntaxLine: View {
    let summary: String

    var body: some View {
        let parts = summary.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
        if let first = parts.first {
            let verb = String(first)
            let rest = parts.count > 1 ? String(parts[1]) : ""
            HStack(spacing: 8) {
                let tone = verbTone(verb)
                Text(verbatim: verb.uppercased())
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(tone.ink)
                    .padding(.horizontal, 6.5)
                    .padding(.vertical, 2.5)
                    .background(tone.soft, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                if !rest.isEmpty {
                    Text(verbatim: rest)
                        .font(.system(size: 12.5, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)
                        .textSelection(.enabled)
                        .lineLimit(2)
                        .truncationMode(.middle)
                }
            }
        } else {
            Text(verbatim: summary)
                .font(.system(size: 12.5, design: .monospaced))
                .foregroundStyle(Theme.textPrimary)
                .textSelection(.enabled)
        }
    }

    private func verbTone(_ verb: String) -> Tone {
        switch verb.lowercased() {
        case "allow": return .good
        case "ask": return .accent
        case "deny": return .danger
        default: return .neutral
        }
    }
}

/// A field that is not secret: its name, its value, and a button that copies it.
private struct PlainFieldRow: View {
    @Environment(AppStore.self) private var store
    let name: String
    let value: String

    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 8) {
                Text(verbatim: name)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Theme.textPrimary)
                Spacer(minLength: 8)
                Button {
                    store.copyText(value, saying: "Copied the value of \(name).")
                    copied = true
                    Task {
                        try? await Task.sleep(for: .seconds(1.4))
                        copied = false
                    }
                } label: {
                    HStack(spacing: 5) {
                        Glyph(copied ? .check : .copy, size: 14)
                        Text(copied ? "Copied" : "Copy")
                    }
                    .foregroundStyle(copied ? Theme.good : Theme.textSecondary)
                }
                .credValetButton(.ghost, size: .compact)
                .help("Copy")
                .accessibilityLabel("Copy the value of \(name)")
            }

            Text(verbatim: value)
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(Theme.textSecondary)
                .textSelection(.enabled)
                .lineLimit(4)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .padding(.horizontal, 14)
        .padding(.top, 9)
        .padding(.bottom, 14)
    }
}

/// A secret field: its name, dots where the value would be, and the controls to reveal, copy, or replace it.
private struct SecretFieldRow: View {
    @Environment(AppStore.self) private var store
    let record: RecordInfo
    let field: FieldInfo
    let reveal: RevealState
    var onReplace: () -> Void

    /// Always the same number of dots: the length of a secret is nobody's
    /// business either.
    private static let mask = String(repeating: "•", count: 12)

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: field.name)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)
                    if let updated = field.updatedAt {
                        Text(verbatim: "Set \(Formatting.day(updated))")
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.textSecondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                controls
            }

            HStack(spacing: 10) {
                Glyph(reveal.isRevealed(field.name) ? .eye : .lock, size: 14)
                    .foregroundStyle(reveal.isRevealed(field.name) ? Theme.caution : Theme.textTertiary)
                    .accessibilityHidden(true)

                value
                    .frame(maxWidth: .infinity, alignment: .leading)

                if reveal.isRevealed(field.name) {
                    Text("Auto-hides in 30s")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(Theme.caution)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Theme.cautionSoft, in: Capsule())
                }
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 38)
            .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(reveal.isRevealed(field.name) ? Theme.cautionLine : .clear, lineWidth: 1)
            )

            if record.writeOnce {
                GlyphLabel("Write once: this value can be used, but not shown or copied.", .eyeClosed, size: 13)
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.textSecondary)
            }
        }
        .padding(.horizontal, 14)
        .padding(.top, 10)
        .padding(.bottom, 14)
    }

    @ViewBuilder
    private var value: some View {
        switch reveal.values[field.name] {
        case .text(let text):
            RevealedSecretText(text: text)
        case .binary(let size):
            Text(verbatim: "Not text (\(Formatting.count(size, "byte")))")
                .font(.system(size: 12.5))
                .foregroundStyle(Theme.textSecondary)
        case nil:
            Text(verbatim: Self.mask)
                .font(.system(size: 15, weight: .medium))
                .tracking(2.5)
                .foregroundStyle(Theme.textSecondary)
                .accessibilityLabel("Hidden")
        }
    }

    @ViewBuilder
    private var controls: some View {
        HStack(spacing: 6) {
            if reveal.loading == field.name {
                ProgressView().controlSize(.small)
            }
            if !record.writeOnce {
                if reveal.isRevealed(field.name) {
                    Button {
                        reveal.hide(field.name)
                    } label: {
                        GlyphLabel("Hide", .eyeClosed)
                    }
                    .credValetButton(.secondary, size: .regular)
                } else {
                    Button {
                        show()
                    } label: {
                        GlyphLabel("Reveal", .eye)
                    }
                    .credValetButton(.secondary, size: .regular)
                    .disabled(reveal.loading != nil)
                    .help("Show the value for 30 seconds. Asks for Touch ID or your password.")
                }

                Button {
                    copy()
                } label: {
                    GlyphLabel("Copy", .copy)
                }
                .credValetButton(.secondary, size: .regular)
                .help("Copy the value. Asks for Touch ID or your password. The clipboard is cleared after 30 seconds.")
            }

            Button {
                onReplace()
            } label: {
                GlyphLabel("Replace…", .refreshDouble)
            }
            .credValetButton(.ghost, size: .regular)
            .help("Store a new value in place of this one.")
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    private func show() {
        let ref = record.ref
        let name = field.name
        let store = self.store
        Task {
            await reveal.reveal(name) { try await store.reveal(ref, field: name) }
        }
    }

    private func copy() {
        let ref = record.ref
        let name = field.name
        Task { await store.copyValue(of: ref, field: name) }
    }
}

/// A secret value while it is on screen.
///
/// It is there for the eyes of the person in front of the window and for
/// nothing else. The Copy button is the way to take it anywhere: that one
/// asks for a fingerprint, marks what it copies and clears it again.
struct RevealedSecretText: View {
    let text: String

    /// What a screen reader, and anything else that reads windows through
    /// accessibility, is given in place of the value.
    static let spokenLabel = "Secret value, shown on screen"

    var body: some View {
        Text(verbatim: Shown.block(text))
            .font(.system(size: 12.5, design: .monospaced))
            .foregroundStyle(Theme.textPrimary)
            .lineLimit(8)
            // Not selectable, and said here so that a view further out
            // cannot make it so. Text that can be selected can be copied
            // with Command-C, unmarked and never cleared, dragged out of
            // the window, and sent to Look Up, Services and Share. It is
            // also handed to accessibility as it stands, whatever is said
            // below.
            .textSelection(.disabled)
            // A program that operates the Mac for the person reads
            // windows through accessibility. The window is hidden from
            // screen capture while a value is shown, and that would be
            // worth little if the value could be read here instead. So
            // the text is replaced by an element that only says what it
            // is.
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Self.spokenLabel)
    }
}

/// Stores a new value for a secret field.
struct ReplaceSecretSheet: View {
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    let record: RecordInfo
    let field: FieldInfo

    @State private var text = ""
    @State private var expires = ""
    @State private var problem: String?
    @State private var clipboardHasText = false

    /// The record's date is about this value, so a new value needs a new
    /// date or has none.
    private var datesTheRecord: Bool { KeyDates.isMainSecret(field.name, of: record) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 11) {
                    IconBadge(icon: .refreshDouble, tone: .accent, size: 36, iconSize: 18)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: "Replace “\(field.name)”")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Text(verbatim: record.ref.path)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(Theme.textSecondary)
                    }
                }

                Text("The current value is overwritten and cannot be recovered. Existing approvals for this record remain unchanged.")
                    .font(.system(size: 12.5))
                    .foregroundStyle(Theme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)

                CredValetFieldBox {
                    SecureField("Paste or type the new value", text: $text)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13, design: .monospaced))
                        .onSubmit(save)
                }
                // A note, and no more: saving goes on as before.
                ProblemText(message: GuessableNote.text(typed: text, replacingIn: record))

                if datesTheRecord {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("When the new value expires")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Theme.textSecondary)
                        CredValetFieldBox {
                            TextField("", text: $expires, prompt: Text("never").foregroundStyle(Theme.textTertiary))
                                .textFieldStyle(.plain)
                                .font(.system(size: 12.5, design: .monospaced))
                                .onSubmit(save)
                        }
                        .frame(width: 170)
                        Text(verbatim: record.expiresAt == nil
                            ? KeyDates.fieldHint
                            : "The date noted now, \(KeyDates.field(record.expiresAt)), was the old value's and goes with it. \(KeyDates.fieldHint)")
                            .font(.system(size: 11))
                            .foregroundStyle(Theme.textTertiary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                ProblemText(message: problem)
            }
            .padding(20)

            Hairline()

            HStack(spacing: 8) {
                Button("Cancel", role: .cancel) { dismiss() }
                    .credValetButton(.ghost, size: .regular)
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button {
                    put(SecretInput(field: field.name, source: .clipboard))
                } label: {
                    GlyphLabel("Use Clipboard", .pasteClipboard)
                }
                .credValetButton(.secondary, size: .regular)
                .disabled(!clipboardHasText || store.isChanging)
                .help("Store what is on the clipboard, for a value with several lines. It is not shown, and the clipboard is cleared afterwards.")

                Button("Replace", action: save)
                    .credValetButton(.primary, size: .regular)
                    .keyboardShortcut(.defaultAction)
                    .disabled(SecretEntry.bytes(typed: text) == nil || store.isChanging)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 13)
            .background(Theme.panelFooterBg)
        }
        .frame(width: 470)
        .background(Theme.panelBg)
        .tint(Theme.accent)
        .onAppear { clipboardHasText = NSPasteboard.general.availableType(from: [.string]) != nil }
    }

    private func save() {
        guard let bytes = SecretEntry.bytes(typed: text) else { return }
        put(SecretInput(field: field.name, value: bytes))
    }

    /// Replaces the value, once the person has confirmed with a
    /// fingerprint or the password that they are the one replacing it.
    private func put(_ input: SecretInput) {
        problem = nil
        let typed = expires.trimmingCharacters(in: .whitespacesAndNewlines)
        var expiresAt: Date?
        if datesTheRecord, !typed.isEmpty {
            do {
                expiresAt = try Lifecycle.parseExpiry(typed)
            } catch {
                problem = CredValetError.wrap(error).message
                return
            }
        }
        Task {
            do {
                try await store.setSecret(record.ref, input, expiresAt: expiresAt)
                text = ""
                dismiss()
            } catch {
                problem = CredValetError.wrap(error).message
            }
        }
    }
}

/// The field whose value is being replaced.
struct ReplaceTarget: Identifiable {
    let field: FieldInfo
    var id: String { field.name }
}
