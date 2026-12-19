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
            Hairline()

            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    heroHeader

                    if let message = problem ?? reveal.error {
                        ProblemText(message: message)
                    }

                    fieldsSection
                    destinationSection
                    policySection

                    if !record.rules.isEmpty {
                        rulesSection
                    }

                    if let notes = record.notes, !notes.isEmpty {
                        notesSection(notes)
                    }

                    usageSection
                    timestampsFooter
                }
                .padding(.horizontal, 28)
                .padding(.vertical, 24)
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
                HStack(spacing: 6) {
                    Image(systemName: copiedRef ? "checkmark" : "link")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(copiedRef ? Theme.emerald : Theme.textTertiary)
                    Text(verbatim: UsageHints.reference(record.ref))
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 5)
                .background(Theme.searchWellBg, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
            }
            .buttonStyle(.plain)
            .help("Copy safe credvalet:// reference")

            Spacer(minLength: 12)

            Button {
                isEditing = true
            } label: {
                Label("Edit", systemImage: "pencil")
            }
            .credValetButton(.secondary, size: .compact)

            Button {
                isConfirmingDelete = true
            } label: {
                Image(systemName: "trash")
                    .font(.system(size: 12, weight: .medium))
            }
            .credValetButton(.subtleDestructive, size: .compact)
            .help("Delete \(record.ref.path)…")
            .accessibilityLabel("Delete…")
        }
        .padding(.horizontal, 24)
        .frame(height: Theme.headerHeight)
    }

    private var heroHeader: some View {
        HStack(alignment: .top, spacing: 14) {
            RecordBadge(record: record, size: 44, iconSize: 19)
            .padding(.top, 2)

            VStack(alignment: .leading, spacing: 7) {
                RefPathText(ref: record.ref, fontSize: 19)
                    .textSelection(.enabled)

                if let title = record.title, !title.isEmpty {
                    Text(verbatim: Shown.line(title, limit: 200))
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: 6) {
                    Chip(text: record.kind.displayName, symbol: record.kind.symbol, tint: record.kind.tint)
                    if let service = record.service, !service.isEmpty {
                        Chip(
                            text: ServiceCatalog.definition(id: service)?.name ?? Shown.line(service, limit: 60),
                            tint: Theme.textSecondary
                        )
                    }
                    if let environment = record.environment, !environment.isEmpty {
                        Chip(text: Shown.line(environment, limit: 40), tint: Theme.emerald)
                    }
                    ForEach(record.tags.prefix(6), id: \.self) { tag in
                        Chip(text: Shown.line(tag, limit: 40), symbol: "tag", tint: Theme.textSecondary)
                    }
                }
                .padding(.top, 1)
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
                        if index > 0 { Hairline(color: Theme.subtleDivider) }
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
                        Image(systemName: "network.slash")
                            .font(.system(size: 12.5, weight: .medium))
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
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(Theme.textSecondary)
                            Spacer(minLength: 12)
                            if hasHosts {
                                HStack(spacing: 6) {
                                    ForEach(record.hosts, id: \.self) { host in
                                        Text(verbatim: host)
                                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                                            .foregroundStyle(Theme.textPrimary)
                                            .textSelection(.enabled)
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 3)
                                            .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                                            .overlay(
                                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                                    .strokeBorder(Theme.subtleDivider, lineWidth: 1)
                                            )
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

                        Hairline(color: Theme.subtleDivider)

                        HStack(alignment: .center, spacing: 12) {
                            Text("Attached as")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(Theme.textSecondary)
                            Spacer(minLength: 12)
                            if let auth = record.auth, !auth.isEmpty {
                                Text(verbatim: Shown.line(auth.summary, limit: 600))
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(Theme.textPrimary)
                                    .textSelection(.enabled)
                                    .lineLimit(2)
                                    .truncationMode(.middle)
                            } else {
                                Text("Not attached")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(Theme.textTertiary)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 11)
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
                        symbol: LevelInfo.symbol(record.level),
                        tint: record.level.tint
                    )
                }

                Hairline(color: Theme.subtleDivider)

                policyRow(
                    title: LevelInfo.handOverTitle,
                    explanation: LevelInfo.handOverExplanation
                ) {
                    Chip(
                        text: record.allowEnvironment ? "Yes" : "Vault only",
                        symbol: record.allowEnvironment ? "terminal" : "lock.shield",
                        tint: record.allowEnvironment ? Theme.amber : Theme.emerald
                    )
                }

                Hairline(color: Theme.subtleDivider)

                policyRow(
                    title: LevelInfo.writeOnceTitle,
                    explanation: LevelInfo.writeOnceExplanation
                ) {
                    Chip(
                        text: record.writeOnce ? "Enabled" : "No",
                        symbol: record.writeOnce ? "eye.slash" : nil,
                        tint: record.writeOnce ? Theme.accent : Theme.textTertiary
                    )
                }

                if let envName = record.envName, !envName.isEmpty {
                    Hairline(color: Theme.subtleDivider)
                    HStack(spacing: 12) {
                        Text("Usual variable name")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(Theme.textPrimary)
                        Spacer(minLength: 12)
                        Text(verbatim: envName)
                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                            .foregroundStyle(Theme.textPrimary)
                            .textSelection(.enabled)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(Theme.subtleDivider, lineWidth: 1)
                            )
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 11)
                }
            }
        }
    }

    private func policyRow<Badge: View>(
        title: String,
        explanation: String,
        @ViewBuilder badge: () -> Badge
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center, spacing: 10) {
                Text(verbatim: title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Theme.textPrimary)
                Spacer(minLength: 8)
                badge()
            }
            Text(verbatim: explanation)
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }

    private var rulesSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Rules for This Record")
            CredValetCard {
                ForEach(Array(record.rules.enumerated()), id: \.offset) { index, rule in
                    if index > 0 { Hairline(color: Theme.subtleDivider) }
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
                    if index > 0 { Hairline(color: Theme.subtleDivider) }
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
                Text(verbatim: verb.uppercased())
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(verbTint(verb))
                    .padding(.horizontal, 6.5)
                    .padding(.vertical, 2.5)
                    .background(verbTint(verb).opacity(0.13), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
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

    private func verbTint(_ verb: String) -> Color {
        switch verb.lowercased() {
        case "allow": return Theme.emerald
        case "ask": return Theme.amber
        case "deny": return Theme.crimson
        case "limit": return Theme.accent
        default: return Theme.textSecondary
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
                    .font(.system(size: 12.5, weight: .semibold))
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
                    HStack(spacing: 4) {
                        Image(systemName: copied ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 10.5, weight: .medium))
                        Text(copied ? "Copied" : "Copy")
                            .font(.system(size: 11.5, weight: .medium))
                    }
                    .foregroundStyle(copied ? Theme.emerald : Theme.textSecondary)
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
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(Theme.subtleDivider, lineWidth: 1)
                )
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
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
        VStack(alignment: .leading, spacing: 9) {
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading, spacing: 1.5) {
                    Text(verbatim: field.name)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)
                    if let updated = field.updatedAt {
                        Text(verbatim: "Set \(Formatting.day(updated))")
                            .font(.system(size: 11))
                            .foregroundStyle(Theme.textTertiary)
                    }
                }
                Spacer(minLength: 8)
                controls
            }

            HStack(spacing: 10) {
                Image(systemName: reveal.isRevealed(field.name) ? "eye" : "lock.fill")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(reveal.isRevealed(field.name) ? Theme.amber : Theme.textTertiary)
                    .accessibilityHidden(true)

                value
                    .frame(maxWidth: .infinity, alignment: .leading)

                if reveal.isRevealed(field.name) {
                    Text("Auto-hides in 30s")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(Theme.amber)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Theme.amberSoft, in: Capsule())
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)
            .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        reveal.isRevealed(field.name) ? Theme.amber.opacity(0.35) : Theme.subtleDivider,
                        lineWidth: 1
                    )
            )

            if record.writeOnce {
                Label("Write once: this value can be used, but not shown or copied.", systemImage: "eye.slash")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textSecondary)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    @ViewBuilder
    private var value: some View {
        switch reveal.values[field.name] {
        case .text(let text):
            Text(verbatim: Shown.block(text))
                .font(.system(size: 12.5, design: .monospaced))
                .foregroundStyle(Theme.textPrimary)
                .textSelection(.enabled)
                .lineLimit(8)
        case .binary(let size):
            Text(verbatim: "Not text (\(Formatting.count(size, "byte")))")
                .font(.system(size: 12.5))
                .foregroundStyle(Theme.textSecondary)
        case nil:
            Text(verbatim: Self.mask)
                .font(.system(size: 13, weight: .medium, design: .monospaced))
                .tracking(1.5)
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
                        Label("Hide", systemImage: "eye.slash")
                    }
                    .credValetButton(.secondary, size: .compact)
                } else {
                    Button {
                        show()
                    } label: {
                        Label("Reveal", systemImage: "eye")
                    }
                    .credValetButton(.secondary, size: .compact)
                    .disabled(reveal.loading != nil)
                    .help("Show the value for 30 seconds. Asks for Touch ID or your password.")
                }

                Button {
                    copy()
                } label: {
                    Label("Copy", systemImage: "doc.on.doc")
                }
                .credValetButton(.secondary, size: .compact)
                .help("Copy the value. Asks for Touch ID or your password. The clipboard is cleared after 30 seconds.")
            }

            Button {
                onReplace()
            } label: {
                Label("Replace…", systemImage: "arrow.triangle.2.circlepath")
            }
            .credValetButton(.ghost, size: .compact)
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

/// Stores a new value for a secret field.
struct ReplaceSecretSheet: View {
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    let record: RecordInfo
    let field: FieldInfo

    @State private var text = ""
    @State private var problem: String?
    @State private var clipboardHasText = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 11) {
                    IconBadge(symbol: "arrow.triangle.2.circlepath", tint: Theme.accent, size: 34, iconSize: 15)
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
                    Label("Use Clipboard", systemImage: "doc.on.clipboard")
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
        Task {
            do {
                try await store.setSecret(record.ref, input)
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
