import AppKit
import KasaCore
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
                problem = KasaError.wrap(error).message
            }
        }
    }

    // MARK: Reading

    private var summary: some View {
        Form {
            Section {
                header
                ProblemText(message: problem ?? reveal.error)
            }
            fieldsSection
            destinationSection
            policySection
            if !record.rules.isEmpty { rulesSection }
            if let notes = record.notes, !notes.isEmpty {
                Section("Notes") {
                    Text(verbatim: Shown.block(notes))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            usageSection
            Section {
                LabeledContent("Created") { Text(verbatim: Formatting.day(record.createdAt)) }
                LabeledContent("Changed") { Text(verbatim: Formatting.day(record.updatedAt)) }
            }
        }
        .formStyle(.grouped)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: record.ref.path)
                    .font(.title2.weight(.semibold))
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                Button("Edit") { isEditing = true }
                Button("Delete…", role: .destructive) { isConfirmingDelete = true }
            }
            if let title = record.title, !title.isEmpty {
                Text(verbatim: Shown.line(title, limit: 200))
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 6) {
                Chip(text: record.kind.displayName, symbol: record.kind.symbol)
                if let service = record.service, !service.isEmpty {
                    Chip(text: ServiceCatalog.definition(id: service)?.name ?? Shown.line(service, limit: 60))
                }
                if let environment = record.environment, !environment.isEmpty {
                    Chip(text: Shown.line(environment, limit: 40))
                }
                ForEach(record.tags.prefix(6), id: \.self) { tag in
                    Chip(text: Shown.line(tag, limit: 40), symbol: "tag")
                }
            }
        }
    }

    private var fieldsSection: some View {
        Section("Fields") {
            if record.fields.isEmpty {
                Text("This record has no fields.")
                    .foregroundStyle(.secondary)
            }
            ForEach(record.fields, id: \.name) { field in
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

    private var destinationSection: some View {
        Section("Where the Secret May Be Sent") {
            LabeledContent("Hosts") {
                if record.hosts.isEmpty {
                    Text("None. It is never sent in a request.")
                        .foregroundStyle(.secondary)
                } else {
                    Text(verbatim: record.hosts.joined(separator: ", "))
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            LabeledContent("Attached as") {
                if let auth = record.auth, !auth.isEmpty {
                    Text(verbatim: Shown.line(auth.summary, limit: 600))
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                } else {
                    Text("Nothing. It is not attached to requests.")
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var policySection: some View {
        Section("How Agents May Use It") {
            explained(
                "Level", value: LevelInfo.title(record.level), symbol: LevelInfo.symbol(record.level),
                explanation: LevelInfo.explanation(record.level))
            explained(
                LevelInfo.handOverTitle, value: record.allowEnvironment ? "Yes" : "No", symbol: nil,
                explanation: LevelInfo.handOverExplanation)
            explained(
                LevelInfo.writeOnceTitle, value: record.writeOnce ? "Yes" : "No", symbol: nil,
                explanation: LevelInfo.writeOnceExplanation)
            LabeledContent("Usual variable name") {
                if let envName = record.envName, !envName.isEmpty {
                    Text(verbatim: envName)
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                } else {
                    Text("None").foregroundStyle(.secondary)
                }
            }
        }
    }

    private func explained(_ title: String, value: String, symbol: String?, explanation: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            LabeledContent {
                HStack(spacing: 5) {
                    if let symbol {
                        Image(systemName: symbol).accessibilityHidden(true)
                    }
                    Text(verbatim: value)
                }
            } label: {
                Text(verbatim: title)
            }
            Text(verbatim: explanation)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var rulesSection: some View {
        Section("Rules for This Record") {
            ForEach(Array(record.rules.enumerated()), id: \.offset) { item in
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: Shown.line(item.element.summary, limit: 600))
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                    if let note = item.element.note, !note.isEmpty {
                        Text(verbatim: Shown.line(note, limit: 300))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private var usageSection: some View {
        Section("How to Use It") {
            ForEach(UsageHints.hints(for: record)) { hint in
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: hint.title)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    CopyableLine(text: hint.command, what: "line")
                }
            }
        }
    }
}

/// A field that is not secret: its name, its value, and a button that
/// copies the value.
///
/// A short value stands on the line of its name, at the right as values do
/// in a form. A long one, a public key or an address with a path, goes
/// under the name and starts at the left edge, so that its lines read as
/// lines and not as a ragged column.
private struct PlainFieldRow: View {
    @Environment(AppStore.self) private var store
    let name: String
    let value: String

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(verbatim: name)
                Spacer(minLength: 16)
                text
                    .lineLimit(1)
                    .fixedSize()
                copyButton
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: name)
                HStack(alignment: .top, spacing: 8) {
                    text
                        .lineLimit(4)
                        .truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    copyButton
                }
            }
        }
    }

    private var text: some View {
        Text(verbatim: value)
            .font(.system(.callout, design: .monospaced))
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
    }

    private var copyButton: some View {
        Button {
            store.copyText(value, saying: "Copied the value of \(name).")
        } label: {
            Image(systemName: "doc.on.doc")
        }
        .buttonStyle(.borderless)
        .help("Copy")
        .accessibilityLabel("Copy the value of \(name)")
    }
}

/// A secret field: its name, dots where the value would be, and the two
/// ways to get at the value.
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
        VStack(alignment: .leading, spacing: 4) {
            LabeledContent {
                HStack(spacing: 8) {
                    value
                    Spacer(minLength: 4)
                    controls
                }
            } label: {
                VStack(alignment: .leading, spacing: 1) {
                    Text(verbatim: field.name)
                    if let updated = field.updatedAt {
                        Text(verbatim: "Set \(Formatting.day(updated))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if record.writeOnce {
                Text("Write once: this value can be used, but not shown or copied.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var value: some View {
        switch reveal.values[field.name] {
        case .text(let text):
            Text(verbatim: Shown.block(text))
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(8)
        case .binary(let size):
            Text(verbatim: "Not text (\(Formatting.count(size, "byte")))")
                .foregroundStyle(.secondary)
        case nil:
            Text(verbatim: Self.mask)
                .font(.system(.callout, design: .monospaced))
                .foregroundStyle(.secondary)
                .accessibilityLabel("Hidden")
        }
    }

    @ViewBuilder
    private var controls: some View {
        if reveal.loading == field.name {
            ProgressView().controlSize(.small)
        }
        if !record.writeOnce {
            if reveal.isRevealed(field.name) {
                Button("Hide") { reveal.hide(field.name) }
            } else {
                Button("Reveal") { show() }
                    .disabled(reveal.loading != nil)
                    .help("Show the value for 30 seconds. Asks for Touch ID or your password.")
            }
            Button("Copy") { copy() }
                .help("Copy the value. Asks for Touch ID or your password. The clipboard is cleared after 30 seconds.")
        }
        Button("Replace…", action: onReplace)
            .help("Store a new value in place of this one.")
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
        VStack(alignment: .leading, spacing: 12) {
            Text(verbatim: "Replace “\(field.name)” of \(record.ref.path)")
                .font(.headline)
            Text("The value stored now is overwritten and cannot be brought back. Approvals for this record stay as they are.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            SecureField("New value", text: $text)
                .textFieldStyle(.roundedBorder)
                .onSubmit(save)
            ProblemText(message: problem)
            HStack {
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Use the Clipboard") { put(SecretInput(field: field.name, source: .clipboard)) }
                    .disabled(!clipboardHasText || store.isChanging)
                    .help("Store what is on the clipboard, for a value with several lines. It is not shown, and the clipboard is cleared afterwards.")
                Button("Replace", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(SecretEntry.bytes(typed: text) == nil || store.isChanging)
            }
        }
        .padding(20)
        .frame(width: 460)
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
                problem = KasaError.wrap(error).message
            }
        }
    }
}

/// The field whose value is being replaced.
struct ReplaceTarget: Identifiable {
    let field: FieldInfo
    var id: String { field.name }
}
