import AppKit
import CredValetCore
import SwiftUI

// MARK: Shared form primitives

/// A clean vertical field row inside a form card: crisp label above a recessed input.
private struct FormRow<Content: View>: View {
    let label: String
    var hint: String? = nil
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(verbatim: label)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Theme.textSecondary)
            content()
            if let hint {
                Text(verbatim: hint)
                    .font(.system(size: 11))
                    .foregroundStyle(Theme.textTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// A bordered text input consistent across all CredValet forms.
private struct CredValetTextInput: View {
    let placeholder: String
    @Binding var text: String
    var monospaced: Bool = false
    var disabled: Bool = false
    var onSubmit: (() -> Void)? = nil

    var body: some View {
        CredValetFieldBox {
            TextField("", text: $text, prompt: Text(verbatim: placeholder).foregroundStyle(Theme.textTertiary))
                .textFieldStyle(.plain)
                .font(.system(size: 12.5, design: monospaced ? .monospaced : .default))
                .foregroundStyle(Theme.textPrimary)
                .disabled(disabled)
                .onSubmit { onSubmit?() }
        }
        .opacity(disabled ? 0.6 : 1)
    }
}

/// Picks how a secret is attached to a request, and shows the recipe that results.
struct AuthEditor: View {
    @Binding var setting: AuthSetting

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("How it is sent")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Theme.textSecondary)
                Spacer(minLength: 10)
                Picker("", selection: $setting.form) {
                    ForEach(setting.availableForms) { form in
                        Text(verbatim: form.title).tag(form)
                    }
                }
                .labelsHidden()
                .frame(maxWidth: 220)
            }

            switch setting.form {
            case .header:
                HStack(spacing: 10) {
                    FormRow(label: "Header name") {
                        CredValetTextInput(placeholder: "X-API-Key", text: $setting.headerName, monospaced: true)
                    }
                    FormRow(label: "Prefix before secret") {
                        CredValetTextInput(placeholder: "optional", text: $setting.headerPrefix, monospaced: true)
                    }
                }
            case .query:
                FormRow(label: "Parameter name") {
                    CredValetTextInput(placeholder: "api_key", text: $setting.queryName, monospaced: true)
                }
            case .basic:
                FormRow(label: "User name") {
                    CredValetTextInput(placeholder: "the secret is the password", text: $setting.username)
                }
            case .pathPrefix:
                FormRow(label: "Path before the secret") {
                    CredValetTextInput(placeholder: "/bot", text: $setting.pathPrefix, monospaced: true)
                }
            case .none, .bearer, .preset:
                EmptyView()
            }

            Text(verbatim: Shown.line(setting.summary, limit: 600))
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
        }
    }
}

/// Picks a level and says what it means.
struct LevelPicker: View {
    @Binding var level: SecurityLevel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Level")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(Theme.textPrimary)
                Spacer(minLength: 10)
                Picker("", selection: $level) {
                    ForEach(SecurityLevel.allCases, id: \.self) { level in
                        Text(verbatim: LevelInfo.title(level)).tag(level)
                    }
                }
                .labelsHidden()
                .frame(maxWidth: 220)
            }
            Text(verbatim: LevelInfo.explanation(level))
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A switch with a line under it that says what it does.
struct ExplainedToggle: View {
    let title: String
    let explanation: String
    @Binding var isOn: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Toggle(isOn: $isOn) {
                Text(verbatim: title)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(Theme.textPrimary)
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            Text(verbatim: explanation)
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// What stands where the hosts would be, for a record of a kind that is
/// never sent in a request.
struct NeverSentNote: View {
    let kind: RecordKind
    /// True if the record has hosts or a recipe from when it was of
    /// another kind. Saving takes them away.
    let hadDestination: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Glyph(.wifiOff, size: 14)
                .foregroundStyle(Theme.textTertiary)
                .padding(.top, 1)
                .accessibilityHidden(true)
            Text(verbatim: LevelInfo.neverSent(kind, hadDestination: hadDestination))
                .font(.system(size: 12))
                .foregroundStyle(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// The plain fields of a record: names and values a client may read.
struct PlainFieldsEditor: View {
    @Binding var fields: [PlainFieldDraft]
    var onAdd: () -> Void
    var onRemove: (UUID) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ForEach($fields) { $field in
                HStack(spacing: 8) {
                    CredValetTextInput(placeholder: "name", text: $field.name, monospaced: true, disabled: field.required)
                        .frame(width: 145)
                    CredValetTextInput(placeholder: field.required ? "required" : "value", text: $field.value, monospaced: true)
                    Button {
                        onRemove(field.id)
                    } label: {
                        Glyph(.minusCircle, size: 16)
                            .foregroundStyle(field.required ? Theme.textTertiary.opacity(0.4) : Theme.textSecondary)
                    }
                    .buttonStyle(.plain)
                    .disabled(field.required)
                    .help("Remove this field")
                    .accessibilityLabel("Remove the field \(field.name)")
                }
            }

            HStack(spacing: 10) {
                Button {
                    onAdd()
                } label: {
                    GlyphLabel("Add Field", .plus)
                }
                .credValetButton(.secondary, size: .compact)

                Text("Plain fields are readable by agents (host, username, port).")
                    .font(.system(size: 11))
                    .foregroundStyle(Theme.textTertiary)
            }
            .padding(.top, 2)
        }
    }
}

// MARK: Editing a record

/// A record's details, editable in place.
struct RecordEditorView: View {
    @Environment(AppStore.self) private var store
    let record: RecordInfo
    /// Called with the saved record, or nil if nothing was saved.
    var onDone: (RecordInfo?) -> Void

    @State private var draft: RecordEditDraft
    @State private var problem: String?
    /// Changes that turn "write once" on, waiting for a confirmation.
    @State private var awaitingConfirmation: RecordChanges?

    init(record: RecordInfo, onDone: @escaping (RecordInfo?) -> Void) {
        self.record = record
        self.onDone = onDone
        _draft = State(initialValue: RecordEditDraft(record))
    }

    var body: some View {
        VStack(spacing: 0) {
            // Sticky top bar
            HStack(spacing: 10) {
                IconBadge(icon: draft.kind.icon, tone: .accent, size: 30, iconSize: 16)
                Text(verbatim: "Editing \(record.ref.path)")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                Button("Cancel", role: .cancel) { onDone(nil) }
                    .credValetButton(.ghost, size: .regular)
                    .keyboardShortcut(.cancelAction)
                Button("Save", action: save)
                    .credValetButton(.primary, size: .regular)
                    .keyboardShortcut(.defaultAction)
                    .disabled(store.isChanging)
            }
            .padding(.leading, 24)
            .padding(.trailing, 20)
            .frame(height: Theme.headerHeight)

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    ProblemText(message: problem)

                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Identity")
                        CredValetCard(padding: 14) {
                            VStack(alignment: .leading, spacing: 12) {
                                HStack(spacing: 10) {
                                    FormRow(label: "Name") {
                                        CredValetTextInput(placeholder: "myapp/stripe", text: $draft.name, monospaced: true)
                                    }
                                    FormRow(label: "Kind") {
                                        Picker("", selection: $draft.kind) {
                                            ForEach(RecordKind.allCases, id: \.self) { kind in
                                                Text(verbatim: kind.displayName).tag(kind)
                                            }
                                        }
                                        .labelsHidden()
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                    }
                                    .frame(width: 170)
                                }

                                FormRow(label: "Title") {
                                    CredValetTextInput(placeholder: "Short description (optional)", text: $draft.title)
                                }

                                FormRow(label: "Expires", hint: KeyDates.fieldHint) {
                                    CredValetTextInput(placeholder: "never", text: $draft.expires, monospaced: true)
                                        .frame(width: 170)
                                }

                                HStack(spacing: 10) {
                                    FormRow(label: "Service") {
                                        CredValetTextInput(placeholder: "optional", text: $draft.service)
                                    }
                                    FormRow(label: "Environment") {
                                        CredValetTextInput(placeholder: "prod, staging, dev", text: $draft.environment)
                                    }
                                    FormRow(label: "Tags") {
                                        CredValetTextInput(placeholder: "billing, ci", text: $draft.tags)
                                    }
                                }
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Plain Fields")
                        CredValetCard(padding: 14) {
                            PlainFieldsEditor(
                                fields: $draft.fields,
                                onAdd: { draft.addField() },
                                onRemove: { draft.removeField(id: $0) }
                            )
                        }
                    }

                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(
                            title: "Where the Secret May Be Sent",
                            trailing: draft.kind.isSentInRequests ? "Optional" : nil
                        )
                        CredValetCard(padding: 14) {
                            if draft.kind.isSentInRequests {
                                VStack(alignment: .leading, spacing: 12) {
                                    FormRow(
                                        label: "Allowed hosts",
                                        hint: "Optional. Leave blank if you are not sure yet. Until both a host and how it is sent are set, the secret is not sent in HTTP requests."
                                    ) {
                                        CredValetTextInput(
                                            placeholder: "api.example.com, *.example.org",
                                            text: $draft.hosts,
                                            monospaced: true
                                        )
                                    }
                                    Hairline()
                                    AuthEditor(setting: $draft.auth)
                                }
                            } else {
                                NeverSentNote(kind: draft.kind, hadDestination: !record.hosts.isEmpty || record.auth != nil)
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "How Agents May Use It")
                        CredValetCard(padding: 14) {
                            VStack(alignment: .leading, spacing: 12) {
                                LevelPicker(level: $draft.level)
                                Hairline()
                                ExplainedToggle(
                                    title: LevelInfo.handOverTitle,
                                    explanation: LevelInfo.handOverExplanation,
                                    isOn: $draft.allowEnvironment
                                )
                                Hairline()
                                ExplainedToggle(
                                    title: LevelInfo.writeOnceTitle,
                                    explanation: record.writeOnce
                                        ? "This record is write once. That cannot be taken back."
                                        : LevelInfo.writeOnceExplanation,
                                    isOn: $draft.writeOnce
                                )
                                .disabled(record.writeOnce)
                                Hairline()
                                FormRow(label: "Usual variable name") {
                                    CredValetTextInput(placeholder: "STRIPE_SECRET_KEY", text: $draft.envName, monospaced: true)
                                }
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Rules for This Record")
                        CredValetCard(padding: 14) {
                            VStack(alignment: .leading, spacing: 8) {
                                TextEditor(text: $draft.rules)
                                    .font(.system(size: 12, design: .monospaced))
                                    .scrollContentBackground(.hidden)
                                    .padding(8)
                                    .frame(minHeight: 68)
                                    .background(Theme.inputBg, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                                            .strokeBorder(Theme.inputBorder, lineWidth: 1)
                                    )
                                Text(verbatim: RuleForm.recordHelp)
                                    .font(.system(size: 11))
                                    .foregroundStyle(Theme.textTertiary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Notes")
                        CredValetCard(padding: 14) {
                            TextEditor(text: $draft.notes)
                                .font(.system(size: 12.5))
                                .scrollContentBackground(.hidden)
                                .padding(8)
                                .frame(minHeight: 64)
                                .background(Theme.inputBg, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                                        .strokeBorder(Theme.inputBorder, lineWidth: 1)
                                )
                        }
                    }

                    Text("Changing hosts, auth recipe, security level, rules, or fields ends active approvals for this record.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.textTertiary)
                        .padding(.horizontal, 2)
                }
                .padding(.horizontal, 28)
                .padding(.vertical, 20)
                .frame(maxWidth: 720, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Theme.canvasBg)
        .alert(
            "Make this record write once?",
            isPresented: Binding(
                get: { awaitingConfirmation != nil },
                set: { if !$0 { awaitingConfirmation = nil } })
        ) {
            Button("Make Write Once", role: .destructive) {
                if let changes = awaitingConfirmation { commit(changes) }
                awaitingConfirmation = nil
            }
            Button("Cancel", role: .cancel) { awaitingConfirmation = nil }
        } message: {
            Text(verbatim: LevelInfo.writeOnceConfirmation)
        }
    }

    private func save() {
        do {
            let changes = try draft.changes(from: record)
            guard !changes.isEmpty else {
                onDone(nil)
                return
            }
            if changes.writeOnce == true {
                awaitingConfirmation = changes
            } else {
                commit(changes)
            }
        } catch {
            problem = CredValetError.wrap(error).message
        }
    }

    /// Saves, once the person has confirmed with a fingerprint or the
    /// password that the change is theirs. The form stays up meanwhile,
    /// and stays up with the reason if they do not.
    private func commit(_ changes: RecordChanges) {
        problem = nil
        Task {
            do {
                onDone(try await store.edit(record.ref, changes))
            } catch {
                problem = CredValetError.wrap(error).message
            }
        }
    }
}

// MARK: Adding a record

/// The form for a new record.
struct AddRecordSheet: View {
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    /// Called with the record that was added.
    var onAdded: (RecordInfo) -> Void

    @State private var form = AddRecordForm()
    @State private var problem: String?
    @State private var clipboardHasText = false
    @State private var isConfirmingWriteOnce = false

    private static let services = ServiceCatalog.all.sorted {
        $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
    }

    var body: some View {
        VStack(spacing: 0) {
            // Sheet Header
            HStack(spacing: 11) {
                IconBadge(icon: form.kind.icon, tone: .accent, size: 36, iconSize: 18)
                VStack(alignment: .leading, spacing: 1) {
                    Text("New Record")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(Theme.textPrimary)
                    Text("Store a credential in your vault so agents can use it without reading it.")
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.textSecondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 15)
            .background(Theme.panelBg)

            Hairline()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    nameSection
                    secretSection

                    if form.isSentInRequests {
                        destinationSection
                    } else if form.valueSource != .generateSSHKey {
                        VStack(alignment: .leading, spacing: 0) {
                            CredValetSectionHeader(title: "Where the Secret May Be Sent")
                            CredValetCard(padding: 14) {
                                NeverSentNote(kind: form.kind, hadDestination: false)
                            }
                        }
                    }

                    policySection

                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Plain Fields")
                        CredValetCard(padding: 14) {
                            PlainFieldsEditor(
                                fields: $form.fields,
                                onAdd: { form.addField() },
                                onRemove: { form.removeField(id: $0) }
                            )
                        }
                    }

                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Details")
                        CredValetCard(padding: 14) {
                            VStack(alignment: .leading, spacing: 12) {
                                FormRow(label: "Title") {
                                    CredValetTextInput(placeholder: "Short description (optional)", text: $form.title)
                                }
                                FormRow(label: "Expires", hint: KeyDates.fieldHint) {
                                    CredValetTextInput(placeholder: "never", text: $form.expires, monospaced: true)
                                        .frame(width: 170)
                                }
                                FormRow(label: "Notes") {
                                    CredValetFieldBox {
                                        TextField(
                                            "",
                                            text: $form.notes,
                                            prompt: Text("Optional notes").foregroundStyle(Theme.textTertiary),
                                            axis: .vertical
                                        )
                                        .textFieldStyle(.plain)
                                        .font(.system(size: 12.5))
                                        .lineLimit(2...5)
                                    }
                                }
                            }
                        }
                    }
                }
                .padding(20)
            }
            .background(Theme.canvasBg)

            Hairline()

            HStack(alignment: .center, spacing: 10) {
                if let problem {
                    HStack(spacing: 6) {
                        Glyph(.warningTriangle, size: 14, line: 1.5)
                            .accessibilityHidden(true)
                        Text(verbatim: problem)
                            .font(.system(size: 11.5, weight: .medium))
                            .lineLimit(2)
                    }
                    .foregroundStyle(Theme.caution)
                }
                Spacer(minLength: 8)
                Button("Cancel", role: .cancel) { dismiss() }
                    .credValetButton(.ghost, size: .regular)
                    .keyboardShortcut(.cancelAction)
                Button("Add Record", action: add)
                    .credValetButton(.primary, size: .regular)
                    .keyboardShortcut(.defaultAction)
                    .disabled(store.isChanging)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 13)
            .background(Theme.panelFooterBg)
        }
        .frame(width: 580, height: 660)
        .tint(Theme.accent)
        .onAppear(perform: lookAtClipboard)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            lookAtClipboard()
        }
        .alert("Make this record write once?", isPresented: $isConfirmingWriteOnce) {
            Button("Make Write Once", role: .destructive) { form.writeOnce = true }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: LevelInfo.writeOnceConfirmation)
        }
    }

    // MARK: Sections

    private var nameSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Record")
            CredValetCard(padding: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    FormRow(label: "Name", hint: nameHint) {
                        CredValetTextInput(
                            placeholder: "myapp/stripe",
                            text: Binding(
                                get: { form.name },
                                set: {
                                    form.name = $0
                                    form.nameChanged()
                                }),
                            monospaced: true
                        )
                    }

                    HStack(spacing: 12) {
                        FormRow(label: "Service") {
                            Picker(
                                "",
                                selection: Binding(get: { form.serviceID }, set: { form.choose(serviceID: $0) })
                            ) {
                                NoServiceMenuLabel(kind: form.kind).tag(String?.none)
                                Divider()
                                ForEach(Self.services, id: \.id) { service in
                                    ServiceMenuLabel(service: service).tag(Optional(service.id))
                                }
                            }
                            .labelsHidden()
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }

                        FormRow(label: "Kind") {
                            Picker("", selection: Binding(get: { form.kind }, set: { form.choose(kind: $0) })) {
                                ForEach(RecordKind.allCases, id: \.self) { kind in
                                    Text(verbatim: kind.displayName).tag(kind)
                                }
                            }
                            .labelsHidden()
                            .disabled(form.valueSource == .generateSSHKey)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }

                    if form.service == nil, form.valueSource != .generateSSHKey {
                        FormRow(label: "Custom service name") {
                            CredValetTextInput(placeholder: "optional", text: $form.customService)
                        }
                    }
                }
            }
        }
    }

    private var nameHint: String {
        if let service = form.service {
            return "Hosts and auth recipe prefilled from CredValet's catalog for \(service.name)."
        }
        return "Format as project/service — records group automatically under their project."
    }

    private var secretSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Secret")
            CredValetCard(padding: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    // Clean segmented source selector
                    HStack(spacing: 6) {
                        ForEach(form.availableSources) { source in
                            let selected = form.valueSource == source
                            Button {
                                form.choose(source: source)
                            } label: {
                                HStack(spacing: 6) {
                                    Glyph(sourceIcon(source), size: 14)
                                    Text(verbatim: sourceShortTitle(source))
                                        .font(.system(size: 12.5, weight: selected ? .semibold : .medium))
                                }
                                .foregroundStyle(selected ? Theme.accent : Theme.textSecondary)
                                .padding(.horizontal, 10)
                                .frame(maxWidth: .infinity)
                                .frame(height: 30)
                                .background(
                                    selected ? Theme.accentSoft : Theme.wellBg,
                                    in: RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous)
                                )
                                .contentShape(RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous))
                            }
                            .buttonStyle(.plain)
                        }
                    }

                    switch form.valueSource {
                    case .typed:
                        CredValetFieldBox {
                            SecureField(
                                "",
                                text: $form.value,
                                prompt: Text("Paste or type the key, token, or password").foregroundStyle(Theme.textTertiary)
                            )
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                        }
                        // A note, and no more: saving goes on as before.
                        ProblemText(message: form.guessableNote)
                    case .clipboard:
                        HStack(alignment: .top, spacing: 8) {
                            Glyph(clipboardHasText ? .checkCircle : .warningTriangle, size: 15, line: 1.5)
                                .foregroundStyle(clipboardHasText ? Theme.good : Theme.caution)
                                .accessibilityHidden(true)
                            Text(clipboardHasText
                                ? "Clipboard text ready. It will be stored directly without being shown, and the clipboard cleared afterwards."
                                : "No text on the clipboard right now. Copy the secret value, then return here.")
                                .font(.system(size: 12))
                                .foregroundStyle(clipboardHasText ? Theme.textSecondary : Theme.caution)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            clipboardHasText ? Theme.goodSoft : Theme.cautionSoft,
                            in: RoundedRectangle(cornerRadius: 9, style: .continuous)
                        )
                    case .generateSSHKey:
                        Text("A new Ed25519 key is generated inside the vault. The private half never leaves it; the public key is shown on the record.")
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.textSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    case .none:
                        Text("No secret stored directly (for servers accessed via a key kept in another record).")
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.textSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }

    private func sourceIcon(_ source: AddRecordForm.ValueSource) -> Icon {
        switch source {
        case .typed: return .passwordCursor
        case .clipboard: return .pasteClipboard
        case .generateSSHKey: return .terminal
        case .none: return .minusCircle
        }
    }

    private func sourceShortTitle(_ source: AddRecordForm.ValueSource) -> String {
        switch source {
        case .typed: return "Type / Paste"
        case .clipboard: return "Clipboard"
        case .generateSSHKey: return "Generate SSH"
        case .none: return "No Secret"
        }
    }

    private var destinationSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Where the Secret May Be Sent", trailing: "Optional")
            CredValetCard(padding: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    FormRow(label: "Allowed hosts", hint: form.hostsHint) {
                        CredValetTextInput(
                            placeholder: form.hostsPlaceholder,
                            text: edited(\.hosts),
                            monospaced: true
                        )
                    }
                    Hairline()
                    AuthEditor(setting: edited(\.auth))
                }
            }
        }
    }

    private var policySection: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "How Agents May Use It")
            CredValetCard(padding: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    LevelPicker(level: $form.level)
                    Hairline()
                    ExplainedToggle(
                        title: LevelInfo.handOverTitle,
                        explanation: LevelInfo.handOverExplanation,
                        isOn: $form.allowEnvironment
                    )
                    Hairline()
                    ExplainedToggle(
                        title: LevelInfo.writeOnceTitle,
                        explanation: LevelInfo.writeOnceExplanation,
                        isOn: Binding(
                            get: { form.writeOnce },
                            set: { isOn in
                                // Turning it on is a promise that cannot be taken
                                // back, so it is asked about first.
                                if isOn {
                                    isConfirmingWriteOnce = true
                                } else {
                                    form.writeOnce = false
                                }
                            })
                    )
                    if form.valueSource != .generateSSHKey {
                        Hairline()
                        FormRow(label: "Usual variable name") {
                            CredValetTextInput(placeholder: "STRIPE_SECRET_KEY", text: edited(\.envName), monospaced: true)
                        }
                    }
                }
            }
        }
    }

    // MARK: Actions

    /// A binding that tells the form the person changed something a
    /// service had filled in.
    private func edited<Value>(_ keyPath: WritableKeyPath<AddRecordForm, Value>) -> Binding<Value> {
        Binding(get: { form[keyPath: keyPath] }, set: { form.edit(keyPath, to: $0) })
    }

    private func lookAtClipboard() {
        clipboardHasText = NSPasteboard.general.availableType(from: [.string]) != nil
    }

    /// Adds the record, once the person has confirmed with a fingerprint
    /// or the password that they are the one adding it. The form keeps
    /// what was entered until then.
    private func add() {
        problem = nil
        let submission: AddRecordForm.Submission
        do {
            submission = try form.submission(existing: store.records.map(\.ref))
        } catch {
            problem = CredValetError.wrap(error).message
            return
        }
        Task {
            do {
                let record = try await store.add(submission)
                form.value = ""
                dismiss()
                onAdded(record)
            } catch {
                problem = CredValetError.wrap(error).message
            }
        }
    }
}
