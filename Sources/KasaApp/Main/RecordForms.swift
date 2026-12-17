import AppKit
import KasaCore
import SwiftUI

// MARK: Shared parts

/// Picks how a secret is attached to a request, and shows the recipe that
/// results.
struct AuthEditor: View {
    @Binding var setting: AuthSetting

    var body: some View {
        Picker("How it is sent", selection: $setting.form) {
            ForEach(setting.availableForms) { form in
                Text(verbatim: form.title).tag(form)
            }
        }
        switch setting.form {
        case .header:
            TextField("Header name", text: $setting.headerName, prompt: Text(verbatim: "X-API-Key"))
            TextField("Text before the secret", text: $setting.headerPrefix, prompt: Text(verbatim: "none"))
        case .query:
            TextField("Parameter name", text: $setting.queryName, prompt: Text(verbatim: "api_key"))
        case .basic:
            TextField("User name", text: $setting.username, prompt: Text(verbatim: "the secret is the password"))
        case .pathPrefix:
            TextField("Path before the secret", text: $setting.pathPrefix, prompt: Text(verbatim: "/bot"))
        case .none, .bearer, .preset:
            EmptyView()
        }
        Text(verbatim: Shown.line(setting.summary, limit: 600))
            .font(.system(.caption, design: .monospaced))
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Picks a level and says what it means.
struct LevelPicker: View {
    @Binding var level: SecurityLevel

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Picker("Level", selection: $level) {
                ForEach(SecurityLevel.allCases, id: \.self) { level in
                    Text(verbatim: LevelInfo.title(level)).tag(level)
                }
            }
            Text(verbatim: LevelInfo.explanation(level))
                .font(.caption)
                .foregroundStyle(.secondary)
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
        VStack(alignment: .leading, spacing: 3) {
            Toggle(isOn: $isOn) {
                Text(verbatim: title)
            }
            Text(verbatim: explanation)
                .font(.caption)
                .foregroundStyle(.secondary)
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
        Text(verbatim: LevelInfo.neverSent(kind, hadDestination: hadDestination))
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// The plain fields of a record: names and values a client may read.
struct PlainFieldsEditor: View {
    @Binding var fields: [PlainFieldDraft]
    var onAdd: () -> Void
    var onRemove: (UUID) -> Void

    var body: some View {
        ForEach($fields) { $field in
            HStack(spacing: 8) {
                TextField("Name", text: $field.name, prompt: Text(verbatim: "name"))
                    .frame(width: 150)
                    .disabled(field.required)
                TextField("Value", text: $field.value, prompt: Text(verbatim: field.required ? "needed" : "value"))
                Button {
                    onRemove(field.id)
                } label: {
                    Image(systemName: "minus.circle")
                }
                .buttonStyle(.borderless)
                .disabled(field.required)
                .help("Remove this field")
                .accessibilityLabel("Remove the field \(field.name)")
            }
            .labelsHidden()
        }
        Button("Add a Field", action: onAdd)
        Text("Plain fields are not secret. A client can read them: a user name, a host, a port.")
            .font(.caption)
            .foregroundStyle(.secondary)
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
        Form {
            Section {
                HStack {
                    Text(verbatim: "Editing \(record.ref.path)")
                        .font(.title3.weight(.semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 8)
                    Button("Cancel", role: .cancel) { onDone(nil) }
                        .keyboardShortcut(.cancelAction)
                    Button("Save", action: save)
                        .keyboardShortcut(.defaultAction)
                        .disabled(store.isChanging)
                }
                ProblemText(message: problem)
            }

            Section("Name and Kind") {
                TextField("Name", text: $draft.name, prompt: Text(verbatim: "myapp/stripe"))
                TextField("Title", text: $draft.title, prompt: Text(verbatim: "optional"))
                Picker("Kind", selection: $draft.kind) {
                    ForEach(RecordKind.allCases, id: \.self) { kind in
                        Text(verbatim: kind.displayName).tag(kind)
                    }
                }
                TextField("Service", text: $draft.service, prompt: Text(verbatim: "optional"))
                TextField("Environment", text: $draft.environment, prompt: Text(verbatim: "prod, staging, …"))
                TextField("Tags", text: $draft.tags, prompt: Text(verbatim: "separated by commas"))
            }

            Section("Fields") {
                PlainFieldsEditor(
                    fields: $draft.fields, onAdd: { draft.addField() }, onRemove: { draft.removeField(id: $0) })
            }

            Section("Where the Secret May Be Sent") {
                if draft.kind.isSentInRequests {
                    TextField("Hosts", text: $draft.hosts, prompt: Text(verbatim: "api.example.com, *.example.org"))
                    AuthEditor(setting: $draft.auth)
                } else {
                    NeverSentNote(kind: draft.kind, hadDestination: !record.hosts.isEmpty || record.auth != nil)
                }
            }

            Section("How Agents May Use It") {
                LevelPicker(level: $draft.level)
                ExplainedToggle(
                    title: LevelInfo.handOverTitle, explanation: LevelInfo.handOverExplanation,
                    isOn: $draft.allowEnvironment)
                ExplainedToggle(
                    title: LevelInfo.writeOnceTitle,
                    explanation: record.writeOnce
                        ? "This record is write once. That cannot be taken back."
                        : LevelInfo.writeOnceExplanation,
                    isOn: $draft.writeOnce)
                .disabled(record.writeOnce)
                TextField("Usual variable name", text: $draft.envName, prompt: Text(verbatim: "STRIPE_SECRET_KEY"))
            }

            Section("Rules for This Record") {
                TextEditor(text: $draft.rules)
                    .font(.system(.callout, design: .monospaced))
                    .frame(minHeight: 60)
                Text(verbatim: RuleForm.recordHelp)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section("Notes") {
                TextEditor(text: $draft.notes)
                    .frame(minHeight: 60)
            }

            Section {
                Text("Changing the hosts, how the secret is sent, the level, the rules or a field ends the approvals given for this record. They were given for the record as it was.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .formStyle(.grouped)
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
            problem = KasaError.wrap(error).message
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
                problem = KasaError.wrap(error).message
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
            Form {
                nameSection
                secretSection
                if form.isSentInRequests {
                    destinationSection
                } else if form.valueSource != .generateSSHKey {
                    Section("Where the Secret May Be Sent") {
                        NeverSentNote(kind: form.kind, hadDestination: false)
                    }
                }
                policySection
                Section("Fields") {
                    PlainFieldsEditor(
                        fields: $form.fields, onAdd: { form.addField() }, onRemove: { form.removeField(id: $0) })
                }
                Section("More") {
                    TextField("Title", text: $form.title, prompt: Text(verbatim: "optional"))
                    TextField("Notes", text: $form.notes, prompt: Text(verbatim: "optional"), axis: .vertical)
                        .lineLimit(2...5)
                }
            }
            .formStyle(.grouped)

            Divider()
            HStack(alignment: .center, spacing: 10) {
                ProblemText(message: problem)
                Spacer(minLength: 8)
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Add Record", action: add)
                    .keyboardShortcut(.defaultAction)
                    .disabled(store.isChanging)
            }
            .padding(14)
        }
        .frame(width: 580, height: 660)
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
        Section {
            TextField(
                "Name",
                text: Binding(
                    get: { form.name },
                    set: {
                        form.name = $0
                        form.nameChanged()
                    }),
                prompt: Text(verbatim: "myapp/stripe"))
            Picker(
                "Service",
                selection: Binding(get: { form.serviceID }, set: { form.choose(serviceID: $0) })
            ) {
                Text("None of these").tag(String?.none)
                Divider()
                ForEach(Self.services, id: \.id) { service in
                    Text(verbatim: service.name).tag(Optional(service.id))
                }
            }
            if form.service == nil, form.valueSource != .generateSSHKey {
                TextField("Service name", text: $form.customService, prompt: Text(verbatim: "optional"))
            }
            Picker("Kind", selection: Binding(get: { form.kind }, set: { form.choose(kind: $0) })) {
                ForEach(RecordKind.allCases, id: \.self) { kind in
                    Text(verbatim: kind.displayName).tag(kind)
                }
            }
            .disabled(form.valueSource == .generateSSHKey)
        } header: {
            Text("Record")
        } footer: {
            Text(verbatim: nameHint)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var nameHint: String {
        if let service = form.service {
            return "The hosts and the way the key is sent below come from what \(Brand.displayName) knows about \(service.name)."
        }
        return "Write the name as project/service. Records are listed under their project."
    }

    private var secretSection: some View {
        Section("Secret") {
            Picker(
                "Value",
                selection: Binding(get: { form.valueSource }, set: { form.choose(source: $0) })
            ) {
                ForEach(form.availableSources) { source in
                    Text(verbatim: source.title).tag(source)
                }
            }
            .pickerStyle(.radioGroup)

            switch form.valueSource {
            case .typed:
                SecureField("Value", text: $form.value, prompt: Text(verbatim: "the key, token or password"))
            case .clipboard:
                // Whether there is text is all that is looked at here.
                // The daemon reads the clipboard when the record is added.
                Text(clipboardHasText
                    ? "There is text on the clipboard. It is stored when you add the record, without being shown, and the clipboard is cleared afterwards."
                    : "There is no text on the clipboard right now. Copy the value, then come back.")
                    .font(.callout)
                    .foregroundStyle(clipboardHasText ? Color.secondary : Color.orange)
                    .fixedSize(horizontal: false, vertical: true)
            case .generateSSHKey:
                Text("A new Ed25519 key is made inside the vault. The private half never leaves it; the public half is shown on the record for you to put on servers.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            case .none:
                Text("The record holds no secret of its own, such as a server that is reached with a key kept in another record.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var destinationSection: some View {
        Section("Where the Secret May Be Sent") {
            TextField("Hosts", text: edited(\.hosts), prompt: Text(verbatim: "api.example.com, *.example.org"))
            AuthEditor(setting: edited(\.auth))
        }
    }

    private var policySection: some View {
        Section("How Agents May Use It") {
            LevelPicker(level: $form.level)
            ExplainedToggle(
                title: LevelInfo.handOverTitle, explanation: LevelInfo.handOverExplanation,
                isOn: $form.allowEnvironment)
            ExplainedToggle(
                title: LevelInfo.writeOnceTitle, explanation: LevelInfo.writeOnceExplanation,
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
                    }))
            if form.valueSource != .generateSSHKey {
                TextField("Usual variable name", text: edited(\.envName), prompt: Text(verbatim: "STRIPE_SECRET_KEY"))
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
            problem = KasaError.wrap(error).message
            return
        }
        Task {
            do {
                let record = try await store.add(submission)
                form.value = ""
                dismiss()
                onAdded(record)
            } catch {
                problem = KasaError.wrap(error).message
            }
        }
    }
}
