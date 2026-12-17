import AppKit
import KasaCore
import KasaDaemon
import SwiftUI

// MARK: Approvals

/// The approvals in effect: who may use what without being asked again,
/// and until when.
struct ApprovalsPage: View {
    @Environment(AppStore.self) private var store
    @State private var isConfirmingRevokeAll = false

    var body: some View {
        Group {
            if store.grants.isEmpty {
                ContentUnavailableView {
                    Label("No Approvals in Effect", systemImage: "checkmark.shield")
                } description: {
                    Text("When you allow an agent to use a record for a while, it is listed here until it ends or you end it.")
                }
            } else {
                list
            }
        }
        .navigationTitle("Approvals")
        .toolbar {
            ToolbarItem {
                Button("Revoke All…") { isConfirmingRevokeAll = true }
                    .disabled(store.grants.isEmpty)
                    .help("End every approval now")
            }
        }
        .confirmationDialog("End every approval?", isPresented: $isConfirmingRevokeAll, titleVisibility: .visible) {
            Button("Revoke All", role: .destructive) { store.revokeAllGrants() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Agents will have to ask again before they use a record. Nothing else changes.")
        }
    }

    private var list: some View {
        List(store.grants) { grant in
            GrantRow(grant: grant) { store.revokeGrant(id: grant.id) }
        }
        .listStyle(.inset)
    }
}

/// One approval: the record, who may use it and how far that reaches, when
/// it ends, and the button that ends it now.
///
/// A row and not the line of a table: the button stays in sight however
/// narrow the window is, which a column at the end of a table does not.
private struct GrantRow: View {
    let grant: Grant
    var onRevoke: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: grant.ref.path)
                    .font(.system(.body, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(verbatim: GrantListing.line(grant))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .help(GrantListing.coversExplanation(grant))
            }
            Spacer(minLength: 12)
            // How long is left is what a person looks for. The clock time
            // is under it, for the one who wants to be exact.
            TimelineView(.periodic(from: .now, by: 20)) { context in
                VStack(alignment: .trailing, spacing: 3) {
                    Text(verbatim: "Ends \(Formatting.relative(grant.expiresAt, to: context.date))")
                    Text(verbatim: Formatting.day(grant.expiresAt))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .lineLimit(1)
                .fixedSize()
            }
            Button("Revoke", action: onRevoke)
                .help("End this approval now")
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .contain)
    }
}

// MARK: Activity

/// The audit log: every use, change and refusal, newest first.
struct ActivityPage: View {
    @Environment(AppStore.self) private var store
    @State private var rows: [ActivityRow] = []
    @State private var selection: ActivityRow.ID?
    @State private var verification: AuditVerification?
    @State private var isChecking = false

    var body: some View {
        VStack(spacing: 0) {
            verificationBar
            Divider()
            if rows.isEmpty {
                ContentUnavailableView(
                    "Nothing Logged Yet", systemImage: "list.bullet.rectangle",
                    description: Text("Every use of a record, every change and every refusal is written here."))
            } else {
                table
                if let row = rows.first(where: { $0.id == selection }) {
                    Divider()
                    ActivityDetail(row: row)
                }
            }
        }
        .navigationTitle("Activity")
        .task(id: store.revision) { await load() }
        // Checking reads the whole log. It waits for a quiet moment.
        .task(id: store.revision) {
            try? await Task.sleep(for: .seconds(verification == nil ? 0 : 2))
            guard !Task.isCancelled else { return }
            await check()
        }
    }

    private var verificationBar: some View {
        HStack(spacing: 8) {
            if let verification {
                Image(systemName: verification.intact ? "checkmark.seal.fill" : "exclamationmark.octagon.fill")
                    .foregroundStyle(verification.intact ? Color.green : Color.red)
                    .accessibilityHidden(true)
                Text(verbatim: ActivityListing.verificationLine(verification))
                    .foregroundStyle(verification.intact ? Color.primary : Color.red)
                    .lineLimit(2)
            } else {
                ProgressView().controlSize(.small)
                Text("Checking that the log was not altered…")
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            if rows.count >= ActivityListing.limit {
                Text(verbatim: "Showing the latest \(ActivityListing.limit) entries")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Button("Check Again") {
                Task { await check() }
            }
            .disabled(isChecking)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }

    /// The columns before the last are as wide as what they usually hold,
    /// and no wider: what is left goes to the last one. It says what was
    /// done, the operation and then the command or the request, which is
    /// the longest thing in a row. Picking a row shows all of it under the
    /// table.
    private var table: some View {
        Table(rows, selection: $selection) {
            TableColumn("Time") { row in
                Text(verbatim: row.time).lineLimit(1)
            }
            .width(min: 110, ideal: 135, max: 200)
            TableColumn("Outcome") { row in
                Label {
                    Text(verbatim: ActivityListing.title(row.outcome))
                } icon: {
                    Image(systemName: ActivityListing.symbol(row.outcome))
                }
                .foregroundStyle(ActivityListing.color(row.outcome))
            }
            .width(min: 90, ideal: 100, max: 120)
            TableColumn("Who") { row in
                Text(verbatim: row.who).lineLimit(1)
            }
            .width(min: 100, ideal: 165, max: 260)
            TableColumn("Records") { row in
                Text(verbatim: row.records)
                    .font(.system(.body, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .width(min: 100, ideal: 150, max: 260)
            TableColumn("What") { row in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(verbatim: row.operation)
                        .fontWeight(.medium)
                        .lineLimit(1)
                        .fixedSize()
                    Text(verbatim: row.what)
                        .lineLimit(2)
                }
            }
        }
    }

    private func load() async {
        guard let owner = store.owner else { return }
        let entries = await Task.detached { owner.auditEntries(limit: ActivityListing.limit) }.value
        rows = ActivityListing.rows(entries)
    }

    private func check() async {
        guard let owner = store.owner, !isChecking else { return }
        isChecking = true
        defer { isChecking = false }
        verification = await Task.detached { owner.verifyAudit() }.value
    }
}

/// One entry of the log in full.
///
/// A command or an address is often longer than a table cell, and what a
/// program did with a secret is not something to read with its end cut
/// off. The text can be selected and copied.
struct ActivityDetail: View {
    let row: ActivityRow

    var body: some View {
        ScrollView {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 5) {
                line("Time", row.moment)
                GridRow {
                    title("Outcome")
                    Label {
                        Text(verbatim: ActivityListing.title(row.outcome))
                    } icon: {
                        Image(systemName: ActivityListing.symbol(row.outcome))
                    }
                    .foregroundStyle(ActivityListing.color(row.outcome))
                }
                line("Operation", row.operation)
                line("Who", row.who)
                if !row.records.isEmpty { line("Records", row.records, monospaced: true) }
                if !row.what.isEmpty { line("What", row.what, monospaced: true) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
        }
        .frame(maxHeight: 170)
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("The selected entry")
    }

    private func title(_ text: String) -> some View {
        Text(verbatim: text)
            .foregroundStyle(.secondary)
            .gridColumnAlignment(.trailing)
    }

    private func line(_ name: String, _ value: String, monospaced: Bool = false) -> some View {
        GridRow {
            title(name)
            Text(verbatim: value)
                .font(monospaced ? .system(.callout, design: .monospaced) : .body)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

// MARK: Rules

/// The rules that apply to every record.
struct RulesPage: View {
    @Environment(AppStore.self) private var store
    @State private var form = RuleForm()
    @State private var problem: String?
    @State private var removing: GlobalRule?

    var body: some View {
        Form {
            Section {
                Text("A rule for all records blocks a kind of request, asks you every time, or limits how often it may happen, whichever record is used. Such rules can only take access away, never give it.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section("Rules") {
                if store.rules.isEmpty {
                    Text("There are no rules for all records.")
                        .foregroundStyle(.secondary)
                }
                ForEach(store.rules) { rule in
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: Shown.line(rule.rule.summary, limit: 600))
                                .font(.system(.body, design: .monospaced))
                                .textSelection(.enabled)
                            Text(verbatim: rule.host == "*" ? "on every host" : "on \(Shown.line(rule.host, limit: 200))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        Button("Remove…") { removing = rule }
                    }
                }
            }

            Section("Add a Rule") {
                TextField("Host", text: $form.host, prompt: Text(verbatim: "* for every host, or api.example.com"))
                TextField("Rule", text: $form.text, prompt: Text(verbatim: "deny DELETE /v1/**"))
                    .font(.system(.body, design: .monospaced))
                    .onSubmit(add)
                Text(verbatim: RuleForm.help)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                ProblemText(message: problem)
                HStack {
                    Spacer()
                    Button("Add Rule", action: add)
                        .disabled(form.text.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Rules")
        .confirmationDialog(
            "Remove this rule?",
            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
            titleVisibility: .visible, presenting: removing
        ) { rule in
            Button("Remove", role: .destructive) { remove(rule) }
            Button("Cancel", role: .cancel) {}
        } message: { rule in
            Text(verbatim: "“\(Shown.line(rule.summary, limit: 300))” stops applying. Removing a rule gives access back.")
        }
    }

    // A rule changes what every record may be used for, so adding or
    // removing one waits for a fingerprint or the password.

    private func add() {
        problem = nil
        Task {
            do {
                try await store.addRule(form)
                form.text = ""
            } catch {
                problem = KasaError.wrap(error).message
            }
        }
    }

    private func remove(_ rule: GlobalRule) {
        problem = nil
        Task {
            do {
                try await store.removeRule(id: rule.id)
            } catch {
                problem = KasaError.wrap(error).message
            }
        }
    }
}

// MARK: Settings

/// How long an approval lasts, the shortcut, where things are, and how to
/// connect agents.
struct SettingsPage: View {
    @Environment(AppStore.self) private var store
    let hotkeys: HotkeyController
    @State private var isRecording = false
    @State private var problem: String?

    var body: some View {
        Form {
            Section("Approvals") {
                Picker(
                    "“Allow for a while” lasts",
                    selection: Binding(get: { store.grantDuration }, set: { setDuration($0) })
                ) {
                    ForEach(GrantListing.durationChoices(including: store.grantDuration), id: \.self) { seconds in
                        Text(verbatim: Formatting.duration(seconds)).tag(seconds)
                    }
                }
                Text("How long an agent may keep using a record after you chose to allow it for a while. Approvals already given keep the length they were given with.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                ProblemText(message: problem)
            }

            Section("Shortcut") {
                LabeledContent("Open the search panel") {
                    HStack(spacing: 8) {
                        if isRecording {
                            Text("Press the new shortcut, or Escape to keep the old one")
                                .foregroundStyle(.secondary)
                        } else if let hotkey = hotkeys.setting.hotkey {
                            Text(verbatim: hotkey.display)
                                .font(.system(.body, design: .monospaced))
                                .accessibilityLabel(hotkey.spokenDisplay)
                        } else {
                            Text("Off").foregroundStyle(.secondary)
                        }
                        Button(isRecording ? "Cancel" : "Change…") { toggleRecording() }
                    }
                }
                HStack {
                    Spacer()
                    Button("Use \(Hotkey.standard.display)") { hotkeys.change(to: .standard) }
                        .disabled(hotkeys.setting == .standard || isRecording)
                        .accessibilityLabel("Use \(Hotkey.standard.spokenDisplay)")
                    Button("Turn Off") { hotkeys.change(to: .off) }
                        .disabled(hotkeys.setting == .off || isRecording)
                }
                if hotkeys.isRefused {
                    ProblemText(message: "The system did not accept this shortcut. Another app may be using it. Pick another one.")
                }
                Text("A shortcut needs Command, Control or Option. It works from any app.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .background(KeyDownMonitor(handler: record))

            Section("Where Things Are") {
                if let status = store.status {
                    location("Vault folder", status.home)
                    if let paths = store.paths {
                        location("Socket for clients", paths.socket.path)
                    }
                    location("SSH agent socket", status.sshAgentSocket ?? "Not running")
                    location("Proxy", status.proxyPort.map { "127.0.0.1:\($0)" } ?? "Not running")
                    location("Master key", status.keyProvider == "keychain" ? "In the keychain" : "In a file next to the vault (not safe)")
                    location("Approvals are answered", status.approver == "app" ? "Here, in the app" : status.approver)
                    location("Version", "\(status.version) (process \(status.processID))")
                }
            }

            Section("Agents") {
                Text("Run this once in a terminal. It teaches your coding agents to ask \(Brand.displayName) for credentials instead of reading them from files.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                CopyableLine(text: "\(Brand.cli) setup", what: "command")
                if let install = Self.installCommand {
                    Text("The \(Brand.cli) command is inside the app. To use it from a terminal, link it into a folder on your PATH. This asks for your password:")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    CopyableLine(text: install, what: "command")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
        .onDisappear {
            if isRecording { stopRecording() }
        }
    }

    private func location(_ title: String, _ value: String) -> some View {
        LabeledContent {
            Text(verbatim: value)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(2)
                .truncationMode(.middle)
        } label: {
            Text(verbatim: title)
        }
    }

    /// How to put the command line tool that ships inside the app on the
    /// PATH. Nil when the app does not run from a bundle that has one.
    private static let installCommand: String? = {
        let tool = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/\(Brand.cli)")
        guard FileManager.default.isExecutableFile(atPath: tool.path) else { return nil }
        let quoted = "'" + tool.path.replacingOccurrences(of: "'", with: "'\\''") + "'"
        // The folder is on every Mac's PATH, belongs to root, and is not
        // there on a new machine.
        return "sudo mkdir -p /usr/local/bin && sudo ln -sf \(quoted) /usr/local/bin/\(Brand.cli)"
    }()

    private func setDuration(_ seconds: TimeInterval) {
        problem = nil
        Task {
            do {
                try await store.setGrantDuration(seconds)
            } catch {
                problem = KasaError.wrap(error).message
            }
        }
    }

    private func toggleRecording() {
        if isRecording {
            stopRecording()
        } else {
            // The current shortcut would be swallowed by the system
            // before it could be pressed here again.
            hotkeys.suspend()
            isRecording = true
        }
    }

    private func stopRecording() {
        isRecording = false
        hotkeys.activate()
    }

    /// Takes the next key press as the new shortcut.
    private func record(_ event: NSEvent) -> Bool {
        guard isRecording else { return false }
        if event.keyCode == 53 {
            stopRecording()
            return true
        }
        guard let hotkey = Hotkey(
            keyCode: event.keyCode, flags: event.modifierFlags.intersection(.deviceIndependentFlagsMask),
            characters: event.charactersIgnoringModifiers)
        else {
            // Not usable as a shortcut. Keep waiting for one that is.
            NSSound.beep()
            return true
        }
        isRecording = false
        hotkeys.change(to: hotkey == .standard ? .standard : .custom(hotkey))
        return true
    }
}
