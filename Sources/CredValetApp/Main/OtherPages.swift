import AppKit
import CredValetCore
import CredValetDaemon
import SwiftUI

// MARK: Shared Page Header

private struct PageHeader<Trailing: View>: View {
    let title: String
    var subtitle: String? = nil
    @ViewBuilder var trailing: () -> Trailing

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: title)
                    .font(.system(size: 17, weight: .bold))
                    .tracking(-0.2)
                    .foregroundStyle(Theme.textPrimary)
                if let subtitle {
                    Text(verbatim: subtitle)
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.textSecondary)
                }
            }
            Spacer(minLength: 12)
            trailing()
        }
        .padding(.leading, 24)
        .padding(.trailing, 20)
        .frame(height: Theme.headerHeight + 4)
        .background(Theme.canvasBg)
    }
}

// MARK: Approvals

/// The approvals in effect: who may use what without being asked again,
/// and until when.
struct ApprovalsPage: View {
    @Environment(AppStore.self) private var store
    @State private var isConfirmingRevokeAll = false

    var body: some View {
        VStack(spacing: 0) {
            PageHeader(
                title: "Approvals",
                subtitle: GrantListing.summary(count: store.grants.count)
            ) {
                if !store.grants.isEmpty {
                    Button("Revoke All…") { isConfirmingRevokeAll = true }
                        .credValetButton(.subtleDestructive, size: .regular)
                        .help("End every approval now")
                }
            }

            if store.grants.isEmpty {
                CredValetEmptyState(
                    icon: .shieldCheck,
                    title: "No Approvals in Effect",
                    message: "When you allow an agent to use a record for a while, it appears here until it expires or you revoke it."
                )
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(store.grants) { grant in
                            GrantCard(grant: grant) { store.revokeGrant(id: grant.id) }
                        }
                    }
                    .padding(.horizontal, 24)
                    .padding(.top, 6)
                    .padding(.bottom, 22)
                    .frame(maxWidth: 760, alignment: .leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .background(Theme.canvasBg)
        .confirmationDialog("End every approval?", isPresented: $isConfirmingRevokeAll, titleVisibility: .visible) {
            Button("Revoke All", role: .destructive) { store.revokeAllGrants() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Agents will have to ask again before they use a record. Nothing else changes.")
        }
    }
}

/// One active approval card.
private struct GrantCard: View {
    let grant: Grant
    var onRevoke: () -> Void

    var body: some View {
        CredValetCard(padding: 14) {
            HStack(alignment: .center, spacing: 13) {
                IconBadge(
                    icon: grant.handsOver ? .shieldAlert : .shieldCheck,
                    tone: grant.handsOver ? .caution : .good,
                    size: 36,
                    iconSize: 18
                )

                VStack(alignment: .leading, spacing: 5) {
                    RefPathText(ref: grant.ref, fontSize: 13.5)

                    HStack(spacing: 6) {
                        Text(verbatim: Shown.line(grant.requesterLabel, limit: 80))
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Theme.textSecondary)
                            .lineLimit(1)

                        Chip(
                            text: GrantListing.covers(grant),
                            tone: grant.handsOver ? .caution : .good
                        )
                        .help(GrantListing.coversExplanation(grant))

                        Text(verbatim: GrantListing.uses(grant))
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.textTertiary)
                    }
                }

                Spacer(minLength: 12)

                TimelineView(.periodic(from: .now, by: 20)) { context in
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(verbatim: "Ends \(Formatting.relative(grant.expiresAt, to: context.date))")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Text(verbatim: Formatting.day(grant.expiresAt))
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.textSecondary)
                    }
                    .lineLimit(1)
                    .fixedSize()
                }

                Button("Revoke", action: onRevoke)
                    .credValetButton(.secondary, size: .regular)
                    .help("End this approval now")
            }
        }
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
            PageHeader(
                title: "Activity",
                subtitle: rows.count >= ActivityListing.limit
                    ? "Showing latest \(ActivityListing.limit) entries"
                    : (rows.isEmpty ? nil : Formatting.count(rows.count, "entry", plural: "entries"))
            ) {
                Button {
                    Task { await check() }
                } label: {
                    GlyphLabel("Check Integrity", .badgeCheck)
                }
                .credValetButton(.secondary, size: .regular)
                .disabled(isChecking)
            }
            verificationStrip

            if rows.isEmpty {
                CredValetEmptyState(
                    icon: .clockRotateRight,
                    title: "Nothing Logged Yet",
                    message: "Every use of a record, every vault change, and every refusal is recorded in this tamper-evident log."
                )
            } else {
                logTable
                if let row = rows.first(where: { $0.id == selection }) {
                    Hairline()
                    ActivityDetail(row: row)
                }
            }
        }
        .background(Theme.canvasBg)
        .task(id: store.revision) { await load() }
        // Checking reads the whole log. It waits for a quiet moment.
        .task(id: store.revision) {
            try? await Task.sleep(for: .seconds(verification == nil ? 0 : 2))
            guard !Task.isCancelled else { return }
            await check()
        }
    }

    private var verificationStrip: some View {
        let broken = verification.map { !$0.intact } ?? false
        return HStack(spacing: 8) {
            if let verification {
                Glyph(verification.intact ? .badgeCheck : .warningHexagon, size: 15, line: 1.5)
                    .foregroundStyle(verification.intact ? Theme.good : Theme.caution)
                    .accessibilityHidden(true)
                Text(verbatim: ActivityListing.verificationLine(verification))
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(verification.intact ? Theme.good : Theme.caution)
                    .lineLimit(2)
            } else {
                ProgressView().controlSize(.small)
                Text("Verifying log hash chain…")
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.textSecondary)
            }
            Spacer(minLength: 8)
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 34)
        .background(
            verification == nil ? Theme.wellBg : (broken ? Theme.cautionSoft : Theme.goodSoft),
            in: RoundedRectangle(cornerRadius: Theme.radiusMedium, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: Theme.radiusMedium, style: .continuous)
                .strokeBorder(broken ? Theme.cautionLine : .clear, lineWidth: 1)
        )
        .padding(.horizontal, 24)
        .padding(.bottom, 10)
    }

    private var logTable: some View {
        VStack(spacing: 0) {
            // Column header
            HStack(spacing: 12) {
                Text("TIME").frame(width: 126, alignment: .leading)
                Text("OUTCOME").frame(width: 96, alignment: .leading)
                Text("WHO").frame(width: 150, alignment: .leading)
                Text("RECORDS").frame(width: 145, alignment: .leading)
                Text("WHAT").frame(maxWidth: .infinity, alignment: .leading)
            }
            .font(.system(size: 10.5, weight: .semibold))
            .tracking(0.75)
            .foregroundStyle(Theme.textTertiary)
            .padding(.horizontal, 24)
            .padding(.vertical, 8)

            Hairline(inset: 24)

            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(Array(rows.enumerated()), id: \.element.id) { index, row in
                        if index > 0 { Hairline(color: Theme.subtleDivider, inset: 24) }
                        ActivityTableRow(row: row, selected: selection == row.id) {
                            selection = selection == row.id ? nil : row.id
                        }
                    }
                }
                .padding(.bottom, 12)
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

private struct ActivityTableRow: View {
    let row: ActivityRow
    let selected: Bool
    var onSelect: () -> Void

    @State private var hovered = false

    var body: some View {
        Button(action: onSelect) {
            HStack(alignment: .center, spacing: 12) {
                Text(verbatim: row.time)
                    .font(.system(size: 11.5).monospacedDigit())
                    .foregroundStyle(Theme.textSecondary)
                    .lineLimit(1)
                    .frame(width: 126, alignment: .leading)

                Chip(
                    text: ActivityListing.title(row.outcome),
                    icon: ActivityListing.icon(row.outcome),
                    tone: ActivityListing.tone(row.outcome)
                )
                .frame(width: 96, alignment: .leading)

                Text(verbatim: row.who)
                    .font(.system(size: 12))
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(width: 150, alignment: .leading)

                Group {
                    if row.records.isEmpty {
                        Text("—")
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.textTertiary)
                    } else {
                        Text(verbatim: row.records)
                            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(Theme.textPrimary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                .frame(width: 145, alignment: .leading)

                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(verbatim: row.operation)
                        .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Theme.searchWellBg, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                        .fixedSize()
                    if !row.what.isEmpty {
                        Text(verbatim: row.what)
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.textSecondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 9)
            .background(selected ? Theme.rowSelectedBg : (hovered ? Theme.hoverBg : .clear))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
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
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 6) {
                line("Time", row.moment)
                GridRow {
                    title("Outcome")
                    Chip(
                        text: ActivityListing.title(row.outcome),
                        icon: ActivityListing.icon(row.outcome),
                        tone: ActivityListing.tone(row.outcome)
                    )
                }
                line("Operation", row.operation, monospaced: true)
                line("Who", row.who)
                if !row.records.isEmpty { line("Records", row.records, monospaced: true) }
                if !row.what.isEmpty { line("What", row.what, monospaced: true) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
        }
        .background(Theme.panelFooterBg)
        .frame(maxHeight: 175)
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("The selected entry")
    }

    private func title(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(Theme.textTertiary)
            .gridColumnAlignment(.trailing)
    }

    private func line(_ name: String, _ value: String, monospaced: Bool = false) -> some View {
        GridRow {
            title(name)
            Text(verbatim: value)
                .font(monospaced ? .system(size: 12, design: .monospaced) : .system(size: 12.5))
                .foregroundStyle(Theme.textPrimary)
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
        VStack(spacing: 0) {
            PageHeader(
                title: "Rules",
                subtitle: store.rules.isEmpty
                    ? "Global restrictions across all records"
                    : "\(Formatting.count(store.rules.count, "global rule")) active"
            ) {
                EmptyView()
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    // Calm explanatory callout
                    HStack(alignment: .center, spacing: 12) {
                        IconBadge(icon: .taskList, tone: .accent, size: 34, iconSize: 17)
                        Text("Global rules block requests, force confirmation, or rate-limit traffic across every record. They can only restrict access, never widen it.")
                            .font(.system(size: 12.5))
                            .foregroundStyle(Theme.textPrimary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.accentSoft.opacity(0.55), in: RoundedRectangle(cornerRadius: Theme.radiusCard, style: .continuous))

                    // Active rules
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Active Rules")
                        CredValetCard {
                            if store.rules.isEmpty {
                                Text("No global rules yet.")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(Theme.textSecondary)
                                    .padding(14)
                            } else {
                                ForEach(Array(store.rules.enumerated()), id: \.element.id) { index, rule in
                                    if index > 0 { Hairline() }
                                    HStack(spacing: 12) {
                                        VStack(alignment: .leading, spacing: 4) {
                                            RuleSyntaxLine(summary: Shown.line(rule.rule.summary, limit: 600))
                                            Text(verbatim: rule.host == "*" ? "on every host" : "on \(Shown.line(rule.host, limit: 200))")
                                                .font(.system(size: 11.5, design: .monospaced))
                                                .foregroundStyle(Theme.textSecondary)
                                        }
                                        Spacer(minLength: 8)
                                        Button("Remove…") { removing = rule }
                                            .credValetButton(.subtleDestructive, size: .compact)
                                    }
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 11)
                                }
                            }
                        }
                    }

                    // Add rule card
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Add a Rule")
                        CredValetCard(padding: 14) {
                            VStack(alignment: .leading, spacing: 12) {
                                HStack(spacing: 10) {
                                    VStack(alignment: .leading, spacing: 5) {
                                        Text("Host")
                                            .font(.system(size: 12, weight: .medium))
                                            .foregroundStyle(Theme.textSecondary)
                                        CredValetFieldBox {
                                            TextField(
                                                "",
                                                text: $form.host,
                                                prompt: Text(verbatim: "* or api.example.com").foregroundStyle(Theme.textTertiary)
                                            )
                                            .textFieldStyle(.plain)
                                            .font(.system(size: 12.5, design: .monospaced))
                                        }
                                    }
                                    .frame(width: 200)

                                    VStack(alignment: .leading, spacing: 5) {
                                        Text("Rule")
                                            .font(.system(size: 12, weight: .medium))
                                            .foregroundStyle(Theme.textSecondary)
                                        CredValetFieldBox {
                                            TextField(
                                                "",
                                                text: $form.text,
                                                prompt: Text(verbatim: "deny DELETE /v1/**").foregroundStyle(Theme.textTertiary)
                                            )
                                            .textFieldStyle(.plain)
                                            .font(.system(size: 12.5, design: .monospaced))
                                            .onSubmit(add)
                                        }
                                    }
                                }

                                // Quick-fill examples
                                HStack(spacing: 6) {
                                    Text("Examples:")
                                        .font(.system(size: 11, weight: .medium))
                                        .foregroundStyle(Theme.textTertiary)
                                    ForEach(RuleForm.examples, id: \.self) { example in
                                        Button {
                                            form.text = example
                                        } label: {
                                            Text(verbatim: example)
                                                .font(.system(size: 11, design: .monospaced))
                                                .foregroundStyle(Theme.textSecondary)
                                                .padding(.horizontal, 7)
                                                .padding(.vertical, 3)
                                                .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }

                                ProblemText(message: problem)

                                HStack {
                                    Text("Start with deny, ask, or limit followed by method and path.")
                                        .font(.system(size: 11.5))
                                        .foregroundStyle(Theme.textTertiary)
                                    Spacer()
                                    Button("Add Rule", action: add)
                                        .credValetButton(.primary, size: .regular)
                                        .disabled(form.text.trimmingCharacters(in: .whitespaces).isEmpty)
                                }
                            }
                        }
                    }
                }
                .padding(.horizontal, 24)
                .padding(.top, 6)
                .padding(.bottom, 22)
                .frame(maxWidth: 720, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Theme.canvasBg)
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
                problem = CredValetError.wrap(error).message
            }
        }
    }

    private func remove(_ rule: GlobalRule) {
        problem = nil
        Task {
            do {
                try await store.removeRule(id: rule.id)
            } catch {
                problem = CredValetError.wrap(error).message
            }
        }
    }
}

// MARK: Settings

/// Appearance, how long an approval lasts, the shortcut, where things are,
/// and how to connect agents.
struct SettingsPage: View {
    @Environment(AppStore.self) private var store
    let hotkeys: HotkeyController
    let appearance: AppearanceController
    var updates: UpdateModel?
    var onShowChangelog: () -> Void = {}
    @State private var isRecording = false
    @State private var problem: String?

    var body: some View {
        VStack(spacing: 0) {
            PageHeader(title: "Settings", subtitle: "Appearance, vault defaults, shortcut, and agent setup") {
                Button {
                    onShowChangelog()
                } label: {
                    GlyphLabel("What’s New", .page)
                }
                .credValetButton(.secondary, size: .regular)
                .help("View release notes for \(Brand.displayName) \(Brand.version)")
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    // Appearance
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Appearance")
                        CredValetCard(padding: 14) {
                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Theme")
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(Theme.textPrimary)
                                    Text(verbatim: appearance.setting.description)
                                        .font(.system(size: 12))
                                        .foregroundStyle(Theme.textSecondary)
                                }
                                Spacer(minLength: 10)
                                AppearancePicker(selection: Binding(
                                    get: { appearance.setting },
                                    set: { appearance.change(to: $0) }
                                ))
                            }
                        }
                    }

                    // Approvals duration
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Approvals")
                        CredValetCard(padding: 14) {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack(spacing: 12) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("“Allow for a while” lasts")
                                            .font(.system(size: 13, weight: .semibold))
                                            .foregroundStyle(Theme.textPrimary)
                                        Text("Existing approvals keep the duration they were granted with.")
                                            .font(.system(size: 12))
                                            .foregroundStyle(Theme.textSecondary)
                                    }
                                    Spacer(minLength: 10)
                                    Picker(
                                        "",
                                        selection: Binding(get: { store.grantDuration }, set: { setDuration($0) })
                                    ) {
                                        ForEach(GrantListing.durationChoices(including: store.grantDuration), id: \.self) { seconds in
                                            Text(verbatim: Formatting.duration(seconds)).tag(seconds)
                                        }
                                    }
                                    .labelsHidden()
                                    .frame(width: 140)
                                }
                                ProblemText(message: problem)
                            }
                        }
                    }

                    // Global shortcut
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Global Shortcut")
                        CredValetCard(padding: 14) {
                            VStack(alignment: .leading, spacing: 10) {
                                HStack(spacing: 12) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Open Quick Search")
                                            .font(.system(size: 13, weight: .semibold))
                                            .foregroundStyle(Theme.textPrimary)
                                        Text("Works from any app. Needs Command, Control, or Option.")
                                            .font(.system(size: 12))
                                            .foregroundStyle(Theme.textSecondary)
                                    }
                                    Spacer(minLength: 10)

                                    if isRecording {
                                        Text("Press shortcut or Esc…")
                                            .font(.system(size: 12, weight: .medium))
                                            .foregroundStyle(Theme.accent)
                                            .padding(.horizontal, 9)
                                            .padding(.vertical, 4)
                                            .background(Theme.accentSoft, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                                    } else if let hotkey = hotkeys.setting.hotkey {
                                        Keycap(text: hotkey.display, fontSize: 12.5)
                                            .accessibilityLabel(hotkey.spokenDisplay)
                                    } else {
                                        Chip(text: "Off")
                                    }

                                    Button(isRecording ? "Cancel" : "Change…") { toggleRecording() }
                                        .credValetButton(.secondary, size: .compact)
                                }

                                Hairline()

                                HStack(spacing: 8) {
                                    Spacer()
                                    Button("Reset to \(Hotkey.standard.display)") { hotkeys.change(to: .standard) }
                                        .credValetButton(.ghost, size: .compact)
                                        .disabled(hotkeys.setting == .standard || isRecording)
                                        .accessibilityLabel("Use \(Hotkey.standard.spokenDisplay)")
                                    Button("Turn Off") { hotkeys.change(to: .off) }
                                        .credValetButton(.ghost, size: .compact)
                                        .disabled(hotkeys.setting == .off || isRecording)
                                }

                                if hotkeys.isRefused {
                                    ProblemText(message: "macOS did not accept this shortcut — another app may already be using it.")
                                }
                            }
                        }
                        .background(KeyDownMonitor(handler: record))
                    }

                    // Agents setup
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "Connect Coding Agents")
                        CredValetCard(padding: 14) {
                            VStack(alignment: .leading, spacing: 10) {
                                Text("Run once in a terminal to configure Claude Code, Codex, and Gemini CLI to request credentials through \(Brand.displayName).")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(Theme.textSecondary)
                                    .fixedSize(horizontal: false, vertical: true)
                                CopyableLine(text: "\(Brand.cli) setup", what: "command", promptPrefix: "$")

                                if let install = Self.installCommand {
                                    Hairline()
                                    Text("Link the bundled \(Brand.cli) CLI onto your PATH:")
                                        .font(.system(size: 12))
                                        .foregroundStyle(Theme.textSecondary)
                                    CopyableLine(text: install, what: "command", promptPrefix: "$")
                                }
                            }
                        }
                    }

                    // Vault diagnostics
                    if let status = store.status {
                        VStack(alignment: .leading, spacing: 0) {
                            CredValetSectionHeader(title: "Vault Diagnostics")
                            CredValetCard {
                                diagnosticRow("Vault folder", status.home)
                                if let paths = store.paths {
                                    Hairline()
                                    diagnosticRow("Client socket", paths.socket.path)
                                }
                                Hairline()
                                diagnosticRow(
                                    "SSH agent socket",
                                    status.sshAgentSocket ?? "Not running",
                                    statusDot: status.sshAgentSocket != nil ? Theme.goodMark : Theme.textTertiary
                                )
                                Hairline()
                                diagnosticRow(
                                    "Proxy",
                                    status.proxyPort.map { "127.0.0.1:\($0)" } ?? "Not running",
                                    statusDot: status.proxyPort != nil ? Theme.goodMark : Theme.textTertiary
                                )
                                Hairline()
                                diagnosticRow(
                                    "Master key",
                                    status.keyProvider == "keychain"
                                        ? "macOS Keychain"
                                        : "File next to vault (not safe)",
                                    statusDot: status.keyProvider == "keychain" ? Theme.goodMark : Theme.warn
                                )
                                Hairline()
                                diagnosticRow(
                                    "Approvals",
                                    status.approver == "app" ? "Answered in app" : status.approver
                                )
                                Hairline()
                                diagnosticRow("Version", "\(status.version) (pid \(status.processID))")
                            }
                        }
                    }

                    if let updates {
                        UpdateSettingsSection(updates: updates)
                    }

                    // About & release notes
                    VStack(alignment: .leading, spacing: 0) {
                        CredValetSectionHeader(title: "About")
                        CredValetCard(padding: 14) {
                            HStack(spacing: 12) {
                                CredValetBrandMark(size: 32)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: "\(Brand.displayName) \(Brand.version)")
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(Theme.textPrimary)
                                    Text("Approvals, rules and a log for the keys your agents use.")
                                        .font(.system(size: 12))
                                        .foregroundStyle(Theme.textSecondary)
                                }
                                Spacer(minLength: 10)
                                Button("Release Notes…", action: onShowChangelog)
                                    .credValetButton(.secondary, size: .compact)
                                Button {
                                    if let url = URL(string: Changelog.webURLString) {
                                        NSWorkspace.shared.open(url)
                                    }
                                } label: {
                                    GlyphLabel("Changelog", .openNewWindow, size: 13)
                                }
                                .credValetButton(.ghost, size: .compact)
                                .help("Open the full changelog on the web")
                            }
                        }
                    }
                }
                .padding(.horizontal, 24)
                .padding(.top, 6)
                .padding(.bottom, 22)
                .frame(maxWidth: 720, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Theme.canvasBg)
        .onDisappear {
            if isRecording { stopRecording() }
        }
    }

    private func diagnosticRow(_ title: String, _ value: String, statusDot: Color? = nil) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Text(verbatim: title)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Theme.textPrimary)
            Spacer(minLength: 16)
            HStack(spacing: 7) {
                if let statusDot {
                    Circle()
                        .fill(statusDot)
                        .frame(width: 7, height: 7)
                }
                Text(verbatim: value)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(Theme.textPrimary)
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .truncationMode(.middle)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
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
                problem = CredValetError.wrap(error).message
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

/// Three-way appearance control: System, Light, Dark.
private struct AppearancePicker: View {
    @Binding var selection: AppAppearance

    var body: some View {
        let track = RoundedRectangle(cornerRadius: 9, style: .continuous)
        HStack(spacing: 2) {
            ForEach(AppAppearance.allCases) { option in
                OptionButton(option: option, selected: selection == option) {
                    selection = option
                }
            }
        }
        .padding(3)
        .background(Theme.segmentedTrackBg, in: track)
        .overlay(track.strokeBorder(Theme.cardBorder, lineWidth: 1))
        .fixedSize()
    }

    private struct OptionButton: View {
        let option: AppAppearance
        let selected: Bool
        var action: () -> Void
        @State private var hovered = false

        var body: some View {
            let pill = RoundedRectangle(cornerRadius: 6.5, style: .continuous)
            Button(action: action) {
                HStack(spacing: 6) {
                    Swatch(option: option)
                    Text(verbatim: option.title)
                        .font(.system(size: 12, weight: selected ? .semibold : .medium))
                        .foregroundStyle(selected || hovered ? Theme.textPrimary : Theme.textSecondary)
                }
                .padding(.horizontal, 10)
                .frame(height: 26)
                .background(selected ? Theme.cardElevatedBg : (hovered ? Theme.hoverBg : .clear), in: pill)
                .overlay(pill.strokeBorder(selected ? Theme.segmentedPillBorder : .clear, lineWidth: 1))
                .shadow(color: selected ? Theme.shadeSmall : .clear, radius: 1, x: 0, y: 1)
                .contentShape(pill)
            }
            .buttonStyle(.plain)
            .onHover { hovered = $0 }
            .animation(.easeOut(duration: 0.12), value: hovered)
            .accessibilityLabel("\(option.title) appearance")
            .accessibilityAddTraits(selected ? .isSelected : [])
        }
    }

    private struct Swatch: View {
        let option: AppAppearance

        var body: some View {
            Group {
                switch option {
                case .system:
                    HStack(spacing: 0) {
                        Color(nsColor: NSColor(srgbRed: 0.984, green: 0.984, blue: 1.0, alpha: 1))
                        Color(nsColor: NSColor(srgbRed: 0.086, green: 0.082, blue: 0.137, alpha: 1))
                    }
                    .clipShape(Circle())
                    .overlay(Circle().strokeBorder(Theme.inputBorder, lineWidth: 1))
                case .light:
                    Circle()
                        .fill(Color(nsColor: NSColor(srgbRed: 0.984, green: 0.984, blue: 1.0, alpha: 1)))
                        .overlay(Circle().strokeBorder(Theme.brandIndigo.opacity(0.65), lineWidth: 1.25))
                case .dark:
                    Circle()
                        .fill(Color(nsColor: NSColor(srgbRed: 0.086, green: 0.082, blue: 0.137, alpha: 1)))
                        .overlay(Circle().strokeBorder(Color(nsColor: NSColor(srgbRed: 0.596, green: 0.671, blue: 0.973, alpha: 0.85)), lineWidth: 1.25))
                }
            }
            .frame(width: 11, height: 11)
            .accessibilityHidden(true)
        }
    }
}
