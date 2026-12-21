import AppKit
import CredValetCore
import CredValetUpdate
import SwiftUI

/// The band that tells of a newer release, in the windows a person opens
/// anyway: the main window, and the panel under the menu bar item.
///
/// It is in the accent's colours, not in a warning's: nothing is wrong
/// with the vault. It turns to the warning's only to say that an update
/// did not go through.
struct UpdateBanner: View {
    let updates: UpdateModel?
    /// The panel under the menu bar item has room for a line and a button.
    var isCompact = false

    var body: some View {
        if let updates, let text = UpdateNoticeText(updates) {
            // In the narrow panel, a reason that runs over several lines
            // has the whole width, and the buttons stand under it.
            let stacked = isCompact && text.isProblem
            VStack(spacing: 0) {
                VStack(alignment: .trailing, spacing: 8) {
                    HStack(alignment: stacked ? .top : .center, spacing: 9) {
                        Glyph(text.isProblem ? .warningTriangle : .refreshDouble, size: 15, line: 1.5)
                            .foregroundStyle(text.isProblem ? Theme.caution : Theme.accent)
                            .accessibilityHidden(true)
                        words(text)
                        Spacer(minLength: 6)
                        if !stacked { buttons(text, updates) }
                    }
                    if stacked { buttons(text, updates) }
                }
                .padding(.leading, 14)
                .padding(.trailing, isCompact ? 10 : 14)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(text.isProblem ? Theme.cautionSoft : Theme.accentSoft)
                Hairline(color: text.isProblem ? Theme.cautionLine : Theme.hairline)
            }
            .accessibilityElement(children: .contain)
        }
    }

    @ViewBuilder
    private func words(_ text: UpdateNoticeText) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            if isCompact || text.isProblem {
                Text(verbatim: text.title)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    Text(verbatim: text.title)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)
                    if let detail = text.detail {
                        Text(verbatim: detail)
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.textSecondary)
                    }
                }
            }
            if text.isProblem, let detail = text.detail {
                // The reason names what to do about it, sometimes with a
                // command to copy. It is never cut short.
                Text(verbatim: Shown.line(detail, limit: 700))
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            if let progress = text.progress {
                ProgressView(value: progress)
                    .progressViewStyle(.linear)
                    .controlSize(.small)
                    .tint(Theme.accent)
                    .frame(maxWidth: isCompact ? .infinity : 260)
                    .accessibilityLabel("Download")
            }
        }
    }

    @ViewBuilder
    private func buttons(_ text: UpdateNoticeText, _ updates: UpdateModel) -> some View {
        HStack(spacing: 6) {
            if text.linksToChanges, !isCompact, let available = updates.available {
                Button {
                    updates.open(updates.page(for: available))
                } label: {
                    GlyphLabel("What Changed", .openNewWindow, size: 13)
                }
                .credValetButton(.ghost, size: .compact)
                .help("Open the notes of this release on GitHub")
            }
            if text.canDismiss {
                Button("Later") { updates.dismiss() }
                    .credValetButton(.ghost, size: .compact)
                    .help("Puts this away until there is a newer release. Settings still offers the update.")
            }
            if let action = text.action {
                Button(action) { updates.requestInstall() }
                    .credValetButton(.primary, size: .compact)
                    .disabled(updates.activity != .idle)
            }
        }
        .fixedSize()
    }
}

/// The part of Settings about new releases: what this version is, whether
/// there is a newer one, and the switch for the daily look.
struct UpdateSettingsSection: View {
    let updates: UpdateModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            CredValetSectionHeader(title: "Software Update")
            CredValetCard(padding: 14) {
                VStack(alignment: .leading, spacing: 11) {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: "\(Brand.displayName) \(updates.current)")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(Theme.textPrimary)
                            Text(verbatim: UpdateNoticeText.standing(updates))
                                .font(.system(size: 12))
                                .foregroundStyle(Theme.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 10)
                        if updates.activity == .checking || updates.activity.isInstalling {
                            ProgressView()
                                .controlSize(.small)
                        }
                        Button("Check Now") {
                            Task { await updates.checkNow() }
                        }
                        .credValetButton(.secondary, size: .compact)
                        .disabled(updates.activity != .idle)
                        if let available = updates.available {
                            Button(updates.method == .source ? "View Release" : "Update Now") {
                                updates.requestInstall()
                            }
                            .credValetButton(.primary, size: .compact)
                            .disabled(updates.activity != .idle)
                            .help(UpdateWording.available(available, current: updates.current))
                        }
                    }

                    if updates.method == .source, updates.available != nil {
                        Text(verbatim: UpdateNoticeText.sourceNote)
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.textTertiary)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                    ProblemText(message: updates.problem.map { Shown.line($0, limit: 700) })

                    Hairline()

                    HStack(alignment: .center, spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: UpdateNoticeText.automaticTitle)
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(Theme.textPrimary)
                            Text(verbatim: UpdateNoticeText.automaticDetail)
                                .font(.system(size: 12))
                                .foregroundStyle(Theme.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 10)
                        Toggle(
                            UpdateNoticeText.automaticTitle,
                            isOn: Binding(get: { updates.state.automatic }, set: { updates.setAutomatic($0) })
                        )
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .labelsHidden()
                    }
                }
            }
        }
    }
}
