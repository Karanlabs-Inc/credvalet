import AppKit
import CredValetCore
import SwiftUI

/// In-app Release Notes sheet showing the published history from `CHANGELOG.md`.
struct ChangelogSheet: View {
    @Environment(\.dismiss) private var dismiss
    let releases: [ChangelogRelease]

    init(releases: [ChangelogRelease] = Changelog.load()) {
        self.releases = releases
    }

    var body: some View {
        VStack(spacing: 0) {
            // Sheet Header
            HStack(spacing: 12) {
                CredValetBrandMark(size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text("What’s New in \(Brand.displayName)")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(Theme.textPrimary)
                    Text("Release notes and security updates")
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.textSecondary)
                }
                Spacer(minLength: 8)
                Chip(text: "v\(Brand.version)", tone: .accent, monospaced: true)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 15)
            .background(Theme.panelBg)

            Hairline()

            if releases.isEmpty {
                CredValetEmptyState(
                    icon: .page,
                    title: "No Release Notes Available",
                    message: "Read the full changelog on the web or on GitHub."
                )
                .background(Theme.canvasBg)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        ForEach(releases) { release in
                            ReleaseCard(release: release)
                        }
                    }
                    .padding(20)
                }
                .background(Theme.canvasBg)
            }

            Hairline()

            // Sheet Footer
            HStack(spacing: 8) {
                Button {
                    openURL(Changelog.webURLString)
                } label: {
                    GlyphLabel("Web Changelog", .openNewWindow, size: 13)
                }
                .credValetButton(.ghost, size: .compact)

                Button {
                    openURL(Changelog.releasesURLString)
                } label: {
                    GlyphLabel("GitHub Releases", .openNewWindow, size: 13)
                }
                .credValetButton(.ghost, size: .compact)

                Spacer(minLength: 8)

                Button("Done") { dismiss() }
                    .credValetButton(.primary, size: .regular)
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
            .background(Theme.panelFooterBg)
        }
        .frame(width: 620, height: 540)
    }

    private func openURL(_ raw: String) {
        guard let url = URL(string: raw) else { return }
        NSWorkspace.shared.open(url)
    }
}

private struct ReleaseCard: View {
    let release: ChangelogRelease

    var body: some View {
        CredValetCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                // Version & date header
                HStack(alignment: .center, spacing: 8) {
                    Text(verbatim: "v\(release.version)")
                        .font(.system(size: 15, weight: .bold, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)

                    if release.isCurrent {
                        Chip(text: "Installed", tone: .accent)
                    }

                    Spacer(minLength: 8)

                    if let formatted = release.formattedDate {
                        Text(verbatim: formatted)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Theme.textTertiary)
                    }
                }

                if let summary = release.summary {
                    Text(ChangelogInline.attributed(summary))
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.textSecondary)
                        .lineSpacing(2)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }

                ForEach(release.sections) { section in
                    Hairline(color: Theme.subtleDivider)

                    VStack(alignment: .leading, spacing: 8) {
                        Chip(text: section.title, tone: section.kind.tone)

                        VStack(alignment: .leading, spacing: 7) {
                            ForEach(Array(section.items.enumerated()), id: \.offset) { _, item in
                                HStack(alignment: .top, spacing: 9) {
                                    Circle()
                                        .fill(section.kind.tone.ink.opacity(0.75))
                                        .frame(width: 4.5, height: 4.5)
                                        .padding(.top, 6)
                                        .accessibilityHidden(true)

                                    Text(ChangelogInline.attributed(item))
                                        .font(.system(size: 12.5))
                                        .foregroundStyle(Theme.textPrimary)
                                        .lineSpacing(2.5)
                                        .fixedSize(horizontal: false, vertical: true)
                                        .textSelection(.enabled)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private extension ChangelogSection.Kind {
    var tone: Tone {
        switch self {
        case .changed, .security, .removed: return .caution
        case .fixed: return .accent
        case .added: return .good
        case .other: return .neutral
        }
    }
}

/// Renders inline `code` and **bold** spans from changelog entries cleanly.
enum ChangelogInline {
    static func attributed(_ source: String) -> AttributedString {
        var result = AttributedString()
        var index = source.startIndex

        while index < source.endIndex {
            if source[index] == "`",
               let next = source.index(index, offsetBy: 1, limitedBy: source.endIndex),
               let end = source[next...].firstIndex(of: "`") {
                var span = AttributedString(String(source[next..<end]))
                span.font = .system(size: 11.5, weight: .medium, design: .monospaced)
                result.append(span)
                index = source.index(after: end)
                continue
            }

            if source[index...].hasPrefix("**"),
               let next = source.index(index, offsetBy: 2, limitedBy: source.endIndex),
               let endRange = source[next...].range(of: "**") {
                var span = AttributedString(String(source[next..<endRange.lowerBound]))
                span.font = .system(size: 12.5, weight: .semibold)
                result.append(span)
                index = endRange.upperBound
                continue
            }

            let nextIndex = source.index(after: index)
            result.append(AttributedString(String(source[index])))
            index = nextIndex
        }

        return result
    }
}
