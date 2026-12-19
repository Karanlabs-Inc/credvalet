import AppKit
import CredValetCore
import SwiftUI

/// Adaptive visual tokens for CredValet's calm, precision-crafted macOS aesthetic.
enum Theme {
    // MARK: Adaptive Color Helper

    private static func dynamic(light: NSColor, dark: NSColor) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
        })
    }

    private static func hex(_ value: UInt32, alpha: CGFloat = 1) -> NSColor {
        let r = CGFloat((value >> 16) & 0xFF) / 255
        let g = CGFloat((value >> 8) & 0xFF) / 255
        let b = CGFloat(value & 0xFF) / 255
        return NSColor(srgbRed: r, green: g, blue: b, alpha: alpha)
    }

    // MARK: Surfaces

    static let sidebarBg = dynamic(light: hex(0xF3F4F6), dark: hex(0x131316))
    static let listBg = dynamic(light: hex(0xFAFAFC), dark: hex(0x18181C))
    static let canvasBg = dynamic(light: hex(0xFFFFFF), dark: hex(0x1D1D22))
    static let panelBg = dynamic(light: hex(0xFFFFFF), dark: hex(0x1C1C21))
    static let panelFooterBg = dynamic(light: hex(0xF7F8FA), dark: hex(0x16161A))

    static let cardBg = dynamic(light: hex(0xF7F8FA), dark: hex(0x23232A))
    static let cardElevatedBg = dynamic(light: hex(0xFFFFFF), dark: hex(0x292932))
    static let codeWellBg = dynamic(light: hex(0xF2F3F7), dark: hex(0x151519))
    static let inputBg = dynamic(light: hex(0xFFFFFF), dark: hex(0x15151A))
    static let searchWellBg = dynamic(light: hex(0x000000, alpha: 0.048), dark: hex(0xFFFFFF, alpha: 0.065))

    static let hoverBg = dynamic(light: hex(0x000000, alpha: 0.04), dark: hex(0xFFFFFF, alpha: 0.055))
    static let navSelectedBg = dynamic(light: hex(0x000000, alpha: 0.068), dark: hex(0xFFFFFF, alpha: 0.095))
    static let rowSelectedBg = dynamic(light: hex(0x3451D1, alpha: 0.09), dark: hex(0x6382FF, alpha: 0.16))
    static let rowSelectedBorder = dynamic(light: hex(0x3451D1, alpha: 0.22), dark: hex(0x6382FF, alpha: 0.34))

    // MARK: Borders & Dividers

    static let hairline = dynamic(light: hex(0x000000, alpha: 0.085), dark: hex(0xFFFFFF, alpha: 0.085))
    static let cardBorder = dynamic(light: hex(0x000000, alpha: 0.075), dark: hex(0xFFFFFF, alpha: 0.085))
    static let subtleDivider = dynamic(light: hex(0x000000, alpha: 0.055), dark: hex(0xFFFFFF, alpha: 0.065))
    static let inputBorder = dynamic(light: hex(0x000000, alpha: 0.13), dark: hex(0xFFFFFF, alpha: 0.13))
    static let keycapBg = dynamic(light: hex(0x000000, alpha: 0.055), dark: hex(0xFFFFFF, alpha: 0.085))
    static let keycapBorder = dynamic(light: hex(0x000000, alpha: 0.10), dark: hex(0xFFFFFF, alpha: 0.12))

    // MARK: Text

    static let textPrimary = dynamic(light: hex(0x111318), dark: hex(0xF3F4F6))
    static let textSecondary = dynamic(light: hex(0x5A6070), dark: hex(0x9BA1B0))
    static let textTertiary = dynamic(light: hex(0x888F9F), dark: hex(0x6B7180))

    // MARK: Semantic Accents

    static let accent = dynamic(light: hex(0x3451D1), dark: hex(0x6684FF))
    static let accentHover = dynamic(light: hex(0x2B44B8), dark: hex(0x7893FF))
    static let accentSoft = dynamic(light: hex(0x3451D1, alpha: 0.10), dark: hex(0x6684FF, alpha: 0.18))

    static let emerald = dynamic(light: hex(0x15803D), dark: hex(0x34D399))
    static let emeraldSoft = dynamic(light: hex(0x16A34A, alpha: 0.11), dark: hex(0x34D399, alpha: 0.16))

    static let amber = dynamic(light: hex(0xB45309), dark: hex(0xFBBF24))
    static let amberSoft = dynamic(light: hex(0xD97706, alpha: 0.11), dark: hex(0xFBBF24, alpha: 0.15))

    static let crimson = dynamic(light: hex(0xDC2626), dark: hex(0xF87171))
    static let crimsonSoft = dynamic(light: hex(0xDC2626, alpha: 0.10), dark: hex(0xF87171, alpha: 0.15))

    static let violet = dynamic(light: hex(0x6D28D9), dark: hex(0xA78BFA))
    static let teal = dynamic(light: hex(0x0F766E), dark: hex(0x2DD4BF))
    static let coral = dynamic(light: hex(0xC2410C), dark: hex(0xFB923C))
    static let slate = dynamic(light: hex(0x475569), dark: hex(0x94A3B8))

    /// The colours a service's letter stands on, in white. As many as
    /// `RecordEmblem.tones`, and in an order that must not change: a
    /// service keeps its colour for as long as this list stays as it is.
    /// The same in light and dark, each deep enough for a white letter.
    static let monogramTones: [Color] = [
        0x3451D1, 0x6D28D9, 0x0F766E, 0xC2410C, 0x15803D, 0xB45309, 0xB91C1C, 0x475569,
    ].map { Color(nsColor: hex($0)) }

    // MARK: Radii

    static let radiusSmall: CGFloat = 6
    static let radiusMedium: CGFloat = 9
    static let radiusCard: CGFloat = 12
    static let radiusPanel: CGFloat = 14
    static let headerHeight: CGFloat = 52
}

// MARK: - Kind & Level Visual Identity

extension RecordKind {
    var tint: Color {
        switch self {
        case .apiKey: return Theme.accent
        case .token: return Theme.violet
        case .login: return Theme.teal
        case .server: return Theme.slate
        case .sshKey: return Theme.emerald
        case .privateKey: return Theme.amber
        case .database: return Theme.coral
        case .recoveryCodes: return Theme.crimson
        case .custom: return Theme.textSecondary
        }
    }

    var filledSymbol: String {
        switch self {
        case .apiKey: return "key.fill"
        case .token: return "ticket.fill"
        case .login: return "person.badge.key.fill"
        case .server: return "server.rack"
        case .sshKey: return "terminal.fill"
        case .privateKey: return "lock.doc.fill"
        case .database: return "cylinder.split.1x2.fill"
        case .recoveryCodes: return "list.number"
        case .custom: return "doc.text.fill"
        }
    }
}

extension SecurityLevel {
    var tint: Color {
        switch self {
        case .open: return Theme.emerald
        case .standard: return Theme.accent
        case .strict: return Theme.amber
        case .offLimits: return Theme.crimson
        }
    }
}

// MARK: - Button Styles

/// Tactile, consistent macOS buttons with clear hierarchy and calm hover feedback.
struct CredValetButtonStyle: ButtonStyle {
    enum Variant {
        case primary
        case secondary
        case ghost
        case destructive
        case subtleDestructive
    }

    enum Size {
        case compact
        case regular
        case large

        var verticalPadding: CGFloat {
            switch self {
            case .compact: return 4
            case .regular: return 6
            case .large: return 8
            }
        }

        var horizontalPadding: CGFloat {
            switch self {
            case .compact: return 9
            case .regular: return 12
            case .large: return 15
            }
        }

        var font: Font {
            switch self {
            case .compact: return .system(size: 12, weight: .medium)
            case .regular: return .system(size: 12.5, weight: .medium)
            case .large: return .system(size: 13, weight: .medium)
            }
        }

        var radius: CGFloat {
            switch self {
            case .compact: return 6
            case .regular: return 7
            case .large: return 8
            }
        }
    }

    let variant: Variant
    var size: Size = .regular

    func makeBody(configuration: Configuration) -> some View {
        BodyView(configuration: configuration, variant: variant, size: size)
    }

    private struct BodyView: View {
        @Environment(\.isEnabled) private var isEnabled
        @State private var hovered = false

        let configuration: Configuration
        let variant: Variant
        let size: Size

        var body: some View {
            configuration.label
                .font(size.font)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .foregroundStyle(foreground)
                .padding(.horizontal, size.horizontalPadding)
                .padding(.vertical, size.verticalPadding)
                .background(background, in: RoundedRectangle(cornerRadius: size.radius, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: size.radius, style: .continuous)
                        .strokeBorder(border, lineWidth: 1)
                )
                .opacity(isEnabled ? (configuration.isPressed ? 0.86 : 1) : 0.42)
                .contentShape(RoundedRectangle(cornerRadius: size.radius, style: .continuous))
                .onHover { hovered = $0 }
                .animation(.easeOut(duration: 0.12), value: hovered)
        }

        private var foreground: Color {
            switch variant {
            case .primary: return .white
            case .secondary: return Theme.textPrimary
            case .ghost: return hovered ? Theme.textPrimary : Theme.textSecondary
            case .destructive: return .white
            case .subtleDestructive: return Theme.crimson
            }
        }

        private var background: Color {
            switch variant {
            case .primary:
                return hovered ? Theme.accentHover : Theme.accent
            case .secondary:
                return hovered ? Theme.hoverBg : Theme.cardElevatedBg
            case .ghost:
                return hovered ? Theme.hoverBg : .clear
            case .destructive:
                return hovered ? Theme.crimson.opacity(0.9) : Theme.crimson
            case .subtleDestructive:
                return hovered ? Theme.crimsonSoft : .clear
            }
        }

        private var border: Color {
            switch variant {
            case .primary, .destructive:
                return Color.white.opacity(0.14)
            case .secondary:
                return Theme.inputBorder
            case .ghost:
                return .clear
            case .subtleDestructive:
                return hovered ? Theme.crimson.opacity(0.28) : Theme.cardBorder
            }
        }
    }
}

extension View {
    func credValetButton(_ variant: CredValetButtonStyle.Variant, size: CredValetButtonStyle.Size = .regular) -> some View {
        buttonStyle(CredValetButtonStyle(variant: variant, size: size))
    }
}

// MARK: - Structural Primitives

/// A subtle rounded squircle icon badge tinted to a record kind or semantic accent.
struct IconBadge: View {
    let symbol: String
    let tint: Color
    var size: CGFloat = 28
    var iconSize: CGFloat = 13

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.27, style: .continuous)
                .fill(tint.opacity(0.14))
            RoundedRectangle(cornerRadius: size * 0.27, style: .continuous)
                .strokeBorder(tint.opacity(0.20), lineWidth: 0.75)
            Image(systemName: symbol)
                .font(.system(size: iconSize, weight: .semibold))
                .foregroundStyle(tint)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// What stands in front of a record: the letter of its service, or the
/// picture of its kind.
struct RecordBadge: View {
    let record: RecordInfo
    var size: CGFloat = 28
    var iconSize: CGFloat = 12.5

    var body: some View {
        switch RecordEmblem.of(record) {
        case .monogram(let letter, let tone):
            // A solid tile, where a kind has a tinted one: a service is
            // told from a kind before either is read.
            let shape = RoundedRectangle(cornerRadius: size * 0.27, style: .continuous)
            ZStack {
                shape.fill(Theme.monogramTones[tone % Theme.monogramTones.count])
                shape.fill(LinearGradient(
                    colors: [Color.white.opacity(0.16), Color.white.opacity(0)],
                    startPoint: .top, endPoint: .bottom))
                shape.strokeBorder(Color.white.opacity(0.14), lineWidth: 0.75)
                Text(verbatim: letter)
                    .font(.system(size: size * 0.5, weight: .bold, design: .rounded))
                    .foregroundStyle(.white)
            }
            .frame(width: size, height: size)
            .accessibilityHidden(true)
        case .kind:
            IconBadge(symbol: record.kind.filledSymbol, tint: record.kind.tint, size: size, iconSize: iconSize)
        }
    }
}

/// Tactile miniature keyboard shortcut cap (`⏎`, `⇧⏎`, `ESC`, `⌃⌥K`).
struct Keycap: View {
    let text: String
    var fontSize: CGFloat = 10.5

    var body: some View {
        Text(verbatim: text)
            .font(.system(size: fontSize, weight: .medium, design: .rounded))
            .foregroundStyle(Theme.textSecondary)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(Theme.keycapBg, in: RoundedRectangle(cornerRadius: 4.5, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 4.5, style: .continuous)
                    .strokeBorder(Theme.keycapBorder, lineWidth: 0.75)
            )
            .fixedSize()
    }
}

/// Crisp section container with subtle surface contrast and 1pt border.
struct CredValetCard<Content: View>: View {
    var padding: CGFloat = 0
    var background: Color = Theme.cardBg
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(background, in: RoundedRectangle(cornerRadius: Theme.radiusCard, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.radiusCard, style: .continuous)
                .strokeBorder(Theme.cardBorder, lineWidth: 1)
        )
    }
}

/// Small uppercase tracked heading above a card.
struct CredValetSectionHeader: View {
    let title: String
    var trailing: String?

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(verbatim: title.uppercased())
                .font(.system(size: 11, weight: .semibold))
                .tracking(0.65)
                .foregroundStyle(Theme.textTertiary)
            Spacer(minLength: 8)
            if let trailing {
                Text(verbatim: trailing)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(Theme.textTertiary)
            }
        }
        .padding(.horizontal, 2)
        .padding(.bottom, 6)
    }
}

/// Thin 1pt hairline divider using Theme tokens.
struct Hairline: View {
    var color: Color = Theme.hairline
    var inset: CGFloat = 0

    var body: some View {
        Rectangle()
            .fill(color)
            .frame(height: 1)
            .padding(.horizontal, inset)
    }
}

/// Vertical 1pt hairline divider between panes.
struct VerticalHairline: View {
    var color: Color = Theme.hairline

    var body: some View {
        Rectangle()
            .fill(color)
            .frame(width: 1)
    }
}

/// Displays a `project/service` ref with subtle dimmed project prefix and crisp leaf name.
struct RefPathText: View {
    let ref: Ref
    var fontSize: CGFloat = 13
    var monospaced: Bool = false

    var body: some View {
        let segments = ref.segments
        if segments.count > 1 {
            let prefix = segments.dropLast().joined(separator: "/") + "/"
            let leaf = segments.last ?? ref.path
            (
                Text(verbatim: prefix)
                    .foregroundStyle(Theme.textTertiary)
                + Text(verbatim: leaf)
                    .foregroundStyle(Theme.textPrimary)
            )
            .font(.system(size: fontSize, weight: .semibold, design: monospaced ? .monospaced : .default))
            .lineLimit(1)
            .truncationMode(.middle)
        } else {
            Text(verbatim: ref.path)
                .font(.system(size: fontSize, weight: .semibold, design: monospaced ? .monospaced : .default))
                .foregroundStyle(Theme.textPrimary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}

/// Recessed bordered input box for forms and dialogs.
struct CredValetFieldBox<Content: View>: View {
    @ViewBuilder var content: () -> Content

    var body: some View {
        content()
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(Theme.inputBg, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .strokeBorder(Theme.inputBorder, lineWidth: 1)
            )
    }
}

/// Clean empty state centered in a pane.
struct CredValetEmptyState: View {
    let symbol: String
    let title: String
    let message: String
    var actionTitle: String?
    var action: (() -> Void)?

    var body: some View {
        VStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(Theme.cardBg)
                    .frame(width: 52, height: 52)
                Circle()
                    .strokeBorder(Theme.cardBorder, lineWidth: 1)
                    .frame(width: 52, height: 52)
                Image(systemName: symbol)
                    .font(.system(size: 20, weight: .medium))
                    .foregroundStyle(Theme.textTertiary)
            }
            .accessibilityHidden(true)

            VStack(spacing: 4) {
                Text(verbatim: title)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Theme.textPrimary)
                Text(verbatim: message)
                    .font(.system(size: 12.5))
                    .foregroundStyle(Theme.textSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 300)
            }

            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .credValetButton(.primary, size: .regular)
                    .padding(.top, 4)
            }
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// Small brand emblem for CredValet (used in the sidebar and approval header).
struct CredValetBrandMark: View {
    var size: CGFloat = 24

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [Theme.accent, Theme.accentHover],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .strokeBorder(Color.white.opacity(0.22), lineWidth: 0.75)
            Image(systemName: "key.fill")
                .font(.system(size: size * 0.48, weight: .bold))
                .foregroundStyle(.white)
                .rotationEffect(.degrees(-45))
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}
