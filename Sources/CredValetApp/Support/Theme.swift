import AppKit
import CredValetCore
import SwiftUI

/// The colours and measures of the app.
///
/// One light palette: a cool white ground, indigo for what can be pressed
/// and what is selected, a soft blue behind a selection, and one red for
/// both a warning and a deletion. The app looks the same whether the Mac
/// is set to light or dark: every window it opens is given `appearance`.
///
/// Text colours are chosen so that each can be read on every surface it
/// is written on: at least 4.5 to 1.
enum Theme {
    private static func hex(_ value: UInt32, alpha: CGFloat = 1) -> Color {
        Color(nsColor: NSColor(
            srgbRed: CGFloat((value >> 16) & 0xFF) / 255, green: CGFloat((value >> 8) & 0xFF) / 255,
            blue: CGFloat(value & 0xFF) / 255, alpha: alpha))
    }

    /// The look of every window of the app. Set on each window and not on
    /// the app as a whole, so that the item in the menu bar stays the
    /// system's to colour.
    @MainActor static var appearance: NSAppearance? { NSAppearance(named: .aqua) }

    // MARK: Surfaces

    /// The ground of the main window.
    static let canvasBg = hex(0xFBFBFF)
    static let listBg = hex(0xFBFBFF)
    static let sidebarBg = hex(0xEFEEFA)
    static let panelBg = hex(0xFDFDFF)
    static let panelFooterBg = hex(0xEFEEFA)

    /// A card on the ground: a touch whiter, with a line around it.
    static let cardBg = hex(0xFDFDFF)
    /// What is raised above its surroundings: a button, the selected page.
    static let cardElevatedBg = hex(0xFFFFFF)
    /// What is set into the ground: a search field, a value, a tag.
    static let wellBg = hex(0xF0EFFA)
    static let codeWellBg = wellBg
    static let searchWellBg = wellBg
    /// A well on the sidebar, which is darker than the ground.
    static let sidebarWellBg = hex(0xDEDCF3)
    static let inputBg = hex(0xFFFFFF)

    static let hoverBg = hex(0x3626A7, alpha: 0.055)
    static let rowSelectedBg = hex(0xE2E6F8)

    // MARK: Lines

    static let hairline = hex(0xE3E1F4)
    static let cardBorder = hex(0xE3E1F4)
    static let subtleDivider = hex(0xEBEAF7)
    static let inputBorder = hex(0xD0CCEC)

    // MARK: Text

    static let textPrimary = hex(0x0D0106)
    static let textSecondary = hex(0x625C60)
    static let textTertiary = hex(0x6F6A6D)

    // MARK: Meaning

    static let accent = hex(0x3626A7)
    static let accentHover = hex(0x2B1E86)
    static let accentSoft = hex(0xE2E6F8)
    /// The lighter blue of the palette: one end of the brand mark.
    static let highlight = hex(0x657ED4)

    /// Good news, as text. On a white ground and on `goodSoft`.
    static let good = hex(0x156B49)
    static let goodSoft = hex(0xE2F2EC)
    /// The same green as a dot or a small filled shape.
    static let goodMark = hex(0x1F9D6B)

    /// Something to be careful with, as text.
    static let caution = hex(0xB22416)
    /// The red of the palette itself, as a dot or a small filled shape.
    static let warn = hex(0xFF331F)
    static let cautionSoft = hex(0xFFF0EE)
    static let cautionLine = hex(0xFFC6C0)

    /// What destroys or was refused, as text on a plain ground and as a
    /// filled button.
    static let danger = hex(0xDC2C1A)
    static let dangerSoft = hex(0xFCEAE8)

    /// The shadow under a window-like surface, and the faint one under a
    /// button.
    static let shade = hex(0x1B0E3E, alpha: 0.30)
    static let shadeSmall = hex(0x0D0106, alpha: 0.08)

    /// The colours a service's letter stands on, in white. As many as
    /// `RecordEmblem.tones`, and in an order that must not change: a
    /// service keeps its colour for as long as this list stays as it is.
    static let monogramTones: [Color] = [
        0x0D0106, 0x4E52BE, 0xFF331F, 0x657ED4, 0x3626A7, 0xA32016, 0x3D4677, 0x211868,
    ].map { hex($0) }

    // MARK: Measures

    static let radiusSmall: CGFloat = 8
    static let radiusMedium: CGFloat = 10
    static let radiusCard: CGFloat = 12
    static let radiusPanel: CGFloat = 16
    static let headerHeight: CGFloat = 56
}

/// What a tinted thing says: a chip, the tile behind an icon.
enum Tone {
    case neutral
    case accent
    case good
    case caution
    case danger

    /// The colour of text and icons.
    var ink: Color {
        switch self {
        case .neutral: return Theme.textSecondary
        case .accent: return Theme.accent
        case .good: return Theme.good
        // On their soft grounds the two reds are one: the lighter of
        // them cannot be read there.
        case .caution, .danger: return Theme.caution
        }
    }

    /// The ground under them.
    var soft: Color {
        switch self {
        case .neutral: return Theme.wellBg
        case .accent: return Theme.accentSoft
        case .good: return Theme.goodSoft
        case .caution: return Theme.cautionSoft
        case .danger: return Theme.dangerSoft
        }
    }
}

// MARK: - Kinds & Levels

extension RecordKind {
    /// The picture of the kind. Kinds are told apart by it and not by a
    /// colour: they all stand on the accent.
    var icon: Icon {
        switch self {
        case .apiKey: return .key
        case .token: return .hashtag
        case .login: return .user
        case .server: return .server
        case .sshKey: return .terminal
        case .privateKey: return .lockSquare
        case .database: return .database
        case .recoveryCodes: return .numberedListLeft
        case .custom: return .page
        }
    }
}

extension SecurityLevel {
    var tone: Tone {
        switch self {
        case .open: return .good
        case .standard, .strict: return .accent
        case .offLimits: return .danger
        }
    }
}

// MARK: - Button Styles

/// The app's buttons: one that is filled for the thing to do, a raised
/// white one for the rest, and a bare one for what matters least.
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

        var height: CGFloat {
            switch self {
            case .compact: return 28
            case .regular: return 30
            case .large: return 34
            }
        }

        var horizontalPadding: CGFloat {
            switch self {
            case .compact: return 10
            case .regular: return 12
            case .large: return 14
            }
        }

        var font: Font {
            switch self {
            case .compact: return .system(size: 12.5, weight: .medium)
            case .regular: return .system(size: 12.5, weight: .medium)
            case .large: return .system(size: 13, weight: .medium)
            }
        }

        var radius: CGFloat {
            switch self {
            case .compact, .regular: return 8
            case .large: return 9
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
            let shape = RoundedRectangle(cornerRadius: size.radius, style: .continuous)
            configuration.label
                .font(size.font)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .foregroundStyle(foreground)
                .padding(.horizontal, size.horizontalPadding)
                .frame(height: size.height)
                .background(background, in: shape)
                .overlay(shape.strokeBorder(border, lineWidth: 1))
                .shadow(color: raised ? Theme.shadeSmall : .clear, radius: 1, x: 0, y: 1)
                .opacity(isEnabled ? (configuration.isPressed ? 0.86 : 1) : 0.42)
                .contentShape(shape)
                .onHover { hovered = $0 }
                .animation(.easeOut(duration: 0.12), value: hovered)
        }

        private var raised: Bool {
            switch variant {
            case .primary, .secondary, .destructive, .subtleDestructive: return true
            case .ghost: return false
            }
        }

        private var foreground: Color {
            switch variant {
            case .primary, .destructive: return .white
            case .secondary: return Theme.textPrimary
            case .ghost: return hovered ? Theme.textPrimary : Theme.textSecondary
            case .subtleDestructive: return Theme.danger
            }
        }

        private var background: Color {
            switch variant {
            case .primary: return hovered ? Theme.accentHover : Theme.accent
            case .secondary: return hovered ? Theme.wellBg : Theme.cardElevatedBg
            case .ghost: return hovered ? Theme.hoverBg : .clear
            case .destructive: return hovered ? Theme.caution : Theme.danger
            case .subtleDestructive: return hovered ? Theme.dangerSoft : Theme.cardElevatedBg
            }
        }

        private var border: Color {
            switch variant {
            case .primary, .destructive, .ghost: return .clear
            case .secondary: return Theme.cardBorder
            case .subtleDestructive: return hovered ? Theme.cautionLine : Theme.cardBorder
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

/// An icon on a soft tile of its tone.
struct IconBadge: View {
    let icon: Icon
    var tone: Tone = .accent
    var size: CGFloat = 28
    var iconSize: CGFloat = 15

    var body: some View {
        Glyph(icon, size: iconSize, line: iconSize >= 20 ? 1.5 : 1.35)
            .foregroundStyle(tone.ink)
            .frame(width: size, height: size)
            .background(tone.soft, in: RoundedRectangle(cornerRadius: size * 0.27, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// What stands in front of a record: the letter of its service, or the
/// picture of its kind.
struct RecordBadge: View {
    let record: RecordInfo
    var size: CGFloat = 28
    var iconSize: CGFloat = 15

    var body: some View {
        switch RecordEmblem.of(record) {
        case .monogram(let letter, let tone):
            // A solid tile, where a kind has a soft one: a service is
            // told from a kind before either is read.
            let shape = RoundedRectangle(cornerRadius: size * 0.27, style: .continuous)
            Text(verbatim: letter)
                .font(.system(size: size * 0.42, weight: .bold))
                .foregroundStyle(.white)
                .frame(width: size, height: size)
                .background(Theme.monogramTones[tone % Theme.monogramTones.count], in: shape)
                .overlay(shape.strokeBorder(Color.white.opacity(0.14), lineWidth: 1))
                .accessibilityHidden(true)
        case .kind:
            IconBadge(icon: record.kind.icon, tone: .accent, size: size, iconSize: iconSize)
        }
    }
}

/// A key of the keyboard, drawn small (`⏎`, `⇧⏎`, `esc`, `⌃⌥K`).
struct Keycap: View {
    let text: String
    var fontSize: CGFloat = 11

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 5, style: .continuous)
        Text(verbatim: text)
            .font(.system(size: fontSize, weight: .medium))
            .foregroundStyle(Theme.textSecondary)
            .padding(.horizontal, 5)
            .frame(minWidth: 18, minHeight: 18)
            .background(Theme.cardElevatedBg, in: shape)
            .overlay(shape.strokeBorder(Theme.cardBorder, lineWidth: 1))
            .fixedSize()
    }
}

/// A group of rows on the ground, with a line around it.
struct CredValetCard<Content: View>: View {
    var padding: CGFloat = 0
    var background: Color = Theme.cardBg
    @ViewBuilder var content: () -> Content

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: Theme.radiusCard, style: .continuous)
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(background, in: shape)
        .overlay(shape.strokeBorder(Theme.cardBorder, lineWidth: 1))
    }
}

/// The small heading in capitals above a card.
struct CredValetSectionHeader: View {
    let title: String
    var trailing: String?

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(verbatim: title.uppercased())
                .font(.system(size: 10.5, weight: .semibold))
                .tracking(0.75)
                .foregroundStyle(Theme.textTertiary)
            Spacer(minLength: 8)
            if let trailing {
                Text(verbatim: trailing)
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(Theme.textTertiary)
            }
        }
        .padding(.horizontal, 2)
        .padding(.bottom, 7)
    }
}

/// A line of one point between rows.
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

/// A line of one point between panes.
struct VerticalHairline: View {
    var color: Color = Theme.hairline

    var body: some View {
        Rectangle()
            .fill(color)
            .frame(width: 1)
    }
}

/// A `project/service` reference: the project a step back, the name in front.
struct RefPathText: View {
    let ref: Ref
    var fontSize: CGFloat = 13
    var monospaced: Bool = false
    var weight: Font.Weight = .semibold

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
            .font(.system(size: fontSize, weight: weight, design: monospaced ? .monospaced : .default))
            .lineLimit(1)
            .truncationMode(.middle)
        } else {
            Text(verbatim: ref.path)
                .font(.system(size: fontSize, weight: weight, design: monospaced ? .monospaced : .default))
                .foregroundStyle(Theme.textPrimary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}

/// The box around a field of a form.
struct CredValetFieldBox<Content: View>: View {
    @ViewBuilder var content: () -> Content

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        content()
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Theme.inputBg, in: shape)
            .overlay(shape.strokeBorder(Theme.inputBorder, lineWidth: 1))
    }
}

/// What a pane shows when it has nothing to list.
struct CredValetEmptyState: View {
    let icon: Icon
    let title: String
    let message: String
    var actionTitle: String?
    var action: (() -> Void)?

    var body: some View {
        VStack(spacing: 14) {
            IconBadge(icon: icon, tone: .accent, size: 52, iconSize: 23)

            VStack(spacing: 4) {
                Text(verbatim: title)
                    .font(.system(size: 15, weight: .semibold))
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
                    .padding(.top, 2)
            }
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// The app's mark: a white key on the two blues of the palette.
struct CredValetBrandMark: View {
    var size: CGFloat = 24

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
        Glyph(.key, size: size * 0.58, line: max(1.2, size * 0.05))
            .foregroundStyle(.white)
            .rotationEffect(.degrees(-45))
            .frame(width: size, height: size)
            .background(
                LinearGradient(
                    colors: [Theme.highlight, Theme.accent], startPoint: .topLeading, endPoint: .bottomTrailing),
                in: shape)
            .overlay(shape.strokeBorder(Color.white.opacity(0.2), lineWidth: 1))
            .accessibilityHidden(true)
    }
}
