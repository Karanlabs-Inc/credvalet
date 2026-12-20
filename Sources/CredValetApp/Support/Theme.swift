import AppKit
import CredValetCore
import Observation
import SwiftUI

/// Which palette the app's windows use.
enum AppAppearance: String, CaseIterable, Identifiable, Equatable, Sendable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: return "System"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }

    var description: String {
        switch self {
        case .system: return "Follows your Mac's Light or Dark appearance."
        case .light: return "Always uses the light palette."
        case .dark: return "Always uses the dark palette."
        }
    }

    /// The AppKit appearance to set on each window. Nil lets AppKit follow the Mac.
    @MainActor var nsAppearance: NSAppearance? {
        switch self {
        case .system: return nil
        case .light: return NSAppearance(named: .aqua)
        case .dark: return NSAppearance(named: .darkAqua)
        }
    }

    static let preferencesKey = "appAppearance"

    init(stored: Any?) {
        if let raw = stored as? String, let parsed = AppAppearance(rawValue: raw) {
            self = parsed
        } else {
            self = .system
        }
    }

    static func load(from defaults: UserDefaults = .standard) -> AppAppearance {
        AppAppearance(stored: defaults.object(forKey: preferencesKey))
    }

    func save(to defaults: UserDefaults = .standard) {
        if self == .system {
            defaults.removeObject(forKey: Self.preferencesKey)
        } else {
            defaults.set(rawValue, forKey: Self.preferencesKey)
        }
    }
}

/// The chosen appearance, persisted in user defaults and applied to every
/// window the app owns.
@MainActor
@Observable
final class AppearanceController {
    private(set) var setting: AppAppearance
    @ObservationIgnored var onChange: ((AppAppearance) -> Void)?
    @ObservationIgnored private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        setting = AppAppearance.load(from: defaults)
    }

    func change(to setting: AppAppearance) {
        guard self.setting != setting else { return }
        self.setting = setting
        setting.save(to: defaults)
        onChange?(setting)
    }
}

/// The colours and measures of the app.
///
/// Two paired palettes built on the same indigo, periwinkle, and vermilion
/// DNA: cool alabaster in light mode, calm obsidian-indigo in dark mode.
/// Appearance is set on each window and not on the app as a whole, so the
/// menu bar item stays the system's to colour.
///
/// Text colours are chosen so that each can be read on every surface it
/// is written on: at least 4.5 to 1 in both light and dark modes.
enum Theme {
    private static func srgb(_ value: UInt32, alpha: CGFloat = 1) -> NSColor {
        NSColor(
            srgbRed: CGFloat((value >> 16) & 0xFF) / 255, green: CGFloat((value >> 8) & 0xFF) / 255,
            blue: CGFloat(value & 0xFF) / 255, alpha: alpha)
    }

    private static func fixed(_ value: UInt32, alpha: CGFloat = 1) -> Color {
        Color(nsColor: srgb(value, alpha: alpha))
    }

    private static func dynamic(light: UInt32, dark: UInt32, alpha: CGFloat = 1) -> Color {
        dynamic(light: light, lightAlpha: alpha, dark: dark, darkAlpha: alpha)
    }

    private static func dynamic(
        light: UInt32, lightAlpha: CGFloat = 1, dark: UInt32, darkAlpha: CGFloat = 1
    ) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return isDark ? srgb(dark, alpha: darkAlpha) : srgb(light, alpha: lightAlpha)
        })
    }

    /// Resolves a dynamic SwiftUI colour into a concrete `NSColor` for a given
    /// colour scheme, for AppKit surfaces that bake an image (`Menu` labels).
    @MainActor static func resolvedNSColor(_ color: Color, for scheme: ColorScheme) -> NSColor {
        let appearance = NSAppearance(named: scheme == .dark ? .darkAqua : .aqua)
        let dynamic = NSColor(color)
        var resolved = dynamic
        appearance?.performAsCurrentDrawingAppearance {
            resolved = dynamic.usingColorSpace(.sRGB) ?? dynamic
        }
        return resolved
    }

    // MARK: Surfaces

    /// The ground of the main window.
    static let canvasBg = dynamic(light: 0xFBFBFF, dark: 0x161523)
    static let listBg = dynamic(light: 0xFBFBFF, dark: 0x161523)
    static let sidebarBg = dynamic(light: 0xEFEEFA, dark: 0x11101B)
    static let panelBg = dynamic(light: 0xFDFDFF, dark: 0x181726)
    static let panelFooterBg = dynamic(light: 0xEFEEFA, dark: 0x12111D)

    /// A card on the ground: slightly lifted, with a line around it.
    static let cardBg = dynamic(light: 0xFDFDFF, dark: 0x1C1B2C)
    /// What is raised above its surroundings: a button, a keycap, a selected pill.
    static let cardElevatedBg = dynamic(light: 0xFFFFFF, dark: 0x242338)
    /// What is set into the ground: a search field, a value, a tag.
    static let wellBg = dynamic(light: 0xF0EFFA, dark: 0x212034)
    static let codeWellBg = wellBg
    static let searchWellBg = wellBg
    /// A well on the sidebar, distinct from the rail behind it.
    static let sidebarWellBg = dynamic(light: 0xDEDCF3, dark: 0x232237)
    static let inputBg = dynamic(light: 0xFFFFFF, dark: 0x12111D)
    /// Recessed track under a segmented control inside a card.
    static let segmentedTrackBg = dynamic(light: 0xF0EFFA, dark: 0x12111D)
    static let segmentedPillBorder = dynamic(light: 0xE3E1F4, dark: 0x3B3958)

    static let hoverBg = dynamic(light: 0x3626A7, lightAlpha: 0.055, dark: 0x8F9FF5, darkAlpha: 0.09)
    static let rowSelectedBg = dynamic(light: 0xE2E6F8, dark: 0x262849)

    // MARK: Lines

    static let hairline = dynamic(light: 0xE3E1F4, dark: 0x2D2C44)
    static let cardBorder = dynamic(light: 0xE3E1F4, dark: 0x2D2C44)
    static let subtleDivider = dynamic(light: 0xEBEAF7, dark: 0x242338)
    static let inputBorder = dynamic(light: 0xD0CCEC, dark: 0x3B3958)

    // MARK: Text

    static let textPrimary = dynamic(light: 0x0D0106, dark: 0xF4F4FC)
    static let textSecondary = dynamic(light: 0x625C60, dark: 0xB2AFC8)
    static let textTertiary = dynamic(light: 0x6F6A6D, dark: 0x9793B3)

    // MARK: Meaning

    /// Accent ink for text, icons, selection highlights, and tints.
    static let accent = dynamic(light: 0x3626A7, dark: 0x98ABF8)
    /// Solid accent fill behind white text (primary buttons, badges, + button).
    static let accentFill = dynamic(light: 0x3626A7, dark: 0x5042D1)
    static let accentHover = dynamic(light: 0x2B1E86, dark: 0x6052DF)
    static let accentSoft = dynamic(light: 0xE2E6F8, dark: 0x252748)
    /// The lighter blue of the palette.
    static let highlight = dynamic(light: 0x657ED4, dark: 0x7B93E8)

    /// Good news, as text. On the ground and on `goodSoft`.
    static let good = dynamic(light: 0x156B49, dark: 0x4ADEA5)
    static let goodSoft = dynamic(light: 0xE2F2EC, dark: 0x142E27)
    /// The same green as a dot or a small filled shape.
    static let goodMark = dynamic(light: 0x1F9D6B, dark: 0x34C78D)

    /// Something to be careful with, as text.
    static let caution = dynamic(light: 0xB22416, dark: 0xFF7E70)
    /// Solid warning banner fill behind white text.
    static let cautionBannerBg = dynamic(light: 0xB22416, dark: 0xB8281A)
    /// The red of the palette itself, as a dot or a small filled shape.
    static let warn = dynamic(light: 0xFF331F, dark: 0xFF5242)
    static let cautionSoft = dynamic(light: 0xFFF0EE, dark: 0x30181C)
    static let cautionLine = dynamic(light: 0xFFC6C0, dark: 0x632A2E)

    /// What destroys or was refused, as text on a surface.
    static let danger = dynamic(light: 0xDC2C1A, dark: 0xFF7668)
    /// Solid destructive button fill behind white text.
    static let dangerFill = dynamic(light: 0xDC2C1A, dark: 0xD43122)
    static let dangerFillHover = dynamic(light: 0xB22416, dark: 0xB82416)
    static let dangerSoft = dynamic(light: 0xFCEAE8, dark: 0x33171B)

    /// The shadow under a window-like surface, and the faint one under a
    /// button.
    static let shade = dynamic(light: 0x1B0E3E, lightAlpha: 0.30, dark: 0x05040B, darkAlpha: 0.55)
    static let shadeSmall = dynamic(light: 0x0D0106, lightAlpha: 0.08, dark: 0x05040B, darkAlpha: 0.36)

    // Fixed brand-mark colours so the in-app emblem always matches AppIcon.icns.
    static let brandTileTop = fixed(0xFFFFFF)
    static let brandTileBottom = fixed(0xF0EFFA)
    static let brandIndigo = fixed(0x3626A7)
    static let brandIndigoDeep = fixed(0x2B1E86)
    static let brandPeriwinkle = fixed(0x657ED4)
    static let brandVeilSoft = fixed(0xE2E6F8)
    static let brandTileBorder = dynamic(light: 0xD0CCEC, lightAlpha: 0.85, dark: 0xFFFFFF, darkAlpha: 0.18)

    /// The colours a service's letter stands on, in white. As many as
    /// `RecordEmblem.tones`, and in an order that must not change: a
    /// service keeps its colour for as long as this list stays as it is.
    static let monogramTones: [Color] = [
        dynamic(light: 0x0D0106, dark: 0x34324A),
        dynamic(light: 0x4E52BE, dark: 0x585CD0),
        dynamic(light: 0xFF331F, dark: 0xE53928),
        dynamic(light: 0x657ED4, dark: 0x5B74CE),
        dynamic(light: 0x3626A7, dark: 0x4D3EC6),
        dynamic(light: 0xA32016, dark: 0xB82D22),
        dynamic(light: 0x3D4677, dark: 0x4C5791),
        dynamic(light: 0x211868, dark: 0x3B2F96),
    ]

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
            case .primary: return hovered ? Theme.accentHover : Theme.accentFill
            case .secondary: return hovered ? Theme.wellBg : Theme.cardElevatedBg
            case .ghost: return hovered ? Theme.hoverBg : .clear
            case .destructive: return hovered ? Theme.dangerFillHover : Theme.dangerFill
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

/// A key of the keyboard, drawn small (`⏎`, `⇧⏎`, `esc`, `⌃⌥⌘K`).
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

/// The app's mark: a deep indigo secret pill veiled behind a frosted periwinkle glass shield.
struct CredValetBrandMark: View {
    var size: CGFloat = 24

    var body: some View {
        let tile = RoundedRectangle(cornerRadius: size * 0.225, style: .continuous)
        let veil = RoundedRectangle(cornerRadius: size * 0.125, style: .continuous)
        let stroke = max(0.75, size * 0.032)

        ZStack {
            tile.fill(
                LinearGradient(
                    colors: [Theme.brandTileTop, Theme.brandTileBottom],
                    startPoint: .top, endPoint: .bottom))

            Capsule()
                .fill(
                    LinearGradient(
                        colors: [Theme.brandIndigo, Theme.brandIndigoDeep],
                        startPoint: .top, endPoint: .bottom))
                .overlay(
                    Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: max(0.5, size * 0.02))
                )
                .frame(width: size * 0.315, height: size * 0.56)
                .offset(y: -size * 0.085)

            ZStack {
                LinearGradient(
                    colors: [Theme.brandTileTop.opacity(0.78), Theme.brandVeilSoft.opacity(0.88)],
                    startPoint: .top, endPoint: .bottom)

                Capsule()
                    .fill(Theme.brandIndigo.opacity(0.84))
                    .frame(width: size * 0.315, height: size * 0.56)
                    .offset(y: -size * 0.20)
                    .blur(radius: max(0.8, size * 0.055))

                LinearGradient(
                    colors: [Theme.brandPeriwinkle.opacity(0.26), Theme.brandPeriwinkle.opacity(0.54)],
                    startPoint: .top, endPoint: .bottom)

                LinearGradient(
                    colors: [Color.white.opacity(0.46), .clear],
                    startPoint: .top, endPoint: .center)
            }
            .frame(width: size * 0.525, height: size * 0.505)
            .clipShape(veil)
            .overlay(
                veil.strokeBorder(
                    LinearGradient(
                        colors: [Color.white.opacity(0.92), Theme.brandPeriwinkle.opacity(0.68)],
                        startPoint: .top, endPoint: .bottom),
                    lineWidth: stroke)
            )
            .shadow(color: Theme.brandIndigo.opacity(0.18), radius: max(0.8, size * 0.055), y: max(0.5, size * 0.025))
            .offset(y: size * 0.115)
        }
        .frame(width: size, height: size)
        .clipShape(tile)
        .overlay(tile.strokeBorder(Theme.brandTileBorder, lineWidth: stroke))
        .shadow(color: Theme.shadeSmall, radius: max(1, size * 0.06), y: max(0.5, size * 0.03))
        .accessibilityHidden(true)
    }
}
