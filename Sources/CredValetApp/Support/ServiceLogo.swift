import AppKit
import SwiftUI
import CredValetCore

// The logos themselves are in `ServiceLogoDrawings.swift`, which
// `scripts/icons/generate.py` writes. This is how one is found and drawn.

extension ServiceLogo {
    /// The logo of a service, if the app has it.
    ///
    /// The service is named as a record names it: by its identifier in
    /// the catalog, or in a person's own words. `Hugging Face`,
    /// `hugging-face` and `huggingface` are one name here.
    ///
    /// A logo says what a record is called, and nothing about where its
    /// secret goes: that is the record's hosts, which are shown in words.
    static func of(service: String) -> ServiceLogo? {
        let key = folded(service)
        return names[key] ?? catalogNames[key]
    }

    /// A name as it is looked up: its letters and digits, in lower case.
    ///
    /// What is between them is left out. A letter the table is not
    /// written in is not: `şx` is no way of writing `x`, and such a name
    /// folds to nothing, which no logo is listed under.
    static func folded(_ name: String) -> String {
        var folded = String.UnicodeScalarView()
        for scalar in name.lowercased().unicodeScalars {
            if ("a"..."z").contains(scalar) || ("0"..."9").contains(scalar) {
                folded.append(scalar)
            } else if scalar.properties.isAlphabetic || scalar.properties.numericType != nil {
                return ""
            }
        }
        return String(folded)
    }

    /// The catalog's services under the names it shows them by, which are
    /// not always their identifiers: `Supabase project` is `supabase`.
    private static let catalogNames: [String: ServiceLogo] = {
        var table: [String: ServiceLogo] = [:]
        for definition in ServiceCatalog.all {
            guard let logo = names[folded(definition.id)] else { continue }
            table[folded(definition.name)] = logo
        }
        return table
    }()

    /// How much of its tile a mark takes, along each side.
    static let markShare: CGFloat = 0.56

    /// How light the brand's colour is: 0 for black, 1 for white.
    var luminance: Double {
        func linear(_ shift: UInt32) -> Double {
            let value = Double((color >> shift) & 0xFF) / 255
            return value <= 0.04045 ? value / 12.92 : pow((value + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * linear(16) + 0.7152 * linear(8) + 0.0722 * linear(0)
    }

    /// Whether the mark is drawn dark on its colour. White is how a mark
    /// is known on most colours, and on a light one it cannot be seen.
    var hasDarkInk: Bool { luminance > 0.45 }

    /// The colour of a dark mark: the darkest of the app's own colours.
    static let darkInk: UInt32 = 0x0D0106

    private static func nsColor(_ value: UInt32) -> NSColor {
        NSColor(
            srgbRed: CGFloat((value >> 16) & 0xFF) / 255, green: CGFloat((value >> 8) & 0xFF) / 255,
            blue: CGFloat(value & 0xFF) / 255, alpha: 1)
    }

    var tile: NSColor { Self.nsColor(color) }
    var ink: NSColor { hasDarkInk ? Self.nsColor(Self.darkInk) : .white }

    /// Read once for each logo and kept.
    @MainActor private static var drawings: [ServiceLogo: ServiceLogoDrawing] = [:]

    @MainActor var drawing: ServiceLogoDrawing {
        if let known = Self.drawings[self] { return known }
        let source = self.source
        let drawing = ServiceLogoDrawing(
            shapes: source.shapes.map { (IconDrawing.path($0.path), $0.opacity) }, evenOdd: source.evenOdd)
        Self.drawings[self] = drawing
        return drawing
    }

    /// The tile with the mark on it as a picture, for the places that
    /// take a picture and no view: an entry of a menu.
    @MainActor
    func picture(size: CGFloat) -> NSImage {
        let drawing = self.drawing
        let tile = self.tile, ink = self.ink
        return NSImage(size: NSSize(width: size, height: size), flipped: true) { bounds in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            let radius = size * ServiceBadgeMeasures.cornerShare
            context.addPath(CGPath(roundedRect: bounds, cornerWidth: radius, cornerHeight: radius, transform: nil))
            context.setFillColor(tile.cgColor)
            context.fillPath()
            let side = size * Self.markShare
            let scale = side / IconDrawing.box
            var transform = CGAffineTransform(translationX: (size - side) / 2, y: (size - side) / 2)
                .scaledBy(x: scale, y: scale)
            for shape in drawing.shapes {
                guard let path = shape.path.cgPath.copy(using: &transform) else { continue }
                context.addPath(path)
                context.setFillColor(ink.withAlphaComponent(shape.opacity).cgColor)
                context.fillPath(using: drawing.evenOdd ? .evenOdd : .winding)
            }
            return true
        }
    }
}

/// What a logo consists of: shapes to fill, each as opaque as it says.
struct ServiceLogoDrawing {
    let shapes: [(path: Path, opacity: Double)]
    let evenOdd: Bool
}

/// The measures the tile of a service shares between its view and its
/// picture.
enum ServiceBadgeMeasures {
    /// The radius of a tile's corners, as a part of its side.
    static let cornerShare: CGFloat = 0.27
}

/// The mark of a service, in the colour of the text around it.
struct ServiceMark: View {
    let logo: ServiceLogo

    var body: some View {
        let drawing = logo.drawing
        ZStack {
            ForEach(drawing.shapes.indices, id: \.self) { index in
                Outline(path: drawing.shapes[index].path)
                    .fill(style: FillStyle(eoFill: drawing.evenOdd))
                    .opacity(drawing.shapes[index].opacity)
            }
        }
    }

    /// A drawing made for a box of 24 by 24, fitted to the room it gets.
    private struct Outline: Shape {
        let path: Path

        func path(in rect: CGRect) -> Path {
            let scale = min(rect.width, rect.height) / IconDrawing.box
            return path.applying(
                CGAffineTransform(translationX: rect.minX, y: rect.minY).scaledBy(x: scale, y: scale))
        }
    }
}

/// The logo of a service on a tile of the brand's colour.
struct ServiceLogoBadge: View {
    let logo: ServiceLogo
    var size: CGFloat = 28

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * ServiceBadgeMeasures.cornerShare, style: .continuous)
        ServiceMark(logo: logo)
            .foregroundStyle(Color(nsColor: logo.ink))
            .frame(width: size * ServiceLogo.markShare, height: size * ServiceLogo.markShare)
            .frame(width: size, height: size)
            .background(Color(nsColor: logo.tile), in: shape)
            // The line that keeps a black tile apart from a dark ground.
            .overlay(shape.strokeBorder(Color.white.opacity(0.14), lineWidth: 1))
            .accessibilityHidden(true)
    }
}

/// The letter of a service on a tile of the colour it was given.
struct MonogramBadge: View {
    let letter: String
    let tone: Int
    var size: CGFloat = 28

    var body: some View {
        // A solid tile, where a kind has a soft one: a service is told
        // from a kind before either is read.
        let shape = RoundedRectangle(cornerRadius: size * ServiceBadgeMeasures.cornerShare, style: .continuous)
        Text(verbatim: letter)
            .font(.system(size: size * 0.42, weight: .bold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(Theme.monogramTones[tone % Theme.monogramTones.count], in: shape)
            .overlay(shape.strokeBorder(Color.white.opacity(0.14), lineWidth: 1))
            .accessibilityHidden(true)
    }
}

/// The emblems of services as pictures, for the entries of a menu.
@MainActor
enum ServicePictures {
    private struct Key: Hashable {
        let service: String
        let size: CGFloat
        let dark: Bool
    }

    /// Made once for each service, size and appearance, and kept: a menu
    /// is put together again whenever the form around it changes.
    private static var known: [Key: NSImage] = [:]

    /// The room after an emblem, which is part of its picture: a closed
    /// list of choices puts the name right against the picture.
    static let gap: CGFloat = 4

    /// A picture with the room after it.
    private static func entry(_ emblem: NSImage, size: CGFloat) -> NSImage {
        NSImage(size: NSSize(width: size + gap, height: size), flipped: false) { _ in
            emblem.draw(in: NSRect(x: 0, y: 0, width: size, height: size))
            return true
        }
    }

    /// The emblem of a service, with the room after it: its logo, or its
    /// letter on its colour.
    static func picture(of service: String, size: CGFloat = 16, scheme: ColorScheme) -> NSImage {
        let key = Key(service: service, size: size, dark: scheme == .dark)
        if let picture = known[key] { return picture }
        let emblem: NSImage
        switch RecordEmblem.of(service: service) {
        case .logo(let logo):
            emblem = logo.picture(size: size)
        case .monogram(let letter, let tone):
            emblem = monogram(letter, tone: tone, size: size, scheme: scheme)
        case .kind, nil:
            // A name with no letter in it. The catalog has none.
            emblem = NSImage(size: NSSize(width: size, height: size), flipped: false) { _ in true }
        }
        let picture = entry(emblem, size: size)
        known[key] = picture
        return picture
    }

    /// What stands for no service at all: the picture of a kind on its
    /// soft tile, which is what a record without a service is shown by.
    static func picture(of kind: RecordKind, size: CGFloat = 16, scheme: ColorScheme) -> NSImage {
        let key = Key(service: "kind:" + kind.rawValue, size: size, dark: scheme == .dark)
        if let picture = known[key] { return picture }
        let ground = Theme.resolvedNSColor(Tone.accent.soft, for: scheme)
        let glyph = kind.icon.picture(
            size: size * 0.62, line: 1.1, color: Theme.resolvedNSColor(Tone.accent.ink, for: scheme))
        let emblem = NSImage(size: NSSize(width: size, height: size), flipped: false) { bounds in
            let radius = size * ServiceBadgeMeasures.cornerShare
            ground.setFill()
            NSBezierPath(roundedRect: bounds, xRadius: radius, yRadius: radius).fill()
            glyph.draw(in: bounds.insetBy(dx: size * 0.19, dy: size * 0.19))
            return true
        }
        let picture = entry(emblem, size: size)
        known[key] = picture
        return picture
    }

    private static func monogram(_ letter: String, tone: Int, size: CGFloat, scheme: ColorScheme) -> NSImage {
        let ground = Theme.resolvedNSColor(Theme.monogramTones[tone % Theme.monogramTones.count], for: scheme)
        return NSImage(size: NSSize(width: size, height: size), flipped: false) { bounds in
            let radius = size * ServiceBadgeMeasures.cornerShare
            ground.setFill()
            NSBezierPath(roundedRect: bounds, xRadius: radius, yRadius: radius).fill()
            let text = NSAttributedString(string: letter, attributes: [
                .font: NSFont.systemFont(ofSize: size * 0.6, weight: .bold), .foregroundColor: NSColor.white,
            ])
            let box = text.size()
            text.draw(at: NSPoint(x: bounds.midX - box.width / 2, y: bounds.midY - box.height / 2))
            return true
        }
    }
}

/// A service as an entry of a menu: its emblem and its name.
struct ServiceMenuLabel: View {
    @Environment(\.colorScheme) private var colorScheme
    let service: ServiceDefinition

    var body: some View {
        Label {
            Text(verbatim: service.name)
        } icon: {
            Image(nsImage: ServicePictures.picture(of: service.id, scheme: colorScheme))
        }
    }
}

/// The entry for a record of no service: the picture of its kind.
struct NoServiceMenuLabel: View {
    @Environment(\.colorScheme) private var colorScheme
    let kind: RecordKind

    var body: some View {
        Label {
            Text("None of these")
        } icon: {
            Image(nsImage: ServicePictures.picture(of: kind, scheme: colorScheme))
        }
    }
}
