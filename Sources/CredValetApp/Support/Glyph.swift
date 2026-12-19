import AppKit
import SwiftUI

/// An icon, drawn in the colour of the text around it.
///
/// The lines keep their width at every size: an icon of 13 points and one
/// of 22 are drawn with the same pen, as the letters next to them are.
struct Glyph: View {
    let icon: Icon
    var size: CGFloat = 16
    /// The width of the lines, in points.
    var line: CGFloat = 1.35

    init(_ icon: Icon, size: CGFloat = 16, line: CGFloat = 1.35) {
        self.icon = icon
        self.size = size
        self.line = line
    }

    var body: some View {
        let drawing = icon.drawing
        ZStack {
            Outline(path: drawing.lines)
                .stroke(style: StrokeStyle(lineWidth: line, lineCap: .round, lineJoin: .round))
            if !drawing.shapes.isEmpty {
                Outline(path: drawing.shapes).fill()
            }
        }
        .frame(width: size, height: size)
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

/// What an icon consists of: lines to draw and shapes to fill.
struct IconDrawing {
    /// The side of the box the icons are drawn in.
    static let box: CGFloat = 24

    let lines: Path
    let shapes: Path

    /// Reads a path written with `M`, `L`, `C` and `Z` and absolute
    /// coordinates, which is all `scripts/icons/generate.py` writes.
    static func path(_ source: String) -> Path {
        var path = Path()
        var command: Character?
        var numbers: [CGFloat] = []
        var digits = ""

        func endNumber() {
            if let value = Double(digits) { numbers.append(CGFloat(value)) }
            digits = ""
        }
        func endCommand() {
            endNumber()
            switch command {
            case "M" where numbers.count == 2:
                path.move(to: CGPoint(x: numbers[0], y: numbers[1]))
            case "L" where numbers.count == 2:
                path.addLine(to: CGPoint(x: numbers[0], y: numbers[1]))
            case "C" where numbers.count == 6:
                path.addCurve(
                    to: CGPoint(x: numbers[4], y: numbers[5]),
                    control1: CGPoint(x: numbers[0], y: numbers[1]),
                    control2: CGPoint(x: numbers[2], y: numbers[3]))
            case "Z":
                path.closeSubpath()
            default:
                break
            }
            numbers = []
        }

        for character in source {
            switch character {
            case "M", "L", "C", "Z":
                endCommand()
                command = character
            case " ":
                endNumber()
            default:
                digits.append(character)
            }
        }
        endCommand()
        return path
    }
}

extension Icon {
    /// Read once for each icon and kept.
    @MainActor private static var drawings: [Icon: IconDrawing] = [:]

    @MainActor var drawing: IconDrawing {
        if let known = Self.drawings[self] { return known }
        let source = self.source
        let drawing = IconDrawing(lines: IconDrawing.path(source.lines), shapes: IconDrawing.path(source.shapes))
        Self.drawings[self] = drawing
        return drawing
    }

    /// The icon as a picture for the menu bar: a template, which the
    /// system draws in the menu bar's own colour.
    @MainActor
    func template(size: CGFloat = 17, line: CGFloat = 1.5) -> NSImage {
        let image = picture(size: size, line: line, color: .black)
        image.isTemplate = true
        return image
    }

    /// The icon as a picture in one colour, for the places that take a
    /// picture and no view: the label of a menu.
    @MainActor
    func picture(size: CGFloat, line: CGFloat = 1.35, color: NSColor) -> NSImage {
        let drawing = self.drawing
        return NSImage(size: NSSize(width: size, height: size), flipped: true) { bounds in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            let scale = bounds.width / IconDrawing.box
            var transform = CGAffineTransform(scaleX: scale, y: scale)
            context.setStrokeColor(color.cgColor)
            context.setFillColor(color.cgColor)
            context.setLineWidth(line)
            context.setLineCap(.round)
            context.setLineJoin(.round)
            if let lines = drawing.lines.cgPath.copy(using: &transform) {
                context.addPath(lines)
                context.strokePath()
            }
            if !drawing.shapes.isEmpty, let shapes = drawing.shapes.cgPath.copy(using: &transform) {
                context.addPath(shapes)
                context.fillPath()
            }
            return true
        }
    }
}

/// A title with an icon in front of it, for a button.
struct GlyphLabel: View {
    let title: String
    let icon: Icon
    var size: CGFloat = 14

    init(_ title: String, _ icon: Icon, size: CGFloat = 14) {
        self.title = title
        self.icon = icon
        self.size = size
    }

    var body: some View {
        HStack(spacing: 5) {
            Glyph(icon, size: size)
                .accessibilityHidden(true)
            Text(verbatim: title)
        }
    }
}
