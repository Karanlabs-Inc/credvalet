import Foundation

/// Text that came from a client, made safe to put in front of a person.
///
/// A command line, a path or a field value can hold terminal escape
/// sequences, line breaks or characters that reverse the reading direction.
/// Shown as they are, they could redraw an approval prompt or hide part of
/// it. Everything of that sort is replaced by a visible escape.
///
/// In a prompt a person says yes to, so is a character that draws as
/// nothing at all (`showingBlanks`). A run of them looks like the end of
/// the text, and what comes after it is then somewhere a person does not
/// look: further down, or past the edge.
public enum Printable {
    /// Characters that take up room and show nothing, and are not in a
    /// category that says so.
    private static let blanks: Set<UInt32> = [
        0x034F,  // combining grapheme joiner
        0x115F, 0x1160,  // Hangul fillers
        0x17B4, 0x17B5,  // Khmer inherent vowels
        0x2800,  // Braille pattern blank
        0x3164,  // Hangul filler
        0xFFA0,  // halfwidth Hangul filler
    ]

    private static func isShown(_ scalar: Unicode.Scalar, showingBlanks: Bool) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
            return false
        case .spaceSeparator:
            // The one space people type. Every other kind is a way to
            // make a gap that is not what it looks like.
            return !showingBlanks || scalar.value == 0x20
        default:
            return !showingBlanks || !blanks.contains(scalar.value)
        }
    }

    /// How many marks may sit on one letter in a prompt. Writing systems
    /// that stack marks stay under this. A hundred on one letter draw a
    /// column of ink over the lines above and below.
    static let maximumStackedMarks = 4

    /// - Parameter showingBlanks: also escape the characters that draw as
    ///   empty room, other than the plain space, and marks piled on one
    ///   letter. For text a person reads before saying yes.
    /// - Parameter limit: counted in code points, as every length of text
    ///   shown to a person is: a visible character can be made of any
    ///   number of them.
    public static func clean(_ text: String, limit: Int? = nil, showingBlanks: Bool = false) -> String {
        var result = ""
        var shown = 0
        var total = 0
        var marks = 0
        for scalar in text.unicodeScalars {
            total += 1
            if let limit, shown >= limit { continue }
            shown += 1
            switch scalar.properties.generalCategory {
            case .nonspacingMark, .enclosingMark, .spacingMark: marks += 1
            default: marks = 0
            }
            if isShown(scalar, showingBlanks: showingBlanks), !(showingBlanks && marks > maximumStackedMarks) {
                result.unicodeScalars.append(scalar)
            } else {
                result += "\\u{" + String(scalar.value, radix: 16, uppercase: true) + "}"
            }
        }
        if total > shown { result += "… (\(total - shown) more characters)" }
        return result
    }
}
