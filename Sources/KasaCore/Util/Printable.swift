import Foundation

/// Text that came from a client, made safe to put in front of a person.
///
/// A command line, a path or a field value can hold terminal escape
/// sequences, line breaks or characters that reverse the reading direction.
/// Shown as they are, they could redraw an approval prompt or hide part of
/// it. Everything of that sort is replaced by a visible escape.
public enum Printable {
    public static func clean(_ text: String, limit: Int? = nil) -> String {
        var result = ""
        var shown = 0
        var total = 0
        for scalar in text.unicodeScalars {
            total += 1
            if let limit, shown >= limit { continue }
            shown += 1
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
                result += "\\u{" + String(scalar.value, radix: 16, uppercase: true) + "}"
            default:
                result.unicodeScalars.append(scalar)
            }
        }
        if total > shown { result += "… (\(total - shown) more characters)" }
        return result
    }
}
