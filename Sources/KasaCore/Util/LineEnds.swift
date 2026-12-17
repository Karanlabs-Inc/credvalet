import Foundation

extension String {
    /// The text without the line ends that follow its last line.
    ///
    /// To Swift a carriage return and a line feed together are one
    /// `Character`, so `hasSuffix("\n")` is false for text that ends the
    /// way a Windows program ends a line, and a loop built on it leaves
    /// that ending in place. This looks at the scalars instead.
    public var withoutTrailingLineEnds: String {
        let scalars = unicodeScalars
        var end = scalars.endIndex
        while end > scalars.startIndex {
            let before = scalars.index(before: end)
            guard scalars[before] == "\n" || scalars[before] == "\r" else { break }
            end = before
        }
        return String(scalars[..<end])
    }
}
