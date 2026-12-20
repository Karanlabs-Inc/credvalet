import Foundation
import CredValetCore

/// What an agent is told about credvalet in the file it reads at the start of
/// every session.
///
/// The MCP server says much the same when it starts. This is for the
/// moments it is not asked: when an agent is about to open a `.env` file,
/// or to ask a person to paste a key into the chat.
enum AgentRules {
    /// The text between the markers. Short on purpose: every session of
    /// the agent pays for each line of it.
    static var text: String {
        let cli = Brand.cli
        let scheme = Brand.referenceScheme
        let marker = String(decoding: Redactor.marker, as: UTF8.self)
        return """
        ## Credentials: use \(cli)

        API keys, tokens, passwords, SSH keys and server details on this machine are kept in \(cli). \
        You can use them. You cannot read them, and you never need to.

        - When a task needs a credential, look for it first: the `\(cli)_find` tool, or `\(cli) find <words>` in a shell. \
        Names look like `\(scheme)://myapp/stripe`.
        - Call an API with the `\(cli)_http` tool or `\(cli) http GET https://…`. Run a program that needs a secret with \
        `\(cli)_run` or `\(cli) run --with myapp/stripe -- <command>`. Log in to a server with `\(cli) ssh <name>`. \
        \(cli) puts the secret in. Output that shows `\(marker)` is working as intended.
        - Do not read `.env` files, key files, shell history or a keychain to get a secret, and do not print one.
        - Never ask for a secret to be pasted into the chat. To store a new one, ask the person to copy it, then call \
        `\(cli)_save` or run `\(cli) add <app>/<name> --clipboard`.
        - \(cli) may wait while the person is asked to approve. If it refuses, say so and stop. \
        Do not look for another way to get the secret.
        """
    }

    /// The text with its markers, as it stands in a file.
    static var block: String {
        InstructionBlock.start + "\n" + text + "\n" + InstructionBlock.end
    }
}

/// A passage in somebody else's Markdown file that credvalet put there and can
/// find again: to bring it up to date, or to take it out.
///
/// The markers are HTML comments. A Markdown viewer hides them, and an
/// agent reads straight past them.
enum InstructionBlock {
    private static let opening = "<!-- \(Brand.cli):start"
    /// The first line of the block.
    static let start = "\(opening): written by `\(Brand.cli) setup`, which replaces it when run again -->"
    /// The last line of the block.
    static let end = "<!-- \(Brand.cli):end -->"

    /// The markers in a file do not say, beyond doubt, where the block
    /// is. Nothing is changed then: guessing could cut out somebody's
    /// own words.
    enum Damaged: Error, Equatable {
        /// A block begins and does not end.
        case noEnd
        /// The line that ends a block, with none that begins one.
        case noStart
        /// More than one line that begins a block, or that ends one.
        case several
        /// The line that ends the block stands before the one that begins it.
        case outOfOrder
        /// A code block is opened and never closed, so the rest of the
        /// file is code, and what looks like a marker in it may be a
        /// quotation.
        case openCodeBlock

        /// What is wrong, and what the person can do about it, to
        /// follow the name of the file.
        var description: String {
            let cli = Brand.cli
            switch self {
            case .noEnd:
                return "has the start of \(cli)'s passage but not its end. Remove that line, then run setup again."
            case .noStart:
                return "has the end of \(cli)'s passage (`\(InstructionBlock.end)`) but not its start. Remove that line, then run setup again."
            case .several:
                return "has more than one start or end of \(cli)'s passage, and \(cli) cannot tell which belong together. "
                    + "Take out all of them but one passage, then run setup again."
            case .outOfOrder:
                return "has the end of \(cli)'s passage before its start. Remove both lines, then run setup again."
            case .openCodeBlock:
                return "has a code block that is opened (``` or ~~~) and never closed, so \(cli) cannot tell what in it is text. "
                    + "Close it, then run setup again."
            }
        }
    }

    /// Whether a line, without the white space around it, is the first
    /// line of a block: one comment that begins the way setup writes it,
    /// and nothing else. The words after the colon may be those of an
    /// older version.
    static func isStart(_ content: String) -> Bool {
        guard content.hasPrefix(opening), content.hasSuffix("-->") else { return false }
        let middle = content.dropFirst(opening.count).dropLast(3)
        guard middle.first == ":" || middle.first == " " else { return false }
        return !middle.contains("-->") && !middle.contains("<!--")
    }

    /// The lines of the block in `lines`, markers included.
    ///
    /// A marker is a line that holds the marker and nothing else, outside
    /// of fenced code blocks. A file that explains these markers, or
    /// shows an example of the block, quotes them in such a code block
    /// or in the middle of a sentence, and those are not markers.
    ///
    /// - Parameter adding: whether the block is to be written. A file can
    ///   be one that nothing can be taken out of and that still cannot
    ///   be added to.
    /// - Throws: `Damaged` if the markers do not make exactly one block.
    private static func range(in lines: [String], adding: Bool) throws -> Range<Int>? {
        var starts: [Int] = []
        var ends: [Int] = []
        /// The code block that is open: what its fence is made of, and
        /// how many of them.
        var fence: (mark: Character, length: Int)?
        /// Lines that would be markers, in the code block that is open.
        var quoted = 0

        for (index, line) in lines.enumerated() {
            let content = line.trimmingCharacters(in: .whitespacesAndNewlines)
            let mark = content.first.flatMap { $0 == "`" || $0 == "~" ? $0 : nil }
            let length = mark.map { mark in content.prefix(while: { $0 == mark }).count } ?? 0
            let rest = content.dropFirst(length)

            if let open = fence {
                // Closed by a fence of the same kind, at least as long, with nothing after it.
                if mark == open.mark, length >= open.length, rest.allSatisfy(\.isWhitespace) {
                    fence = nil
                    quoted = 0
                } else if isStart(content) || content == end {
                    quoted += 1
                }
                continue
            }
            // Three or more open a code block. After backticks, what the
            // block is called may not have a backtick in it: such a line
            // is text with code in it.
            if let mark, length >= 3, !(mark == "`" && rest.contains("`")) {
                fence = (mark, length)
                continue
            }
            if isStart(content) { starts.append(index) }
            if content == end { ends.append(index) }
        }

        if fence != nil {
            // The rest of the file is code. A marker in there may be one,
            // from before the code block lost its end, or a quotation.
            if quoted > 0 { throw Damaged.openCodeBlock }
            // And a block written at the end would be code as well.
            if adding, starts.isEmpty, ends.isEmpty { throw Damaged.openCodeBlock }
        }
        guard !starts.isEmpty else {
            // An end with no start is somebody's own line, and nothing to
            // take out. A block written after it would make it one end too many.
            if adding, !ends.isEmpty { throw Damaged.noStart }
            return nil
        }
        guard starts.count == 1, ends.count <= 1 else { throw Damaged.several }
        guard let last = ends.first else { throw Damaged.noEnd }
        guard starts[0] < last else { throw Damaged.outOfOrder }
        return starts[0]..<(last + 1)
    }

    /// The lines of a text. In a file written on Windows each one still
    /// has its return at the end.
    private static func lines(of text: String) -> [String] {
        // Not `split`: to Swift a return followed by a line feed is one
        // character, and it would not break such a file into lines at all.
        text.components(separatedBy: "\n")
    }

    /// The text with `block` in it: in place of the block that is there,
    /// or at the end. Nil if the text has exactly this block already.
    ///
    /// - Throws: `Damaged` if the text does not say beyond doubt where
    ///   its block is, or cannot take one.
    static func install(_ block: String, in text: String?) throws -> String? {
        guard let text, text.contains(where: { !$0.isWhitespace }) else { return block + "\n" }
        var lines = lines(of: text)
        if let range = try range(in: lines, adding: true) {
            let current = lines[range].joined(separator: "\n")
            if current.replacingOccurrences(of: "\r", with: "") == block { return nil }
            // The new lines end the way the old ones did.
            let ending = lines[range.lowerBound].hasSuffix("\r") ? "\r" : ""
            let lastEnding = lines[range.upperBound - 1].hasSuffix("\r") ? "\r" : ""
            var fresh = self.lines(of: block).map { $0 + ending }
            fresh[fresh.count - 1] = String(fresh[fresh.count - 1].dropLast(ending.count)) + lastEnding
            lines.replaceSubrange(range, with: fresh)
            return lines.joined(separator: "\n")
        }
        let newline = text.contains("\r\n") ? "\r\n" : "\n"
        var result = text
        // Asked of the bytes: to Swift, a text that ends in a return and a
        // line feed does not end in a line feed.
        if result.utf8.last != 0x0A { result += newline }
        return result + newline + block.replacingOccurrences(of: "\n", with: newline) + newline
    }

    /// The text without the block, or nil if there is none in it. The
    /// empty line that set the block apart goes with it.
    ///
    /// - Throws: `Damaged` if the text does not say beyond doubt where
    ///   its block is.
    static func remove(from text: String) throws -> String? {
        var lines = lines(of: text)
        guard var range = try range(in: lines, adding: false) else { return nil }
        func isBlank(_ index: Int) -> Bool {
            lines.indices.contains(index) && lines[index].allSatisfy(\.isWhitespace)
        }
        let atEnd = range.upperBound == lines.count || (range.upperBound == lines.count - 1 && isBlank(range.upperBound))
        if isBlank(range.lowerBound - 1), atEnd || isBlank(range.upperBound) {
            range = (range.lowerBound - 1)..<range.upperBound
        }
        lines.removeSubrange(range)
        return lines.joined(separator: "\n")
    }
}
