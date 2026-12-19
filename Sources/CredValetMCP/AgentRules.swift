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

    struct Damaged: Error, Equatable {}

    /// The lines of the block in `lines`, markers included.
    ///
    /// - Throws: `Damaged` if a block begins and does not end. Guessing
    ///   where it was meant to end could cut out somebody's own words.
    private static func range(in lines: [String]) throws -> Range<Int>? {
        func content(_ line: String) -> String {
            line.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard let first = lines.firstIndex(where: { content($0).hasPrefix(opening) }) else { return nil }
        guard let last = lines[first...].firstIndex(where: { content($0) == end }) else { throw Damaged() }
        return first..<(last + 1)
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
    static func install(_ block: String, in text: String?) throws -> String? {
        guard let text, text.contains(where: { !$0.isWhitespace }) else { return block + "\n" }
        var lines = lines(of: text)
        if let range = try range(in: lines) {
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
    static func remove(from text: String) throws -> String? {
        var lines = lines(of: text)
        guard var range = try range(in: lines) else { return nil }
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
