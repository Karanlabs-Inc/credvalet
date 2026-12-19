import Foundation
import CredValetCore

/// Stops a prompt that carries a credential before the agent sends it to
/// its model.
///
/// An agent runs this as a hook each time a person submits a prompt, with
/// the prompt in a JSON object on standard input. The guard answers on
/// standard output, in the words that agent expects.
///
/// It is a seat belt, not a wall. It catches the paste a person did not
/// mean to make, in the formats `SecretDetector` knows. A person can
/// overrule it with one word. And by the time a hook runs, what was typed
/// may already be in the agent's own history files, where no hook can
/// take it back.
public enum PasteGuard {
    /// The word that lets a prompt through, as its first or its last word.
    public static let overrideWord = "\(Brand.cli)-allow"

    /// The arguments an agent's hook runs this command with.
    public static func arguments(for agent: Agent) -> [String] {
        ["hook", "paste-guard", "--agent", agent.rawValue]
    }

    /// What the hook answers.
    public struct Verdict: Equatable, Sendable {
        /// Whether the prompt is stopped.
        public var blocked: Bool
        /// What goes to standard output, exactly. May be nothing.
        public var output: String
        /// Something for standard error, where the agent's debug log
        /// picks it up.
        public var note: String?
    }

    /// How many findings a message lists before it says "and more".
    static let listed = 4

    /// Judges the input of one hook call.
    ///
    /// Input that cannot be read is let through. A guard that stopped
    /// every prompt the day an agent changed its format would be switched
    /// off, and then it would stop nothing.
    public static func check(input: Data, agent: Agent) -> Verdict {
        guard let message = try? JSON.parse(input), message.members != nil else {
            return allow(agent, note: "the hook input was not a JSON object, so the prompt was not checked")
        }
        guard let prompt = message["prompt"]?.string else {
            return allow(agent, note: "the hook input had no prompt in it, so nothing was checked")
        }
        let findings = SecretDetector.scan(prompt, limit: listed + 1)
        guard !findings.isEmpty else { return allow(agent) }
        if isOverruled(prompt) {
            return allow(agent, note: "the prompt has a secret in it and was let through, because it says \(overrideWord)")
        }
        return block(agent, reason: reason(for: findings))
    }

    /// Whether the person put the override word at either end of the prompt.
    ///
    /// Anywhere else does not count. The message that stops a prompt
    /// names the word, and a person who pastes that message back in to
    /// ask what it means has not asked for anything to be let through.
    static func isOverruled(_ prompt: String) -> Bool {
        let words = prompt.split(whereSeparator: \.isWhitespace)
        let trimmed = CharacterSet(charactersIn: ".,:;!`'\"")
        return [words.first, words.last].contains { word in
            guard let word else { return false }
            return String(word).trimmingCharacters(in: trimmed).lowercased() == overrideWord
        }
    }

    /// What the person is told. It names what was found and never
    /// repeats it.
    static func reason(for findings: [SecretDetector.Finding]) -> String {
        var lines = ["\(Brand.cli) stopped this message: it has what looks like a secret in it.", ""]
        for finding in findings.prefix(listed) {
            lines.append("  - \(finding.kind) (\(finding.preview), \(finding.length) characters)")
        }
        if findings.count > listed { lines.append("  - and more") }
        lines += [
            "",
            "It was not sent to the model. To use the secret without the model seeing it:",
            "  1. Copy it and run:  \(Brand.cli) add <app>/<name> --clipboard",
            "  2. Send your message again with the name in place of the secret: \(Brand.referenceScheme)://<app>/<name>",
            "",
            "Your agent may still keep what you typed in its history files. If the secret is real, think about replacing it.",
            "Not a secret? Send the message again with \(overrideWord) as its first or last word.",
        ]
        return lines.joined(separator: "\n")
    }

    private static func allow(_ agent: Agent, note: String? = nil) -> Verdict {
        // Claude Code and Codex add anything a hook prints to what the
        // model reads, so letting a prompt through means saying nothing.
        // Gemini CLI wants a JSON object every time.
        let output = agent == .gemini ? JSON.object([JSON.Member("decision", "allow")]).serialized() : ""
        return Verdict(blocked: false, output: output, note: note)
    }

    private static func block(_ agent: Agent, reason: String) -> Verdict {
        var members: [JSON.Member]
        switch agent {
        case .gemini:
            members = [JSON.Member("decision", "deny"), JSON.Member("reason", .string(reason))]
        case .claude:
            members = [JSON.Member("decision", "block"), JSON.Member("reason", .string(reason))]
            // Without this, Claude Code shows the prompt again under the
            // message, secret and all.
            members.append(JSON.Member("hookSpecificOutput", [
                "hookEventName": "UserPromptSubmit",
                "suppressOriginalPrompt": true,
            ]))
        case .codex, .opencode:
            members = [JSON.Member("decision", "block"), JSON.Member("reason", .string(reason))]
        }
        return Verdict(blocked: true, output: JSON.object(members).serialized(), note: nil)
    }
}
