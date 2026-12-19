import Foundation
import CredValetCore

/// A coding agent credvalet can connect itself to.
public enum Agent: String, CaseIterable, Sendable {
    case claude
    case codex
    case gemini
    case opencode

    /// The name people know it by.
    public var displayName: String {
        switch self {
        case .claude: return "Claude Code"
        case .codex: return "Codex"
        case .gemini: return "Gemini CLI"
        case .opencode: return "OpenCode"
        }
    }

    /// The command it is started with.
    public var program: String { rawValue }

    /// The event on which the agent runs a hook with the prompt a person
    /// has just submitted, and lets the hook stop it. Nil if the agent has
    /// no such hook, or none credvalet has been checked against.
    var promptEvent: String? {
        switch self {
        case .claude, .codex: return "UserPromptSubmit"
        case .gemini: return "BeforeAgent"
        case .opencode: return nil
        }
    }

    /// The agents whose prompts the paste guard can check.
    public static var withPromptHook: [Agent] { allCases.filter { $0.promptEvent != nil } }
}

/// Where each agent keeps what credvalet reads and writes.
///
/// Checked against each agent's documentation, and against Claude Code
/// 2.1, Codex 0.153 and Gemini CLI 0.71 running on a home directory made
/// for the purpose.
struct AgentLocations: Sendable {
    /// The person's home directory.
    var home: URL
    /// The environment, for the variables that move an agent's directory.
    var variables: [String: String]

    private func directory(from variable: String) -> URL? {
        guard let path = variables[variable], !path.isEmpty else { return nil }
        return URL(fileURLWithPath: (path as NSString).expandingTildeInPath, isDirectory: true)
    }

    /// The directory the agent keeps its settings in.
    func directory(_ agent: Agent) -> URL {
        switch agent {
        case .claude:
            return directory(from: "CLAUDE_CONFIG_DIR") ?? home.appendingPathComponent(".claude", isDirectory: true)
        case .codex:
            return directory(from: "CODEX_HOME") ?? home.appendingPathComponent(".codex", isDirectory: true)
        case .gemini:
            return home.appendingPathComponent(".gemini", isDirectory: true)
        case .opencode:
            let base = directory(from: "XDG_CONFIG_HOME") ?? home.appendingPathComponent(".config", isDirectory: true)
            return base.appendingPathComponent("opencode", isDirectory: true)
        }
    }

    /// The files the agent may read its standing instructions from, the
    /// one it reads now first.
    func instructionFiles(_ agent: Agent) -> [URL] {
        let directory = directory(agent)
        switch agent {
        case .claude:
            return [directory.appendingPathComponent("CLAUDE.md")]
        case .codex:
            // Codex reads the override file instead of the usual one, if
            // there is one with something in it.
            let usual = directory.appendingPathComponent("AGENTS.md")
            let override = directory.appendingPathComponent("AGENTS.override.md")
            let text = try? String(contentsOf: override, encoding: .utf8)
            let inUse = text?.contains(where: { !$0.isWhitespace }) ?? false
            return inUse ? [override, usual] : [usual, override]
        case .gemini:
            return [directory.appendingPathComponent("GEMINI.md")]
        case .opencode:
            return [directory.appendingPathComponent("AGENTS.md")]
        }
    }

    /// The file the agent's hooks are listed in.
    func hookFile(_ agent: Agent) -> URL? {
        switch agent {
        case .claude, .gemini: return directory(agent).appendingPathComponent("settings.json")
        case .codex: return directory(agent).appendingPathComponent("hooks.json")
        case .opencode: return nil
        }
    }

    /// The file an agent lists its MCP servers in, where credvalet can read it.
    /// Read only: credvalet registers itself through the agent's own command.
    func serverFile(_ agent: Agent) -> URL? {
        switch agent {
        case .claude:
            // Claude Code keeps this next to its directory, not in it,
            // unless the directory was moved.
            if let moved = directory(from: "CLAUDE_CONFIG_DIR") { return moved.appendingPathComponent(".claude.json") }
            return home.appendingPathComponent(".claude.json")
        case .gemini:
            return directory(agent).appendingPathComponent("settings.json")
        case .codex, .opencode:
            return nil
        }
    }

    /// A path the way a person writes it: `~/.claude/CLAUDE.md`.
    func shown(_ file: URL) -> String {
        let path = file.path
        let prefix = home.path.hasSuffix("/") ? home.path : home.path + "/"
        return path.hasPrefix(prefix) ? "~/" + path.dropFirst(prefix.count) : path
    }
}

/// Words for a POSIX shell.
enum ShellWords {
    private static let plain = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-+=:@%,")

    /// One word, quoted if it has to be.
    static func quoted(_ word: String) -> String {
        if !word.isEmpty, word.allSatisfy(plain.contains) { return word }
        return "'" + word.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func line(_ words: [String]) -> String {
        words.map(quoted).joined(separator: " ")
    }
}
