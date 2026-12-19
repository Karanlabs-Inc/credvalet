import Foundation

/// A project's `.credvalet.env` file: which environment variables its commands
/// need and which record each one comes from.
///
/// ```
/// ANTHROPIC_API_KEY=credvalet://shared/anthropic
/// DATABASE_URL=credvalet://myapp/db/prod#url
/// LOG_LEVEL=debug
/// ```
///
/// The file contains references, not secrets, so it can be committed. With
/// it in place, `credvalet run -- npm start` needs no further flags.
public struct Manifest: Sendable, Equatable {
    public static let fileName = ".\(Brand.name).env"

    public struct Entry: Sendable, Equatable {
        public var name: String
        /// Set when the value is a `credvalet://` reference.
        public var pointer: SecretPointer?
        /// Set when the value is ordinary text.
        public var literal: String?

        public init(name: String, pointer: SecretPointer) {
            self.name = name
            self.pointer = pointer
            self.literal = nil
        }

        public init(name: String, literal: String) {
            self.name = name
            self.pointer = nil
            self.literal = literal
        }
    }

    public var entries: [Entry]

    public init(entries: [Entry] = []) {
        self.entries = entries
    }

    public init(parsing text: String) throws {
        var entries: [Entry] = []
        for item in DotEnv.parse(text) {
            do {
                try Record.validateEnvironmentName(item.name)
                if SecretPointer.looksLikeReference(item.value) {
                    entries.append(Entry(name: item.name, pointer: try SecretPointer(item.value)))
                } else {
                    entries.append(Entry(name: item.name, literal: item.value))
                }
            } catch let error as CredValetError {
                throw CredValetError.invalid("\(Self.fileName) line \(item.line): \(error.message)")
            }
        }
        self.entries = entries
    }

    /// Variables that come from the vault.
    public var bindings: [EnvBinding] {
        entries.compactMap { entry in entry.pointer.map { EnvBinding(name: entry.name, pointer: $0) } }
    }

    /// Variables with ordinary values.
    public var literals: [String: String] {
        var result: [String: String] = [:]
        for entry in entries {
            if let literal = entry.literal { result[entry.name] = literal }
        }
        return result
    }

    public mutating func set(_ name: String, pointer: SecretPointer) {
        let entry = Entry(name: name, pointer: pointer)
        if let index = entries.firstIndex(where: { $0.name == name }) {
            entries[index] = entry
        } else {
            entries.append(entry)
        }
    }

    public var serialized: String {
        var lines = [
            "# Managed by \(Brand.name). References only: this file contains no secrets and can be committed.",
            "# Run a command with these variables: \(Brand.cli) run -- <command>",
        ]
        for entry in entries {
            if let pointer = entry.pointer {
                lines.append("\(entry.name)=\(pointer)")
            } else if let literal = entry.literal {
                let needsQuotes = literal.contains(where: { $0 == " " || $0 == "#" || $0 == "\"" || $0 == "'" || $0.isNewline })
                if needsQuotes {
                    let escaped = literal
                        .replacingOccurrences(of: "\\", with: "\\\\")
                        .replacingOccurrences(of: "\"", with: "\\\"")
                        .replacingOccurrences(of: "\n", with: "\\n")
                    lines.append("\(entry.name)=\"\(escaped)\"")
                } else {
                    lines.append("\(entry.name)=\(literal)")
                }
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Looks for a manifest in `directory` and its parents, stopping at the
    /// user's home directory or the filesystem root.
    public static func locate(from directory: URL, home: URL = URL(fileURLWithPath: NSHomeDirectory())) -> URL? {
        var current = directory.standardizedFileURL
        let stop = home.standardizedFileURL.path
        for _ in 0..<64 {
            let candidate = current.appendingPathComponent(fileName)
            if FileManager.default.fileExists(atPath: candidate.path) { return candidate }
            if current.path == stop || current.path == "/" { return nil }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { return nil }
            current = parent
        }
        return nil
    }
}
