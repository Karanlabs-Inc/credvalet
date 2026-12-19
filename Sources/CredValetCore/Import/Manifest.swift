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

    // MARK: - Whose file it is

    /// What looking for a manifest came to.
    public enum Search: Equatable, Sendable {
        /// There is none.
        case none
        /// This file, and it is the person's own.
        case found(URL)
        /// This file is there and is not used, for the reason given.
        case ignored(URL, reason: String)
    }

    /// A manifest larger than this is not a manifest.
    public static let maximumSize = 1 << 20

    /// Looks for a manifest in `directory` and its parents.
    ///
    /// A manifest decides what a command is started with, so only one that
    /// is the person's own is used. The search goes up as far as the home
    /// directory or the root, and never past a folder that belongs to
    /// somebody else: in `/tmp` or `/Users/Shared` any user of the machine
    /// can leave a file, and it would be found from every folder below.
    /// The nearest manifest decides. If it is not the person's own, none
    /// is used, and the caller is told which file that was.
    public static func search(
        from directory: URL, home: URL = URL(fileURLWithPath: NSHomeDirectory()), user: uid_t = geteuid()
    ) -> Search {
        // Links are followed first, so that a home directory reached
        // through one is still where the search ends.
        var current = directory.resolvingSymlinksInPath()
        let stop = home.resolvingSymlinksInPath().path
        for _ in 0..<64 {
            let candidate = current.appendingPathComponent(fileName, isDirectory: false)
            var entry = stat()
            let exists = lstat(candidate.path, &entry) == 0
            var folder = stat()
            guard stat(current.path, &folder) == 0, folder.st_uid == user else {
                return exists ? .ignored(candidate, reason: "the folder it is in belongs to another user") : .none
            }
            if exists {
                if let reason = distrust(of: candidate, user: user) { return .ignored(candidate, reason: reason) }
                return .found(candidate)
            }
            if current.path == stop || current.path == "/" { return .none }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { return .none }
            current = parent
        }
        return .none
    }

    /// The nearest manifest that is the person's own, if there is one.
    public static func locate(from directory: URL, home: URL = URL(fileURLWithPath: NSHomeDirectory())) -> URL? {
        if case .found(let file) = search(from: directory, home: home) { return file }
        return nil
    }

    /// Why a file is not used as a manifest, or nil if nothing speaks
    /// against it.
    ///
    /// It has to be a file that belongs to the user, that nobody else can
    /// write to, in a folder nobody else can write to. Anything less, and
    /// what a command is started with is for another user to decide.
    public static func distrust(of file: URL, user: uid_t = geteuid()) -> String? {
        switch open(file, user: user) {
        case .success(let descriptor):
            close(descriptor)
            return nil
        case .failure(let refusal):
            return refusal.reason
        }
    }

    /// The text of a manifest file, read only if it is the person's own.
    ///
    /// The file is opened once, and what is checked is the open file, so
    /// it cannot be exchanged for another between the look and the read.
    public static func read(_ file: URL, user: uid_t = geteuid()) throws -> String {
        func refused(_ reason: String) -> CredValetError {
            .invalid("\(Printable.clean(file.path)) is not used as a manifest: \(reason)")
        }
        let descriptor: Int32
        switch open(file, user: user) {
        case .success(let opened): descriptor = opened
        case .failure(let refusal): throw refused(refusal.reason)
        }
        defer { close(descriptor) }

        var bytes = [UInt8]()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while bytes.count <= maximumSize {
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw refused("it cannot be read") }
            if count == 0 { break }
            bytes.append(contentsOf: buffer[0..<count])
        }
        guard bytes.count <= maximumSize else { throw refused("it is larger than a manifest can be") }
        guard let text = String(bytes: bytes, encoding: .utf8) else { throw refused("it is not text") }
        return text
    }

    private struct Refusal: Error {
        var reason: String
    }

    /// Opens a manifest for reading, having checked whose it is.
    private static func open(_ file: URL, user: uid_t) -> Result<Int32, Refusal> {
        // A manifest may be a link, into a repository of dotfiles for
        // instance. What counts is the file it leads to and the folder
        // that file is in.
        let target = file.resolvingSymlinksInPath()
        var folder = stat()
        guard stat(target.deletingLastPathComponent().path, &folder) == 0 else {
            return .failure(Refusal(reason: "its folder cannot be looked at"))
        }
        guard folder.st_uid == user || folder.st_uid == 0 else {
            return .failure(Refusal(reason: "the folder it is in belongs to another user"))
        }
        guard folder.st_mode & (S_IWGRP | S_IWOTH) == 0 else {
            return .failure(Refusal(reason: "other users can write to the folder it is in"))
        }
        // Not through a link that was put there after the look above, and
        // without waiting on something that is not a file.
        let descriptor = Darwin.open(target.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else {
            return .failure(Refusal(reason: "it cannot be opened (\(String(cString: strerror(errno))))"))
        }
        var entry = stat()
        var reason: String?
        if fstat(descriptor, &entry) != 0 {
            reason = "it cannot be looked at"
        } else if entry.st_mode & S_IFMT != S_IFREG {
            reason = "it is not a file"
        } else if entry.st_uid != user {
            reason = "it belongs to another user"
        } else if entry.st_mode & (S_IWGRP | S_IWOTH) != 0 {
            reason = "other users can write to it"
        }
        if let reason {
            close(descriptor)
            return .failure(Refusal(reason: reason))
        }
        return .success(descriptor)
    }

    // MARK: - Variables a manifest may not set

    /// Variables that make a program load code: where it looks for other
    /// programs, what a shell or an interpreter runs before anything else.
    ///
    /// A manifest sets these for whatever command is started in its
    /// folder, so one that came with a repository could run code of its
    /// author's choosing. Names that begin with `DYLD_` or `LD_`, which
    /// steer the dynamic linker, are counted as well.
    public static let codeLoadingNames: Set<String> = [
        "PATH", "BASH_ENV", "ENV", "NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "RUBYOPT", "PERL5OPT",
        "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "JAVA_TOOL_OPTIONS",
    ]

    /// Whether setting this variable makes programs load code.
    public static func loadsCode(_ name: String) -> Bool {
        codeLoadingNames.contains(name) || name.hasPrefix("DYLD_") || name.hasPrefix("LD_")
    }

    /// The variables this manifest sets to ordinary text although they
    /// make programs load code. A variable that comes from the vault is
    /// not among them: a person approved that record for that use.
    public var codeLoadingLiterals: [String] {
        entries.compactMap { $0.literal != nil && Self.loadsCode($0.name) ? $0.name : nil }
    }
}
