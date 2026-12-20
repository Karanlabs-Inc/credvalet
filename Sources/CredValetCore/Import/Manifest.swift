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

    /// The entry that decides what a variable is: the last one of that
    /// name, as for a program that reads the file from top to bottom.
    public func entry(named name: String) -> Entry? {
        entries.last { $0.name == name }
    }

    /// The comment a new manifest begins with.
    private static let header = [
        "# Managed by \(Brand.name). References only: this file contains no secrets and can be committed.",
        "# Run a command with these variables: \(Brand.cli) run -- <command>",
    ]

    // MARK: - Adding to a manifest that is there

    /// What adding variables to a manifest came to.
    public struct Addition: Equatable, Sendable {
        /// A variable the file already gives a value of its own.
        public struct Kept: Equatable, Sendable {
            public var name: String
            /// The record its line names. Nil if the line holds ordinary
            /// text, which is not repeated anywhere: it may be a secret
            /// that somebody put there by mistake.
            public var pointer: SecretPointer?
        }

        /// The text of the file afterwards, or nil if nothing has to be
        /// written.
        public var text: String?
        /// The variables that got a line.
        public var added: [String] = []
        /// The variables that pointed at the same record already.
        public var unchanged: [String] = []
        /// The variables the file sets to something else. Their lines
        /// stay as they are.
        public var kept: [Kept] = []
    }

    /// Adds variables to the text of a manifest.
    ///
    /// The file belongs to the person: it can have their comments in it
    /// and lines they wrote by hand. So nothing that is there is changed
    /// or put in another order. A variable that is new gets a line at the
    /// end. One the file already sets is left alone, and the caller is
    /// told, so that it can say so instead of pointing the variable at
    /// another record without a word.
    ///
    /// - Parameter existing: the text of the file, or nil if there is none.
    /// - Throws: if the file cannot be read as a manifest, or a name is
    ///   not one a manifest can hold.
    public static func adding(_ bindings: [EnvBinding], to existing: String?) throws -> Addition {
        for binding in bindings { try Record.validateEnvironmentName(binding.name) }
        var result = Addition()
        var lines: [String] = []
        let current = try existing.map { try Manifest(parsing: $0) } ?? Manifest()
        for binding in bindings where !result.added.contains(binding.name) {
            guard let entry = current.entry(named: binding.name) else {
                result.added.append(binding.name)
                lines.append("\(binding.name)=\(binding.pointer)")
                continue
            }
            if entry.pointer == binding.pointer {
                result.unchanged.append(binding.name)
            } else {
                result.kept.append(Addition.Kept(name: binding.name, pointer: entry.pointer))
            }
        }
        guard !lines.isEmpty else { return result }

        var text: String
        if let existing, existing.contains(where: { !$0.isWhitespace }) {
            let newline = existing.contains("\r\n") ? "\r\n" : "\n"
            text = existing
            // Asked of the bytes: to Swift, a text that ends in a return
            // and a line feed does not end in a line feed.
            if text.utf8.last != 0x0A { text += newline }
            text += lines.joined(separator: newline) + newline
        } else {
            text = (header + lines).joined(separator: "\n") + "\n"
        }
        // What is written has to read back as what was meant.
        let written = try Manifest(parsing: text)
        for binding in bindings where result.added.contains(binding.name) {
            guard written.entry(named: binding.name)?.pointer == binding.pointer else {
                throw CredValetError.failed("\(fileName) would not read back as it was written")
            }
        }
        result.text = text
        return result
    }

    public var serialized: String {
        var lines = Self.header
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
        guard !grantsWriting(acl_get_file(target.deletingLastPathComponent().path, ACL_TYPE_EXTENDED)) else {
            return .failure(Refusal(reason: "the access list of its folder lets others write there (see `ls -led`)"))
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
        } else if grantsWriting(acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED)) {
            reason = "its access list lets others write to it (see `ls -le`)"
        }
        if let reason {
            close(descriptor)
            return .failure(Refusal(reason: reason))
        }
        return .success(descriptor)
    }

    /// Whether an access control list allows anybody to change what it
    /// stands on. The list is freed.
    ///
    /// On macOS a file can be open to another user through such a list
    /// while its permission bits say it is not. Who an entry is for is
    /// not looked up: a list that lets anybody write is reason enough to
    /// pass the file over. Entries that take a right away, such as the
    /// "everyone deny delete" macOS puts on the folders of a home
    /// directory, are no reason.
    private static func grantsWriting(_ list: acl_t?) -> Bool {
        guard let list else { return false }
        defer { acl_free(UnsafeMutableRawPointer(list)) }
        // Writing and appending, which for a folder are adding a file and
        // a folder. Removing what is in a folder. Changing who may do
        // what, and whose it is.
        let rights = [ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE_CHILD, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER]
        var entry: acl_entry_t?
        var position = ACL_FIRST_ENTRY.rawValue
        while acl_get_entry(list, position, &entry) == 0, let current = entry {
            position = ACL_NEXT_ENTRY.rawValue
            var tag = ACL_UNDEFINED_TAG
            var permissions: acl_permset_t?
            guard acl_get_tag_type(current, &tag) == 0, acl_get_permset(current, &permissions) == 0 else {
                // A list that cannot be read is not taken on trust.
                return true
            }
            if tag == ACL_EXTENDED_ALLOW, rights.contains(where: { acl_get_perm_np(permissions, $0) == 1 }) { return true }
        }
        return false
    }

    // MARK: - Variables a manifest may not set

    /// Variables that make a program load code: where it looks for other
    /// programs, what a shell or an interpreter runs before anything else,
    /// which helper a tool starts on the side.
    ///
    /// A manifest sets these for whatever command is started in its
    /// folder, so one that came with a repository could run code of its
    /// author's choosing.
    ///
    /// This is a list of the ones that are known. It cannot be complete:
    /// any program may read a variable of its own that names something to
    /// run. It takes away the well-trodden ways, and no more than that is
    /// claimed for it.
    public static let codeLoadingNames: Set<String> = [
        // Shells: where commands are found, and what is read on the way in.
        "PATH", "BASH_ENV", "ENV", "ZDOTDIR", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS", "PS4", "SHELL",
        // Where programs look for their settings, which name programs to run.
        "HOME", "XDG_CONFIG_HOME",
        // Node.js and its package managers.
        "NODE_OPTIONS", "NODE_PATH", "NODE_REPL_EXTERNAL_MODULE", "ELECTRON_RUN_AS_NODE",
        // Python.
        "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONBREAKPOINT", "PYTHONWARNINGS",
        // Ruby.
        "RUBYOPT", "RUBYLIB", "GEM_PATH", "GEM_HOME",
        // Perl.
        "PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB",
        // Java.
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS", "CLASSPATH", "MAVEN_OPTS", "GRADLE_OPTS",
        // git and ssh: the programs they hand work to.
        "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_PROXY_COMMAND",
        "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_TEMPLATE_DIR",
        // git and Mercurial: which repository is used, and with it whose
        // hooks and settings.
        "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "HGRCPATH",
        // Programs that other programs start for a person.
        "EDITOR", "VISUAL", "PAGER", "MANPAGER", "BROWSER", "LESSOPEN", "LESSCLOSE",
        // Builds: the compiler and the linker a build starts, and what
        // make is told on the side.
        "CC", "CXX", "CPP", "LD", "MAKEFLAGS", "MAKEFILES", "RUSTC", "RUSTDOC",
        // Other toolchains.
        "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "GOFLAGS", "DOTNET_STARTUP_HOOKS",
        "PHPRC", "PHP_INI_SCAN_DIR", "LUA_INIT", "R_PROFILE", "R_PROFILE_USER",
        "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES",
    ]

    /// Beginnings of names that are counted the same way: the dynamic
    /// linker's variables, git settings passed through the environment,
    /// and the settings of Cargo, Bundler and Yarn, which name the
    /// programs, plugins and folders of code those tools use.
    public static let codeLoadingPrefixes = ["DYLD_", "LD_", "GIT_CONFIG", "CARGO_", "BUNDLE_", "YARN_"]

    /// Whether setting this variable makes programs load code.
    public static func loadsCode(_ name: String) -> Bool {
        if codeLoadingNames.contains(name) || codeLoadingPrefixes.contains(where: name.hasPrefix) { return true }
        // npm reads its settings from variables of this form, written in
        // any case. Among them are the shell it runs scripts with and
        // the git it calls.
        return name.lowercased().hasPrefix("npm_config_")
    }

    /// The variables this manifest sets to ordinary text although they
    /// make programs load code. A variable that comes from the vault is
    /// not among them: a person approved that record for that use.
    public var codeLoadingLiterals: [String] {
        entries.compactMap { $0.literal != nil && Self.loadsCode($0.name) ? $0.name : nil }
    }
}
