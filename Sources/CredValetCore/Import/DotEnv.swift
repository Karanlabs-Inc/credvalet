import Foundation

/// A parser for `.env` files.
///
/// It follows the conventions the common loaders agree on: `KEY=value`, an
/// optional `export`, `#` comments, single quotes for literal text and
/// double quotes with backslash escapes, including values that span lines.
public enum DotEnv {
    public struct Entry: Sendable, Equatable {
        public var name: String
        public var value: String
        /// The line the entry starts on, counted from 1.
        public var line: Int

        public init(name: String, value: String, line: Int) {
            self.name = name
            self.value = value
            self.line = line
        }
    }

    public static func parse(_ text: String) -> [Entry] {
        var entries: [Entry] = []
        let characters = Array(text.replacingOccurrences(of: "\r\n", with: "\n"))
        var index = 0
        var line = 1

        func skipToEndOfLine() {
            while index < characters.count, characters[index] != "\n" { index += 1 }
        }

        while index < characters.count {
            // Leading whitespace and blank lines.
            while index < characters.count, characters[index] == " " || characters[index] == "\t" { index += 1 }
            guard index < characters.count else { break }
            if characters[index] == "\n" {
                index += 1
                line += 1
                continue
            }
            if characters[index] == "#" {
                skipToEndOfLine()
                continue
            }

            let startLine = line
            var name = ""
            while index < characters.count, isNameCharacter(characters[index]) {
                name.append(characters[index])
                index += 1
            }
            if name == "export", index < characters.count, characters[index] == " " || characters[index] == "\t" {
                while index < characters.count, characters[index] == " " || characters[index] == "\t" { index += 1 }
                name = ""
                while index < characters.count, isNameCharacter(characters[index]) {
                    name.append(characters[index])
                    index += 1
                }
            }
            while index < characters.count, characters[index] == " " || characters[index] == "\t" { index += 1 }
            guard !name.isEmpty, index < characters.count, characters[index] == "=" || characters[index] == ":" else {
                // Not an assignment. Skip the line.
                skipToEndOfLine()
                continue
            }
            index += 1
            while index < characters.count, characters[index] == " " || characters[index] == "\t" { index += 1 }

            var value = ""
            if index < characters.count, characters[index] == "\"" || characters[index] == "'" || characters[index] == "`" {
                let quote = characters[index]
                index += 1
                let valueStart = index
                var closed = false
                while index < characters.count {
                    let character = characters[index]
                    if character == quote {
                        closed = true
                        index += 1
                        break
                    }
                    if character == "\\", quote == "\"", index + 1 < characters.count {
                        let next = characters[index + 1]
                        switch next {
                        case "n": value.append("\n")
                        case "r": value.append("\r")
                        case "t": value.append("\t")
                        case "\\": value.append("\\")
                        case "\"": value.append("\"")
                        case "$": value.append("$")
                        default:
                            value.append("\\")
                            value.append(next)
                        }
                        if next == "\n" { line += 1 }
                        index += 2
                        continue
                    }
                    if character == "\n" { line += 1 }
                    value.append(character)
                    index += 1
                }
                if !closed {
                    // An unterminated quote. The search for its end ran to
                    // the end of the file, so go back: the value is the
                    // rest of this line as it stands, and the lines after
                    // it are read as usual.
                    index = valueStart
                    line = startLine
                    value = ""
                    while index < characters.count, characters[index] != "\n" {
                        value.append(characters[index])
                        index += 1
                    }
                    value = value.trimmingCharacters(in: .whitespaces)
                }
                skipToEndOfLine()
            } else {
                while index < characters.count, characters[index] != "\n" {
                    // A `#` starts a comment only after whitespace.
                    if characters[index] == "#", let last = value.last, last == " " || last == "\t" { break }
                    value.append(characters[index])
                    index += 1
                }
                skipToEndOfLine()
                value = value.trimmingCharacters(in: .whitespaces)
            }
            entries.append(Entry(name: name, value: value, line: startLine))
        }
        return entries
    }

    private static func isNameCharacter(_ character: Character) -> Bool {
        guard let scalar = character.unicodeScalars.first, character.unicodeScalars.count == 1, scalar.isASCII else {
            return false
        }
        return CharacterSet.alphanumerics.contains(scalar) || scalar == "_" || scalar == "." || scalar == "-"
    }
}

/// Decides which entries of an environment file are secrets, by name and by
/// value.
public enum SecretHeuristics {
    /// Words that mark a variable as a credential, one between two `_`.
    static let secretWords: Set<String> = [
        "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "PWD", "CREDENTIAL", "CREDENTIALS",
        "PRIVATE", "AUTH", "DSN", "SIGNATURE", "SALT", "CERT", "WEBHOOK", "PAT", "PASSPHRASE",
    ]

    /// What such a word ends in when it is written without the `_`:
    /// `PGPASSWORD`, `APIKEY`, `AUTHTOKEN`, `CLIENTSECRET`. A plain `KEY`
    /// is not among them: `MONKEY` and `TURKEY` end in it too.
    static let secretEndings = [
        "PASSWORD", "PASSWD", "PASSPHRASE", "TOKEN", "SECRET", "WEBHOOK",
        "APIKEY", "SECRETKEY", "PRIVATEKEY", "ACCESSKEY", "AUTHKEY", "CONNECTIONSTRING",
    ]

    /// A last word that says the variable tells where something is or
    /// what it is called, not the thing itself: `AUTH_URL`, `KEY_FILE`.
    static let describingWords: Set<String> = ["URL", "URI", "HOST", "PATH", "FILE", "DIR", "ID", "NAME", "REGION", "ENABLED"]

    /// Words that say a value is meant to be seen: `STRIPE_PUBLISHABLE_KEY`,
    /// `NEXT_PUBLIC_…`, `PUBLIC_…`, `JWT_PUBLIC_KEY`.
    static let publicWords: Set<String> = ["PUBLIC", "PUBLISHABLE"]

    /// What the name of a variable begins with when a bundler puts its
    /// value into the page: `VITE_…`, `REACT_APP_…`.
    static let publicPrefixes = [["VITE"], ["REACT", "APP"]]

    /// Whether a variable looks like it holds a credential.
    public static func looksSecret(name: String, value: String) -> Bool {
        let upper = name.uppercased()
        if value.isEmpty { return false }
        if SecretPointer.looksLikeReference(value) { return false }
        if ServiceCatalog.definition(forEnvironmentName: upper) != nil { return true }
        let words = upper.split(whereSeparator: { $0 == "_" || $0 == "-" || $0 == "." }).map(String.init)
        let isPublic = saysPublic(words)
        // A key in a format its service publishes is a credential whatever
        // the variable is called: `STRIPE=sk_live_…`, `GH=ghp_…`. The one
        // exception is a Google key under a public name, which Firebase
        // and Maps put into the page on purpose.
        if !(isPublic && value.hasPrefix("AIza")), !SecretDetector.scan(value, limit: 1).isEmpty { return true }
        if isPublic { return false }
        if urlCarriesCredentials(value) { return true }
        guard saysSecret(words) else { return false }
        // The address of a webhook is all it takes to post to it.
        if let last = words.last, describingWords.contains(last), !(isWebhook(words) && (last == "URL" || last == "URI")) {
            return false
        }
        return true
    }

    /// A public word anywhere in the name, or a bundler's prefix at its
    /// start. Whole words only: `INVITE_TOKEN` has `VITE_` in it and
    /// `REPUBLIC_KEY` has `PUBLIC`, and neither is public.
    private static func saysPublic(_ words: [String]) -> Bool {
        if words.contains(where: publicWords.contains) { return true }
        return publicPrefixes.contains { words.count > $0.count && Array(words.prefix($0.count)) == $0 }
    }

    private static func saysSecret(_ words: [String]) -> Bool {
        for (index, word) in words.enumerated() {
            if secretWords.contains(word) { return true }
            if secretEndings.contains(where: word.hasSuffix) { return true }
            // `AZURE_STORAGE_CONNECTION_STRING`, `DB_CONN_STR`.
            if index > 0, word == "STRING" || word == "STR", words[index - 1] == "CONNECTION" || words[index - 1] == "CONN" {
                return true
            }
        }
        // `STRIPE_SK`: a secret key, as against `STRIPE_PK`. Only at the
        // end, where it is not the code of a country or a language.
        return words.count > 1 && words.last == "SK"
    }

    private static func isWebhook(_ words: [String]) -> Bool {
        words.contains { $0.hasSuffix("WEBHOOK") }
    }

    /// `postgres://user:password@host/db` and the like.
    public static func urlCarriesCredentials(_ value: String) -> Bool {
        guard let schemeEnd = value.range(of: "://") else { return false }
        let rest = value[schemeEnd.upperBound...]
        guard let at = rest.firstIndex(of: "@") else { return false }
        let authority = rest[..<at]
        guard !authority.contains("/") else { return false }
        guard let colon = authority.firstIndex(of: ":") else { return false }
        return authority.index(after: colon) < authority.endIndex
    }

    /// A ref part for the environment a file name implies:
    /// `.env.production` gives `prod`, plain `.env` gives nil.
    public static func environment(fromFileName fileName: String) -> String? {
        let lower = fileName.lowercased()
        guard lower.hasPrefix(".env") else { return nil }
        let suffixes = lower.dropFirst(4).split(separator: ".").map(String.init)
        for suffix in suffixes {
            switch suffix {
            case "production", "prod": return "prod"
            case "development", "dev": return "dev"
            case "staging", "stage": return "staging"
            case "test", "testing": return "test"
            case "preview": return "preview"
            case "local", "example", "sample", "template", "defaults": continue
            default: return Ref.slug(suffix).isEmpty ? nil : Ref.slug(suffix)
            }
        }
        return nil
    }
}
