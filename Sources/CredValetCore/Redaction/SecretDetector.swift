import Foundation

/// Finds credentials that were typed or pasted into free text, such as a
/// prompt on its way to an agent.
///
/// The detector would rather miss a secret than cry wolf: a tool that stops
/// people for no reason gets switched off. It reports three things only.
///
/// - Tokens in a format a service publishes: a well-known prefix followed by
///   a body of the right alphabet and length (`ghp_…`, `sk-ant-…`, `AKIA…`
///   next to its secret key).
/// - PEM private key blocks that carry key material, not just the header.
/// - Assignments (`NAME=value`, `"name": "value"`, `--name value`) and URL
///   passwords, and then only when the name says credential and the value
///   has the length and the randomness of a generated one.
///
/// It stays quiet on things that merely look random: commit hashes, UUIDs,
/// file paths, ids in URLs, Base64 images, placeholders such as `sk-xxxx`
/// or `<your key>`, and references to a vault such as `credvalet://app/stripe`.
///
/// A finding never repeats the secret. It carries a kind, the public prefix
/// and the length, which is enough to tell a person what was noticed.
public enum SecretDetector {
    /// One credential found in a text, described without repeating it.
    public struct Finding: Equatable, Sendable {
        /// What it looks like, for example "GitHub token".
        public let kind: String
        /// The public part of the value followed by "…", for example
        /// `ghp_…` or `DB_PASSWORD=…`. Never the secret part.
        public let preview: String
        /// How many characters the credential is.
        public let length: Int
        /// Where it is, as UTF-8 offsets into the scanned text.
        public let range: Range<Int>

        public init(kind: String, preview: String, length: Int, range: Range<Int>) {
            self.kind = kind
            self.preview = preview
            self.length = length
            self.range = range
        }
    }

    /// Scans `text` and returns what it found, in order of appearance.
    ///
    /// The work is linear in the length of the text, whatever the text is:
    /// the agent's hook gives this ten seconds and lets the message
    /// through when they run out. At most `limit` findings are returned.
    public static func scan(_ text: String, limit: Int = 20) -> [Finding] {
        var scanner = Scanner(bytes: Array(text.utf8))
        scanner.prefixedTokens()
        scanner.privateKeyBlocks()
        scanner.urlPasswords()
        // The general rule runs last, so a token with a known format is
        // reported under its own name and not as "the value of X".
        scanner.assignments()
        let ordered = scanner.findings.sorted { $0.range.lowerBound < $1.range.lowerBound }
        return Array(ordered.prefix(max(0, limit)))
    }
}

// MARK: - Alphabets

/// A set of ASCII characters, as a lookup table.
private struct ByteSet {
    private var member = [Bool](repeating: false, count: 256)

    init(_ characters: String) {
        for byte in characters.utf8 { member[Int(byte)] = true }
    }

    func contains(_ byte: UInt8) -> Bool { member[Int(byte)] }

    private static let lower = "abcdefghijklmnopqrstuvwxyz"
    private static let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    private static let digits = "0123456789"

    static let alnum = ByteSet(lower + upper + digits)
    static let word = ByteSet(lower + upper + digits + "_")
    /// Base64url, the alphabet of most tokens.
    static let url = ByteSet(lower + upper + digits + "_-")
    static let urlDot = ByteSet(lower + upper + digits + "_-.")
    static let urlPadded = ByteSet(lower + upper + digits + "_-=")
    static let hex = ByteSet(digits + "abcdefABCDEF")
    static let hexDash = ByteSet(digits + "abcdefABCDEF-")
    static let upperAlnum = ByteSet(upper + digits)
    static let alnumDash = ByteSet(lower + upper + digits + "-")
    static let alnumSlash = ByteSet(lower + upper + digits + "/")
    static let base64 = ByteSet(lower + upper + digits + "+/")
    static let base64Padded = ByteSet(lower + upper + digits + "+/=")
    static let base64Any = ByteSet(lower + upper + digits + "+/=_-")
    /// What a literal secret is written in: Base64, Base64url, hex, and the
    /// dots of a JWT.
    static let value = ByteSet(lower + upper + digits + "+/=_.~-")
    /// Variable names, JSON keys, header names and dotted paths.
    static let name = ByteSet(lower + upper + digits + "_.-")
    /// What may follow a literal value. Anything else (`(`, `:`, `@`, `$`)
    /// means the "value" is an expression, a URL or a reference.
    static let afterValue = ByteSet(" \t\r\n\"'`,;)}]&|><\\")
    static let scheme = ByteSet(lower + upper + digits + "+.-")
    /// Every character a prefix or a body of a published format is made
    /// of. A run of these is as far as one token can reach.
    static let token = ByteSet(lower + upper + digits + "+/=_-.")
}

/// The alphabets a token body is written in. Each has a number, so the
/// scanner can keep a note per alphabet about the run it measured last.
private enum BodyAlphabet: Int, CaseIterable {
    case alnum, word, url, urlDot, urlPadded, hex, hexDash, upperAlnum, alnumDash, alnumSlash, base64Any

    var set: ByteSet {
        switch self {
        case .alnum: return .alnum
        case .word: return .word
        case .url: return .url
        case .urlDot: return .urlDot
        case .urlPadded: return .urlPadded
        case .hex: return .hex
        case .hexDash: return .hexDash
        case .upperAlnum: return .upperAlnum
        case .alnumDash: return .alnumDash
        case .alnumSlash: return .alnumSlash
        case .base64Any: return .base64Any
        }
    }
}

/// Byte strings the scanner looks for, spelled out once.
private enum Marker {
    static let akia = Array("AKIA".utf8)
    static let asia = Array("ASIA".utf8)
    static let bearer = Array("bearer".utf8)
    static let eyJ = Array("eyJ".utf8)
    /// What OpenAI's older keys carry in the middle.
    static let openAI = Array("T3BlbkFJ".utf8)
    static let base64 = Array("base64:".utf8)
    static let schemeEnd = Array("://".utf8)
    static let pemBegin = Array("-----BEGIN ".utf8)
    static let pemEnd = Array("-----END ".utf8)
    static let dashes = Array("-----".utf8)
    /// `Authorization: Bearer <token>` and its relatives.
    static let authSchemes = ["bearer", "basic", "token"].map { Array($0.utf8) }
}

private extension UInt8 {
    var isDigit: Bool { self >= 0x30 && self <= 0x39 }
    var isUpper: Bool { self >= 0x41 && self <= 0x5A }
    var isLower: Bool { self >= 0x61 && self <= 0x7A }
    var isLetter: Bool { isUpper || isLower }
    var isBlank: Bool { self == 0x20 || self == 0x09 }
    var isQuote: Bool { self == 0x22 || self == 0x27 || self == 0x60 }
    var lowercased: UInt8 { isUpper ? self + 0x20 : self }
}

// MARK: - Published token formats

/// A token format a service documents: a fixed prefix and a body.
///
/// A class, so that walking the table hands out references and copies
/// nothing.
private final class TokenRule: Sendable {
    let kind: String
    let prefix: [UInt8]
    /// What a finding shows of the token. The prefix, unless that is long.
    let shown: String
    let body: ByteSet
    /// The number of the body's alphabet.
    let alphabet: Int
    /// The shortest body. With `exact`, the only length.
    let minimum: Int
    let exact: Bool
    /// Lengths of the dot-separated parts of the body, for formats made of
    /// parts.
    let parts: [Int]?
    /// A prefix as short as `sk-` also starts ordinary words, so its body
    /// has to look generated.
    let mustLookRandom: Bool

    init(
        _ kind: String,
        _ prefix: String,
        _ body: BodyAlphabet,
        _ minimum: Int,
        exact: Bool = false,
        parts: [Int]? = nil,
        mustLookRandom: Bool = false,
        shown: String? = nil
    ) {
        self.kind = kind
        self.prefix = Array(prefix.utf8)
        self.shown = (shown ?? prefix) + "…"
        self.body = body.set
        self.alphabet = body.rawValue
        self.minimum = minimum
        self.exact = exact
        self.parts = parts
        self.mustLookRandom = mustLookRandom
    }

    /// The formats, most specific first where prefixes overlap. Lengths are
    /// a little under the real ones, so a format that grows is still found.
    static let all: [TokenRule] = [
        TokenRule("Anthropic API key", "sk-ant-", .url, 40),
        TokenRule("OpenAI API key", "sk-proj-", .url, 40),
        TokenRule("OpenAI API key", "sk-svcacct-", .url, 40),
        TokenRule("OpenAI API key", "sk-admin-", .url, 40),
        TokenRule("OpenRouter API key", "sk-or-v1-", .alnum, 40),
        TokenRule("live secret key", "sk_live_", .alnum, 24),
        TokenRule("live restricted key", "rk_live_", .alnum, 24),
        TokenRule("Mapbox secret token", "sk.eyJ", .urlDot, 50),
        TokenRule("API key", "sk-", .url, 32, mustLookRandom: true),

        TokenRule("GitHub token", "ghp_", .alnum, 36),
        TokenRule("GitHub token", "gho_", .alnum, 36),
        TokenRule("GitHub token", "ghu_", .alnum, 36),
        TokenRule("GitHub token", "ghs_", .alnum, 36),
        TokenRule("GitHub token", "ghr_", .alnum, 36),
        TokenRule("GitHub token", "github_pat_", .word, 50),
        TokenRule("GitLab token", "glpat-", .urlDot, 20),
        TokenRule("GitLab token", "gldt-", .urlDot, 20),
        TokenRule("GitLab token", "glrt-", .urlDot, 20),
        TokenRule("GitLab token", "glptt-", .urlDot, 20),
        TokenRule("Grafana token", "glsa_", .word, 32),
        TokenRule("Grafana token", "glc_", .base64Any, 40),

        TokenRule("Slack token", "xoxe.xoxp-", .url, 24, shown: "xoxe.xoxp-"),
        TokenRule("Slack token", "xoxe.xoxb-", .url, 24, shown: "xoxe.xoxb-"),
        TokenRule("Slack token", "xoxb-", .alnumDash, 24),
        TokenRule("Slack token", "xoxp-", .alnumDash, 24),
        TokenRule("Slack token", "xoxa-", .alnumDash, 24),
        TokenRule("Slack token", "xoxr-", .alnumDash, 24),
        TokenRule("Slack token", "xoxs-", .alnumDash, 24),
        TokenRule("Slack token", "xoxe-", .alnumDash, 24),
        TokenRule("Slack token", "xoxo-", .alnumDash, 24),
        TokenRule("Slack app token", "xapp-", .alnumDash, 30),
        TokenRule("Slack webhook URL", "hooks.slack.com/services/", .alnumSlash, 30),
        TokenRule("xAI API key", "xai-", .alnum, 60),
        TokenRule("Brevo API key", "xkeysib-", .hexDash, 64),

        TokenRule("Google API key", "AIza", .url, 35, exact: true),
        TokenRule("Google OAuth client secret", "GOCSPX-", .url, 24),
        TokenRule("Groq API key", "gsk_", .alnum, 40),
        TokenRule("npm token", "npm_", .alnum, 36, exact: true),
        TokenRule("Netlify token", "nfp_", .alnum, 30),
        TokenRule("Notion token", "ntn_", .alnum, 40),
        TokenRule("New Relic API key", "NRAK-", .upperAlnum, 27, exact: true),
        TokenRule("SendGrid API key", "SG.", .urlDot, 66, exact: true, parts: [22, 43]),
        TokenRule("Notion token", "secret_", .alnum, 43, exact: true),
        TokenRule("Shopify token", "shpat_", .hex, 32, exact: true),
        TokenRule("Shopify token", "shpss_", .hex, 32, exact: true),
        TokenRule("Shopify token", "shpca_", .hex, 32, exact: true),
        TokenRule("Shopify token", "shppa_", .hex, 32, exact: true),
        TokenRule("Supabase token", "sbp_", .hex, 40),
        TokenRule("Supabase secret key", "sb_secret_", .url, 20),
        TokenRule("Sentry token", "sntrys_", .base64Any, 40),
        TokenRule("Sentry token", "sntryu_", .hex, 64, exact: true),
        TokenRule("Square token", "sq0atp-", .url, 22),
        TokenRule("Square secret", "sq0csp-", .url, 40),

        TokenRule("Hugging Face token", "hf_", .alnum, 30),
        TokenRule("Vault token", "hvs.", .url, 24),
        TokenRule("DigitalOcean token", "dop_v1_", .hex, 64, exact: true),
        TokenRule("DigitalOcean token", "doo_v1_", .hex, 64, exact: true),
        TokenRule("DigitalOcean token", "dor_v1_", .hex, 64, exact: true),
        TokenRule("Databricks token", "dapi", .hex, 32, exact: true),
        TokenRule("Docker Hub token", "dckr_pat_", .url, 20),
        TokenRule("Doppler token", "dp.pt.", .alnum, 40),
        TokenRule("Doppler token", "dp.st.", .urlDot, 40),
        TokenRule("PyPI token", "pypi-AgEIcHlwaS5vcmc", .url, 50, shown: "pypi-"),
        TokenRule("Perplexity API key", "pplx-", .alnum, 40),
        TokenRule("PlanetScale token", "pscale_tkn_", .urlDot, 30),
        TokenRule("PlanetScale password", "pscale_pw_", .urlDot, 30),
        TokenRule("Pulumi token", "pul-", .hex, 40, exact: true),
        TokenRule("Postman API key", "PMAK-", .hexDash, 50),
        TokenRule("Replicate token", "r8_", .alnum, 30),
        TokenRule("Linear API key", "lin_api_", .alnum, 30),
        TokenRule("Tailscale key", "tskey-", .alnumDash, 30),
        TokenRule("Figma token", "figd_", .url, 30),
        TokenRule("Buildkite token", "bkua_", .hex, 40, exact: true),
        TokenRule("Contentful token", "CFPAT-", .url, 40),
        TokenRule("Atlassian API token", "ATATT3xFfGF0", .urlPadded, 50, shown: "ATATT…"),
        TokenRule("age secret key", "AGE-SECRET-KEY-1", .upperAlnum, 50, shown: "AGE-SECRET-KEY-"),
        TokenRule("1Password service account token", "ops_eyJ", .base64Any, 100, shown: "ops_"),
    ]

    /// The rules that start with each byte, in table order.
    static let byFirstByte: [[TokenRule]] = {
        var table = [[TokenRule]](repeating: [], count: 256)
        for rule in all { table[Int(rule.prefix[0])].append(rule) }
        return table
    }()
}

// MARK: - Names that say "credential"

private enum NameRules {
    /// The last word of a name decides what the value is: `API_KEY` is a
    /// key, `API_KEY_ID` is an id.
    static let secretWords: Set<String> = [
        "secret", "token", "password", "passwd", "passphrase", "pwd", "pass", "apikey", "key",
        "auth", "authorization", "bearer", "jwt", "pat",
    ]

    /// Words after the secret word that do not change what the value is:
    /// `API_KEY_PROD`, `tokenValue`, `SECRET_KEY_BASE`.
    static let trailingNoise: Set<String> = [
        "prod", "production", "dev", "development", "staging", "stage", "live", "local", "test", "sandbox",
        "qa", "uat", "ci", "old", "new", "primary", "secondary", "backup", "base", "default", "main",
        "value", "val", "string", "str", "raw", "plain", "text", "current",
    ]

    /// Names with one of these words hold something meant to be seen.
    static let publicWords: Set<String> = [
        "public", "publishable", "pub", "anon", "example", "sample", "placeholder", "dummy", "fake", "mock",
    ]

    /// `cache_key`, `sort_key` and friends are keys of a map or a table.
    /// Many of them hold random text that opens nothing.
    static let ordinaryKeys: Set<String> = [
        "cache", "sort", "partition", "foreign", "object", "storage", "s3", "row", "shard", "routing",
        "idempotency", "idempotent", "dedupe", "dedup", "correlation", "trace", "span", "request", "cursor",
        "page", "index", "lookup", "registry", "shortcut", "hot", "map", "dict", "json", "i18n",
        "translation", "locale", "feature", "flag", "group", "order", "item", "list", "react", "element",
        "component", "node", "entry", "record", "field", "column", "property", "prop", "config", "setting",
        "option", "param", "query", "search", "filter", "event", "message", "topic", "queue", "job", "task",
        "lock", "state", "store", "unique", "composite", "compound", "natural", "surrogate", "candidate",
    ]

    /// `page_token`, `device_token`, `max_tokens`: tokens that are cursors,
    /// addresses or counts.
    static let ordinaryTokens: Set<String> = [
        "page", "next", "prev", "previous", "continuation", "continue", "sync", "cursor", "pagination",
        "device", "push", "fcm", "apns", "registration", "csrf", "xsrf", "authenticity", "max", "min", "input",
        "output", "total", "prompt", "completion", "num", "count",
    ]

    /// How keys start that a service hands out to be built into an app or
    /// a web page. They sit under names like `API_KEY` and open nothing.
    static let publicValuePrefixes: [[UInt8]] = [
        "pk_live_", "pk_test_", "pk.", "phc_", "appl_", "goog_", "amzn_", "sb_publishable_",
    ].map { Array($0.utf8) }

    /// Splits `STRIPE_SECRET_KEY`, `stripe.secretKey` and `x-api-key` into
    /// lower-case words.
    static func words(of name: ArraySlice<UInt8>) -> [String] {
        var words: [String] = []
        var current: [UInt8] = []
        var previous: UInt8 = 0
        var index = name.startIndex
        while index < name.endIndex {
            let byte = name[index]
            let next: UInt8 = index + 1 < name.endIndex ? name[index + 1] : 0
            if byte == 0x5F || byte == 0x2D || byte == 0x2E {
                if !current.isEmpty { words.append(String(decoding: current, as: UTF8.self)) }
                current = []
            } else {
                // "apiKey" breaks before K, "APIKey" before K as well.
                if byte.isUpper, !current.isEmpty, previous.isLower || previous.isDigit || (previous.isUpper && next.isLower) {
                    words.append(String(decoding: current, as: UTF8.self))
                    current = []
                }
                current.append(byte.lowercased)
            }
            previous = byte
            index += 1
        }
        if !current.isEmpty { words.append(String(decoding: current, as: UTF8.self)) }
        return words
    }

    /// The secret words as bytes, by the byte they start with.
    private static let secretWordsByFirstByte: [[[UInt8]]] = {
        var table = [[[UInt8]]](repeating: [], count: 256)
        for word in secretWords.sorted() {
            let bytes = Array(word.utf8)
            table[Int(bytes[0])].append(bytes)
        }
        return table
    }()

    /// Whether a name has a secret word anywhere in it. Only such a name
    /// can say secret, and finding out takes no memory, so the scanner
    /// asks this first and reads the name properly only if it has to.
    static func mentionsSecret(_ name: ArraySlice<UInt8>) -> Bool {
        let table = secretWordsByFirstByte
        var index = name.startIndex
        while index < name.endIndex {
            for word in table[Int(name[index].lowercased)] where index + word.count <= name.endIndex {
                var offset = 1
                while offset < word.count, name[index + offset].lowercased == word[offset] { offset += 1 }
                if offset == word.count { return true }
            }
            index += 1
        }
        return false
    }

    /// Whether a name says its value is a credential.
    static func saysSecret(_ name: ArraySlice<UInt8>) -> Bool {
        var words = words(of: name)
        if words.contains(where: { publicWords.contains($0) }) { return false }
        while let last = words.last, trailingNoise.contains(last) || last.allSatisfy(\.isNumber) {
            words.removeLast()
        }
        guard let last = words.last else { return false }
        // "key2" is a key.
        let word = String(last.reversed().drop(while: \.isNumber).reversed())
        guard secretWords.contains(word) else { return false }
        let qualifier = words.count >= 2 ? words[words.count - 2] : nil
        switch word {
        case "key":
            // A bare "key" is a map key far more often than a credential.
            guard let qualifier else { return false }
            return !ordinaryKeys.contains(qualifier)
        case "token":
            if let qualifier { return !ordinaryTokens.contains(qualifier) }
            return true
        default:
            return true
        }
    }
}

// MARK: - The scanner

private struct Scanner {
    let bytes: [UInt8]
    private(set) var findings: [SecretDetector.Finding] = []

    /// Enough for any message, and it bounds the work on a text that is
    /// nothing but tokens.
    private static let maximumFindings = 64

    /// Words that turn up in made-up values, compared in lower case.
    private static let placeholderWords: [[UInt8]] = [
        "xxxx", "your", "example", "placeholder", "redacted", "changeme", "dummy", "sample", "fake",
        "test", "todo", "12345", "abcde", "qwert",
    ].map { Array($0.utf8) }

    /// The placeholder words that start with each byte, so that a value is
    /// searched for all of them in one pass.
    private static let placeholderWordsByFirstByte: [[[UInt8]]] = {
        var table = [[[UInt8]]](repeating: [], count: 256)
        for word in placeholderWords { table[Int(word[0])].append(word) }
        return table
    }()

    /// The longest value that is judged. A token or a generated password
    /// is far shorter.
    private static let maximumValueLength = 4096

    /// How much is spent on one unbroken run of characters before the rest
    /// of the run is let go: this many names with a secret word in them
    /// read, and this many candidates read to the end and turned down.
    ///
    /// Judging a candidate reads all of it, and a text can be written so
    /// that every few bytes start a new candidate that reaches to the end
    /// of the run (`x-pwd=x-pwd=x-pwd=…`, `sk-a-sk-a-sk-a-…`). Without a
    /// limit that is the length of the run times the number of
    /// candidates. A paste has one candidate in a run, seldom two.
    private static let namesReadPerRun = 16
    private static let judgedPerRun = 4

    /// What was spent on the run that ends at `runEnd`.
    private struct RunCost {
        var runEnd = -1
        var namesRead = 0
        var turnedDown = 0

        /// Starts a new count when the run is another one.
        mutating func enter(_ runEnd: Int) {
            if self.runEnd != runEnd { self = RunCost(runEnd: runEnd) }
        }
    }

    /// A run of characters from one alphabet, measured once.
    private struct Run {
        /// Where the measuring started.
        var start = 0
        /// The first byte after the run.
        var end = 0
        /// The same, without the dots the run ends in.
        var trimmed = 0
    }

    /// The run measured last, per body alphabet, for values, and for
    /// token characters of any kind.
    private var bodyNotes = [Run](repeating: Run(), count: BodyAlphabet.allCases.count)
    private var valueNote = Run()
    private var tokenNote = Run()

    /// One count for tokens and one for assigned values.
    private var tokenCost = RunCost()
    private var valueCost = RunCost()

    /// Up to where the text was searched for the secret half of an AWS key
    /// and none was found.
    private var awsSearched = 0

    init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    private var isFull: Bool { findings.count >= Self.maximumFindings }

    /// Where the run of `set` characters that begins at `start` ends, and
    /// the same without the dots it ends in.
    ///
    /// `note` holds the run measured last. Asking again from inside it
    /// costs nothing, which is what keeps the scan linear on a text such
    /// as `SG.SG.SG.…`, where every third byte starts a possible token
    /// whose body is the rest of the text.
    private func measure(_ set: ByteSet, from start: Int, note: inout Run) -> (end: Int, trimmed: Int) {
        if start < note.start || start >= note.end {
            var end = start
            var trimmed = -1
            while end < bytes.count, set.contains(bytes[end]) {
                end += 1
                // From here on the run is the one already measured.
                if end == note.start, note.start < note.end {
                    end = note.end
                    trimmed = note.trimmed
                    break
                }
            }
            if trimmed < 0 { trimmed = end }
            while trimmed > start, bytes[trimmed - 1] == 0x2E { trimmed -= 1 }
            note = Run(start: start, end: end, trimmed: trimmed)
        }
        return (note.end, max(start, note.trimmed))
    }

    // The notes are parts of the scanner, and `measure` reads the scanner,
    // so each note is taken out, used and put back.

    private mutating func bodyRun(of rule: TokenRule, from start: Int) -> (end: Int, trimmed: Int) {
        var note = bodyNotes[rule.alphabet]
        defer { bodyNotes[rule.alphabet] = note }
        return measure(rule.body, from: start, note: &note)
    }

    /// The end of the run of token characters that `start` is in.
    private mutating func tokenRunEnd(from start: Int) -> Int {
        var note = tokenNote
        defer { tokenNote = note }
        return measure(.token, from: start, note: &note).end
    }

    private mutating func valueRun(from start: Int) -> (end: Int, trimmed: Int) {
        var note = valueNote
        defer { valueNote = note }
        return measure(.value, from: start, note: &note)
    }

    private mutating func add(_ kind: String, _ preview: String, _ range: Range<Int>) {
        guard !isFull else { return }
        // Count characters, not bytes: a preview is for people.
        let length = String(decoding: bytes[range], as: UTF8.self).count
        findings.append(SecretDetector.Finding(kind: kind, preview: preview, length: length, range: range))
    }

    private func overlaps(_ range: Range<Int>) -> Bool {
        findings.contains { $0.range.overlaps(range) }
    }

    private func hasPrefix(_ pattern: [UInt8], at index: Int) -> Bool {
        guard index >= 0, index + pattern.count <= bytes.count else { return false }
        for offset in 0..<pattern.count where bytes[index + offset] != pattern[offset] { return false }
        return true
    }

    private func hasPrefixIgnoringCase(_ pattern: [UInt8], at index: Int) -> Bool {
        guard index >= 0, index + pattern.count <= bytes.count else { return false }
        for offset in 0..<pattern.count where bytes[index + offset].lowercased != pattern[offset] { return false }
        return true
    }

    private func find(_ pattern: [UInt8], from start: Int, to end: Int? = nil) -> Int? {
        let last = (end ?? bytes.count) - pattern.count
        guard start <= last else { return nil }
        var index = start
        while index <= last {
            if bytes[index] == pattern[0], hasPrefix(pattern, at: index) { return index }
            index += 1
        }
        return nil
    }

    // MARK: Judging a value

    /// Made-up values: `xxxxxxxx`, `your-key-here`, `abcabcabc`, the
    /// vendors' own `…EXAMPLE` keys.
    private func isPlaceholder(_ range: Range<Int>) -> Bool {
        let value = bytes[range]
        var seen = [Bool](repeating: false, count: 256)
        var distinct = 0
        for byte in value where !seen[Int(byte)] {
            seen[Int(byte)] = true
            distinct += 1
        }
        if distinct < 6 { return true }

        // The same few characters over and over.
        for period in 1...8 where value.count >= period * 3 {
            var repeats = true
            var index = range.lowerBound
            while index + period < range.upperBound {
                if bytes[index] != bytes[index + period] {
                    repeats = false
                    break
                }
                index += 1
            }
            if repeats { return true }
        }

        let wordsByFirstByte = Self.placeholderWordsByFirstByte
        for index in range {
            for word in wordsByFirstByte[Int(bytes[index].lowercased)] where index + word.count <= range.upperBound {
                if hasPrefixIgnoringCase(word, at: index) { return true }
            }
        }
        return false
    }

    /// Whether a value reads like the output of a random generator and not
    /// like words, a path, a date or a version.
    ///
    /// Generated text keeps switching between lower case, upper case and
    /// digits, or (in a one-case alphabet such as Base32) strings
    /// consonants together in a way no word does. Words do neither.
    private func looksRandom(_ range: Range<Int>, minimum: Int) -> Bool {
        var alnum = 0
        var digits = 0
        var letters = 0
        var switches = 0
        var consonants = 0
        var longestConsonants = 0
        var previousClass = 0
        for index in range {
            let byte = bytes[index]
            let thisClass = byte.isDigit ? 1 : byte.isLower ? 2 : byte.isUpper ? 3 : 0
            if thisClass == 0 {
                // Separators end a word. They are not a switch.
                consonants = 0
                continue
            }
            alnum += 1
            if previousClass != 0, previousClass != thisClass { switches += 1 }
            previousClass = thisClass
            if thisClass == 1 {
                digits += 1
                consonants = 0
            } else {
                letters += 1
                switch byte.lowercased {
                case 0x61, 0x65, 0x69, 0x6F, 0x75, 0x79: consonants = 0
                default:
                    consonants += 1
                    longestConsonants = max(longestConsonants, consonants)
                }
            }
        }
        guard alnum >= minimum, digits >= 2, letters >= 6 else { return false }
        return Double(switches) / Double(alnum - 1) >= 0.25 || longestConsonants >= 6
    }

    /// `123e4567-e89b-12d3-a456-426614174000`. An id, whatever it is
    /// assigned to.
    private func isUUID(_ range: Range<Int>) -> Bool {
        guard range.count == 36 else { return false }
        for offset in 0..<36 {
            let byte = bytes[range.lowerBound + offset]
            if offset == 8 || offset == 13 || offset == 18 || offset == 23 {
                if byte != 0x2D { return false }
            } else if !ByteSet.hex.contains(byte) {
                return false
            }
        }
        return true
    }

    /// `header.payload.signature`, each part Base64url, with a signature.
    private func jwtEnd(at start: Int) -> Int? {
        var index = start
        var lengths: [Int] = []
        for part in 0..<3 {
            let partStart = index
            while index < bytes.count, ByteSet.url.contains(bytes[index]) { index += 1 }
            lengths.append(index - partStart)
            if part < 2 {
                guard index < bytes.count, bytes[index] == 0x2E else { return nil }
                index += 1
            }
        }
        guard hasPrefix(Marker.eyJ, at: start), lengths[0] >= 10, lengths[1] >= 10, lengths[2] >= 20 else { return nil }
        guard hasPrefix(Marker.eyJ, at: start + lengths[0] + 1) else { return nil }
        return index
    }

    // MARK: Published formats

    mutating func prefixedTokens() {
        let bearer = Marker.bearer
        var index = 0
        while index < bytes.count, !isFull {
            // A token starts a word. "my_ghp_…" is an identifier.
            if index > 0, ByteSet.url.contains(bytes[index - 1]) {
                index += 1
                continue
            }
            let byte = bytes[index]
            if byte == 0x41, let end = awsKeyPair(at: index) {
                index = end
                continue
            }
            if byte.lowercased == 0x62, hasPrefixIgnoringCase(bearer, at: index) {
                var start = index + bearer.count
                while start < bytes.count, bytes[start].isBlank { start += 1 }
                if start > index + bearer.count, let end = jwtEnd(at: start), !isPlaceholder(start..<end) {
                    add("bearer token (JWT)", "eyJ…", start..<end)
                    index = end
                    continue
                }
            }
            var matched = false
            for rule in TokenRule.byFirstByte[Int(byte)] where hasPrefix(rule.prefix, at: index) {
                if let end = match(rule, at: index) {
                    index = end
                    matched = true
                    break
                }
            }
            if !matched { index += 1 }
        }
    }

    private mutating func match(_ rule: TokenRule, at start: Int) -> Int? {
        let bodyStart = start + rule.prefix.count
        // The body, without the dot of a sentence that ends right after it.
        let end = bodyRun(of: rule, from: bodyStart).trimmed
        let length = end - bodyStart
        guard length >= rule.minimum, !rule.exact || length == rule.minimum else { return nil }
        if let parts = rule.parts {
            // The parts and the dots between them add up to one length.
            guard length == parts.reduce(parts.count - 1, +) else { return nil }
            let lengths = bytes[bodyStart..<end].split(separator: 0x2E, omittingEmptySubsequences: false).map(\.count)
            guard lengths == parts else { return nil }
        }

        // From here on the body is read, so count what is turned down.
        tokenCost.enter(tokenRunEnd(from: start))
        guard tokenCost.turnedDown < Self.judgedPerRun else { return nil }
        // A body longer than any token is judged by its beginning.
        let judged = bodyStart..<min(end, bodyStart + Self.maximumValueLength)
        guard !isPlaceholder(judged), !rule.mustLookRandom || looksRandom(judged, minimum: rule.minimum) else {
            tokenCost.turnedDown += 1
            return nil
        }
        var kind = rule.kind
        if rule.mustLookRandom, find(Marker.openAI, from: bodyStart, to: judged.upperBound) != nil { kind = "OpenAI API key" }
        add(kind, rule.shown, start..<end)
        return end
    }

    /// An AWS access key id is an account name, not a secret. Its secret
    /// key has no shape of its own: forty Base64 characters. So the pair
    /// is reported when the two stand close together.
    private mutating func awsKeyPair(at start: Int) -> Int? {
        guard hasPrefix(Marker.akia, at: start) || hasPrefix(Marker.asia, at: start) else { return nil }
        var end = start
        // Twenty-one characters are enough to know that it is not twenty.
        while end < bytes.count, end - start <= 20, ByteSet.upperAlnum.contains(bytes[end]) { end += 1 }
        guard end - start == 20, end == bytes.count || !ByteSet.word.contains(bytes[end]) else { return nil }
        guard !isPlaceholder(start..<end) else { return nil }

        // Key ids that stand close together share most of their
        // surroundings. What was searched for one is not searched again.
        let from = max(0, start - 300, awsSearched)
        let to = min(bytes.count, end + 300)
        var index = from
        while index < to {
            guard ByteSet.base64.contains(bytes[index]) else {
                index += 1
                continue
            }
            var runEnd = index
            // Forty-one are enough to know that a run is not forty. What is
            // left of a longer run is looked at next, and is not "whole".
            while runEnd < bytes.count, runEnd - index <= 40, ByteSet.base64.contains(bytes[runEnd]) { runEnd += 1 }
            let run = index..<runEnd
            // Forty characters exactly: not the tail of something longer
            // that the window cut in two, and not a padded Base64 blob.
            let whole = (index == 0 || !ByteSet.base64.contains(bytes[index - 1])) && (runEnd == bytes.count || bytes[runEnd] != 0x3D)
            if run.count == 40, whole, !run.overlaps(start..<end), !isPlaceholder(run),
               bytes[run].contains(where: \.isLower), bytes[run].contains(where: \.isUpper),
               bytes[run].contains(where: \.isDigit) {
                add("AWS access key with its secret key", String(decoding: bytes[start..<start + 4], as: UTF8.self) + "…", run)
                return end
            }
            index = runEnd
        }
        awsSearched = max(awsSearched, index)
        return nil
    }

    // MARK: Private keys

    /// A PEM private key: the header and enough Base64 lines to be a key.
    /// A header on its own, or one followed by "...", is somebody talking
    /// about keys.
    ///
    /// A block ends where the next one begins, so no part of the text is
    /// read for more than one header. A text made of nothing but headers
    /// costs as much as any other.
    mutating func privateKeyBlocks() {
        var next = find(Marker.pemBegin, from: 0)
        while !isFull, let start = next {
            let labelStart = start + Marker.pemBegin.count
            next = find(Marker.pemBegin, from: labelStart)
            var labelEnd = labelStart
            while labelEnd < bytes.count, labelEnd - labelStart <= 40,
                  bytes[labelEnd].isUpper || bytes[labelEnd].isDigit || bytes[labelEnd] == 0x20 {
                labelEnd += 1
            }
            let label = String(decoding: bytes[labelStart..<labelEnd], as: UTF8.self)
            guard label.hasSuffix("PRIVATE KEY") || label.hasSuffix("PRIVATE KEY BLOCK"), hasPrefix(Marker.dashes, at: labelEnd) else {
                continue
            }
            let headerEnd = labelEnd + Marker.dashes.count
            // The dashes that close this header can open the next one.
            let nextStart = max(headerEnd, next ?? bytes.count)
            let limit = min(nextStart, headerEnd + 64 * 1024)
            let close = find(Marker.pemEnd, from: headerEnd, to: limit)
            let regionEnd = close ?? limit

            // Key material comes in long unbroken lines. Prose does not.
            var material = 0
            var run = 0
            var lastLineEnd = headerEnd
            for position in headerEnd..<regionEnd {
                if ByteSet.base64Padded.contains(bytes[position]) {
                    run += 1
                } else {
                    if run >= 40 {
                        material += run
                        lastLineEnd = position
                    }
                    run = 0
                }
            }
            if run >= 40 {
                material += run
                lastLineEnd = regionEnd
            }
            guard material >= 100 else { continue }

            var end = lastLineEnd
            if let close {
                end = close + Marker.pemEnd.count
                while end < nextStart, end - close < 60, bytes[end] != 0x0A, bytes[end] != 0x5C, !bytes[end].isQuote { end += 1 }
            }
            add("private key (PEM block)", "-----BEGIN \(label)-----", start..<end)
        }
    }

    // MARK: URLs

    /// `postgres://user:password@host/db`, when the password is a
    /// generated one. `user:password@localhost` in an example is not.
    mutating func urlPasswords() {
        let marker = Marker.schemeEnd
        var index = 0
        while !isFull, let schemeEnd = find(marker, from: index) {
            index = schemeEnd + marker.count
            var schemeStart = schemeEnd
            while schemeStart > 0, ByteSet.scheme.contains(bytes[schemeStart - 1]) { schemeStart -= 1 }
            guard schemeEnd - schemeStart >= 2, bytes[schemeStart].isLetter else { continue }

            var position = index
            var colon: Int?
            var at: Int?
            while position < bytes.count, position - index <= 512 {
                let byte = bytes[position]
                if byte == 0x40 {
                    at = position
                    break
                }
                // The user and password part ends at the first of these.
                if byte == 0x2F || byte == 0x3F || byte == 0x23 || byte == 0x3C || byte == 0x3E || byte == 0x5C
                    || byte <= 0x20 || byte.isQuote {
                    break
                }
                if byte == 0x3A, colon == nil { colon = position }
                position += 1
            }
            guard let at, let colon, colon > index else { continue }
            let password = (colon + 1)..<at
            guard password.count >= 12, !overlaps(password), !isPlaceholder(password), looksRandom(password, minimum: 12) else {
                continue
            }
            let scheme = String(decoding: bytes[schemeStart..<min(schemeEnd, schemeStart + 16)], as: UTF8.self)
            add("password inside a URL", "\(scheme)://…", password)
        }
    }

    // MARK: Assignments

    /// `NAME=value`, `name: value`, `"name": "value"`, `--name value`, and a
    /// Telegram bot token, which has the shape `digits:secret`.
    mutating func assignments() {
        var index = 0
        while index < bytes.count, !isFull {
            let byte = bytes[index]
            if byte == 0x3A { telegramToken(colon: index) }
            if byte == 0x3D || byte == 0x3A {
                // The name ends before the separator, perhaps in quotes,
                // which are themselves escaped inside a JSON string.
                var nameEnd = index
                while nameEnd > 0, bytes[nameEnd - 1].isBlank { nameEnd -= 1 }
                if nameEnd > 0, bytes[nameEnd - 1].isQuote {
                    nameEnd -= 1
                    if nameEnd > 0, bytes[nameEnd - 1] == 0x5C { nameEnd -= 1 }
                }
                var nameStart = nameEnd
                while nameStart > 0, nameEnd - nameStart <= 64, ByteSet.name.contains(bytes[nameStart - 1]) { nameStart -= 1 }
                var valueStart = index + 1
                while valueStart < bytes.count, bytes[valueStart] == 0x3D || bytes[valueStart] == 0x3E { valueStart += 1 }
                consider(name: nameStart..<nameEnd, valueStart: valueStart)
                // The rest of `==`, `=>` or a line of `=====` has no name
                // before it. Step over it, or each of its characters
                // would walk to the end of the line again.
                index = valueStart
                continue
            } else if byte == 0x2D, index + 2 < bytes.count, bytes[index + 1] == 0x2D,
                      index == 0 || bytes[index - 1] <= 0x20 || bytes[index - 1].isQuote {
                // A command line flag: `--token VALUE`.
                var nameEnd = index + 2
                while nameEnd < bytes.count, ByteSet.name.contains(bytes[nameEnd]) { nameEnd += 1 }
                if nameEnd < bytes.count, bytes[nameEnd].isBlank {
                    consider(name: (index + 2)..<nameEnd, valueStart: nameEnd)
                }
                index = nameEnd
                continue
            }
            index += 1
        }
    }

    private mutating func consider(name: Range<Int>, valueStart: Int) {
        guard name.count >= 2, name.count <= 64 else { return }
        var start = valueStart
        while start < bytes.count, bytes[start].isBlank { start += 1 }
        if start + 1 < bytes.count, bytes[start] == 0x5C, bytes[start + 1].isQuote { start += 1 }
        if start < bytes.count, bytes[start].isQuote { start += 1 }
        // `Authorization: Bearer <token>`.
        for word in Marker.authSchemes {
            if hasPrefixIgnoringCase(word, at: start), start + word.count < bytes.count, bytes[start + word.count].isBlank {
                start += word.count
                while start < bytes.count, bytes[start].isBlank { start += 1 }
                break
            }
        }

        // `APP_KEY=base64:…`, as some frameworks write a generated key.
        if hasPrefix(Marker.base64, at: start) { start += Marker.base64.count }

        // The value, without the dot of a sentence that ends after it.
        let (runEnd, end) = valueRun(from: start)
        let value = start..<end
        guard value.count >= 20, value.count <= Self.maximumValueLength else { return }
        // A literal ends at a quote, a space, a comma. Anything else and
        // this is an expression, a URL or a reference such as credvalet://….
        if runEnd == end, runEnd < bytes.count, !ByteSet.afterValue.contains(bytes[runEnd]) { return }
        // Paths.
        if bytes[start] == 0x2F || bytes[start] == 0x7E || bytes[start] == 0x2E { return }
        guard !isUUID(value), !overlaps(value), NameRules.mentionsSecret(bytes[name]) else { return }
        valueCost.enter(runEnd)
        guard valueCost.namesRead < Self.namesReadPerRun, valueCost.turnedDown < Self.judgedPerRun else { return }
        valueCost.namesRead += 1
        guard NameRules.saysSecret(bytes[name]) else { return }
        guard !isPlaceholder(value), looksRandom(value, minimum: 20) else {
            valueCost.turnedDown += 1
            return
        }
        if NameRules.publicValuePrefixes.contains(where: { hasPrefix($0, at: start) }) { return }
        // `access_key = "AKIA…"` is the id half of an AWS key.
        if value.count == 20, hasPrefix(Marker.akia, at: start) || hasPrefix(Marker.asia, at: start) { return }

        var shownName = String(decoding: bytes[name], as: UTF8.self)
        while shownName.hasPrefix("-") { shownName.removeFirst() }
        let isJWT = jwtEnd(at: start) == end
        add(isJWT ? "JSON Web Token" : "secret value", "\(shownName)=" + (isJWT ? "eyJ…" : "…"), value)
    }

    /// `123456789:AA…`: the bot's number, a colon, and 35 characters that
    /// start with `AA`.
    private mutating func telegramToken(colon: Int) {
        var start = colon
        while start > 0, colon - start <= 10, bytes[start - 1].isDigit { start -= 1 }
        guard (8...10).contains(colon - start), start == 0 || !ByteSet.url.contains(bytes[start - 1]) else { return }
        let bodyStart = colon + 1
        var end = bodyStart
        while end < bytes.count, end - bodyStart <= 35, ByteSet.url.contains(bytes[end]) { end += 1 }
        guard end - bodyStart == 35, bytes[bodyStart] == 0x41, bytes[bodyStart + 1] == 0x41 else { return }
        guard !overlaps(start..<end), !isPlaceholder(bodyStart..<end) else { return }
        add("Telegram bot token", "…:AA…", start..<end)
    }
}
