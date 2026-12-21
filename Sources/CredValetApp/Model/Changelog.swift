import CredValetCore
import Foundation

/// A single published release in the app's changelog.
struct ChangelogRelease: Identifiable, Equatable, Sendable {
    var id: String { version }
    let version: String
    let date: String?
    let summary: String?
    let sections: [ChangelogSection]

    var isCurrent: Bool { version == Brand.version }

    /// A reader-friendly date ("Dec 21, 2026") derived from an ISO `YYYY-MM-DD` date.
    var formattedDate: String? {
        guard let date else { return nil }
        let parts = date.split(separator: "-")
        guard parts.count == 3,
              let year = Int(parts[0]),
              let month = Int(parts[1]),
              let day = Int(parts[2]),
              (1...12).contains(month),
              (1...31).contains(day)
        else { return date }
        let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        return "\(months[month - 1]) \(day), \(year)"
    }
}

/// One category of entries inside a release ("Changed", "Fixed", "Added", ...).
struct ChangelogSection: Identifiable, Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case changed
        case fixed
        case added
        case security
        case removed
        case other

        init(heading: String) {
            switch heading.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
            case "changed", "what changes for you": self = .changed
            case "fixed": self = .fixed
            case "added", "new": self = .added
            case "security": self = .security
            case "removed", "deprecated": self = .removed
            default: self = .other
            }
        }
    }

    var id: String { title }
    let title: String
    let kind: Kind
    let items: [String]
}

/// Reads and parses `CHANGELOG.md` for the in-app Release Notes sheet.
///
/// Inside `CredValet.app`, `scripts/bundle-app.sh` copies `CHANGELOG.md` into
/// `Contents/Resources/CHANGELOG.md`. When running directly via `swift run`
/// or in tests, the embedded fallback keeps the same release notes available
/// without a bundle, and `ChangelogTests` checks that both stay in step.
enum Changelog {
    static let webURLString = "https://karanlabs.com/credvalet/changelog/"
    static let releasesURLString = "https://github.com/Karanlabs-Inc/credvalet/releases"

    /// Published releases, newest first.
    static func load(from bundle: Bundle = .main) -> [ChangelogRelease] {
        if let url = bundle.url(forResource: "CHANGELOG", withExtension: "md"),
           let text = try? String(contentsOf: url, encoding: .utf8) {
            let parsed = parse(text)
            if !parsed.isEmpty { return parsed }
        }
        return parse(bundledMarkdown)
    }

    /// Parses a Keep-a-Changelog formatted markdown document.
    static func parse(_ markdown: String, includeUnreleased: Bool = false) -> [ChangelogRelease] {
        var releases: [ChangelogRelease] = []

        var currentVersion: String?
        var currentDate: String?
        var summaryLines: [String] = []
        var sections: [ChangelogSection] = []
        var currentSectionTitle: String?
        var currentItems: [String] = []
        var skipRelease = false

        func flushSection() {
            guard let title = currentSectionTitle, !currentItems.isEmpty else {
                currentSectionTitle = nil
                currentItems = []
                return
            }
            sections.append(ChangelogSection(
                title: title,
                kind: ChangelogSection.Kind(heading: title),
                items: currentItems
            ))
            currentSectionTitle = nil
            currentItems = []
        }

        func flushRelease() {
            flushSection()
            guard let version = currentVersion, !skipRelease else {
                currentVersion = nil
                currentDate = nil
                summaryLines = []
                sections = []
                skipRelease = false
                return
            }
            let summary = summaryLines
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
                .joined(separator: " ")
            releases.append(ChangelogRelease(
                version: version,
                date: currentDate,
                summary: summary.isEmpty ? nil : summary,
                sections: sections
            ))
            currentVersion = nil
            currentDate = nil
            summaryLines = []
            sections = []
            skipRelease = false
        }

        let lines = markdown.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n")
        for rawLine in lines {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)

            // Reference link definitions at the bottom of the file end the last release.
            if trimmed.hasPrefix("["), trimmed.contains("]: http") {
                flushRelease()
                break
            }

            // Release heading: `## [0.2.0] - 2026-12-21` or `## [Unreleased]`
            if trimmed.hasPrefix("## ") {
                flushRelease()
                let rest = String(trimmed.dropFirst(3)).trimmingCharacters(in: .whitespaces)
                let (version, date) = parseReleaseHeading(rest)
                if let version {
                    currentVersion = version
                    currentDate = date
                    skipRelease = !includeUnreleased && version.lowercased() == "unreleased"
                }
                continue
            }

            guard currentVersion != nil, !skipRelease else { continue }

            // Section heading: `### Fixed`
            if trimmed.hasPrefix("### ") {
                flushSection()
                currentSectionTitle = String(trimmed.dropFirst(4)).trimmingCharacters(in: .whitespaces)
                continue
            }

            // Bullet item inside a section
            if currentSectionTitle != nil {
                if trimmed.hasPrefix("- ") {
                    currentItems.append(String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces))
                } else if trimmed.hasPrefix("* ") {
                    currentItems.append(String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces))
                } else if !trimmed.isEmpty, !currentItems.isEmpty, rawLine.hasPrefix("  ") {
                    currentItems[currentItems.count - 1] += " " + trimmed
                }
                continue
            }

            // Intro summary line before the first `###` heading
            if !trimmed.isEmpty {
                summaryLines.append(trimmed)
            }
        }

        flushRelease()
        return releases
    }

    private static func parseReleaseHeading(_ text: String) -> (version: String?, date: String?) {
        let version: String
        let remainder: String
        if text.hasPrefix("["), let close = text.firstIndex(of: "]") {
            let start = text.index(after: text.startIndex)
            version = String(text[start..<close]).trimmingCharacters(in: .whitespaces)
            remainder = String(text[text.index(after: close)...]).trimmingCharacters(in: .whitespaces)
        } else {
            let parts = text.split(separator: " ", maxSplits: 1)
            guard let first = parts.first else { return (nil, nil) }
            version = String(first)
            remainder = parts.count > 1 ? String(parts[1]).trimmingCharacters(in: .whitespaces) : ""
        }
        guard !version.isEmpty else { return (nil, nil) }

        var date: String?
        if remainder.hasPrefix("-") {
            let candidate = String(remainder.dropFirst()).trimmingCharacters(in: .whitespaces)
            if !candidate.isEmpty { date = candidate }
        }
        return (version, date)
    }

    /// Fallback copy of the released entries in `CHANGELOG.md` for non-bundled runs.
    static let bundledMarkdown = """
    ## [0.2.1] - 2026-12-21

    CredValet now says when there is a newer release, and installs it when you tell it to. To know about one it asks GitHub once a day for the number of the latest release: **Added** says what that request carries and where the switch is.

    ### Added

    - CredValet says when there is a newer release. The app shows a band at the top of its windows and a dot on its menu bar item, a command you type at a terminal says it in one line, `credvalet status` has a row for it, and the daemon in the background says it once in a dialog. What an agent reads from a command is not changed.
    - **Update Now** in the app downloads the release, checks it, puts it in the place of the app and restarts. Settings → Software Update has the same button and **Check Now**. After the restart the app shows what changed.
    - `credvalet update` replaces `credvalet` and `credvaletd` where they are and starts the background daemon again. `credvalet update --check` only looks.
    - An update is installed only if it is signed with this project's Developer ID, built with the hardened runtime, and newer than what is installed. A copy built from source does not replace itself and is told how to update instead.
    - To know about a release, CredValet asks GitHub once a day for the number of the latest one. The request names the program and its version, and nothing about you or your vault. The switch is in Settings and `credvalet update --auto-check off`.
    - Releases 0.1.0 and 0.2.0 do not look for a newer one. Update those once with the install line in the README.
    - In-app Release Notes viewer in Settings and the menu bar menu, backed by `CHANGELOG.md`.

    ## [0.2.0] - 2026-12-21

    A security release. One default changes, so read **Changed** before you update.

    ### Changed

    - A key that CredValet can send itself (a record with hosts and an auth recipe) is no longer handed to programs unless you say so. `credvalet run` still gives the command a placeholder and puts the key in on the way to the record's own hosts. What is refused now is `run --mode environment` for such a record, and `run` with it on a daemon whose proxy is off.
    - To hand such a key to programs all the same: `credvalet add … --allow-env`, `credvalet import … --allow-env`, or `credvalet edit REF --allow-env true`. The prompt says what that gives away: the program can read the key, and the record's hosts, rules, and rate limits do not bind the requests it makes itself.
    - Existing records are not changed. One with hosts and an auth recipe is still handed to programs (`credvalet list` names `run` in its `USE WITH` column for it); run `credvalet edit REF --allow-env false` to close it. Leave it on for MCP server keys moved by `credvalet mcp-keys`.

    ### Fixed

    - An agent could ask for `--mode environment`, read the key in the command it started, and make requests that the record's hosts, rules, and rate limits never saw. A session covered that for every record in it. New records that can be sent in requests are closed to programs, a session hands over only the records that allow it and names them, and an edit by an agent that makes a record usable in requests closes it in the same step.
    - `credvalet http` passed on a response header whose name held the secret. Such a header is now left out, and the answer is logged as masked.
    - `credvalet mcp-keys` planned a key added to a server it had moved before under the record of the first key. Each key now gets a record of its own.
    - `credvalet_check` answered "ask" or "allow" for a use the record cannot serve. It now answers "deny" and says why.
    - `credvalet_save` could name hosts without saying how the secret is sent, while the prompt still said the secret "may be sent to" them. It now accepts `auth` (`bearer`, `header:X-Api-Key`, and the other forms of `--auth`), and says when nothing sends the secret.
    - The MCP server refused `"params": null`, did not hold the calls of a batch to its limit, let a second call take over an id that was still in use, and could start a call while shutting down.

    ### Added

    - A field that is not a secret, such as an account id or a host name, can go into a variable of a command for any record: `credvalet run -e ACCOUNT=proj/service#account_id -- …`. The command is asked about as any other, and no secret is handed over.

    ## [0.1.0] - 2026-12-20

    The first release of CredValet: a local macOS vault for the keys you hand to AI coding agents.

    ### Added

    - Local encrypted macOS vault backed by the macOS Keychain with no accounts, servers, or telemetry.
    - Direct authenticated HTTP requests (`credvalet http`) bound to per-record allowed hosts, with response echo redaction and echo-triggered approval revocation.
    - Local HTTPS proxy (`credvalet run`) that hands child processes realistic placeholders and swaps in real keys on the wire, plus opt-in environment mode and `.env` import (`credvalet import`) with committable `.credvalet.env` manifests.
    - Built-in SSH agent (`credvalet ssh`) and verified Git commit signing (`credvalet git-signing`) using Ed25519 keys stored inside the vault.
    - Touch ID and password approvals, per-requester time-boxed grants, multi-record sessions, record and global `allow` / `ask` / `deny` / `limit` rules, `off-limits` records, and a hash-chained tamper-evident audit log (`credvalet audit verify`).
    - Native macOS menu bar app with System, Light, and Dark appearances, `⌃⌥⌘K` Quick Search palette, blind secret entry prompts, and one-click Revoke All.
    - Headless command-line mode (`credvalet service`) running `credvaletd` at login with system approval dialogs.
    - Built-in catalog of 76 services with pre-filled allowed hosts and auth recipes, live credential verification (`credvalet test`), and key health review (`credvalet review`).
    - MCP server (`credvalet mcp`) with 8 tools, one-command setup (`credvalet setup`) for Claude Code, Codex, Gemini CLI, and OpenCode, Paste Guard chat prompt hooks, and `credvalet mcp-keys` migration for plaintext keys in other MCP server configs.
    - One-command installer (`install.sh`) and release pipeline (`scripts/release.sh`) producing universal Apple silicon and Intel builds signed with Developer ID, hardened runtime, and Apple notarization.
    """
}
