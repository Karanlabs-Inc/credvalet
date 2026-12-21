# Changelog

All notable changes to CredValet are documented here. Releases follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html), and every release is also published on [GitHub Releases](https://github.com/Karanlabs-Inc/credvalet/releases) and at [karanlabs.com/credvalet/changelog](https://karanlabs.com/credvalet/changelog/).

## [Unreleased]

### Fixed

- When a command failed without its request reaching the proxy, `credvalet run` said to run it again with `--mode environment`, which is refused for a key that CredValet can send itself. It now points to `credvalet http`, and names the other mode only for a record that may be handed to programs.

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

[Unreleased]: https://github.com/Karanlabs-Inc/credvalet/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/Karanlabs-Inc/credvalet/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Karanlabs-Inc/credvalet/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Karanlabs-Inc/credvalet/releases/tag/v0.1.0
