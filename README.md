# credvalet

**One place to approve, limit and log what AI coding agents do with your keys. For macOS.**

Tell Claude Code, Codex, Gemini CLI, or OpenCode *"use the Stripe key for myapp"*. You approve it with Touch ID, once or for a while. Your rules decide which hosts, methods and paths the key may reach, and every use goes into a log. credvalet does the authenticated work itself, so the agent gets the result and never reads the secret. API keys, tokens, SSH keys and server details stay encrypted on your Mac.

[Website & Docs](https://karanlabs.com/credvalet/) · [Try it in the browser](https://karanlabs.com/credvalet/#demo) · [Video](https://youtu.be/dkq7RJk1Dn4) · [How it compares](#how-it-compares) · [Install](#install) · [Security Model](SECURITY.md) · [Changelog](CHANGELOG.md) · [Roadmap](docs/ROADMAP.md)

> **Status: early (v0.2, macOS).** Nobody outside the project has audited it yet. Read [known limits](SECURITY.md#known-limits) before storing keys you could not rotate.

[<img src="docs/images/video.webp" width="760" alt="Watch the video, 2 minutes: Claude Code asks to use a Stripe key, you approve it with Touch ID, and it gets the answer without reading the key.">](https://youtu.be/dkq7RJk1Dn4)

## How it works

There is no `credvalet reveal`. Agents ask for the operation, not for the raw key.

| Operation | Command | Where the secret stays |
| --- | --- | --- |
| Call an API | `credvalet http` | Inside credvalet. Sends the request to allowed hosts and redacts any echoed key from the response. |
| Run a program that calls an API | `credvalet run` | Inside credvalet. The program gets a placeholder; a local HTTPS proxy swaps in the real key on the wire. |
| Log in to a server | `credvalet ssh` | Inside credvalet. Its built-in SSH agent signs the login without private keys on disk. |
| Sign Git commits | `credvalet git-signing` | Inside credvalet, through the same SSH agent. |
| Run a tool that needs the raw env var | `credvalet run --mode environment` | In that process's environment, masked in stdout/stderr. Off for a key credvalet can send itself (hosts and an auth recipe) until you allow it: `--allow-env`. |

```console
$ credvalet run -e TOKEN=credvalet://demo/httpbin -- sh -c \
    'echo "I hold: $TOKEN"; curl -s -H "Authorization: Bearer $TOKEN" https://httpbin.org/bearer'
I hold: credvalet-placeholder-qX7fHRZPf69knmGV3mmerBx_
{
  "authenticated": true,
  "token": "[redacted by credvalet]"
}
```

Every use is bound to the record's allowed hosts, checked against method/path rules and rate limits, confirmed with Touch ID when required, and recorded in a hash-chained audit log.

## How it compares

Giving an agent a placeholder and putting the real key in on the wire is no longer unusual. Several of the tools below do it, and Claude Code can do it by itself: its Bash sandbox can [mask environment variables](https://code.claude.com/docs/en/settings-reference#sandbox-credentials). If you use one agent and have a few variables to hide, that may be all you need.

credvalet is built around the decision, not the placeholder: one place on your Mac where you approve with Touch ID, set rules by method and path, and read one log, for all your agents and for SSH logins and Git signing as well as API calls. See the [interactive matrix with per-tool notes](https://karanlabs.com/credvalet/#compare) on the website.

| Capability | **CredValet** | Claude Code *(by itself)* | 1Password *(CLI + MCP)* | Infisical Agent Vault | OneCLI | kow / AgentSecrets / Janee | Varlock |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Keeps raw key from agent (proxy)** | **✓** | ◐ opt-in mask | ◐ env only | ✓ | ✓ | ✓ | ✗ env only |
| **Response redaction & echo revoke** | **✓** | ✗ | ✗ | ◐ | ✓ | ◐ | ✓ logs |
| **Host / method / path rules & limits** | **✓** | ◐ hosts | ✗ | ✓ | ✓ | ✓ | ✗ schema |
| **Chat Paste Guard hook** | **✓** | ✗ | ✗ | ✗ | ✗ | ✗ | ◐ git scan |
| **Touch ID + granular session grants** | **✓** | ◐ per command | ◐ fatigue | ✓ Web/CLI | ✓ Web UI | ◐ TTL | ✗ |
| **Native macOS menu bar app** | **✓** | ✗ | ✓ | ◐ Web | ◐ Web | ✗ CLI | ✗ CLI |
| **MCP + migrate other MCP keys** | **✓** | ✗ shell only | ◐ Env MCP | ✓ | ◐ proxy | ✓ | ◐ `run` |
| **SSH agent & verified Git signing** | **✓** | ✗ | ✓ | ◐ SSH/DB | ◐ env | ✗ | ✗ |
| **76 built-in services + live `test`** | **✓** | ✗ | ✗ | ◐ | ◐ | ✗ | ✗ |
| **Local-only / zero cloud** | **✓** | ✓ | ✗ cloud | ◐ self-host | ✓ | ✓ | ◐ backend |
| **OAuth2 auto-refresh / AWS SigV4** | Later | ◐ SigV4 | ◐ | ✓ | ✓ | ✓ *(`kow`)* | ◐ |
| **DB proxy / BYO vault / Linux** | Later | ◐ Linux | ✓ OS | ✓ DB + Linux | ✓ Linux | ✓ *(`kow` BYO)* | ✓ BYO + OS |

`✓` built in · `◐` partial or different approach · `✗` not included · `Later` on [docs/ROADMAP.md](docs/ROADMAP.md)

The Claude Code column is about what it does with keys by itself, from [its documentation](https://code.claude.com/docs/en/settings-reference#sandbox-credentials) on 2026-12-22. A `✗` there means the documentation names no such feature. Masking is off until you turn on the sandbox and its TLS termination, which the documentation calls experimental. It covers the shell commands Claude runs, not local MCP servers. On macOS it masks environment variables, and makes a credential file unreadable instead of masking it.

<details>
<summary>Full 15-feature × 9-tool comparison table (broken out by tool)</summary>

| Capability | **CredValet** | Claude Code *(by itself)* | 1Password *(CLI + MCP)* | Infisical Agent Vault | OneCLI | AgentSecrets | Janee | kow *(Keys on the Wire)* | Varlock |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Proxy / broker keeps raw key from agent** | **✓** `http` + proxy | ◐ opt-in mask | ◐ env only | ✓ MITM | ✓ HTTPS | ✓ proxy | ✓ MCP exec | ✓ wire swap | ✗ env only |
| **Response redaction & echo revocation** | **✓** +revoke | ✗ | ✗ | ◐ scrubbing | ✓ filter | ◐ log only | ◐ basic | ✗ | ✓ logs/stdout |
| **Host / method / path rules & rate limit** | **✓** rules + limit | ◐ hosts | ✗ | ✓ +MCP rules | ✓ +limit | ◐ SSRF | ✓ path/method | ✓ fail-closed | ✗ schema |
| **Paste guard (chat prompt hook)** | **✓** 3 agents | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ◐ git scan |
| **Tamper-evident audit log** | **✓** hash chain | ✗ | ◐ Business | ✓ central | ✓ log | ✓ JSONL | ✓ local | ✓ append | ✗ |
| **Touch ID & granular approvals** | **✓** Touch ID | ◐ per command | ◐ prompt fatigue | ✓ Web/CLI | ✓ Web UI | ✗ | ◐ TTL | ✗ | ✗ |
| **Native macOS menu bar app** | **✓** SwiftUI | ✗ | ✓ mature | ◐ Web | ◐ Web | ✗ CLI | ✗ CLI | ✗ CLI | ✗ CLI |
| **MCP + migrating other MCP keys** | **✓** +`mcp-keys` | ✗ shell only | ◐ Env MCP | ✓ gateway | ◐ proxy | ✓ MCP | ✓ native | ✓ `kow mcp` | ◐ `run` |
| **SSH agent & verified Git signing** | **✓** SSH + Git | ✗ | ✓ SSH + Git | ◐ SSH/DB | ◐ env | ✗ | ✗ | ✗ | ✗ |
| **Built-in service catalog & live `test`** | **✓** 76 + `test` | ✗ | ✗ | ◐ templates | ◐ templates | ✗ | ✗ | ◐ auth modes | ✗ |
| **Local-only / zero cloud** | **✓** Keychain | ✓ local | ✗ cloud | ◐ self-host | ✓ local | ✓ Keychain | ✓ local | ✓ local | ◐ backend |
| **OAuth2 auto-refresh & AWS SigV4** | **Later** | ◐ SigV4 | ◐ limited | ✓ OAuth | ✓ OAuth | ✗ | ✗ | ✓ +SigV4 | ◐ backend |
| **Database protocol proxy** | **Later** | ✗ | ✗ | ✓ DB tunnel | ✗ | ✗ | ✗ | ✗ | ✗ |
| **Connect existing vaults (BYO)** | **Later** | ✗ | ✗ own | ◐ sync | ✗ own | ◐ OS KC | ✗ own | ✓ multi | ✓ 7+ vaults |
| **Cross-platform & packaged install** | **◐** macOS only | ✓ Mac/Lin/WSL | ✓ packaged | ✓ Docker | ✓ Docker | ✓ 3 OS | ✓ Mac/Lin | ✓ Mac/Lin | ✓ `npx` |

</details>

- **Where credvalet stands out:** One set of approvals, rules and logs for all your agents, in one native, zero-cloud macOS package (menu bar app, `⌃⌥⌘K` Quick Search, Touch ID approvals, HTTPS proxy, MCP, SSH/Git signing), plus agent-specific rails: chat Paste Guard, `credvalet mcp-keys` migration, echo-triggered grant revocation, `off-limits` sealed records, and 76 built-in services with live `credvalet test` probes.
- **Where others are ahead today:** Package managers and containers (`brew`, `npx`, Docker; credvalet has a signed installer of its own and no Homebrew cask yet), OAuth2 auto-refresh and AWS SigV4 (`Infisical`, `OneCLI`, `kow`), database protocol proxies (`Infisical`), Linux/container support, and plugging into existing 1Password/Bitwarden vaults (`Varlock`, `kow`).

## The app

CredValet lives in your macOS menu bar with System, Light, and Dark modes, a `⌃⌥⌘K` Quick Search palette (`⏎` copies secret for 30s, `⇧⏎` copies `credvalet://` ref, `⌘⏎` opens record), one-click **Revoke All**, and Touch ID confirmation for every vault change.

<p>
  <img src="docs/images/records.webp" width="760" alt="The CredValet Records window: keys for Claude, OpenAI, xAI, Cloudflare, Hetzner, ElevenLabs, fal and Shopify under their projects, and the details of infra/cloudflare.">
</p>
<p>
  <img src="docs/images/approval-request.webp" width="375" alt="The approval panel: claude-code wants to send a POST request to api.elevenlabs.io with the record media/elevenlabs.">
  &nbsp;
  <img src="docs/images/approval-command.webp" width="375" alt="The approval panel: claude-code wants to run wrangler deploy with the Cloudflare token in its environment.">
</p>

<details>
<summary>More screenshots (Approvals, Activity, Rules, Rule prompt &amp; Blind secret entry)</summary>

<p>
  <img src="docs/images/approvals.webp" width="760" alt="The CredValet Approvals page with five approvals in effect, four for claude-code and one for codex.">
</p>
<p>
  <img src="docs/images/activity.webp" width="760" alt="The CredValet Activity page: a hash-chained log of allowed, approved and denied uses of the keys by claude-code and codex.">
</p>
<p>
  <img src="docs/images/rules.webp" width="760" alt="The CredValet Rules page with global deny, ask and limit rules across hosts.">
</p>
<p>
  <img src="docs/images/approval-rule.webp" width="375" alt="The approval panel: a rule on shop/shopify asks about every POST request, offering only Deny and Allow once.">
  &nbsp;
  <img src="docs/images/secret-prompt.webp" width="375" alt="CredValet's own blind secret prompt for media/fal, opened because claude-code asked to save a key.">
</p>

</details>

## Install

Needs macOS 14 or later, on Apple silicon or Intel.

**The app** *(recommended)*: the menu bar app, approvals with Touch ID, and the `credvalet` command.

```sh
curl -fsSL https://raw.githubusercontent.com/Karanlabs-Inc/credvalet/main/install.sh | bash -s -- --app
```

**Command line only**: no app and no window. macOS starts the daemon at every login, so nothing has to stay open. A request that needs you comes up as a system dialog, and a yes is confirmed with Touch ID or your password.

```sh
curl -fsSL https://raw.githubusercontent.com/Karanlabs-Inc/credvalet/main/install.sh | bash
```

Use one or the other: one vault has one daemon. Both lines take the latest [release](https://github.com/Karanlabs-Inc/credvalet/releases), compare it with the release's checksums, and install only programs signed with this project's Developer ID. Writing in `/usr/local/bin` asks for your password; `--prefix ~/.local` does without. `--uninstall` takes out what was installed and leaves your vault and its key. `--help` lists the rest, and [SECURITY.md](SECURITY.md#known-limits) says what the installer does and does not check.

With the command line setup, `credvalet service status` shows how the daemon stands and `credvalet service remove` takes it out again.

### Updating

CredValet says when there is a newer release, and installs it when you tell it to.

- **The app** shows a band at the top of its windows and a dot on its menu bar item. **Update Now** downloads the release, checks it, puts it in the place of the app and restarts. Settings → Software Update has the same button, and **Check Now**.
- **Command line**: `credvalet update` replaces `credvalet` and `credvaletd` where they are and starts the background daemon again. A command you type at a terminal says in one line when there is a newer release, and the background daemon says it once in a dialog. `credvalet update --check` only looks.

An update is installed only if it is signed with this project's Developer ID and newer than what you have. Your vault and its key are not touched. A copy you built from source does not replace itself: update it with `git pull` and `./install.sh --build`.

To know about a release, CredValet asks GitHub once a day for the number of the latest one. The request names the program and its version, and nothing about you or your vault. The switch is in Settings, or `credvalet update --auto-check off`. Nothing an agent runs is changed by any of this: the line is only said to a person at a terminal. [SECURITY.md](SECURITY.md#known-limits) has the details.

Versions 0.1.0 and 0.2.0 do not look for releases. Update those once with the install line above.

<details>
<summary>Build from source</summary>

The same script builds what it installs, which needs **Xcode 27 (Swift 6.4)**:

```sh
git clone https://github.com/Karanlabs-Inc/credvalet.git && cd credvalet
./install.sh --build --app   # the app
./install.sh --build         # or: command line only
```

A build of your own is signed for your Mac only, and anew each time: after a rebuild macOS asks once for your login password, for the vault's key. See [SECURITY.md](SECURITY.md#known-limits).

</details>

For development, `swift build -c release` leaves `credvalet` and `credvaletd` in `.build/release`, without the hardened runtime. Run `credvaletd` in a terminal and it asks there. `scripts/bundle-app.sh` and `scripts/build-cli.sh` make the app and the two programs in `build/` and install nothing.

<details>
<summary>Try it in a throwaway vault (never touches your Keychain)</summary>

In terminal 1:

```sh
export CREDVALET_HOME="$(mktemp -d /tmp/credvalet-try-XXXXXX)"
.build/release/credvaletd --insecure-file-key
```

In terminal 2 (with the same `CREDVALET_HOME`):

```sh
.build/release/credvalet add demo/httpbin --host https://httpbin.org --auth bearer
.build/release/credvalet http GET https://httpbin.org/bearer
.build/release/credvalet http demo/httpbin GET https://example.com/   # refused: wrong host
```

To try the menu bar app the same way (stop `credvaletd` first):

```sh
build/CredValet.app/Contents/MacOS/CredValet --insecure-file-key --no-presence
```

`--no-presence` only works alongside `--insecure-file-key`; a Keychain-backed vault never lets presence checks be disabled.

</details>

## Connect your agents

One command connects **Claude Code**, **Codex**, and **Gemini CLI** (preview first with `--print`, undo with `--remove`). For **OpenCode** it writes the agent rules and prints the command that adds the MCP server:

```sh
credvalet setup --print    # preview changes without touching files
credvalet setup            # register MCP server, agent rules, and Paste Guard hook
credvalet mcp-keys --print # find plaintext keys in your other MCP server configs
credvalet mcp-keys         # move them into the vault and launch those servers via credvalet run
```

- **MCP server:** Lets agents find records, check rules, make requests, run commands, or ask you to store a key, without ever returning a secret.
- **Agent rules:** Adds a short block to `CLAUDE.md` / `AGENTS.md` / `GEMINI.md` instructing the agent to use credvalet instead of reading keys.
- **Paste Guard:** Blocks a chat message before it reaches the model if you accidentally paste a key (bypass with `credvalet-allow`). Not available in OpenCode. Every edited file is backed up first.

Full walkthrough: [Coding Agents, MCP Server & Paste Guard](https://karanlabs.com/credvalet/docs/agents-and-mcp/).

## Everyday workflows

```sh
# Add keys (76 services auto-fill allowed hosts & auth recipes) or import a .env file
credvalet add myapp/stripe                        # known service: name is enough
credvalet add myapp/resend --clipboard            # agent-safe: reads & clears clipboard
credvalet import .env.local                       # writes secret-free .credvalet.env

# Run commands, call APIs, SSH into servers, and sign Git commits
credvalet run -- npm run dev                      # uses .credvalet.env behind the HTTPS proxy
credvalet http GET https://api.anthropic.com/v1/models
credvalet ssh hetzner/web1 -- uptime
credvalet git-signing keys/signing

# Control approvals, rules, key health, and tamper-evident audit logs
credvalet edit myapp/stripe/prod --level strict   # open | standard | strict | off-limits
credvalet edit myapp/stripe --rule "deny DELETE" --rule "allow GET /v1/**"
credvalet session start myapp/anthropic myapp/stripe --for 2h
credvalet review && credvalet test myapp/github
credvalet audit verify
```

> Proxy mode works with tools that honor standard proxy/CA env vars: `curl`, `git`, Node, Python, Deno, and Go programs whose own `go.mod` asks for Go 1.27 or later, such as a current `gh`. Other Go programs and macOS system Ruby do not accept the proxy's certificate, so use `credvalet http` for them, or `--mode environment` after `credvalet edit REF --allow-env true`. [SECURITY.md](SECURITY.md#known-limits) says how to tell.

<details>
<summary>All CLI commands</summary>

| Command | What it does |
| --- | --- |
| `credvalet status` | Check if the daemon is running and how it identifies you |
| `credvalet find`, `credvalet show` | Search and inspect records without secret values |
| `credvalet services` | List the 76 built-in service definitions |
| `credvalet review` | Find expired, expiring (<30d), or unused (>90d) keys |
| `credvalet test` | Send a read-only probe to verify a key still works |
| `credvalet add`, `set` (`rotate`), `edit`, `rm` | Modify vault records (always requires Touch ID / presence) |
| `credvalet import` | Import secrets from `.env` and write a committable `.credvalet.env` |
| `credvalet http` | Send an authenticated HTTP request through the daemon |
| `credvalet run` | Run a command behind the local proxy (or `--mode environment`) |
| `credvalet ssh`, `credvalet git-signing` | Authenticate SSH sessions and sign Git commits via the vault's SSH agent |
| `credvalet check` | Dry-run whether a request would be allowed, asked, or denied |
| `credvalet session`, `credvalet grants` | Start multi-record sessions, inspect active grants, or revoke all |
| `credvalet rules` | Manage global `deny`, `ask`, and `limit` rules across all records |
| `credvalet audit` | Inspect usage history and verify the hash chain (`audit verify`) |
| `credvalet setup` | Connect Claude Code, Codex, and Gemini CLI, and write the agent rules for OpenCode |
| `credvalet mcp-keys` | Move plaintext API keys from other MCP server configs into the vault |
| `credvalet mcp` | Run the MCP stdio server (registered automatically by `setup`) |
| `credvalet service` | Without the app: start the daemon at login (`install`), show how it stands (`status`), take it out (`remove`) |
| `credvalet update` | Install the latest release over this copy (`--check` only looks) |

Every command supports `--help`, and most support `--json`.

</details>

## Where credvalet stops

- **Protects against agents, not root/malware:** Assumes a coding agent running as your user that may be misled, not a compromised OS.
- **Environment mode hides; proxy mode withholds:** A program given a secret via `--mode environment` (or a wrapped MCP server) can read its own env and makes its requests itself, so the record's hosts and rules do not bind it. A key with hosts and an auth recipe is therefore not handed to programs unless you allow it per record (`--allow-env`); use proxy mode / `credvalet http` whenever possible.
- **An approved call can still do harm:** Use narrowly scoped keys and `deny` / `limit` rules for destructive or billable endpoints.
- **Clipboard is shared for 30s:** Copy a secret only when typing it yourself; copy the `credvalet://` reference (`⇧⏎`) for agents.
- **Self-built binaries are weaker than the release:** A build of your own is signed for your Mac only, and anew each time, so the Keychain's code-signing protection is weaker than what [SECURITY.md](SECURITY.md) describes for release builds.

## Documentation

- **Illustrated guides (website):** [Docs Hub](https://karanlabs.com/credvalet/docs/) · [Changelog](https://karanlabs.com/credvalet/changelog/) · [Getting Started](https://karanlabs.com/credvalet/docs/getting-started/) · [macOS App](https://karanlabs.com/credvalet/docs/macos-app/) · [Records & 76 Services](https://karanlabs.com/credvalet/docs/records-and-services/) · [Agents & MCP](https://karanlabs.com/credvalet/docs/agents-and-mcp/) · [Running & `.env`](https://karanlabs.com/credvalet/docs/running-and-dotenv/) · [SSH & Git](https://karanlabs.com/credvalet/docs/ssh-and-git/) · [Security & Rules](https://karanlabs.com/credvalet/docs/security-and-rules/) · [CLI Reference](https://karanlabs.com/credvalet/docs/cli-reference/) · [FAQ](https://karanlabs.com/credvalet/docs/faq/)
- **In this repository:** [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/ROADMAP.md](docs/ROADMAP.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

## License

GPL-3.0. See [LICENSE](LICENSE).
