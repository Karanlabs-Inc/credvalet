# kasa

A vault for the keys you hand to AI coding agents.

Keep your API keys, tokens, SSH keys and server details in one place. Tell
an agent *"use the Stripe key of myapp"* and it can. What it cannot do is
read the key.

*Kasa* is Turkish for a safe.

> **Status: early.** Version 0.1, macOS only, built from source. Nobody
> outside the project has reviewed it. The parts that lean on the Mac
> itself (the keychain, Touch ID, a signed build) were written against
> Apple's documentation and tested with stand-ins, not yet on the real
> thing. Read the [known limits](SECURITY.md#known-limits) before you trust
> it with a key you could not rotate.
>
> `kasa` is a working name. Another project's command has the same name,
> so it may change before a first release.

## Why

Working with coding agents means handing out credentials all day.

- Every new conversation starts with pasting a key, a server address or a
  password.
- The same key sits in the `.env` of five projects, and you still have to
  go and find it for the sixth.
- A key pasted into a chat is in the transcript, on the provider's
  servers, and in whatever the agent writes to disk next.

kasa keeps the credentials and does the work that needs them. The agent
asks for the work, not for the key.

<img src="docs/images/approval-panel.png" width="540" alt="Kasa asks: claude-code wants to run npm run deploy with the record myapp/stripe. The buttons are Deny, Allow once and Allow for 4 hours.">

## How a key is used without being read

Nothing kasa offers to a program returns the value of a stored secret.
There is no `kasa reveal`. What there is instead:

| You want to | Use | Where the secret is while it happens |
| --- | --- | --- |
| Call an API | `kasa http` | In kasa. It makes the request and returns the answer, with any echo of the key removed. |
| Run a program that calls an API | `kasa run` | In kasa. The program gets a placeholder, and a local proxy swaps it for the key on requests to the key's own service. |
| Log in to a server | `kasa ssh` | In kasa. Its SSH agent signs the login. |
| Sign commits | `kasa git-signing` | In kasa, the same way. |
| Run a program that needs the value itself | `kasa run --mode environment` | In that program's environment, masked in its output. |

In the first four the agent has nothing to extract. The last one is
weaker, and kasa says so when it asks you: the value is hidden from a
transcript, not withheld from a program that goes looking for it. Mark a
key `--no-env` and it can never be used that way.

Every use is checked against the record: which hosts its secret may be sent
to, whether a person has to approve, and any rules you set. All of it is
written to an audit log.

## Install

You need a Mac with Xcode 27 (Swift 6.4). That is what kasa is built and
tested with, on macOS 27: on the Mac it is written on, and on GitHub's
Xcode 27 image for every change. Nothing older has been tried. Xcode 26
may work. Versions before that will not build it as it is: the packages
pinned in `Package.resolved` need Swift 6.2. The programs are built for
macOS 14 and later, but have not been run on anything before macOS 27.

There is no signed release yet, so you build it yourself. See
[what that means](SECURITY.md#known-limits) for the master key.

```sh
git clone https://github.com/yusufkaran/kasa.git && cd kasa
```

### The app

```sh
scripts/bundle-app.sh
open build/Kasa.app
```

This builds `build/Kasa.app` and installs nothing anywhere else. The app
lives in the menu bar and holds the vault for as long as it runs. The
`kasa` command is inside it. To use it from a terminal, link it into a
folder on your `PATH`. The app's Settings page shows the same line:

```sh
sudo mkdir -p /usr/local/bin
sudo ln -sf "$PWD/build/Kasa.app/Contents/Helpers/kasa" /usr/local/bin/kasa
```

The script signs the app for this Mac only. macOS sees every rebuild as a
different program, so the keychain asks for your login password again
after each one.

### The command line only

```sh
swift build -c release
```

This builds `kasa`, the command you and your agents use, and `kasad`, the
service that holds the vault, in `.build/release`. Run `kasad` in a
terminal and it asks for your approval there. Use the app or `kasad`, not
both: one vault is served by one of them at a time.

## Try it

This walk-through uses a throwaway vault and a made-up key, so nothing
touches your keychain. It needs the programs that `swift build -c release`
makes. Start the service in one terminal:

```sh
export KASA_HOME="$(mktemp -d /tmp/kasa-try-XXXXXX)"
.build/release/kasad --insecure-file-key
```

In a second terminal, with the same `KASA_HOME`, add a key. `kasa` here is
`.build/release/kasa`, or the link you made. You are asked to type the
value, and it does not appear on the screen. Type anything. Then say yes
in the first terminal, which asks whether the record may be added:

```console
$ kasa add demo/httpbin --host https://httpbin.org --auth bearer
Value for demo/httpbin (hidden):
Added kasa://demo/httpbin
ref        kasa://demo/httpbin
kind       api-key
level      standard
hosts      httpbin.org
auth       header Authorization: Bearer {secret}
field key  (secret)
use with   http, proxy, run
```

Now use it. kasa finds the record from the URL, asks you in the first
terminal, attaches the key and makes the request:

```console
$ kasa http GET https://httpbin.org/bearer
{
  "authenticated": true,
  "token": "[redacted by kasa]"
}
```

The service echoed the key back, and kasa removed it from the answer. The
same key, given to a program:

```console
$ kasa run -e TOKEN=kasa://demo/httpbin -- sh -c 'echo "I hold: $TOKEN"; curl -s -H "Authorization: Bearer $TOKEN" https://httpbin.org/bearer'
I hold: kasa-placeholder-qX7fHRZPf69knmGV3mmerBx_
{
  "authenticated": true,
  "token": "[redacted by kasa]"
}
```

The program never had the key. Asked to send it anywhere else, kasa
refuses without asking you:

```console
$ kasa http demo/httpbin GET https://example.com/
kasa: demo/httpbin may only be sent to httpbin.org, not to https://example.com
```

`--insecure-file-key` keeps the master key in a plain file. It is for
trying things out. Without it the master key lives in your keychain.

To try the app the same way, build it with `scripts/bundle-app.sh`, stop
`kasad`, and start the app from a terminal with the same `KASA_HOME`. A
yellow banner says for as long as it runs that this is not how to keep
real secrets:

```sh
build/Kasa.app/Contents/MacOS/Kasa --insecure-file-key --no-presence
```

`--no-presence` leaves out Touch ID. It only works together with
`--insecure-file-key`: for a vault whose key is in the keychain, the
checks cannot be switched off.

## Connect your agents

```sh
kasa setup --print    # show what would change, and change nothing
kasa setup            # do it
```

For each agent it finds (Claude Code, Codex, Gemini CLI, OpenCode), setup
does up to three things:

| Part | What it does |
| --- | --- |
| `mcp` | Registers kasa's MCP server, with the agent's own command. The agent gets tools to find a credential, to make a request or run a command with one, and to save a new one. None of them returns a secret. |
| `rules` | Adds a short passage to the file the agent reads at the start of a session (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`): use kasa, never read or ask for a secret. |
| `paste-guard` | Adds a hook that stops a message with a secret in it before it reaches the model. |

This is what `--print` shows for one agent, with the rules and the hook
cut short here:

```console
$ kasa setup --print
Agents will run: /usr/local/bin/kasa

Claude Code
  MCP server   would run: claude mcp add --scope user kasa -- /usr/local/bin/kasa mcp
  rules        would be written to ~/.claude/CLAUDE.md
                 + <!-- kasa:start: written by `kasa setup`, which replaces it when run again -->
                 + ## Credentials: use kasa
                 …
  paste guard  would be added to ~/.claude/settings.json
                 + {
                 +   "hooks": {
                 +     "UserPromptSubmit": [
                 …

Nothing was changed. Run it without --print to do this.
```

A file kasa changes is copied first, into `backups` in the vault folder,
and changed in one place only. A file kasa cannot read with certainty is
left alone, and you are shown what to add by hand. Registering the MCP
server is the one step kasa leaves to the agent's own command, and that
command writes the agent's files its own way: Gemini CLI, for one, writes
its whole settings file anew.

```sh
kasa setup claude codex          # only these
kasa setup --skip paste-guard    # leave a part out
kasa setup --remove              # take it all out again
```

Three things to know:

- **Codex** runs a new hook only once you have reviewed it: open Codex and
  type `/hooks`.
- **OpenCode** gets the rules. For the MCP server, setup shows the command
  to run and does not run it. There is no paste guard for it.
- **The paste guard catches a slip. It is not a wall.** It knows a set of
  key formats, you can overrule it by putting `kasa-allow` first or last
  in the message, and what you typed may already be in the agent's history
  files. If the hook itself fails, your message goes through.

When the guard stops a message, the agent shows you this:

```
kasa stopped this message: it has what looks like a secret in it.

  - GitHub token (ghp_…, 40 characters)

It was not sent to the model. To use the secret without the model seeing it:
  1. Copy it and run:  kasa add <app>/<name> --clipboard
  2. Send your message again with the name in place of the secret: kasa://<app>/<name>

Your agent may still keep what you typed in its history files. If the secret is real, think about replacing it.
Not a secret? Send the message again with kasa-allow as its first or last word.
```

## The app

The app is a key in the menu bar. It has no Dock icon and no window until
you ask for one.

**Search and copy.** Click the key, or press ⌃⌥K in any app, and type.
The records you used last are at the top. The shortcut can be changed in
Settings.

<img src="docs/images/quick-access.png" width="348" alt="The panel under the menu bar: a search field, a line that says one approval is in effect with a Revoke All button next to it, three records under Recently Used, and the others under All Records.">

| Do this | And Kasa |
| --- | --- |
| Click a record, or press ⏎ | Copies the value, after Touch ID. The clipboard is cleared after 30 seconds. |
| ⇧⏎, or the link button on a row | Copies the reference, `kasa://myapp/stripe`, to paste to an agent. |
| ⌘⏎, or the arrow button on a row | Opens the record in the main window. |

While an agent holds an approval, the panel says so, and **Revoke All**
ends every approval with one click.

**Approvals.** When a program needs your answer, a panel comes up in front
of whatever you are doing. It says who is asking, for which record, and
what they get. Its buttons come on after a moment, so a click or a key
press meant for another window is not taken as a yes. A yes is confirmed
with Touch ID or your password.

**The main window** has five pages: Records, Approvals, Activity, Rules
and Settings. Records is where you add, look at and change what is in the
vault.

<img src="docs/images/records.png" width="760" alt="The Records page: records listed under their projects, and the details of myapp/stripe with its hosts, its level and buttons to reveal, copy and replace the value.">

**Every change asks for you.** Adding or editing a record, replacing or
revealing a value, adding a rule: each is confirmed with Touch ID or your
password, in the app too. A click can be produced by a program. A
fingerprint cannot.

The pictures here are drawn from the app's views with made-up records, by
a [tool in the tests](CONTRIBUTING.md#looking-at-the-app).

## Everyday use

References are written `project/service`, or `project/service/environment`
when you have more than one. `kasa://myapp/stripe` and `myapp/stripe` mean
the same record.

### Add what you have

```sh
kasa add myapp/anthropic                # a known service: the name is enough
kasa add myapp/stripe/prod -E prod
kasa add myapp/internal --host api.internal.example.com --auth header:X-Api-Key
kasa add myapp/db --kind database --env-name DATABASE_URL
kasa services                           # the services kasa knows
```

For the services in `kasa services`, kasa fills in where the key may be
sent and how it is attached. For anything else you say so with `--host` and
`--auth`. A record without hosts can only be handed to programs.

An agent can store a key for you without seeing it:

```sh
kasa add myapp/resend --clipboard   # takes what you copied, then clears the clipboard
kasa add myapp/resend --ask         # kasa asks you to type it
```

### Bring in a `.env` file

```console
$ kasa import .env.local
Left in the file (not credentials): PORT
Wrote /Users/sam/Projects/shop/.kasa.env. Run commands with `kasa run -- <command>`.
The values are still in .env.local. Remove them from the file once the vault copy works for you.
added     kasa://shop/openai
added     kasa://shop/database-url
```

`.kasa.env` maps each variable to its record. It holds no secrets and can
be committed:

```sh
OPENAI_API_KEY=kasa://shop/openai
DATABASE_URL=kasa://shop/database-url
```

With it in place, `kasa run -- npm run dev` gives the program what it
needs. `kasa import --dry-run` shows what would happen first.

### Find things

```console
$ kasa find
REF              KIND     SERVICE    LEVEL     ENV NAME           USE WITH
demo/httpbin     api-key  -          standard  -                  http,proxy,run
hetzner/web1     server   hetzner    standard  -                  ssh
keys/hetzner     ssh-key  hetzner    standard  -                  ssh
myapp/anthropic  api-key  anthropic  standard  ANTHROPIC_API_KEY  http,proxy,run
myapp/internal   api-key  -          standard  -                  http,proxy,run
myapp/stripe     api-key  stripe     standard  STRIPE_SECRET_KEY  http,proxy,run

$ kasa show hetzner/web1
ref         kasa://hetzner/web1
kind        server
service     hetzner
level       standard
field host  203.0.113.7
field key   kasa://keys/hetzner
field user  root
use with    ssh
```

Addresses, user names and other plain fields are shown. Secret fields say
`(secret)`.

### Make requests

```sh
kasa http GET https://api.anthropic.com/v1/models
kasa http myapp/stripe POST https://api.stripe.com/v1/customers -d email=a@example.com
kasa http POST https://api.openai.com/v1/responses --json '{"model":"…","input":"hi"}'
```

Without a record name, the one whose hosts cover the URL is used.
Redirects are returned, not followed.

### Run programs

```sh
kasa run --with myapp/stripe -- npm run sync
kasa run -e DATABASE_URL=kasa://myapp/db -- psql
kasa run -- npm start                    # uses .kasa.env
```

When a record says which hosts its secret belongs to, the program gets a
placeholder and its requests go through kasa's proxy. This works with
programs that honour the usual proxy and certificate variables: curl, git,
Python, Node and Deno were tested. Go programs and the Ruby that ships
with macOS do not, and kasa tells you when a command failed without having
used the proxy. For those, use `kasa http`, or `--mode environment` if you
accept what that means.

### Servers and SSH

```sh
kasa add keys/hetzner --generate-ssh-key
kasa add hetzner/web1 --kind server --field host=203.0.113.7 \
    --field user=root --field key=kasa://keys/hetzner

kasa show keys/hetzner      # the public key, to put on the server
kasa ssh hetzner/web1
kasa ssh hetzner/web1 -- uptime
```

`kasa ssh` runs the system's `ssh` and points it at kasa's agent. The
private key was made inside the vault and has never been anywhere else.
An existing key can be added with `kasa add keys/old --kind ssh-key
--from-file ~/.ssh/id_ed25519`, as long as it has no passphrase.

To let plain `ssh`, `scp` and `rsync` use the vault's keys, point them at
the agent in `~/.ssh/config`. The socket path is in `kasa status`:

```
Host *
    IdentityAgent "~/Library/Application Support/kasa/ssh-agent.sock"
```

### Signed commits

```sh
kasa add keys/signing --generate-ssh-key
kasa git-signing keys/signing            # every repository
kasa git-signing keys/signing --local    # this repository only
kasa git-signing keys/signing --print    # show the git settings, change nothing
```

git then asks kasa for each signature. Add the public key to your GitHub
or GitLab account as a signing key to have commits shown as verified.

## Who decides

### Levels

Every record has a level. It says how often an agent has to ask.

| Level | An agent |
| --- | --- |
| `open` | uses it without asking |
| `standard` | asks, and you can say yes once or for a while (the default) |
| `strict` | asks every time |
| `off-limits` | cannot use it or see that it exists |

```sh
kasa edit myapp/stripe/prod --level strict
```

"For a while" is four hours unless you change it in Settings. It holds
for that record, for the agent that asked, and for the kind of use you
approved. Saying yes to requests does not say yes to handing the value to
a program.

### Sessions

For a long task, an agent can ask once for everything it will need:

```console
$ kasa session start myapp/anthropic myapp/stripe --for 2h
Session 94c301cff7: 2 records, ends in 1h 59m.
End it early with `kasa session end 94c301cff7`.
```

`kasa grants` lists what is approved right now, and `kasa grants revoke`
ends all of it.

### Rules

Rules decide by method and path. On a record they can open things up or
close them down. The first one that matches wins:

```sh
kasa edit myapp/stripe --rule "deny DELETE" \
                       --rule "ask POST /v1/charges" \
                       --rule "allow GET /v1/**"
```

Rules for all records can only take access away:

```sh
kasa rules add "deny DELETE" --host api.stripe.com
kasa rules add "limit * /** 120/min"
```

`allow` lets a request through without asking, `ask` has you approve each
one, `deny` refuses, and `limit` refuses beyond a rate. Rules see the
method, the host and the path. They do not see the query string or the
body.

An agent can find out what would happen without doing it:

```console
$ kasa check DELETE https://api.stripe.com/v1/customers/cus_1
deny  myapp/stripe  (blocked by rule: deny DELETE /** on api.stripe.com)
```

### What needs you

Adding, changing and deleting records, replacing a secret, and adding or
removing rules all need a person, whoever asks. An agent cannot quietly
point a key at another host.

With the master key in the keychain, "a person" means Touch ID or your
password, and not a click or a `y` alone: in the app's panel, in the app's
own windows, and for an answer typed into `kasad`'s terminal.

### The audit log

`kasa audit` lists who used what. Three of its lines:

```
TIME                 OUTCOME   OPERATION  BY                       RECORDS       WHAT
2026-12-17 12:42:53  approved  http       claude-code (pid 51156)  demo/httpbin  GET https://httpbin.org/bearer
2026-12-17 12:42:55  changed   addRule    claude-code (pid 51156)                deny DELETE /** on api.stripe.com
2026-12-17 12:42:55  denied    http       claude-code (pid 51156)  myapp/stripe  DELETE https://api.stripe.com/v1/customers/cus_1 — blocked by rule: deny DELETE /** on api.stripe.com
```

```console
$ kasa audit verify
Intact: 16 entries.
```

The log holds no secret values. Each entry is chained to the one before
it, so `kasa audit verify` notices an entry that was changed or removed.
A use that cannot be written to the log does not happen.
[SECURITY.md](SECURITY.md) says what the log does not notice.

## Commands

| Command | What it does |
| --- | --- |
| `kasa status` | Is the service running, and how does it see you |
| `kasa find`, `kasa show` | Search records and look at one, without secret values |
| `kasa services` | The services kasa knows how to authenticate to |
| `kasa add`, `kasa set`, `kasa edit`, `kasa rm` | Change the vault. Each needs a person. |
| `kasa import` | Move the secrets of a `.env` file into the vault |
| `kasa http` | Make a request with a record's credential |
| `kasa run` | Run a command with secrets from the vault |
| `kasa ssh`, `kasa git-signing` | Log in and sign with keys that stay in the vault |
| `kasa check` | Ask whether a use would be allowed |
| `kasa session`, `kasa grants` | Ask once for a long task. See and end approvals. |
| `kasa rules` | Block, limit or require approval across all records |
| `kasa audit` | Who used what, and has the log been altered |
| `kasa setup` | Connect your coding agents to kasa |
| `kasa mcp` | The MCP server an agent starts. `kasa setup` registers it. |

Every command has `--help`, and most have `--json`.

## What kasa does not do

It is worth knowing where it stops.

- **An approved use can be a bad use.** An agent that may call an API with
  your key can do whatever that key allows. Give kasa narrowly scoped keys,
  and use rules for anything that costs money or deletes things.
- **Environment mode hides, it does not withhold.** A program that gets a
  value in its environment can write it to a file.
- **A value you copy is on the clipboard.** For the 30 seconds before
  kasa clears it, any program running as you can read it, an agent
  included. Copy a value when you need to type it somewhere. To give it to
  an agent, copy the reference.
- **It protects against agents, not against malware.** kasa assumes an
  agent that runs as you and may be misled. It does not defend against
  root or a compromised system.
- **A build you make yourself is weaker than a signed release.** The
  protection of the master key rests on code signing, and a build signed
  for one Mac gives less of it than a release would.

[SECURITY.md](SECURITY.md) has the full list and the reasoning.

## Documentation

- [SECURITY.md](SECURITY.md): what kasa promises, who it defends against,
  known limits, and how to report a problem.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the pieces fit together.
- [docs/ROADMAP.md](docs/ROADMAP.md): what exists and what comes next.
- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing and sending changes.

## License

Apache-2.0. See [LICENSE](LICENSE).
