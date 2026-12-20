# credvalet

A vault for the keys you hand to AI coding agents.

Keep your API keys, tokens, SSH keys and server details in one place. Tell
an agent *"use the Stripe key of myapp"* and it can. What it cannot do is
read the key.

The name is for the valet key of a car: the one that starts the engine and
opens nothing else. An agent gets that kind of key.

**Full illustrated documentation:** [karanlabs.com/credvalet/docs](https://karanlabs.com/credvalet/docs/)
— [Getting Started](https://karanlabs.com/credvalet/docs/getting-started/) ·
[macOS App](https://karanlabs.com/credvalet/docs/macos-app/) ·
[Records & 76 Services](https://karanlabs.com/credvalet/docs/records-and-services/) ·
[Agents & MCP](https://karanlabs.com/credvalet/docs/agents-and-mcp/) ·
[Running & `.env`](https://karanlabs.com/credvalet/docs/running-and-dotenv/) ·
[SSH & Git](https://karanlabs.com/credvalet/docs/ssh-and-git/) ·
[Security & Rules](https://karanlabs.com/credvalet/docs/security-and-rules/) ·
[CLI Reference](https://karanlabs.com/credvalet/docs/cli-reference/) ·
[FAQ](https://karanlabs.com/credvalet/docs/faq/)

> **Status: early.** Version 0.1, macOS only, built from source. Nobody
> outside the project has reviewed it. The parts that lean on the Mac
> itself (the keychain, Touch ID, a signed build) are tested with
> stand-ins. Touch ID and the keychain have also been tried by hand on one
> Mac; a signed release has not. Read the
> [known limits](SECURITY.md#known-limits) before you trust it with a key
> you could not rotate.

## Why

Working with coding agents means handing out credentials all day.

- Every new conversation starts with pasting a key, a server address or a
  password.
- The same key sits in the `.env` of five projects, and you still have to
  go and find it for the sixth.
- A key pasted into a chat is in the transcript, on the provider's
  servers, and in whatever the agent writes to disk next.

credvalet keeps the credentials and does the work that needs them. The agent
asks for the work, not for the key.

<img src="docs/images/approval-panel.png" width="540" alt="CredValet asks: claude-code wants to run npm run deploy with the record myapp/stripe. The buttons are Deny, Allow once and Allow for 4 hours.">

## How a key is used without being read

Nothing credvalet offers to a program returns the value of a stored secret.
There is no `credvalet reveal`. What there is instead:

| You want to | Use | Where the secret is while it happens |
| --- | --- | --- |
| Call an API | `credvalet http` | In credvalet. It makes the request and returns the answer, with any echo of the key removed. |
| Run a program that calls an API | `credvalet run` | In credvalet. The program gets a placeholder, and a local proxy swaps it for the key on requests to the key's own service. |
| Log in to a server | `credvalet ssh` | In credvalet. Its SSH agent signs the login. |
| Sign commits | `credvalet git-signing` | In credvalet, the same way. |
| Run a program that needs the value itself | `credvalet run --mode environment` | In that program's environment, masked in its output. |

In the first four the agent has nothing to extract. The last one is
weaker, and credvalet says so when it asks you: the value is hidden from a
transcript, not withheld from a program that goes looking for it. Mark a
key `--no-env` and it can never be used that way.

Every use is checked against the record: which hosts its secret may be sent
to, whether a person has to approve, and any rules you set. All of it is
written to an audit log.

## Install

You need a Mac with Xcode 27 (Swift 6.4). That is what credvalet is built and
tested with, on macOS 27: on the Mac it is written on, and on GitHub's
Xcode 27 image for every change. Nothing older has been tried. Xcode 26
may work. Versions before that will not build it as it is: the packages
pinned in `Package.resolved` need Swift 6.2. The programs are built for
macOS 14 and later, but have not been run on anything before macOS 27.

There is no signed release yet, so you build it yourself. See
[what that means](SECURITY.md#known-limits) for the master key.

```sh
git clone https://github.com/yusufkaran/credvalet.git && cd credvalet
```

### The app

```sh
scripts/bundle-app.sh
open build/CredValet.app
```

This builds `build/CredValet.app` and installs nothing anywhere else. The app
lives in the menu bar and holds the vault for as long as it runs. The
`credvalet` command is inside it. To use it from a terminal, link it into a
folder on your `PATH`. The app's Settings page shows the same line:

```sh
sudo mkdir -p /usr/local/bin
sudo ln -sf "$PWD/build/CredValet.app/Contents/Helpers/credvalet" /usr/local/bin/credvalet
```

The script signs the app for this Mac only. macOS sees every rebuild as a
different program, so the keychain asks for your login password again
after each one. The app says why before the dialog comes up. If macOS
asks at a start when you have not just rebuilt the app, do not enter
your password: see [the machine](SECURITY.md#known-limits).

### The command line only

```sh
swift build -c release
```

This builds `credvalet`, the command you and your agents use, and `credvaletd`, the
service that holds the vault, in `.build/release`. Run `credvaletd` in a
terminal and it asks for your approval there. Use the app or `credvaletd`, not
both: one vault is served by one of them at a time.

## Try it

This walk-through uses a throwaway vault and a made-up key, so nothing
touches your keychain. It needs the programs that `swift build -c release`
makes. Start the service in one terminal:

```sh
export CREDVALET_HOME="$(mktemp -d /tmp/credvalet-try-XXXXXX)"
.build/release/credvaletd --insecure-file-key
```

In a second terminal, with the same `CREDVALET_HOME`, add a key. `credvalet` here is
`.build/release/credvalet`, or the link you made. You are asked to type or
paste the value, and it does not appear on the screen. Type anything and
press Enter. Then say yes in the first terminal, which asks whether the
record may be added. Since you could not see what you typed, you are told
how long the stored value is, and for one as short as this that it could
be guessed:

```console
$ credvalet add demo/httpbin --host https://httpbin.org --auth bearer
Value for demo/httpbin (hidden, paste or type, then Enter):
Stored a value of 8 characters.
This value is short enough to be guessed. A service that sends back what it is sent lets an agent test guesses, many in one request. A long random key does not have this problem.
Added credvalet://demo/httpbin
ref        credvalet://demo/httpbin
kind       api-key
level      standard
hosts      httpbin.org
auth       header Authorization: Bearer {secret}
field key  (secret)
use with   http, proxy, run
```

Now use it. credvalet finds the record from the URL, asks you in the first
terminal, attaches the key and makes the request:

```console
$ credvalet http GET https://httpbin.org/bearer
{
  "authenticated": true,
  "token": "[redacted by credvalet]"
}
```

The service echoed the key back, and credvalet removed it from the answer. It
also wrote that down, as `credvalet audit show` will tell you, and if you
had answered "for a while" that approval would have ended here: a service
that echoes can be used to test guesses of a key, so the next request asks
you again and says why. The same key, given to a program:

```console
$ credvalet run -e TOKEN=credvalet://demo/httpbin -- sh -c 'echo "I hold: $TOKEN"; curl -s -H "Authorization: Bearer $TOKEN" https://httpbin.org/bearer'
I hold: credvalet-placeholder-qX7fHRZPf69knmGV3mmerBx_
{
  "authenticated": true,
  "token": "[redacted by credvalet]"
}
```

The program never had the key. Asked to send it anywhere else, credvalet
refuses without asking you:

```console
$ credvalet http demo/httpbin GET https://example.com/
credvalet: demo/httpbin may only be sent to httpbin.org, not to https://example.com
```

`--insecure-file-key` keeps the master key in a plain file. It is for
trying things out. Without it the master key lives in your keychain.

To try the app the same way, build it with `scripts/bundle-app.sh`, stop
`credvaletd`, and start the app from a terminal with the same `CREDVALET_HOME`. A
yellow banner says for as long as it runs that this is not how to keep
real secrets:

```sh
build/CredValet.app/Contents/MacOS/CredValet --insecure-file-key --no-presence
```

`--no-presence` leaves out Touch ID. It only works together with
`--insecure-file-key`: for a vault whose key is in the keychain, the
checks cannot be switched off.

## Connect your agents

```sh
credvalet setup --print    # show what would change, and change nothing
credvalet setup            # do it
```

For each agent it finds (Claude Code, Codex, Gemini CLI, OpenCode), setup
does up to three things:

| Part | What it does |
| --- | --- |
| `mcp` | Registers credvalet's MCP server, with the agent's own command. The agent gets tools to find a credential, to make a request or run a command with one, and to save a new one. None of them returns a secret. |
| `rules` | Adds a short passage to the file the agent reads at the start of a session (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`): use credvalet, never read or ask for a secret. |
| `paste-guard` | Adds a hook that stops a message with a secret in it before it reaches the model. |

This is what `--print` shows for one agent, with the rules and the hook
cut short here:

```console
$ credvalet setup --print
Agents will run: /usr/local/bin/credvalet

Claude Code
  MCP server   would run: claude mcp add --scope user credvalet -- /usr/local/bin/credvalet mcp
  rules        would be written to ~/.claude/CLAUDE.md
                 + <!-- credvalet:start: written by `credvalet setup`, which replaces it when run again -->
                 + ## Credentials: use credvalet
                 …
  paste guard  would be added to ~/.claude/settings.json
                 + {
                 +   "hooks": {
                 +     "UserPromptSubmit": [
                 …

Nothing was changed. Run it without --print to do this.
```

Only what changes is shown. What is in your files already is not repeated:
where a change touches part of a line, `…` stands for the rest of that line.

A file credvalet changes is copied first, into `backups` in the vault folder,
and changed in one place only. A file credvalet cannot read with certainty is
left alone, and you are shown what to add by hand. Registering the MCP
server is the one step credvalet leaves to the agent's own command, and that
command writes the agent's files its own way: Gemini CLI, for one, writes
its whole settings file anew.

```sh
credvalet setup claude codex          # only these
credvalet setup --skip paste-guard    # leave a part out
credvalet setup --remove              # take it all out again
```

Three things to know:

- **Codex** runs a new hook only once you have reviewed it: open Codex and
  type `/hooks`.
- **OpenCode** gets the rules. For the MCP server, setup shows the command
  to run and does not run it. There is no paste guard for it.
- **The paste guard catches a slip. It is not a wall.** It knows a set of
  key formats, you can overrule it by putting `credvalet-allow` first or last
  in the message, and what you typed may already be in the agent's history
  files. If the hook itself fails, your message goes through.

When the guard stops a message, the agent shows you this:

```
credvalet stopped this message: it has what looks like a secret in it.

  - GitHub token (ghp_…, 40 characters)

It was not sent to the model. To use the secret without the model seeing it:
  1. Copy it and run:  credvalet add <app>/<name> --clipboard
  2. Send your message again with the name in place of the secret: credvalet://<app>/<name>

Your agent may still keep what you typed in its history files. If the secret is real, think about replacing it.
Not a secret? Send the message again with credvalet-allow as its first or last word.
```

### The keys of your other MCP servers

An agent lists its MCP servers in a settings file, and a server that needs
a key usually has it right there, in plain text, where every agent and
every program you run can read it. `credvalet mcp-keys` finds those keys,
stores each as a record, and changes the server so that the agent starts
it through `credvalet run`:

```console
$ credvalet mcp-keys --print
Claude Code
  scrape  (~/.claude.json, every project)
      FIRECRAWL_API_KEY → credvalet://mcp/scrape
  issues  (~/.claude.json, every project)
      the header Authorization: cannot be moved, stays where it is

Gemini CLI
  search  (~/.gemini/settings.json)
      TAVILY_API_KEY → credvalet://mcp/search

Claude Code: scrape  would run:
    claude mcp remove --scope user scrape
    claude mcp add-json --scope user scrape '{"type":"stdio","command":"/usr/local/bin/credvalet","args":["run","--no-manifest","--mode","environment","-e","FIRECRAWL_API_KEY=credvalet://mcp/scrape","--","npx","-y","scrape-mcp"]}'
Gemini CLI: search  would be changed in ~/.gemini/settings.json:
    -       "command": "npx",
    -       "args": ["-y", "search-mcp"],
    -       "env": {
    -         "TAVILY_API_KEY": "…"
    -       }
    +       "command": "/usr/local/bin/credvalet",
    …

Nothing was changed. Run it without --print to do this.
```

```sh
credvalet mcp-keys             # move every key that can be moved
credvalet mcp-keys claude      # only this agent's servers
```

It looks at the servers of Claude Code, Codex and Gemini CLI: those of
every project, and those of the directory it is run in. You approve the
new records once, as a batch, and a server is only changed after its keys
are in the vault. A key is never printed: where a value would show, there
is `…`.

Five things to know:

- **The server still gets its key.** It is handed over in the server's
  environment, as before. What changes is that the key is no longer in a
  file, and that each start is asked about and written to the log. You are
  asked once for each session of the agent.
- **A key in a header or in a server's arguments stays where it is.** A
  remote server that takes its key in a header has no program for
  credvalet to start, and such a key is pointed out and left alone. A
  server of Claude Code that has such a key next to one that could be
  moved is left alone altogether: its list is changed through Claude's
  own command, and no key may be on a command line. A server with a
  variable that is already written as a `credvalet://` reference is left
  alone too, and the reference is shown: started through `credvalet run`
  it would become a binding, to a record the file chose.
- **A file that came with a project only adds.** `.mcp.json`, a
  project's `.gemini/settings.json` and a project's `.codex/config.toml`
  may have been written by somebody else. A key from there becomes a
  new record and never replaces one that exists, with `--overwrite` or
  without. Your own servers are named first, so a server of the project
  that is called what one of yours is called gets the longer name,
  `mcp/search-claude`, and yours the plain one. The listing and the
  record's notes say which file the value is from. A project's file
  that is a link to somewhere outside the project is not read and not
  written: you are told where it leads.
- **Codex gets instructions.** credvalet does not write Codex's TOML file:
  it stores the key and shows the lines to change.
- **The old key may still be around.** Claude Code keeps copies of its
  file, `credvalet setup` copied each file before it changed it, and a
  project's `.mcp.json` has a history in its repository. The command
  names the copies of its own that still hold a key it moved, and deletes
  none. Replace a key that others could have read.

## The app

The app is a key in the menu bar. It has no Dock icon and no window until
you ask for one. Its appearance follows your Mac by default, or can be
switched live between System, Light and Dark in Settings.

**Search and copy.** Click the key, or press ⌃⌥⌘K in any app, and type.
The records you used last are at the top. The shortcut can be changed in
Settings.

On a full menu bar macOS puts the key away: behind the notch, or behind
the arrow that shows hidden items. Nothing depends on seeing it. A request
for approval comes up in a panel of its own, the shortcut works, and
opening CredValet again from Spotlight or the Finder brings up its window.

<img src="docs/images/quick-access.png" width="348" alt="The panel under the menu bar: a search field, a line that says one approval is in effect with a Revoke All button next to it, three records under Recently Used, and the others under All Records.">

| Do this | And CredValet |
| --- | --- |
| Click a record, or press ⏎ | Copies the value, after Touch ID. It stays on this Mac, and the clipboard is cleared after 30 seconds or when the app quits. |
| ⇧⏎, or the link button on a row | Copies the reference, `credvalet://myapp/stripe`, to paste to an agent. |
| ⌘⏎, or the arrow button on a row | Opens the record in the main window. |

While an agent holds an approval, the panel says so, and **Revoke All**
ends every approval with one click.

**Approvals.** When a program needs your answer, a panel comes up in front
of whatever you are doing. It says who is asking, for which record, and
what they get. Its buttons come on after a moment, so a click or a key
press meant for another window is not taken as a yes. A yes is confirmed
with Touch ID or your password. If the program that asked ends or is
interrupted before you answer, the panel goes away by itself.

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
when you have more than one. `credvalet://myapp/stripe` and `myapp/stripe` mean
the same record.

### Add what you have

```sh
credvalet add myapp/anthropic                # a known service: the name is enough
credvalet add myapp/stripe/prod -E prod
credvalet add myapp/internal --host api.internal.example.com --auth header:X-Api-Key
credvalet add myapp/db --kind database --env-name DATABASE_URL
credvalet services                           # the services credvalet knows
```

For the services in `credvalet services`, credvalet fills in where the key may be
sent and how it is attached. For anything else you say so with `--host` and
`--auth`. A record without hosts can only be handed to programs.

An agent can store a key for you without seeing it:

```sh
credvalet add myapp/resend --clipboard   # takes what you copied, then clears the clipboard
credvalet add myapp/resend --ask         # credvalet asks you to type it
```

### Bring in a `.env` file

```console
$ credvalet import .env.local
added     credvalet://shop/openai
added     credvalet://shop/database-url
Left in the file (not credentials): PORT
Wrote /Users/sam/Projects/shop/.credvalet.env. Run commands with `credvalet run -- <command>`.
The values are still in .env.local. Once the vault copy works for you, remove these from the file: OPENAI_API_KEY, DATABASE_URL
```

`.credvalet.env` maps each variable to its record. It holds no secrets and can
be committed:

```sh
OPENAI_API_KEY=credvalet://shop/openai
DATABASE_URL=credvalet://shop/database-url
```

With it in place, `credvalet run -- npm run dev` gives the program what it
needs. `credvalet import --dry-run` shows what would happen first.

Only variables whose value was stored get a line. A `.credvalet.env` that is
there already keeps every line and comment it has, and new lines go at
its end. A record that already exists is left as it is and its variable
is not added: the vault may hold another value than the file. credvalet says
which those are, and `--overwrite` replaces them. If one of the names
belongs to a record you closed to agents, nothing is imported: the prompt
tells you which name it is, and the command is told only that the import
was not approved.

### Find things

```console
$ credvalet find
REF              KIND     SERVICE    LEVEL     ENV NAME           USE WITH
demo/httpbin     api-key  -          standard  -                  http,proxy,run
hetzner/web1     server   hetzner    standard  -                  ssh
keys/hetzner     ssh-key  hetzner    standard  -                  ssh
myapp/anthropic  api-key  anthropic  standard  ANTHROPIC_API_KEY  http,proxy,run
myapp/internal   api-key  -          standard  -                  http,proxy,run
myapp/stripe     api-key  stripe     standard  STRIPE_SECRET_KEY  http,proxy,run

$ credvalet show hetzner/web1
ref         credvalet://hetzner/web1
kind        server
service     hetzner
level       standard
field host  203.0.113.7
field key   credvalet://keys/hetzner
field user  root
use with    ssh
```

Addresses, user names and other plain fields are shown. Secret fields say
`(secret)`.

### Keys that end, and keys nobody uses

A record can say when its secret ends, and credvalet notes by itself when
it was last used:

```sh
credvalet add myapp/github --expires 90d          # or a date: 2027-03-20
credvalet set myapp/github --expires 2027-06-01   # a new value, and its date
credvalet edit myapp/github --expires none        # no date
```

```console
$ credvalet review
REF              SERVICE  WHAT
myapp/stripe     stripe   expired 3 days ago (2026-12-17)
myapp/github     github   expires in 12 days (2027-01-01)
old/sendgrid     -        last used 4 months ago (2026-08-09)
```

`credvalet review` lists what has expired, what ends within 30 days, and
what was not used for 90. `find` marks the same records, `show` has both
dates, and the app shows them on the record. An agent that looks a record
up is told too, so it can say so before a deploy fails.

The date is a note for you. Nothing is refused because of it. Only the
service knows whether a key still works, and `credvalet test` asks it:

```console
$ credvalet test myapp/github
myapp/github  works: the service took the key
  asked   GET https://api.github.com/rate_limit → HTTP 200
  may do  repo, read:org
  ends    2027-01-01 (in 12 days)
```

It makes one request that reads something and changes nothing. credvalet
knows such a request for the services `credvalet services` marks. For
another, name one with `--url`. It is a use like any other: asked about if
the record's level says so, held to its rules, and written to the log.

### Make requests

```sh
credvalet http GET https://api.anthropic.com/v1/models
credvalet http myapp/stripe POST https://api.stripe.com/v1/customers -d email=a@example.com
credvalet http POST https://api.openai.com/v1/responses --json '{"model":"…","input":"hi"}'
```

Without a record name, the one whose hosts cover the URL is used.
Redirects are returned, not followed.

### Run programs

```sh
credvalet run --with myapp/stripe -- npm run sync
credvalet run -e DATABASE_URL=credvalet://myapp/db -- psql
credvalet run -- npm start                    # uses .credvalet.env
```

`.credvalet.env` is looked for in the current folder and the ones above it, up
to your home directory. It is used only if the file is yours and nobody
else can write to it or to its folder, and credvalet says so when it uses one
from a folder further up or passes one over. A line of plain text in it
may not set a variable that makes programs load code, such as `PATH` or
`NODE_OPTIONS`: credvalet then runs nothing and names the line.

When a record says which hosts its secret belongs to, the program gets a
placeholder and its requests go through credvalet's proxy. This works with
programs that honour the usual proxy and certificate variables: curl, git,
Python, Node and Deno were tested. Go programs and the Ruby that ships
with macOS do not, and credvalet tells you when a command failed without having
used the proxy. For those, use `credvalet http`, or `--mode environment` if you
accept what that means.

### Servers and SSH

```sh
credvalet add keys/hetzner --generate-ssh-key
credvalet add hetzner/web1 --kind server --field host=203.0.113.7 \
    --field user=root --field key=credvalet://keys/hetzner

credvalet show keys/hetzner      # the public key, to put on the server
credvalet ssh hetzner/web1
credvalet ssh hetzner/web1 -- uptime
```

`credvalet ssh` runs the system's `ssh` and points it at credvalet's agent. The
private key was made inside the vault and has never been anywhere else.
An existing key can be added with `credvalet add keys/old --kind ssh-key
--from-file ~/.ssh/id_ed25519`, as long as it has no passphrase.

To let plain `ssh`, `scp` and `rsync` use the vault's keys, point them at
the agent in `~/.ssh/config`. The socket path is in `credvalet status`:

```
Host *
    IdentityAgent "~/Library/Application Support/credvalet/ssh-agent.sock"
```

### Signed commits

```sh
credvalet add keys/signing --generate-ssh-key
credvalet git-signing keys/signing            # every repository
credvalet git-signing keys/signing --local    # this repository only
credvalet git-signing keys/signing --print    # show the git settings, change nothing
```

git then asks credvalet for each signature. Add the public key to your GitHub
or GitLab account as a signing key to have commits shown as verified.

## Who decides

### Levels

Every record has a level. It says how often an agent has to ask.

| Level | An agent |
| --- | --- |
| `open` | uses it without asking |
| `standard` | asks, and you can say yes once or for a while (the default) |
| `strict` | asks every time |
| `off-limits` | cannot use it, find it or read anything about it. Asking to add a record under its name ends the way a request you declined does. What the audit log says about it is sealed in the file and left out of `credvalet audit`; the app shows it to you. Create such a record as `off-limits` from the start: what was logged while agents could use it stays readable |

```sh
credvalet edit myapp/stripe/prod --level strict
```

"For a while" is four hours unless you change it in Settings. It holds
for that record, for the agent that asked, and for the kind of use you
approved. Saying yes to requests does not say yes to handing the value to
a program.

It ends early when a service sends the key back in its answer. credvalet
masks the key there, notes it in the audit log, and asks you about the
next request, with a line in the prompt that says why. A service that
sends back what it is sent lets an agent test guesses of a key it never
held, which is why a short password is a poor thing to keep behind one.
[SECURITY.md](SECURITY.md#known-limits) says what this stops and what it
cannot.

### Sessions

For a long task, an agent can ask once for everything it will need:

```console
$ credvalet session start myapp/anthropic myapp/stripe --for 2h
Session 94c301cff7: 2 records, ends in 1h 59m.
End it early with `credvalet session end 94c301cff7`.
```

`credvalet grants` lists what is approved right now, and `credvalet grants revoke`
ends all of it.

### Rules

Rules decide by method and path. On a record they can open things up or
close them down. The first one that matches wins:

```sh
credvalet edit myapp/stripe --rule "deny DELETE" \
                       --rule "ask POST /v1/charges" \
                       --rule "allow GET /v1/**"
```

Rules for all records can only take access away:

```sh
credvalet rules add "deny DELETE" --host api.stripe.com
credvalet rules add "limit * /** 120/min"
```

`allow` lets a request through without asking, `ask` has you approve each
one, `deny` refuses, and `limit` refuses beyond a rate. Rules see the
method, the host and the path. They do not see the query string or the
body.

An agent can find out what would happen without doing it:

```console
$ credvalet check DELETE https://api.stripe.com/v1/customers/cus_1
deny  myapp/stripe  (blocked by rule: deny DELETE /** on api.stripe.com)
```

### What needs you

Adding, changing and deleting records, replacing a secret, and adding or
removing rules all need a person, whoever asks. An agent cannot quietly
point a key at another host.

With the master key in the keychain, "a person" means Touch ID or your
password, and not a click or a `y` alone: in the app's panel, in the app's
own windows, and for an answer typed into `credvaletd`'s terminal.

### The audit log

`credvalet audit` lists who used what. Three of its lines:

```
TIME                 OUTCOME   OPERATION  BY                       RECORDS       WHAT
2026-12-17 12:42:53  approved  http       claude-code (pid 51156)  demo/httpbin  GET https://httpbin.org/bearer
2026-12-17 12:42:55  changed   addRule    claude-code (pid 51156)                deny DELETE /** on api.stripe.com
2026-12-17 12:42:55  denied    http       claude-code (pid 51156)  myapp/stripe  DELETE https://api.stripe.com/v1/customers/cus_1 — blocked by rule: deny DELETE /** on api.stripe.com
```

```console
$ credvalet audit verify
Intact: 16 entries.
```

The log holds no secret values. Each entry is chained to the one before
it, so `credvalet audit verify` notices an entry that was changed or removed.
A use that cannot be written to the log does not happen.
[SECURITY.md](SECURITY.md) says what the log does not notice.

`credvalet audit` shows what an agent may see. Entries about records that
are `off-limits` are not in it, and the count of `audit verify` leaves them
out. The Activity page of the app shows every entry.

## Commands

| Command | What it does |
| --- | --- |
| `credvalet status` | Is the service running, and how does it see you |
| `credvalet find`, `credvalet show` | Search records and look at one, without secret values |
| `credvalet services` | The services credvalet knows how to authenticate to |
| `credvalet review` | The keys to replace or delete: expired, expiring, or left unused |
| `credvalet test` | Ask a service whether a key still works, and what it may do |
| `credvalet add`, `credvalet set` (also `credvalet rotate`), `credvalet edit`, `credvalet rm` | Change the vault. Each needs a person. |
| `credvalet import` | Move the secrets of a `.env` file into the vault |
| `credvalet http` | Make a request with a record's credential |
| `credvalet run` | Run a command with secrets from the vault |
| `credvalet ssh`, `credvalet git-signing` | Log in and sign with keys that stay in the vault |
| `credvalet check` | Ask whether a use would be allowed |
| `credvalet session`, `credvalet grants` | Ask once for a long task. See and end approvals. |
| `credvalet rules` | Block, limit or require approval across all records |
| `credvalet audit` | Who used what, and has the log been altered |
| `credvalet setup` | Connect your coding agents to credvalet |
| `credvalet mcp-keys` | Move the keys of your agents' other MCP servers into the vault |
| `credvalet mcp` | The MCP server an agent starts. `credvalet setup` registers it. |

Every command has `--help`, and most have `--json`.

## What credvalet does not do

It is worth knowing where it stops.

- **An approved use can be a bad use.** An agent that may call an API with
  your key can do whatever that key allows. Give credvalet narrowly scoped keys,
  and use rules for anything that costs money or deletes things.
- **Environment mode hides, it does not withhold.** A program that gets a
  value in its environment can write it to a file.
- **An MCP server gets its key.** `credvalet mcp-keys` takes a key out of
  the agent's files. The server still receives it, and a server you do not
  trust should not have a key at all.
- **An expiry date refuses nothing.** It is a note. A key past its date is
  still handed out, and a key the service has cancelled still looks fine
  until `credvalet test` asks.
- **A value you copy is on the clipboard.** For the 30 seconds before
  credvalet clears it, any program running as you can read it, an agent
  included. Copy a value when you need to type it somewhere. To give it to
  an agent, copy the reference.
- **It protects against agents, not against malware.** credvalet assumes an
  agent that runs as you and may be misled. It does not defend against
  root or a compromised system.
- **A build you make yourself is weaker than a signed release.** The
  protection of the master key rests on code signing, and a build signed
  for one Mac gives less of it than a release would.

[SECURITY.md](SECURITY.md) has the full list and the reasoning.

## How credvalet compares

credvalet sits between traditional password managers (`1Password`) and the newer wave of AI-agent credential proxies (`Infisical Agent Vault`, `OneCLI`, `AgentSecrets`, `Janee`, `kow`, `Varlock`).

Legend: `✓` built in · `◐` partial or different mechanism · `—` not included · `Later` on [docs/ROADMAP.md](docs/ROADMAP.md). An interactive version with per-tool notes and category filters is on the [project page](https://karanlabs.com/credvalet/#compare).

| Capability | **CredValet** | 1Password *(CLI + MCP)* | Infisical Agent Vault | OneCLI | AgentSecrets | Janee | kow *(Keys on the Wire)* | Varlock |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Proxy / broker keeps raw key from agent** | **✓** `http` + proxy | ◐ env only | ✓ MITM | ✓ HTTPS | ✓ proxy | ✓ MCP exec | ✓ wire swap | — env only |
| **Response redaction & echo revocation** | **✓** +revoke | — | ◐ scrubbing | ✓ filter | ◐ log only | ◐ basic | — | ✓ logs/stdout |
| **Host / method / path rules & rate limit** | **✓** rules + limit | — | ✓ +MCP rules | ✓ +limit | ◐ SSRF | ✓ path/method | ✓ fail-closed | — schema |
| **Paste guard (chat prompt hook)** | **✓** 3 agents | — | — | — | — | — | — | ◐ git scan |
| **Tamper-evident audit log** | **✓** hash chain | ◐ Business | ✓ central | ✓ log | ✓ JSONL | ✓ local | ✓ append | — |
| **Touch ID & granular approvals** | **✓** Touch ID | ◐ prompt fatigue | ✓ Web/CLI | ✓ Web UI | — | ◐ TTL | — | — |
| **Native macOS menu bar app** | **✓** SwiftUI | ✓ mature | ◐ Web | ◐ Web | — CLI | — CLI | — CLI | — CLI |
| **MCP + migrating other MCP keys** | **✓** +`mcp-keys` | ◐ Env MCP | ✓ gateway | ◐ proxy | ✓ MCP | ✓ native | ✓ `kow mcp` | ◐ `run` |
| **SSH agent & verified Git signing** | **✓** SSH + Git | ✓ SSH + Git | ◐ SSH/DB | ◐ env | — | — | — | — |
| **Built-in service catalog & live `test`** | **✓** 76 + `test` | — | ◐ templates | ◐ templates | — | — | ◐ auth modes | — |
| **Local-only / zero cloud** | **✓** Keychain | — cloud | ◐ self-host | ✓ local | ✓ Keychain | ✓ local | ✓ local | ◐ backend |
| **OAuth2 auto-refresh & AWS SigV4** | **Later** | ◐ limited | ✓ OAuth | ✓ OAuth | — | — | ✓ +SigV4 | ◐ backend |
| **Database protocol proxy** | **Later** | — | ✓ DB tunnel | — | — | — | — | — |
| **Connect existing vaults (BYO)** | **Later** | — own | ◐ sync | — own | ◐ OS KC | — own | ✓ multi | ✓ 7+ vaults |
| **Cross-platform & packaged install** | **◐** macOS src | ✓ packaged | ✓ Docker | ✓ Docker | ✓ 3 OS | ✓ Mac/Lin | ✓ Mac/Lin | ✓ `npx` |

**Where credvalet stands out:**

- **One local macOS package, no cloud:** Menu bar app, Quick Search (`⌃⌥⌘K`), anti-clickjacking Touch ID approval panels, local HTTPS proxy, MCP server, and SSH/Git signing live in one native app backed by your Mac's Keychain.
- **Agent-specific safety rails:** `UserPromptSubmit` paste guard for Claude Code, Codex and Gemini CLI; `credvalet mcp-keys` to pull plaintext keys out of other MCP configs; automatic grant revocation on echoed secrets; `off-limits` records hidden from agent queries and sealed in the audit log.
- **Zero-config services:** 76 built-in service definitions with allowed hosts, auth recipes, format-preserving placeholders, expiry/idle `review`, and live `credvalet test` probes.

**Where alternatives are ahead today:**

- **Packaged distribution:** Most alternatives install in seconds via Homebrew, `npx`, single binaries, or Docker. credvalet v0.1 still builds from source until signed/notarized releases ship.
- **OAuth2 & AWS SigV4:** `Infisical Agent Vault`, `OneCLI`, `Authsome`, and `kow` handle OAuth token refresh or SigV4 today; credvalet currently targets API keys, tokens, and SSH keys.
- **Cross-platform, DB proxies, and BYO vaults:** `Infisical Agent Vault` tunnels database connections, `OneCLI`/`AgentSecrets`/`kow` run on Linux and in containers, and `Varlock`/`kow` plug directly into existing 1Password, Bitwarden, AWS, or Vault stores.

## Documentation

**User & visual documentation (website):**

- [Overview & Docs Hub](https://karanlabs.com/credvalet/docs/): illustrated guides with interactive search (`⌘K`), annotated Light/Dark app screenshots, and copyable workflows.
- [Getting Started](https://karanlabs.com/credvalet/docs/getting-started/) · [The macOS App](https://karanlabs.com/credvalet/docs/macos-app/) · [Records, Allowed Hosts & 76 Built-in Services](https://karanlabs.com/credvalet/docs/records-and-services/)
- [Coding Agents, MCP Server & Paste Guard](https://karanlabs.com/credvalet/docs/agents-and-mcp/) · [Running Commands, Proxy Mode & `.env`](https://karanlabs.com/credvalet/docs/running-and-dotenv/) · [Servers, SSH & Git Signing](https://karanlabs.com/credvalet/docs/ssh-and-git/)
- [Security Levels, Approvals, Rules & Audit Log](https://karanlabs.com/credvalet/docs/security-and-rules/) · [Complete CLI Reference](https://karanlabs.com/credvalet/docs/cli-reference/) · [FAQ & Troubleshooting](https://karanlabs.com/credvalet/docs/faq/)

**Engineering & security documentation (versioned in this repository):**

- [SECURITY.md](SECURITY.md): what credvalet promises, who it defends against,
  known limits, and how to report a problem.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the pieces fit together.
- [docs/ROADMAP.md](docs/ROADMAP.md): what exists and what comes next.
- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing and sending changes.

## License

GPL-3.0. See [LICENSE](LICENSE).
