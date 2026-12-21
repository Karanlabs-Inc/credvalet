# Architecture

credvalet decides what AI coding agents may do with a person's credentials, and
does it for them. A person keeps API keys, tokens, SSH keys and server details
in its vault, approves uses and sets rules for them. An agent can ask credvalet
to *use* a credential on its behalf. It cannot ask credvalet to *show* one.

This document describes how the pieces fit together and where each decision
is made in the code. What credvalet defends against, and where it stops, is in
[SECURITY.md](../SECURITY.md).

## The rule everything follows

> No operation offered to a client returns the value of a secret.

Clients are the `credvalet` command, the MCP server, and anything else that
connects to the daemon's socket. They can search metadata, ask for work to be
done with a credential, and send new secrets in. A stored value leaves the
service toward the destination it was stored for, or onto a person's screen
or clipboard in the app, after they have proved they are there.

A reviewer can check this rule by reading one file: the list of operations in
`Sources/CredValetCore/IPC/Messages.swift`.

## Components

```
            people                                   agents
              │                                         │
      ┌───────▼─────────┐                    ┌──────────▼─────────┐
      │  CredValet.app  │                    │  credvalet (CLI)   │
      │  menu bar,      │                    │  credvalet mcp     │
      │  approvals,     │                    └──────────┬─────────┘
      │  Touch ID       │                               │ Unix socket
      └───────┬─────────┘                               │ (no secret values)
              │ in-process                              │
      ┌───────▼─────────────────────────────────────────▼─────────┐
      │                      CredValetDaemon                      │
      │  vault · policy · approvals · audit                       │
      │  ┌────────────┬────────────┬─────────────┬─────────────┐  │
      │  │ run broker │ http       │ ssh agent   │ proxy       │  │
      │  │            │ broker     │ (CredValet- │ (CredValet- │  │
      │  │            │            │  SSH)       │  Proxy)     │  │
      │  └─────┬──────┴─────┬──────┴──────┬──────┴──────┬──────┘  │
      └────────┼────────────┼─────────────┼─────────────┼─────────┘
               ▼            ▼             ▼             ▼
         child process   the API     ssh client      the API
```

| Target | Role |
| --- | --- |
| `CredValetCore` | Models, vault format, policy, audit log, redaction, IPC messages and client. Foundation and CryptoKit only. |
| `CredValetDaemon` | The service. Owns the master key and the decrypted vault, serves the socket, runs the brokers, asks for approvals. |
| `CredValetSSH` | ssh-agent protocol server and OpenSSH key handling. No dependency on the rest. |
| `CredValetProxy` | Intercepting forward proxy built on SwiftNIO. No dependency on the rest. |
| `CredValetMCP` | MCP server over stdio, agent setup, and the paste guard. A client of the daemon like the CLI. |
| `CredValetUpdate` | Finds out about a newer release and installs it: the look at GitHub, the checks on what was downloaded, the swap. Knows `CredValetCore` only, and nothing about records. The daemon does not depend on it. |
| `credvalet` | Command-line tool. |
| `credvaletd` | The daemon without the app: in a terminal, or in the background as a job of launchd that `credvalet service install` sets up. Also the program that starts commands for `credvalet run`. |
| `CredValetApp` | Menu bar app. Hosts the daemon in its own process and provides the UI. |

`CredValetSSH` and `CredValetProxy` know nothing about records or policy. The daemon
plugs into each through one protocol (`SSHAgentBackend`, `ProxyPolicy`).
This keeps the code that parses untrusted bytes small enough to review, and
separate from the code that knows what a secret is.

## Data model

A **record** is one credential plus what is needed to use it
(`Sources/CredValetCore/Model/Record.swift`).

- `ref`: its address, a path such as `layerten/anthropic/prod`. Written
  `credvalet://layerten/anthropic/prod` where a URL reads better.
- `kind`: `apiKey`, `token`, `login`, `server`, `sshKey`, `privateKey`,
  `database`, `recoveryCodes` or `custom`.
- `fields`: named values. A field is either plain (host name, user name,
  port, public key) or secret (the key, the password). Clients can read
  plain fields. They can learn that a secret field exists, never what it
  holds.
- `service`, `environment`, `tags`: for finding it again.
- `hosts`: where its secret may be sent, as host patterns.
- `auth`: the recipe for attaching the secret to a request: headers, a
  Basic credential, query parameters or a path prefix.
- `level`: `open`, `standard`, `strict` or `offLimits`.
- `rules`: per-request rules. A method and a path pattern mapped to allow,
  ask, deny or a rate limit.
- `allowEnvironment`: whether the value may be handed to a program at all.
  False for an SSH key and for a new record that can be sent in requests
  (hosts and a recipe), unless whoever adds it asks for it in front of the
  person. An edit that comes through the socket and makes a record
  sendable sets it to false in the same step. A session hands over only
  the records that have it.
- `writeOnce`: if set, not even the app displays the value again.
- `expiresAt`: when the service stops taking the secret, as a person noted
  it. A note: nothing is decided by it.
- `lastUsedAt`: when the secret was last put to work. On disk it may lag
  by up to an hour.

`hosts`, `auth`, `level` and `rules` decide where a secret may go. Changing
them through the socket always needs a person's approval, because an agent
that could repoint `hosts` could send a key anywhere.

For well-known services the catalog (`Sources/CredValetCore/Catalog`) fills in
hosts, recipe and the usual variable name, so `credvalet add myapp/anthropic` is
enough.

**Dates.** The daemon sets `lastUsedAt` where a use is let through
(`VaultState.recordBeforeUse`, and `OwnerAccess.value` for a reveal or a
copy in the app), right after the audit entry is written. The vault file
is written for it only when the stored time is an hour or more behind, so
a record in steady use does not cost a write for every request. The log is
what says a use happened: a vault that cannot be written does not stop the
use. A vault from before the field existed is filled in once from the
audit log (`AuditLog.lastUses`, `VaultSettings.lastUsesFilledIn`).
`Lifecycle` reads both dates into what a person should look at: expired,
expires soon, unused, never used. `credvalet review`, the `find` column,
the app and the MCP tools all take their words from it.

For some services the catalog also knows a request that reads something
and changes nothing (`ServiceProbe`). `credvalet test` sends it as an
ordinary `HTTPCall` and reads the answer: whether the key was taken, and
where the service says so, what it may do and when it ends. The verdict is
made in the client from the status and the headers. No new operation
exists for it.

## Storage

Everything lives in one directory, `~/Library/Application Support/credvalet`
unless `CREDVALET_HOME` says otherwise.

| File | Holds |
| --- | --- |
| `vault.credvalet-vault` | The records. Encrypted as a whole with ChaCha20-Poly1305. |
| `audit.jsonl`, `audit.head` | The audit log and the end of its chain. Plain JSON lines, except for what an entry says about a record that is closed to agents, which is sealed. |
| `proxy-ca.sealed` | The proxy's certificate authority, sealed with the master key. |
| `credvalet-ca.pem`, `ca-bundle.pem` | That authority's certificate, alone and after the system's roots. Public. |
| `credvalet.sock`, `ssh-agent.sock` | The daemon's socket and its SSH agent. Mode `0600`. |
| `daemon.lock` | Held by the running daemon, so that two never serve one vault. |
| `master.keyfile` | The master key. Only there with `--insecure-file-key`. |
| `public-keys/`, `bin/git-sign` | What `credvalet ssh` and `credvalet git-signing` leave for `ssh` and `git` to read: public keys, and the program git runs to sign. No secrets. |
| `backups/<time>/` | The agents' files as they were before `credvalet setup` changed them. |

Inside the vault each secret field is sealed again, with a key derived from
the master key and the field's own salt. The daemon holds ciphertext in
memory until the moment a value is needed, and `Vault.revealValue` is the
only place where it becomes plaintext. Every purpose (vault file, field,
audit log, sealed audit entries, proxy authority) gets its own key through
HKDF.

Where the 256-bit master key lives depends on how the daemon was started:

| Provider | Used by | Protection |
| --- | --- | --- |
| Keychain | the app, and `credvaletd` by default | The item's access list names the signed program. Other programs make macOS ask for the login password. |
| Key file | tests and `--insecure-file-key` | File permissions only. For development. |

If a vault exists and its key does not, the daemon stops. It never makes a
new key for an old vault.

**What the running daemon puts back.** The vault file and the stored key
are the person's, so every program running as them can delete or swap
them. The daemon holds both, and `VaultState.checkStorage` looks every 30
seconds (`Daemon.storageCheckInterval`) and before each write of the
vault whether what is stored is still its own. What it finds and does is
an `OutsideChange`: an audit entry (`vault` or `key`), a line in the log,
and a notice the app shows (`OutsideChangeNotice`) until the person
dismisses it.

- *The file.* `Vault` keeps a `FileFingerprint`, size and SHA-256, of the
  bytes it last read or wrote. A file that is missing or is not that one
  is written again by `Vault.putBack`. What was found gets a second name
  first, `vault.credvalet-vault.found-<time>`, so that a backup a person
  moved there is not lost. At most ten are kept, and none is ever
  removed.
- *The key.* `KeyWatch` looks with `MasterKeyProvider.peek` and writes
  with `replace`. Neither may bring up a dialog. For the login keychain
  that decides what can be done at all, and it was measured, not assumed
  (`RealKeychainTests`): with its dialogs off a program can read, add and
  remove items it made and list the account names of a service. It is
  refused the data of another program's item (-25293) and its removal
  (-25244), and changing such an item's attributes brings up the
  password dialog although the dialogs are off. So an item the daemon
  made is removed and the key stored anew, and an item another program
  made is left as it is, with the key stored in a second item beside it:
  account `<account> second place <time> <random>`. The notice names the
  item to delete. Once it is gone, the key goes back to its own place.
  While the key is kept beside an item, what stands in the first place
  is still compared from look to look.
- *A start* first tries the keys the program is given without asking,
  the key's own place and then the second places, newest first
  (`keysWithoutAsking`), and takes the one that opens the vault file.
  Only if none does is the read made that may ask the person, and the
  app says why before macOS does (`Daemon.startAsksForPassword`).
- *After "Allow".* A rebuilt program is another program to the keychain.
  If the person lets it read the older build's item once, without
  "Always Allow", every later look would find an item it is not given,
  which is also what a swapped item looks like. So `KeyWatch.takeOwnership`
  stores the key once in an item of this build's own. That is the
  daemon's doing and is logged as such, not as a change from outside.

With the daemon not running there is nothing to compare with. A vault
file and a key swapped as a pair are opened like the vault itself.
`SECURITY.md` says what a person sees then.

The audit log is not put back. Its chain and `audit.head` say that
entries are missing, to whoever runs `credvalet audit verify`.

A key in the keychain comes with a condition on everything else. The
daemon serves such a vault only when a yes cannot be had without a person:
see [The guard](#the-guard).

Writes are atomic: a temporary file, then a rename.

## IPC

Clients talk to the daemon over a Unix domain socket in the vault directory.
A message is a 4-byte big-endian length followed by JSON. File descriptors
travel with a message through `SCM_RIGHTS` when an operation needs the
client's terminal or pipes.

| Group | Operations |
| --- | --- |
| Read metadata | `status`, `find`, `describe`, `grants`, `rules`, `audit`, `auditVerify` |
| Use | `run`, `http`, `check`, `sshInfo` |
| Send in | `add`, `setSecret`, `import` |
| Manage | `edit`, `remove`, `addRule`, `removeRule`, `startSession`, `revokeGrants` |

No reply has a field that carries a secret value. Every operation that
changes the vault needs a person, with one exception: ending approvals
(`revokeGrants`) is always allowed.

## Deciding

All decisions go through `Policy.decide` in `CredValetCore`, a pure function. In
order:

1. A record that is off limits is refused.
2. A request with a record whose kind is never sent anywhere is refused:
   an SSH key, a private key, a server, recovery codes. Such a record
   cannot have hosts in the first place.
3. Handing a value to a program is refused if the record forbids it.
4. For a request, the host must be one of the record's hosts.
5. A path with dot segments is refused, because servers disagree about
   what such a path means.
6. Global rules: of all that match, the strictest wins.
7. The record's rules: the first that matches. A `limit` rule is the
   exception. It is counted, refuses once its rate is used up, and
   otherwise lets the search go on.
8. The record's level: `open` allows, `standard` allows with a remembered
   approval and otherwise asks, `strict` always asks.

When the answer is "ask", `Daemon.authorize` puts the question to the
`Approver` and writes the outcome to the audit log. A person can only
approve what they can read, so a request whose path cannot be shown in full
is refused instead of asked about.

### Approvals and grants

A remembered approval is a **grant**: a record, a requester scope, an
expiry (four hours by default), and what it covers.

- A grant given for requests does not cover handing the value to a program.
- A grant given for an SSH key covers one purpose: logins as one user, or
  signatures of one kind.
- A **session** (`credvalet session start`) creates grants for several records
  with one question, for a task that will need them for a while. Its
  grants cover handing a record to programs only for the records that
  allow that, and the question names them.
- A grant reaches a plain-http port on this machine only for the program
  it names there (`Grant.listeners`: the address, and the process id and
  start time of the program that held it when the person said yes). See
  [A host on this machine](#a-host-on-this-machine).
- Grants live in memory. Restarting the daemon ends them.
- An answer that held the secret ends them for that requester and record
  (`MaskedAnswers`, see below).

The **requester** is derived from the process that connected
(`ProcessInspector`). The daemon walks up the process tree. If it finds a
known agent, the requester is that agent's process. Otherwise the scope is
the nearest shell. A command started by `credvalet run` counts as the requester
that asked for it. This scopes grants and makes prompts readable. It is not
a security boundary: a program that hides its ancestry gets a scope of its
own with no grants.

The daemon asks an `Approver` for decisions. The app's approver shows a
window that names the requester, the action and the records, and checks
that a person is there. `credvaletd` has a terminal approver, one that asks
in a dialog of the system (`--approve dialog`, `DialogApprover`), for a
daemon that runs in the background and has no terminal, and two fixed ones
(`--approve none`, `--approve all`) for tests.

The dialog is the alert macOS shows for programs without windows
(`CFUserNotification`). It is plain text and does not scroll, so
`DialogApprover` measures a request against the height of the lowest
screen in use and refuses one that would be cut off. The daemon's own
statements come first and the details, which quote the client, after
them. The button Return presses refuses, and a yes within
`DialogApprover.armingDelay` of the dialog coming up is not taken.

A request can carry a **notice** (`ApprovalRequest.notice`,
`SecretPrompt.notice`): the daemon already knows it will not go ahead, for
a reason the person may know and the requester may not. Today there is
one such reason. A client asked to add, import or rename under a name
that a record closed to agents has, and "already exists" would tell it
about that record. So the request goes the way it would for a free name,
up to the person. An approver shows the notice and offers no yes, and
`Daemon.ask` turns a yes that comes anyway into the refusal a person's no
gets.

A request that waits for a person is **taken back** when the client it
was made for goes away. The thread that serves a request carries a
`ClientLink` (a task-local value, set in `Connection.serve`), and
`Daemon.ask` and `Daemon.promptForSecret` look at it four times a second
while they wait. On the daemon's own socket the link asks the system
whether the other end has hung up, without reading from it. The SSH agent
and the proxy watch their connections themselves and cancel the task of a
request whose program has left, which marks the link
(`ClientLink.onOwnThread`). The daemon then cancels the task the approver
runs in and answers the request itself: denied, "the requester went away",
which the callers write to the audit log like any refusal. A yes that
arrives when the client has just gone is dropped the same way.

Cancelling its task is how every approver is told. The app's
`ApprovalCenter` takes the request off the screen or out of the queue and
cancels a presence check that is under way; `TerminalApprover` reads its
terminal without blocking, sees the cancellation within 50 ms, prints that
the question was withdrawn and moves on; `DialogApprover` takes its dialog
down; `PresenceBackedApprover` asks for
no fingerprint after that, and `DevicePresence` takes the system's dialog
down. A request that nobody answered in five minutes is taken off the
screen the same way.

One requester (`Requester.scope`) may have
`Daemon.maximumWaitingPerRequester` requests waiting for a person, 16. A
further one is refused without being shown. Approvers that answer by
themselves (`Approver.answersByItself`, the fixed ones) are not counted.

`credvalet run` passes signals on to its command. Until the daemon says
the command has started there is none, so a signal ends `credvalet` itself
(`SignalForwarder`), the connection closes, and the request is taken back.

### An answer that held the secret

A service that sends back what it is sent lets a requester test a guess of
a secret it never held: the right guess comes back masked. This is not
closed. `HTTPBroker` and the proxy tell `Daemon.answerHeldSecret` when
something was masked in an answer, once for a request and record, and it:

- writes an entry with the outcome `masked` (record, host, requester),
- ends the requester's grants for the record, and what a running command
  was approved for at its start: its later requests with that record are
  asked about one at a time,
- makes the next prompt for that requester and record begin with a line
  that names the host and says why it is asked again
  (`maskedAnswerLines`). The line counts toward what a prompt can show,
  and a prompt it does not fit in is refused.

A yes that lasts (for a while, a command, a session), given to a prompt
that showed the line, settles it for that host: until the approval would
run out, masked answers from the host write their entry and end nothing.
A yes to a single request settles nothing. Where nothing was remembered,
"Allow once", `open` records and requests a rule allows, the entry is all
there is. What was ended and who was told is kept in memory, as grants
are.

### A value that could be guessed

`GuessableValue` in `CredValetCore` is the rule: fewer than twelve
characters, or digits only and fewer than eighteen. For a value that will
be sent in requests the person who stores it is told: a note in the app's
forms and in the panel a value is typed into (`GuessableNote`,
`SecretPrompt.note(about:)`), a line in the prompt for a change an agent
asks for (`GuessableNotes.swift`), and a line on the owner's terminal
(`credvalet add`, `credvalet set`). A client is told nothing. Replies,
errors and audit entries do not depend on it, and the check whether a
change fits into a prompt reserves the line for every value, so that a
refusal does not either.

### The guard

A click can be produced by a program, and so can a line typed into a
terminal. What the daemon takes as a person is the answer of a
`PresenceChecker`: Touch ID or the login password, asked for by the system.

Three parts of a configuration say something about themselves:

| Part | Says | True for |
| --- | --- | --- |
| `MasterKeyProvider.guardsKey` | The key is kept where other programs cannot read it. | The keychain. |
| `PresenceChecker.asksPerson` | A confirmation comes from a person. | `DevicePresence`. Not the fixed answers of tests and `--no-presence`. |
| `Approver.confirmsPresence` | A yes has been confirmed that way before it is returned. | The app's approver, and any approver inside `PresenceBackedApprover`. An approver that only ever says no. |

`Daemon.checkGuards` runs first thing when a daemon is made, before the
key is touched. If the key is guarded, the other two have to be true, or
the daemon does not start. The programs refuse the same combinations
earlier and in plainer words: the app when it is started with
`--no-presence` and without `--insecure-file-key`, `credvaletd` with
`--approve all`. With a key in the keychain, `credvaletd` wraps its terminal
approver and its dialog approver in `PresenceBackedApprover`, so a `y` or a
click is followed by the system's dialog, which also says when the yes was
one for a while.

Changes that come in through the app do not pass an approver: the person
is already at the window. They pass `Daemon.confirmPresence` instead (see
[The app](#the-app)).

## Ways to use a secret

### `credvalet http`: the daemon makes the request

The client names a record and describes a request. The daemon checks the
host, evaluates rules and approvals, attaches the secret as the recipe
says, sends the request and returns the response with echoes of the secret
removed (`HTTPBroker`). An answer that had one is written down and ends a
remembered approval (see "An answer that held the secret"). A client may
not supply the header the credential goes in. Redirects are returned, not
followed.

### A host on this machine

A plain `http` host is always this machine: `localhost`, `127.x.y.z` or
`::1`. Such a destination is whichever program holds the port, on each of
the two loopback addresses separately, and any program of the same user
can take a port that is free. So both ways of sending a request, `http`
and the proxy, go through `LocalListener` first:

1. **Look.** The listening TCP sockets of the user's processes are read
   with libproc (`proc_listpids`, `PROC_PIDLISTFDS`, `PROC_PIDFDSOCKETINFO`).
   For each loopback address the request's host stands for, the sockets a
   connection can arrive on are the ones bound to that address, or, if
   there are none, the ones bound to every address. A socket shared by a
   server and its workers counts as the process that has run longest. The
   result per address is nobody, one program, several programs, or a
   listener that cannot be looked at (something accepts a connection there
   and no visible process holds the socket).
2. **Refuse what cannot be asked about.** Nothing listening is a failure.
   Several programs on one address, or different programs on the two
   addresses of `localhost`, are refused with both named. Nobody is asked
   in either case.
3. **Ask, for that program.** `Daemon.authorize` gets the destination with
   the use. The prompt's first line names the program and how it relates
   to the requester (`ProcessInspector` walks up from the listener: the
   requester's own process, started by it or by a command the daemon runs
   for it, or neither). A grant counts only if it names the same program
   for that address; if it names another, the prompt says so. A yes that
   is remembered is noted on the grant. A listener that cannot be looked
   at is never remembered.
4. **Connect to that address, and check who took the connection.** The
   connection is made to the address that was looked at. Before anything
   is written, the accepted socket (local port: the destination's, foreign
   port: the daemon's source port) has to be in the hands of the named
   program, of a process that holds its listening socket, or of a
   descendant. It shows up there when the program accepts, so the daemon
   waits for it, up to five seconds. Otherwise the connection is closed
   unused and the request refused.

URLSession looks `localhost` up itself and writes as soon as it has a
connection, so `http` sends these requests over a socket of its own with a
small HTTP/1.1 client (`LoopbackHTTP`): one request, `Connection: close`,
the answer parsed strictly, gzip undone before the search for echoes. All
other requests still go through URLSession. The proxy gets the address and
the check with its verdict (`ProxyOriginCheck`).

### `credvalet run`: a command with secrets

The daemon starts the command (`RunBroker`). The client passes its terminal
or pipes; no value crosses the socket.

- The program is resolved with the client's `PATH` before anyone is asked,
  so the prompt shows the file that will run.
- The command is started suspended, put on record, and only then allowed to
  run, so that anything it asks the daemon is attributed to whoever asked
  for it.
- A request that binds nothing from the vault is refused. The daemon is not
  a way to start programs.

How each bound secret is delivered depends on its record:

**Through the proxy.** When the record has hosts and a recipe, the command
gets a placeholder and an environment that routes its HTTP traffic through
the local proxy with a session token (`ProxyService`). For each request the
proxy:

- opens only connections to a record's own hosts, and tunnels the rest
  without reading them,
- reads the record again, so that an edit or a new rule applies at once,
- puts the secret where the recipe names a place, and refuses a request
  that has the placeholder anywhere else,
- applies rules to the request as the command wrote it,
- removes echoes of the secret from the response, and tells the daemon
  when there was one, before that part of the response is passed on.

The command's approval covers the record's level for all of its requests,
until an answer holds the secret of one of its records. Rules that deny or
ask still apply to each one. The session ends with the command.

For a plain-http host on this machine the approval covers the programs
that were listening when the command was approved, which its prompt names.
A request to a port that another program holds by then, or that nobody
held, is asked about on its own, and the answer holds for the rest of the
command (see [A host on this machine](#a-host-on-this-machine)).

**In the environment.** For everything else the value goes into the child's
environment, and the daemon removes it and its common encodings from the
child's output (`Redactor`). This keeps a value out of sight. It does not
withhold it.

### SSH

SSH keys stay in the vault. The daemon serves the ssh-agent protocol on its
own socket (`SSHAgentService`). Before it signs, it reads what it is asked
to sign: a login as a certain user, or a signature in a certain namespace,
which is what git asks for. Anything else is refused. The purpose is what
the person approves and what a grant remembers.

`credvalet ssh <server>` runs the system `ssh` with that socket and with the
host, user and port of a server record. `credvalet git-signing <key>` points
git's SSH signing at the same agent.

## The app

The menu bar app hosts the daemon in its own process (`DaemonHost`). It
does not use the socket: it calls `OwnerAccess`, which offers what clients
are refused.

- **Showing or copying a value** checks that a person is present, reads
  the record again and writes to the audit log. Records that are
  write-once are not shown.
- **Every change** made in the app's windows waits for the same check:
  adding, editing and deleting a record, replacing a secret, adding and
  removing a rule, changing how long approvals last. The check is made in
  the daemon (`approveChange` with the owner as origin), not in a view, so
  no window can leave it out. Ending approvals is the one change without
  it, because it only takes access away.

The pieces:

| Piece | Role |
| --- | --- |
| `AppController` | Owns what is not a view: the daemon, the panels, the main window, the global shortcut. Starts the daemon off the main thread and stops it once, however quitting was asked for. |
| `ApprovalCenter` | The queue of requests that wait for a person, one on screen at a time. It decides; it has no window. An answer names its request and counts only while that request is on screen. Nothing is approved and no value is stored before the presence check has passed. |
| `AppApprover` | The daemon's `Approver` in the app: puts a request into the center and waits for its answer. |
| Approval panel | A floating panel that shows the center's current request. Its buttons come on after a moment, and Escape says no. |
| `AppStore` | What the windows show: a copy of the vault's metadata, read again whenever the daemon says something changed. It holds no secret value. |
| Quick access | The search panel behind the menu bar item and the global shortcut. |
| Main window | Records, approvals, activity, rules and settings. |

`main.swift` calls `Trampoline.runIfRequested()` before anything of AppKit
is touched. When the daemon starts a command for `credvalet run` it re-executes
its own program, and in the app that program is the app.

The app can be started with `--insecure-file-key` and `--no-presence` for
development. A yellow banner in every window and a warning in the menu bar
say so for as long as it runs that way.

`Tests/CredValetAppTests/WindowPictures.swift` draws every window into a PNG
file, off screen, from a throwaway vault. See
[CONTRIBUTING.md](../CONTRIBUTING.md#looking-at-the-app).

## Agents

`CredValetMCP` is what connects an agent to the vault. It is a client of the
daemon, with no more rights than the command line tool.

**The MCP server** (`credvalet mcp`) speaks the Model Context Protocol on
standard input and output. Its tools are `credvalet_find`, `credvalet_describe`,
`credvalet_check`, `credvalet_status`, `credvalet_http`, `credvalet_run`, `credvalet_session` and
`credvalet_save`. None returns a secret, and `credvalet_save` has no argument that
could carry one: a new value comes from the clipboard or from a prompt
that the person types into. Its `auth` argument says how the secret is
attached to a request, in the words `--auth` of the command line takes. A
record with hosts and no recipe sends nothing, and the prompt and the
tool's answer say so. `credvalet_check` answers "deny" for a use the
record cannot serve, such as a request with a record that has no recipe,
before it looks at levels and rules. A call to it with what looks like a secret
anywhere in its arguments is refused, because such a value has already
been through the model.

**Setup** (`credvalet setup`, `AgentSetup`) does up to three things for each
agent, and each of them can be taken out again with `--remove`:

- It registers the MCP server by running the agent's own command, such as
  `claude mcp add`. credvalet does not write an agent's list of servers itself.
- It puts a short passage into the file the agent reads at the start of a
  session. The passage stands between two markers (`InstructionBlock`), so
  that it can be replaced or removed without touching the person's own
  words.
- It adds the paste guard to the agent's hooks. The JSON file is changed in
  one place (`JSONDocument`) and left byte for byte alone everywhere else.
  A file that is not strict JSON, one with comments in it for instance, is
  not touched: the person is shown what to add.

Every file credvalet changes is copied to `backups/` first. Where the agent's
own command writes to the same file, as Gemini CLI's does, the copy is
taken before that command runs.

**The keys of other servers** (`credvalet mcp-keys`, `ServerKeys`). An agent's
list of MCP servers often holds keys in plain text. `ServerKeys` reads the
lists of Claude Code (`~/.claude.json` for every project and for the
current one, and the project's `.mcp.json`), Gemini CLI (its settings
files) and Codex (`codex mcp list --json`), and takes for a key what
`SecretDetector` and the name of the variable say is one. It then works in
two steps, in this order:

1. The values go to the daemon in one `ImportRecords`, which a person
   approves once. This is the only place a value travels, and it travels
   in a message, never in an argument.
2. Each server whose keys were stored is rewritten to start through
   `credvalet run --mode environment -e NAME=credvalet://ref -- <its
   command>`. The records are stored as ones that may be handed to
   programs, since that is how the server gets them, and the approval
   says so for a key of a service that could also be sent by the daemon.
   Each variable of a server gets a record of its own: a key added to a
   server that was moved before does not take the name of the first. Claude's list is changed with `claude mcp remove` and
   `claude mcp add-json`, Gemini's file in place with `JSONDocument`, and
   for Codex the lines are shown.

A server whose key could not be stored is left as it is. A key in a header
or in a server's arguments is reported and not moved, and a server that
keeps such a key is not rewritten through a command line, where the key
would be an argument. Everything shown goes through one function that
replaces values with `…`: those that are moved and those that stay.

A file of the project (`.mcp.json`, the project's `.gemini/settings.json`)
may have come with a repository. The keys only such a file has are sent as
`ImportRecords.addOnly`, and the daemon never replaces an existing record
with one of them, whatever `overwrite` says.

**The paste guard** (`credvalet hook paste-guard`, `PasteGuard`) is run by the
agent on each message a person sends. `SecretDetector` in `CredValetCore` looks
for the formats of known keys and for values that have the look of one. On
a match the agent is told not to send the message. It is a seat belt:
SECURITY.md says what it does not catch.

## Audit log

Every use, change and refusal appends one JSON line: time, requester,
operation, records, target, outcome. Entries are chained with an HMAC keyed
from the master key, and the end of the chain is kept beside the log, so
edits and removals are found by `credvalet audit verify`. The log contains no
secret values.

The entry for a use is written before the use, in `Daemon.authorize`, and
the use depends on it (`VaultState.recordBeforeUse`): when the log cannot
be written, the request, command or signature is refused. A refusal, a
change and an answer that had a secret masked (outcome `masked`) are
recorded after the fact and stand without their entry. Entries
that could not be written are counted, and a note of how many are missing
goes into the log as soon as it takes one again. An entry is written
whole, line and head, or taken back.

An older copy of both files, put back before the daemon starts the next
time, is not noticed. SECURITY.md lists it with the known limits.

### Entries about records closed to agents

The file can be read by any program running as the person, and a client
can ask the daemon for the log. Neither may learn of a record that is
`off-limits`, so the log is kept in two forms.

**In the file.** Each new entry carries `ids`, the ids of the records it is
about (`ClosedRecords.mark`). If one of them is closed to agents when the
entry is written, `AuditLog.append(_:closed:)` seals `records`, `ids`,
`target` and `detail` into one field, `sealed`: ChaCha20-Poly1305 under the
key for `audit-closed`, bound to the rest of the entry, and filled up to a
multiple of 256 bytes. Time, operation, outcome and requester stay in the
open. The HMAC goes over the entry as it stands in the file, so `verify`
opens nothing and old, new and sealed entries check out in one chain.
Existing entries are never written again: a record that is closed later
keeps its earlier entries in the open.

Who writes an entry passes the records it is about (`about:`), and the
names in it decide only where a writer does not: the entries of a request
that is already on its way, in `HTTPBroker` and `ProxyService`. Two cases
need the records and not the names. A removal is about a record that is
gone by the time the entry is written. And a request to add or import is
about the record that was to come in, not about one that has its name: a
client's refused request to add a record under a closed name must be
written, and shown, exactly like one under a free name.

**In what the daemon answers.** The app reads the log through
`OwnerAccess`, with sealed entries opened (`AuditLog.entries`). A client
gets `AuditLog.view`: no sealed entries, none that `ClosedRecords.hides`
says are about a record that is closed now, and the rest numbered by their
place among what is shown, without MACs. The numbers of the file would
show where an entry is missing, and a client can write entries whenever it
likes, so they would also show when. `auditVerify` checks the whole chain
and answers in the same terms: the count of entries shown, the place after
the last of them that checks out, and what is wrong without a line number
(`AuditDamage.withoutNumbers`). `grants` leaves out an approval for a
closed record, should one exist.

An entry written before `ids` were kept is read by name: it is kept from
clients if a record that is closed now has a name it gives, unless it is a
client's own refused request to add. SECURITY.md says what that misses.

## Updates

`CredValetUpdate` is used by the three programs a person runs: the app,
`credvalet` and `credvaletd`. `CredValetDaemon` does not link it, so the
code that serves the vault makes no request of its own to anybody.

**The look.** `UpdateCheck` sends one request to
`github.com/<repository>/releases/latest` and reads a version out of the
address GitHub sends on to (`…/releases/tag/v1.2.3`). Nothing else is
taken from the answer: no body is read, and what is not three numbers is
not a version (`ReleaseVersion`). The session keeps no cookies and no
cache, and follows a redirect only to https.

**What is known** is kept in `update.json` next to the vault
(`UpdateState`): whether the daily look is on, when GitHub was asked and
answered, the newest version, and which version the person has been told
of or has put away. The three programs share it, so GitHub is asked once
a day whichever of them runs. The file is never what an update is made
from: any program running as the person can write it.

**Who looks, and how it is said:**

| Program | Looks | Says |
| --- | --- | --- |
| The app (`UpdateModel`) | 20 s after its start, then whenever a day has gone by. Not with a development switch. | A band in the main window and in the quick access panel, a dot on the menu bar item, and Settings → Software Update. "Later" puts the band away until the next release. |
| `credvalet` (`UpdateNotice`) | In a process of its own that it starts and does not wait for, when a day has gone by. | One line on standard error, once a day, and a row in `credvalet status`. Only for commands a person types, and only when input and errors are both a terminal: what an agent reads from a command is never changed. |
| `credvaletd` (`ServiceNotice`) | Only with `--approve dialog` and the key in the keychain, which is how the service runs it: a minute after its start, then whenever a day has gone by. | A line in its log, and one dialog for each release. |

**The update** (`ReleaseFetcher`, then `AppInstall` or `ProgramInstall`)
asks GitHub again, downloads `SHA256SUMS` and one archive into a folder of
its own, and takes what is in the archive only if all of this holds:

1. the archive matches its checksum;
2. every name in it lies in the one folder a release holds, `tar`
   unpacks it without a complaint, and what lies there afterwards is the
   app, or the two programs, as plain files and folders with no link
   among them. The archive is unpacked before a signature can be read,
   so until step 3 it is handled as one that anybody could have made;
3. each program is signed with the Developer ID of this project and the
   hardened runtime, checked with the system's own verification and the
   requirement `install.sh` uses;
4. the program says the version that was asked for;
5. that version is newer than the one that runs. An update never goes back.

A program that is not itself signed by the project does not replace
itself: it was built on this Mac, the release is a different program to
the keychain, and the person is told how to update a build instead.

The app is replaced by two renames, with the old one kept beside it until
the new one has been checked in its place, and put back if that fails. A
small shell process waits for the app to quit and opens the new one. The
two programs are each copied beside their name, checked there once more
(signature, hardened runtime, version), and renamed over the old ones only
when both have passed. Where the folder is not the person's this is done
with `sudo`, which is handed the open file and never a path outside the
folder. `credvalet service install` of the new release is run if a service
was installed, so that the daemon in the background is the new one.

What was downloaded lies in a folder the person's own programs can write,
so the last check is always made on the copy that is about to be used.

## Module contracts

### CredValetSSH

`SSHAgentServer` listens on a socket and hands requests to an
`SSHAgentBackend` supplied by the daemon: which identities a peer sees, and
whether to sign. `SSHPrivateKey` and `SSHPublicKey` read and write the
OpenSSH formats and sign.

Key types: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521` and `ssh-rsa`
(signing with `rsa-sha2-256` and `rsa-sha2-512`). The server answers
identity and signing requests and refuses everything else. Input from the
socket is untrusted: message sizes are bounded and malformed frames end the
connection.

### CredValetProxy

`InterceptingProxy` takes a `CertificateAuthority` and a `ProxyPolicy`. The
policy decides what happens to a `CONNECT` (intercept, tunnel or deny) and
what each intercepted request becomes, and which byte strings are taken out
of the response. It can ask to be told when one of them was found there.
Whatever the policy says, the proxy:

- listens on the loopback interface only,
- sends a request to the host and port of the connection it arrived on,
  and rejects a `Host` header that disagrees,
- connects to the address a verdict's check names, when it has one, and
  writes the request only after the check has agreed to the connection,
- verifies the origin's certificate, with no switch to turn that off,
- builds what the origin receives from parsed parts, never from the
  client's bytes, and rejects ambiguous body framing,
- streams bodies and logs nothing.

`Sources/CredValetProxy/README.md` describes the path of a request in detail.

## Conventions

- Swift language mode 5 and a deployment target of macOS 14, in a package
  manifest written for Swift tools 6.0. The [README](../README.md#install)
  says which toolchain credvalet is built and tested with.
- No force unwraps or `try!` on anything derived from input.
- Never log, print or put in an error message a value that came from a
  secret field.
- Text that came from a client is cleaned of control characters before a
  person sees it in a prompt or a table (`Printable`).
- Tests use made-up secrets. No test reads the developer's Keychain,
  clipboard or environment.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/),
  written for someone reading the history a year from now.
