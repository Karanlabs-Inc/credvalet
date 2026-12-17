# Architecture

kasa is a local credential vault for people who work with AI coding agents.
A person keeps API keys, tokens, SSH keys and server details in one place.
An agent can ask kasa to *use* a credential on its behalf. It cannot ask kasa
to *show* one.

This document describes how the pieces fit together and where each decision
is made in the code. What kasa defends against, and where it stops, is in
[SECURITY.md](../SECURITY.md).

## The rule everything follows

> No operation offered to a client returns the value of a secret.

Clients are the `kasa` command, the MCP server, and anything else that
connects to the daemon's socket. They can search metadata, ask for work to be
done with a credential, and send new secrets in. A stored value leaves the
service toward the destination it was stored for, or onto a person's screen
after they authenticate in the app.

A reviewer can check this rule by reading one file: the list of operations in
`Sources/KasaCore/IPC/Messages.swift`.

## Components

```
            people                         agents
              │                               │
      ┌───────▼────────┐              ┌───────▼────────┐
      │  Kasa.app      │              │  kasa (CLI)    │
      │  menu bar,     │              │  kasa mcp      │
      │  approvals,    │              └───────┬────────┘
      │  Touch ID      │                      │ Unix socket
      └───────┬────────┘                      │ (no secret values)
              │ in-process                    │
      ┌───────▼───────────────────────────────▼────────┐
      │                 KasaDaemon                      │
      │  vault · policy · approvals · audit             │
      │  ┌───────────┬───────────┬──────────┬────────┐ │
      │  │ run broker│ http      │ ssh agent│ proxy  │ │
      │  │           │ broker    │ (KasaSSH)│(Kasa-  │ │
      │  │           │           │          │ Proxy) │ │
      │  └─────┬─────┴─────┬─────┴────┬─────┴───┬────┘ │
      └────────┼───────────┼──────────┼─────────┼──────┘
               ▼           ▼          ▼         ▼
          child process  the API   ssh client  the API
```

| Target | Role |
| --- | --- |
| `KasaCore` | Models, vault format, policy, audit log, redaction, IPC messages and client. Foundation and CryptoKit only. |
| `KasaDaemon` | The service. Owns the master key and the decrypted vault, serves the socket, runs the brokers, asks for approvals. |
| `KasaSSH` | ssh-agent protocol server and OpenSSH key handling. No dependency on the rest. |
| `KasaProxy` | Intercepting forward proxy built on SwiftNIO. No dependency on the rest. |
| `KasaMCP` | MCP server over stdio, agent setup, and the paste guard. A client of the daemon like the CLI. |
| `kasa` | Command-line tool. |
| `kasad` | Headless daemon for development and tests. Also the program that starts commands for `kasa run`. |
| `KasaApp` | Menu bar app. Hosts the daemon in its own process and provides the UI. |

`KasaSSH` and `KasaProxy` know nothing about records or policy. The daemon
plugs into each through one protocol (`SSHAgentBackend`, `ProxyPolicy`).
This keeps the code that parses untrusted bytes small enough to review, and
separate from the code that knows what a secret is.

## Data model

A **record** is one credential plus what is needed to use it
(`Sources/KasaCore/Model/Record.swift`).

- `ref`: its address, a path such as `layerten/anthropic/prod`. Written
  `kasa://layerten/anthropic/prod` where a URL reads better.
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
- `writeOnce`: if set, not even the app displays the value again.

`hosts`, `auth`, `level` and `rules` decide where a secret may go. Changing
them through the socket always needs a person's approval, because an agent
that could repoint `hosts` could send a key anywhere.

For well-known services the catalog (`Sources/KasaCore/Catalog`) fills in
hosts, recipe and the usual variable name, so `kasa add myapp/anthropic` is
enough.

## Storage

Everything lives in one directory, `~/Library/Application Support/kasa`
unless `KASA_HOME` says otherwise.

| File | Holds |
| --- | --- |
| `vault.kasa-vault` | The records. Encrypted as a whole with ChaCha20-Poly1305. |
| `audit.jsonl`, `audit.head` | The audit log and the end of its chain. |
| `proxy-ca.sealed` | The proxy's certificate authority, sealed with the master key. |
| `kasa-ca.pem`, `ca-bundle.pem` | That authority's certificate, alone and after the system's roots. Public. |
| `kasa.sock`, `ssh-agent.sock` | The daemon's socket and its SSH agent. Mode `0600`. |

Inside the vault each secret field is sealed again, with a key derived from
the master key and the field's own salt. The daemon holds ciphertext in
memory until the moment a value is needed, and `Vault.revealValue` is the
only place where it becomes plaintext. Every purpose (vault file, field,
audit log, proxy authority) gets its own key through HKDF.

Where the 256-bit master key lives depends on how the daemon was started:

| Provider | Used by | Protection |
| --- | --- | --- |
| Keychain | the app, and `kasad` by default | The item's access list names the signed program. Other programs make macOS ask for the login password. |
| Key file | tests and `--insecure-file-key` | File permissions only. For development. |

If a vault exists and its key does not, the daemon stops. It never makes a
new key for an old vault.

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

All decisions go through `Policy.decide` in `KasaCore`, a pure function. In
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
- A **session** (`kasa session start`) creates grants for several records
  with one question, for a task that will need them for a while.
- Grants live in memory. Restarting the daemon ends them.

The **requester** is derived from the process that connected
(`ProcessInspector`). The daemon walks up the process tree. If it finds a
known agent, the requester is that agent's process. Otherwise the scope is
the nearest shell. A command started by `kasa run` counts as the requester
that asked for it. This scopes grants and makes prompts readable. It is not
a security boundary: a program that hides its ancestry gets a scope of its
own with no grants.

The daemon asks an `Approver` for decisions. The app's approver shows a
window that names the requester, the action and the records, and checks
that a person is there. `kasad` has a terminal approver and two fixed ones
(`--approve none`, `--approve all`) for tests.

## Ways to use a secret

### `kasa http`: the daemon makes the request

The client names a record and describes a request. The daemon checks the
host, evaluates rules and approvals, attaches the secret as the recipe
says, sends the request and returns the response with echoes of the secret
removed (`HTTPBroker`). A client may not supply the header the credential
goes in. Redirects are returned, not followed.

### `kasa run`: a command with secrets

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
- removes echoes of the secret from the response.

The command's approval covers the record's level for all of its requests.
Rules that deny or ask still apply to each one. The session ends with the
command.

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

`kasa ssh <server>` runs the system `ssh` with that socket and with the
host, user and port of a server record. `kasa git-signing <key>` points
git's SSH signing at the same agent.

## The app

The menu bar app hosts the daemon in its own process. It does not use the
socket: it calls `OwnerAccess`, which offers what clients are refused.
Showing or copying a value checks that a person is present
(`PresenceChecker`, Touch ID or the login password), reads the record again
and writes to the audit log. Records that are write-once are not shown.

## Audit log

Every use, change and refusal appends one JSON line: time, requester,
operation, records, target, outcome. Entries are chained with an HMAC keyed
from the master key, and the end of the chain is kept beside the log, so
edits and removals are found by `kasa audit verify`. The log contains no
secret values.

## Module contracts

### KasaSSH

`SSHAgentServer` listens on a socket and hands requests to an
`SSHAgentBackend` supplied by the daemon: which identities a peer sees, and
whether to sign. `SSHPrivateKey` and `SSHPublicKey` read and write the
OpenSSH formats and sign.

Key types: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521` and `ssh-rsa`
(signing with `rsa-sha2-256` and `rsa-sha2-512`). The server answers
identity and signing requests and refuses everything else. Input from the
socket is untrusted: message sizes are bounded and malformed frames end the
connection.

### KasaProxy

`InterceptingProxy` takes a `CertificateAuthority` and a `ProxyPolicy`. The
policy decides what happens to a `CONNECT` (intercept, tunnel or deny) and
what each intercepted request becomes. Whatever the policy says, the proxy:

- listens on the loopback interface only,
- sends a request to the host and port of the connection it arrived on,
  and rejects a `Host` header that disagrees,
- verifies the origin's certificate, with no switch to turn that off,
- builds what the origin receives from parsed parts, never from the
  client's bytes, and rejects ambiguous body framing,
- streams bodies and logs nothing.

`Sources/KasaProxy/README.md` describes the path of a request in detail.

## Conventions

- Swift 6 toolchain, language mode 5, macOS 14 or later.
- No force unwraps or `try!` on anything derived from input.
- Never log, print or put in an error message a value that came from a
  secret field.
- Text that came from a client is cleaned of control characters before a
  person sees it in a prompt or a table (`Printable`).
- Tests use made-up secrets. No test reads the developer's Keychain,
  clipboard or environment.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/),
  written for someone reading the history a year from now.
