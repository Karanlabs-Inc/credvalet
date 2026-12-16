# Architecture

kasa is a local credential vault for people who work with AI coding agents.
A person keeps API keys, tokens, SSH keys and server details in one place.
An agent can ask kasa to *use* a credential on its behalf. It cannot ask kasa
to *show* one.

This document describes how the pieces fit together and which guarantees each
piece gives. The security reasoning is in [SECURITY.md](../SECURITY.md).

## The rule everything follows

> No operation offered to a client returns the value of a secret.

Clients are the `kasa` command, the MCP server, and anything else that
connects to the daemon's socket. They can search metadata, ask for work to be
done with a credential, and send new secrets in. The only way a stored value
leaves the service is toward the destination it was stored for, or onto a
person's screen after they authenticate in the app.

A reviewer can check this rule by reading one file: the list of IPC
operations in `Sources/KasaCore/IPC/Messages.swift`.

## Who we defend against

The adversary is an AI agent running as the same macOS user, with a shell,
which may be following injected instructions. It can read any file the user
can read, run any program, and connect to the daemon's socket.

It cannot produce a fingerprint, cannot attach a debugger to a
hardened-runtime process, and cannot read Keychain items whose access list
names another program.

We do not defend against root, against a compromised operating system, or
against misuse of access that a person approved. An agent that may call an
API with your key can do whatever that key allows. Scoping, approvals and the
audit log exist to keep that visible and bounded.

## Components

```
            people                         agents
              │                               │
      ┌───────▼────────┐              ┌───────▼────────┐
      │  Kasa.app (UI) │              │  kasa (CLI)    │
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
| `KasaMCP` | MCP server over stdio. A client of the daemon like the CLI. |
| `kasa` | Command-line tool. |
| `kasad` | Headless daemon for development, CI and servers. |
| `KasaApp` | Menu bar app. Hosts the daemon in its own process and provides the UI. |

`KasaSSH` and `KasaProxy` know nothing about records or policy. The daemon
plugs into them through a small protocol each, described below. This keeps
the code that touches the network and the code that parses untrusted bytes
small enough to review.

## Data model

A **record** is one credential plus what is needed to use it.

- `ref`: its address, a path such as `layerten/anthropic/prod`. Written
  `kasa://layerten/anthropic/prod` where a URL reads better.
- `kind`: `apiKey`, `token`, `login`, `server`, `sshKey`, `privateKey`,
  `database`, `recoveryCodes` or `custom`.
- `fields`: named values. A field is either plain (host name, user name,
  port, notes) or secret (the key, the password). Clients can read plain
  fields. They can learn that a secret field exists, never what it holds.
- `service`, `environment`, `tags`: for finding it again.
- `hosts`: where its secret may be sent, as host patterns.
- `auth`: how the secret is attached to a request (header, query parameter,
  path prefix, basic auth).
- `level`: `open`, `standard`, `strict` or `offLimits` (see Approvals).
- `rules`: optional per-request rules: method and path pattern mapped to
  allow, ask, or deny.
- `writeOnce`: if set, not even the app will display the value again.

`hosts`, `auth`, `level` and `rules` decide where a secret may go. Changing
them through the socket always needs a person's approval, because an agent
that could repoint `hosts` could send a key anywhere.

## Storage

The vault is one file, encrypted as a whole with ChaCha20-Poly1305 under a
256-bit master key. Inside it, each secret field is sealed again with a key
derived from the master key and the field's identity, so the service holds
ciphertext in memory until the moment a value is needed.

Where the master key lives depends on the build:

| Provider | Used by | Protection |
| --- | --- | --- |
| Keychain | the app and `kasad` by default | The item's access list names the signed program. Other programs trigger a system password prompt. |
| Key file | tests and `--insecure-file-key` | File permissions only. For development. |

Writes are atomic (write to a temporary file, then rename).

## IPC

Clients talk to the daemon over a Unix domain socket in the vault directory,
mode `0600`. A message is a 4-byte big-endian length followed by JSON. File
descriptors travel alongside the first message with `SCM_RIGHTS` when an
operation needs the client's terminal or files.

Operations fall into four groups:

- **Read metadata**: `find`, `describe`, `status`, `grants`, `audit`.
- **Use**: `run`, `http`, `check`, `sshInfo`.
- **Send in**: `add`, `setSecret`, `importRecords`, `requestSecret`.
- **Manage**: `edit`, `remove`, `revokeGrant`.

None of them has a response field that carries a secret value.

## Ways to use a secret

### `kasa http`: the daemon makes the request

The client names a record and describes a request. The daemon checks the
host against the record's `hosts`, evaluates rules and approvals, attaches
the secret as `auth` describes, sends the request itself, and returns the
response with any echo of the secret removed. The client never holds the
secret. Redirects are returned, not followed.

### `kasa run`: a command that needs a secret in its environment

Some secrets must be present inside a process: a signing secret, a database
URL, a tool that does not go through the proxy. For these the daemon starts
the command itself and puts the values in the child's environment. The
client passes its terminal or pipes to the daemon; values never cross the
socket.

The command was chosen by the client, so this path only keeps a secret out
of sight by default: the daemon removes the value, and common encodings of
it, from the child's output. A client determined to extract the value can
transform it before printing. The approval prompt shows the exact command
for that reason, and records can be barred from this path altogether.

### Proxy: a command that calls an API

When the secret is bound to hosts and has an `auth` recipe, `kasa run` gives
the child a placeholder instead of the value, and environment variables that
route its traffic through the local proxy. The proxy replaces the
placeholder with the value only in the places the recipe names and only in
requests to the record's hosts. Traffic to other hosts is tunnelled without
being opened. The child, and therefore the agent, only ever holds the
placeholder.

### SSH agent

SSH keys stay in the vault. The daemon serves the ssh-agent protocol on its
own socket and signs on request. `kasa ssh <server>` runs the system `ssh`
with that socket, and with the host, user and port from the server record.

## Approvals and grants

Each record has a level:

| Level | Agent use |
| --- | --- |
| `open` | Allowed. Logged. |
| `standard` | A person approves once; the approval lasts for a while for that requester. |
| `strict` | A person approves every use. |
| `offLimits` | Never. The record is not listed to clients. |

An approval is a **grant**: a record, a requester, and an expiry. Grants are
listed in the app and can be revoked at any time.

The daemon asks an `Approver` for decisions. The app's approver shows a
window naming the requester, the action (command and directory, or method
and URL) and the records, and authenticates with Touch ID. `kasad` uses a
policy approver configured at start, for tests and servers.

The **requester** is derived from the process that connected: the daemon
walks up the process tree and looks for a known agent. This labels prompts
and log entries and scopes grants. It is not relied on for security: nothing
is offered to a "human" client that is withheld from an agent.

## Audit log

Every use, change and denial appends one JSON line: time, requester,
operation, records, target, outcome. Entries are chained with an HMAC keyed
from the master key, so edits and removals inside the file are detectable
with `kasa audit verify`. The log contains no secret values.

## Module contracts

### KasaSSH

The daemon needs:

```swift
/// A process that connected to the agent socket.
public struct SSHAgentPeer: Sendable {
    public let processIdentifier: pid_t?
}

public struct SSHAgentIdentity: Sendable {
    public let publicKeyBlob: Data   // SSH wire-format public key
    public let comment: String
}

/// Supplied by the daemon. Decides which keys a peer sees and performs
/// signatures after its own approval checks.
public protocol SSHAgentBackend: Sendable {
    func identities(for peer: SSHAgentPeer) async -> [SSHAgentIdentity]
    /// Returns the SSH signature blob, or throws to refuse.
    func sign(data: Data, publicKeyBlob: Data, flags: UInt32, peer: SSHAgentPeer) async throws -> Data
}

public final class SSHAgentServer {
    public init(socketPath: String, backend: SSHAgentBackend)
    public func start() throws
    public func stop()
}

/// A parsed private key that can sign.
public struct SSHPrivateKey: Sendable {
    public init(openSSH text: String) throws         // unencrypted openssh-key-v1
    public static func generateEd25519(comment: String) -> SSHPrivateKey
    public var algorithm: String { get }             // "ssh-ed25519", ...
    public var comment: String { get }
    public var publicKeyBlob: Data { get }
    public var authorizedKey: String { get }         // "ssh-ed25519 AAAA… comment"
    public var fingerprint: String { get }           // "SHA256:…"
    public var openSSHRepresentation: String { get } // for storage in the vault
    public func signature(for data: Data, flags: UInt32) throws -> Data
}
```

Key types: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `ssh-rsa` (signing
with `rsa-sha2-256` and `rsa-sha2-512`). Messages handled: request
identities, sign request; everything else answers failure. Input from the
socket is untrusted: bounded message size, no crashes on malformed frames.

### KasaProxy

The daemon needs:

```swift
public struct ProxyConnection: Sendable {
    /// Password of the `Proxy-Authorization` header, which identifies the
    /// `kasa run` session. Nil if absent.
    public let sessionToken: String?
}

public struct ProxyRequestHead: Sendable {
    public var method: String
    public let scheme: String        // "https" or "http"
    public let host: String
    public let port: Int
    public var path: String          // origin-form, including the query
    public var headers: [(name: String, value: String)]
}

public enum ProxyConnectDecision: Sendable {
    case intercept                   // terminate TLS and inspect requests
    case tunnel                      // relay bytes untouched
    case deny(status: Int, reason: String)
}

public enum ProxyRequestVerdict: Sendable {
    /// Forward this head. Byte strings in `redact` are removed from the
    /// response before it reaches the client.
    case forward(ProxyRequestHead, redact: [Data])
    case deny(status: Int, reason: String)
}

/// Supplied by the daemon. Holds all knowledge of records and rules.
public protocol ProxyPolicy: Sendable {
    func decideConnect(host: String, port: Int, connection: ProxyConnection) async -> ProxyConnectDecision
    func evaluate(_ head: ProxyRequestHead, connection: ProxyConnection) async -> ProxyRequestVerdict
    func completed(_ head: ProxyRequestHead, status: Int?, connection: ProxyConnection)
}

public final class CertificateAuthority: Sendable {
    /// Loads the CA from `store`, creating it on first use.
    public init(store: CertificateAuthorityStore) throws
    public var certificatePEM: String { get }
}

public protocol CertificateAuthorityStore: Sendable {
    func load() throws -> Data?      // opaque blob, nil if none yet
    func save(_ blob: Data) throws
}

public final class InterceptingProxy {
    public init(authority: CertificateAuthority, policy: ProxyPolicy, configuration: ProxyConfiguration)
    public func start() async throws -> Int   // port bound on 127.0.0.1
    public func stop() async throws
}
```

Rules the proxy enforces itself, whatever the policy says:

- It listens on the loopback interface only.
- An intercepted request is sent to the host and port of the `CONNECT` it
  arrived on. A `Host` header that disagrees is rejected.
- The upstream certificate is verified against the system trust store, with
  the host name. There is no switch to turn this off. Tests may add roots.
- Request and response bodies are streamed, not buffered, and never logged.

## Conventions

- Swift 6 toolchain, language mode 5, macOS 14 or later.
- No force unwraps or `try!` on anything derived from input.
- Never log, print or put in an error message a value that came from a
  secret field.
- Tests use made-up secrets. No test reads the developer's Keychain or
  environment.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/),
  written for someone reading the history a year from now.
