# Security

kasa holds credentials, so we would rather hear about a problem early and
privately than read about it later.

> **Status.** kasa is early software. Nobody outside the project has
> reviewed it, and parts of it have only been exercised by its own tests.
> Read [Known limits](#known-limits) before you put a key in it that you
> could not afford to rotate.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the **Security** tab of
the repository and choose **Report a vulnerability**. Please do not open a
public issue for anything that could expose a secret.

Include what you did, what you expected and what happened. A proof of
concept helps. Use made-up secrets in anything you send.

## The promise

kasa makes one narrow promise:

> No operation offered to a client returns the value of a stored secret.

A client is anything that talks to the daemon: the `kasa` command, the MCP
server, a program that opens the socket itself. Clients can search records,
ask for work to be done with a credential, and send new secrets in. A
stored value leaves the daemon in two directions only: toward the
destination it was stored for, and onto a person's screen in the app after
they have proved they are there.

You can check the first half by reading one file, the list of operations in
[`Sources/KasaCore/IPC/Messages.swift`](Sources/KasaCore/IPC/Messages.swift).

## Who kasa defends against

The adversary is an AI agent that runs as you, on your Mac, with a shell. It
may be following instructions that someone planted in a web page, an issue
or a dependency. It can read every file you can read, start any program and
connect to the daemon's socket.

It is assumed that it cannot:

- produce your fingerprint or type your login password,
- attach a debugger to a program signed with the hardened runtime,
- read a Keychain item whose access list names another program.

kasa does not defend against root, a modified operating system, someone at
your unlocked Mac, or malware that is not bound by the three points above.

## Two strengths of "cannot read"

How well a secret is kept from an agent depends on how it is used. kasa has
two kinds of use, and it matters which one you are looking at.

### Withheld: the value never reaches the agent's side

| Use | Who holds the secret |
| --- | --- |
| `kasa http` | The daemon makes the request and returns the answer. |
| `kasa run` through the proxy | The command holds a placeholder. The daemon puts the value into requests to the record's own hosts. |
| `kasa ssh`, `kasa git-signing` | The daemon's SSH agent signs. The private key is never sent anywhere. |

Here the agent has nothing to extract. What remains is what the destination
does with the credential, which the next section is about.

### Hidden: the value is inside a program the agent chose

`kasa run` in environment mode puts the value into the environment of the
command, because some programs need it there. The daemon starts the command
itself, so the value does not pass through the agent's own process, and it
removes the value and its common encodings from the command's output.

That keeps a key out of a transcript by accident. It does not stop an agent
that is trying: the command can write the value to a file, or print it in a
form the filter does not know. The approval prompt says so in as many
words. If a key must never be exposed this way, add it with `--no-env`. It
can then only be used through `kasa http` and the proxy.

## What an approval means

- **An approved use can be a bad use.** An agent that may call an API with
  your key can do whatever that key allows. Give kasa narrowly scoped keys
  and use rules for anything that costs money or deletes things.
- **A command line is not a promise.** The prompt for `kasa run` shows the
  program that will be started and its arguments. What the program does
  with the value is up to the program.
- **Rules see the method, the host and the path.** They do not see the
  query string or the body. `allow POST /v1/messages` allows every message.
- **"For a while" has a scope.** A remembered approval covers one record,
  one requester and one kind of use, for four hours by default. An approval
  given for requests does not cover handing the value to a program. An
  approval for an SSH key covers one purpose, such as logging in as one
  user.
- **Who is asking is a label.** The daemon works out the requester from the
  process tree: the agent process it descends from, or the nearest shell.
  This is there to make prompts readable and to keep one terminal's
  approvals away from another. A program can arrange to look like a
  different requester. It then has no approvals at all and is asked again.
  Nothing is offered to a "person" that is refused to an agent, except in
  the app, which talks to the daemon inside its own process and checks your
  fingerprint.

## What counts as a vulnerability

- An operation, command or MCP tool that returns a secret value.
- A way to make the daemon or the proxy send a secret to a host the record
  does not list, or to put it somewhere in a request that the record's
  recipe does not name.
- A way to add or change a record's hosts, recipe, level or rules, or to
  replace a secret, without a person approving it.
- A way to get an approval that a person did not give, or to use one beyond
  its scope.
- A way to read the master key or the decrypted vault from another process
  running as the same user, against a signed release build.
- Secret values in logs, error messages, prompts or the audit log.
- A change to the audit log that `kasa audit verify` does not notice.

## What does not count

- An agent misusing access that a person approved.
- Getting a value out of a command that received it in its environment.
  See [Hidden](#hidden-the-value-is-inside-a-program-the-agent-chose).
- Attacks that need root, a modified operating system or physical access to
  an unlocked Mac.
- Development switches behaving as documented: `--insecure-file-key` keeps
  the master key in a plain file, `--approve all` answers yes to
  everything.
- A build made with `swift build`. See the first of the known limits.

## Known limits

These are the places where kasa is weaker than it looks, or where it has
not been proven yet.

**Builds and the master key**

- The protection of the master key rests on code signing. A release build
  is meant to be signed with the hardened runtime, so that other programs
  cannot attach to it, and its Keychain item is tied to that signature. A
  build you make yourself with `swift build` has neither. On a Mac with
  developer tools, a program running as you can attach to it and read its
  memory.
- The Keychain access list was written against the documentation. How it
  behaves with a notarized release has not been verified yet.
- With `--insecure-file-key` any program running as you can read the key.

**Commands started by the daemon**

- `kasa run` starts the command from the daemon, not from the program that
  asked. The command therefore runs outside any sandbox the agent is in,
  and macOS may attribute it to Kasa when it decides about privacy
  permissions. Do not give Kasa permissions such as Full Disk Access, and
  do not let an agent reach kasa's socket from a sandbox you rely on.
- Records at the `open` level can be used without anyone being asked. That
  includes starting commands with them.
- Masking a value in a command's output works for values of six
  characters or more. Shorter ones would match by chance all the time.

**The proxy**

- A program has to honour the proxy variables and the certificate file it
  is given. curl, git, Python (urllib and requests), Node 26 and Deno were
  tested and work. Go programs on macOS do not: they verify certificates
  with the system and ignore the file. Neither does the Ruby that ships
  with macOS. kasa prints a hint when a command fails without having used
  the proxy. Use `kasa http` or environment mode for such programs.
- The secret is put in only where the record's recipe names a place:
  headers, a Basic credential, query parameters, the start of the path. A
  placeholder in a request body is sent as it is.
- Removing a secret from responses is protection against echoes. It finds
  the value and its usual encodings. A service that hands the key back in
  another form is not caught.
- HTTP/1.1 only. WebSocket connections are not available on requests that
  carry a secret.

**SSH**

- The agent signs two things: logins and `ssh-keygen -Y sign` style
  signatures, which is what git uses. Everything else is refused.
- An approval for a login names the user, not the server. kasa does not
  yet tie a signature to the server it is for.
- Keys protected by a passphrase cannot be imported as they are. Password
  logins are not handled.
- Forwarding kasa's agent to a server (`ssh -A`) lets that server ask for
  signatures. They go through the same approvals, and with a remembered
  approval that means without a prompt.

**The machine**

- kasa protects what is stored. It cannot protect a secret while you are
  typing it into something else. A program running as you can put its own
  socket where kasa's is and receive what the command line tool sends, or
  show a window that looks like Kasa's. The command line tool does not
  verify the daemon yet. Enter new secrets in the app when that matters.
- The terminal prompts of `kasad --approve terminal` are for development.
  Another program running as you can write to that terminal and change
  what the question appears to be.
- An agent running as you can delete or damage the vault file and the
  audit log. kasa notices a damaged log, and it cannot stop the damage.
  Keep a backup of the vault directory.
- `--clipboard` takes a new secret from the clipboard and clears it. A
  clipboard manager may have kept a copy before that.
- A value shown in the app is on your screen. Anything that can record the
  screen can see it.
- The audit log holds no secrets. It does hold record names, hosts, paths
  and command lines, and any program running as you can read the file.

## Design

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes how the pieces fit
together and where each of these decisions is made in the code.
