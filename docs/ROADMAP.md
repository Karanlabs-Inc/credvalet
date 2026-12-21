# Roadmap

Where credvalet is, and what comes next. Nothing here is a promise or a date.

## What exists today

Version 0.2, macOS only: a signed and notarized release, or a build of your
own.

- **The vault.** API keys, tokens, logins, recovery codes, SSH keys,
  private keys, servers and free notes, grouped by project, service and
  environment. Encrypted on disk. A level per record: open, standard,
  strict or closed to agents.
- **Using a secret without holding it.** `credvalet http` makes the request.
  `credvalet run` starts a command behind a proxy that swaps a placeholder for
  the key on the way to the key's own service. `credvalet ssh` and
  `credvalet git-signing` sign with keys that stay in the vault.
- **Using a secret inside a program**, when nothing else will do: the
  value goes into the command's environment and is masked in its output.
- **Approvals.** A person approves a use once, for a while, or every time.
  Sessions grant what a long task needs in one question. Rules allow, ask
  about, block or rate-limit requests by method and path, per record or
  for everything.
- **Bringing secrets in.** `.env` import with a manifest that is safe to
  commit, saving from the clipboard, and a prompt the person types into,
  so a new key never passes through an agent.
- **For agents.** An MCP server, a setup command that writes rules and
  settings for the agents it finds, and a hook that stops a pasted key
  from entering a conversation. `credvalet mcp-keys` moves the keys that
  an agent's other MCP servers keep in its settings file into the vault.
- **The life of a key.** An expiry date and the last use with each record,
  `credvalet review` for what has expired, is about to, or is no longer
  used, and `credvalet test` to ask a service whether a key still works.
- **For people.** A menu bar app to search, copy, edit and approve, with
  Touch ID. An audit log that shows who used what and notices tampering.
- **Installing and updating.** `install.sh` installs a release with one
  command. The app and `credvalet update` say when there is a newer one and
  install it when told to.

## Next

Roughly in this order.

1. **Easier to install.** A Homebrew cask, and start at login for the app.
2. **Verification on a release build.** Touch ID, the approval window and
   the keychain were tried by hand on one Mac, with a local build.
   [SECURITY.md](../SECURITY.md#known-limits) says what was tried. Still
   open: what the keychain asks when a release replaces the one before it,
   the password in place of a finger, a Mac without Touch ID, and **Update
   Now** in the app.
3. **A command line tool that knows its daemon.** Before it sends a new
   secret, check the code signature of the process on the other end of
   the socket.
4. **Commands started by the daemon.** Tell the person when the program
   asking runs in a sandbox, and stop macOS from attributing started
   commands to CredValet for privacy permissions.
5. **SSH approvals that name the server.** Use OpenSSH's host-bound
   signatures and the known hosts of a server record, so that "log in as
   root" becomes "log in to web1 as root".
6. **Older Go programs behind the proxy.** Since Go 1.27 a Go program accepts
   the certificate file, if its own module asks for Go 1.27. For programs
   built with Go 1.27 from an older module a setting in the command's
   environment does the same, which `credvalet run` could set by itself. What
   was built with an earlier Go needs a new build.
7. **Rules that see more.** Query parameters in rules and prompts. Body
   matching for JSON requests where it can be done without buffering.
8. **An audit log that cannot be set back.** Keep the end of the chain
   where another program cannot put an older one in its place: the
   keychain of a signed build. Record a change before it is made, the way
   a use is, and have `credvalet audit verify` point out the notes about
   missing entries.
9. **HTTP/2** in the proxy.

## Later

- OAuth connections: credvalet holds the refresh token and hands out nothing.
- A Linux daemon and proxy, for agents that run on servers, in sandboxes
  and in CI.
- Other places to keep secrets: 1Password and Bitwarden as backends.
- Database connections that do not expose the password.
- Libraries for programs that want to ask credvalet directly, and a local HTTP
  API.
- Browser autofill, a browser extension, email aliases.
- Moving a vault to another Mac as one encrypted file.

## Not planned

- Team features: shared vaults, roles, single sign-on. credvalet is one
  person's vault on one person's machine.
- A hosted service. Your keys do not leave your Mac.
