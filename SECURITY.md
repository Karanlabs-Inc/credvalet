# Security

kasa holds credentials, so we would rather hear about a problem early and
privately than read about it later.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the **Security** tab of
the repository and choose **Report a vulnerability**. Please do not open a
public issue for anything that could expose a secret.

Include what you did, what you expected and what happened. A proof of
concept helps. Use made-up secrets in anything you send.

## What counts

The promise kasa makes is narrow, and reports against it are the ones we
care about most:

> A client of the daemon cannot obtain the value of a stored secret.

Examples that count:

- An IPC operation, CLI command or MCP tool that returns a secret value.
- A way to make the daemon or the proxy send a secret to a host the record
  does not list.
- A way to change a record's hosts, auth recipe, level or rules without a
  person approving it.
- A way to read the master key or the decrypted vault from another process
  running as the same user, on a signed release build.
- Secret values appearing in logs, error messages or the audit log.

## What does not count

- An agent misusing access a person approved. A key that may be used to call
  an API can be used to call it badly. Use narrowly scoped keys, the
  `strict` level and per-request rules for anything that matters.
- Extracting a secret from a command started with `kasa run` when that
  secret was injected into the command's environment. That path hides values
  by default and is documented as such. The proxy and `kasa http` are the
  paths that withhold them.
- Attacks that need root, a modified operating system, or physical access to
  an unlocked Mac.
- Development modes (`--insecure-file-key`, `--approve all`) behaving as
  documented.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design this policy
follows from.
