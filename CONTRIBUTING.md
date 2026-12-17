# Contributing

Thanks for your interest in kasa.

## Before you start

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[SECURITY.md](SECURITY.md). One rule shapes every change: no operation
offered to a client returns the value of a secret. A pull request that adds
such an operation will not be merged, however convenient it would be.

For anything beyond a small fix, open an issue first so we can agree on the
approach.

## Building and testing

You need macOS 14 or later and a Swift 6 toolchain (Xcode 16 or later).

```sh
swift build
swift test
```

The tests start real daemons on throwaway vaults and drive them with the
system's `curl`, `ssh-keygen`, `ssh-add` and `git`. They use made-up
secrets, a key file instead of the Keychain, and a stand-in for Touch ID.
Nothing in your Keychain, clipboard, `~/.ssh` or git configuration is read
or changed.

To run one suite:

```sh
swift test --filter KasaDaemonTests.ProxyTests
```

## Trying a change by hand

Run a daemon that keeps its data in a temporary directory:

```sh
export KASA_HOME="$(mktemp -d /tmp/kasa-dev-XXXXXX)"
swift run kasad --insecure-file-key --approve terminal
```

and in another terminal, with the same `KASA_HOME`:

```sh
swift run kasa status
printf 'sk-made-up-0123456789' | swift run kasa add demo/example \
    --host https://httpbin.org --auth bearer --stdin
swift run kasa http GET https://httpbin.org/bearer
```

`--insecure-file-key` stores the master key in a plain file.
`--approve terminal` asks in the daemon's terminal, `--approve all` says yes
to everything. These exist for development and tests. Never use them with
real secrets.

Keep `KASA_HOME` short. The daemon's socket lives in it, and a Unix socket
path is limited to about a hundred bytes.

## Where things are

| Path | What |
| --- | --- |
| `Sources/KasaCore` | Models, vault format, policy, audit log, redaction, IPC messages. |
| `Sources/KasaDaemon` | The service: socket, brokers, approvals. |
| `Sources/KasaSSH` | ssh-agent protocol and OpenSSH keys. |
| `Sources/KasaProxy` | The intercepting proxy. |
| `Sources/KasaMCP` | MCP server, agent setup, paste guard. |
| `Sources/kasa`, `Sources/kasad` | The command line tool and the headless daemon. |
| `Sources/KasaApp` | The menu bar app. |

## Guidelines

- Never log, print or put in an error message a value that came from a
  secret field.
- Text that came from a client goes through `Printable.clean` before a
  person sees it.
- A change to where a secret can go, or to what a person is asked, comes
  with a test that shows the refusal as well as the success.
- Tests use made-up secrets. Build anything that looks like a real token at
  run time, so that secret scanners stay quiet.
- No force unwraps or `try!` on anything derived from input.
- New dependencies need a reason. This project holds people's keys, and
  every dependency is code they have to trust.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/).
  Say why in the body when the reason is not obvious from the change. Keep
  commits small enough to review one at a time.

## Reporting a vulnerability

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
