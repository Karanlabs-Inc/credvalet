# Contributing

Thanks for your interest in kasa.

## Before you start

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). One rule shapes every
change: no operation offered to a client returns the value of a secret. A
pull request that adds such an operation will not be merged, however
convenient it would be.

For anything beyond a small fix, open an issue first so we can agree on the
approach.

## Development

```sh
swift build
swift test
```

Run a throwaway daemon that keeps its data in a temporary directory:

```sh
export KASA_HOME="$(mktemp -d)"
swift run kasad --insecure-file-key --approve all &
swift run kasa status
```

`--insecure-file-key` stores the master key in a plain file and `--approve
all` skips approval prompts. Both exist for development and tests. Never use
them with real secrets.

## Guidelines

- Tests use made-up secrets and never read your Keychain or environment.
- Never log, print or put in an error message a value that came from a
  secret field.
- No force unwraps or `try!` on anything derived from input.
- New dependencies need a reason. This project holds people's keys; every
  dependency is code they have to trust.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/).
  Explain why in the body when the reason is not obvious from the change.

## Reporting a vulnerability

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
