# kasa

A local credential vault for people who work with AI coding agents.

Keep your API keys, tokens, SSH keys and server details in one place. Tell
your agent *"use the Anthropic key of project X"* and it can. What it cannot
do is read the key.

> **Status: early development.** Not ready for real secrets yet.

## Building

```sh
swift build
swift test
```

Requires macOS 14 or later and a Swift 6 toolchain.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
