## Summary

<!-- What changed and why. Link any related issue, e.g. Closes #123. -->

## How it was tested

<!-- Commands run (`swift test`, targeted suites, manual runs against a throwaway `CREDVALET_HOME`). -->
<!-- If a view changed, attach light and dark screenshots from `CREDVALET_PICTURES=/tmp/credvalet-pictures swift test --filter WindowPictures`. -->

## Checklist

- [ ] No operation offered to a client returns the value of a stored secret (see [SECURITY.md](SECURITY.md)).
- [ ] No secret value is logged, printed, or included in error messages; client-supplied text shown to a person goes through `Printable.clean`.
- [ ] Changes to where a secret can go, or to what a person is asked, include tests covering both refusal and success.
- [ ] Any new allow, store, or change action goes through the presence check in the daemon, not only a view.
- [ ] Tests use made-up secrets (and construct realistic token shapes at run time so secret scanners stay quiet).
- [ ] `swift build` and `swift test` pass locally.
- [ ] User-facing changes are noted under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) (when applicable).
- [ ] Commits follow [Conventional Commits](https://www.conventionalcommits.org/).
