# Contributing

Thanks for your interest in credvalet.

## Before you start

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[SECURITY.md](SECURITY.md). One rule shapes every change: no operation
offered to a client returns the value of a secret. A pull request that adds
such an operation will not be merged, however convenient it would be.

For anything beyond a small fix, open an issue first so we can agree on the
approach.

## Building and testing

You need Xcode 27 (Swift 6.4), the toolchain credvalet is built and tested
with. The [README](README.md#install) says what else may work.

```sh
swift build
swift test
```

The tests start real daemons on throwaway vaults and drive them with the
system's `curl`, `ssh-keygen`, `ssh-add` and `git`. They use made-up
secrets, a key file instead of the Keychain, and a stand-in for Touch ID.
Nothing in your Keychain, clipboard, `~/.ssh`, git configuration or
agents' settings is read or changed, and no test brings up a dialog.

To run one suite:

```sh
swift test --filter CredValetDaemonTests.ProxyTests
```

## Trying a change by hand

Run a daemon that keeps its data in a temporary directory:

```sh
export CREDVALET_HOME="$(mktemp -d /tmp/credvalet-dev-XXXXXX)"
swift run credvaletd --insecure-file-key --approve terminal
```

and in another terminal, with the same `CREDVALET_HOME`:

```sh
swift run credvalet status
printf 'sk-made-up-0123456789' | swift run credvalet add demo/example \
    --host https://httpbin.org --auth bearer --stdin
swift run credvalet http GET https://httpbin.org/bearer
```

`--insecure-file-key` stores the master key in a plain file.
`--approve terminal` asks in the daemon's terminal, `--approve all` says yes
to everything. These exist for development and tests. Never use them with
real secrets.

The app runs the same way, with the daemon inside it:

```sh
swift run CredValetApp --insecure-file-key --no-presence
```

`--no-presence` leaves out Touch ID. The app says in a yellow banner and in
the menu bar that it was started like this.

`--approve all` and `--no-presence` only work together with
`--insecure-file-key`. A vault whose key is in the Keychain is never served
with the checks off, and a change that makes that possible is a
vulnerability, not a convenience. `Tests/CredValetDaemonTests/GuardTests.swift`
holds the line.

Keep `CREDVALET_HOME` short. The daemon's socket lives in it, and a Unix socket
path is limited to about a hundred bytes.

## Looking at the app

An app in the menu bar is hard to see from a terminal, and a change to a
view should be looked at before it is sent. This draws every window of the
app into a PNG file:

```sh
CREDVALET_PICTURES=/tmp/credvalet-pictures swift test --filter WindowPictures
```

The windows are filled from a throwaway vault with made-up records and are
drawn off screen. Nothing appears on your display, nothing is captured
from it, and no permission is needed.

The two search panels paint no background of their own. On screen the
system's translucent material is behind them, and it takes its colour from
what is behind the window. Off screen nothing is, so their pictures have a
plain background. Look at those two on a real screen as well.

The pictures on the website are drawn the same way, from a vault of their
own: the keys of a made-up project, and an agent asking to use them.

```sh
CREDVALET_SITE_PICTURES=/tmp/credvalet-site swift test --filter testDrawTheSitePictures
```

What the agent asks for goes through the daemon's own decision: the rules,
the approval panel, the approvals that are kept and the log are the real
ones. The use itself is left out, so nothing is sent to a service and no
program is started.

If you change a view, look at its picture in light and dark, and attach
the ones that changed to your pull request. The pictures in the README
come from this tool.

To build the app as a bundle, the way a person would run it:

```sh
scripts/bundle-app.sh
```

The result is `build/CredValet.app`, signed for your Mac only. Nothing is
installed anywhere else. `scripts/build-cli.sh` does the same for
`credvalet` and `credvaletd`, in `build/cli`.

To install what you built, as a person would have it:

```sh
./install.sh --build --app   # the app
./install.sh --build         # or the two programs, with the daemon in the background
```

Give it `--prefix` and `--applications` to keep it away from an install
you use. `./install.sh --help` lists the rest.

## Making a release

The version is `Brand.version` in `Sources/CredValetCore/Brand.swift`.
Raise it, add the matching `## [<version>] - YYYY-MM-DD` section to
[CHANGELOG.md](CHANGELOG.md) (and keep `Sources/CredValetApp/Model/Changelog.swift`
in step — `swift test` checks both), commit, and push. Then, on a Mac that
has the Developer ID of the team `install.sh` names:

```sh
SIGN_IDENTITY="Developer ID Application: Name (TEAMID)" NOTARY_PROFILE=<name> scripts/release.sh --upload
```

This builds the app and the two programs for Apple silicon and Intel,
signs them, has Apple notarize them, makes the files in `dist/`, has
`install.sh` install them into a folder it throws away, and uploads them
as a draft release named `v<version>`. Look at the draft on GitHub and
publish it there. `install.sh` downloads from the latest published
release, so nothing changes for anybody before that.

Without `--upload` nothing is uploaded. `--adhoc` tries the script without
an identity. The head of the script says the rest, with how the profile
for notarizing is made, once.

Installed copies find a published release within a day and offer it. To
see that an older release takes the new one before anybody else does, run
the update against the files in `dist/` from a copy of the previous
release, installed under a prefix of its own:

```sh
credvalet update --from dist
```

It makes every check it makes on a download from GitHub, the signature
included, so it takes only files signed with the Developer ID. The same
checks run as a test on those files:

```sh
CREDVALET_RELEASE_FILES="$PWD/dist" swift test --filter testAPublishedReleaseIsTaken
```

## Where things are

| Path | What |
| --- | --- |
| `Sources/CredValetCore` | Models, vault format, policy, audit log, redaction, IPC messages. |
| `Sources/CredValetDaemon` | The service: socket, brokers, approvals. |
| `Sources/CredValetSSH` | ssh-agent protocol and OpenSSH keys. |
| `Sources/CredValetProxy` | The intercepting proxy. |
| `Sources/CredValetMCP` | MCP server, agent setup, paste guard. |
| `Sources/CredValetUpdate` | The look for a newer release, and the update. |
| `Sources/credvalet`, `Sources/credvaletd` | The command line tool and the headless daemon. |
| `Sources/CredValetApp` | The menu bar app. |

## Guidelines

- Never log, print or put in an error message a value that came from a
  secret field.
- Text that came from a client goes through `Printable.clean` before a
  person sees it.
- A change to where a secret can go, or to what a person is asked, comes
  with a test that shows the refusal as well as the success.
- A yes is worth what confirmed it. Anything new that a person can allow,
  store or change goes through the presence check in the daemon, not
  through a check in a view.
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
