# Security

credvalet holds credentials, so we would rather hear about a problem early and
privately than read about it later.

> **Status.** credvalet is early software. Nobody outside the project has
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

credvalet makes one narrow promise:

> No operation offered to a client returns the value of a stored secret.

A client is anything that talks to the daemon: the `credvalet` command, the MCP
server, a program that opens the socket itself. Clients can search records,
ask for work to be done with a credential, and send new secrets in. A
stored value leaves the daemon in two directions only: toward the
destination it was stored for, and onto a person's screen or clipboard in
the app, after they have proved they are there.

You can check the first half by reading one file, the list of operations in
[`Sources/CredValetCore/IPC/Messages.swift`](Sources/CredValetCore/IPC/Messages.swift).

## Who credvalet defends against

The adversary is an AI agent that runs as you, on your Mac, with a shell. It
may be following instructions that someone planted in a web page, an issue
or a dependency. It can read every file you can read, start any program and
connect to the daemon's socket. It may also be able to move the pointer,
click and type into windows, the way tools that operate a computer for you
do.

It is assumed that it cannot:

- produce your fingerprint or type your login password,
- attach a debugger to a program signed with the hardened runtime,
- read a Keychain item whose access list names another program.

credvalet does not defend against root, a modified operating system, someone at
your unlocked Mac, or malware that is not bound by the three points above.

## What counts as a person

A click can be produced by a program. So can a `y` typed into a terminal.
For a vault whose master key is in the keychain, credvalet therefore takes one
thing as proof that a person is there: Touch ID, or the login password
where no fingerprint can be read. macOS asks for it in its own dialog,
which says what is being confirmed.

It is asked for:

- every yes to a request: in the app's panel, after a `y` on the
  terminal of `credvaletd`, and after a click in the dialog of a
  `credvaletd` that runs in the background,
- a value typed into the app's prompt or taken from the clipboard there,
  or typed into the dialog of a `credvaletd` in the background, before it
  is stored,
- every change made in the app's own windows: adding, editing and deleting
  a record, replacing a secret, adding and removing a rule, changing how
  long approvals last,
- showing a value in the app, and copying one.

It is not asked for saying no, for ending approvals, or for looking at
records without their values. None of these takes anything out of the
vault or widens what an agent may do.

**The checks cannot be switched off for such a vault.** The switches that
leave them out, `--no-presence` of the app and `--approve all` of `credvaletd`,
are refused unless the master key is kept in a file
(`--insecure-file-key`). The refusal comes before the keychain is asked
for anything. A vault whose key is in the keychain cannot be opened with a
key file, so there is no way round through that switch. It makes no
difference who starts the daemon: you in a terminal, a program, or macOS
at login (`credvalet service install`).

**An answer counts for the request it was given to.** A yes or a typed
value is applied to the request that was on screen when it was given, and
dropped if that request has gone. The buttons that say yes come on a
moment after a request appears, so a click or a key press on its way to
another window is not taken as an answer. A `credvaletd` in the
background asks in a dialog that macOS draws, whose buttons cannot be
kept off. There the button that Return presses is the one that refuses,
and a yes given in the first 0.7 seconds is not taken: the dialog is
shown again.

## Two strengths of "cannot read"

How well a secret is kept from an agent depends on how it is used. credvalet has
two kinds of use, and it matters which one you are looking at.

### Withheld: the value never reaches the agent's side

| Use | Who holds the secret |
| --- | --- |
| `credvalet http` | The daemon makes the request and returns the answer. |
| `credvalet run` through the proxy | The command holds a placeholder. The daemon puts the value into requests to the record's own hosts. |
| `credvalet ssh`, `credvalet git-signing` | The daemon's SSH agent signs. The private key is never sent anywhere. |

Here the agent has nothing to extract. What remains is what the destination
does with the credential, which the next section is about.

### Hidden: the value is inside a program the agent chose

`credvalet run` in environment mode puts the value into the environment of the
command, because some programs need it there. The daemon starts the command
itself, so the value does not pass through the agent's own process, and it
removes the value and its common encodings from the command's output.

That keeps a key out of a transcript by accident. It does not stop an agent
that is trying: the command can write the value to a file, or print it in a
form the filter does not know. It also makes its requests itself, so the
record's hosts, rules and rate limits do not apply to them. The approval
prompt says so in as many words.

For that reason a record the daemon can send itself, one with hosts and an
auth recipe, is not handed to programs unless that was asked for: with
`--allow-env` when it is added, or with `credvalet edit REF --allow-env
true` later. Both are shown to you before they take effect. Until then the
record can only be used through `credvalet http` and the proxy, whatever
mode an agent asks for, and a session does not change that. An edit an
agent asks for that gives a record hosts and a recipe closes it to
programs in the same step, and the prompt says so. A record without hosts
or without a recipe has no other use, so it is handed over after an
approval, unless it was added with `--no-env`.

A field of a record that is not a secret, a host name or an account id,
can be put in a command's variable either way. It is shown to whoever
describes the record, so nothing is handed over with it. The command is
still asked about.

An MCP server that `credvalet mcp-keys` moved is started this way. Its key
is out of the agent's settings file and each start is asked about and
logged, and that is all: the server has the key for as long as it runs,
and it is a program somebody else wrote.

## What an approval means

- **An approved use can be a bad use.** An agent that may call an API with
  your key can do whatever that key allows. Give credvalet narrowly scoped keys
  and use rules for anything that costs money or deletes things.
- **A command line is not a promise.** The prompt for `credvalet run` shows the
  program that will be started and its arguments. What the program does
  with the value is up to the program.
- **Rules see the method, the host and the path.** They do not see the
  query string or the body. `allow POST /v1/messages` allows every message.
- **"For a while" has a scope.** A remembered approval covers one record,
  one requester and one kind of use, for four hours by default. An approval
  given for requests does not cover handing the value to a program. An
  approval for an SSH key covers one purpose, such as logging in as one
  user. An approval for a plain `http` port on this machine covers the
  program that held the port when you said yes, and no other.
- **An answer that held the secret ends "for a while".** When a service
  sends the secret back, credvalet masks it in the answer, writes that
  down, and ends what you had approved for that requester and record. The
  next request is asked about, and the prompt says why. What this stops
  and what it cannot is under
  [A service that sends back what it is sent](#known-limits).
- **A prompt shows all of it, or there is no prompt.** What a yes allows
  is never cut to fit: a long line is wrapped, and a request with more to
  show than a prompt has room for is refused with a message that says so.
  Lines that decide where a secret goes come first. Characters that show
  as nothing are spelled out. The one line that may be shortened is the
  command line of the program asking for an SSH signature, which says who
  asks and not what is allowed, and it says by how much.
- **Who is asking is a label.** The daemon works out the requester from the
  process tree: the agent process it descends from, or the nearest shell.
  This is there to make prompts readable and to keep one terminal's
  approvals away from another. A program can arrange to look like a
  different requester. It then has no approvals at all and is asked again.
  What it cannot do is take over the approvals of a requester that has
  gone: the process that connected is known by the kernel's token for it,
  not by its number, which is given out again.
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
- For a vault whose master key is in the keychain: a yes, a stored value
  or a change that went through without Touch ID or the password, or a way
  to open the vault with those checks switched off.
- A way to read the master key or the decrypted vault from another process
  running as the same user, against a signed release build.
- Secret values in logs, error messages, prompts or the audit log.
- An answer, an error or an entry in the audit log that tells a client
  whether a stored value is one that can be guessed.
- A remembered approval that stays in place after an answer had a secret
  masked, when the person gave it before they were told.
- A use of a secret that leaves no entry in the audit log.
- A change to the audit log that `credvalet audit verify` does not notice,
  other than the one named under [Known limits](#known-limits): an older
  copy of the whole log put back.

## What does not count

- An agent misusing access that a person approved.
- Getting a value out of a command that received it in its environment.
  See [Hidden](#hidden-the-value-is-inside-a-program-the-agent-chose).
- Attacks that need root, a modified operating system or physical access to
  an unlocked Mac.
- Development switches behaving as documented: `--insecure-file-key` keeps
  the master key in a plain file. Together with it, `--approve all` answers
  yes to everything and `--no-presence` leaves out Touch ID.
- A build you made yourself. See the first of the known limits.
- An agent taking out what `credvalet setup` put into its own settings. See
  [Agents' own settings](#known-limits).

## Known limits

These are the places where credvalet is weaker than it looks, or where it has
not been proven yet.

**Measured on a real Mac, and what has not been**

The tests answer in the place of Touch ID and the keychain. What follows
was tried by hand on one Mac with macOS 27.2, against a build made with
`scripts/bundle-app.sh`, on 2026-12-20.

- Touch ID is asked for through the system's LocalAuthentication. With a
  real fingerprint: a value typed for a new record, and an approval of a
  command, went through only after the system log showed the finger
  matched. The system's dialog cancelled: nothing was approved, the
  request stayed open, and denying it gave the command "not approved:
  declined". Not tried: the password in place of the finger, an Apple
  Watch, and a Mac without Touch ID.
- What the login keychain lets another program do to an item, with and
  without its dialogs, was measured with throwaway items and can be
  measured again (`CREDVALET_TEST_REAL_KEYCHAIN=1 swift test --filter
  RealKeychainTests`). What your answers to its password dialog do to an
  item, and how a notarized release behaves, has not been verified yet.
- A debugger is refused by a build with the hardened runtime: `lldb -p`
  on the running app answered "Not allowed to attach to process". A build
  made with `swift build` has no such protection, see below.
- The background service (`credvalet service install`) and its dialogs
  were tried on the same Mac on the same day, against a build made with
  `scripts/build-cli.sh`, on a throwaway vault whose key was in a file.
  launchd started the daemon, setting the service up again replaced the
  daemon that ran, and removing it left no job and no file. A request
  brought up the dialog with every line of it, and the dialog was gone a
  second and a half after the program that asked was stopped. Not tried: a
  click on a button of the real dialog, which the tests press in a
  stand-in, Touch ID after such a click, a vault whose key is in the
  keychain, the start at login, and any other version of macOS, which
  may draw the dialog in another size.

**Builds and the master key**

- The protection of the master key rests on code signing. A release build
  is meant to be signed with the hardened runtime, so that other programs
  cannot attach to it, and its Keychain item is tied to that signature.
  The first such release is 0.1.0, of 2026-12-20. What the keychain asks
  when a release replaces an earlier one has not been measured yet.
- A build made with `swift build` has neither. On a Mac with developer
  tools, a program running as you can attach to it and read its memory.
- `scripts/bundle-app.sh` signs the app with the hardened runtime, for
  your Mac only. To macOS every such build is a different program, so the
  keychain asks for your login password after each rebuild. It asks the
  same question when a copy that somebody else changed tries to read the
  key, and when the item is one that another program put in the key's
  place. Do not answer it unless you have just rebuilt the app yourself.
  The app says so in a note of its own before the dialog comes up, and
  `credvaletd` in its log, or in a dialog of its own when it runs in the
  background. If you answer "Allow" and not "Always Allow",
  credvalet stores the key a second time, in an item the new build made,
  so that this build does not ask again and can check its key without
  asking. The older item stays in the keychain: it is not the new
  build's to remove. One more such item is left by every rebuild that
  you answer that way.
- `scripts/build-cli.sh` does for `credvalet` and `credvaletd` what
  `scripts/bundle-app.sh` does for the app, for a setup without the app.
  `credvalet service install` says so when the daemon it is about to hand
  to macOS is not signed with the hardened runtime. It sets the service
  up all the same.
- `scripts/release.sh` makes the files of a release: the app and the two
  programs, for Apple silicon and Intel, signed with a Developer ID and
  the hardened runtime, and notarized. Release 0.1.0 was made with it on
  2026-12-20. Apple accepted the app and the two programs, the app
  carries Apple's answer, and the files taken back from GitHub were the
  ones that were built: the installer took them, and Gatekeeper called
  the app a notarized Developer ID app. Of that build only the tool was
  run, and only to say its version. Earlier the same day the script was
  run without notarizing, with a Developer ID and once signed ad hoc.
  What those runs built was started on a throwaway vault and served it,
  in both halves, the Intel one under Rosetta: the daemon and the tool as
  built, the app as a copy under another bundle identifier, signed ad
  hoc.
- `install.sh` installs a release. It compares what it downloaded with
  the release's list of checksums. That list comes from the same place as
  the files, so it shows that a file arrived whole and nothing more. What
  stands between you and a file that somebody swapped is the second
  check: each program has to be signed with this project's Developer ID,
  and built with the hardened runtime, or nothing is installed. Only a
  build of your own, from `--build` or from a folder on your Mac, may be
  signed ad hoc. Tried on the same day: a damaged archive, a program
  changed after signing, a program without a signature, a link in the
  place of a program, a download signed ad hoc, and an installer that
  expects another team were all refused, and nothing was installed.
- Nothing checks the installer itself. It comes over HTTPS from GitHub,
  and whoever can change this repository can change it. If that matters
  to you, download it, read it, and then run it. It does not ask whether
  a release is notarized. The CLI path (`--prefix`, `--no-service`) was
  tried against GitHub's public release on 2026-12-21; the `--app` path
  and the real `sudo` prompt have not been tried against GitHub (only
  with a stand-in `sudo`, from a local folder and over local HTTP).
- With `--insecure-file-key` any program running as you can read the key.
- The first start is a moment of trust. If there is no vault yet and a
  master key is already waiting in the keychain, credvalet refuses to start
  a vault with it: a key somebody else put there is a key they know. It
  cannot refuse a vault file and a key that were both put there before
  you ever started it, because those look like a vault of yours. Closing
  this takes a release signed with a developer identity, whose keychain
  items no other program can create. Until then, install credvalet
  yourself and start it once before anything else runs that you do not
  trust.
- The vault file can be put back as it was at an earlier time by a
  program running as you. While credvalet runs, that is noticed and
  undone: see [The machine](#known-limits). While it does not run there
  is nothing to compare the file with. An older copy that is put back
  then, with or without the audit log of its time, is opened at the next
  start as if it were the latest. Records and changes since then are
  gone, and nothing notices. The secrets in the file stay encrypted to a
  key the program does not have.

**Updates**

- To know about a newer release, the app, `credvalet` and the daemon in
  the background ask GitHub once a day, between them: one request to
  `github.com/Karanlabs-Inc/credvalet/releases/latest`, whose
  `User-Agent` names the program and its version. GitHub learns what it
  learns from any visit: your address, the time, and that version.
  Nothing about the vault, its records or the machine is sent. The
  switch is in Settings and `credvalet update --auto-check off`. With it
  off, nothing is asked until you ask. An app or a daemon whose key is in
  a file (`--insecure-file-key`) does not ask by itself either, and a
  daemon asks only where it runs in the background and answers in
  dialogs.
- What is taken from GitHub's answer is a version: three numbers, read
  out of the address it sends on to. It decides that you are told, and
  nothing else.
- What is known is kept in `update.json` next to the vault. Any program
  running as you can write that file. It can make the notice come up
  for a release that does not exist, keep it away for one that does, or
  switch the daily look off. It cannot make anything be installed: an
  update asks GitHub itself, and what it takes is decided by the
  signature. If you rely on being told, look yourself now and then:
  `credvalet update --check`.
- An update installs what `install.sh` would, after the same two checks
  and two more. The archive has to match the release's list of
  checksums, which shows that it arrived whole and nothing more. Each
  program in it has to be signed with this project's Developer ID and
  built with the hardened runtime, which is what stands between you and
  a file that somebody swapped. Then the program has to say the version
  that was asked for, and that version has to be newer than the one that
  runs: an update never goes back to an older release, signed or not.
  It does not ask whether a release is notarized.
- The archive is unpacked before any signature can be read: the
  signature is on the programs inside it. Until then it is handled as
  one that anybody could have made. Its names are read first, and it is
  unpacked only if every one of them lies in the one folder a release
  holds. `tar` unpacks it, the zip as well: it refuses a name that leads
  out of the folder and a file that would be written through a link.
  What lies there afterwards has to be plain files and folders, with no
  link of either kind among them. Tried on 2026-12-21 with archives made
  for it: a name with `..` in it, a name that starts at the root, a file
  beside the release, a link, a file written through a link, and one
  file under two names were all refused, and nothing was written outside
  the folder.
- What that does not close: `tar` has read the archive by the time
  anything is refused. A fault in the code that reads archives could be
  reached by whoever can put files into a release, without the Developer
  ID. A list of checksums signed with a key the programs carry would
  close it, and there is none yet. `install.sh` unpacks in the same
  order, the app with `ditto`. Given the same archives on the same day,
  `ditto` kept a name with `..` and a name from the root inside its
  folder, and stopped at the file that went through a link.
- So whoever can publish a release in this repository cannot make your
  copy install something: they would need the Developer ID as well.
  Whoever has both can, and you would be told of their release as of any
  other. Nothing is installed without your click or your command.
- A copy that this project did not sign does not replace itself: a build
  of your own, from `./install.sh --build` or `swift build`. The release
  would be a different program to the keychain, which would then ask for
  your login password. Such a copy is told how to update from its source
  instead.
- The app replaces itself only in a folder you can write, and only an
  app that your account installed. One that an administrator installed is
  left alone, and the notice names the line that updates it. For
  `credvalet` and `credvaletd` in a folder that is not yours, `credvalet
  update` runs `sudo` to copy the two programs in and to rename them, and
  `sudo` asks for the password on your terminal. What the administrator
  copies is a file that was opened as you and handed over open. It is
  given no name outside that folder, so a link that a program of yours
  puts in the way cannot make it read a file that is not yours to read.
- Between the check of what was downloaded and its use, a program
  running as you can swap it: the folder it is unpacked in is yours. So
  what is checked last is the copy that is about to take the old one's
  place: its signature, the hardened runtime, and that it says the
  version that was downloaded, which keeps out an older release that
  carries the same signature. For `credvalet` and `credvaletd` in a
  folder of an administrator's, that copy is one no program of yours can
  change, and neither is renamed before both have passed. The app is
  checked where it has arrived, and the old one is put back if it fails.
- In a folder you can write, the same program can replace what is
  installed at any other time, with or without an update. For a program
  that this project did not sign, the keychain then asks for your login
  password before it gives up the master key, as after a rebuild. For an
  older release of this project it is not expected to ask: the keychain
  tells programs apart by their signature, and every release carries the
  same one. That has not been measured. An install in a folder that only
  an administrator writes, such as `/usr/local/bin`, does not have this
  opening.
- Releases 0.1.0 and 0.2.0 ask nothing and are told nothing. Whoever runs
  one hears of a newer release only from outside.
- Tried on 2026-12-21, on one Mac with macOS 27.2: a copy of this code
  that called itself 0.1.9, signed on that Mac with the project's
  Developer ID and not notarized, was put in a folder of its own, once
  as the two programs and once as the app. `credvalet update` took
  release 0.2.0 from GitHub and put it in their place both times, and
  what stood there afterwards was the published release, by its
  signature and to Gatekeeper. The same copy signed ad hoc was told how
  to update a build, and downloaded nothing. Not tried: the button in
  the app and the restart after it, the dialog of the daemon in the
  background, `sudo` for a folder of an administrator's, a background
  service that is set up again, and what the keychain asks when the
  release that arrives opens the vault of the one before it.

**Commands started by the daemon**

- `credvalet run` starts the command from the daemon, not from the program that
  asked. The command therefore runs outside any sandbox the agent is in,
  and macOS may attribute it to CredValet when it decides about privacy
  permissions. Do not give CredValet permissions such as Full Disk Access, and
  do not let an agent reach credvalet's socket from a sandbox you rely on.
- Records at the `open` level can be used without anyone being asked. That
  includes starting commands with them.
- Masking a value in a command's output works for values of six
  characters or more. Shorter ones would match by chance all the time.
  For the same reason a secret shorter than that is not sent through
  `credvalet http` or the proxy at all: it could not be taken out of the answer.
- Masking tells whoever reads the output that the value was there. A
  program that prints guesses learns from the mask whether a guess was
  right. In environment mode nothing notices that, and nothing needs to:
  the command holds the value and has simpler ways of telling it. Where
  the agent holds nothing, behind `credvalet http` and the proxy, it is
  the one way left, and the next group is about it. Where the output is
  cut does not depend on the secret.

**A service that sends back what it is sent**

With `credvalet http` and the proxy an agent never has the value, but it
writes most of the request. A record's host that sends back what it is
sent returns the agent's text, and credvalet masks the secret wherever it
finds it in the answer. A guess that comes back masked was the secret.
The service does not have to send the secret itself back, only the text
next to it.

This cannot be closed. To leave the guess unmasked would be to leave the
secret unmasked: one cannot be told from the other. What credvalet does
is notice it, stop it from going on unattended, and tell you when a value
is one that can be found this way.

- **What is noticed.** A request whose answer had the secret masked
  leaves an entry in the audit log with the outcome `masked`: the record,
  the host and who asked. One entry for a request and record, however
  many places were masked. The app's Activity page shows it as "Masked",
  and `credvalet audit show` lists it. The entry is written after the
  answer came, so a log that cannot be written at that moment does not
  get it: it is counted among the missing entries, as a refusal is, and
  the approval ends all the same.
- **What is stopped.** An approval that was remembered ends for that
  requester and record: "for a while", a session, and the yes to a
  command that uses the record through the proxy. The next request is
  asked about, and the prompt begins with a line that names the host and
  says why you are asked again. A command that was running is asked about
  each further request with that record, one at a time. For an answer
  that arrives in pieces all of this happens when the secret is found,
  not when the answer ends. A prompt that has no room left for the line
  is not shown, like any prompt that cannot be shown in full, and the
  request is refused.
- **What your next yes means.** A yes to one request is a yes to that
  request: the one after it asks again, with the same line. A yes that
  lasts, given to a prompt that showed the line (for a while, for a
  command, for a session), is your answer about that host. Until that
  approval would have run out, four hours by default, further masked
  answers from the same host are written down and end nothing. An answer
  from another host of the record ends it again.
- **What is only written down.** Where nothing was remembered there is
  nothing to end, and the entry in the audit log is all there is. That is
  so for "Allow once" with `credvalet http`, for records at the `open`
  level, and for `strict` records with `credvalet http`, which are asked
  about every time anyway. A request that an `allow` rule lets through is
  let through after a masked answer as it was before: the rule is yours,
  and it does not ask. Nothing brings these entries to you. Look at the
  Activity page, or at `credvalet audit show`.
- **What still gets through.** The answer that held the secret has been
  given. One request can settle a guess, and one request can carry a
  great many guesses, each of which comes back masked or not. Ending the
  approval comes after that, and part of a long answer may be on its way
  before the secret is found in it. So a secret that can be guessed, a
  PIN, a short password, a word, is not safe behind a service that
  echoes, whatever credvalet does. A long random key cannot be found this
  way: nobody has enough guesses.
- **What you are told about a value.** A value counts as one that can be
  guessed when it has fewer than twelve characters, or is made of digits
  only and has fewer than eighteen. When such a value is stored in a
  record that names hosts, the person storing it is told: under the field
  in the app's forms and in the panel a value is typed into, as a line in
  the prompt for a record or a value that an agent sends in or has taken
  from the clipboard, and on the terminal of an owner who types it there.
  It is a note and stops nothing: a short password may be all a service
  offers.
- **Who is not told.** An agent. Replies, errors and the audit log are
  the same for a value that can be guessed and one that cannot, and a
  request with too much to show in a prompt is refused the same way
  whether the note would have been in it or not. The one thing an answer
  says about a length is older than this: a secret of fewer than six
  characters is not sent in requests at all, and the refusal says so. The
  note is on your screen, where anything that can record the screen can
  read it. The app's own forms say nothing about a value they take from
  the clipboard: they store it without looking at it.

**The proxy**

- A program has to honour the proxy variables and the certificate file it
  is given. curl, git, Python (urllib and requests), Node 26 and Deno were
  tested and work. The Ruby that ships with macOS does not.
- Go programs accept the certificate file on macOS since Go 1.27, and only
  if the `go` line of the program's own `go.mod` says 1.27 or later. All
  others verify certificates with the system and ignore the file. Tried on
  2026-12-22 with Go 1.27.4: a program of a `go 1.27` module and `gh`
  2.106.0 went through the proxy, the same program of a `go 1.25` module
  did not. With `GODEBUG=x509sslcertoverrideplatform=1` set for the
  command, that one did too. That setting does nothing for a program
  built with a Go before 1.27. `credvalet audit show` has a `proxy` line for
  each request that came through with a key.
- credvalet prints a hint when a command fails without having used the proxy.
  Use `credvalet http` for such programs, or environment mode for a record
  that may be handed to programs.
- The secret is put in only where the record's recipe names a place:
  headers, a Basic credential, query parameters, the start of the path. A
  placeholder in a request body is sent as it is.
- The secret goes out only in the shape the recipe writes it. A request
  that puts the placeholder into the right header with other text around
  it, twice, or next to a header that makes a server read another path or
  method (`X-HTTP-Method-Override`, `X-Original-URL` and the like) is
  refused. So is a `#` in the request target.
- An answer in parts (`206`, `Content-Range`) to a request that carried a
  secret is not passed on, and the request is sent without `Range`. A
  part can end in the middle of an echoed secret, where it is not found.
- Taking an approval back, or changing or removing a record, ends the use
  of the proxy by commands that are running with it. They have to be
  started again.
- The placeholder and the proxy's password are in the environment of the
  command, where every program the command starts can read them. They are
  worth something only while that command runs, and only through the
  proxy.
- A plain `http` host is a port on this machine (`http://localhost:3000`,
  `http://127.0.0.1:…`, `http://[::1]:…`), and a port belongs to whichever
  program holds it. Another program running as you can take it while your
  server is down, or take the IPv6 side of a server that listens on IPv4.
  So before a secret goes there, by `credvalet http` or through the proxy,
  credvalet looks at who holds the port:
  - The prompt names the program in a line of its own, first: its path,
    its process id, how long it has been running, and "started by the
    requester itself" when the requester started it. An agent that starts
    a development server and then calls it is the ordinary case, and you
    see that this is what you are looking at. A prompt for a command or a
    session names the programs that listen at that moment.
  - If nothing listens, the request is refused and nobody is asked.
  - The connection goes to the one address that was looked at. `localhost`
    is not looked up a second time.
  - If the two sides of `localhost` are held by two different programs,
    the request is refused and both are named. credvalet does not choose:
    a prompt takes a yes or a no and cannot be answered with "the first
    one", and one name that stands for two programs is exactly what a
    program that took the other side counts on. A refusal costs a
    request; the wrong choice costs the key. Stop the program that should
    not be there, or list the address in the record in place of the name.
    The same goes for two programs bound to one address.
  - "Allow for 4 hours", a session and the approval of a running command
    count for the program they were given for: its process id together
    with the time it started. When another program holds the port, you
    are asked again, and the prompt says that this is not the program the
    earlier approval was for, and which one that was.
  - After the connection is made and before anything is written to it,
    credvalet checks that the socket on the other end is in the hands of
    the program that was named, of a process that shares its listening
    socket, or of one it started. If another program took the connection,
    or the named one does not take it within five seconds, it is closed
    with nothing sent. This is what holds while you read a prompt.

  What this does not do:
  - It names a program. It does not know whether that is the program you
    meant: two servers can both be `/usr/bin/python3`, and one that an
    agent started and cut loose from itself is shown without "started by
    the requester". Read the line the first time. After that, the
    remembered approval notices the change for you.
  - A record at the `open` level, or a request an `allow` rule lets
    through, is sent to whatever was found on the port, with nobody
    asked. The log says which program that was.
  - A program that runs as another user cannot be looked at, and neither
    can one that keeps its listening socket where none of its descriptors
    show it. The prompt says "a program that cannot be looked at", such an
    approval is never remembered, and the check after connecting can only
    refuse if a program that can be seen turns up. Say no unless you know
    what runs there.
  - The program that gets the secret can do with it what it likes. A
    development server runs the code in your project, and an agent that
    edits that code can have the server write the key down.
  - `https` on this machine is not looked at. There the certificate says
    who answers.
  - A server restarted on the same port is another process, and is asked
    about once more. A server that hands its connections to a process it
    did not start is refused by the check after connecting.

  Use this for development servers and development keys.
- Removing a secret from responses is protection against echoes. It finds
  the value, the forms credvalet wrote it into the request in, and its usual
  encodings: Base64, hex and percent-encoding. A service that hands the
  key back in another form is not caught.
- HTTP/1.1 only. WebSocket connections are not available on requests that
  carry a secret.
- `credvaletd --proxy-trust` adds certificate authorities that the proxy
  accepts for the servers it connects to. Whoever starts the daemon chooses
  its arguments. On its own this gives nothing away: it becomes a way to a
  secret only for someone who also decides where the daemon's connections
  end up, which takes root or a place in your network. The app has no such
  switch.

**SSH**

- The agent signs two things: logins and `ssh-keygen -Y sign` style
  signatures, which is what git uses. Everything else is refused.
- An approval for a login names the user, not the server. credvalet does not
  yet tie a signature to the server it is for.
- `credvalet ssh` runs the system's `ssh` as the program that asked, with
  the server's fields as its destination. A field that would be read as
  an option of `ssh` is refused.
- Keys protected by a passphrase cannot be imported as they are. Password
  logins are not handled.
- Forwarding credvalet's agent to a server (`ssh -A`) lets that server ask for
  signatures. They go through the same approvals, and with a remembered
  approval that means without a prompt.

**The machine**

- credvalet protects what is stored. It cannot protect a secret while you are
  typing it into something else. A program running as you can put its own
  socket where credvalet's is and receive what the command line tool sends, or
  show a window that looks like CredValet's. The command line tool does not
  verify the daemon yet. Enter new secrets in the app when that matters.
- A question on the terminal of `credvaletd` can be tampered with. Another
  program running as you can write to that terminal and change what the
  question appears to be. With the master key in the keychain, a yes there
  is confirmed in the system's dialog, which names the records and not the
  details of the request. Use the app when that matters.
- An agent running as you can delete or swap the vault file and the
  audit log, and it can delete the vault's key from the keychain or put
  an item of its own in its place: the keychain asks for your password
  before it gives the key to another program, and asks nothing before
  it lets the item be deleted with `security`. No secret is given away
  by any of this. It can take your vault away, though, and a vault file
  and a key swapped as a pair would be a vault that somebody else can
  read.

  **While credvalet runs, it puts its own back.** The running daemon
  holds the vault and its key. Every half minute, and before each write
  of the vault, it checks that the file is the one it wrote last, by its
  hash, and that the stored key is its own and still given to it without
  asking. The check never brings up a dialog.
  - A vault file that is missing or is another file is written again
    from what the daemon holds. What was found is kept beside it as
    `vault.credvalet-vault.found-<time>`. Ten such files are kept at
    most, and credvalet removes none of them: past ten, what is found is
    written over.
  - A key that is missing from the keychain is stored again. So is one
    whose item was changed so that macOS would ask you before giving it
    to credvalet.
  - An item that another program put in the key's place is not
    credvalet's to remove: macOS would ask for your password, and
    credvalet never has it ask by itself. It stores its key in a second
    item beside that one and tells you the account of the item to
    delete in Keychain Access. Once you have, the key goes back to its
    own place. A key in that place that is not the vault's, and that
    credvalet would be given, is pointed out at every start for as long
    as it is there.
  - With `--insecure-file-key`, `master.keyfile` is put back the same
    way.

  Each of these writes an entry in the audit log (`vault` or `key`) and
  a line in the daemon's log, and the app shows a notice in its windows
  and on its menu bar item: what was changed from outside, when, and
  that CredValet put its own back. The notice stays until you dismiss
  it, which takes Touch ID or your password, or until the app quits.
  The audit entry stays. The audit log itself is not put back. The next
  point says what is noticed there.

  **While credvalet does not run, none of this is covered.** There is
  nothing to compare with, and what a program does then is found as it
  was left. For a vault whose key is in the keychain:
  - With the vault file gone, or the key gone, credvalet refuses to
    start and says which of the two is missing. It does not make a new
    key for an old vault or a new vault for an old key.
  - With both gone, it starts a new and empty vault, as on its first
    day.
  - With both swapped for a pair that the program made, and the item's
    access list set so that credvalet is given the key, it opens that
    vault without a question. You see your records gone: an empty
    vault, or records you did not make. Every key you enter into it can
    be read by the program that made it.
  - An older copy of the vault file is opened as if it were the latest.

  So if the vault comes up empty, or without records you know were in
  it, and you did not empty it: do not enter a key into it. Quit
  credvalet and restore the vault folder and your login keychain from a
  backup. If macOS asks for your login password at a start and you have
  not just rebuilt or updated credvalet, do not enter it.

  A backup has to hold both the vault folder and your login keychain
  (`~/Library/Keychains`), as a backup of your whole home folder does.
  One without the other cannot be read by anyone. Quit credvalet before
  you restore one: a running credvalet takes the restored file for a
  change from outside and puts its own state back. If that happens,
  look for the restored file under the name
  `vault.credvalet-vault.found-<time>`. It is not the vault that is
  open.

  What the check does not see while credvalet runs: a change that is
  undone again within the half minute between two looks and before the
  next write, and, where credvalet keeps its key beside another
  program's item that it is not given, that item swapped for another it
  is not given. From there the two look the same.
- What the audit log notices, and what it does not. An entry that was
  changed or removed, and a log that was cut short, are found by
  `credvalet audit verify`, also when the daemon was started again in
  between: a log that does not end where its head record says is never
  taken as it is found, and the entries that follow carry the break. A use that cannot be written to the log is refused,
  so putting the log out of reach for a while hides nothing that was used.
  Refusals, changes and notes of masked answers from that time are
  missing, and the log says how many as soon as it can be written again. That count is kept by the
  running daemon and is lost with it. What nothing here notices is an
  older copy of both log files, put back before credvalet starts the next
  time: everything since that copy is gone, and the chain still checks
  out. Telling an old log from the latest one takes something kept out of
  that program's reach, and credvalet keeps nothing there yet.
- The clipboard is shared. A value you copy in the app can be read by any
  program running as you, an agent included, until credvalet clears it 30
  seconds later, or when the app quits. It is kept on this Mac (it does
  not travel to your other devices) and marked the way password managers
  mark theirs, which clipboard managers are asked to leave alone. One that
  ignores the mark may keep it for longer, and if the app is killed within
  those 30 seconds the value stays where it is. Copy a value
  to type it in somewhere yourself. To point an agent at a record, copy
  the reference.
- The same holds for a new secret on its way in. While it is on the
  clipboard, before `--clipboard` or the app takes it, any program running
  as you can read it, or put something else in its place. credvalet clears the
  clipboard afterwards. It cannot protect what was there before.
- A value shown in the app is on your screen. Anything that can record the
  screen can see it.
- The audit log holds no secrets. It does hold record names, hosts, paths
  and command lines, and any program running as you can read the file.
  What an entry says about a record that is closed to agents is sealed in
  the file: see the point on closed names below.
- A program running as you can get in the daemon's way. It can ask for
  more than you care to answer, take the proxy's places for connections
  for as long as it keeps making new ones, or stop the daemon, which the
  system then starts again. None of this gives a secret away, and none of
  it leaves the daemon unable to write its log: the proxy holds a limited
  number of connections and closes one that sends no request within half a
  minute, descriptors sent to the daemon's sockets are closed, and requests
  made at the same moment do not all fit under a rate limit.
- A request that waits for you does not outlive the program that made it.
  When that program closes its connection (it ended, was killed, or was
  interrupted), the daemon takes the request back within about a second:
  the panel goes away and the next request is shown, a question on
  `credvaletd`'s terminal gives the terminal up, the system's Touch ID
  dialog is taken down, and the audit log gets a line that says denied,
  "the requester went away". An answer you give a moment too late approves
  and stores nothing. The same holds for a signature asked through the SSH
  agent and for a request that waits in the proxy, when the program closes
  its connection there. One requester can have 16 requests waiting for you
  at once, and a further one is refused right away without being shown.
  What this does not cover:
  - A program that stays connected can keep asking. It gets a new prompt
    in front of you every time you answer one, and nothing counts how
    often it has asked. Each refusal is in the audit log.
  - The 16 are counted per requester, told apart the way approvals are: by
    the agent or shell the request comes from. A program that hides where
    it comes from, or starts from several shells, gets a count for each.
    What bounds those together is the number of connections the daemon
    takes at once, 128.
  - The daemon notices a connection that was closed, not a program that
    lost interest. One that is stopped, hangs, or is left running by an
    agent that gave up on it keeps its prompt until you answer or five
    minutes pass. A program that only stopped sending is still taken to be
    listening.
  - Once you have said yes, the work is done even if the program leaves
    while it is under way: a request that was sent is sent. A command
    started with `credvalet run` is ended when its client goes, as before.
- A name that is closed to agents is kept from a client: in what the
  daemon answers, in the audit log as the daemon shows it, and in the
  files of the vault's folder. A client is anything that talks to the
  daemon's socket. That includes `credvalet` in your own terminal: the
  daemon cannot tell you there from a program that runs `credvalet` in a
  shell, so `credvalet audit` shows you what it shows an agent. The app
  shows you all of it.

  A client that asks to add a record under such a name, to import one, or
  to give a record that name gets what it would get for a free name that
  you said no to: the same words, the same exit status, the same wait, and
  the same entry in the log. You are shown the request with a note that
  the name is taken, and can only dismiss it. An import with one such name
  in it brings nothing in.

  What the audit log does about such a record:
  - In the file, an entry about it has its record names, its target and
    its detail sealed, with a key derived from the vault's key for this
    alone. What is sealed is filled up to a multiple of 256 bytes, so a
    line does not say how long a name is.
  - `credvalet audit` leaves those entries out, and numbers the rest as if
    they had never been written. `credvalet audit verify` checks the whole
    chain, sealed entries included, and counts only the entries it shows.
    Where something is wrong, it says what kind of thing and not which
    line of the file. Asking for the entries of a closed record answers
    what asking about a name nobody uses answers. An entry that could not
    be written is not counted for a client if it was about such a record.
  - A client's own refused request to add a record under a closed name is
    not about the closed record. It is in the log, and shown, like a
    refused request under any other name.

  What that does not cover:
  - That something was logged, and when. The file keeps, in the open, the
    time of a sealed entry, the kind of operation, how it ended and who
    asked: the chain is checked without the key that opens the rest. A
    program that reads the file learns that at that time the app showed
    the value of some closed record, say, and not of which one. It can
    also count the entries.
  - A record that was closed later. The log is never written again, so
    what was logged while agents could use the record stays in the file
    as it was. The daemon stops showing those entries to clients once the
    record is closed, under whatever name it has by then, but a program
    that reads the file has them, and one that knew the record can see
    that it is gone from what it is shown. A record agents should never
    know about is one you create as off limits, in the app, from the
    start. Do not add it open and close it afterwards.
  - Logs from before entries were sealed. Those entries carry names and
    nothing that says which record they were about, and they stay in the
    file as they are. The daemon keeps one from clients if a record that
    is closed now has a name it gives. So an old entry about a closed
    record that has since been removed or renamed is shown, and an old
    entry about another record is kept back if a closed record took its
    name since.
  - An older version of credvalet. It shows a sealed entry to every
    client, without the record, target and detail, and its
    `audit verify` reports the first entry this version wrote as changed,
    because it checks each entry without the parts it does not know.
    Nothing in the log is damaged by that: this version checks it as
    before.

  What still gives a name away:
  - The note is on your screen, or on the terminal of `credvaletd`. A
    program that can see either reads it there. So is everything the app
    shows you about the record, the Activity page included.
  - A yes tells a client that a name was free. That is all it tells: a no
    is what it hears for a taken name as well. With `--approve all`,
    where no person answers, the two can be told apart.
  - What you copy. "Copy reference" in the app puts the record's name on
    the clipboard, which every program running as you can read.
  - Files that were written while agents could use the record: a public
    key under `public-keys/`, a manifest or a settings file of an agent
    that names it. Closing the record does not take them back.

**Hosts**

- A record does not list every host under a domain where anybody can have
  one, such as `*.supabase.co`, `*.vercel.app` or `*.amazonaws.com`, or
  under a name a country's registry hands out names under, such as
  `*.co.uk` or `*.com.tr`: the
  secret would go to whoever registers a name there. The list of such
  domains is not complete, so read a pattern with `*` in it before you
  approve it. Adding a key for such
  a service asks for the host that is yours. A record from an older
  version that still lists such a pattern is not used for it until it
  names the host: `credvalet edit myapp/supabase --host NAME.supabase.co`.

**Agents' own settings**

- `credvalet setup` writes into files that the agent can change: its rules, its
  list of MCP servers, its hooks. What it puts there helps an agent that
  means well to do the right thing. Nothing credvalet promises depends on it.
- Before `credvalet setup` changes a file it copies it into `backups` in the
  vault folder. The copies are plain files and stay until you delete them.
  If a settings file held a secret, a key in an `env` block for instance,
  so does its copy.
- `credvalet mcp-keys` takes a key out of the file an agent lists its MCP
  servers in. It does not take it out of the past: Claude Code keeps
  copies of its file, `credvalet setup` kept a copy of each file it
  changed (Gemini CLI's settings among them, which is where its servers'
  keys are), a project's `.mcp.json` has a history in its repository, and
  a key that sat in plain text may have been read already. Replace such a
  key. The command says where copies may be: for Claude Code their
  folder, and for credvalet's own each copy in `backups` that still holds
  a key it moved. It does not delete them.
- It finds a key by the name of its variable and by the formats it knows.
  A key with a plain name and an unknown shape is not found. A key in a
  header of a remote server or in a server's arguments is pointed out and
  left where it is, and Codex's file is not written: you get the lines to
  change.
- JSON lets a name stand twice in one object and does not say which of
  the two counts: most programs read the last, credvalet's reader the
  first. A file in which `mcpServers` is there twice is not looked at,
  and a server whose name is there twice is pointed out and not changed,
  when the file is read and again when it is written. So is a server
  with a name twice inside its entry: two `env` blocks, or one variable
  twice. Otherwise a key could be moved out of an entry the agent never
  reads, with the server reported as changed, or the key the server was
  really given could be taken out of the file and kept nowhere.
- A variable of a server that is written as a `credvalet://` reference is
  text for as long as the agent starts the server itself. `credvalet run`
  reads every such variable as a binding. So a server that has one is not
  moved: the command names the variable and the reference and leaves the
  entry as it is. Otherwise a file, one that came with a repository for
  instance, could have a record of yours handed to its server by putting
  the record's name next to a made-up key.
- A file that came with a project, `.mcp.json`, a project's
  `.gemini/settings.json` or a project's `.codex/config.toml`, may have
  been written by somebody else. A key from there can become a new
  record. It never replaces a record that exists, with `--overwrite` or
  without: the daemon refuses, not the command. Nor does it take the
  name a record of yours would get: the
  servers of your own lists are named first, and a server of the project
  with the same name is told apart (`mcp/search-claude`). What is listed,
  and the notes of the record, say that the value was found in the
  project's file. Such a file can still name a server and a program of
  its own choosing, as it could before. Look at what `--print` shows for
  a project you did not write.
- Codex's list (`codex mcp list --json`) is the sum of your own
  `config.toml` and, in a project you told Codex to trust, of every
  `.codex/config.toml` from the project's root down, and it does not say
  which server is from where. So credvalet asks Codex twice: where the
  command was started, and from `/`, where only your own file counts. A
  server that is not in the second list, or is not the same there, is
  treated as the project's. If the second list cannot be read, Codex's
  servers are not looked at.
- A project's file is read and changed only inside the project. A
  repository can hold `.mcp.json`, or the `.gemini` folder, as a link to
  a file of yours somewhere else. Such a file is not read as the
  project's and not written through the link: the command says where the
  link leads and leaves it. A link that stays inside the project is
  followed, and so is a link of one of your own files, such as a
  `~/.gemini/settings.json` kept with your dotfiles.
- No key goes through a command line. Claude Code's list is changed with
  its own command, which takes a server's whole entry as an argument, so
  a server whose entry keeps a key that cannot be moved is not changed
  at all. A second copy of a key that is being moved counts as one: the
  value of each variable is looked for in the rest of the entry, in
  whatever shape, and the entry is searched for it once more before it
  is handed to the command. In a settings file, which is changed in
  place, such a copy is pointed out and stays.
- The server list is the agent's file. An agent can put the old command
  back, though not the key: that is in the vault.
- The paste guard catches a key pasted by mistake, in the formats it
  knows. It lets the message through if the hook fails, it can be overruled
  with a word, and the agent may have written the message to its history
  before the hook ran. It is a seat belt, not part of the vault.

**Dates**

- The expiry date of a record is what somebody typed. Nothing is refused
  because of it, and a key past its date is handed out like any other.
  `credvalet review` and the app point at it. That is all.
- The time of the last use is kept in the vault and is shown to whoever
  may see the record, an agent included. On disk it may be up to an hour
  behind. Uses from before this was kept are filled in from the audit log,
  once.
- `credvalet test` sends the key to its own service, in one request that
  only reads. It is a use like any other: the level, the rules and the log
  apply. What it reports is what the service answered at that moment. For
  a service credvalet knows no such request for, the URL you name is asked
  with `GET`, and only on the record's own hosts.

**The daemon in the background**

`credvalet service install` has macOS start `credvaletd` at login, for a
setup without the app. That daemon asks in dialogs of the system
(`credvaletd --approve dialog`).

- A click can be produced by a program, like a `y` on a terminal. For a
  vault whose key is in the keychain every yes in a dialog is followed by
  Touch ID or the password, and the system's dialog for that says whether
  the yes was one for a while ("approve the use of myapp/stripe for 4 h").
  For a vault whose key is in a file, the click is all there is.
- The dialog is plain text and does not scroll. A request with more lines
  than the lowest screen in use has room for is refused and not cut
  short: the requester is told that it is too long to show in full in an
  approval dialog. How much fits is an estimate, made from what macOS
  27.2 draws and rounded towards showing less. Such a request can still
  be approved in the app or on the terminal of a `credvaletd` that was
  started by hand.
- What the daemon says itself (the records, the warning about handing a
  value to a program, what "allow for a while" covers) stands above the
  details, which quote the requester. A requester cannot make a line
  break, so nothing it wrote stands among those statements. Further down
  it can word the end of a long detail to read like one of them.
- A value is typed into a field of the system's dialog. The field takes
  one line, so a private key cannot be entered there, and the value
  passes through the program of macOS that draws the dialog on its way
  to the daemon.
- Any program can show a dialog that looks like this one. It approves
  nothing, but a value typed into it goes to that program. The same holds
  for a window made to look like the app's.
- A daemon that is stopped takes its dialog down. One that is killed
  leaves it on screen for up to five and a half minutes. Its answer goes
  nowhere.
- The file that describes the service (`~/Library/LaunchAgents`) and the
  `credvaletd` it names can be changed by any program running as you, as
  such a program could always start `credvaletd` with options of its
  choosing. What stands in the way is the daemon's own refusal to serve a
  keychain vault without the checks, and the keychain, which gives the
  key to the program that stored it: a `credvaletd` that somebody changed
  makes macOS ask for your login password. The daemon says in a dialog
  of its own why that question is coming before it comes. Do not answer
  it unless you have just rebuilt `credvaletd` yourself.
- One vault has one daemon. While the service runs, the app cannot serve
  the same vault and says so when it is opened, and the service is not
  set up while the app serves it.

## Design

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes how the pieces fit
together and where each of these decisions is made in the code.
