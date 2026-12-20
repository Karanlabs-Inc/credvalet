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

- every yes to a request, in the app's panel and after a `y` on the
  terminal of `credvaletd`,
- a value typed into the app's prompt or taken from the clipboard there,
  before it is stored,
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
key file, so there is no way round through that switch.

**An answer counts for the request it was given to.** A yes or a typed
value is applied to the request that was on screen when it was given, and
dropped if that request has gone. The buttons that say yes come on a
moment after a request appears, so a click or a key press on its way to
another window is not taken as an answer.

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
form the filter does not know. The approval prompt says so in as many
words. If a key must never be exposed this way, add it with `--no-env`. It
can then only be used through `credvalet http` and the proxy.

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
  user.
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

**Not yet proven on a real Mac**

- Touch ID and the password dialog are asked for through the system's
  LocalAuthentication. That code was written against the documentation and
  tested with stand-ins that answer in its place. It has not been run with
  a real fingerprint yet.
- The Keychain access list was written against the documentation. How it
  behaves, with a build of your own or with a notarized release, has not
  been verified yet.
- That a debugger is refused by a build with the hardened runtime is what
  macOS documents. It has not been tried against credvalet.

**Builds and the master key**

- The protection of the master key rests on code signing. A release build
  is meant to be signed with the hardened runtime, so that other programs
  cannot attach to it, and its Keychain item is tied to that signature.
  There is no such release yet.
- A build made with `swift build` has neither. On a Mac with developer
  tools, a program running as you can attach to it and read its memory.
- `scripts/bundle-app.sh` signs the app with the hardened runtime, for
  your Mac only. To macOS every such build is a different program, so the
  keychain asks for your login password after each rebuild. It asks the
  same question when a copy that somebody else changed tries to read the
  key. Do not answer it unless you have just rebuilt the app yourself.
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
  program running as you, together with the audit log. Records and
  changes since then are gone, and nothing notices. The secrets in the
  file stay encrypted to a key the program does not have.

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
  tested and work. Go programs on macOS do not: they verify certificates
  with the system and ignore the file. Neither does the Ruby that ships
  with macOS. credvalet prints a hint when a command fails without having used
  the proxy. Use `credvalet http` or environment mode for such programs.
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
- `http://localhost` is whatever answers on that port. A record that
  lists a plain `http` host on this machine sends its secret to the
  program listening there, and another program running as you can take
  the port first, or the IPv6 side of it. Use this for development
  servers and development keys.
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
- An agent running as you can delete or damage the vault file and the
  audit log, and it can delete the vault's key from the keychain: the
  keychain asks for your password before it gives the key to another
  program, and asks nothing before it deletes it. credvalet cannot stop
  the damage. Nothing is given away by it, but a vault without its key
  cannot be read by anyone. Keep a backup that has both the vault
  directory and your login keychain (`~/Library/Keychains`), as a backup
  of your whole home folder has.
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
- A program running as you can get in the daemon's way. It can keep
  prompts waiting, take the proxy's places for connections for as long as
  it keeps making new ones, or stop the daemon, which the system then
  starts again. None of this gives a secret away, and none of it leaves
  the daemon unable to write its log: the proxy holds a limited number of
  connections and closes one that sends no request within half a minute,
  descriptors sent to the daemon's sockets are closed, and requests made
  at the same moment do not all fit under a rate limit.
- A name that is closed to agents is still a name. An agent that tries to
  add a record under it is told that one exists.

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

## Design

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes how the pieces fit
together and where each of these decisions is made in the code.
