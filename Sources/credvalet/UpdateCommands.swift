import ArgumentParser
import Foundation
import CredValetCore
import CredValetUpdate

// Finding out that there is a newer release, and installing it over this
// copy. The work is in CredValetUpdate, which the app uses as well.

struct UpdateCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "update", abstract: "Install the latest release of \(Brand.displayName) over this copy.",
        discussion: """
            Asks GitHub which release is the newest, and if it is newer than this one, \
            downloads it and puts it in the place of this copy: the app, or `\(Brand.cli)` \
            and `\(Brand.cli)d`, wherever they are. A daemon that macOS runs in the \
            background is started again.

              \(Brand.cli) update                   install the latest release
              \(Brand.cli) update --check           only say whether there is a newer one
              \(Brand.cli) update --auto-check off  do not look for one by itself

            What is downloaded is installed only if it is signed with the Developer ID of \
            this project, and newer than what is here. Your vault and its key are not \
            touched.

            By itself, \(Brand.displayName) asks GitHub once a day which release is the \
            newest, and says so when it is not this one. The request names this program \
            and its version, and nothing about you or your vault. `--auto-check off` \
            turns that off, for the app as well.
            """)

    enum Toggle: String, ExpressibleByArgument, CaseIterable {
        case on
        case off
    }

    @Flag(help: "Only say whether there is a newer release. Nothing is installed.")
    var check = false

    @Option(help: ArgumentHelp(
        "Look for a newer release once a day, and say when there is one.", valueName: "on|off"))
    var autoCheck: Toggle?

    @Option(help: ArgumentHelp(
        "Take the release's files from this folder or https address, not from GitHub. For trying a release before it is published: a folder is what scripts/release.sh leaves in dist/.",
        valueName: "folder-or-address"))
    var from: String?

    /// For the look that the notice starts in the background: say nothing.
    @Flag(help: .hidden)
    var quiet = false

    func validate() throws {
        if autoCheck != nil, check || from != nil {
            throw ValidationError("--auto-check changes a setting, and goes with nothing else.")
        }
        if check, from != nil {
            throw ValidationError("--check asks GitHub, and --from names the release's files itself: one or the other.")
        }
    }

    func run() throws {
        try attempt {
            let store = UpdateStore()
            if let autoCheck {
                try set(autoCheck, in: store)
            } else if check {
                try look(store)
            } else {
                try install(store)
            }
        }
    }

    private func set(_ choice: Toggle, in store: UpdateStore) throws {
        let state = store.change { $0.automatic = choice == .on }
        guard store.read().automatic == state.automatic else {
            throw CredValetError.storage(
                "cannot write \(store.file.path). The folder is made when the vault is first opened: start "
                + "\(Brand.displayName) once, then set this.")
        }
        print(choice == .on
            ? "\(Brand.displayName) looks for a newer release once a day, and says when there is one."
            : "\(Brand.displayName) no longer looks for newer releases by itself. `\(Brand.cli) update` still does when you run it.")
    }

    private func look(_ store: UpdateStore) throws {
        let latest: ReleaseVersion
        do {
            latest = try waiting { try await UpdateCheck(store: store).run() }
        } catch {
            // Nobody reads what the look in the background says.
            if quiet { return }
            throw error
        }
        guard !quiet else { return }
        if latest > .current {
            print(UpdateWording.available(latest))
            print("To update: \(UpdateWording.command)")
            print("What changed: \(ReleaseSource.standard.page(for: latest).absoluteString)")
        } else {
            print("\(Brand.displayName) \(ReleaseVersion.current) is the latest release.")
        }
    }

    private func install(_ store: UpdateStore) throws {
        let source = ReleaseSource.standard
        let expecting: ReleaseVersion?
        let files: URL
        if let from {
            expecting = nil
            files = try Self.place(named: from)
        } else {
            let latest = try waiting { try await UpdateCheck(store: store).run() }
            guard latest > .current else {
                print("\(Brand.displayName) \(ReleaseVersion.current) is the latest release. Nothing to do.")
                return
            }
            expecting = latest
            files = source.files(for: latest)
        }

        guard let program = SetupCommand.runningProgram() else {
            throw CredValetError.failed("cannot tell where this program is, to put the new one in its place")
        }
        let layout = InstalledLayout(program: URL(fileURLWithPath: program))
        guard CodeSignature.runningProgramIsRelease() else {
            throw CredValetError.unavailable(Self.notARelease(expecting, app: layout.kind == .app))
        }

        let fetcher = ReleaseFetcher()
        switch layout {
        case .app(let bundle):
            guard AppInstall.processes(running: bundle).isEmpty else {
                throw CredValetError.unavailable(
                    "\(Brand.displayName) is open, and updates itself: click the key in the menu bar, then Update Now. "
                    + "Or quit it from there and run this again.")
            }
            print("Downloading \(Brand.displayName)\(expecting.map { " \($0)" } ?? "")")
            let staged = try waiting { try await fetcher.stage(.app, from: files, expecting: expecting, beside: bundle) }
            defer { staged.discard() }
            try AppInstall.replace(bundle, with: staged)
            AppInstall.removePrevious(of: bundle)
            print("Updated \(Brand.displayName) from \(ReleaseVersion.current) to \(staged.version) in \(bundle.deletingLastPathComponent().path).")
            print("Open it to start it: open \(Self.quoted(bundle.path))")

        case .programs(let folder):
            // As things are before anything changes.
            let service = try? ServiceCommand.service()
            let standing = service?.standing()
            let serviceArguments = service?.installedArguments() ?? []

            print("Downloading \(Brand.displayName)\(expecting.map { " \($0)" } ?? "")")
            let staged = try waiting { try await fetcher.stage(.programs, from: files, expecting: expecting) }
            defer { staged.discard() }
            if ProgramInstall.needsAdministrator(for: folder) {
                print("Writing in \(folder.path) takes an administrator: sudo asks for your password.")
            }
            try ProgramInstall(elevate: Self.sudo).place(staged, in: folder)
            print("Updated \(Brand.cli) and \(Brand.cli)d from \(ReleaseVersion.current) to \(staged.version) in \(folder.path).")

            let daemon = folder.appendingPathComponent("\(Brand.cli)d").path
            if standing?.installed == true, standing?.daemon == daemon {
                // The new tool sets its own daemon up: it knows what that
                // one needs.
                var arguments = [folder.appendingPathComponent(Brand.cli).path, "service", "install"]
                if serviceArguments.contains("--insecure-file-key") { arguments.append("--insecure-file-key") }
                print("")
                guard Self.inTerminal(arguments) else {
                    throw CredValetError.failed(
                        "the programs are updated, but the daemon in the background was not started again: see above. "
                        + "Once that is settled: \(Brand.cli) service install")
                }
            } else if let answering = standing?.answering {
                print("The daemon that is running (pid \(answering)) is still \(ReleaseVersion.current). Stop it and start it again to run \(staged.version).")
            }
        }
    }

    // MARK: Parts

    /// What `--from` names: a folder, or an https address.
    static func place(named text: String) throws -> URL {
        if text.contains("://") {
            guard let url = URL(string: text), url.scheme?.lowercased() == "https", url.host != nil else {
                throw CredValetError.invalid("--from takes a folder or an https address.")
            }
            return url
        }
        let folder = URL(fileURLWithPath: SetupCommand.absolute(text))
        var isFolder: ObjCBool = false
        guard FileManager.default.fileExists(atPath: folder.path, isDirectory: &isFolder), isFolder.boolValue else {
            throw CredValetError.invalid("\(text) is not a folder.")
        }
        return folder
    }

    /// What a copy that was built on this Mac is told.
    static func notARelease(_ latest: ReleaseVersion?, app: Bool) -> String {
        (latest.map { UpdateWording.available($0) + " " } ?? "")
            + "This copy was built on this Mac, not installed from a release, so it does not replace itself: "
            + "what would take its place is signed by somebody else, and the keychain would ask for your login "
            + "password over that. To update a build: git pull, then ./install.sh --build\(app ? " --app" : ""). "
            + "To move to the release: \(UpdateWording.installer(app: app))"
    }

    private static func quoted(_ path: String) -> String {
        "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Runs a command on this terminal and says whether it worked.
    ///
    /// - Parameter input: what the command reads in the place of the
    ///   terminal, for one that is handed a file.
    private static func inTerminal(_ arguments: [String], input: FileHandle? = nil) -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: arguments[0])
        process.arguments = Array(arguments.dropFirst())
        if let input { process.standardInput = input }
        do {
            try process.run()
        } catch {
            warn("\(Brand.cli): cannot run \(arguments[0]): \(error.localizedDescription)")
            return false
        }
        process.waitUntilExit()
        return process.terminationStatus == 0
    }

    /// Runs a command as an administrator. sudo asks for the password on
    /// the terminal itself, whatever the command reads.
    private static let sudo: ProgramInstall.Elevation = { arguments, input in
        inTerminal(["/usr/bin/sudo"] + arguments, input: input)
    }
}

/// Waits here for work that is asynchronous: a command is not.
func waiting<Value: Sendable>(_ work: @escaping @Sendable () async throws -> Value) throws -> Value {
    let done = DispatchSemaphore(value: 0)
    let outcome = Outcome<Value>()
    Task.detached {
        do {
            outcome.set(.success(try await work()))
        } catch {
            outcome.set(.failure(error))
        }
        done.signal()
    }
    done.wait()
    guard let result = outcome.value else { throw CredValetError.internal("the work gave no result") }
    return try result.get()
}

private final class Outcome<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<Value, Error>?

    func set(_ result: Result<Value, Error>) {
        lock.withLock { self.result = result }
    }

    var value: Result<Value, Error>? { lock.withLock { result } }
}

/// The line that tells a person at a terminal that there is a newer
/// release, and the look that finds out.
///
/// Said to people, not to programs: only when the command was typed at a
/// terminal, and only for the commands a person types. An agent that runs
/// `\(Brand.cli)` reads what it prints, and a line about updating is not
/// something to put in front of it. The commands whose output belongs to
/// something else, a request's answer or a program that was started, say
/// nothing either.
enum UpdateNotice {
    /// The commands a person types to look at the vault or to change it.
    static let commands: Set<String> = [
        "status", "find", "list", "ls", "show", "describe", "review", "services", "add", "set", "rotate", "edit",
        "rm", "remove", "import", "grants", "session", "rules", "audit", "setup", "mcp-keys", "service", "test",
    ]

    /// How long after the line was shown it is shown again, in seconds.
    static let pause: TimeInterval = 24 * 3600

    /// What there is to do before a command runs.
    struct Plan: Equatable {
        /// The line to print, or nil.
        var line: String?
        /// Whether to ask GitHub, in the background.
        var look = false
    }

    /// - Parameters:
    ///   - arguments: the command line, without the program's name.
    ///   - atTerminal: whether a person is there: the command's input
    ///     and its errors are both a terminal.
    static func plan(
        arguments: [String], atTerminal: Bool, state: UpdateState, current: ReleaseVersion = .current, now: Date = Date()
    ) -> Plan {
        guard atTerminal, state.automatic, let command = arguments.first, commands.contains(command) else { return Plan() }
        var plan = Plan(look: state.isDue(now: now))
        if let newer = state.newer(than: current) {
            let shown = state.noticedAt.map { now.timeIntervalSince($0) }
            if shown == nil || shown.map({ $0 < 0 || $0 >= pause }) == true {
                plan.line = "\(UpdateWording.available(newer, current: current)) To update: \(UpdateWording.command)"
            }
        }
        return plan
    }

    /// Says the line if there is one to say, and starts the look if one
    /// is due. Never waits for the network: the command that was typed
    /// runs at once, and what the look finds is said the next time.
    static func show(arguments: [String] = Array(CommandLine.arguments.dropFirst())) {
        let atTerminal = Terminal.isTerminal(STDIN_FILENO) && Terminal.isTerminal(STDERR_FILENO)
        guard atTerminal else { return }
        let store = UpdateStore()
        let now = Date()
        let plan = plan(arguments: arguments, atTerminal: atTerminal, state: store.read(), now: now)
        if let line = plan.line {
            warn(line)
            store.change { $0.noticedAt = now }
        }
        if plan.look, let program = SetupCommand.runningProgram() {
            // Written down first, so that the commands typed meanwhile
            // do not each start a look of their own.
            store.change { $0.attemptedAt = now }
            let process = Process()
            process.executableURL = URL(fileURLWithPath: program)
            process.arguments = ["update", "--check", "--quiet"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try? process.run()
        }
    }
}
