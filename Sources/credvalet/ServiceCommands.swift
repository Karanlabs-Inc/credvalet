import ArgumentParser
import CryptoKit
import Foundation
import Security
import CredValetCore
import CredValetMCP

// Running the daemon in the background, for a setup without the app.

/// The daemon as a job that macOS starts at login and keeps for the
/// session: a launch agent of the person's own account.
///
/// The app runs the daemon inside itself and shows its windows. Without
/// the app somebody has to start `credvaletd`, and keep a terminal open
/// for its questions. This hands both to the system: launchd starts the
/// daemon, and the daemon asks in dialogs (`--approve dialog`).
///
/// Nothing here is new to a program that runs as the person. Such a
/// program can start `credvaletd` with options of its choosing today, and
/// it can write the file this writes. What keeps a vault whose key is in
/// the keychain from being served without a person is the daemon's own
/// refusal (`Daemon.checkGuards`), whoever starts it.
struct BackgroundService {
    typealias CommandResult = AgentSetup.CommandResult

    /// What the service takes from the machine it is set up on. Tests
    /// hand it folders of their own and a launchd that is made up.
    struct Environment {
        /// The vault the service is for.
        var paths: CredValetPaths
        /// The vault a daemon serves when it is told nothing.
        var defaultPaths: CredValetPaths
        /// Where the launch agents of this account are: ~/Library/LaunchAgents.
        var agents: URL
        /// Where the daemon's log goes: ~/Library/Logs.
        var logs: URL
        /// The number of the account, which names its session to launchd.
        var user: uid_t
        /// Runs a program with these arguments, the first being its path.
        var run: ([String]) -> CommandResult
        /// The process id of the daemon that answers for the vault, or nil
        /// if none does.
        var servingDaemon: () -> Int32?
        /// Whether a program is signed with the hardened runtime. Nil if
        /// that cannot be found out.
        var isHardened: (String) -> Bool?
        /// Waits. Tests do not.
        var sleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }
    }

    static let launchctl = "/bin/launchctl"

    var environment: Environment
    /// The full path of `credvaletd`.
    var daemon: String
    /// Keep the vault's key in a file. For trying the service out on a
    /// vault that holds nothing real.
    var insecureFileKey = false

    // MARK: Names

    /// The name launchd knows the job by.
    ///
    /// One job for one vault. The vault in its usual place has the plain
    /// name. Any other has a name that ends in a few characters made from
    /// its path, so that a second vault can have a service of its own and
    /// setting one up never replaces the other's.
    var label: String {
        let plain = "\(Brand.bundleIdentifier).daemon"
        guard environment.paths != environment.defaultPaths else { return plain }
        let digest = SHA256.hash(data: Data(environment.paths.home.path.utf8))
        return plain + "." + digest.prefix(4).map { String(format: "%02x", $0) }.joined()
    }

    /// The file that describes the job.
    var file: URL { environment.agents.appendingPathComponent("\(label).plist") }

    /// Where what the daemon reports is written.
    var log: URL { environment.logs.appendingPathComponent("\(label).log") }

    /// The job as launchctl names it: the account's session, then the label.
    private var target: String { "gui/\(environment.user)/\(label)" }
    private var domain: String { "gui/\(environment.user)" }

    // MARK: The job

    /// The arguments the daemon is started with.
    var arguments: [String] {
        var arguments = [daemon, "--approve", "dialog"]
        if environment.paths != environment.defaultPaths { arguments += ["--home", environment.paths.home.path] }
        if insecureFileKey { arguments.append("--insecure-file-key") }
        return arguments
    }

    /// What the job's file says.
    ///
    /// - `RunAtLoad`: started when the session begins, and right away
    ///   when the job is loaded.
    /// - `KeepAlive`, `Crashed`: started again if it crashes. Not if it
    ///   leaves by itself, which it does when it is told to stop and when
    ///   it will not serve: another daemon has the vault, or the options
    ///   are refused. Started again there, it would fail every ten
    ///   seconds for as long as the session lasts.
    /// - `LimitLoadToSessionType`: only in a session with a screen. The
    ///   daemon asks in dialogs.
    /// - `ProcessType`: it answers people who wait, so the system does
    ///   not slow it down as it does background work.
    var description: [String: Any] {
        [
            "Label": label,
            "ProgramArguments": arguments,
            "RunAtLoad": true,
            "KeepAlive": ["Crashed": true],
            "LimitLoadToSessionType": "Aqua",
            "ProcessType": "Interactive",
            "StandardErrorPath": log.path,
        ]
    }

    func fileContents() throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: description, format: .xml, options: 0)
    }

    // MARK: What launchd says

    /// What launchd knows of the job.
    struct Job: Equatable {
        /// `running`, `not running`, or whatever else launchd calls it.
        var state: String
        var processID: Int32?
    }

    /// The job as launchd has it, or nil if it has not been loaded.
    func job() -> Job? {
        let result = environment.run([Self.launchctl, "print", target])
        guard result.status == 0 else { return nil }
        return Self.job(fromPrinted: result.output)
    }

    /// Reads `launchctl print`. The lines that describe the job itself
    /// are the ones indented once. Further in are its sockets and its
    /// environment, which have states of their own.
    static func job(fromPrinted text: String) -> Job {
        var job = Job(state: "loaded", processID: nil)
        for line in text.split(separator: "\n") {
            guard line.hasPrefix("\t"), !line.hasPrefix("\t\t") else { continue }
            let parts = line.dropFirst().split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            switch parts[0] {
            case "state": job.state = parts[1]
            case "pid": job.processID = Int32(parts[1])
            default: break
            }
        }
        return job
    }

    // MARK: Setting up

    struct Report: Equatable {
        /// What was done, or would be, a line each.
        var steps: [String] = []
        /// What the person should know.
        var warnings: [String] = []
        /// The process id of the daemon, once it answers.
        var answering: Int32?
    }

    /// How long the daemon gets to answer after it was started, in
    /// seconds. It reads the vault and its key first, which is quick
    /// unless macOS asks the person for their password on the way.
    static let patience: TimeInterval = 15

    /// What is wrong with the daemon as a program to hand to launchd, as
    /// words for the person. Empty if nothing is.
    func warnings() -> [String] {
        var warnings: [String] = []
        if daemon.contains("/.build/") {
            warnings.append(
                "\(daemon) is a development build. The service stops working when that folder is cleaned or moved. "
                + "scripts/build-cli.sh makes a copy that stays.")
        }
        if environment.isHardened(daemon) == false {
            warnings.append(
                "\(daemon) is not signed with the hardened runtime, so another program running as you can attach "
                + "to it and read the vault's key out of its memory. scripts/build-cli.sh signs it that way.")
        }
        if insecureFileKey {
            warnings.append(
                "The vault's key will be kept in a file next to the vault, where any program running as you can "
                + "read it. For trying this out, not for real secrets.")
        }
        return warnings
    }

    /// Writes the job's file and has launchd start the job.
    ///
    /// - Parameter dryRun: say what would be done, and do none of it.
    /// - Throws: `CredValetError.invalid` if there is no daemon to run,
    ///   `.unavailable` if another daemon already serves the vault,
    ///   `.failed` if launchd does not take the job.
    func install(dryRun: Bool = false) throws -> Report {
        guard SetupCommand.isProgram(daemon) else {
            throw CredValetError.invalid(
                "there is no program at \(daemon). The service runs `\(Brand.cli)d`, which the \(Brand.displayName) "
                + "app does not need and does not bring: scripts/build-cli.sh builds it next to `\(Brand.cli)`. "
                + "Name another one with --daemon.")
        }
        var report = Report(warnings: warnings())

        // One vault has one daemon. If the one that serves now is not
        // this job, it is the app or a `credvaletd` somebody started, and
        // the job would be refused the vault each time it is started.
        let loaded = job()
        if let serving = environment.servingDaemon(), serving != loaded?.processID {
            throw CredValetError.unavailable(
                "\(Brand.displayName) is already running for this vault (pid \(serving)): the app, or `\(Brand.cli)d` "
                + "in a terminal. One vault has one daemon. Quit that one, then set the service up again.")
        }

        report.steps.append("write \(file.path)")
        if loaded != nil { report.steps.append("stop the service that is running") }
        report.steps.append("start the service: \(arguments.joined(separator: " "))")
        guard !dryRun else { return report }

        let contents = try fileContents()
        do {
            try FileManager.default.createDirectory(at: environment.agents, withIntermediateDirectories: true)
            // In place of whatever is there, a link included.
            try contents.write(to: file, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
        } catch {
            throw CredValetError.storage("cannot write \(file.path): \(error.localizedDescription)")
        }

        // launchd would make the log readable by every account of the
        // Mac. It writes to a file that is there as it finds it.
        try? FileManager.default.createDirectory(at: environment.logs, withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: log.path) {
            FileManager.default.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }

        if loaded != nil { try unload() }
        // A job that was once switched off with `launchctl disable` stays
        // off through every load until it is switched on again.
        _ = environment.run([Self.launchctl, "enable", target])
        var started = environment.run([Self.launchctl, "bootstrap", domain, file.path])
        // launchd reports a job as gone a moment before it will take the
        // same name again.
        var tries = 0
        while started.status != 0, tries < 10 {
            environment.sleep(0.5)
            tries += 1
            started = environment.run([Self.launchctl, "bootstrap", domain, file.path])
        }
        guard started.status == 0 else {
            throw CredValetError.failed(
                "launchd did not take the service (\(Self.said(started))). The file is at \(file.path).")
        }

        var waited: TimeInterval = 0
        while waited < Self.patience {
            if let serving = environment.servingDaemon() {
                report.answering = serving
                break
            }
            environment.sleep(0.25)
            waited += 0.25
        }
        return report
    }

    /// Stops the job and takes its file away.
    ///
    /// - Returns: false if there was nothing to take away.
    @discardableResult
    func remove() throws -> Bool {
        let loaded = job() != nil
        if loaded { try unload() }
        let present = FileManager.default.fileExists(atPath: file.path)
        if present {
            do {
                try FileManager.default.removeItem(at: file)
            } catch {
                throw CredValetError.storage("cannot remove \(file.path): \(error.localizedDescription)")
            }
        }
        return loaded || present
    }

    /// Has launchd stop the job and forget it, and waits until it has.
    /// The daemon is told to stop, and stops as it does on Ctrl-C.
    private func unload() throws {
        let stopped = environment.run([Self.launchctl, "bootout", target])
        var tries = 0
        while job() != nil, tries < 40 {
            environment.sleep(0.25)
            tries += 1
        }
        guard job() == nil else {
            throw CredValetError.failed("launchd did not stop the service (\(Self.said(stopped)))")
        }
    }

    /// What a command printed, on one line, or how it ended if it
    /// printed nothing.
    private static func said(_ result: CommandResult) -> String {
        let text = result.output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }.joined(separator: "; ")
        return text.isEmpty ? "status \(result.status)" : Printable.clean(text, limit: 300)
    }

    // MARK: How things are

    struct Standing: Equatable {
        /// The job's file is there.
        var installed: Bool
        /// The program the file names, if it could be read.
        var daemon: String?
        /// What launchd says of the job, if it has it.
        var job: Job?
        /// The daemon that answers for the vault.
        var answering: Int32?
    }

    func standing() -> Standing {
        var standing = Standing(installed: false, daemon: nil, job: job(), answering: environment.servingDaemon())
        if let data = FileManager.default.contents(atPath: file.path) {
            standing.installed = true
            let read = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            standing.daemon = (read?["ProgramArguments"] as? [String])?.first
        }
        return standing
    }
}

extension BackgroundService.Environment {
    /// This machine and this account.
    static func current(paths: CredValetPaths = .resolve()) -> BackgroundService.Environment {
        let library = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library")
        return BackgroundService.Environment(
            paths: paths, defaultPaths: CredValetPaths.resolve(environment: [:]),
            agents: library.appendingPathComponent("LaunchAgents"), logs: library.appendingPathComponent("Logs"),
            user: getuid(), run: SetupCommand.run,
            servingDaemon: {
                guard let client = try? CredValetClient(paths: paths) else { return nil }
                defer { client.close() }
                return try? client.call(Status()).processID
            },
            isHardened: BackgroundService.isHardened)
    }
}

extension BackgroundService {
    /// The `credvaletd` that belongs to this `credvalet`: the one next to
    /// it, where the build puts both.
    static func daemonBesideThisProgram() -> String? {
        guard let running = SetupCommand.runningProgram() else { return nil }
        return URL(fileURLWithPath: running).deletingLastPathComponent().appendingPathComponent("\(Brand.cli)d").path
    }

    /// Whether the program at `path` is signed with the hardened runtime,
    /// which keeps other programs of the same account from attaching to
    /// it. Nil if its signature cannot be read.
    static func isHardened(_ path: String) -> Bool? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else {
            return nil
        }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let read = information as? [String: Any] else {
            return nil
        }
        // A program that is not signed at all has no flags to read.
        guard let flags = read[kSecCodeInfoFlags as String] as? UInt32 else { return false }
        return flags & SecCodeSignatureFlags.runtime.rawValue != 0
    }
}

struct ServiceCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "service", abstract: "Run \(Brand.displayName) in the background, without the app.",
        discussion: """
            The \(Brand.displayName) app runs the daemon itself. Without the app, somebody has \
            to start `\(Brand.cli)d` and keep it running. This has macOS do that: the daemon \
            starts when you log in, and asks in a dialog when a request needs you. With \
            the vault's key in the keychain, a yes is then confirmed with Touch ID or \
            your password.

              \(Brand.cli) service install     set it up and start it
              \(Brand.cli) service status      show whether it is set up and running
              \(Brand.cli) service remove      stop it and take it out again

            Use this or the app, not both: one vault has one daemon.
            """,
        subcommands: [ServiceInstallCommand.self, ServiceStatusCommand.self, ServiceRemoveCommand.self],
        defaultSubcommand: ServiceStatusCommand.self)

    /// The service for the vault this command works on.
    static func service(daemon: String? = nil, insecureFileKey: Bool = false) throws -> BackgroundService {
        let named = daemon.map(SetupCommand.absolute)
        guard let program = named ?? BackgroundService.daemonBesideThisProgram() else {
            throw CredValetError.failed("cannot tell where this program is, to look for `\(Brand.cli)d` next to it. Name it with --daemon.")
        }
        return BackgroundService(environment: .current(), daemon: program, insecureFileKey: insecureFileKey)
    }
}

struct ServiceInstallCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "install", abstract: "Start the daemon now and at every login.",
        discussion: """
            Writes a launch agent into ~/Library/LaunchAgents and loads it. Run again, it \
            replaces what it wrote and starts the daemon anew: do that after you have \
            built or moved `\(Brand.cli)d`.

            macOS may tell you that a background item was added. The first start of a \
            newly built `\(Brand.cli)d` on a vault that exists asks for your login \
            password once, for the keychain.
            """)

    @Flag(name: .customLong("print"), help: "Show what would be done, and do nothing.")
    var printOnly = false

    @Option(help: "The \(Brand.cli)d to run, if not the one next to this program. A full path.")
    var daemon: String?

    @Flag(help: "Keep the vault's key in a file next to the vault, where any program running as you can read it. For trying the service out.")
    var insecureFileKey = false

    func run() throws {
        try attempt {
            let service = try ServiceCommand.service(daemon: daemon, insecureFileKey: insecureFileKey)
            let report = try service.install(dryRun: printOnly)
            for warning in report.warnings { warn("warning: \(Printable.clean(warning))") }
            if printOnly {
                for step in report.steps { print("would \(Printable.clean(step))") }
                print("")
                print(String(decoding: try service.fileContents(), as: UTF8.self), terminator: "")
                print("Nothing was changed. Run it without --print to do this.")
                return
            }
            print("Wrote \(service.file.path)")
            if let pid = report.answering {
                print("The daemon is running (pid \(pid)) and starts again each time you log in.")
                print("A request that needs you comes up as a dialog.")
            } else {
                print("The service is set up, but the daemon has not answered yet.")
                print("If macOS is asking for your login password, the daemon is waiting for the keychain: it says why in a dialog first.")
                print("Otherwise look at its log.")
            }
            print("Log: \(service.log.path)")
            print("To take it out again: \(Brand.cli) service remove")
        }
    }
}

struct ServiceRemoveCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "remove", abstract: "Stop the daemon and take the service out again.",
        discussion: "The vault stays as it is. So does the daemon's log.")

    func run() throws {
        try attempt {
            let service = try ServiceCommand.service()
            if try service.remove() {
                print("Stopped the service and removed \(service.file.path)")
            } else {
                print("There is no service for this vault: nothing at \(service.file.path)")
            }
        }
    }
}

struct ServiceStatusCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "status", abstract: "Show whether the service is set up and running.")

    func run() throws {
        try attempt {
            let service = try ServiceCommand.service()
            let standing = service.standing()
            var rows = [["service", standing.installed ? "set up (\(service.file.path))" : "not set up"]]
            if let daemon = standing.daemon { rows.append(["runs", daemon]) }
            if let job = standing.job {
                rows.append(["launchd", job.processID.map { "\(job.state) (pid \($0))" } ?? job.state])
            } else if standing.installed {
                rows.append(["launchd", "not loaded: it starts at the next login, or with `\(Brand.cli) service install`"])
            }
            switch (standing.answering, standing.job?.processID) {
            case (let answering?, let job?) where answering == job:
                rows.append(["daemon", "answers (pid \(answering))"])
            case (let answering?, _):
                rows.append(["daemon", "answers (pid \(answering)), and is not the service: the app, or `\(Brand.cli)d` in a terminal"])
            case (nil, _):
                rows.append(["daemon", "does not answer"])
            }
            rows.append(["vault", service.environment.paths.home.path])
            if standing.installed || standing.job != nil { rows.append(["log", service.log.path]) }
            Output.table(rows)
        }
    }
}
