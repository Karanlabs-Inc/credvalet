import XCTest
import CredValetCore
import CredValetMCP
@testable import credvalet

/// A launchd that is made up: it keeps the jobs it was given in memory
/// and answers `launchctl` the way the real one does. Nothing is loaded
/// anywhere.
final class MadeUpLaunchd: @unchecked Sendable {
    private let lock = NSLock()
    private var jobs: [String: Int32] = [:]
    private var ran: [[String]] = []
    private var nextProcess: Int32 = 5000
    private var refusals = 0
    private var slowToLetGo = 0

    /// Every command that was run, without the path of launchctl.
    var commands: [[String]] { lock.withLock { ran } }
    /// The jobs that are loaded, by `gui/<user>/<label>`.
    var loaded: [String: Int32] { lock.withLock { jobs } }

    /// Refuses the next loads, as launchd does for a moment after it has
    /// let a job of the same name go.
    func refuseLoads(_ count: Int) { lock.withLock { refusals = count } }
    /// Goes on reporting a job for this many looks after it was told to
    /// let it go.
    func lingerFor(_ looks: Int) { lock.withLock { slowToLetGo = looks } }

    func run(_ arguments: [String]) -> AgentSetup.CommandResult {
        precondition(arguments.first == "/bin/launchctl", "only launchctl is run")
        let command = Array(arguments.dropFirst())
        return lock.withLock {
            ran.append(command)
            switch command.first {
            case "print":
                if let pid = jobs[command[1]] {
                    return .init(status: 0, output: Self.printed(command[1], pid: pid))
                }
                if slowToLetGo > 0 {
                    slowToLetGo -= 1
                    return .init(status: 0, output: Self.printed(command[1], pid: nil))
                }
                return .init(status: 113, output: "Bad request.\nCould not find service \"\(command[1])\"")
            case "bootout":
                guard jobs.removeValue(forKey: command[1]) != nil else {
                    return .init(status: 3, output: "Boot-out failed: 3: No such process")
                }
                return .init(status: 0, output: "")
            case "bootstrap":
                guard refusals == 0 else {
                    refusals -= 1
                    return .init(status: 5, output: "Bootstrap failed: 5: Input/output error")
                }
                guard let data = FileManager.default.contents(atPath: command[2]),
                      let read = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                      let label = read["Label"] as? String else {
                    return .init(status: 5, output: "Bootstrap failed: 5: Input/output error")
                }
                nextProcess += 1
                jobs["\(command[1])/\(label)"] = nextProcess
                return .init(status: 0, output: "")
            case "enable":
                return .init(status: 0, output: "")
            default:
                return .init(status: 64, output: "Unrecognized subcommand")
            }
        }
    }

    /// What `launchctl print` writes for a job, cut down to the lines of
    /// the kinds it has: the job's own, and those of what belongs to it.
    static func printed(_ target: String, pid: Int32?) -> String {
        var text = "\(target) = {\n\tactive count = 1\n\ttype = LaunchAgent\n"
        text += "\tstate = \(pid == nil ? "not running" : "running")\n\n"
        text += "\tprogram = /somewhere/credvaletd\n\tdefault environment = {\n\t\tPATH => /usr/bin:/bin\n\t}\n\n"
        if let pid { text += "\tpid = \(pid)\n" }
        text += "\tendpoints = {\n\t\t\"example\" = {\n\t\t\tstate = idle\n\t\t\tpid = 1\n\t\t}\n\t}\n"
        text += "\tlast exit code = (never exited)\n}\n"
        return text
    }
}

/// `credvalet service` hands the daemon to launchd, for a setup without
/// the app. These tests have a launchd of their own and folders of their
/// own: no job is loaded and nothing is written outside a temporary
/// directory.
final class ServiceTests: XCTestCase {
    private var root: URL!
    private var launchd: MadeUpLaunchd!
    /// The daemon that answers for the vault, as the tests have it.
    private var serving: Serving!

    private final class Serving: @unchecked Sendable {
        private let lock = NSLock()
        private var pid: Int32?
        /// Answer as the job that launchd runs does, whichever that is.
        var followsLaunchd: MadeUpLaunchd?
        var value: Int32? {
            get { lock.withLock { pid } ?? followsLaunchd?.loaded.values.first }
            set { lock.withLock { pid = newValue } }
        }
    }

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("credvalet-service-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        launchd = MadeUpLaunchd()
        serving = Serving()
        serving.followsLaunchd = launchd
        // Something that can be run, at a path that is not a build
        // folder. It is never started.
        try FileManager.default.createDirectory(at: root.appendingPathComponent("bin"), withIntermediateDirectories: true)
        XCTAssertTrue(FileManager.default.createFile(
            atPath: daemon, contents: Data("#!/bin/sh\n".utf8), attributes: [.posixPermissions: 0o755]))
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: root)
    }

    private var usualVault: CredValetPaths { CredValetPaths(home: root.appendingPathComponent("vault")) }
    private var daemon: String { root.appendingPathComponent("bin/credvaletd").path }

    private func service(
        vault: CredValetPaths? = nil, daemon named: String? = nil, hardened: Bool? = true,
        insecureFileKey: Bool = false
    ) -> BackgroundService {
        let launchd = launchd!
        let serving = serving!
        let environment = BackgroundService.Environment(
            paths: vault ?? usualVault, defaultPaths: usualVault,
            agents: root.appendingPathComponent("LaunchAgents"), logs: root.appendingPathComponent("Logs"),
            user: 501, run: { launchd.run($0) }, servingDaemon: { serving.value },
            isHardened: { _ in hardened }, sleep: { _ in })
        return BackgroundService(environment: environment, daemon: named ?? daemon, insecureFileKey: insecureFileKey)
    }

    private func read(_ file: URL) throws -> [String: Any] {
        let data = try Data(contentsOf: file)
        return try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    private func assertFails(
        _ code: CredValetError.Code, file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> Void
    ) -> String {
        do {
            try body()
            XCTFail("it went through", file: file, line: line)
            return ""
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, code, error.message, file: file, line: line)
            return error.message
        } catch {
            XCTFail("\(error)", file: file, line: line)
            return ""
        }
    }

    // MARK: The job

    func testTheJobStartsTheDaemonAtLoginAndHasItAskInDialogs() throws {
        let service = service()
        XCTAssertEqual(service.label, "com.karanlabs.credvalet.daemon")
        XCTAssertEqual(service.file.lastPathComponent, "com.karanlabs.credvalet.daemon.plist")

        let job = try XCTUnwrap(
            try PropertyListSerialization.propertyList(from: try service.fileContents(), format: nil) as? [String: Any])
        XCTAssertEqual(job["Label"] as? String, service.label)
        // A daemon in the background has no terminal, and without
        // `--approve` it would refuse whatever needs a person.
        XCTAssertEqual(job["ProgramArguments"] as? [String], [daemon, "--approve", "dialog"])
        XCTAssertEqual(job["RunAtLoad"] as? Bool, true)
        XCTAssertEqual(job["LimitLoadToSessionType"] as? String, "Aqua", "it asks in dialogs, which need a screen")
        XCTAssertEqual(job["StandardErrorPath"] as? String, service.log.path)
        XCTAssertTrue(service.log.path.hasPrefix(root.appendingPathComponent("Logs").path))
    }

    func testADaemonThatLeavesByItselfIsNotStartedOverAndOver() throws {
        // It leaves by itself when another daemon has the vault and when
        // its options are refused. Started again each time, it would fail
        // every ten seconds for as long as the session lasts.
        let job = service().description
        XCTAssertEqual(job["KeepAlive"] as? [String: Bool], ["Crashed": true])
    }

    func testAVaultElsewhereHasAServiceOfItsOwn() throws {
        let first = service(vault: CredValetPaths(home: root.appendingPathComponent("first")))
        let second = service(vault: CredValetPaths(home: root.appendingPathComponent("second")))
        for other in [first, second] {
            XCTAssertTrue(other.label.hasPrefix("com.karanlabs.credvalet.daemon."), other.label)
            let ending = other.label.dropFirst("com.karanlabs.credvalet.daemon.".count)
            XCTAssertEqual(ending.count, 8)
            XCTAssertTrue(ending.allSatisfy { $0.isHexDigit }, other.label)
            XCTAssertEqual(
                Array(other.arguments.dropFirst()), ["--approve", "dialog", "--home", other.environment.paths.home.path])
        }
        XCTAssertNotEqual(first.label, second.label)
        XCTAssertNotEqual(first.file, second.file)
        XCTAssertNotEqual(first.log, second.log)
        XCTAssertEqual(first.label, service(vault: CredValetPaths(home: root.appendingPathComponent("first"))).label)
    }

    // MARK: Setting up

    func testSettingUpWritesTheFileAndStartsTheJob() throws {
        let service = service()
        let report = try service.install()

        XCTAssertEqual(try read(service.file)["Label"] as? String, service.label)
        XCTAssertEqual(launchd.loaded.keys.sorted(), ["gui/501/com.karanlabs.credvalet.daemon"])
        XCTAssertEqual(report.answering, launchd.loaded.values.first)
        XCTAssertTrue(report.warnings.isEmpty, "\(report.warnings)")
        XCTAssertEqual(launchd.commands.filter { $0.first != "print" }, [
            ["enable", "gui/501/com.karanlabs.credvalet.daemon"],
            ["bootstrap", "gui/501", service.file.path],
        ])
        let mode = try FileManager.default.attributesOfItem(atPath: service.file.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o644)
    }

    func testTheLogIsForThePersonsOwnAccount() throws {
        // launchd makes a log that every account of the Mac can read. It
        // writes to one that is there as it finds it.
        let service = service()
        _ = try service.install()
        let mode = try FileManager.default.attributesOfItem(atPath: service.log.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)

        // What an earlier daemon wrote stays.
        try Data("an earlier line\n".utf8).write(to: service.log)
        _ = try service.install()
        XCTAssertEqual(try String(contentsOf: service.log, encoding: .utf8), "an earlier line\n")
    }

    func testSettingUpAgainReplacesWhatRuns() throws {
        let first = try service().install()
        let again = try service().install()
        XCTAssertNotEqual(first.answering, again.answering, "the daemon that ran before was left running")
        XCTAssertEqual(launchd.loaded.count, 1)
        XCTAssertTrue(again.steps.contains("stop the service that is running"))

        let changing = launchd.commands.filter { $0.first != "print" }.map { $0[0] }
        XCTAssertEqual(changing, ["enable", "bootstrap", "bootout", "enable", "bootstrap"])
    }

    func testItWaitsForALaunchdThatIsSlowToLetGo() throws {
        _ = try service().install()
        launchd.lingerFor(3)
        launchd.refuseLoads(2)
        let report = try service().install()
        XCTAssertNotNil(report.answering)
        XCTAssertEqual(launchd.commands.filter { $0.first == "bootstrap" }.count, 4, "one, then two refused, then one taken")
    }

    func testALaunchdThatDoesNotTakeTheJobIsReported() throws {
        launchd.refuseLoads(100)
        let message = assertFails(.failed) { _ = try service().install() }
        XCTAssertTrue(message.contains("Bootstrap failed: 5"), message)
        XCTAssertTrue(launchd.loaded.isEmpty)
    }

    func testItIsNotSetUpBesideADaemonThatAlreadyServesTheVault() throws {
        // The app, or `credvaletd` in a terminal. One vault has one
        // daemon: the job would be refused the vault at every start.
        serving.value = 4321
        let service = service()
        let message = assertFails(.unavailable) { _ = try service.install() }
        XCTAssertTrue(message.contains("pid 4321"), message)
        XCTAssertFalse(FileManager.default.fileExists(atPath: service.file.path))
        XCTAssertTrue(launchd.commands.allSatisfy { $0.first == "print" }, "\(launchd.commands)")

        // Not even to say what it would do.
        _ = assertFails(.unavailable) { _ = try service.install(dryRun: true) }
    }

    func testThereHasToBeADaemonToRun() throws {
        let missing = root.appendingPathComponent("gone/credvaletd").path
        let service = service(daemon: missing)
        let message = assertFails(.invalid) { _ = try service.install() }
        XCTAssertTrue(message.contains(missing), message)
        XCTAssertTrue(message.contains("scripts/build-cli.sh"), message)
        XCTAssertFalse(FileManager.default.fileExists(atPath: service.file.path))
        XCTAssertTrue(launchd.commands.isEmpty)
    }

    func testSayingWhatWouldBeDoneDoesNoneOfIt() throws {
        let service = service()
        let report = try service.install(dryRun: true)
        XCTAssertEqual(report.steps, [
            "write \(service.file.path)",
            "start the service: \(daemon) --approve dialog",
        ])
        XCTAssertNil(report.answering)
        XCTAssertFalse(FileManager.default.fileExists(atPath: service.file.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: service.environment.agents.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: service.environment.logs.path))
        XCTAssertTrue(launchd.commands.allSatisfy { $0.first == "print" }, "\(launchd.commands)")
    }

    func testTheFileTakesThePlaceOfALinkAndDoesNotFollowIt() throws {
        let service = service()
        try FileManager.default.createDirectory(at: service.environment.agents, withIntermediateDirectories: true)
        let elsewhere = root.appendingPathComponent("elsewhere.txt")
        try Data("left alone".utf8).write(to: elsewhere)
        try FileManager.default.createSymbolicLink(at: service.file, withDestinationURL: elsewhere)

        _ = try service.install()
        XCTAssertEqual(try String(contentsOf: elsewhere, encoding: .utf8), "left alone")
        let kind = try FileManager.default.attributesOfItem(atPath: service.file.path)[.type] as? FileAttributeType
        XCTAssertEqual(kind, .typeRegular)
    }

    func testADaemonThatDoesNotAnswerIsNotSaidToRun() throws {
        // It waits for the keychain, or it left. Either way the service
        // is set up, and the person is told that nothing answers yet.
        serving.followsLaunchd = nil
        let report = try service().install()
        XCTAssertNil(report.answering)
        XCTAssertEqual(launchd.loaded.count, 1)
    }

    // MARK: What the person is warned about

    func testTheDaemonToRunIsLookedAt() throws {
        XCTAssertTrue(service().warnings().isEmpty)

        let unsigned = service(hardened: false).warnings()
        XCTAssertEqual(unsigned.count, 1)
        XCTAssertTrue(unsigned[0].contains("hardened runtime"), unsigned[0])
        XCTAssertTrue(unsigned[0].contains("scripts/build-cli.sh"), unsigned[0])
        XCTAssertTrue(service(hardened: nil).warnings().isEmpty, "what cannot be found out is not claimed")

        // A build folder is cleaned and moved.
        let development = service(daemon: "/Users/me/credvalet/.build/release/credvaletd").warnings()
        XCTAssertEqual(development.count, 1)
        XCTAssertTrue(development[0].contains("development build"), development[0])
    }

    func testAKeyInAFileIsAskedForByNameAndWarnedAbout() throws {
        let plain = service(insecureFileKey: true)
        XCTAssertEqual(plain.arguments.last, "--insecure-file-key")
        XCTAssertTrue(plain.warnings().contains { $0.contains("any program running as you") })
        XCTAssertFalse(service().arguments.contains("--insecure-file-key"))
    }

    func testTheSignatureOfARealProgramIsRead() {
        // What the build links is signed for this Mac and nothing more.
        XCTAssertEqual(BackgroundService.isHardened(Harness.trampoline), false)
        XCTAssertNil(BackgroundService.isHardened(root.appendingPathComponent("nothing-here").path))
    }

    // MARK: Taking it out

    func testRemovingStopsTheJobAndTakesTheFileAway() throws {
        let service = service()
        _ = try service.install()
        XCTAssertTrue(try service.remove())
        XCTAssertTrue(launchd.loaded.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: service.file.path))
        XCTAssertEqual(launchd.commands.last { $0.first != "print" }, ["bootout", "gui/501/com.karanlabs.credvalet.daemon"])

        // Nothing left to take away, and nothing is asked of launchd but
        // whether it has the job.
        let before = launchd.commands.count
        XCTAssertFalse(try service.remove())
        XCTAssertTrue(launchd.commands.dropFirst(before).allSatisfy { $0.first == "print" })
    }

    func testRemovingLeavesAnotherVaultsServiceAlone() throws {
        let other = service(vault: CredValetPaths(home: root.appendingPathComponent("other")))
        _ = try other.install()
        serving.value = nil
        XCTAssertFalse(try service().remove())
        XCTAssertEqual(launchd.loaded.count, 1)
        XCTAssertTrue(FileManager.default.fileExists(atPath: other.file.path))
    }

    func testAFileWithoutAJobIsTakenAwayToo() throws {
        // Set up, then unloaded by hand or by a restart in between.
        let service = service()
        _ = try service.install()
        _ = launchd.run(["/bin/launchctl", "bootout", "gui/501/\(service.label)"])
        XCTAssertTrue(try service.remove())
        XCTAssertFalse(FileManager.default.fileExists(atPath: service.file.path))
    }

    // MARK: How things are

    func testWhatLaunchdPrintsIsReadForTheJobItself() {
        // The job's own lines are indented once. Its sockets have states
        // and process ids of their own, further in.
        let running = BackgroundService.job(fromPrinted: MadeUpLaunchd.printed("gui/501/x", pid: 4242))
        XCTAssertEqual(running, BackgroundService.Job(state: "running", processID: 4242))
        let waiting = BackgroundService.job(fromPrinted: MadeUpLaunchd.printed("gui/501/x", pid: nil))
        XCTAssertEqual(waiting, BackgroundService.Job(state: "not running", processID: nil))
        XCTAssertEqual(BackgroundService.job(fromPrinted: ""), BackgroundService.Job(state: "loaded", processID: nil))
    }

    func testTheStandingSaysWhatIsSetUpAndWhoAnswers() throws {
        let service = service()
        serving.followsLaunchd = nil
        XCTAssertEqual(
            service.standing(), BackgroundService.Standing(installed: false, daemon: nil, job: nil, answering: nil))

        serving.followsLaunchd = launchd
        _ = try service.install()
        let pid = try XCTUnwrap(launchd.loaded.values.first)
        XCTAssertEqual(service.standing(), BackgroundService.Standing(
            installed: true, daemon: daemon,
            job: BackgroundService.Job(state: "running", processID: pid), answering: pid))

        // The app took the vault while the job was not running.
        _ = launchd.run(["/bin/launchctl", "bootout", "gui/501/\(service.label)"])
        serving.value = 777
        let standing = service.standing()
        XCTAssertTrue(standing.installed)
        XCTAssertNil(standing.job)
        XCTAssertEqual(standing.answering, 777)
    }

    // MARK: The command

    func testTheCommandIsThere() throws {
        XCTAssertTrue(try CredValet.parseAsRoot(["service"]) is ServiceStatusCommand, "status is what it does when told nothing")
        let install = try XCTUnwrap(try CredValet.parseAsRoot(["service", "install", "--print"]) as? ServiceInstallCommand)
        XCTAssertTrue(install.printOnly)
        XCTAssertFalse(install.insecureFileKey)
        XCTAssertTrue(try CredValet.parseAsRoot(["service", "remove"]) is ServiceRemoveCommand)
    }
}
