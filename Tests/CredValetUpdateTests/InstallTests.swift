import Foundation
import XCTest
import CredValetCore
@testable import CredValetUpdate

final class InstallTests: XCTestCase {
    private var folder: TestFolder!

    override func setUpWithError() throws {
        folder = try TestFolder()
    }

    override func tearDown() {
        folder.remove()
    }

    private func staged(_ kind: InstallKind, marker: String? = nil) async throws -> StagedRelease {
        let release = try folder.folder("release-\(UUID().uuidString.prefix(6))")
        try MadeUpRelease.make(in: release, marker: marker)
        return try await ReleaseFetcher(transport: MadeUpGitHub(), current: longAgo, signature: .anything)
            .stage(kind, from: release)
    }

    // MARK: Where this copy is

    func testTheLayoutIsToldFromWhereTheProgramIs() {
        func layout(_ program: String) -> String {
            switch InstalledLayout(program: URL(fileURLWithPath: program)) {
            case .app(let bundle): return "app \(bundle.path)"
            case .programs(let folder): return "programs \(folder.path)"
            }
        }
        XCTAssertEqual(layout("/Applications/CredValet.app/Contents/Helpers/credvalet"), "app /Applications/CredValet.app")
        XCTAssertEqual(layout("/Users/sam/Apps/CredValet.app/Contents/MacOS/CredValet"), "app /Users/sam/Apps/CredValet.app")
        XCTAssertEqual(layout("/usr/local/bin/credvalet"), "programs /usr/local/bin")
        // Not an app: a folder that happens to be called Contents.
        XCTAssertEqual(layout("/opt/thing/Contents/Helpers/credvalet"), "programs /opt/thing/Contents/Helpers")
        // Nor is a program that lies somewhere else in an app.
        XCTAssertEqual(layout("/Applications/Other.app/Contents/Resources/credvalet"), "programs /Applications/Other.app/Contents/Resources")
        XCTAssertEqual(InstalledLayout.app(bundle: URL(fileURLWithPath: "/a.app")).kind, .app)
        XCTAssertEqual(InstalledLayout.programs(folder: URL(fileURLWithPath: "/bin")).kind, .programs)
    }

    // MARK: The app

    private func marker(of app: URL) -> String? {
        try? String(contentsOf: app.appendingPathComponent("Contents/Resources/marker"), encoding: .utf8)
    }

    func testTheAppIsReplacedAndTheOldOneKeptUntilItHasStopped() async throws {
        let applications = try folder.folder("Applications")
        let target = try MadeUpRelease.app(in: applications, marker: "old")
        let staged = try await staged(.app, marker: "new")
        defer { staged.discard() }

        XCTAssertNil(AppInstall.obstacle(to: target))
        let previous = try AppInstall.replace(target, with: staged, signature: .anything)
        XCTAssertEqual(marker(of: target), "new")
        XCTAssertEqual(previous.path, applications.appendingPathComponent(".\(Brand.displayName).app.previous").path)
        XCTAssertEqual(marker(of: previous), "old")

        AppInstall.removePrevious(of: target)
        XCTAssertFalse(FileManager.default.fileExists(atPath: previous.path))
        XCTAssertEqual(marker(of: target), "new")
    }

    func testAnOldCopyThatWasLeftBehindIsNotInTheWay() async throws {
        let applications = try folder.folder("Applications")
        let target = try MadeUpRelease.app(in: applications, marker: "old")
        try FileManager.default.createDirectory(at: AppInstall.previous(of: target), withIntermediateDirectories: true)
        let staged = try await staged(.app, marker: "new")
        defer { staged.discard() }
        let previous = try AppInstall.replace(target, with: staged, signature: .anything)
        XCTAssertEqual(marker(of: previous), "old")
        XCTAssertEqual(marker(of: target), "new")
    }

    func testAnAppThatDoesNotArriveWholeLeavesTheOldOneInPlace() async throws {
        let applications = try folder.folder("Applications")
        let target = try MadeUpRelease.app(in: applications, marker: "old")
        let staged = try await staged(.app, marker: "new")
        defer { staged.discard() }

        let broken = SignatureCheck(verify: { _ in throw CredValetError.denied("has no valid code signature") }, isHardened: { _ in true })
        XCTAssertThrowsError(try AppInstall.replace(target, with: staged, signature: broken)) {
            XCTAssertTrue(($0 as? CredValetError)?.message.contains("What was there is back in its place") == true, "\($0)")
        }
        XCTAssertEqual(marker(of: target), "old")
        XCTAssertFalse(FileManager.default.fileExists(atPath: AppInstall.previous(of: target).path))
    }

    func testAnAppInAFolderThatCannotBeWrittenIsLeftToTheInstaller() async throws {
        let applications = try folder.folder("Applications")
        let target = try MadeUpRelease.app(in: applications, marker: "old")
        let staged = try await staged(.app, marker: "new")
        defer { staged.discard() }
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: applications.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: applications.path) }

        XCTAssertNotNil(AppInstall.obstacle(to: target))
        XCTAssertThrowsError(try AppInstall.replace(target, with: staged, signature: .anything)) {
            let error = $0 as? CredValetError
            XCTAssertEqual(error?.code, .denied)
            XCTAssertTrue(error?.message.contains(UpdateWording.installer(app: true)) == true, "\($0)")
        }
        XCTAssertEqual(marker(of: target), "old")
    }

    func testOnlyAnAppIsPutInThePlaceOfAnApp() async throws {
        let applications = try folder.folder("Applications")
        let target = try MadeUpRelease.app(in: applications, marker: "old")
        let staged = try await staged(.programs)
        defer { staged.discard() }
        XCTAssertThrowsError(try AppInstall.replace(target, with: staged, signature: .anything))
        XCTAssertEqual(marker(of: target), "old")
    }

    func testNoProcessRunsAnAppThatIsNotOpen() throws {
        let target = try MadeUpRelease.app(in: try folder.folder("Applications"))
        XCTAssertEqual(AppInstall.processes(running: target), [])
        XCTAssertEqual(AppInstall.processes(running: folder.url.appendingPathComponent("Missing.app")), [])
    }

    func testAProcessThatRunsTheAppIsFound() throws {
        let target = try MadeUpRelease.app(in: try folder.folder("Applications"))
        // The tool stands in for the app's program: `mcp` waits on its input.
        let process = Process()
        process.executableURL = target.appendingPathComponent("Contents/MacOS/\(Brand.displayName)")
        process.arguments = ["mcp"]
        let input = Pipe()
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        defer {
            try? input.fileHandleForWriting.close()
            process.terminate()
            process.waitUntilExit()
        }
        XCTAssertEqual(AppInstall.processes(running: target), [process.processIdentifier])
    }

    /// The new app is opened once the old one has gone, and not before:
    /// two of them would both want the vault.
    func testTheNewAppIsOpenedOnceTheOldOneHasGone() throws {
        let applications = try folder.folder("Applications")
        let target = applications.appendingPathComponent("\(Brand.displayName).app")
        let previous = AppInstall.previous(of: target)
        try FileManager.default.createDirectory(at: previous, withIntermediateDirectories: true)
        // In the place of `open`: writes down what it was asked to open.
        let opened = folder.url.appendingPathComponent("opened")
        let opener = folder.url.appendingPathComponent("opener")
        try Data("#!/bin/sh\nprintf '%s' \"$1\" > '\(opened.path)'\n".utf8).write(to: opener)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: opener.path)

        let old = Process()
        old.executableURL = URL(fileURLWithPath: "/bin/sleep")
        old.arguments = ["30"]
        try old.run()
        defer { if old.isRunning { old.terminate() } }

        try AppInstall.relaunch(target, afterExitOf: old.processIdentifier, opener: opener.path)
        Thread.sleep(forTimeInterval: 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: opened.path), "the old one still runs")
        XCTAssertTrue(FileManager.default.fileExists(atPath: previous.path))

        old.terminate()
        old.waitUntilExit()
        let deadline = Date().addingTimeInterval(10)
        while !FileManager.default.fileExists(atPath: opened.path), Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        XCTAssertEqual(try? String(contentsOf: opened, encoding: .utf8), target.path)
        XCTAssertFalse(FileManager.default.fileExists(atPath: previous.path), "what was replaced is removed")
    }

    // MARK: The programs

    func testTheProgramsAreReplacedInTheirFolder() async throws {
        let bin = try folder.folder("bin")
        for program in ProgramInstall.programs {
            try Data("old".utf8).write(to: bin.appendingPathComponent(program))
        }
        try Data("keep".utf8).write(to: bin.appendingPathComponent("something-else"))
        let staged = try await staged(.programs)
        defer { staged.discard() }

        XCTAssertFalse(ProgramInstall.needsAdministrator(for: bin))
        try ProgramInstall(elevate: nil, signature: .anything).place(staged, in: bin)
        for program in ProgramInstall.programs {
            let installed = bin.appendingPathComponent(program)
            XCTAssertTrue(ReleaseFetcher.isProgram(installed), program)
            XCTAssertEqual(ReleaseFetcher.version(of: installed), .current)
        }
        XCTAssertEqual(
            try FileManager.default.contentsOfDirectory(atPath: bin.path).sorted(),
            (ProgramInstall.programs + ["something-else"]).sorted(), "nothing is left beside them")
    }

    /// A link at the name, such as the one to the tool inside the app, is
    /// replaced and not written through.
    func testALinkAtTheNameIsReplaced() async throws {
        let bin = try folder.folder("bin")
        let elsewhere = folder.url.appendingPathComponent("elsewhere")
        try Data("keep".utf8).write(to: elsewhere)
        try FileManager.default.createSymbolicLink(at: bin.appendingPathComponent(Brand.cli), withDestinationURL: elsewhere)
        let staged = try await staged(.programs)
        defer { staged.discard() }
        try ProgramInstall(elevate: nil, signature: .anything).place(staged, in: bin)
        XCTAssertEqual(try String(contentsOf: elsewhere, encoding: .utf8), "keep")
        XCTAssertTrue(ReleaseFetcher.isProgram(bin.appendingPathComponent(Brand.cli)))
    }

    func testAFolderOnlyAnAdministratorWritesInTakesOne() async throws {
        let bin = try folder.folder("bin")
        for program in ProgramInstall.programs {
            try Data("old".utf8).write(to: bin.appendingPathComponent(program))
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: bin.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: bin.path) }
        let staged = try await staged(.programs)
        defer { staged.discard() }
        XCTAssertTrue(ProgramInstall.needsAdministrator(for: bin))

        // Nobody to ask: said, and nothing is tried.
        XCTAssertThrowsError(try ProgramInstall(elevate: nil, signature: .anything).place(staged, in: bin)) {
            XCTAssertEqual(($0 as? CredValetError)?.code, .denied)
        }

        // A password that is not given ends it, with nothing changed.
        XCTAssertThrowsError(try ProgramInstall(elevate: { _, _ in false }, signature: .anything).place(staged, in: bin)) {
            XCTAssertEqual(($0 as? CredValetError)?.code, .denied)
        }
        XCTAssertEqual(try String(contentsOf: bin.appendingPathComponent(Brand.cli), encoding: .utf8), "old")

        // With somebody to ask: both programs are copied in and checked
        // before either is renamed, with the installer's own commands.
        let commands = Commands()
        let administrator: ProgramInstall.Elevation = { command, input in
            commands.add(command)
            return Self.asAdministrator(of: bin, command, input: input)
        }
        try ProgramInstall(elevate: administrator, signature: .anything).place(staged, in: bin)
        let daemon = "\(Brand.cli)d"
        func arriving(_ program: String) -> String { bin.appendingPathComponent(".\(program).installing").path }
        // No command names a file outside the folder: the administrator
        // reads the release from what was handed over open.
        XCTAssertEqual(commands.all, [
            ["/bin/cp", "/dev/stdin", arriving(daemon)],
            ["/bin/chmod", "0755", arriving(daemon)],
            ["/bin/cp", "/dev/stdin", arriving(Brand.cli)],
            ["/bin/chmod", "0755", arriving(Brand.cli)],
            ["/bin/mv", "-f", arriving(daemon), bin.appendingPathComponent(daemon).path],
            ["/bin/mv", "-f", arriving(Brand.cli), bin.appendingPathComponent(Brand.cli).path],
        ])
        for program in ProgramInstall.programs {
            let installed = bin.appendingPathComponent(program)
            XCTAssertEqual(ProgramInstall.version(of: installed), .current, program)
            XCTAssertEqual(
                try Data(contentsOf: installed), try Data(contentsOf: staged.item.appendingPathComponent(program)), program)
            let mode = (try FileManager.default.attributesOfItem(atPath: installed.path))[.posixPermissions] as? NSNumber
            XCTAssertEqual(mode?.intValue, 0o755, program)
        }
        XCTAssertEqual(
            try FileManager.default.contentsOfDirectory(atPath: bin.path).sorted(), ProgramInstall.programs.sorted())
    }

    /// A link in the place of a program of the release, put there after
    /// it was checked, is not followed by the administrator: it could
    /// lead to a file that only the administrator may read.
    func testALinkPutInThePlaceOfAProgramIsNotReadAsAnAdministrator() async throws {
        let bin = try folder.folder("bin")
        for program in ProgramInstall.programs {
            try Data("old".utf8).write(to: bin.appendingPathComponent(program))
        }
        let secret = folder.url.appendingPathComponent("only-for-the-administrator")
        try Data("made up, and not for everybody".utf8).write(to: secret)
        let staged = try await staged(.programs)
        defer { staged.discard() }
        let daemon = staged.item.appendingPathComponent("\(Brand.cli)d")
        try FileManager.default.removeItem(at: daemon)
        try FileManager.default.createSymbolicLink(at: daemon, withDestinationURL: secret)

        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: bin.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: bin.path) }
        let commands = Commands()
        let administrator: ProgramInstall.Elevation = { command, input in
            commands.add(command)
            return Self.asAdministrator(of: bin, command, input: input)
        }
        XCTAssertThrowsError(try ProgramInstall(elevate: administrator, signature: .anything).place(staged, in: bin)) {
            XCTAssertEqual(($0 as? CredValetError)?.code, .denied)
        }
        XCTAssertFalse(commands.all.contains { $0.first == "/bin/cp" }, "nothing was copied: \(commands.all)")
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: bin.path)
        try assertUntouched(bin)
    }

    /// Stands in for `sudo`: does what it is told in a folder that this
    /// test has closed to itself.
    private static func asAdministrator(of folder: URL, _ command: [String], input: FileHandle?) -> Bool {
        try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: folder.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: folder.path) }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: command[0])
        process.arguments = Array(command.dropFirst())
        process.standardInput = input ?? FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return false }
        process.waitUntilExit()
        return process.terminationStatus == 0
    }

    func testAProgramThatDoesNotArriveWholeLeavesTheOldOnesInPlace() async throws {
        let bin = try folder.folder("bin")
        for program in ProgramInstall.programs {
            try Data("old".utf8).write(to: bin.appendingPathComponent(program))
        }
        let staged = try await staged(.programs)
        defer { staged.discard() }
        let broken = SignatureCheck(verify: { _ in throw CredValetError.denied("has no valid code signature") }, isHardened: { _ in true })
        XCTAssertThrowsError(try ProgramInstall(elevate: nil, signature: broken).place(staged, in: bin)) {
            XCTAssertEqual(($0 as? CredValetError)?.code, .denied)
            XCTAssertTrue(($0 as? CredValetError)?.message.contains("did not arrive whole") == true, "\($0)")
        }
        try assertUntouched(bin)
    }

    /// What was checked after the download can be swapped before it is
    /// put in place: the folder it lies in is the person's. Here the tool
    /// is swapped for something else, and then for an older release,
    /// which a signature alone would let through.
    func testWhatWasSwappedAfterTheCheckIsNotInstalled() async throws {
        for swap in ["something else", "an older release"] {
            let bin = try folder.folder("bin-\(UUID().uuidString.prefix(6))")
            for program in ProgramInstall.programs {
                try Data("old".utf8).write(to: bin.appendingPathComponent(program))
            }
            var staged = try await staged(.programs)
            defer { staged.discard() }
            if swap == "something else" {
                let tool = staged.item.appendingPathComponent(Brand.cli)
                try FileManager.default.removeItem(at: tool)
                try Data("#!/bin/sh\necho 99.0.0\n".utf8).write(to: tool)
                try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)
                // It says another version than the one that was checked.
            } else {
                // The programs are the same, and the release that was
                // checked was a newer one.
                staged = StagedRelease(
                    kind: staged.kind, version: ReleaseVersion(99, 0, 0), work: staged.work, item: staged.item)
            }
            XCTAssertThrowsError(try ProgramInstall(elevate: nil, signature: .anything).place(staged, in: bin), swap) {
                XCTAssertEqual(($0 as? CredValetError)?.code, .denied, swap)
                XCTAssertTrue(($0 as? CredValetError)?.message.contains("What was installed is still in place.") == true, "\($0)")
            }
            try assertUntouched(bin)
        }
    }

    private func assertUntouched(_ bin: URL, file: StaticString = #filePath, line: UInt = #line) throws {
        for program in ProgramInstall.programs {
            XCTAssertEqual(
                try String(contentsOf: bin.appendingPathComponent(program), encoding: .utf8), "old", program,
                file: file, line: line)
        }
        XCTAssertEqual(
            try FileManager.default.contentsOfDirectory(atPath: bin.path).sorted(), ProgramInstall.programs.sorted(),
            "nothing is left beside them", file: file, line: line)
    }
}

final class Commands: @unchecked Sendable {
    private let lock = NSLock()
    private var commands: [[String]] = []

    func add(_ command: [String]) {
        lock.withLock { commands.append(command) }
    }

    var all: [[String]] { lock.withLock { commands } }
}
