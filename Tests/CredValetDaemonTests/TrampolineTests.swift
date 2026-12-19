import Darwin
import Foundation
import XCTest
@testable import CredValetDaemon

/// The marker argument turns a program that hosts a daemon into whatever
/// command follows it. That is for the daemon's own use, and these tests
/// are about who else it works for.
///
/// No daemon is started and no vault is opened: a trampoline becomes the
/// command, or refuses, before anything else in the program runs.
final class TrampolineTests: XCTestCase {
    private var folder: URL!

    override func setUpWithError() throws {
        folder = URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
        try FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: folder)
    }

    func testAChildOfLaunchdMayNotActAsATrampoline() {
        XCTAssertFalse(Trampoline.mayRun(parent: 1), "started through the system, or left behind by its parent")
        XCTAssertFalse(Trampoline.mayRun(parent: 0))
        XCTAssertFalse(Trampoline.mayRun(parent: -1))
    }

    /// The parent need not be the same program. The app, `credvaletd` and
    /// these tests all host daemons, and the tests start `credvaletd` as
    /// their trampoline.
    func testAChildOfAnyOtherProcessMay() {
        XCTAssertTrue(Trampoline.mayRun(parent: getpid()))
        XCTAssertTrue(Trampoline.mayRun(parent: 2))
        XCTAssertTrue(Trampoline.mayRun(parent: 99_999))
    }

    /// Started the way a daemon starts it, as a child of the process that
    /// hosts the daemon, it becomes the command.
    func testStartedByItsHostItBecomesTheCommand() throws {
        let made = folder.appendingPathComponent("made")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Harness.trampoline)
        process.arguments = [Trampoline.marker, "pipe", "-", "/", "/usr/bin/touch", "touch", made.path]
        process.environment = ["CREDVALET_HOME": folder.path]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        let errors = Foundation.Pipe()
        process.standardError = errors
        try process.run()
        let said = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()

        XCTAssertEqual(process.terminationStatus, 0, said)
        XCTAssertTrue(FileManager.default.fileExists(atPath: made.path))
    }

    /// The same arguments in a process whose parent is launchd, which is
    /// where `open -a <app> --args …` puts the app. Nothing here goes
    /// through `open`: a shell is left behind by its parent, waits until
    /// launchd has taken it in, and then turns into the trampoline.
    func testLeftToLaunchdItRunsNothingAndSaysWhy() throws {
        let made = folder.appendingPathComponent("made")
        let said = folder.appendingPathComponent("said")
        let pidFile = folder.appendingPathComponent("pid")
        let orphan = """
            echo $$ > "$PID_FILE"
            while [ "$(ps -o ppid= -p $$ | tr -d ' ')" != 1 ]; do sleep 0.05; done
            exec "$TRAMPOLINE" \(Trampoline.marker) pipe - / /usr/bin/touch touch "$MADE" 2> "$SAID"
            """
        let parent = Process()
        parent.executableURL = URL(fileURLWithPath: "/bin/sh")
        // The outer shell starts the inner one and goes away at once.
        parent.arguments = ["-c", #"/bin/sh -c "$ORPHAN" > /dev/null 2>&1 &"#]
        parent.environment = [
            "ORPHAN": orphan, "TRAMPOLINE": Harness.trampoline, "PID_FILE": pidFile.path,
            "MADE": made.path, "SAID": said.path, "CREDVALET_HOME": folder.path, "PATH": "/usr/bin:/bin",
        ]
        parent.standardInput = FileHandle.nullDevice
        parent.standardOutput = FileHandle.nullDevice
        parent.standardError = FileHandle.nullDevice
        try parent.run()
        parent.waitUntilExit()
        XCTAssertEqual(parent.terminationStatus, 0)

        // Nobody can wait for a process that is not their child. It has
        // finished when its pid is gone.
        var orphanPID: pid_t?
        let deadline = Date().addingTimeInterval(20)
        while Date() < deadline {
            if orphanPID == nil,
               let text = try? String(contentsOf: pidFile, encoding: .utf8),
               let pid = pid_t(text.trimmingCharacters(in: .whitespacesAndNewlines)) {
                orphanPID = pid
            }
            if let orphanPID, kill(orphanPID, 0) != 0 { break }
            usleep(50_000)
        }
        let pid = try XCTUnwrap(orphanPID, "the shell never started")
        guard kill(pid, 0) != 0 else {
            kill(pid, SIGKILL)
            return XCTFail("the process left to launchd did not finish")
        }

        XCTAssertFalse(FileManager.default.fileExists(atPath: made.path), "the command was run")
        let message = (try? String(contentsOf: said, encoding: .utf8)) ?? ""
        XCTAssertTrue(message.contains("not started by the daemon"), message)
    }
}
