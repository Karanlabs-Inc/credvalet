import Foundation
import XCTest
import CredValetCore
@testable import CredValetUpdate
@testable import credvalet

/// The line the command line tool says about a newer release, and what
/// `credvalet update` works out before it touches anything.
final class CommandLineNoticeTests: XCTestCase {
    private let current = ReleaseVersion(0, 2, 0)
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func state(latest: String? = "0.3.0", lookedAgo: TimeInterval? = 60, saidAgo: TimeInterval? = nil) -> UpdateState {
        var state = UpdateState()
        state.latest = latest
        if let lookedAgo {
            state.attemptedAt = now.addingTimeInterval(-lookedAgo)
            state.checkedAt = state.attemptedAt
        }
        state.noticedAt = saidAgo.map { now.addingTimeInterval(-$0) }
        return state
    }

    private func plan(_ arguments: [String], atTerminal: Bool = true, _ state: UpdateState) -> UpdateNotice.Plan {
        UpdateNotice.plan(arguments: arguments, atTerminal: atTerminal, state: state, current: current, now: now)
    }

    func testAPersonAtATerminalIsToldOfANewerRelease() {
        XCTAssertEqual(
            plan(["status"], state()),
            UpdateNotice.Plan(
                line: "CredValet 0.3.0 is available. This is 0.2.0. To update: credvalet update", look: false))
    }

    func testTheLineIsSaidOnceADay() {
        XCTAssertNil(plan(["list"], state(saidAgo: 3600)).line)
        XCTAssertNotNil(plan(["list"], state(saidAgo: UpdateNotice.pause)).line)
        // A clock that was set back does not silence it for good.
        XCTAssertNotNil(plan(["list"], state(saidAgo: -3600)).line)
    }

    /// An agent reads what a command prints. Nothing is added to it.
    func testNothingIsSaidOrAskedWhenNobodyIsAtTheTerminal() {
        XCTAssertEqual(plan(["status"], atTerminal: false, state(lookedAgo: nil)), UpdateNotice.Plan())
    }

    /// What an agent runs, what feeds a program, and what prints a value
    /// stay as they are whoever runs them.
    func testCommandsThatProgramsRunAreLeftAlone() {
        for command in ["run", "http", "check", "ssh", "git-signing", "mcp", "update", "--version", "help", "nothing"] {
            XCTAssertEqual(plan([command], state(lookedAgo: nil)), UpdateNotice.Plan(), command)
        }
        XCTAssertEqual(plan([], state(lookedAgo: nil)), UpdateNotice.Plan())
    }

    func testALookIsStartedWhenOneIsDue() {
        XCTAssertTrue(plan(["status"], state(latest: nil, lookedAgo: nil)).look)
        XCTAssertFalse(plan(["status"], state(latest: nil, lookedAgo: 3600)).look)
        XCTAssertTrue(plan(["status"], state(latest: nil, lookedAgo: UpdateState.interval)).look)
    }

    func testNothingIsSaidOrAskedWithTheLookSwitchedOff() {
        var off = state(lookedAgo: nil)
        off.automatic = false
        XCTAssertEqual(plan(["status"], off), UpdateNotice.Plan())
    }

    func testNothingIsSaidAboutTheReleaseThatIsRunning() {
        XCTAssertNil(plan(["status"], state(latest: "0.2.0")).line)
        XCTAssertNil(plan(["status"], state(latest: "0.1.9")).line)
    }

    /// Every name in the list is a command there is: a renamed command
    /// would otherwise lose its notice without anybody seeing.
    func testTheCommandsThatSayItAreCommandsOfTheTool() throws {
        let help = try MadeUpRelease.shell([MadeUpRelease.tool.path, "--help"])
        var known: Set<String> = []
        for line in help.split(separator: "\n") where line.hasPrefix("  ") && !line.hasPrefix("   ") {
            // "  find, list, ls          Search records…"
            let names = line.dropFirst(2).components(separatedBy: "  ")[0]
            known.formUnion(names.components(separatedBy: ", "))
        }
        XCTAssertTrue(known.contains("status"), "the help was not read: \(known)")
        XCTAssertEqual(UpdateNotice.commands.subtracting(known), [])
    }

    // MARK: credvalet update

    func testFromTakesAFolderOrAnHTTPSAddress() throws {
        XCTAssertEqual(try UpdateCommand.place(named: "https://example.com/files").absoluteString, "https://example.com/files")
        XCTAssertTrue(try UpdateCommand.place(named: "/tmp").isFileURL)
        for refused in ["http://example.com/files", "ftp://example.com/x", "file:///tmp", "https://"] {
            XCTAssertThrowsError(try UpdateCommand.place(named: refused), refused)
        }
    }

    func testACopyThatWasBuiltHereIsToldHowToUpdateInstead() {
        let programs = UpdateCommand.notARelease(ReleaseVersion(9, 0, 0), app: false)
        XCTAssertTrue(programs.hasPrefix("CredValet 9.0.0 is available."))
        XCTAssertTrue(programs.contains("./install.sh --build."))
        XCTAssertTrue(programs.hasSuffix("install.sh | bash"))
        let app = UpdateCommand.notARelease(nil, app: true)
        XCTAssertTrue(app.hasPrefix("This copy was built on this Mac"))
        XCTAssertTrue(app.contains("./install.sh --build --app."))
        XCTAssertTrue(app.hasSuffix("install.sh | bash -s -- --app"))
    }
}
