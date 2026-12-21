import Foundation
import XCTest
import CredValetCore
@testable import CredValetUpdate

/// What the person does with the dialog, and what was shown to them.
private final class MadeUpScreen: @unchecked Sendable {
    private let lock = NSLock()
    private var answers: [ServiceNotice.Answer]
    private var seen: [ServiceNotice.Words] = []
    private var pages: [URL] = []
    private var lines: [String] = []

    init(_ answers: [ServiceNotice.Answer]) {
        self.answers = answers
    }

    func show(_ words: ServiceNotice.Words) -> ServiceNotice.Answer {
        lock.withLock {
            seen.append(words)
            return answers.isEmpty ? .closed : answers.removeFirst()
        }
    }

    func open(_ page: URL) { lock.withLock { pages.append(page) } }
    func log(_ line: String) { lock.withLock { lines.append(line) } }

    var shown: [ServiceNotice.Words] { lock.withLock { seen } }
    var opened: [URL] { lock.withLock { pages } }
    var logged: [String] { lock.withLock { lines } }
}

private final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var moment = Date(timeIntervalSince1970: 1_800_000_000)

    var now: Date { lock.withLock { moment } }
    func pass(_ seconds: TimeInterval) { lock.withLock { moment += seconds } }
}

final class ServiceNoticeTests: XCTestCase {
    private var folder: TestFolder!
    private var store: UpdateStore { UpdateStore(file: folder.url.appendingPathComponent("update.json")) }
    private let clock = Clock()
    private let current = ReleaseVersion(0, 2, 0)

    override func setUpWithError() throws {
        folder = try TestFolder()
    }

    override func tearDown() {
        folder.remove()
    }

    private func notice(latest: String?, screen: MadeUpScreen) -> (ServiceNotice, MadeUpGitHub) {
        let source = ReleaseSource.standard
        let github = MadeUpGitHub(leadsTo: latest.map { source.page(for: ReleaseVersion($0) ?? longAgo) })
        let clock = self.clock
        let check = UpdateCheck(store: store, source: source, transport: github, now: { clock.now })
        let notice = ServiceNotice(
            check: check, current: current, log: { screen.log($0) }, show: { screen.show($0) },
            open: { screen.open($0) })
        return (notice, github)
    }

    func testANewerReleaseIsToldOnceAndWrittenToTheLogOnce() async {
        let screen = MadeUpScreen([.button(0)])
        let (notice, github) = notice(latest: "0.3.0", screen: screen)

        await notice.pass()
        XCTAssertEqual(screen.shown, [ServiceNotice.words(ReleaseVersion(0, 3, 0), current: current)])
        XCTAssertEqual(screen.logged, ["CredValet 0.3.0 is available. This is 0.2.0. To update: credvalet update"])
        XCTAssertEqual(store.read().announced, "0.3.0")
        XCTAssertEqual(screen.opened, [])

        // Later looks, the next day's included, say nothing more.
        clock.pass(3600)
        await notice.pass()
        clock.pass(2 * 24 * 3600)
        await notice.pass()
        XCTAssertEqual(screen.shown.count, 1)
        XCTAssertEqual(screen.logged.count, 1)
        XCTAssertEqual(github.asked.value, 2, "GitHub is asked once a day, not at every look")
    }

    func testTheDialogSaysWhatToRunAndHowToStopTheLook() {
        let words = ServiceNotice.words(ReleaseVersion(0, 3, 0), current: current)
        XCTAssertEqual(words.title, "CredValet 0.3.0 is available")
        XCTAssertTrue(words.text.contains("This is CredValet 0.2.0."))
        XCTAssertTrue(words.text.contains("\n    credvalet update\n"))
        XCTAssertTrue(words.text.contains("credvalet update --auto-check off"))
        XCTAssertEqual(words.buttons, ["OK", "What Changed"])
    }

    func testTheSecondButtonOpensThePageOfTheRelease() async {
        let screen = MadeUpScreen([.button(1)])
        let (notice, _) = notice(latest: "0.3.0", screen: screen)
        await notice.pass()
        XCTAssertEqual(
            screen.opened.map(\.absoluteString), ["https://github.com/Karanlabs-Inc/credvalet/releases/tag/v0.3.0"])
        XCTAssertEqual(store.read().announced, "0.3.0")
    }

    func testNothingIsSaidAboutTheReleaseThatIsRunningOrAnOlderOne() async {
        for latest in ["0.2.0", "0.1.0"] {
            let screen = MadeUpScreen([.button(0)])
            let (notice, _) = notice(latest: latest, screen: screen)
            await notice.pass()
            XCTAssertEqual(screen.shown, [], latest)
            XCTAssertEqual(screen.logged, [], latest)
            store.change { $0 = UpdateState() }
        }
    }

    func testNothingIsSaidWhenGitHubCannotBeReached() async {
        let screen = MadeUpScreen([.button(0)])
        let (notice, github) = notice(latest: nil, screen: screen)
        await notice.pass()
        XCTAssertEqual(github.asked.value, 1)
        XCTAssertEqual(screen.shown, [])
        XCTAssertEqual(screen.logged, [])
    }

    func testADialogThatWasClosedWithoutAButtonComesBackADayLater() async {
        let screen = MadeUpScreen([.closed, .button(0)])
        let (notice, _) = notice(latest: "0.3.0", screen: screen)

        await notice.pass()
        XCTAssertEqual(screen.shown.count, 1)
        XCTAssertNil(store.read().announced)

        clock.pass(3600)
        await notice.pass()
        XCTAssertEqual(screen.shown.count, 1, "not an hour later")

        clock.pass(ServiceNotice.again)
        await notice.pass()
        XCTAssertEqual(screen.shown.count, 2)
        XCTAssertEqual(store.read().announced, "0.3.0")
        XCTAssertEqual(screen.logged.count, 1)
    }

    func testADialogThatCouldNotBeShownIsTriedAtTheNextLook() async {
        let screen = MadeUpScreen([.notShown, .button(0)])
        let (notice, _) = notice(latest: "0.3.0", screen: screen)
        await notice.pass()
        XCTAssertNil(store.read().announced)
        clock.pass(3600)
        await notice.pass()
        XCTAssertEqual(screen.shown.count, 2)
        XCTAssertEqual(store.read().announced, "0.3.0")
    }

    func testAReleaseAfterTheOneThatWasToldIsToldToo() async {
        store.change {
            $0.latest = "0.3.0"
            $0.announced = "0.3.0"
        }
        let screen = MadeUpScreen([.button(0)])
        let (notice, _) = notice(latest: "0.4.0", screen: screen)
        await notice.pass()
        XCTAssertEqual(screen.shown.map(\.title), ["CredValet 0.4.0 is available"])
        XCTAssertEqual(store.read().announced, "0.4.0")
    }

    func testWithTheLookSwitchedOffNothingIsAskedOrSaid() async {
        // Found by a look before the switch was turned.
        store.change {
            $0.latest = "0.3.0"
            $0.automatic = false
        }
        let screen = MadeUpScreen([.button(0)])
        let (notice, github) = notice(latest: "0.4.0", screen: screen)
        await notice.pass()
        XCTAssertEqual(github.asked.value, 0)
        XCTAssertEqual(screen.shown, [])
        XCTAssertEqual(screen.logged, [])
    }

    /// The command line tool, or the app, may have looked already.
    func testWhatAnotherProgramFoundIsToldWithoutAskingAgain() async {
        let moment = clock.now
        store.change {
            $0.latest = "0.3.0"
            $0.attemptedAt = moment
            $0.checkedAt = moment
        }
        let screen = MadeUpScreen([.button(0)])
        let (notice, github) = notice(latest: "0.3.0", screen: screen)
        clock.pass(60)
        await notice.pass()
        XCTAssertEqual(github.asked.value, 0)
        XCTAssertEqual(screen.shown.count, 1)
    }
}
