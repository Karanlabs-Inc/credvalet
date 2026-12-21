import Foundation
import XCTest
import CredValetCore
@testable import CredValetUpdate

final class UpdateStateTests: XCTestCase {
    private var folder: TestFolder!
    private var store: UpdateStore { UpdateStore(file: folder.url.appendingPathComponent("update.json")) }

    override func setUpWithError() throws {
        folder = try TestFolder()
    }

    override func tearDown() {
        folder.remove()
    }

    func testNothingIsKnownAtFirstAndALookIsDue() {
        let state = store.read()
        XCTAssertTrue(state.automatic)
        XCTAssertNil(state.latestVersion)
        XCTAssertNil(state.newer(than: ReleaseVersion(0, 2, 0)))
        XCTAssertTrue(state.isDue())
    }

    func testWhatIsWrittenIsReadBack() {
        let moment = Date(timeIntervalSince1970: 1_800_000_000)
        store.change {
            $0.automatic = false
            $0.latest = "0.3.0"
            $0.checkedAt = moment
            $0.dismissed = "0.3.0"
        }
        let state = store.read()
        XCTAssertFalse(state.automatic)
        XCTAssertEqual(state.latestVersion, ReleaseVersion(0, 3, 0))
        XCTAssertEqual(state.checkedAt, moment)
        XCTAssertEqual(state.dismissed, "0.3.0")
        let mode = (try? FileManager.default.attributesOfItem(atPath: store.file.path))?[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)
    }

    func testOnlyANewerReleaseIsOneToTellAbout() {
        var state = UpdateState()
        state.latest = "0.3.0"
        XCTAssertEqual(state.newer(than: ReleaseVersion(0, 2, 0)), ReleaseVersion(0, 3, 0))
        XCTAssertNil(state.newer(than: ReleaseVersion(0, 3, 0)))
        // A release that was taken back: the newest is older than this one.
        XCTAssertNil(state.newer(than: ReleaseVersion(0, 4, 0)))
    }

    /// The file can be written by any program running as the person.
    func testWhatIsNoVersionInTheFileIsNotShownAsOne() throws {
        for text in ["9.9.9; rm -rf ~", "<b>1.0.0</b>", "", "latest", "1.0"] {
            try Data(#"{"latest": "\#(text)"}"#.utf8).write(to: store.file)
            XCTAssertNil(store.read().latestVersion, text)
            XCTAssertNil(store.read().newer(than: longAgo), text)
        }
    }

    func testADamagedFileDoesNotSwitchTheLookBackOn() throws {
        try Data(#"{"automatic": false, "latest": 7, "checkedAt": "yesterday", "more": [1, 2]}"#.utf8).write(to: store.file)
        let state = store.read()
        XCTAssertFalse(state.automatic)
        XCTAssertNil(state.latest)
        XCTAssertNil(state.checkedAt)

        try Data("not json".utf8).write(to: store.file)
        XCTAssertEqual(store.read(), UpdateState())
        try Data(repeating: 0x20, count: UpdateStore.largest + 1).write(to: store.file)
        XCTAssertEqual(store.read(), UpdateState())
    }

    /// The folder is the vault's, and only the daemon makes it.
    func testNothingIsWrittenWhereThereIsNoVaultFolder() {
        let missing = UpdateStore(file: folder.url.appendingPathComponent("no-vault/update.json"))
        let state = missing.change { $0.latest = "0.3.0" }
        XCTAssertEqual(state.latest, "0.3.0")
        XCTAssertFalse(FileManager.default.fileExists(atPath: missing.file.deletingLastPathComponent().path))
        XCTAssertNil(missing.read().latest)
    }

    func testALinkAtTheNameIsReplacedAndNotWrittenThrough() throws {
        let elsewhere = folder.url.appendingPathComponent("somebody-elses-file")
        try Data("keep".utf8).write(to: elsewhere)
        try FileManager.default.createSymbolicLink(at: store.file, withDestinationURL: elsewhere)
        store.change { $0.latest = "0.3.0" }
        XCTAssertEqual(try String(contentsOf: elsewhere, encoding: .utf8), "keep")
        XCTAssertEqual(store.read().latest, "0.3.0")
    }

    func testTheNextLookIsADayAfterAnAnswerAndAnHourAfterNone() {
        let asked = Date(timeIntervalSince1970: 1_800_000_000)
        var state = UpdateState()
        state.attemptedAt = asked
        state.checkedAt = asked
        XCTAssertFalse(state.isDue(now: asked.addingTimeInterval(23 * 3600)))
        XCTAssertTrue(state.isDue(now: asked.addingTimeInterval(24 * 3600)))

        // GitHub did not answer the last time.
        state.checkedAt = asked.addingTimeInterval(-3 * 24 * 3600)
        XCTAssertFalse(state.isDue(now: asked.addingTimeInterval(59 * 60)))
        XCTAssertTrue(state.isDue(now: asked.addingTimeInterval(3600)))
        state.checkedAt = nil
        XCTAssertTrue(state.isDue(now: asked.addingTimeInterval(3600)))

        // The clock was set back.
        XCTAssertTrue(state.isDue(now: asked.addingTimeInterval(-10)))

        state.automatic = false
        XCTAssertFalse(state.isDue(now: asked.addingTimeInterval(30 * 24 * 3600)))
    }

    // MARK: Asking

    private func check(leadsTo address: String?, now: Date = Date()) -> (UpdateCheck, MadeUpGitHub) {
        let github = MadeUpGitHub(leadsTo: address.flatMap(URL.init(string:)))
        return (UpdateCheck(store: store, source: .standard, transport: github, now: { now }), github)
    }

    func testTheAnswerIsWrittenDown() async throws {
        let moment = Date(timeIntervalSince1970: 1_800_000_000)
        let (check, _) = check(leadsTo: "https://github.com/\(Brand.repository)/releases/tag/v9.8.7", now: moment)
        let version = try await check.run()
        XCTAssertEqual(version, ReleaseVersion(9, 8, 7))
        let state = store.read()
        XCTAssertEqual(state.latestVersion, ReleaseVersion(9, 8, 7))
        XCTAssertEqual(state.checkedAt, moment)
        XCTAssertEqual(state.attemptedAt, moment)
        XCTAssertFalse(state.isDue(now: moment.addingTimeInterval(3600)))
    }

    func testNoAnswerLeavesWhatWasKnownAndAsksAgainInAnHour() async {
        let moment = Date(timeIntervalSince1970: 1_800_000_000)
        store.change { $0.latest = "0.3.0" }
        let (check, _) = check(leadsTo: nil, now: moment)
        do {
            _ = try await check.run()
            XCTFail("there was no answer")
        } catch {
            XCTAssertEqual((error as? CredValetError)?.code, .unavailable)
        }
        let state = store.read()
        XCTAssertEqual(state.latest, "0.3.0")
        XCTAssertNil(state.checkedAt)
        XCTAssertFalse(state.isDue(now: moment.addingTimeInterval(1800)))
        XCTAssertTrue(state.isDue(now: moment.addingTimeInterval(3600)))
    }

    func testAnAnswerThatNamesNoReleaseIsNoAnswer() async {
        let (check, _) = check(leadsTo: "https://github.com/\(Brand.repository)/releases")
        do {
            _ = try await check.run()
            XCTFail("no release was named")
        } catch {
            XCTAssertEqual((error as? CredValetError)?.code, .unavailable)
        }
        XCTAssertNil(store.read().latest)
    }

    func testGitHubIsAskedOnlyWhenALookIsDueAndNeverWhenTheyAreOff() async {
        let moment = Date(timeIntervalSince1970: 1_800_000_000)
        let (check, github) = check(leadsTo: "https://github.com/\(Brand.repository)/releases/tag/v9.8.7", now: moment)
        let first = await check.runIfDue()
        XCTAssertEqual(first.latest, "9.8.7")
        XCTAssertEqual(github.asked.value, 1)
        await check.runIfDue()
        XCTAssertEqual(github.asked.value, 1, "asked twice within a day")

        store.change {
            $0 = UpdateState()
            $0.automatic = false
        }
        await check.runIfDue()
        XCTAssertEqual(github.asked.value, 1, "asked although the look is switched off")
        XCTAssertNil(store.read().latest)
    }

    func testTheWordsNameBothVersionsAndTheCommand() {
        XCTAssertEqual(
            UpdateWording.available(ReleaseVersion(0, 3, 0), current: ReleaseVersion(0, 2, 0)),
            "\(Brand.displayName) 0.3.0 is available. This is 0.2.0.")
        XCTAssertEqual(UpdateWording.command, "\(Brand.cli) update")
        XCTAssertTrue(UpdateWording.installer(app: true).hasSuffix("install.sh | bash -s -- --app"))
        XCTAssertTrue(UpdateWording.installer(app: false).hasSuffix("install.sh | bash"))
        XCTAssertTrue(UpdateWording.installer(app: false).contains(Brand.repository))
    }
}
