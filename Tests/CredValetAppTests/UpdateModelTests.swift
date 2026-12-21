import Foundation
import XCTest
import CredValetCore
import CredValetUpdate
@testable import CredValetApp

/// GitHub, made up: it names a newest release, or cannot be reached. No
/// test asks the network anything, and none downloads.
struct MadeUpReleases: ReleaseTransport {
    var latest: String?
    let asked = Tally()

    func destination(of url: URL) async throws -> URL {
        asked.add()
        guard let latest, let version = ReleaseVersion(latest) else {
            throw CredValetError.unavailable("github.com could not be reached")
        }
        return ReleaseSource.standard.page(for: version)
    }

    func download(_ url: URL, to file: URL, limit: Int64, progress: (@Sendable (Double) -> Void)?) async throws {
        throw CredValetError.unavailable("a test downloads nothing")
    }
}

final class Tally: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    private var said: [String] = []

    func add(_ note: String = "") {
        lock.withLock {
            count += 1
            said.append(note)
        }
    }

    var value: Int { lock.withLock { count } }
    var notes: [String] { lock.withLock { said } }
}

/// A folder to keep `update.json` in, and models that read it.
@MainActor
final class MadeUpUpdates {
    let folder: URL
    let bundle = URL(fileURLWithPath: "/Applications/CredValet.app")
    let current = ReleaseVersion(0, 2, 0)

    init() throws {
        folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("credvalet-app-update-\(UUID().uuidString.prefix(8).lowercased())")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    func remove() {
        try? FileManager.default.removeItem(at: folder)
    }

    var store: UpdateStore { UpdateStore(file: folder.appendingPathComponent("update.json")) }

    func model(
        latest: String?, github: MadeUpReleases? = nil, builtHere: Bool = false,
        installer: @escaping UpdateModel.Installer = { _, _, _ in }
    ) -> UpdateModel {
        let model = UpdateModel(
            check: UpdateCheck(store: store, transport: github ?? MadeUpReleases(latest: latest)), current: current,
            method: builtHere ? .source : .itself(bundle: bundle), installer: installer)
        model.open = { _ in }
        return model
    }
}

@MainActor
final class UpdateModelTests: XCTestCase {
    private var updates: MadeUpUpdates!

    override func setUp() async throws {
        updates = try MadeUpUpdates()
    }

    override func tearDown() async throws {
        updates.remove()
    }

    // MARK: The notice

    func testNothingIsShownUntilALookFindsANewerRelease() async {
        let model = updates.model(latest: "0.3.0")
        XCTAssertNil(model.available)
        XCTAssertFalse(model.showsNotice)
        XCTAssertNil(UpdateNoticeText(model))

        await model.lookIfDue()
        XCTAssertEqual(model.available, ReleaseVersion(0, 3, 0))
        XCTAssertTrue(model.showsNotice)
        let text = UpdateNoticeText(model)
        XCTAssertEqual(text?.title, "CredValet 0.3.0 is available")
        XCTAssertEqual(text?.detail, "This is 0.2.0.")
        XCTAssertEqual(text?.action, "Update Now")
        XCTAssertEqual(text?.canDismiss, true)
        XCTAssertEqual(text?.linksToChanges, true)
        XCTAssertEqual(text?.isProblem, false)
    }

    func testNothingIsShownForTheReleaseThatIsRunning() async {
        let model = updates.model(latest: "0.2.0")
        await model.lookIfDue()
        XCTAssertNil(model.available)
        XCTAssertFalse(model.showsNotice)
    }

    func testGitHubIsAskedOnceADayHoweverOftenTheAppLooks() async {
        let github = MadeUpReleases(latest: "0.3.0")
        let model = updates.model(latest: nil, github: github)
        await model.lookIfDue()
        await model.lookIfDue()
        await model.lookIfDue()
        XCTAssertEqual(github.asked.value, 1)
    }

    func testLaterPutsTheNoticeAwayUntilThereIsANewerRelease() async {
        let model = updates.model(latest: "0.3.0")
        await model.lookIfDue()
        model.dismiss()
        XCTAssertFalse(model.showsNotice)
        XCTAssertEqual(model.available, ReleaseVersion(0, 3, 0), "Settings still offers it")
        // The app is started again: what was put away stays away.
        XCTAssertFalse(updates.model(latest: "0.3.0").showsNotice)

        // The next release is told of.
        let later = updates.model(latest: "0.4.0")
        await later.checkNow()
        XCTAssertTrue(later.showsNotice)
        XCTAssertEqual(UpdateNoticeText(later)?.title, "CredValet 0.4.0 is available")
    }

    func testAskingShowsAgainWhatWasPutAway() async {
        let model = updates.model(latest: "0.3.0")
        await model.lookIfDue()
        model.dismiss()
        await model.checkNow()
        XCTAssertTrue(model.showsNotice)
        XCTAssertNil(model.answer)
    }

    func testWhatTheCommandLineToolFoundIsShownOnceTheFileIsReadAgain() {
        let model = updates.model(latest: nil)
        updates.store.change { $0.latest = "0.3.0" }
        XCTAssertFalse(model.showsNotice)
        model.refresh()
        XCTAssertTrue(model.showsNotice)
    }

    // MARK: Settings

    func testAskingSaysWhenThisIsTheLatestRelease() async {
        let model = updates.model(latest: "0.2.0")
        XCTAssertEqual(UpdateNoticeText.standing(model), "Not looked for a newer release yet.")
        await model.checkNow()
        XCTAssertEqual(model.answer, .latest)
        XCTAssertEqual(model.activity, .idle)
        XCTAssertTrue(UpdateNoticeText.standing(model).hasPrefix("This is the latest release. Looked "))
    }

    func testAskingSaysWhenGitHubCannotBeReached() async {
        let model = updates.model(latest: nil)
        await model.checkNow()
        XCTAssertEqual(model.answer, .unreachable("github.com could not be reached"))
        XCTAssertEqual(UpdateNoticeText.standing(model), "Could not find out: github.com could not be reached")
        XCTAssertFalse(model.showsNotice)
    }

    func testANewerReleaseIsNamedInSettings() async {
        let model = updates.model(latest: "0.3.0")
        await model.checkNow()
        XCTAssertEqual(UpdateNoticeText.standing(model), "Version 0.3.0 is available.")
    }

    func testTheSwitchIsWrittenDownAndStopsTheLook() async {
        let github = MadeUpReleases(latest: "0.3.0")
        let model = updates.model(latest: nil, github: github)
        model.setAutomatic(false)
        XCTAssertFalse(updates.store.read().automatic)
        XCTAssertEqual(UpdateNoticeText.standing(model), "Not looked for a newer release.")
        await model.lookIfDue()
        XCTAssertEqual(github.asked.value, 0)
        // The button still asks: the person pressed it.
        await model.checkNow()
        XCTAssertEqual(github.asked.value, 1)
        XCTAssertTrue(model.showsNotice)
    }

    // MARK: Updating

    func testNothingIsInstalledWithoutAYesToTheRestart() async {
        let installed = Tally()
        let model = updates.model(latest: "0.3.0") { _, _, _ in installed.add() }
        await model.lookIfDue()
        var asked: [ReleaseVersion] = []
        model.confirm = {
            asked.append($0)
            return false
        }
        model.requestInstall()
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(asked, [ReleaseVersion(0, 3, 0)])
        XCTAssertEqual(installed.value, 0)
        XCTAssertEqual(model.activity, .idle)
    }

    func testAfterAYesTheReleaseIsInstalledAndTheAppRestarts() async {
        let installed = Tally()
        let model = updates.model(latest: "0.3.0") { version, bundle, progress in
            progress(.downloading(0.5))
            progress(.checking)
            installed.add("\(version) over \(bundle.path)")
        }
        await model.lookIfDue()
        var restarts = 0
        model.restart = { restarts += 1 }
        model.requestInstall()
        await eventually("the app restarts") { restarts == 1 }
        XCTAssertEqual(installed.notes, ["0.3.0 over /Applications/CredValet.app"])
        XCTAssertEqual(model.activity, .restarting)
        XCTAssertEqual(UpdateNoticeText(model)?.title, "Restarting to finish the update…")
        XCTAssertNil(UpdateNoticeText(model)?.action)

        // A second press while that is under way starts nothing.
        model.requestInstall()
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(installed.value, 1)
        // A step that is reported late does not take the notice back.
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(model.activity, .restarting)
    }

    func testAnUpdateThatFailsSaysWhyAndCanBeTriedAgain() async {
        let attempts = Tally()
        let model = updates.model(latest: "0.3.0") { _, _, _ in
            attempts.add()
            if attempts.value == 1 {
                throw CredValetError.denied("CredValet.app.zip does not match its checksum. Nothing was installed.")
            }
        }
        await model.lookIfDue()
        var restarts = 0
        model.restart = { restarts += 1 }

        await model.install(ReleaseVersion(0, 3, 0), over: updates.bundle)
        XCTAssertEqual(model.activity, .idle)
        XCTAssertEqual(restarts, 0)
        let text = UpdateNoticeText(model)
        XCTAssertEqual(text?.title, "CredValet 0.3.0 was not installed")
        XCTAssertEqual(text?.detail, "CredValet.app.zip does not match its checksum. Nothing was installed.")
        XCTAssertEqual(text?.action, "Try Again")
        XCTAssertEqual(text?.isProblem, true)

        // It is shown even if the notice had been put away before.
        updates.store.change { $0.dismissed = "0.3.0" }
        model.refresh()
        XCTAssertTrue(model.showsNotice)

        model.requestInstall()
        await eventually("the second attempt goes through") { restarts == 1 }
        XCTAssertNil(model.problem)
    }

    func testAProblemIsPutAwayWithTheNotice() async {
        let model = updates.model(latest: "0.3.0") { _, _, _ in throw CredValetError.unavailable("no network") }
        await model.lookIfDue()
        await model.install(ReleaseVersion(0, 3, 0), over: updates.bundle)
        XCTAssertNotNil(model.problem)
        model.dismiss()
        XCTAssertNil(model.problem)
        XCTAssertFalse(model.showsNotice)
    }

    /// What would take the place of a build is signed by somebody else.
    func testACopyThatWasBuiltHereIsSentToThePageOfTheRelease() async {
        let installed = Tally()
        let model = updates.model(latest: "0.3.0", builtHere: true) { _, _, _ in installed.add() }
        await model.lookIfDue()
        XCTAssertEqual(UpdateNoticeText(model)?.action, "View Release")
        XCTAssertEqual(UpdateNoticeText(model)?.linksToChanges, false)
        var opened: [URL] = []
        var asked = 0
        model.open = { opened.append($0) }
        model.confirm = { _ in
            asked += 1
            return true
        }
        model.requestInstall()
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(opened.map(\.absoluteString), ["https://github.com/Karanlabs-Inc/credvalet/releases/tag/v0.3.0"])
        XCTAssertEqual(asked, 0)
        XCTAssertEqual(installed.value, 0)
    }

    // MARK: After the restart

    func testTheAppThatStartsAfterAnUpdateSaysSoOnce() {
        let settings = TestSettings()
        defer { settings.remove() }
        let defaults = settings.defaults
        let new = ReleaseVersion(0, 3, 0)
        XCTAssertNil(UpdateModel.takeUpdatedFrom(defaults, current: new), "an ordinary start")

        defaults.set("0.2.0", forKey: UpdateModel.updatedFromKey)
        XCTAssertEqual(UpdateModel.takeUpdatedFrom(defaults, current: new), ReleaseVersion(0, 2, 0))
        XCTAssertNil(UpdateModel.takeUpdatedFrom(defaults, current: new), "the start after that")
    }

    /// The old app left its note and quit, and the new one never arrived:
    /// what starts is the old one again.
    func testAnUpdateThatChangedNothingIsNotAnnounced() {
        let settings = TestSettings()
        defer { settings.remove() }
        let defaults = settings.defaults
        for note in ["0.2.0", "0.9.0", "not a version", ""] {
            defaults.set(note, forKey: UpdateModel.updatedFromKey)
            XCTAssertNil(UpdateModel.takeUpdatedFrom(defaults, current: ReleaseVersion(0, 2, 0)), note)
            XCTAssertNil(defaults.string(forKey: UpdateModel.updatedFromKey), "the note is taken away all the same")
        }
    }

    // MARK: Words

    func testTheNoticeFollowsTheUpdate() {
        func text(_ activity: UpdateModel.Activity) -> UpdateNoticeText? {
            UpdateNoticeText(
                available: ReleaseVersion(0, 3, 0), current: updates.current, activity: activity, problem: nil,
                method: .itself(bundle: updates.bundle))
        }
        XCTAssertEqual(text(.downloading(0.25))?.title, "Downloading CredValet 0.3.0…")
        XCTAssertEqual(text(.downloading(0.25))?.progress, 0.25)
        XCTAssertEqual(text(.downloading(7))?.progress, 1)
        XCTAssertEqual(text(.downloading(-1))?.progress, 0)
        XCTAssertEqual(text(.verifying)?.title, "Checking CredValet 0.3.0…")
        for busy in [UpdateModel.Activity.downloading(0.5), .verifying, .restarting] {
            XCTAssertNil(text(busy)?.action)
            XCTAssertEqual(text(busy)?.canDismiss, false)
        }
        XCTAssertNil(UpdateNoticeText(
            available: nil, current: updates.current, activity: .idle, problem: nil, method: .source))
    }

    func testTheQuestionBeforeTheRestartSaysWhatStops() {
        let words = UpdateNoticeText.confirmation(ReleaseVersion(0, 3, 0), current: updates.current)
        XCTAssertEqual(words.title, "Update CredValet to 0.3.0?")
        XCTAssertTrue(words.text.contains("CredValet restarts"))
        XCTAssertTrue(words.text.contains("approvals in effect end"))
        XCTAssertTrue(words.text.contains("Your vault and its key are not touched."))
    }

    func testTheSwitchNamesWhatIsSent() {
        XCTAssertTrue(UpdateNoticeText.automaticDetail.contains("asks GitHub for the number of the latest release"))
        XCTAssertTrue(UpdateNoticeText.automaticDetail.contains("nothing about you or your vault"))
    }
}
