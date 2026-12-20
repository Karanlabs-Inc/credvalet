import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// The notice a person gets when the vault file or its key was changed
/// from outside while the app ran: its words, and that it stays until the
/// person puts it away.
final class OutsideChangeNoticeTests: XCTestCase {
    private let utc = TimeZone(identifier: "UTC")!
    private let english = Locale(identifier: "en_US")
    /// 20 December 2026, 09:08:07 UTC.
    private let moment = Date(timeIntervalSince1970: 1_797_757_687)

    private var now: Date { moment.addingTimeInterval(60) }

    private func notice(_ changes: [OutsideChange]) -> OutsideChangeNotice? {
        OutsideChangeNotice(changes, now: now, timeZone: utc, locale: english)
    }

    /// A moment as the notice writes it. How the system spells a time
    /// differs between its versions, so the tests ask it.
    private func time(after seconds: TimeInterval = 0) -> String {
        Formatting.logTime(moment.addingTimeInterval(seconds), now: now, timeZone: utc, locale: english)
    }

    private func change(
        _ subject: OutsideChange.Subject, _ finding: OutsideChange.Finding, store: String? = nil,
        kept: String? = nil, problem: String? = nil, after seconds: TimeInterval = 0
    ) -> OutsideChange {
        OutsideChange(
            time: moment.addingTimeInterval(seconds), subject: subject, finding: finding, keyStore: store,
            kept: kept, problem: problem)
    }

    func testNothingChangedIsNoNotice() {
        XCTAssertNil(notice([]))
    }

    func testALineSaysWhatWasChangedWhenAndThatTheAppPutItsOwnBack() throws {
        let shown = try XCTUnwrap(notice([change(.vault, .deleted)]))

        XCTAssertEqual(shown.title, "Changed from outside. CredValet put its own back.")
        XCTAssertEqual(shown.lines, ["\(time()): The vault file was deleted. CredValet put its own back."])
        XCTAssertTrue(time().contains("Dec 20"), time())
        XCTAssertTrue(time().contains("9:08:07"), time())
        XCTAssertNil(shown.earlier)
        XCTAssertTrue(shown.isPutBack)
    }

    func testEachKindOfChangeIsSaidInItsOwnWords() {
        let said: [(OutsideChange, String)] = [
            (change(.vault, .deleted), "The vault file was deleted."),
            (change(.vault, .replaced), "The vault file was replaced."),
            (change(.key, .deleted, store: "file"), "The key file was deleted."),
            (change(.key, .replaced, store: "file"), "The key file was replaced."),
            (change(.key, .deleted, store: "keychain"), "The vault's key was deleted from the keychain."),
            (change(.key, .replaced, store: "keychain"), "The vault's key in the keychain was replaced."),
            (
                change(.key, .unreadable, store: "keychain"),
                "The vault's key in the keychain was changed, so that macOS would ask you before giving it to CredValet."
            ),
        ]
        for (change, words) in said {
            XCTAssertEqual(OutsideChangeNotice.what(change), words)
            // The app cannot know who did it, and does not guess.
            XCTAssertFalse(words.lowercased().contains("agent"), words)
            XCTAssertFalse(words.lowercased().contains("attack"), words)
        }
    }

    func testWhatWasFoundInTheVaultsPlaceIsNamed() throws {
        let kept = "vault.credvalet-vault.found-2026-12-20T090807123Z"
        let shown = try XCTUnwrap(notice([change(.vault, .replaced, kept: kept)]))

        XCTAssertEqual(
            shown.lines,
            [
                "\(time()): The vault file was replaced. "
                    + "CredValet put its own back and kept what it found as \(kept)."
            ])
    }

    func testAnItemInTheKeysPlaceThatOnlyThePersonCanRemoveIsPointedOut() throws {
        let account = "master-key:/Users/sam/Library/Application Support/credvalet/vault.credvalet-vault"
        let shown = try XCTUnwrap(notice([change(.key, .replaced, store: "keychain", kept: account)]))

        XCTAssertTrue(shown.isPutBack)
        XCTAssertEqual(
            shown.lines,
            [
                "\(time()): The vault's key in the keychain was replaced. CredValet put its own key back, in a "
                    + "second item beside it. The item it found is another program's and still there, because "
                    + "removing it takes you: in Keychain Access, delete the item whose account is exactly "
                    + "\"\(account)\"."
            ])
    }

    func testAnItemPutIntoTheKeysPlaceWhileTheKeyIsKeptBesideItIsPointedOutToo() throws {
        let account = "master-key:/Users/sam/Library/Application Support/credvalet/vault.credvalet-vault"
        let shown = try XCTUnwrap(notice([change(.key, .placeTaken, store: "keychain", kept: account)]))

        XCTAssertTrue(shown.isPutBack)
        XCTAssertEqual(
            shown.lines,
            [
                "\(time()): An item that is not CredValet's was found in the place of the vault's key in the "
                    + "keychain. CredValet's own key is untouched, in a second item beside it. The item it found "
                    + "is another program's and still there, because removing it takes you: in Keychain Access, "
                    + "delete the item whose account is exactly \"\(account)\"."
            ])

        // One the keychain let the app remove after all.
        let removed = try XCTUnwrap(notice([change(.key, .placeTaken, store: "keychain")]))
        XCTAssertEqual(
            removed.lines,
            [
                "\(time()): An item that is not CredValet's was found in the place of the vault's key in the "
                    + "keychain. CredValet removed it and put its own key back."
            ])
    }

    func testWhatCouldNotBePutBackIsNotCalledPutBack() throws {
        let shown = try XCTUnwrap(notice([
            change(
                .key, .deleted, store: "keychain",
                problem: "the keychain refused (-25299). It tries again, and until then the key is only in the running daemon")
        ]))

        XCTAssertEqual(shown.title, "Changed from outside. CredValet could not put its own back.")
        XCTAssertEqual(
            shown.lines,
            [
                "\(time()): The vault's key was deleted from the keychain. "
                    + "CredValet could not put its own back: the keychain refused (-25299). It tries again, "
                    + "and until then the key is only in the running daemon."
            ])
        XCTAssertFalse(shown.isPutBack)
    }

    func testAFailureThatWasMadeGoodLaterNoLongerLeadsTheNotice() throws {
        let shown = try XCTUnwrap(notice([
            change(.vault, .deleted, problem: "the folder cannot be written"),
            change(.vault, .deleted, after: 30),
        ]))

        XCTAssertTrue(shown.isPutBack)
        XCTAssertEqual(shown.title, "Changed from outside. CredValet put its own back.")
        // Both are still listed: the first is part of what happened.
        XCTAssertEqual(shown.lines.count, 2)
        XCTAssertTrue(shown.lines[0].hasPrefix("\(time(after: 30)): The vault file was deleted. CredValet put its own back."))
        XCTAssertTrue(shown.lines[1].contains("could not put its own back: the folder cannot be written."))
    }

    func testAKeyThatIsStillNotPutBackLeadsEvenAfterTheFileWas() throws {
        let shown = try XCTUnwrap(notice([
            change(.key, .deleted, store: "keychain", problem: "the keychain refused (-25299)"),
            change(.vault, .deleted, after: 30),
        ]))

        XCTAssertFalse(shown.isPutBack)
    }

    func testTheLatestAreSpelledOutAndTheRestAreCounted() throws {
        let many = (0..<5).map { change(.vault, .replaced, after: TimeInterval($0)) }
        let shown = try XCTUnwrap(notice(many))

        XCTAssertEqual(shown.lines.count, OutsideChangeNotice.spelledOut)
        XCTAssertTrue(shown.lines[0].hasPrefix(time(after: 4)), "the newest comes first")
        XCTAssertEqual(shown.earlier, "And 2 changes before these. The Activity page lists them all.")

        let four = try XCTUnwrap(notice(Array(many.prefix(4))))
        XCTAssertEqual(four.earlier, "And 1 change before these. The Activity page lists them all.")
    }

    func testWhatTheDaemonWasGivenAsAProblemCannotHidePartOfTheLine() throws {
        let shown = try XCTUnwrap(notice([
            change(.vault, .replaced, kept: "found\u{202E}txt.exe", problem: "first line\nsecond line")
        ]))

        XCTAssertFalse(shown.lines[0].unicodeScalars.contains("\u{202E}"))
        XCTAssertFalse(shown.lines[0].contains("\n"))
    }

    func testTheNoticeSaysWhatToMakeOfIt() throws {
        let shown = try XCTUnwrap(notice([change(.vault, .deleted)]))

        XCTAssertEqual(
            shown.advice,
            "If you did not do this yourself, a program running as you did. No secret was given to it by this.")
        XCTAssertEqual(
            OutsideChangeNotice.menuBarLabel, "CredValet: the vault or its key was changed from outside")
    }
}

/// The store shows what the daemon found, and puts it away only with the
/// person there.
@MainActor
final class OutsideChangeStoreTests: XCTestCase {
    private var vault: TestVault!
    private var store: AppStore!

    override func tearDown() async throws {
        store?.detach()
        vault?.stop()
        store = nil
        vault = nil
    }

    private func begin(storageCheckInterval: TimeInterval? = nil) throws {
        vault = try TestVault(approver: FixedApprover(.all), storageCheckInterval: storageCheckInterval)
        store = AppStore(options: LaunchOptions(insecureFileKey: true, noPresence: true))
        try vault.add("myapp/stripe")
        store.attach(vault.daemon)
    }

    func testAVaultThatNothingTouchedShowsNoNotice() throws {
        try begin()
        XCTAssertTrue(store.outsideChanges.isEmpty)
    }

    func testAFileDeletedFromOutsideIsShownWithoutThePersonDoingAnything() async throws {
        try begin(storageCheckInterval: 0.02)

        try FileManager.default.removeItem(at: vault.paths.vaultFile)

        await eventually("the store shows what the daemon found") { self.store.outsideChanges.count == 1 }
        XCTAssertEqual(store.outsideChanges.first?.subject, .vault)
        XCTAssertEqual(store.outsideChanges.first?.finding, .deleted)
        XCTAssertEqual(store.outsideChanges.first?.isPutBack, true)
        XCTAssertTrue(FileManager.default.fileExists(atPath: vault.paths.vaultFile.path))
    }

    func testTheNoticeStaysThroughLaterChangesUntilThePersonPutsItAway() async throws {
        try begin()
        try FileManager.default.removeItem(at: vault.paths.keyFile)
        // The daemon looks before each write.
        try vault.add("myapp/openai")
        await eventually("the store shows what the daemon found") { self.store.outsideChanges.count == 1 }
        XCTAssertEqual(store.outsideChanges.first?.subject, .key)

        try vault.add("myapp/github")
        store.refresh()
        XCTAssertEqual(store.outsideChanges.count, 1, "a later change does not take the notice away")

        // Whatever changed the file may be able to click a button too.
        vault.presence.answer(always: false)
        await store.dismissOutsideChanges()
        XCTAssertEqual(store.outsideChanges.count, 1)
        XCTAssertEqual(store.flash?.kind, .failed)
        XCTAssertFalse(store.isChanging)

        vault.presence.answer(always: true)
        await store.dismissOutsideChanges()
        XCTAssertTrue(store.outsideChanges.isEmpty)
        XCTAssertEqual(vault.presence.reasons.last, "dismiss the notice about a change from outside")
        XCTAssertEqual(vault.owner.auditEntries().last?.operation, "notice")
    }

    func testAfterDetachingNothingIsLeftToPutAway() async throws {
        try begin()
        store.detach()

        await store.dismissOutsideChanges()

        XCTAssertNil(store.flash, "with no vault open there is no notice, and nothing to say about one")
    }
}
