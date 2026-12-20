import XCTest
import CredValetCore
@testable import CredValetDaemon

/// What a program running as the person can do to the files the daemon
/// keeps, while the daemon runs: delete them, put an older copy back, put
/// something else in their place.
///
/// The daemon holds the vault and its key in memory, so none of that has
/// to be lost. It puts its own back, and it says so: in the log, and to
/// the person.
final class StorageWatchTests: XCTestCase {
    private var harness: Harness!

    override func setUpWithError() throws {
        harness = try Harness()
    }

    override func tearDown() {
        harness.stop()
    }

    private var vaultFile: URL { harness.paths.vaultFile }
    private var keyFile: URL { harness.paths.keyFile }

    /// The records the vault file holds, read with the key the daemon was
    /// started with.
    private func stored(with key: MasterKey) throws -> [String] {
        try Vault(file: vaultFile, masterKey: key).records.map(\.ref.path)
    }

    private func storedKey() throws -> MasterKey {
        try XCTUnwrap(try FileKeyProvider(file: keyFile).load())
    }

    /// What is in the vault's folder besides the vault file itself that
    /// was once in its place.
    private func keptAside() throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: harness.home, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix(vaultFile.lastPathComponent + ".found-") }
    }

    private func entries() throws -> [AuditEntry] {
        try harness.call(ReadAudit()).entries
    }

    // MARK: The vault file, at a write

    func testADeletedVaultFileIsWrittenAgainAndTheLogSaysSo() throws {
        let key = try storedKey()
        try harness.add("demo/one")
        try FileManager.default.removeItem(at: vaultFile)

        // The next change finds the file gone. It does not pass over that
        // in silence: what was there is put back first, and noted.
        try harness.add("demo/two")
        let log = try entries()
        XCTAssertEqual(log.map(\.operation), ["add", "vault", "add"])
        XCTAssertEqual(log[1].requester, Brand.name)
        XCTAssertEqual(log[1].outcome, .changed)
        XCTAssertTrue(log[1].detail?.contains("was deleted") == true, log[1].detail ?? "")
        XCTAssertEqual(try stored(with: key), ["demo/one", "demo/two"])
        XCTAssertTrue(try harness.call(VerifyAudit()).intact)
    }

    func testAnOlderCopyOfTheVaultFileIsNotBuiltOnInSilence() throws {
        let key = try storedKey()
        try harness.add("demo/one")
        let older = try Data(contentsOf: vaultFile)
        try harness.add("demo/two")

        // The vault as it was a moment ago, put back by another program.
        // It opens with the vault's key: nothing but the daemon's memory
        // of what it wrote last tells it from the real one.
        try older.write(to: vaultFile)
        try harness.add("demo/three")

        let log = try entries()
        XCTAssertEqual(log.map(\.operation), ["add", "add", "vault", "add"])
        XCTAssertEqual(log[2].outcome, .changed)
        XCTAssertTrue(log[2].detail?.contains("was replaced") == true, log[2].detail ?? "")
        XCTAssertEqual(try stored(with: key), ["demo/one", "demo/three", "demo/two"])

        // What was found is not thrown away. It may be a backup somebody
        // moved here, and the only copy of it.
        let aside = try keptAside()
        XCTAssertEqual(aside.count, 1)
        XCTAssertEqual(try aside.first.map { try Data(contentsOf: $0) }, older)
        XCTAssertTrue(log[2].detail?.contains(aside.first?.lastPathComponent ?? "?") == true, log[2].detail ?? "")
    }

    func testSomethingElseInPlaceOfTheVaultFileIsReplacedByTheVault() throws {
        let key = try storedKey()
        try harness.add("demo/one")
        try Data("not a vault at all".utf8).write(to: vaultFile)
        try harness.add("demo/two")

        XCTAssertEqual(try entries().map(\.operation), ["add", "vault", "add"])
        XCTAssertEqual(try stored(with: key), ["demo/one", "demo/two"])
        XCTAssertEqual(try keptAside().count, 1)
    }

    // MARK: The key file, at a write

    func testADeletedKeyFileIsWrittenAgain() throws {
        let key = try storedKey()
        try harness.add("demo/one")
        try FileManager.default.removeItem(at: keyFile)
        try harness.add("demo/two")

        // Without this the vault on disk would be one nobody can open
        // once the daemon has stopped.
        XCTAssertEqual(try storedKey().rawRepresentation, key.rawRepresentation)
        let log = try entries()
        XCTAssertEqual(log.map(\.operation), ["add", "key", "add"])
        XCTAssertEqual(log[1].requester, Brand.name)
        XCTAssertEqual(log[1].outcome, .changed)
        XCTAssertTrue(log[1].detail?.contains("was deleted") == true, log[1].detail ?? "")
        // Never the key itself.
        XCTAssertFalse(log[1].detail?.contains(key.rawRepresentation.hexString) == true)
    }

    func testAnotherKeyInTheKeyFileIsReplacedByTheVaultsOwn() throws {
        let key = try storedKey()
        try harness.add("demo/one")
        // A key somebody else made, and so knows.
        try FileKeyProvider(file: keyFile).store(.generate())
        try harness.add("demo/two")

        XCTAssertEqual(try storedKey().rawRepresentation, key.rawRepresentation)
        let log = try entries()
        XCTAssertEqual(log.map(\.operation), ["add", "key", "add"])
        XCTAssertTrue(log[1].detail?.contains("was replaced") == true, log[1].detail ?? "")
        XCTAssertEqual(try stored(with: key), ["demo/one", "demo/two"])
    }

    // MARK: Without a write

    /// Waits until `condition` holds, looking every few milliseconds.
    private func eventually(
        _ what: String, timeout: TimeInterval = 10, file: StaticString = #filePath, line: UInt = #line,
        _ condition: () -> Bool
    ) {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition() {
            guard Date() < deadline else { return XCTFail("\(what) did not happen within \(timeout) s", file: file, line: line) }
            usleep(5_000)
        }
    }

    /// A daemon that looks at its files many times a second.
    private func watchful(log: @escaping @Sendable (String) -> Void = { _ in }) throws -> Harness {
        harness.stop()
        harness = try Harness(storageCheckInterval: 0.02, log: log)
        return harness
    }

    func testTheFilesAreLookedAtAtAnIntervalAndPutBackWithoutAnyRequest() throws {
        XCTAssertEqual(Daemon.storageCheckInterval, 30)
        XCTAssertEqual(DaemonConfiguration(
            paths: harness.paths, keyProvider: FileKeyProvider(file: keyFile), approver: FixedApprover(.none)
        ).storageCheckInterval, 30)

        let said = Lines()
        let harness = try watchful { said.add($0) }
        let key = try storedKey()
        try harness.add("demo/one")
        let owner = harness.daemon.owner
        XCTAssertTrue(owner.outsideChanges().isEmpty)

        // Nobody asks the daemon for anything from here on.
        try FileManager.default.removeItem(at: vaultFile)
        try FileManager.default.removeItem(at: keyFile)
        eventually("both files coming back") { owner.outsideChanges().count == 2 }

        XCTAssertEqual(try stored(with: key), ["demo/one"])
        XCTAssertEqual(try storedKey().rawRepresentation, key.rawRepresentation)
        let changes = owner.outsideChanges()
        XCTAssertEqual(changes.map(\.subject), [.vault, .key])
        XCTAssertEqual(changes.map(\.finding), [.deleted, .deleted])
        XCTAssertEqual(changes.map(\.isPutBack), [true, true])
        XCTAssertEqual(changes.map(\.keyStore), [nil, "file"])
        XCTAssertEqual(changes[0].summary, "the vault file was deleted while the daemon ran: the daemon wrote it again from what it holds")
        XCTAssertEqual(changes[1].summary, "the key file was deleted while the daemon ran: the daemon wrote its own key again")
        XCTAssertLessThan(abs(changes[0].time.timeIntervalSinceNow), 10)

        // The log, the audit log and the list for the person say the same.
        XCTAssertEqual(Array(owner.auditEntries().suffix(2).map(\.detail)), changes.map(\.summary))
        for change in changes { XCTAssertTrue(said.all.contains(change.summary), change.summary) }

        // And it is said once: the files are the daemon's own again.
        usleep(150_000)
        XCTAssertEqual(owner.outsideChanges().count, 2)
        XCTAssertEqual(try entries().map(\.operation), ["add", "vault", "key"])
    }

    func testAnOlderCopyIsPutBackBetweenWritesToo() throws {
        let harness = try watchful()
        let key = try storedKey()
        try harness.add("demo/one")
        let older = try Data(contentsOf: vaultFile)
        try harness.add("demo/two")
        let owner = harness.daemon.owner

        // Written the way a program that wants no half-written file
        // would: beside it, then moved over.
        let beside = harness.home.appendingPathComponent("older")
        try older.write(to: beside)
        XCTAssertEqual(rename(beside.path, vaultFile.path), 0)
        eventually("the vault coming back") { owner.outsideChanges().count == 1 }

        XCTAssertEqual(try stored(with: key), ["demo/one", "demo/two"])
        let change = try XCTUnwrap(owner.outsideChanges().first)
        XCTAssertEqual(change.finding, .replaced)
        let kept = try XCTUnwrap(change.kept)
        XCTAssertEqual(try Data(contentsOf: harness.home.appendingPathComponent(kept)), older)
        XCTAssertEqual(
            change.summary,
            "the vault file was replaced while the daemon ran: the daemon put its own back and kept what it found as \(kept)")
    }

    func testAVaultFolderThatWasRemovedComesBackWithTheVaultAndItsKey() throws {
        let harness = try watchful()
        let key = try storedKey()
        try harness.add("demo/one")
        let owner = harness.daemon.owner

        try FileManager.default.removeItem(at: harness.home)
        eventually("the folder coming back") { owner.outsideChanges().count == 2 }

        XCTAssertEqual(try stored(with: key), ["demo/one"])
        XCTAssertEqual(try storedKey().rawRepresentation, key.rawRepresentation)
        let mode = try FileManager.default.attributesOfItem(atPath: harness.home.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o700)
        // The log went with the folder. What the daemon writes from here
        // on carries on from where it was, so the gap shows.
        let check = owner.verifyAudit()
        XCTAssertFalse(check.intact)
        XCTAssertTrue(check.problem?.contains("entries were removed") == true, check.problem ?? "")
    }

    func testAFileThatCannotBePutBackIsSaidOnceAndPutBackWhenItCan() throws {
        try XCTSkipIf(getuid() == 0, "nothing is out of reach for root")
        let harness = try watchful()
        let key = try storedKey()
        try harness.add("demo/one")
        let owner = harness.daemon.owner
        let home = harness.home
        defer { _ = chmod(home.path, 0o700) }

        // Gone, and the folder takes no new file.
        try FileManager.default.removeItem(at: vaultFile)
        XCTAssertEqual(chmod(home.path, 0o500), 0)
        eventually("the failure being said") { !owner.outsideChanges().isEmpty }
        usleep(150_000)
        let failed = owner.outsideChanges()
        XCTAssertEqual(failed.count, 1, "said at every look")
        XCTAssertFalse(failed[0].isPutBack)
        XCTAssertTrue(failed[0].summary.hasPrefix(
            "the vault file was deleted while the daemon ran: the daemon could not put its own back: "), failed[0].summary)
        XCTAssertTrue(
            failed[0].summary.hasSuffix("until then the vault as it is now is only in the running daemon"),
            failed[0].summary)

        XCTAssertEqual(chmod(home.path, 0o700), 0)
        eventually("the vault coming back") { owner.outsideChanges().count == 2 }
        XCTAssertTrue(owner.outsideChanges()[1].isPutBack)
        XCTAssertEqual(try stored(with: key), ["demo/one"])
        // While the folder took no file the audit log took no entry
        // either, the one about the failure included. It says that one
        // is missing, as it does for any entry it could not take.
        let log = owner.auditEntries()
        XCTAssertEqual(log.map(\.operation), ["add", "audit", "vault"])
        XCTAssertEqual(log.map(\.outcome), [.changed, .failed, .changed])
        XCTAssertTrue(log[1].detail?.hasPrefix("the log could not be written: 1 entry is missing") == true, log[1].detail ?? "")
        XCTAssertTrue(owner.verifyAudit().intact)
    }

    func testADaemonThatHasStoppedPutsNothingBack() throws {
        let harness = try watchful()
        try harness.add("demo/one")
        let daemon = harness.daemon
        daemon.stop(grace: 2)

        // Whoever stopped it may remove the folder, or start another
        // daemon on it. Neither should find files coming back.
        try FileManager.default.removeItem(at: harness.home)
        usleep(150_000)
        daemon.state.checkStorage()
        XCTAssertFalse(FileManager.default.fileExists(atPath: harness.home.path))
        XCTAssertTrue(daemon.owner.outsideChanges().isEmpty)
    }

    func testOnlyTheLatestChangesAreKeptForThePerson() throws {
        try harness.add("demo/one")
        let state = harness.daemon.state
        for _ in 0..<(VaultState.maximumChangesKept + 5) {
            try FileManager.default.removeItem(at: vaultFile)
            state.checkStorage()
        }
        XCTAssertEqual(state.outsideChanges().count, VaultState.maximumChangesKept)
        XCTAssertTrue(FileManager.default.fileExists(atPath: vaultFile.path))
    }

    // MARK: Telling the person

    func testANoticeStaysUntilThePersonPutsItAway() async throws {
        try harness.add("demo/one")
        let owner = harness.daemon.owner
        let changed = expectation(forNotification: Daemon.didChangeNotification, object: nil)
        changed.assertForOverFulfill = false
        try FileManager.default.removeItem(at: vaultFile)
        harness.daemon.state.checkStorage()
        await fulfillment(of: [changed], timeout: 5)
        XCTAssertEqual(owner.outsideChanges().count, 1)

        // A click is not enough to put it away: whatever changed the file
        // may be able to click too.
        harness.presence.set(present: false)
        await assertFailsAsync(.denied) { try await owner.dismissOutsideChanges() }
        XCTAssertEqual(owner.outsideChanges().count, 1)
        XCTAssertEqual(harness.presence.reasons, ["dismiss the notice about a change from outside"])

        harness.presence.set(present: true)
        try await owner.dismissOutsideChanges()
        XCTAssertTrue(owner.outsideChanges().isEmpty)
        // The audit log keeps what happened, and that it was put away.
        let log = owner.auditEntries()
        XCTAssertEqual(log.map(\.operation), ["add", "vault", "notice", "notice"])
        XCTAssertEqual(log.map(\.outcome), [.changed, .changed, .denied, .changed])
        XCTAssertEqual(log.last?.detail, "dismissed the notice about a change from outside")

        // With nothing to put away nobody is asked.
        try await owner.dismissOutsideChanges()
        XCTAssertEqual(harness.presence.reasons.count, 2)
    }
}
