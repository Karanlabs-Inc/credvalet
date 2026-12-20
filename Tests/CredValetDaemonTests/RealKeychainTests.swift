import Security
import XCTest
import CredValetCore
@testable import CredValetDaemon

/// The key provider and the watch against the real login keychain.
///
/// Everything else tests them with a keychain held in memory, which
/// behaves the way the login keychain was measured to behave. This is the
/// check that it still does: on another macOS, or after a change to
/// `LoginKeychain`.
///
/// It runs only when it is asked to:
///
///     CREDVALET_TEST_REAL_KEYCHAIN=1 swift test --filter RealKeychainTests
///
/// It makes items under a service name of its own, made up for the run,
/// and removes them again. It never names the service of a person's
/// vault. The keychain's dialogs are switched off for the whole test
/// process before the first call, and with the login keychain locked it
/// does nothing at all. The other program that deletes and swaps the
/// item is `/usr/bin/security`, which asks nothing for either.
///
/// Switching the dialogs off is not enough by itself, and what this test
/// may do is chosen with that in mind. Changing the attributes of an item
/// another program made, such as its name, brings up the password dialog
/// even with the dialogs off: measured on macOS 27.2, where a first
/// version of this test did it and the dialog came up. Nothing here
/// does that, and neither does the daemon. What is done to an item here
/// is what the daemon does: read it, add it, remove one it made, and
/// list the names. After a run, this shows whether a dialog came up:
///
///     log show --last 5m --predicate 'process == "securityd" AND eventMessage CONTAINS "displaying keychain prompt"'
///
/// Two cases are not here, because they cannot be made without the risk
/// of a dialog: another program putting other data into the item this
/// program made, and the person's answers to the dialog itself. The
/// first was measured by hand: the item is then given to nobody without
/// asking, and the program that made it can still remove it.
final class RealKeychainTests: XCTestCase {
    private var service: String!
    private var account: String!
    private var provider: KeychainKeyProvider!
    private var dialogsWereAllowed = true

    override func setUpWithError() throws {
        guard ProcessInfo.processInfo.environment["CREDVALET_TEST_REAL_KEYCHAIN"] == "1" else {
            throw XCTSkip("set CREDVALET_TEST_REAL_KEYCHAIN=1 to test against the login keychain, with an item of the test's own")
        }
        // Before anything is asked of the keychain.
        var allowed: DarwinBoolean = true
        if older.getUserInteractionAllowed(&allowed) == errSecSuccess { dialogsWereAllowed = allowed.boolValue }
        XCTAssertEqual(older.setUserInteractionAllowed(false), errSecSuccess)
        var now: DarwinBoolean = true
        XCTAssertEqual(older.getUserInteractionAllowed(&now), errSecSuccess)
        guard !now.boolValue else { throw XCTSkip("the keychain's dialogs could not be switched off") }
        guard !LoginKeychain.isLocked else { throw XCTSkip("the login keychain is locked") }

        service = "credvalet-keychain-test-" + UUID().uuidString.prefix(8).lowercased()
        XCTAssertNotEqual(service, Brand.bundleIdentifier)
        provider = KeychainKeyProvider(service: service, vaultPath: "/private/tmp/credvalet-keychain-test/vault")
        account = provider.account
    }

    override func tearDown() {
        if provider != nil {
            let keychain = LoginKeychain()
            for account in (try? keychain.accounts(service: service)) ?? [] {
                // What this program made it removes. What `security`
                // made is for `security` to remove.
                if (try? keychain.delete(service: service, account: account)) == nil {
                    _ = try? security("delete-generic-password", "-s", service, "-a", account)
                }
            }
        }
        if dialogsWereAllowed { _ = older.setUserInteractionAllowed(true) }
    }

    /// What another program does to the item. `security` is not the
    /// program the item's access list names.
    @discardableResult
    private func security(_ arguments: String...) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        // It asks nothing for these. If it ever did, it would not be
        // left waiting on somebody's screen.
        let limit = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 10, execute: limit)
        process.waitUntilExit()
        limit.cancel()
        return process.terminationStatus
    }

    private func deletedByAnotherProgram() throws {
        XCTAssertEqual(try security("delete-generic-password", "-s", service, "-a", account), 0)
    }

    /// An item in the key's place that another program made: other data,
    /// and an access list that does not name this program.
    private func replacedByAnotherProgram(with data: Data) throws {
        try security("delete-generic-password", "-s", service, "-a", account)
        let hex = data.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(try security("add-generic-password", "-s", service, "-a", account, "-X", hex), 0)
    }

    private func assertIsStored(_ key: MasterKey, file: StaticString = #filePath, line: UInt = #line) {
        guard case .key(let stored) = provider.peek() else {
            return XCTFail("the stored key is not given without asking: \(provider.peek())", file: file, line: line)
        }
        XCTAssertEqual(stored.rawRepresentation, key.rawRepresentation, file: file, line: line)
    }

    func testTheProviderLooksStoresAndPutsBackWithoutEverAsking() throws {
        guard case .missing = provider.peek() else { return XCTFail("an item of this name is there already") }
        XCTAssertFalse(try provider.hasKey())
        XCTAssertTrue(provider.keysWithoutAsking().isEmpty)

        let key = MasterKey.generate()
        try provider.store(key)
        XCTAssertTrue(try provider.hasKey())
        assertIsStored(key)
        XCTAssertEqual(try provider.load()?.rawRepresentation, key.rawRepresentation)
        XCTAssertFalse(provider.readingAsksPerson)
        XCTAssertEqual(provider.keysWithoutAsking().map(\.rawRepresentation), [key.rawRepresentation])

        // Deleted by another program, which asks nobody.
        try deletedByAnotherProgram()
        guard case .missing = provider.peek() else { return XCTFail("still there: \(provider.peek())") }
        XCTAssertNil(try provider.replace(with: key))
        assertIsStored(key)

        // Replaced by another program. Its item is not this program's to
        // read, and a look says so instead of bringing up the dialog.
        try replacedByAnotherProgram(with: MasterKey.generate().rawRepresentation)
        XCTAssertTrue(try provider.hasKey())
        guard case .needsPerson = provider.peek() else {
            return XCTFail("an item made by another program should need the person: \(provider.peek())")
        }
        XCTAssertTrue(provider.readingAsksPerson)
        XCTAssertTrue(provider.keysWithoutAsking().isEmpty)

        // It is not this program's to remove either. It stays, and the
        // key is stored beside it, where a start finds it without asking.
        XCTAssertEqual(try provider.replace(with: key), account)
        guard case .needsPerson = provider.peek() else { return XCTFail("the other program's item was touched") }
        XCTAssertEqual(provider.keysWithoutAsking().map(\.rawRepresentation), [key.rawRepresentation])
        let names = try LoginKeychain().accounts(service: service)
        XCTAssertEqual(names.count, 2)
        XCTAssertEqual(names.filter { $0.hasPrefix(provider.secondPlacePrefix) }.count, 1)
        // A second call adds nothing.
        XCTAssertEqual(try provider.replace(with: key), account)
        XCTAssertEqual(try LoginKeychain().accounts(service: service).count, 2)
    }

    /// What the stand-in for the keychain is built on. If one of these
    /// fails, the login keychain has changed, and `MemoryKeychain` and
    /// `KeychainKeyProvider.replace` are to be looked at again.
    func testWhatTheLoginKeychainLetsAProgramDoToAnotherProgramsItemWithItsDialogsOff() throws {
        let keychain = LoginKeychain()
        try replacedByAnotherProgram(with: Data("made by another program".utf8))

        // Not read, and not removed. That it is there, and under what
        // name, is no secret.
        guard case .needsPerson = keychain.read(service: service, account: account, asking: false) else {
            return XCTFail("the item was given, or the refusal was not understood")
        }
        XCTAssertThrowsError(try keychain.delete(service: service, account: account)) { error in
            XCTAssertTrue("\(error)".contains("-25244"), "\(error)")
        }
        XCTAssertTrue(try keychain.exists(service: service, account: account))
        XCTAssertEqual(try keychain.accounts(service: service), [account])

        // An item of this program's own, beside it: added, read, listed
        // and removed.
        let beside = account + " beside"
        try keychain.add(
            Data("made by this program".utf8), service: service, account: beside,
            label: "\(Brand.displayName) keychain test", comment: "Made by a test. You can delete it.", asking: false)
        XCTAssertEqual(
            keychain.read(service: service, account: beside, asking: false), .data(Data("made by this program".utf8)))
        XCTAssertEqual(try keychain.accounts(service: service).sorted(), [account, beside])
        try keychain.delete(service: service, account: beside)
        XCTAssertFalse(try keychain.exists(service: service, account: beside))
        // And a service with nothing in it has no names.
        XCTAssertEqual(try keychain.accounts(service: service + "-nothing"), [])
    }

    func testTheWatchPutsTheDaemonsKeyBack() throws {
        let key = MasterKey.generate()
        try provider.store(key)
        let said = Lines()
        let watch = KeyWatch(provider: provider, key: key, log: { said.add($0) })
        XCTAssertNil(watch.check())

        try deletedByAnotherProgram()
        let deleted = try XCTUnwrap(watch.check())
        XCTAssertEqual(deleted.finding, .deleted)
        XCTAssertTrue(deleted.isPutBack, deleted.problem ?? "")
        XCTAssertNil(deleted.kept)
        assertIsStored(key)
        XCTAssertNil(watch.check())

        try replacedByAnotherProgram(with: MasterKey.generate().rawRepresentation)
        let replaced = try XCTUnwrap(watch.check())
        // Whether the data is still the key cannot be seen without
        // asking, so all that is known is that the item was changed.
        XCTAssertEqual(replaced.finding, .unreadable)
        XCTAssertTrue(replaced.isPutBack, replaced.problem ?? "")
        XCTAssertEqual(replaced.kept, account)
        XCTAssertEqual(provider.keysWithoutAsking().map(\.rawRepresentation), [key.rawRepresentation])
        XCTAssertNil(watch.check())
        XCTAssertFalse(watch.hasGivenUpReading)
        XCTAssertEqual(said.all, [])

        // The person deletes the other program's item, as the notice
        // asks. Here `security` does, which made it. The key goes back
        // to its own place, and the second item goes.
        XCTAssertEqual(try security("delete-generic-password", "-s", service, "-a", account), 0)
        XCTAssertNil(watch.check())
        assertIsStored(key)
        XCTAssertEqual(try LoginKeychain().accounts(service: service), [account])
        XCTAssertEqual(said.all.count, 1)
    }

    func testAfterAnItemOfAnotherBuildTheKeyIsFoundWithoutADialog() throws {
        // What a rebuild leaves: the key, in an item another program
        // made. The person has answered the dialog with "Allow", which
        // gave this program the key once and changed nothing.
        let key = MasterKey.generate()
        try replacedByAnotherProgram(with: key.rawRepresentation)
        let watch = KeyWatch(provider: provider, key: key, log: { _ in })
        XCTAssertTrue(provider.readingAsksPerson)

        let takeover = try XCTUnwrap(watch.takeOwnership())
        XCTAssertTrue(takeover.succeeded, takeover.detail)
        XCTAssertTrue(takeover.detail.contains("a second time, in an item of its own"), takeover.detail)
        XCTAssertEqual(provider.keysWithoutAsking().map(\.rawRepresentation), [key.rawRepresentation])

        // From here on a look finds the key and writes nothing.
        for _ in 0..<3 { XCTAssertNil(watch.check()) }
        XCTAssertNil(watch.takeOwnership())
        XCTAssertFalse(watch.hasGivenUpReading)
        XCTAssertEqual(try LoginKeychain().accounts(service: service).count, 2)
    }
}

/// The switch for the keychain's dialogs is part of an interface that is
/// marked as deprecated as a whole. Reached through a protocol, as in
/// `LoginKeychain`, it does not put a warning into the build.
private protocol OlderKeychainSwitch {
    static func getUserInteractionAllowed(_ allowed: UnsafeMutablePointer<DarwinBoolean>) -> OSStatus
    static func setUserInteractionAllowed(_ allowed: Bool) -> OSStatus
}

private enum OlderSwitch: OlderKeychainSwitch {
    @available(macOS, deprecated: 10.10)
    static func getUserInteractionAllowed(_ allowed: UnsafeMutablePointer<DarwinBoolean>) -> OSStatus {
        SecKeychainGetUserInteractionAllowed(allowed)
    }

    @available(macOS, deprecated: 10.10)
    static func setUserInteractionAllowed(_ allowed: Bool) -> OSStatus {
        SecKeychainSetUserInteractionAllowed(allowed)
    }
}

private let older: any OlderKeychainSwitch.Type = OlderSwitch.self
