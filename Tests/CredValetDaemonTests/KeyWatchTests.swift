import XCTest
import CredValetCore
@testable import CredValetDaemon

/// A keychain in memory that behaves like the login keychain where it
/// matters here.
///
/// An item is given without asking to the program its access list names,
/// which is the program that added it. Any other program gets it only
/// through the password dialog. Another program can delete an item and
/// put one of its own in its place, and nobody is asked.
///
/// This program is the daemon, which touches the keychain with its
/// dialogs switched off. So it can remove an item only if it made it. An
/// item another program made it can neither read nor remove, and it does
/// not try to rename one: the login keychain asks the person for that
/// even with its dialogs off. `RealKeychainTests` measures the login
/// keychain against this.
///
/// No dialog exists here. A read that would bring one up is counted, and
/// answered the way the test says the person would.
final class MemoryKeychain: KeychainItems, @unchecked Sendable {
    /// What the person does when the password dialog comes up.
    enum Answer {
        case deny
        /// "Allow": this one read goes through.
        case allow
        /// "Always Allow": this program is added to the access list.
        case alwaysAllow
    }

    private struct Item {
        var data: Data
        /// Whether the access list names this program.
        var namesThisProgram: Bool
        /// Whether this program added the item. Only then does the
        /// keychain let it remove the item with its dialogs off.
        var madeByThisProgram: Bool
        var label = ""
        var comment = ""
    }

    private let lock = NSLock()
    private var items: [String: Item] = [:]
    private var shown = 0
    private var added = 0
    private var removed = 0
    private var asked = 0
    private var answer = Answer.deny
    private var locked = false
    private var refusal: String?
    private var addsForAnother = false

    /// How often the password dialog would have come up.
    var dialogs: Int { lock.withLock { shown } }
    /// How often an item was added, by this program.
    var adds: Int { lock.withLock { added } }
    /// How often an item was removed, by this program.
    var deletes: Int { lock.withLock { removed } }
    /// How often this program asked for the data of an item.
    var reads: Int { lock.withLock { asked } }

    private func name(_ service: String, _ account: String) -> String { service + "\n" + account }

    // MARK: What a test arranges

    func personAnswers(_ answer: Answer) { lock.withLock { self.answer = answer } }
    func set(locked: Bool) { lock.withLock { self.locked = locked } }
    /// Makes adding fail with these words, or work again with nil.
    func refuseToAdd(_ reason: String?) { lock.withLock { refusal = reason } }
    /// Makes what this program adds an item it is still not given without
    /// asking. No keychain should do that. The watch must not go round
    /// in circles if one does.
    func addForAnotherProgram(_ value: Bool) { lock.withLock { addsForAnother = value } }

    /// The data of an item, as nobody but a test can see it.
    func data(_ provider: KeychainKeyProvider) -> Data? {
        lock.withLock { items[name(provider.service, provider.account)]?.data }
    }

    /// Whether the item is given to this program without asking.
    func namesThisProgram(_ provider: KeychainKeyProvider) -> Bool {
        lock.withLock { items[name(provider.service, provider.account)]?.namesThisProgram ?? false }
    }

    /// The account names of every item of this provider's service, in
    /// order.
    func accounts(_ provider: KeychainKeyProvider) -> [String] {
        lock.withLock {
            items.keys.filter { $0.hasPrefix(provider.service + "\n") }.sorted()
                .map { String($0.dropFirst(provider.service.count + 1)) }
        }
    }

    /// The items that hold `key` and are given to this program without
    /// asking: where the daemon finds its key again.
    func places(of key: MasterKey, _ provider: KeychainKeyProvider) -> [String] {
        lock.withLock {
            items.filter {
                $0.key.hasPrefix(provider.service + "\n") && $0.value.data == key.rawRepresentation
                    && $0.value.namesThisProgram
            }.keys.sorted().map { String($0.dropFirst(provider.service.count + 1)) }
        }
    }

    /// Another program adds an item of its own under any account name.
    func addedByAnotherProgram(_ provider: KeychainKeyProvider, account: String, data: Data) {
        lock.withLock {
            items[name(provider.service, account)] = Item(data: data, namesThisProgram: false, madeByThisProgram: false)
        }
    }

    /// The person deletes an item in Keychain Access, whoever made it.
    func deletedByThePerson(_ provider: KeychainKeyProvider, account: String) {
        lock.withLock { items[name(provider.service, account)] = nil }
    }

    // MARK: What another program does

    func deletedByAnotherProgram(_ provider: KeychainKeyProvider) {
        lock.withLock { items[name(provider.service, provider.account)] = nil }
    }

    /// Another program removes the item and adds one of its own where
    /// the key was. That item is the other program's: this one cannot
    /// remove it without asking.
    ///
    /// - Parameter forThisProgram: it also sets the access list so that
    ///   this program reads the item without a dialog.
    func replacedByAnotherProgram(_ provider: KeychainKeyProvider, with data: Data, forThisProgram: Bool) {
        lock.withLock {
            items[name(provider.service, provider.account)] = Item(
                data: data, namesThisProgram: forThisProgram, madeByThisProgram: false)
        }
    }

    /// Another program puts other data into the item this program made.
    /// The item stays this program's to remove, and its data is given to
    /// nobody without the dialog from then on.
    func dataReplacedByAnotherProgram(_ provider: KeychainKeyProvider, with data: Data) {
        lock.withLock {
            items[name(provider.service, provider.account)]?.data = data
            items[name(provider.service, provider.account)]?.namesThisProgram = false
        }
    }

    /// The item in the key's place becomes one that the keychain lets
    /// this program remove.
    func makeRemovable(_ provider: KeychainKeyProvider) {
        lock.withLock { items[name(provider.service, provider.account)]?.madeByThisProgram = true }
    }

    /// The program was rebuilt: to the keychain it is another program
    /// now, and the item is one that the program from before made.
    func rebuilt(_ provider: KeychainKeyProvider) {
        lock.withLock {
            items[name(provider.service, provider.account)]?.namesThisProgram = false
            items[name(provider.service, provider.account)]?.madeByThisProgram = false
        }
    }

    // MARK: KeychainItems

    func exists(service: String, account: String) throws -> Bool {
        lock.withLock { items[name(service, account)] != nil }
    }

    func read(service: String, account: String, asking: Bool) -> KeychainReading {
        lock.withLock {
            asked += 1
            guard let item = items[name(service, account)] else { return .missing }
            if locked, !asking { return .locked }
            if item.namesThisProgram { return .data(item.data) }
            guard asking else { return .needsPerson("The user name or passphrase you entered is not correct. (-25293)") }
            shown += 1
            switch answer {
            case .deny:
                return .failed("User canceled the operation. (-128)")
            case .allow:
                return .data(item.data)
            case .alwaysAllow:
                items[name(service, account)]?.namesThisProgram = true
                return .data(item.data)
            }
        }
    }

    func add(_ data: Data, service: String, account: String, label: String, comment: String, asking: Bool) throws {
        try lock.withLock {
            if locked {
                // The keychain would ask to be unlocked.
                guard asking else { throw CredValetError.storage("cannot save the master key to the keychain: locked") }
                shown += 1
            }
            if let refusal { throw CredValetError.storage("cannot save the master key to the keychain: \(refusal)") }
            guard items[name(service, account)] == nil else {
                throw CredValetError.storage("cannot save the master key to the keychain: the item already exists")
            }
            items[name(service, account)] = Item(
                data: data, namesThisProgram: !addsForAnother, madeByThisProgram: true, label: label,
                comment: comment)
            added += 1
        }
    }

    func delete(service: String, account: String) throws {
        try lock.withLock {
            guard let item = items[name(service, account)] else { return }
            // What the login keychain answers with its dialogs off.
            guard item.madeByThisProgram else {
                throw CredValetError.storage(
                    "cannot delete the master key: Invalid attempt to change the owner of this item. (-25244)")
            }
            items[name(service, account)] = nil
            removed += 1
        }
    }

    func accounts(service: String) throws -> [String] {
        lock.withLock {
            items.keys.filter { $0.hasPrefix(service + "\n") }.sorted().map { String($0.dropFirst(service.count + 1)) }
        }
    }
}

/// The stored key, kept the daemon's own while the daemon runs, without a
/// dialog ever coming up.
final class KeyWatchTests: XCTestCase {
    private var keychain: MemoryKeychain!
    private var provider: KeychainKeyProvider!
    private var key: MasterKey!
    private var said: Lines!

    override func setUpWithError() throws {
        keychain = MemoryKeychain()
        provider = KeychainKeyProvider(service: "test.keywatch", vaultPath: "/nowhere/vault", keychain: keychain)
        key = MasterKey.generate()
        said = Lines()
        // The item as a first start leaves it: added by this program.
        try provider.store(key)
    }

    private func watch() -> KeyWatch {
        let said = self.said!
        return KeyWatch(provider: provider, key: key, log: { said.add($0) })
    }

    private var storedIsOwn: Bool {
        keychain.data(provider) == key.rawRepresentation && keychain.namesThisProgram(provider)
    }

    // MARK: The provider on top of a keychain

    func testTheProviderReadsStoresAndLooks() throws {
        XCTAssertTrue(try provider.hasKey())
        XCTAssertEqual(try provider.load()?.rawRepresentation, key.rawRepresentation)
        guard case .key(let seen) = provider.peek() else { return XCTFail("the item was not given") }
        XCTAssertEqual(seen.rawRepresentation, key.rawRepresentation)
        XCTAssertFalse(provider.readingAsksPerson)

        try provider.delete()
        XCTAssertFalse(try provider.hasKey())
        XCTAssertNil(try provider.load())
        guard case .missing = provider.peek() else { return XCTFail("a deleted item was found") }
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testALookNeverAsksAndSaysWhenAReadWould() throws {
        keychain.rebuilt(provider)
        guard case .needsPerson = provider.peek() else { return XCTFail("the item was given without asking") }
        XCTAssertTrue(provider.readingAsksPerson)
        XCTAssertEqual(keychain.dialogs, 0, "a look brought up the dialog")

        // The read at a start is the one that asks, and a person who
        // says no is not asked twice.
        let message = assertFails(.storage) { try provider.load() }
        XCTAssertTrue(message.contains("cannot read the master key from the keychain"), message)
        XCTAssertEqual(keychain.dialogs, 1)

        // What is not a key is not taken for one.
        keychain.replacedByAnotherProgram(provider, with: Data("short".utf8), forThisProgram: true)
        guard case .damaged = provider.peek() else { return XCTFail("five bytes were taken for a key") }
        // And a locked keychain says nothing about the item.
        keychain.set(locked: true)
        guard case .unknown(let reason) = provider.peek() else { return XCTFail("a locked keychain was read") }
        XCTAssertTrue(reason.contains("locked"), reason)
        XCTAssertEqual(keychain.dialogs, 1)
    }

    // MARK: What another program did

    func testAnItemThatIsItsOwnIsLeftAlone() {
        let watch = watch()
        for _ in 0..<5 { XCTAssertNil(watch.check()) }
        XCTAssertEqual(keychain.adds, 1, "the item was written although nothing was wrong")
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertEqual(keychain.dialogs, 0)
        XCTAssertTrue(said.all.isEmpty)
    }

    func testADeletedItemIsStoredAgain() throws {
        let watch = watch()
        keychain.deletedByAnotherProgram(provider)

        let change = try XCTUnwrap(watch.check())
        XCTAssertEqual(change.subject, .key)
        XCTAssertEqual(change.finding, .deleted)
        XCTAssertEqual(change.keyStore, "keychain")
        XCTAssertTrue(change.isPutBack)
        XCTAssertNil(change.kept)
        XCTAssertEqual(
            change.summary,
            "the vault's key was deleted from the keychain while the daemon ran: the daemon stored its own key again")
        XCTAssertTrue(storedIsOwn)
        XCTAssertNil(watch.check(), "said twice")
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testOtherDataPutIntoTheDaemonsOwnItemGoesWithTheItem() throws {
        let watch = watch()
        // One way to replace the key: the item stays, its data is
        // changed. The keychain then gives it to nobody without asking,
        // and still lets the program that made it remove it.
        keychain.dataReplacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation)

        let change = try XCTUnwrap(watch.check())
        XCTAssertEqual(change.finding, .unreadable)
        XCTAssertTrue(change.isPutBack)
        XCTAssertTrue(change.summary.contains("no longer given to this program without asking"), change.summary)
        XCTAssertTrue(change.summary.hasSuffix("the daemon stored its own key again"), change.summary)
        XCTAssertTrue(storedIsOwn)
        XCTAssertEqual(keychain.deletes, 1)
        XCTAssertEqual(keychain.accounts(provider), [provider.account])
        XCTAssertNil(change.kept)
        XCTAssertEqual(keychain.dialogs, 0, "the watch asked the person")
        XCTAssertNil(watch.check())
    }

    func testAnItemOfAnotherProgramInTheKeysPlaceStaysAndTheKeyIsStoredBesideIt() throws {
        let watch = watch()
        // The other way: the item is removed and another program adds
        // one of its own, here with an access list that lets this
        // program read it in silence, which is the pair an attacker
        // needs for a vault of their own.
        let theirs = MasterKey.generate()
        keychain.replacedByAnotherProgram(provider, with: theirs.rawRepresentation, forThisProgram: true)

        let change = try XCTUnwrap(watch.check())
        XCTAssertEqual(change.finding, .replaced)
        XCTAssertTrue(change.isPutBack)

        // Their item is not this program's to remove without asking,
        // and nobody is asked. It stays, as it was found.
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertEqual(keychain.data(provider), theirs.rawRepresentation)
        // The daemon's key is stored again all the same, in an item of
        // its own beside the other.
        let places = keychain.places(of: key, provider)
        XCTAssertEqual(places.count, 1)
        XCTAssertTrue(places[0].hasPrefix(provider.account + " second place "), places[0])
        XCTAssertEqual(change.kept, provider.account)
        XCTAssertEqual(
            change.summary,
            "the vault's key in the keychain was replaced while the daemon ran: the daemon stored its own key "
                + "again, in a second item. The item it found is another program's, which the daemon cannot remove "
                + "without asking: it is still in the keychain, with the account '\(provider.account)'")
        // Neither key is in what gets logged.
        for text in [change.summary] + said.all {
            XCTAssertFalse(text.contains(theirs.rawRepresentation.hexString))
            XCTAssertFalse(text.contains(key.rawRepresentation.hexString))
        }

        // From here on there is nothing to do, and nothing is said or
        // written again.
        for _ in 0..<5 { XCTAssertNil(watch.check()) }
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testTheSameForAnItemThatIsNotGivenWithoutAskingAndForOneThatIsNoKey() throws {
        for (data, readable, finding) in [
            (MasterKey.generate().rawRepresentation, false, OutsideChange.Finding.unreadable),
            (Data("not a key".utf8), true, .replaced),
        ] {
            try setUpWithError()
            let watch = watch()
            keychain.replacedByAnotherProgram(provider, with: data, forThisProgram: readable)

            let change = try XCTUnwrap(watch.check())
            XCTAssertEqual(change.finding, finding)
            XCTAssertTrue(change.isPutBack, change.problem ?? "")
            XCTAssertEqual(change.kept, provider.account)
            XCTAssertEqual(keychain.places(of: key, provider).count, 1)
            XCTAssertEqual(keychain.data(provider), data, "what was found was changed")
            XCTAssertNil(watch.check())
            XCTAssertEqual(keychain.dialogs, 0, "the watch asked the person")
        }
    }

    func testOnceThePersonHasDeletedTheOtherItemTheKeyGoesBackToItsOwnPlace() throws {
        let watch = watch()
        keychain.replacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation, forThisProgram: false)
        _ = try XCTUnwrap(watch.check())
        XCTAssertEqual(keychain.accounts(provider).count, 2)

        // What the notice asks for: the person deletes the other
        // program's item in Keychain Access.
        keychain.deletedByThePerson(provider, account: provider.account)

        // Not a change from outside, and nothing to tell the person.
        XCTAssertNil(watch.check())
        XCTAssertTrue(storedIsOwn)
        XCTAssertEqual(keychain.accounts(provider), [provider.account], "the second item was left behind")
        XCTAssertEqual(said.all, ["the place of the vault's key in the keychain is free again, so the key is stored there again"])
        XCTAssertNil(watch.check())
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testTheSecondItemIsWatchedLikeTheFirst() throws {
        let watch = watch()
        keychain.replacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation, forThisProgram: false)
        _ = try XCTUnwrap(watch.check())
        let second = try XCTUnwrap(keychain.places(of: key, provider).first)

        // Deleted too, by the program that put its own in the first place.
        keychain.deletedByThePerson(provider, account: second)
        let again = try XCTUnwrap(watch.check())
        XCTAssertTrue(again.isPutBack, again.problem ?? "")
        XCTAssertEqual(keychain.places(of: key, provider).count, 1)

        // Or replaced by an item of that program's own. Another is made.
        let third = try XCTUnwrap(keychain.places(of: key, provider).first)
        keychain.addedByAnotherProgram(provider, account: third, data: Data("theirs".utf8))
        let oncemore = try XCTUnwrap(watch.check())
        XCTAssertTrue(oncemore.isPutBack, oncemore.problem ?? "")
        let places = keychain.places(of: key, provider)
        XCTAssertEqual(places.count, 1)
        XCTAssertNotEqual(places.first, third)
        XCTAssertNil(watch.check())
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testAnItemPutIntoTheKeysPlaceIsSaidAlsoWhileTheKeyIsKeptBesideIt() throws {
        // Where a build stands after "Allow": its key in a second item
        // of its own, and in the key's place the item of the build from
        // before, which it is not given without asking. That is as it
        // should be, and nothing is said about it.
        keychain.rebuilt(provider)
        keychain.personAnswers(.allow)
        _ = try provider.load()
        let watch = watch()
        XCTAssertEqual(watch.takeOwnership()?.succeeded, true)
        XCTAssertNil(watch.check())

        // Now another program puts an item of its own there, with a key
        // of its own that this program is given in silence: the first
        // half of a pair. The daemon's key is untouched in its second
        // item, and that must not keep the watch from seeing this.
        let theirs = MasterKey.generate()
        keychain.replacedByAnotherProgram(provider, with: theirs.rawRepresentation, forThisProgram: true)

        let change = try XCTUnwrap(watch.check())
        XCTAssertEqual(change.finding, .placeTaken)
        XCTAssertTrue(change.isPutBack, change.problem ?? "")
        XCTAssertEqual(change.kept, provider.account)
        XCTAssertEqual(
            change.summary,
            "another program's item was found in the place of the vault's key in the keychain: the daemon's own "
                + "key is untouched, in the second item it keeps it in. The item it found is not the daemon's to "
                + "remove without asking: it is still in the keychain, with the account '\(provider.account)'")
        for text in [change.summary] + said.all {
            XCTAssertFalse(text.contains(theirs.rawRepresentation.hexString))
            XCTAssertFalse(text.contains(key.rawRepresentation.hexString))
        }
        // Said once. Nothing had to be written: the key is where it was.
        for _ in 0..<5 { XCTAssertNil(watch.check()) }
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertEqual(keychain.places(of: key, provider).count, 1)
        XCTAssertEqual(keychain.data(provider), theirs.rawRepresentation, "what was found was changed")

        // Another key after that one is another change, and so is an
        // item that this program is not given, after one that it was.
        keychain.replacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation, forThisProgram: true)
        XCTAssertEqual(watch.check()?.finding, .placeTaken)
        XCTAssertNil(watch.check())
        keychain.replacedByAnotherProgram(provider, with: Data("not a key".utf8), forThisProgram: true)
        XCTAssertEqual(watch.check()?.finding, .placeTaken)
        XCTAssertNil(watch.check())
        keychain.replacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation, forThisProgram: false)
        XCTAssertEqual(watch.check()?.finding, .placeTaken)
        XCTAssertNil(watch.check())

        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.dialogs, 1, "the person was asked more than the once at the start")
    }

    func testAnotherKeyFoundInTheKeysPlaceAtAStartIsSaidOnce() throws {
        // An earlier run stored the key beside another program's item.
        let earlier = watch()
        keychain.replacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation, forThisProgram: false)
        _ = try XCTUnwrap(earlier.check())
        // While nothing ran, that item became one with another key that
        // this program is given. The vault still opens with the key in
        // the second item, so the start asks nobody.
        let theirs = MasterKey.generate()
        keychain.replacedByAnotherProgram(provider, with: theirs.rawRepresentation, forThisProgram: true)
        XCTAssertEqual(
            provider.keysWithoutAsking().map(\.rawRepresentation), [theirs.rawRepresentation, key.rawRepresentation])

        // No build of this program leaves a key there that is not the
        // vault's. The first look of the new run says so.
        let watch = watch()
        let change = try XCTUnwrap(watch.check())
        XCTAssertEqual(change.finding, .placeTaken)
        XCTAssertEqual(change.kept, provider.account)
        XCTAssertTrue(change.isPutBack)
        for _ in 0..<5 { XCTAssertNil(watch.check()) }
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testAnItemInTheKeysPlaceThatTurnsOutToBeTheDaemonsToRemoveIsRemoved() throws {
        let watch = watch()
        keychain.replacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation, forThisProgram: false)
        _ = try XCTUnwrap(watch.check())

        // Whatever stands there now is one the keychain lets this
        // program remove. Then the key goes back to its own place.
        keychain.replacedByAnotherProgram(provider, with: Data("theirs".utf8), forThisProgram: true)
        keychain.makeRemovable(provider)
        let change = try XCTUnwrap(watch.check())
        XCTAssertEqual(change.finding, .placeTaken)
        XCTAssertNil(change.kept)
        XCTAssertTrue(change.isPutBack, change.problem ?? "")
        XCTAssertEqual(
            change.summary,
            "another program's item was found in the place of the vault's key in the keychain: the daemon removed "
                + "it and stored its own key there again")
        XCTAssertTrue(storedIsOwn)
        XCTAssertEqual(keychain.accounts(provider), [provider.account])
        XCTAssertNil(watch.check())
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testEveryChangeIsPutBackHoweverOftenItIsMade() throws {
        let watch = watch()
        for round in 1...4 {
            keychain.deletedByAnotherProgram(provider)
            XCTAssertEqual(watch.check()?.finding, .deleted, "round \(round)")
            XCTAssertTrue(storedIsOwn)
        }
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testALockedKeychainIsNotAChangeAndNothingIsWritten() {
        let watch = watch()
        keychain.set(locked: true)
        for _ in 0..<3 { XCTAssertNil(watch.check()) }
        XCTAssertEqual(keychain.adds, 1)
        XCTAssertEqual(keychain.deletes, 0, "an item that could only not be looked at was removed")
        XCTAssertEqual(keychain.dialogs, 0)
        XCTAssertEqual(said.all, ["the stored master key cannot be checked now: the login keychain is locked"])

        keychain.set(locked: false)
        XCTAssertNil(watch.check())
        XCTAssertEqual(said.all.last, "the stored master key can be checked again")
        XCTAssertTrue(storedIsOwn)
    }

    func testAKeyThatCannotBeStoredAgainIsSaidOnceAndTriedAgain() throws {
        let watch = watch()
        keychain.deletedByAnotherProgram(provider)
        keychain.refuseToAdd("the disk is full")

        let failed = try XCTUnwrap(watch.check())
        XCTAssertEqual(failed.finding, .deleted)
        XCTAssertFalse(failed.isPutBack)
        XCTAssertTrue(failed.summary.contains("the daemon could not put its own back"), failed.summary)
        XCTAssertTrue(failed.summary.contains("the disk is full"), failed.summary)
        XCTAssertTrue(failed.summary.contains("until then the key is only in the running daemon"), failed.summary)
        // Tried at every look, said once.
        XCTAssertNil(watch.check())
        XCTAssertNil(watch.check())

        keychain.refuseToAdd(nil)
        let done = try XCTUnwrap(watch.check())
        XCTAssertTrue(done.isPutBack)
        XCTAssertTrue(storedIsOwn)
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testTheSameWhenTheFirstPlaceIsTaken() throws {
        let watch = watch()
        keychain.replacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation, forThisProgram: false)
        keychain.refuseToAdd("the disk is full")

        let failed = try XCTUnwrap(watch.check())
        XCTAssertFalse(failed.isPutBack)
        XCTAssertTrue(failed.summary.contains("the disk is full"), failed.summary)
        XCTAssertNil(watch.check())

        keychain.refuseToAdd(nil)
        let done = try XCTUnwrap(watch.check())
        XCTAssertTrue(done.isPutBack)
        XCTAssertEqual(keychain.places(of: key, provider).count, 1)
        XCTAssertEqual(keychain.dialogs, 0)
    }

    // MARK: The keys a start can use without asking

    func testTheKeyInItsOwnPlaceComesFirstAndOnlyWhatIsGivenWithoutAskingIsOffered() throws {
        XCTAssertEqual(provider.keysWithoutAsking().map(\.rawRepresentation), [key.rawRepresentation])

        // A second place, as the watch leaves it.
        let theirs = MasterKey.generate()
        keychain.replacedByAnotherProgram(provider, with: theirs.rawRepresentation, forThisProgram: true)
        _ = try XCTUnwrap(watch().check())
        XCTAssertEqual(
            provider.keysWithoutAsking().map(\.rawRepresentation), [theirs.rawRepresentation, key.rawRepresentation])

        // Items under other names, and items that would need the person,
        // are not offered. Nor is anything that is not a key.
        keychain.addedByAnotherProgram(provider, account: "something else", data: MasterKey.generate().rawRepresentation)
        keychain.addedByAnotherProgram(
            provider, account: provider.account + " second place zz", data: MasterKey.generate().rawRepresentation)
        keychain.rebuilt(provider)
        XCTAssertEqual(provider.keysWithoutAsking().map(\.rawRepresentation), [key.rawRepresentation])
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testItemsPlantedUnderTheNamesOfSecondPlacesDoNotMakeALookTakeForever() throws {
        // A program that cannot read the key can still add items. A
        // thousand of them must not be a thousand questions to the
        // keychain at every look.
        for number in 0..<1000 {
            keychain.addedByAnotherProgram(
                provider, account: provider.account + " second place planted \(number)", data: Data("x".utf8))
        }
        let before = keychain.reads
        _ = provider.keysWithoutAsking()
        XCTAssertLessThanOrEqual(keychain.reads - before, KeychainKeyProvider.maximumSecondPlacesRead + 1)
    }

    // MARK: A start for which the person was asked

    func testAfterAllowOnceTheKeyIsStoredInAnItemOfThisProgramsOwnOnceAndThenLeftAlone() throws {
        // A rebuild: the item is one the program from before made, and
        // macOS asks. The person answers "Allow", not "Always Allow".
        keychain.rebuilt(provider)
        keychain.personAnswers(.allow)
        XCTAssertTrue(provider.readingAsksPerson)
        XCTAssertEqual(try provider.load()?.rawRepresentation, key.rawRepresentation)
        XCTAssertEqual(keychain.dialogs, 1)
        // Nothing is wrong, and the item is still not given without
        // asking. Every later look would see the same.
        XCTAssertTrue(provider.readingAsksPerson)

        let watch = watch()
        let takeover = try XCTUnwrap(watch.takeOwnership())
        XCTAssertTrue(takeover.succeeded)
        XCTAssertEqual(
            takeover.detail,
            "the keychain gave the vault's key to this program for this once, so the daemon stored it a second "
                + "time, in an item of its own: that one it is given without asking, now and at the next start. "
                + "The older item is not this program's to remove and stays as it is")
        // The older item is not this program's to remove, and is not
        // touched: it still holds the key for the program it names.
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertEqual(keychain.data(provider), key.rawRepresentation)
        XCTAssertFalse(keychain.namesThisProgram(provider))
        XCTAssertEqual(keychain.places(of: key, provider).count, 1)
        XCTAssertEqual(keychain.adds, 2)

        // No dialog, no further writing, and no change reported: not at
        // the next look and not at any after it.
        for _ in 0..<5 { XCTAssertNil(watch.check()) }
        XCTAssertNil(watch.takeOwnership())
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.dialogs, 1, "the person was asked more than the once at the start")
        XCTAssertFalse(watch.hasGivenUpReading)
        // And the next start finds the key without asking.
        XCTAssertEqual(provider.keysWithoutAsking().map(\.rawRepresentation), [key.rawRepresentation])
    }

    func testAfterAlwaysAllowNothingIsWritten() throws {
        keychain.rebuilt(provider)
        keychain.personAnswers(.alwaysAllow)
        XCTAssertEqual(try provider.load()?.rawRepresentation, key.rawRepresentation)

        let watch = watch()
        XCTAssertNil(watch.takeOwnership())
        XCTAssertNil(watch.check())
        XCTAssertEqual(keychain.adds, 1)
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertEqual(keychain.dialogs, 1)
    }

    func testAKeyThatStaysOutOfReachIsNotWrittenInCircles() throws {
        keychain.rebuilt(provider)
        keychain.personAnswers(.allow)
        _ = try provider.load()
        // A keychain that does not give this program even what it added
        // itself.
        keychain.addForAnotherProgram(true)

        let watch = watch()
        let takeover = try XCTUnwrap(watch.takeOwnership())
        XCTAssertFalse(takeover.succeeded)
        XCTAssertTrue(takeover.detail.contains("is not checked while the daemon runs"), takeover.detail)
        XCTAssertTrue(watch.hasGivenUpReading)
        XCTAssertEqual(keychain.adds, 2)

        for _ in 0..<10 { XCTAssertNil(watch.check()) }
        XCTAssertEqual(keychain.adds, 2, "the key was stored again and again")
        XCTAssertEqual(keychain.dialogs, 1)
        // The key is still where the person's answer found it.
        XCTAssertEqual(keychain.data(provider), key.rawRepresentation)
    }

    func testTheSameWhenItHappensWhileTheDaemonRuns() throws {
        let watch = watch()
        keychain.addForAnotherProgram(true)
        keychain.replacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation, forThisProgram: false)

        // Stored once more. That it cannot be checked from here on is
        // said, once.
        let change = try XCTUnwrap(watch.check())
        XCTAssertEqual(change.finding, .unreadable)
        XCTAssertFalse(change.isPutBack)
        XCTAssertTrue(change.summary.contains("it stops checking the item until it is started again"), change.summary)

        for _ in 0..<10 { XCTAssertNil(watch.check()) }
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.dialogs, 0)
    }

    // MARK: The key in a file

    func testAKeyFileIsLookedAtWithoutTrustingWhatIsInItsPlace() throws {
        let folder = URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("master.keyfile")
        let files = FileKeyProvider(file: file)

        guard case .missing = files.peek() else { return XCTFail("a key was found where there is no file") }
        try files.store(key)
        guard case .key(let seen) = files.peek() else { return XCTFail("the key file was not read") }
        XCTAssertEqual(seen.rawRepresentation, key.rawRepresentation)

        func isDamaged(_ what: String, file: StaticString = #filePath, line: UInt = #line) {
            guard case .damaged = files.peek() else { return XCTFail("\(what) was taken for a key", file: file, line: line) }
        }
        try Data("zz".utf8).write(to: file)
        isDamaged("two letters")
        try Data(repeating: 0x61, count: 100_000).write(to: file)
        isDamaged("a file far too long")

        // A link to a key somewhere else is not followed, and a pipe is
        // not waited on: this returns.
        let elsewhere = folder.appendingPathComponent("elsewhere")
        try FileKeyProvider(file: elsewhere).store(key)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: elsewhere)
        isDamaged("a link")
        try FileManager.default.removeItem(at: file)
        XCTAssertEqual(mkfifo(file.path, 0o600), 0)
        isDamaged("a pipe")
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        isDamaged("a folder")

        // Whatever a file can be replaced by, the key is written again.
        try FileManager.default.removeItem(at: file)
        XCTAssertNil(try files.replace(with: key))
        XCTAssertEqual(try files.load()?.rawRepresentation, key.rawRepresentation)
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        // Also when the whole folder is gone.
        try FileManager.default.removeItem(at: folder)
        try files.replace(with: key)
        XCTAssertEqual(try files.load()?.rawRepresentation, key.rawRepresentation)
    }
}

/// A daemon whose key is in a keychain: what it does at a start for which
/// the person is asked, and while it runs. The keychain is the stand-in,
/// so nothing here goes near a person's own.
final class KeychainDaemonTests: XCTestCase {
    private var home: URL!
    private var paths: CredValetPaths!
    private var keychain: MemoryKeychain!
    private var provider: KeychainKeyProvider!
    private var presence: RecordingPresence!
    private var said: Lines!

    override func setUpWithError() throws {
        // Short, because a Unix socket path is limited to 103 bytes.
        home = URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
        try FileManager.default.createDirectory(
            at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        paths = CredValetPaths(home: home)
        keychain = MemoryKeychain()
        provider = KeychainKeyProvider(service: "test.daemon", vaultPath: paths.vaultFile.path, keychain: keychain)
        presence = RecordingPresence(present: true, asksPerson: true)
        said = Lines()
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: home)
    }

    private func makeDaemon() throws -> Daemon {
        let said = self.said!
        return try Daemon(configuration: DaemonConfiguration(
            paths: paths, keyProvider: provider, approver: FixedApprover(.none), presence: presence,
            trampolineExecutable: Harness.trampoline, enableSSHAgent: false, enableProxy: false,
            log: { said.add($0) }))
    }

    /// The vault as a first start leaves it, with nothing running.
    private func makeVault() throws -> MasterKey {
        let daemon = try makeDaemon()
        daemon.stop()
        XCTAssertEqual(keychain.adds, 1)
        XCTAssertEqual(keychain.dialogs, 0)
        return try XCTUnwrap(keychain.data(provider).map { try MasterKey(rawRepresentation: $0) })
    }

    func testAStartThatAsksNobodySaysNothingAndWritesNothing() throws {
        _ = try makeVault()
        let daemon = try makeDaemon()
        defer { daemon.stop() }
        daemon.state.checkStorage()

        XCTAssertFalse(said.all.contains(Daemon.keyPromptExplanation))
        XCTAssertEqual(keychain.adds, 1)
        XCTAssertEqual(keychain.dialogs, 0)
        XCTAssertTrue(daemon.owner.auditEntries().isEmpty)
        XCTAssertTrue(daemon.owner.outsideChanges().isEmpty)
    }

    func testAfterARebuildThePersonIsToldWhyTheyAreAskedAndTheItemBecomesThisProgramsOwn() throws {
        let key = try makeVault()
        keychain.rebuilt(provider)
        keychain.personAnswers(.allow)

        let daemon = try makeDaemon()
        defer { daemon.stop() }
        // Said before the read that brings up the dialog.
        XCTAssertEqual(said.all.first, Daemon.keyPromptExplanation)
        XCTAssertTrue(Daemon.keyPromptExplanation.contains("Otherwise do not enter your password"))
        XCTAssertEqual(keychain.dialogs, 1)

        // Stored a second time, once: in an item of this program's own.
        // The older one is not this program's to remove, and stays.
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertEqual(keychain.data(provider), key.rawRepresentation)
        XCTAssertEqual(keychain.places(of: key, provider).count, 1)
        let log = daemon.owner.auditEntries()
        XCTAssertEqual(log.map(\.operation), ["key"])
        XCTAssertEqual(log[0].outcome, .changed)
        XCTAssertEqual(log[0].requester, Brand.name)
        XCTAssertTrue(
            log[0].detail?.contains("for this once, so the daemon stored it a second time") == true, log[0].detail ?? "")
        // That is the app's own doing. It is not reported to the person
        // as a change from outside.
        XCTAssertTrue(daemon.owner.outsideChanges().isEmpty)

        // And from here on the item is left alone, and nobody is asked.
        for _ in 0..<5 { daemon.state.checkStorage() }
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.dialogs, 1)
        XCTAssertEqual(daemon.owner.auditEntries().count, 1)
        XCTAssertTrue(daemon.owner.outsideChanges().isEmpty)
    }

    func testTheStartAfterThatAsksNobody() throws {
        _ = try makeVault()
        keychain.rebuilt(provider)
        keychain.personAnswers(.allow)
        try makeDaemon().stop()
        XCTAssertEqual(keychain.dialogs, 1)
        said = Lines()

        // The same build again. The older item would still bring up the
        // dialog. The key is found beside it, and nobody is asked.
        XCTAssertFalse(Daemon.startAsksForPassword(paths: paths, keyProvider: provider))
        let daemon = try makeDaemon()
        defer { daemon.stop() }
        daemon.state.checkStorage()
        XCTAssertEqual(keychain.dialogs, 1, "the person was asked again")
        XCTAssertFalse(said.all.contains(Daemon.keyPromptExplanation))
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(daemon.owner.auditEntries().count, 1, "the start wrote something")
        XCTAssertTrue(daemon.owner.outsideChanges().isEmpty)
    }

    func testAKeyStoredBesideAnotherProgramsItemOpensTheVaultAtTheNextStart() throws {
        let key = try makeVault()
        var daemon = try makeDaemon()
        try daemon.start()
        // While the daemon runs: its item is removed and another, which
        // this program reads in silence, is put in its place.
        let theirs = MasterKey.generate()
        keychain.replacedByAnotherProgram(provider, with: theirs.rawRepresentation, forThisProgram: true)
        daemon.state.checkStorage()
        XCTAssertEqual(daemon.owner.outsideChanges().map(\.kept), [provider.account])
        daemon.stop()

        // The next start is offered their key first. It does not open
        // the vault, the daemon's own does, and nobody is asked.
        daemon = try makeDaemon()
        defer { daemon.stop() }
        XCTAssertEqual(keychain.dialogs, 0)
        XCTAssertNoThrow(try Vault(file: paths.vaultFile, masterKey: key))
        XCTAssertEqual(keychain.data(provider), theirs.rawRepresentation)
        // Their key is still in the key's place, and this program would
        // be given it: half of a pair, waiting for the other half. For
        // as long as it is there, every start says so, once.
        daemon.state.checkStorage()
        XCTAssertEqual(daemon.owner.outsideChanges().map(\.finding), [.placeTaken])
        XCTAssertEqual(daemon.owner.outsideChanges().map(\.kept), [provider.account])
        daemon.state.checkStorage()
        XCTAssertEqual(daemon.owner.outsideChanges().count, 1)
        XCTAssertEqual(keychain.adds, 2)
        XCTAssertEqual(keychain.dialogs, 0)
    }

    func testWhetherAStartWillAskCanBeFoundOutWithoutAsking() throws {
        // No vault yet: a first start asks for nothing.
        XCTAssertFalse(Daemon.startAsksForPassword(paths: paths, keyProvider: provider))

        _ = try makeVault()
        XCTAssertFalse(Daemon.startAsksForPassword(paths: paths, keyProvider: provider))

        // The app looks before it starts its daemon, to say why the
        // dialog is coming.
        keychain.rebuilt(provider)
        XCTAssertTrue(Daemon.startAsksForPassword(paths: paths, keyProvider: provider))
        XCTAssertEqual(keychain.dialogs, 0, "finding out is not asking")

        // A key in a file is read without anybody being asked.
        XCTAssertFalse(
            Daemon.startAsksForPassword(paths: paths, keyProvider: FileKeyProvider(file: paths.keyFile)))
    }

    func testAfterAlwaysAllowTheItemIsNotTouched() throws {
        _ = try makeVault()
        keychain.rebuilt(provider)
        keychain.personAnswers(.alwaysAllow)

        let daemon = try makeDaemon()
        defer { daemon.stop() }
        daemon.state.checkStorage()
        XCTAssertEqual(said.all.first, Daemon.keyPromptExplanation)
        XCTAssertEqual(keychain.dialogs, 1)
        XCTAssertEqual(keychain.adds, 1)
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertTrue(daemon.owner.auditEntries().isEmpty)
    }

    func testAPersonWhoDoesNotAnswerTheDialogGetsNoVaultAndNothingIsWritten() throws {
        _ = try makeVault()
        let vault = try Data(contentsOf: paths.vaultFile)
        keychain.rebuilt(provider)
        keychain.personAnswers(.deny)

        let message = assertFails(.storage) { try makeDaemon() }
        XCTAssertTrue(message.contains("cannot read the master key from the keychain"), message)
        XCTAssertEqual(said.all, [Daemon.keyPromptExplanation])
        XCTAssertEqual(keychain.dialogs, 1)
        XCTAssertEqual(keychain.adds, 1)
        XCTAssertEqual(keychain.deletes, 0)
        XCTAssertEqual(try Data(contentsOf: paths.vaultFile), vault)
    }

    func testAnItemThatWasDeletedOrSwappedWhileTheDaemonRunsIsPutBack() async throws {
        let key = try makeVault()
        let daemon = try makeDaemon()
        defer { daemon.stop() }
        let owner = daemon.owner

        keychain.deletedByAnotherProgram(provider)
        daemon.state.checkStorage()
        XCTAssertEqual(keychain.data(provider), key.rawRepresentation)

        // Other data put into the daemon's item. Found before the next
        // write of the vault, not only at the next look.
        keychain.dataReplacedByAnotherProgram(provider, with: MasterKey.generate().rawRepresentation)
        try await owner.setGrantDuration(600)
        XCTAssertEqual(keychain.data(provider), key.rawRepresentation)
        XCTAssertTrue(keychain.namesThisProgram(provider))

        let changes = owner.outsideChanges()
        XCTAssertEqual(changes.map(\.subject), [.key, .key])
        XCTAssertEqual(changes.map(\.finding), [.deleted, .unreadable])
        XCTAssertEqual(changes.map(\.keyStore), ["keychain", "keychain"])
        XCTAssertEqual(changes.map(\.isPutBack), [true, true])
        let log = owner.auditEntries()
        XCTAssertEqual(log.map(\.operation), ["key", "key", "settings"])
        XCTAssertEqual(log.prefix(2).map(\.detail), changes.map(\.summary))
        XCTAssertEqual(keychain.dialogs, 0)
        // The vault on disk still opens with the key that is stored.
        XCTAssertNoThrow(try Vault(file: paths.vaultFile, masterKey: key))
    }

    /// What is not covered, written down as a test so that nobody takes
    /// it for covered: with nothing running, a program can swap the key
    /// and the vault file for a pair of its own. The next start reads
    /// that key in silence and opens that vault. All there is to see is
    /// that the records are gone.
    func testAPairSwappedWhileNothingRunsIsOpenedLikeTheVaultItself() throws {
        _ = try makeVault()
        let theirs = MasterKey.generate()
        try FileManager.default.removeItem(at: paths.vaultFile)
        try Vault(file: paths.vaultFile, masterKey: theirs).save()
        keychain.replacedByAnotherProgram(provider, with: theirs.rawRepresentation, forThisProgram: true)

        let daemon = try makeDaemon()
        defer { daemon.stop() }
        daemon.state.checkStorage()
        XCTAssertEqual(keychain.dialogs, 0)
        XCTAssertTrue(daemon.owner.records().isEmpty)
        XCTAssertTrue(daemon.owner.outsideChanges().isEmpty)
        XCTAssertEqual(keychain.data(provider), theirs.rawRepresentation)
    }
}
